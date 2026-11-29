"""PROFINET IO 的 live 对端。

服务端是**本仓自研**的 :class:`icsgen.protocols.pnio.server.PnioIoDeviceServer`
—— 外部没有可用的纯 Python PROFINET IO 栈（已核验：cpppo / pycomm3 只到
EtherNet/IP，profidice 一类是 Java），所以这个协议落在计划第四节的「自研对端
复用本仓 codec」那一档。但**应答的错误码由服务端按自己的判定产生**，客户端
只负责把参数顶到会让设备拒答的取值上。

两条传输各自一套客户端机制；传输本身已经把会话分开了（runner 按
tier+transport+slot 切），所以这里只需要一个槽位名：

* ``udp`` —— RPC / CM 与参数服务器层：本仓 codec 造请求帧，真 UDP 套接字
  （绑场景 ``src_ip``、临时端口）发到 ``dst_ip:34964``，服务端解帧、按过程
  映像与记录集回话。
* ``l2`` —— DCP / RT / PTCP：AF_PACKET 真发真收
  （:class:`icsgen.live.l2.L2Channel`），设备侧在命名空间里的接口上跑同一个
  服务端类的二层循环。RT / PTCP 的循环帧真设备本来就不应答，场景里写
  ``expect_response: false``（三级降级：服务端确实不该答的归 abnormal 层）。

异常从哪来：catalog 的 ``exception`` 变体在这里被翻成「把某个参数顶到设备不
认的取值」，见 :data:`_TRIGGERS` 每一项上面那句实测说明。顶不动的操作
（``cm_release`` 只有 session_key、``dcp_identify_request`` 的报文体恒为全选）
**不假造异常**，设备实际答成什么样就记什么样。

⚠️ 已知偏差（登记在案，不改服务端去凑）：

1. **不做 AR 状态机** —— 每条应答只看这一帧里写了什么。于是 ``normal`` 变体
   的 ``cm_read`` 在没有前置 ``cm_connect`` 的情况下也能拿到应答，而真设备会
   按「无 AR」拒答。这条与 :mod:`icsgen.live.endpoints.s7` 里「下载三件套在
   真服务端上是有状态的」同源：catalog 把每个操作当独立的一问一答，服务端
   不会替我们补前置。理由同时写在 :mod:`icsgen.protocols.pnio.server` 里。
2. **DCP 的不支持应答不带 Error 块** —— 两套 dissector 都不解 0xF0/0x01，带上
   只多一条 ``Warning/Undecoded``（实测 ``.scratch/probe_dcp_err3.py``）。
3. **WriteMultiple 按通配地址接受** —— 它的 api/slot/subslot 是全 1、index 是
   0xE040，服务端（:data:`icsgen.protocols.pnio.server.WILDCARD_ADDRESS`）收下但
   不逐条落到记录集 —— 落下去反而会让后面的单条读拿到批量写的字节。
4. **IP 参数块（0x01/0x02）不应答** —— 二层拓扑里设备接口本来就没配 IP，编一个
   地址回去就是构造。
"""

from __future__ import annotations

import socket
from dataclasses import replace
from typing import Any, Mapping

from ...protocols.pnio import dcp, rpc
from ...protocols.pnio.server import (
    DCP_FRAME_IDS,
    PROFINET_ETHERTYPE,
    PnioIoDeviceServer,
)
from ...spec.model import Operation, Variant
from ...transport.spec import TransportSpec
from ..endpoint import (
    DeviceConfig,
    DeviceServer,
    DriveResult,
    LiveContext,
    default_bpf,
    effective_params,
    register_endpoint,
)
from ..errors import LiveUnavailableError, ServerStartError
from ..l2 import L2Channel, l2_supported
from ..topology import Topology

#: UDP 侧等应答的上限（秒）。同一台机器上的 veth 往返是微秒级的，等满这个数
#: 就是设备对这个请求不回话，而不是链路慢
RESPONSE_TIMEOUT = 1.5

#: 设备**真的持有**的记录集，四元组是 ``(api, slot, subslot, index)``。
#: 越界的读写由服务端自己判错（``_access_status``）—— 没有这份声明，读写就
#: 永远成功，abnormal 层的 exception 在 PROFINET 上就落不了地
DEVICE_RECORDS: tuple[tuple[int, int, int, int], ...] = (
    (0, 0, 0, 0),
    (0, 1, 1, 0),
    (0, 1, 1, 1),
    (0, 1, 1, 2),
    (0, 2, 1, 0),
)

#: 顶成「这条记录设备没配」：同一个槽/子槽下还有别的记录，服务端因此给
#: ``access: invalid index`` 而不是 invalid slot
UNKNOWN_INDEX = 0x0F0F
#: 顶成「这个槽位上根本没插模块」：服务端给 ``access: invalid slot/subslot``
UNKNOWN_SLOT = 0x0F0F
#: ARType 顶到 tshark ``pn_io.ar_type`` 值表的空洞里：服务端不认这个 AR
BOGUS_AR_TYPE = 0x0F0F
#: ControlCommand 置上 Scapy 位表（bit 0..6）之外的位。**必须同时带一个已知
#: 位** —— ``build_iocd_control_block`` 在没有已知位时直接报错，帧都造不出来
UNKNOWN_CONTROL_BITS = 0xFF80 | rpc.CONTROL_COMMAND_PRM_END
#: DCP Get/Set 顶到设备没有的 option（0x99 是厂商自定义区，值表里没有）
UNKNOWN_DCP_OPTION = 0x99

#: 异常触发表：按操作名给出「把哪个参数顶到什么值，设备就会回错误应答」。
#: 表里没有的操作就是没有可顶的参数 —— 硬编一个错误应答就又是构造了
_TRIGGERS: dict[str, tuple[str, dict[str, int]]] = {
    "pnio.cm_connect": ("ARType 换成设备不认的取值", {"ar_type": BOGUS_AR_TYPE}),
    "pnio.cm_control": ("ControlCommand 置上设备不认的命令位", {"control_command": UNKNOWN_CONTROL_BITS}),
    "pnio.cm_read": ("记录索引换成设备没配的那条", {"index": UNKNOWN_INDEX}),
    "pnio.cm_write": ("记录索引换成设备没配的那条", {"index": UNKNOWN_INDEX}),
    "pnio.cm_read_implicit": (
        "槽位/子槽换成设备上没插模块的那一个",
        {"slot": UNKNOWN_SLOT, "subslot": UNKNOWN_SLOT},
    ),
    "pnio.ps_read_fparameter": ("F 参数索引换成设备没配的那条", {"index": UNKNOWN_INDEX}),
    "pnio.ps_write_fparameter": ("F 参数索引换成设备没配的那条", {"index": UNKNOWN_INDEX}),
    "pnio.dcp_get_request": (
        "Get 的 option 换成设备没有的那一个",
        {"option": UNKNOWN_DCP_OPTION, "sub_option": 0x01},
    ),
}


def _exception_trigger(op: Operation, ctx: LiveContext) -> tuple[Operation, dict[str, Any] | None]:
    """把异常变体的参数顶到设备真会拒答的取值上。

    返回（要构造的操作，改动说明）。没有可顶参数的操作原样返回并说明缘故。
    """
    if op.variant is not Variant.EXCEPTION:
        return op, None
    hit = _TRIGGERS.get(op.op)
    params = effective_params(ctx, op)
    if hit is None or not all(name in params for name in hit[1]):
        return op, {
            "params": {},
            "reason": "这个操作没有可顶出错误的参数，应答形态以设备实际给出的为准",
        }
    reason, push = hit
    return replace(op, params={**op.params, **push}), {
        "params": {name: {"from": params[name], "to": value} for name, value in push.items()},
        "reason": f"{reason}，错误应答由服务端产生",
    }


def _request_frame(ctx: LiveContext, op: Operation) -> tuple[bytes, dict[str, Any] | None]:
    """这次要发出去的整帧（含二层 frameID / DCE-RPC 头），以及为触发异常改了什么。"""
    if ctx.adapter is None:
        raise LiveUnavailableError(
            "PROFINET 的 live 路径要适配器造请求字节，上下文里没有适配器"
        )
    target, trigger = _exception_trigger(op, ctx)
    return ctx.adapter.build(target, ctx.build).payload, trigger


class _RpcClient:
    """UDP 34964 上的 RPC / CM 往来：本仓 codec 造帧，真套接字收发。

    一个实例一条套接字，整个会话共用 —— 抓下来的 pcap 因此是真临时端口、
    真源地址的一问一答，而不是每条操作换一个口。
    """

    level = "udp"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self._sock: socket.socket | None = None

    def connect(self) -> None:
        topo = self.ctx.topology
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(RESPONSE_TIMEOUT)
            # 源地址必须是场景声明的那一个，否则抓到的会话与 manifest 对不上；
            # 端口留 0 让内核给真临时端口
            sock.bind((topo.src_ip, self.ctx.spec.sport or 0))
        except OSError as exc:
            raise LiveUnavailableError(
                f"UDP 套接字在 {topo.src_ip} 上开不起来：{exc}"
                "（场景声明的源地址没配到网卡上？）"
            ) from exc
        self._sock = sock

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._sock is None:
            raise LiveUnavailableError("PROFINET 的 UDP 会话还没建立，先 open()")
        request, trigger = _request_frame(ctx, op)
        metadata: dict[str, Any] = {"live_level": self.level}
        if trigger:
            metadata["exception_trigger"] = trigger
        self._sock.sendto(request, (ctx.topology.dst_ip, ctx.spec.dport))
        if not op.expect_response:
            return DriveResult(request=request, metadata=metadata)
        try:
            data, _addr = self._sock.recvfrom(65535)
        except OSError as exc:
            # TimeoutError 是 OSError 的子类：等满就是设备对这个请求不回话
            metadata["server_silent"] = True
            return DriveResult(
                request=request,
                note=(
                    f"服务端在 {RESPONSE_TIMEOUT}s 内没回话：{type(exc).__name__}: {exc}"
                ),
                metadata=metadata,
            )
        metadata.update({f"response_{name}": value for name, value in _rpc_facts(data).items()})
        return DriveResult(request=request, metadata=metadata)

    def close(self) -> None:
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


class _DcpClient:
    """二层 DCP / RT / PTCP 往来：AF_PACKET 真发真收。

    通道两端的 MAC 直接取场景声明的 ``mac_src`` / ``mac_dst`` —— AF_PACKET
    发出时内核不改我们写好的链路头，所以帧里的地址与接口自己的地址无关。
    """

    level = "l2"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self._chan: L2Channel | None = None

    def connect(self) -> None:
        topo, spec = self.ctx.topology, self.ctx.spec
        channel = L2Channel(
            iface=topo.host_iface,
            ether_type=spec.ether_type or PROFINET_ETHERTYPE,
            local_mac=topo.mac_src,
            peer_mac=topo.mac_dst,
            vlan_id=spec.vlan_id,
        )
        try:
            channel.open()
        except LiveUnavailableError as exc:
            raise LiveUnavailableError(
                f"二层客户端在 {topo.host_iface} 上开不起来：{exc}"
            ) from exc
        self._chan = channel

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._chan is None:
            raise LiveUnavailableError("PROFINET 的二层通道还没 open()")
        request, trigger = _request_frame(ctx, op)
        metadata: dict[str, Any] = {"live_level": self.level}
        if trigger:
            metadata["exception_trigger"] = trigger
        self._chan.send(request)
        if not op.expect_response:
            return DriveResult(request=request, metadata=metadata)
        payload = self._chan.recv_payload(RESPONSE_TIMEOUT)
        if payload is None:
            # 二层没有「连接」可关，也没有 RST：设备不回就是链路上只有我这一个方向
            metadata["server_silent"] = True
            return DriveResult(
                request=request,
                note=f"设备在 {RESPONSE_TIMEOUT}s 内没有回帧（二层，无连接可依据）",
                metadata=metadata,
            )
        metadata.update({f"response_{name}": value for name, value in _dcp_facts(payload).items()})
        return DriveResult(request=request, metadata=metadata)

    def close(self) -> None:
        channel, self._chan = self._chan, None
        if channel is not None:
            channel.close()


class PnioDeviceServer(DeviceServer):
    """命名空间里的自研 IO-Device。

    UDP 与二层用的是**同一个**服务端类，只是起不同的循环：二层只答 DCP，
    UDP 只答 RPC / CM —— 与真设备的分工一致，也不是这里挑的捷径。
    """

    def __init__(self, config: DeviceConfig) -> None:
        self.config = config
        self.l2 = config.transport == "l2"
        self._device = PnioIoDeviceServer(
            host=config.listen_ip or "0.0.0.0",
            port=config.port or rpc.RPC_PORT,
            device_name=str(config.options.get("device_name") or "icsgen-dev"),
            records=DEVICE_RECORDS,
        )

    def start(self) -> None:
        options = self.config.options
        if self.l2:
            iface = str(options.get("device_iface") or "")
            local_mac = str(options.get("mac_dst") or "")
            if not iface or not local_mac:
                raise ServerStartError(
                    f"二层 PROFINET 服务端要命名空间里的接口名与设备 MAC，"
                    f"拿到的是 iface={iface!r} mac={local_mac!r}"
                )
            self._device.start_l2(
                iface=iface,
                local_mac=local_mac,
                peer_mac=str(options.get("peer_mac") or ""),
                ether_type=int(options.get("ether_type") or PROFINET_ETHERTYPE),
                vlan_id=options.get("vlan_id"),
            )
            return
        self._device.start()

    def stop(self) -> None:
        self._device.stop()

    def describe(self) -> dict[str, Any]:
        info: dict[str, Any] = {
            "backend": "icsgen-self-developed",
            "transport": self.config.transport,
            "device_name": self._device.device_name,
            "records": [list(key) for key in DEVICE_RECORDS],
        }
        if self.l2:
            info["iface"] = self.config.options.get("device_iface")
            info["mac"] = self.config.options.get("mac_dst")
        else:
            info["address"] = self._device.address
        return info


class PnioEndpoint:
    """PROFINET IO 的 live 对端。"""

    protocol = "pnio"
    transports = ("udp", "l2")

    def __init__(self) -> None:
        self._client: _RpcClient | _DcpClient | None = None

    def supports(self, transport: str) -> bool:
        if transport == "l2":
            # 没有 CAP_NET_RAW 就是发不出去：说清缺什么，别到 drive 那一步再莫名超时
            return l2_supported()
        return transport == "udp"

    def bpf(self, op: Operation | None, topo: Topology, spec: TransportSpec) -> str:
        return default_bpf(op, topo, spec)

    def open(self, ctx: LiveContext) -> None:
        client: _RpcClient | _DcpClient = (
            _DcpClient(ctx) if ctx.spec.kind == "l2" else _RpcClient(ctx)
        )
        client.connect()
        self._client = client

    def drive(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._client is None:
            raise LiveUnavailableError("PROFINET live 会话还没建立，先 open()")
        if isinstance(self._client, _DcpClient) != (ctx.spec.kind == "l2"):
            # 一套客户端机制去驱动另一条传输的帧：宁可报错，也不悄悄换通道
            raise LiveUnavailableError(
                f"会话建的是 {self._client.level} 通道，却要驱动 {ctx.spec.kind} 传输的操作"
            )
        return self._client.exchange(op, ctx)

    def close(self) -> None:
        client, self._client = self._client, None
        if client is not None:
            client.close()

    def make_server(self, config: DeviceConfig) -> DeviceServer:
        return PnioDeviceServer(config)

    def explain(self, kind: str, expected: bytes | None, observed: bytes | None) -> dict[str, Any]:
        """把「本仓预期与线上抓到的不一样」落到 PROFINET 的字段上。

        两条最常出现的差异：RPC 应答的 **NDR status**（设备拒答时非零，本仓
        的合成响应恒为 OK —— 这一条差异说明语义是服务端给的，不是字节漂了），
        以及 DCP 应答的 **service_type**（0x01 与 0x05）。除此之外读写记录
        的长度本来就随设备状态变。

        DCP 的应答根本没有预期字节：catalog 把设备那一侧的报文做成了独立
        操作（`dcp_get_response` 等），于是 `response_matches_expected` 在 DCP
        上总是 false —— 拿一条 `*_expected_missing` 说出缘故，否则看数据集的人
        分不清「对端答得不一样」与「本仓没声明该答成什么样」。
        """
        if observed is None:
            return {}
        if expected is None:
            return {f"{kind}_expected_missing": "这一侧没有本仓的预期字节可比，以抓到的为准"}
        want, got = _frame_facts(expected), _frame_facts(observed)
        if not want or not got:
            return {f"{kind}_deviation": "有一侧不是本仓认得的 PROFINET 帧，只能整帧比"}
        facts: dict[str, Any] = {f"{kind}_observed": got, f"{kind}_pnio_matches": want == got}
        if want != got:
            facts[f"{kind}_deviation"] = _deviation(want, got)
        return facts


def _frame_facts(frame: bytes) -> Mapping[str, Any]:
    """认出这一帧该按哪一层解：DCE/RPC 桩（``rpc_vers == 4``）还是 DCP。

    两层都不认得时返回空 Mapping —— 调用方靠「空即不认得」给整帧比对的
    偏差留话，不能把不认得的帧当成「事实相同」。
    """
    if len(frame) >= 8 and frame[0] == 4:
        return _rpc_facts(frame)
    return _dcp_facts(frame)


def _rpc_facts(frame: bytes) -> Mapping[str, Any]:
    """RPC / CM 帧里能说明语义的那几个字段；不是 RPC 帧就返回空。"""
    try:
        stub = rpc.parse_dce_rpc_stub(frame)
    except (ValueError, IndexError):
        return {}
    facts: dict[str, Any] = {
        "ptype": stub["ptype"],
        "opnum": stub["opnum"],
        "record_len": len(stub["record_data"]),
    }
    if "status" in stub:
        facts["status"] = f"0x{stub['status']:08X}"
        facts["status_text"] = rpc.STATUS_NAMES.get(stub["status"], "未命名组合")
    blocks = _block_types(stub["body"])
    if blocks:
        facts["blocks"] = blocks
    return facts


def _dcp_facts(frame: bytes) -> Mapping[str, Any]:
    """二层帧里 DCP 那部分的事实；不是 DCP 帧就返回空。"""
    if len(frame) < 2 or int.from_bytes(frame[:2], "big") not in DCP_FRAME_IDS:
        return {}
    try:
        message = dcp.parse_dcp_message(frame[2:])
    except (ValueError, IndexError):
        return {}
    facts: dict[str, Any] = {
        "layer": "dcp",
        "frame_id": f"0x{int.from_bytes(frame[:2], 'big'):04X}",
        "service_id": message["service_id"],
        "service_type": message["service_type"],
        "service_type_text": _DCP_SERVICE_TYPES.get(message["service_type"], "未知"),
        "xid": message["xid"],
        "data_length": message["data_length"],
    }
    if "blocks" in message:
        # 设备交出的是哪几块：02/02 = NameOfStation、02/03 = DeviceID
        facts["blocks"] = [
            f"{block['option']:02X}/{block['sub_option']:02X}" for block in message["blocks"]
        ]
    elif "option" in message:
        # Get 请求的报文体是选择子，不是块
        facts["selector"] = f"{message['option']:02X}/{message['sub_option']:02X}"
    return facts


#: DCP service_type 的人话（Scapy 与 tshark 那两张一致的表）
_DCP_SERVICE_TYPES = {
    dcp.DCP_REQUEST: "Request",
    dcp.DCP_RESPONSE: "Response Success",
    dcp.DCP_RESPONSE_NOT_SUPPORTED: "Response - Request not supported",
}


def _block_types(body: bytes) -> list[str]:
    """按块头步进列出块类型（认到解不动为止，不报错）。"""
    out: list[str] = []
    offset = 0
    while offset + 6 <= len(body):
        block_type, block_length = int.from_bytes(body[offset : offset + 2], "big"), (
            int.from_bytes(body[offset + 2 : offset + 4], "big")
        )
        if block_length < 2:
            break
        out.append(f"0x{block_type:04X}")
        offset += 4 + block_length
    return out


def _deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """把两侧不同的字段列成一句人能读的话。"""
    keys = sorted(set(want) | set(got))
    parts = [
        f"{name}: 预期 {want.get(name)} → 实际 {got.get(name)}"
        for name in keys
        if want.get(name) != got.get(name)
    ]
    if not parts:
        return ""
    return "；".join(parts)


register_endpoint("pnio", PnioEndpoint)
