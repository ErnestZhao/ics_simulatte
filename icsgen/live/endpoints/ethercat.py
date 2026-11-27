"""EtherCAT 的 live 对端。

外部没有可用的纯 Python EtherCAT 从站（SOEM / SoES 是 C 库，pysoem 要有真实网卡与
真实从站才跑得起来），计划第四节据此裁定自研。两端都落在「自研对端复用本仓 codec」
那一档：数据报字节由 :class:`icsgen.protocols.ethercat.adapter.EthercatAdapter` 编，
经 **AF_PACKET 真发** 进命名空间里的
:class:`icsgen.protocols.ethercat.server.EthercatDeviceServer`；那台从站按自己的站地
址、FMMU 表与 AL 状态决定这一帧归不归它服务、加几分工作量计数。

只有二层这一条路：EtherCAT 不经 IP，catalog 的 ``transports`` 就是 ``[l2]``，没有可退
的传输。开不了原始套接字就明确报缺 ``CAP_NET_RAW``（与 :mod:`icsgen.live.endpoints.pnio`
的 ``l2`` 档同一条纪律）。

角色与方向
==========

主站 = 客户端（宿主侧 ``veth-h`` 上 bind 场景 ``mac_src``），从站 = 服务端（ns 里的
``veth-d`` 上 bind 场景 ``mac_dst``）。

EtherCAT 在本仓是**单向数据报**：:meth:`EthercatAdapter.build_response` 恒 ``None``，
场景每条写 ``expect_response: false`` —— 数据报里的 WKC 本身就是「结果」，再造一条应答
帧只会重复同一个 idx 与数据。真从站做的事是**在正路过的那一帧上就地改字节**再折回主
站，所以抓包窗口里是「出去一份、回来一份」两条同 Idx 的数据报：去程那份是这条产物的
``request``（载荷按它记账），折回那份按 ``other`` 记账，逐条差分写进 ``metadata``
（``datagram_diff`` / ``device_touched`` / ``frame_unchanged``）。

WKC 是唯一能在线上区分「设备真干了活」与「设备什么都没动」的那一位 —— tshark 4.4 的
实测口径（见 :mod:`icsgen.protocols.ethercat.server` 模块头）是 **WKC=0 的数据报完全不
深解**：既不出 ``ecat.data`` 也不出 ``ecat.reg.*``。于是验收抓手就落在：正常产物回帧的
``ecat.reg.alstatus`` 有值、例外产物两侧都解不出寄存器。

异常从哪来（触发表 = 把参数顶到**这台设备不服务**的取值上，见 :data:`_TRIGGERS`）
================================================================================

* **FPRD / FPWR / FPRW / FRMW** —— 站地址顶成线路上没有的那一个
  （:data:`server.UNASSIGNED_STATION_ADDRESS`，本机出厂是 ``0x03E9``）：这一帧是叫别人的
  → 一分不加、一字不改；
* **APRD / APWR / APRW / ARMW** —— ADP 顶成 ``1``：自增寻址里那指的是链路上**第 2 个**
  从站，本机是第一个 → 照规矩减一转发，但不执行；
* **LRD / LWR / LRW** —— 逻辑地址顶成没有任何 FMMU 覆盖的那一段
  （:data:`server.UNMAPPED_LOGICAL_ADDRESS`）→ 本机不该干活；
* **BRD / BWR / BRW** —— **没有可顶的参数**：广播命令线路上每个从站都应答，单从站的
  veth 上不可能出现「没有从站干活」。按 pnio 的先例**不假造异常**，设备实际做了什么就
  记什么（见 :meth:`EthercatEndpoint.explain` 与下面的偏差 2）；
* **NOP** —— 本来就不读写、也不动工作量计数，异常与正常在线上同形。

⚠️ 已知偏差（登记在案，不改设备去凑）：

1. **boundary 的顶格值大多正好落在「这台设备不服务」上** —— catalog 把 ``adp`` 顶到
   ``0xFFFF``、``ado`` 顶到 ``0xFFFF``（配长度即越过 64 KiB 的 ESC 地址空间）、
   ``logical_address`` 顶到 ``0xFFFFFFFF``（没有 FMMU 映射），这三样在单从站线路上恰恰
   都是「不是叫本机」的取值。于是 boundary 的线上形态与 exception 几乎同形，区别只在
   WKC 保持主站写进去的 ``0xFFFF`` 而不是归零。这是「顶到上界」这句话落到一台真从站上
   的结果，不是偏差修补的对象。
2. **广播命令的 exception 顶不出「没有从站干活」** —— 见上，本机必答，WKC 照加。
3. **WKC 会回绕**：boundary 的广播读 ``WKC=0xFFFF``，从站加一得 ``0x0000`` —— 数据段
   确实被换成了本机寄存器内容，但 tshark 因为 WKC 为 0 而**不深解**这一条（读写型加二
   则回绕成 ``0x0001``，又解得开了）。这是 16 位计数器的真行为。
4. **演示场景有两处 normal 落不到本机身上** —— ``apr d`` 写的是 ``adp: 1001``（自增寻址
   里那是第 1002 个从站，本机只会把 ADP 减一转发），``frmw`` 写的是 ``data: 1234``（与
   本机 AL Status 的 ``0x0008`` 不相符，比较型命令因此一分不加）。两条都是设备按自己的
   规则拒了，字节照记，差分里看得清。
5. **设备状态会随前面的操作走** —— AL Ctrl 寄存器被写过就可能离开 OP，此后逻辑命令不
   再服务（过程数据只在 SAFEOP / OP 流通）；过程映像被写过，回读就是新值。这些是状态而
   不是参数，同一会话内的先后顺序会影响后面的产物，与 :mod:`icsgen.live.endpoints.opcua`
   「一次连接映射多个 op」同源。
6. **帧长短于 60 字节** —— 一个数据报的帧只有 ~30 字节，veth 不补零、我们也不补
   （:data:`icsgen.live.l2.MIN_FRAME_LEN` 的实测说明：补零会让 tshark 把尾部零读进数据
   区）。两个方向一致，字段照解。

线上口径（tshark 4.4.14 实测，逐条钉着写）
=========================================

字段名：``ecat.cmd`` / ``ecat.idx`` / ``ecat.adp`` / ``ecat.ado`` / ``ecat.lad`` /
``ecat.cnt`` / ``ecat.data``，帧头是 ``ecatf.length`` / ``ecatf.reserved`` /
``ecatf.type``。Info 列形如 ``'FPRD': Len: 4, Adp 0x3e9, Ado 0x130, Wc 1``。**ADO 落在
dissector 那张寄存器表上时，值只进 ``ecat.reg.*``（如 ``ecat.reg.alstatus``）、不再重复
进 ``ecat.data``**；逻辑命令永不进寄存器表（只有 ``ecat.data``，Info 仍照念 Adp/Ado，
因为那 4 字节本来就是同一位）。未知命令码（``illegal_fc`` 的 ``0x0F``）念作
``<UNKNOWN: 15>`` 而**不报 expert**；只有数据报 Length 谎报才报
``[Malformed Packet: ECAT]`` —— 那一变体按 :data:`icsgen.generator.LIVE_VARIANTS` 只走构
造路径。
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Mapping

from ...protocols.ethercat import framing, server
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

#: 二层等折回帧的上限（秒）。同一对 veth 上的往返是微秒量级，等满就是设备把这个帧
#: 当成了「不是 EtherCAT 命令帧」而没有转发，不是链路慢
RESPONSE_TIMEOUT = 1.5

#: 自增寻址里「链路上第 2 个从站」的那个 ADP（本机是第一个，恒为 0）
DOWNSTREAM_POSITION = 0x0001
#: 站地址寻址里线路上不存在的那个站地址（本机出厂是 ``0x03E9``）
UNASSIGNED_STATION_ADDRESS = server.UNASSIGNED_STATION_ADDRESS
#: 逻辑寻址里没有任何 FMMU 覆盖的那一段
UNMAPPED_LOGICAL_ADDRESS = server.UNMAPPED_LOGICAL_ADDRESS

#: 异常触发表：操作名 → (设备为什么拒它, 顶到哪个参数)。表里没有的操作就是没有可顶的
#: 参数 —— 硬编一个不应答就是构造，不是抓包
_TRIGGERS: dict[str, tuple[str, dict[str, int]]] = {
    "ethercat.fprd": ("站地址顶成本线路上没有的那一个", {"adp": UNASSIGNED_STATION_ADDRESS}),
    "ethercat.fpwr": ("站地址顶成本线路上没有的那一个", {"adp": UNASSIGNED_STATION_ADDRESS}),
    "ethercat.fprw": ("站地址顶成本线路上没有的那一个", {"adp": UNASSIGNED_STATION_ADDRESS}),
    "ethercat.frmw": ("站地址顶成本线路上没有的那一个", {"adp": UNASSIGNED_STATION_ADDRESS}),
    "ethercat.aprd": ("ADP 顶成 1 = 叫链路上第 2 个从站，本机是第一个", {"adp": DOWNSTREAM_POSITION}),
    "ethercat.apwr": ("ADP 顶成 1 = 叫链路上第 2 个从站，本机是第一个", {"adp": DOWNSTREAM_POSITION}),
    "ethercat.aprw": ("ADP 顶成 1 = 叫链路上第 2 个从站，本机是第一个", {"adp": DOWNSTREAM_POSITION}),
    "ethercat.armw": ("ADP 顶成 1 = 叫链路上第 2 个从站，本机是第一个", {"adp": DOWNSTREAM_POSITION}),
    "ethercat.lrd": ("逻辑区间挪到没有 FMMU 映射的那一段", {"logical_address": UNMAPPED_LOGICAL_ADDRESS}),
    "ethercat.lwr": ("逻辑区间挪到没有 FMMU 映射的那一段", {"logical_address": UNMAPPED_LOGICAL_ADDRESS}),
    "ethercat.lrw": ("逻辑区间挪到没有 FMMU 映射的那一段", {"logical_address": UNMAPPED_LOGICAL_ADDRESS}),
}

#: 顶不出「没有从站干活」的那几条，缘故逐条写清（不假造异常）
_NO_LEVER: dict[str, str] = {
    "ethercat.brd": "广播读线路上每个从站都应答，单从站的 veth 上没有「没有从站干活」这种形态",
    "ethercat.bwr": "广播写线路上每个从站都应答，单从站的 veth 上没有「没有从站干活」这种形态",
    "ethercat.brw": "广播读写线路上每个从站都应答，单从站的 veth 上没有「没有从站干活」这种形态",
    "ethercat.nop": "NOP 本来就不读写、也不动工作量计数，异常与正常在线上同形",
}


# -------------------------------------------------------------- 触发表与请求


def _exception_trigger(op: Operation, ctx: LiveContext) -> tuple[Operation, dict[str, Any] | None]:
    """把异常变体的参数顶到这台从站真会拒的取值上。

    返回（要构造的操作，改动说明）。WKC 归零这件事本来就是适配器对 exception 做的
    （:data:`icsgen.protocols.ethercat.adapter.EXCEPTION_WKC`），这里补的是**另一半**：
    让线上那台设备也不把计数加回去，否则「主站写了 0、从站又加成一」在语义上就不是
    「没有任何从站响应这次操作」了。
    """
    if op.variant is not Variant.EXCEPTION:
        return op, None
    params = effective_params(ctx, op)
    hit = _TRIGGERS.get(op.op)
    if hit is None or not all(name in params for name in hit[1]):
        return op, {
            "params": {},
            "reason": _NO_LEVER.get(op.op)
            or "这个命令没有可顶成「无从站干活」的参数，应答形态以设备实际给出的为准",
        }
    reason, push = hit
    return replace(op, params={**op.params, **push}), {
        "params": {name: {"from": params[name], "to": value} for name, value in push.items()},
        "reason": f"{reason}，WKC 不动由从站自己判",
    }


def _request_frame(ctx: LiveContext, op: Operation) -> tuple[bytes, dict[str, Any] | None]:
    """这次要发出去的数据报帧，以及为触发异常改了什么。"""
    if ctx.adapter is None:
        raise LiveUnavailableError(
            "EtherCAT 的 live 路径要适配器造帧字节，上下文里没有适配器"
        )
    target, trigger = _exception_trigger(op, ctx)
    return ctx.adapter.build(target, ctx.build).payload, trigger


# ---------------------------------------------------------------- 帧的事实


def _datagrams(frame: bytes) -> list[dict[str, Any]]:
    """逐数据报取线上事实；解不下去就交空表（调用方按「没事实」处理）。"""
    try:
        info = framing.parse_frame(frame)
    except ValueError:
        return []
    out: list[dict[str, Any]] = []
    for item in info["datagrams"]:  # type: ignore[index]
        entry: dict[str, Any] = {
            "command": str(item["name"]),
            "cmd": int(item["cmd"]),
            "index": int(item["index"]),
            "length": int(item["length"]),
            "wkc": int(item["wkc"]),
            "data": bytes(item["data"]).hex(),
        }
        if framing.is_logical(int(item["cmd"])):
            entry["logical_address"] = f"0x{int(item['logical_address']):08X}"
        else:
            entry["adp"] = int(item["adp"])
            entry["ado"] = int(item["ado"])
        out.append(entry)
    return out


def _frame_facts(frame: bytes) -> dict[str, Any]:
    """一帧的可读摘要（进 metadata 用，字段名对齐 tshark 的口径）。

    不成形的字节不抛：记一条 ``unparsed`` 就返回。畸形帧是数据集的一部分，解释器不能
    因为读到一帧怪东西就把整次生成抹掉。
    """
    facts: dict[str, Any] = {"bytes": len(frame)}
    datagrams = _datagrams(frame)
    if not datagrams:
        try:
            framing.parse_frame(frame)
        except ValueError as exc:
            facts["unparsed"] = str(exc)
        facts["head"] = frame[:16].hex()
        return facts
    facts["datagrams"] = len(datagrams)
    facts["commands"] = [str(item["command"]) for item in datagrams]
    facts["wkc"] = [f"0x{int(item['wkc']):04X}" for item in datagrams]
    first = datagrams[0]
    if first["data"]:
        facts["data"] = first["data"]
    if "adp" in first:
        facts["adp"] = f"0x{int(first['adp']):04X}"
        facts["ado"] = f"0x{int(first['ado']):04X}"
    else:
        facts["logical_address"] = first["logical_address"]
    return facts


def _service_diff(request: bytes, reply: bytes) -> dict[str, Any]:
    """从站在这条帧上动了什么：逐数据报的 WKC / ADP / 数据段差分。"""
    want, got = _datagrams(request), _datagrams(reply)
    out: dict[str, Any] = {"frame_unchanged": request == reply}
    if not want or not got or len(want) != len(got):
        out["device_touched"] = request != reply
        return out
    steps: list[dict[str, Any]] = []
    touched = False
    for head, tail in zip(want, got):
        step: dict[str, Any] = {
            "command": head["command"],
            "index": head["index"],
            "wkc": f"0x{int(head['wkc']):04X}→0x{int(tail['wkc']):04X}",
            "serves": head["wkc"] != tail["wkc"],
        }
        if head["data"] != tail["data"]:
            step["data"] = f"{head['data'] or '空'}→{tail['data'] or '空'}"
        if "adp" in head and head["adp"] != tail.get("adp"):
            step["adp"] = f"0x{int(head['adp']):04X}→0x{int(tail.get('adp', 0)):04X}"
        if step["serves"] or "data" in step or "adp" in step:
            touched = True
        steps.append(step)
    out["datagram_diff"] = steps
    out["device_touched"] = touched
    return out


# -------------------------------------------------------------------- 客户端


class _MasterClient:
    """主站侧：本仓 codec 造数据报，AF_PACKET 真发，等这一帧被从站改写后折回。

    一条通道跑完整段会话 —— EtherCAT 没有连接概念，也就没有 accept / 关闭，那条二层
    通道本身就是线路。发出去的 MAC 直接取场景声明的 ``mac_src`` / ``mac_dst``：
    AF_PACKET 发出时内核不改我们写好的链路头，所以帧里的地址与接口自己的地址无关。
    """

    level = "l2"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self._chan: L2Channel | None = None

    def connect(self) -> None:
        topo, spec = self.ctx.topology, self.ctx.spec
        channel = L2Channel(
            iface=topo.host_iface,
            ether_type=spec.ether_type or server.ETHERCAT_ETHERTYPE,
            local_mac=topo.mac_src,
            peer_mac=topo.mac_dst,
            vlan_id=spec.vlan_id,
        )
        try:
            channel.open()
        except LiveUnavailableError as exc:
            raise LiveUnavailableError(
                f"EtherCAT 主站在 {topo.host_iface} 上开不起来：{exc}"
            ) from exc
        self._chan = channel
        channel.drain()

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._chan is None:
            raise LiveUnavailableError("EtherCAT 的二层通道还没 open()")
        frame, trigger = _request_frame(ctx, op)
        metadata: dict[str, Any] = {"live_level": self.level, "transport": "l2"}
        if trigger:
            metadata["exception_trigger"] = trigger
        metadata["request_frame"] = _frame_facts(frame)
        self._chan.send(frame)
        reply = self._chan.recv_payload(RESPONSE_TIMEOUT)
        if reply is None:
            # 二层没有连接可依据，也没有 RST：折回来与不折回来是两件事，分开记才看得出
            # 是设备拒了这一帧（WKC 不动）还是它压根没把它当 EtherCAT 帧
            metadata["server_silent"] = True
            return DriveResult(
                request=frame,
                note=(
                    f"从站在 {RESPONSE_TIMEOUT}s 内没把这一帧折回（二层，无连接可依据）："
                    "多半是这一帧过不了从站的帧头判据"
                ),
                metadata=metadata,
            )
        metadata["server_silent"] = False
        metadata["reply_frame"] = _frame_facts(reply)
        metadata.update(_service_diff(frame, reply))
        return DriveResult(request=frame, metadata=metadata)

    def close(self) -> None:
        channel, self._chan = self._chan, None
        if channel is not None:
            channel.close()


# -------------------------------------------------------------------- 服务端


class EthercatLiveServer(DeviceServer):
    """命名空间里的自研从站：真 AF_PACKET 循环 + 就地改写 + 折回主站。"""

    def __init__(self, config: DeviceConfig) -> None:
        self.config = config
        self.iface = str(config.options.get("device_iface") or "")
        self.local_mac = str(config.options.get("mac_dst") or "")
        self._device = server.EthercatDeviceServer()

    def start(self) -> None:
        if not self.iface or not self.local_mac:
            raise ServerStartError(
                f"二层 EtherCAT 从站要命名空间里的接口名与设备 MAC，"
                f"拿到的是 iface={self.iface!r} mac={self.local_mac!r}"
            )
        if not l2_supported():
            raise ServerStartError(
                f"EtherCAT 从站在 {self.iface} 上需要 CAP_NET_RAW —— "
                "EtherCAT 不经 IP，没有任何可退的传输"
            )
        options = self.config.options
        self._device.start_l2(
            iface=self.iface,
            local_mac=self.local_mac,
            peer_mac=str(options.get("peer_mac") or ""),
            ether_type=int(options.get("ether_type") or server.ETHERCAT_ETHERTYPE),
            vlan_id=options.get("vlan_id"),
        )

    def stop(self) -> None:
        self._device.stop()

    def describe(self) -> dict[str, Any]:
        info = self._device.describe()
        if not info.get("iface"):
            info["iface"] = self.iface
            info["mac"] = self.local_mac
        return info


# -------------------------------------------------------------------- 端点


class EthercatEndpoint:
    """EtherCAT 的 live 对端。"""

    protocol = "ethercat"
    transports = ("l2",)

    def __init__(self) -> None:
        self._client: _MasterClient | None = None

    def supports(self, transport: str) -> bool:
        if transport != "l2":
            return False
        # 没有 CAP_NET_RAW 就是发不出去：说清缺什么，别到 drive 那一步再莫名超时
        return l2_supported()

    def bpf(self, op: Operation | None, topo: Topology, spec: TransportSpec) -> str:
        return default_bpf(op, topo, spec)

    def open(self, ctx: LiveContext) -> None:
        client = _MasterClient(ctx)
        client.connect()
        self._client = client

    def drive(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._client is None:
            raise LiveUnavailableError("EtherCAT 的 live 通道还没建立，先 open()")
        if ctx.spec.kind != "l2":
            # EtherCAT 只有二层这一条路：拿 l2 通道去驱动 IP 传输的操作就是配错了场景
            raise LiveUnavailableError(
                f"会话建的是 {self._client.level} 通道，却要驱动 {ctx.spec.kind} 传输的操作"
            )
        return self._client.exchange(op, ctx)

    def close(self) -> None:
        client, self._client = self._client, None
        if client is not None:
            client.close()

    def make_server(self, config: DeviceConfig) -> DeviceServer:
        return EthercatLiveServer(config)

    def explain(self, kind: str, expected: bytes | None, observed: bytes | None) -> dict[str, Any]:
        """把「本仓预期与线上抓到的不一样」落到数据报字段上。

        EtherCAT 的 ``request`` 是本机自己写出去的那份字节，veth 是点对点管道，正常
        不会漂；真漂了通常是短帧被补齐、或抓包后端与发送路径不同侧。折回的帧在
        ``expect_response: false`` 下不是 ``response``，所以这里不会拿到设备那份 ——
        设备做了什么由 ``metadata`` 的 ``datagram_diff`` 说。
        """
        if observed is None:
            return {}
        if expected is None:
            return {f"{kind}_expected_missing": "这一侧没有本仓的预期字节可比，以抓到的为准"}
        want, got = _frame_facts(expected), _frame_facts(observed)
        if "unparsed" in want or "unparsed" in got:
            return {f"{kind}_deviation": "有一侧不是本仓认得的 EtherCAT 帧，只能整帧比"}
        facts: dict[str, Any] = {
            f"{kind}_observed": dict(got),
            f"{kind}_frame_matches": want.get("commands") == got.get("commands"),
        }
        if want != got:
            facts[f"{kind}_deviation"] = _deviation(want, got)
        return facts


def _deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """一句话讲清预期与线上的区别在哪一位。"""
    if want.get("datagrams") != got.get("datagrams"):
        return (
            f"数据报条数不同：预期 {want.get('datagrams')} 条，线上 {got.get('datagrams')} 条"
        )
    if want.get("commands") != got.get("commands"):
        return f"命令序列不同：预期 {want.get('commands')}，线上 {got.get('commands')}"
    keys = sorted(set(want) | set(got))
    parts = [
        f"{name}: 预期 {want.get(name)} → 实际 {got.get(name)}"
        for name in keys
        if name not in {"datagrams", "commands"} and want.get(name) != got.get(name)
    ]
    if not parts:
        return ""
    return (
        "；".join(parts)
        + "（去程帧是本机写出去的字节，veth 上不该变；变了就是抓包路径与发送路径不同侧）"
    )


register_endpoint("ethercat", EthercatEndpoint)
