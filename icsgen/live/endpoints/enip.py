"""EtherNet/IP + CIP 的 live 对端。

服务端是**自研**的 :class:`icsgen.protocols.enip.server.EnipDeviceServer` ——
本机把外部栈逐个试过：``cpppo`` 装不上（它声明 ``greenery>=2.0,<3.0``，2.1 既
无 wheel、sdist 又在元数据生成阶段失败，3.3.7 装上后 ``cpppo/automata.py`` 报
``'pattern' object has no attribute 'fsm'``），``pycomm3`` 只有客户端。于是服
务端落在计划第四节的「自研对端复用本仓 codec」那一档，与
:mod:`icsgen.protocols.pnio.server` 同一条路。封装状态与 CIP 通用状态都由它按
自己的对象字典判定，不是这里编出来的。

客户端侧按计划的三级降级走，**一个会话只用一套**（会话槽位）：

* ``""``（一级）—— pycomm3 客户端。``generic_message(..., connected=False,
  route_path=False)`` 覆盖 43 个承载 CIP 的操作，``send(ListIdentity...)`` 与
  ``send(RegisterSession...)`` 覆盖另外两个封装层操作。实测每个调用在链路上就
  是一问一答：``connected=True`` 会先做一遍 ForwardOpen，那趟前置握手落进抓包
  窗口里就成了「一个窗口两个操作」，所以这里只走 UCMM。
* ``"codec"``（二级）—— 本仓 codec 造整帧 + 裸 TCP。三条走这条路：
  ``enip.list_services`` 与 ``enip.list_interfaces`` 在 pycomm3 的报文表里根本
  没有对应的类（它的 packets 只带 ListIdentity / Register / UnRegister /
  SendRRData / SendUnitData / Read / Write / MultiService / RMW），
  ``enip.unregister_session`` 则是 pycomm3 把 ``no_response`` 的那一帧留到**下
  一次** send 才发出去（实测：本次调用链路上 0 帧，下一个操作的窗口里多出一段
  UnregisterSession）—— 那会把这一问挂到别的操作上去。
* 三级 —— 服务端确实不该答的（就是 ``enip.unregister_session``：pycomm3 的
  ``UnRegisterSessionRequestPacket.no_response`` 为 ``True``），场景写
  ``expect_response: false``，抓到的窗口里只有请求。

异常从哪来：把参数顶到服务端对象字典之外，错误码由它自己算（实测口径写在各个
常量上）。属性换成字典里没有的 → 0x14，标签身份换成设备没有的这条 → 0x16，
类换成设备没有的 → 0x05，RegisterSession 的版本不是 1 → 封装状态 0x0069。没有
可顶参数的操作（三个封装层查询）**不假造异常**，服务端实际答成什么样就记什么
样 —— 与 :mod:`icsgen.live.endpoints.s7` 同一口径。

参数从哪来（这一处与 s7 不同，得说清）：外部栈的调用参数不由本端点重算，而是
**从本仓 codec 造出的那一帧里解出来**（服务码、路径段、请求数据）—— 让端点再
拼一份缺省值就是两处真相。也因此，异常触发表不能以「catalog 在 ``params`` 里
声明过」为前提：:meth:`icsgen.protocols.enip.adapter.EnipAdapter._param_values`
是把 ``op.params`` **盲并**进去的，任何键都能顶进请求字节。判断只看会不会改了
帧形 —— 属性段与标签身份只在布局本来就有这些字段时才顶（顶一个本来没有的属性
会凭空多出一个路径段，那就不再是这个操作了），类号与会话版本按布局的字段名
判定。

⚠️ 已知偏差（不改外部栈，登记在案，由 :meth:`EnipEndpoint.explain` 拆开讲）：

* pycomm3 自己编发送上下文（本仓按事务号编 8 字节，它按自己的规则编）、
  SendRRData 的接口句柄与超时、项布局（空地址项 + CIP 项）、以及逻辑段的宽度
  （小值走 8 位段，本仓对某些取值走 16 位段）。
* 设备不实现的服务在 legit 层拿到的就是 0x08 —— catalog 把 43 个 CIP 服务全国
  在「设备会答」这一侧，而任何一台真设备也都只实现其中一部分。
* ListIdentity 应答里的 socket 地址是服务端**真的**在监听的地址，不是
  ``0.0.0.0:0``。
* 本仓的合成响应把 Set_Attribute_Single 答成一个 ``value`` 字段、把
  Get_Attributes_All 答成空数据块，真设备正好相反（见
  :mod:`icsgen.protocols.enip.server` 末尾那两条）。
* ``enip.multiple_service_request`` 不进 live 场景：它的布局不带「服务个数」
  那个 UINT（:mod:`icsgen.protocols.enip.layouts` 的这份字节已被 golden 测试钉
  死），真解析器会判「Multiple Service Packet service missing Number of
  Services field」并标 Malformed —— 与「在服务端抓真流量」的验收口径相冲，所以
  它只留在 synthetic 层。
"""

from __future__ import annotations

import socket
import struct
from dataclasses import replace
from typing import Any, Mapping

from ...protocols.enip import cip, epath, framing
from ...protocols.enip import server as enip_server
from ...protocols.enip.layouts import get_layout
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
    slot_uses_codec,
)
from ..errors import LiveUnavailableError
from ..topology import Topology

#: 一级降级的会话槽位（pycomm3 客户端）
STACK_SLOT = ""
#: 二级降级的会话槽位（本仓 codec + 裸套接字）
CODEC_SLOT = "codec"

#: 裸套接字等应答的上限（秒）。真栈的应答是亚毫秒级的，等满这个数就是服务端
#: 对这一帧不回话，而不是链路慢
RESPONSE_TIMEOUT = 1.5
#: pycomm3 客户端自己的超时（秒），与上面同口径
DRIVER_TIMEOUT = 1.5

#: 只走二级降级的三个操作（缘故见模块开头）
CODEC_ONLY = frozenset(
    {
        "enip.list_services",
        "enip.list_interfaces",
        "enip.unregister_session",
    }
)
#: 走 pycomm3 现成报文类的两个封装层操作（其余封装层操作在本仓里就是 CIP 承载）
_ENCAP_PACKETS = frozenset({"enip.register_session", "enip.list_identity"})

# ---- 异常触发的四个取值，实测口径写在注释上 ----
#: 属性换成对象字典里没有的 → 0x14 Attribute not supported
OUT_OF_RANGE_ATTRIBUTE = 0x0F0F
#: 标签身份换成设备没有的这条 → 0x16 Object does not exist
UNKNOWN_TAG = 0xFFFFFFFF
#: 类换成设备没有的 → 0x05 Destination unknown（0xF0 不在本设备的三个类里）
UNKNOWN_CLASS = 0xF0
#: RegisterSession 的协议版本不是 1 → 封装状态 0x0069 Unsupported Protocol Revision
UNSUPPORTED_REVISION = 2


def _import_pycomm3() -> tuple[Any, Any, Any]:
    """惰性导入 pycomm3 的驱动与两个报文类；没装就给一句说得清的缺依赖。"""
    try:
        from pycomm3 import CIPDriver
        from pycomm3.packets import (
            ListIdentityRequestPacket,
            RegisterSessionRequestPacket,
        )
    except ImportError as exc:
        raise LiveUnavailableError(
            "EtherNet/IP 的 live 一级降级需要 pycomm3，请先安装：pip install 'icsgen[live]'"
        ) from exc
    return CIPDriver, ListIdentityRequestPacket, RegisterSessionRequestPacket


# -------------------------------------------------------------- 帧与参数


def _codec_frame(ctx: LiveContext, op: Operation) -> bytes:
    """本仓 codec 眼里的这一帧 —— 外部栈的调用参数都从它身上解。"""
    if ctx.adapter is None:
        raise LiveUnavailableError("EtherNet/IP 的 live 路径需要适配器造请求字节")
    return ctx.adapter.build(op, ctx.build).payload


def _cip_arguments(message: bytes) -> dict[str, Any]:
    """CIP 请求消息 → ``generic_message`` 的五个参数。"""
    request = cip.parse_request(message)
    segments: dict[str, int] = {}
    for segment in epath.parse_path(bytes(request["path"])):
        if segment.get("family") != "logical":
            continue
        segments.setdefault(str(segment["kind"]), int(segment["value"]))
    if "class" not in segments or "instance" not in segments:
        raise LiveUnavailableError(
            f"请求路径里解不出类与实例段（{bytes(request['path']).hex()}），"
            "pycomm3 表达不了这次操作"
        )
    return {
        "service": int(request["service"]),
        "class_code": segments["class"],
        "instance": segments["instance"],
        # 没有属性段就得传 b''：传 0 会凭空多出一个属性段，那就不再是这个操作
        "attribute": segments.get("attribute", b""),
        "request_data": bytes(request["data"]),
    }


def _cip_message(frame: bytes) -> bytes | None:
    """封装帧里承载的那段 CIP 消息；这一帧不承载就返回 ``None``。

    数据块本身解不开也返回 ``None`` 而不是抛：:func:`_frame_facts` 要把一整帧
    不成形的字节也只当「读不出 CIP」处理（它已经把数据块原文记在
    ``send_data_unparsed`` 里），而抛出去会让 :meth:`_CodecClient.exchange` 在
    服务端回了一帧怪东西时直接抹掉整个生成。
    """
    try:
        head = framing.parse_frame(frame)
        if int(head["command"]) not in (
            framing.COMMAND_SEND_RR_DATA,
            framing.COMMAND_SEND_UNIT_DATA,
        ):
            return None
        info = framing.parse_send_data(bytes(head["payload"]))
    except ValueError:
        return None
    for item in info["items"]:
        if int(item["type_id"]) in enip_server.CIP_ITEM_TYPES:
            return bytes(item["data"])
    return None


def _exception_trigger(op: Operation, ctx: LiveContext) -> tuple[Operation, dict[str, Any] | None]:
    """把异常变体的参数顶到服务端真会报错的取值上。

    返回（要构造的操作，改动说明）。判断只看「顶下去会不会改了帧形」，不看
    catalog 有没有在 ``params`` 里声明过这个参数 —— 见模块开头。
    """
    if op.variant is not Variant.EXCEPTION:
        return op, None
    params = effective_params(ctx, op)
    if "attribute_id" in params:
        push, reason = {"attribute_id": OUT_OF_RANGE_ATTRIBUTE}, (
            "属性换成设备对象字典里没有的 → CIP 通用状态 0x14（Attribute not supported）"
        )
    elif "tag_id" in params:
        push, reason = {"tag_id": UNKNOWN_TAG}, (
            "标签身份换成设备没有的这条 → CIP 通用状态 0x16（Object does not exist）"
        )
    elif _carries_cip(ctx, op):
        push, reason = {"class_id": UNKNOWN_CLASS}, (
            "类换成设备没有的 → CIP 通用状态 0x05（Destination unknown）"
        )
    elif _has_version_field(ctx, op):
        push, reason = {"version": UNSUPPORTED_REVISION}, (
            "会话协议版本顶成 2 → 封装状态 0x0069（Unsupported Protocol Revision）"
        )
    else:
        return op, {
            "params": {},
            "reason": "这个操作没有可顶出异常的参数，应答形态以服务端实际给出的为准",
        }
    moved = replace(op, params={**op.params, **push})
    return moved, {
        "params": {name: {"from": params.get(name), "to": value} for name, value in push.items()},
        "reason": f"{reason}，错误应答由服务端产生",
    }


def _carries_cip(ctx: LiveContext, op: Operation) -> bool:
    if ctx.adapter is None:
        return True
    return bool(get_layout(ctx.adapter.catalog.get(op.op).layout).carries_cip)


def _has_version_field(ctx: LiveContext, op: Operation) -> bool:
    """请求侧布局里有没有「协议版本」这个字段（只有 RegisterSession 有）。

    拿布局而不是 catalog 的 ``params`` 判定：RegisterSession 的版本在 catalog
    里根本没声明成参数，缺省值只在布局上。
    """
    if ctx.adapter is None:
        return False
    entry = ctx.adapter.catalog.get(op.op)
    names = {field.name for field in get_layout(entry.layout).layout.request}
    return "version" in names


# ---------------------------------------------------------------- 服务端


class EnipLiveServer(DeviceServer):
    """命名空间里的自研 ENIP / CIP 设备服务端。

    对象字典与标签表都用本仓的缺省（三个对象、一条标签），异常应答由它按这套
    模型自己算；``options`` 里可以带 ``product_name`` / ``vendor_id`` 之类，
    为的是让 ListIdentity 的身份项报得出真实监听地址之外的设备身份。
    """

    def __init__(self, config: DeviceConfig) -> None:
        options = config.options
        self.config = config
        self._server = enip_server.EnipDeviceServer(
            host=config.listen_ip,
            port=config.port,
            product_name=str(options.get("product_name", "icsgen")).encode("utf-8"),
            vendor_id=int(str(options.get("vendor_id", 0x0043)), 0),
            device_type=int(str(options.get("device_type", 0x000C)), 0),
        )

    def start(self) -> None:
        self._server.start()

    def stop(self) -> None:
        self._server.stop()

    def describe(self) -> dict[str, Any]:
        return {
            "backend": "icsgen 自研",
            "address": self._server.address,
            "services": sorted(enip_server.IMPLEMENTED_SERVICES),
        }


# ---------------------------------------------------------------- 客户端


class _StackClient:
    """一级：pycomm3 客户端。封装头、上下文、项布局与路径宽度都由它自己编。"""

    level = "stack"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self._driver: Any = None

    def connect(self) -> None:
        cip_driver, _, _ = _import_pycomm3()
        destination = f"{self.ctx.topology.dst_ip}:{self.ctx.spec.dport}"
        try:
            driver = cip_driver(destination, timeout=DRIVER_TIMEOUT)
            driver.open()
        except Exception as exc:  # noqa: BLE001 —— 外部栈的报错要换成 live 的说法
            raise LiveUnavailableError(
                f"pycomm3 连不上 {destination}（{type(exc).__name__}: {exc}）"
            ) from exc
        self._driver = driver

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        target, trigger = _exception_trigger(op, ctx)
        frame = _codec_frame(ctx, target)
        metadata: dict[str, Any] = {"live_level": self.level}
        if trigger:
            metadata["exception_trigger"] = trigger
        try:
            value = self._call(op, frame)
        except LiveUnavailableError:
            raise
        except Exception as exc:  # noqa: BLE001 —— 服务端报错也是真交互，别丢弃窗口
            return DriveResult(
                note=f"pycomm3 报 {type(exc).__name__}: {exc}",
                metadata={**metadata, "stack_error": f"{type(exc).__name__}: {exc}"},
            )
        metadata["stack_response"] = _value_shape(value)
        # request 给 None：外部栈编了什么不必声明，链路上那份才是事实源
        return DriveResult(note="", metadata=metadata)

    def _call(self, op: Operation, frame: bytes) -> Any:
        _, identity, registration = _import_pycomm3()
        if op.op == "enip.register_session":
            # 版本与选项直接从本仓那一帧的数据块里读：catalog 没把它们声明成
            # 参数，顶过的版本只在这份字节里看得见
            version, options = _register_values(frame)
            return self._driver.send(
                registration(struct.pack("<H", version), struct.pack("<H", options))
            )
        if op.op == "enip.list_identity":
            return self._driver.send(identity())
        message = _cip_message(frame)
        if message is None:
            raise LiveUnavailableError(
                f"操作 {op.op!r} 的请求帧里没有可承载的 CIP 消息，pycomm3 表达不了"
            )
        # UCMM 直发：connected=True 会先做一遍 ForwardOpen，前置握手会落进窗口
        return self._driver.generic_message(
            connected=False,
            route_path=False,
            **_cip_arguments(bytes(message)),
        )

    def close(self) -> None:
        driver = self._driver
        self._driver = None
        if driver is None:
            return
        try:
            driver.close()
        except Exception:  # noqa: BLE001 —— 收尾失败不该拖垮整个生成
            pass


class _CodecClient:
    """二级：本仓 codec 造整帧，经真 TCP 连接发出，服务端应答。

    一个实例一条连接，整个会话共用 —— 抓下来的 pcap 因此是一条完整的真会话：
    真握手、真 ACK、真临时端口。
    """

    level = "codec"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self._sock: socket.socket | None = None

    def connect(self) -> None:
        try:
            sock = socket.create_connection(
                (self.ctx.topology.dst_ip, self.ctx.spec.dport),
                timeout=RESPONSE_TIMEOUT,
                source_address=(self.ctx.topology.src_ip, 0),
            )
        except OSError as exc:
            raise LiveUnavailableError(
                f"连不上 {self.ctx.topology.dst_ip}:{self.ctx.spec.dport}：{exc}"
                "（服务端没在监听，或拓扑里的地址没配到网卡上）"
            ) from exc
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._sock = sock

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._sock is None:
            raise LiveUnavailableError("EtherNet/IP 会话还没建立，先 open()")
        target, trigger = _exception_trigger(op, ctx)
        frame = _codec_frame(ctx, target)
        metadata: dict[str, Any] = {"live_level": self.level}
        if trigger:
            metadata["exception_trigger"] = trigger
        self._sock.sendall(frame)
        if not op.expect_response:
            return DriveResult(request=frame, metadata=metadata)
        try:
            response = _recv_frame(self._sock)
        except (OSError, ValueError) as exc:
            # TimeoutError 是 OSError 的子类：等满 RESPONSE_TIMEOUT 就是服务端
            # 对这一帧不回话，而不是链路慢
            metadata["server_silent"] = True
            return DriveResult(
                request=frame,
                note=(
                    f"服务端在 {RESPONSE_TIMEOUT}s 内没给出可解析的应答："
                    f"{type(exc).__name__}: {exc}"
                ),
                metadata=metadata,
            )
        metadata.update(
            {f"response_{name}": value for name, value in _frame_facts(response).items()}
        )
        return DriveResult(request=frame, metadata=metadata)

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


def _register_values(frame: bytes) -> tuple[int, int]:
    """RegisterSession 请求数据块里的（协议版本, 选项）。

    本仓那一帧的数据块就是这两个 uint16；解不出或缺一段就回到布局的缺省
    （版本 1、选项 0）—— 端点只需把这一对原样交给 pycomm3 的报文类。
    """
    try:
        payload = bytes(framing.parse_frame(frame)["payload"])
    except ValueError:
        return 1, 0
    if len(payload) < 4:
        return 1, 0
    return struct.unpack("<HH", payload[:4])


def _value_shape(value: Any) -> str:
    """外部栈的返回值给个可读的形态。

    ``generic_message`` 返回 Tag（``.value`` / ``.error``），``send`` 返回响应
    包（``.command`` / ``.error``）—— 两种都要能看懂。服务端报错时 pycomm3 也
    是正常返回（把状态话写在 ``error`` 上），不抛异常。
    """
    parts: list[str] = [type(value).__name__]
    data = getattr(value, "value", None)
    if isinstance(data, bytes):
        parts.append(f"value={data.hex()}")
    elif data is not None:
        parts.append(f"value={data}")
    error = getattr(value, "error", None)
    if error:
        parts.append(f"error={error}")
    return " ".join(parts)[:200]


def _recv_frame(sock: socket.socket) -> bytes:
    """收满一整帧封装报文（按头里的 length 切），半包与粘包都吃得下。"""
    buffer = b""
    while True:
        chunk = sock.recv(65535)
        if not chunk:
            raise ValueError("连接被对端关闭，没有等到应答")
        buffer += chunk
        if len(buffer) < framing.HEADER_LEN:
            continue
        total = framing.HEADER_LEN + int.from_bytes(buffer[2:4], "little")
        if len(buffer) >= total:
            return buffer[:total]


# ---------------------------------------------------------------- 解释


#: 归到 CIP 消息层的字段；其余的算封装层与 SendData 头
_CIP_KEYS = (
    "service",
    "is_response",
    "path",
    "request_data",
    "general_status",
    "additional_status",
    "response_data",
    "cip_unparsed",
)


def _frame_facts(frame: bytes) -> dict[str, Any]:
    """一帧封装报文的客观事实：封装头 + SendData 头 + 若承载 CIP 则连消息一起。"""
    try:
        head = framing.parse_frame(frame)
    except ValueError:
        return {"unparsed": frame[:32].hex()}
    command = int(head["command"])
    facts: dict[str, Any] = {
        "command": command,
        "command_name": framing.COMMAND_NAMES.get(command, f"0x{command:04X}"),
        "status": int(head["status"]),
        "session": int(head["session"]),
        "context": bytes(head["context"]).hex(),
        "length": int(head["length"]),
    }
    if command in (framing.COMMAND_SEND_RR_DATA, framing.COMMAND_SEND_UNIT_DATA):
        # 接口句柄、超时与项布局都由发起侧的栈自己编，是偏差最常见的落点
        try:
            info = framing.parse_send_data(bytes(head["payload"]))
        except ValueError:
            facts["send_data_unparsed"] = bytes(head["payload"])[:32].hex()
        else:
            facts["interface"] = int(info["interface"])
            facts["timeout"] = int(info["timeout"])
            facts["item_types"] = [int(item["type_id"]) for item in info["items"]]
    message = _cip_message(frame)
    if message:
        facts.update(_cip_facts(message))
    return facts


def _cip_facts(message: bytes) -> dict[str, Any]:
    """CIP 消息的服务码、路径或通用状态；解不开只给原始字节。

    请求与响应共用服务码那一个字节（响应把它的高位置起来），其余字节毫无重叠：
    请求是「路径长度 + 路径 + 数据」，响应是「保留 + 通用状态 + 扩展状态字 + 数据」。
    所以必须先按响应标志分支，不能拿两套解析器去解同一份字节 —— 拿
    ``parse_reply`` 解一份请求，会把路径的第一个字节读成「通用状态」，凭空造出一
    个从没发生过的错误码。
    """
    service = message[0] & cip.CIP_SC_MASK
    if message[0] & cip.CIP_SC_RESPONSE_MASK:
        try:
            reply = cip.parse_reply(message)
        except ValueError:
            return {"cip_unparsed": message[:32].hex()}
        status = int(reply["general_status"])
        return {
            "service": service,
            "is_response": True,
            "general_status": status,
            "general_status_name": cip.general_status_name(status),
            "additional_status": bytes(reply["additional_status"]).hex(),
            "response_data": bytes(reply["data"]).hex(),
        }
    try:
        request = cip.parse_request(message)
    except ValueError:
        return {"cip_unparsed": message[:32].hex()}
    return {
        "service": service,
        "is_response": False,
        "path": bytes(request["path"]).hex(),
        "request_data": bytes(request["data"]).hex(),
    }


class EnipEndpoint:
    """EtherNet/IP + CIP 的 live 对端。"""

    protocol = "enip"
    transports = ("tcp",)

    def __init__(self) -> None:
        self._client: _StackClient | _CodecClient | None = None

    def supports(self, transport: str) -> bool:
        return transport == "tcp"

    def bpf(self, op: Operation | None, topo: Topology, spec: TransportSpec) -> str:
        return default_bpf(op, topo, spec)

    def session_slot(self, op: Operation, spec: TransportSpec) -> str:
        return CODEC_SLOT if op.op in CODEC_ONLY else STACK_SLOT

    def explain(self, kind: str, expected: bytes | None, observed: bytes | None) -> dict[str, Any]:
        """把封装帧的差异拆到封装层、项布局、还是 CIP 消息上。

        pycomm3 自己管发送上下文、接口句柄、超时与项布局，还按自己的规则选逻辑
        段的宽度：CIP 消息一致而这几处不一样，说明语义仍照着 catalog 走。反过来
        CIP 消息不一样才是真的语义偏差 —— 最常见的一种是服务端答了 0x08（这个服
        务本设备没实现），那个状态码是它按对象字典算的。
        """
        if expected is None:
            # 本仓造不出这一侧的字节（布局没写全的操作）：链路上那份仍是事实，
            # 但「没有预期」本身就得留话，否则 metadata 里看不出这一格是空的
            return {f"{kind}_deviation": "本仓没有这一侧的预期字节，只记录链路上实际抓到的"}
        if observed is None:
            return {}
        want, got = _frame_facts(expected), _frame_facts(observed)
        facts: dict[str, Any] = {
            f"{kind}_observed": dict(got),
            f"{kind}_encap_matches": _encap_equal(want, got),
            f"{kind}_cip_matches": all(want.get(name) == got.get(name) for name in _CIP_KEYS),
        }
        facts[f"{kind}_deviation"] = _deviation(want, got)
        return facts

    def open(self, ctx: LiveContext) -> None:
        client: _StackClient | _CodecClient
        if slot_uses_codec(ctx.slot, CODEC_SLOT):
            client = _CodecClient(ctx)
        else:
            # 槽位名带着 runner 加的轮次号（真栈槽的第二段叫 ``r2``），所以只认
            # codec 前缀，其余一律归真栈：比相等会把 r2 误选成 codec
            client = _StackClient(ctx)
        client.connect()
        self._client = client

    def drive(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._client is None:
            raise LiveUnavailableError("EtherNet/IP 的 live 会话还没建立，先 open()")
        if isinstance(self._client, _StackClient) and op.op in CODEC_ONLY:
            # 同一份端点被拿去驱动它表达不了的操作：宁可报错，也不悄悄换一套
            # 客户端机制把第二条 TCP 连接混进这个 pcap 里
            raise LiveUnavailableError(
                f"操作 {op.op!r} 不在 pycomm3 的映射表里，"
                f"但它所在的会话用的是 {STACK_SLOT!r} 槽位"
            )
        return self._client.exchange(op, ctx)

    def close(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            client.close()

    def make_server(self, config: DeviceConfig) -> DeviceServer:
        return EnipLiveServer(config)


def _encap_equal(want: Mapping[str, Any], got: Mapping[str, Any]) -> bool:
    return all(want.get(name) == got.get(name) for name in ("command", "status", "length"))


def _deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """一句话讲清预期与线上的区别在哪。"""
    if want.get("command") != got.get("command"):
        return (
            f"封装命令不同：预期 {want.get('command_name')}，"
            f"线上是 {got.get('command_name')}"
        )
    if want.get("status") != got.get("status"):
        return (
            f"封装状态不同：预期 0x{int(want.get('status', 0)):04X}，"
            f"线上 0x{int(got.get('status', 0)):04X}"
        )
    if want.get("service") is None:
        if want.get("length") != got.get("length"):
            return "封装层查询的应答由服务端给，本仓没有逐项的预期字节"
        return "封装头一致"
    if want.get("general_status") is not None or got.get("general_status") is not None:
        # 应答侧比的是通用状态：这个码由服务端按对象字典算，不是这里编的
        if want.get("general_status") != got.get("general_status"):
            return (
                f"CIP 通用状态不同：预期 {int(want.get('general_status', 0)):02X}"
                f"（{want.get('general_status_name')}），线上 "
                f"{int(got.get('general_status', 0)):02X}"
                f"（{got.get('general_status_name')}）"
            )
        if want.get("response_data") != got.get("response_data"):
            return (
                f"通用状态一致，应答数据块不同：预期 {want.get('response_data')}，"
                f"线上 {got.get('response_data')}（本仓的合成应答与真设备不完全对齐）"
            )
        return "CIP 应答一字不差"
    if want.get("path") != got.get("path"):
        return (
            f"路径段不同：预期 {want.get('path')}，线上 {got.get('path')}"
            "（pycomm3 按取值自己选 8 位段还是 16 位段）"
        )
    if want.get("request_data") != got.get("request_data"):
        return (
            f"请求数据块不同：预期 {want.get('request_data')}，"
            f"线上 {got.get('request_data')}"
        )
    if want.get("context") != got.get("context"):
        return "CIP 消息一字不差，只有发送上下文由 pycomm3 自己编"
    if want.get("length") != got.get("length"):
        return (
            "CIP 消息一字不差，只有封装头的长度/会话句柄与预期不同"
            f"（线上 length={got.get('length')} session=0x{int(got.get('session', 0)):08X}）"
        )
    return "封装层与 CIP 消息都一致"


register_endpoint("enip", EnipEndpoint)
