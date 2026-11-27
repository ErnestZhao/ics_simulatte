"""FINS 的 live 对端：自研 Omron PLC 服务端 + 本仓 codec 造请求的真套接字收发。

外部没有可用的纯 Python FINS 栈（计划第四节据此裁定自研），所以两端都落在
「自研对端复用本仓 codec」那一档：请求字节仍由
:class:`icsgen.protocols.fins.adapter.FinsAdapter` 编，经**真 TCP/UDP 套接字**
发进命名空间里的 :class:`icsgen.protocols.fins.server.FinsPlcServer`，PLC 按
自己的内存区表、程序表、文件目录与运行模式决定受不受理。TCP 与 UDP 共用一套
客户端机制（只有套不套包装层的差别），因此不需要会话槽位分流
（:meth:`FinsEndpoint.session_slot` 用契约的默认空串）。

异常从哪来：``exception`` 变体在这里被翻成「把参数顶到这台 CPU 真会拒的取值
上」，错误应答由设备按自己的表算（:data:`_TRIGGERS` 每一项上面那句就是实测口
径）：

* 内存区四件 → ``area`` 顶到 0xFF（``AREA_WORDS`` 里没有这个区）→ 0x1101；
  传送改顶 ``src_word`` → 0x1103（起始字落在不可访问地址上）；
* 参数区两件 → ``code`` 顶到 0xFFFF（``PARAM_CODES`` 里没有）→ 0x110C；
* 程序区三件与访问权 → ``program_number`` 顶到 9（``PROGRAM_NUMBERS`` 里只有
  0）→ 0x1106；
* 数据链路表读出 → ``unit`` 顶到 0xFFFF → 0x2401；连接数据读出 → ``unit`` 顶到
  127 → 0x0402；控制器数据读出 → ``sub_code`` 顶到 0xFF → 0x0402；循环时间读出
  → ``parameter`` 顶到 0xFF → 0x0401；信息读出 → ``message_select`` 顶到
  0xFFFF → 0x2004；错误日志读出 → ``start`` 顶到 65535 → 0x2004；
* 强制置位 → ``count`` 顶到 16（超过 :data:`MAX_FORCED_POINTS`）→ 0x1102；
* 运行 → ``mode`` 顶到 0（PROGRAM 不是运行的目标模式）→ 0x2203；时钟写入 →
  ``month`` 顶到 13 → 0x110C；错误清除 → ``fal_number`` 顶到 20（挂着清不掉的
  FAL）→ 0x260B；文件删除 → ``no_files`` 顶到 2（第二个同名文件已不在目录里）
  → 0x2006；
* 断链 → 请求里的 client 与 server 节点号写成同一个 → 0x00000024（包装层的
  错，不在消息层；回 0x24 那一条**不**释放链路 —— 请求说的是一笔不存在的
  对应关系，本连接的节点号还得留着）；建链 → 不顶参数，靠**状态**：连接表只有
  :data:`~icsgen.protocols.fins.server.MAX_CONNECTIONS` 格，由抓包窗口之前的一次
  真建链占住，再要就是 0x00000020；访问权获取 → 把消息头的源节点号换成别的
  节点，「被别的设备占着」这条才有对象可指。

⚠️ 三条只能靠设备状态机落地的（不是本仓能顶参数的地方）：

* ``stop exception``（0x2202）要的是「已经停了」，而 ``name_set exception``
  （0x2108）与 ``forced_reset_cancel exception``（0x2201）要的恰恰相反 —— 三条
  同在一个会话里，所以合法段末尾用一次 ``run`` 把 PLC 切到 **DEBUG**（0x01：既
  不是 RUN 也不是 PROGRAM，三条同时成立），而 ``name_set normal`` 与
  ``forced_reset_cancel normal`` 必须排在 ``stop normal`` 之后（那两件只在
  PROGRAM 模式下做得了）。
* ``tcp_connect exception``（包装层 0x00000020 = 连接表已满）靠
  :meth:`_FinsClient.reserve_link`：会话在抓包窗口之前先真开一条链接占住那一格
  （那些字节归会话前导），否则新会话自己来索取只会拿到 0。
* ``access_right_get exception``（0x3001）得有别的节点占着访问权 —— 所以合法段里
  ``access_right_get normal`` 必须在前（设备按节点号记，本会话占住了）。

⚠️ 已知偏差（登记在案，不改设备去凑，:meth:`FinsEndpoint.explain` 分层讲）：

1. **请求侧没有可顶参数的操作，异常变体照常受理** —— ``fins.status_read`` 与
   ``fins.clock_read`` 的布局 ``request=()``，合成预期给的是 0x0303 / 0x2303，
   设备这边既没有时钟要坏、也没有控制器错误要造，只能照实回正常应答。与
   :mod:`icsgen.live.endpoints.dnp3` 的「重启与确认没有可顶的参数」同一口径。
2. **``fins.clock_write`` 的异常变体只能拿到 0x110C** —— 顶 ``month`` 只能让这台
   CPU 判「参数不对」，而 catalog 声明的 0x2303 说的是「没有时钟」：本机的时钟
   是真的（normal 变体刚把时间写进去过），这一条凑不了。
3. **访问权应答里的节点号回的是请求的目的节点**（TCP 0xC8 / UDP 0x00），布局
   缺省写的是 0x0C —— 结束码一致，五个字节里差一个。
4. **boundary 层会被真 CPU 拒** —— 它属于 legit tier，而
   :func:`icsgen.protocols.variants._apply_boundary` 会把 ``area``/``code``/
   ``unit``/``program_number``/``message_select``/``fal_number``/``start``/
   ``count`` 顶到 catalog 上界，那些取值恰好就是「这台 CPU 没有的东西」。设备
   判越界，先例见 :mod:`icsgen.live.endpoints.enip` 与 dnp3 端点的同一条。
5. **被顶过的参数会原样回在应答里** —— 合成预期是按**没顶过**的原始操作造的
   （与 :mod:`icsgen.live.runner` 同一口径），而设备的错误应答把请求里的参数
   码、程序号、信息选择域、源节点号照抄了回来：结束码一致，差的正是被顶过那
   一两个字节。上面 :data:`_TRIGGERS` 的每一项说的就是这件事。
6. **写进去的东西读回来是写的那份** —— ``clock_read`` 排在 ``clock_write`` 之后
   那一次，设备回的是刚设的时间，而合成预期永远是布局缺省的出厂时间。内存区
   读出同理，所以合法段里所有 ``read_memory`` 都排在一切写之前。
"""

from __future__ import annotations

import socket
from dataclasses import replace
from typing import Any, Mapping

from ...protocols.fins import framing, server
from ...protocols.fins.adapter import TCP_CLIENT_NODE, TCP_SERVER_NODE
from ...protocols.fins.inspect import RESPONSE_CODES, SERVICE_NAMES, TCP_COMMANDS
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
from ..errors import LiveUnavailableError
from ..topology import Topology

#: 真套接字等应答的上限（秒）。同一对 veth 上的 RTT 是微秒量级，等满这个数就
#: 是这台 CPU 对这一帧不回话，而不是链路慢
RESPONSE_TIMEOUT = 1.5

# ---- 越界取值：都落在 catalog 声明的区间里，但不在设备的表上 ----
#: 这台 CPU 的内存区表（``server.AREA_WORDS``）里没有这个区 → 0x1101
UNKNOWN_AREA = 0xFF
#: 参数表（``server.PARAM_CODES``）里没有的参数码 → 0x110C
UNKNOWN_CODE = 0xFFFF
#: 登记在跑的程序只有 0，9 是「程序号不存在」→ 0x1106
UNKNOWN_PROGRAM = 9
#: 数据链路表里没有这个单元 → 0x2401
UNKNOWN_UNIT = 0xFFFF
#: 连接数据读出的 ``unit`` 只有 0 与 1；127 是 catalog 上界之外最近的一个取值
LINK_UNIT = 127
#: 控制器数据读出的子选择只有 0x00 / 0x01 → 0x0402
UNKNOWN_SUB_CODE = 0xFF
#: 循环时间的选择域只有 0..2 → 0x0401
UNKNOWN_PARAMETER = 0xFF
#: 信息表（``server.MESSAGES``）里没有的选择域 → 0x2004
UNKNOWN_MESSAGE = 0xFFFF
#: 错误日志只有出厂那一条记录，起点顶到最后 → 0x2004
UNKNOWN_LOG_START = 0xFFFF
#: 强制点数超过 ``server.MAX_FORCED_POINTS`` → 0x1102
OVERSIZED_FORCED = 16
#: PROGRAM 不是运行命令的目标模式 → 0x2203（与服务端用的是同一个模式编码）
MODE_PROGRAM = server.MODE_PROGRAM
#: 月份没有 13 月 → 0x110C
BAD_MONTH = 13
#: 20 号 FAL 挂着的硬件故障清不掉 → 0x260B
UNCLEARABLE_FAL = 20
#: 报两个同名文件：第二个已经不在目录里 → 0x2006
DUPLICATE_FILE = 2
#: 伪装成另一个节点索取访问权（本会话已经用 ``TCP_CLIENT_NODE`` 拿到了）
FOREIGN_NODE = 0x0A
#: 靠「会话开起来时就占住连接表」才能拿 0x00000020 的那个操作
_LINK_FULL_TRIGGER = "fins.tcp_connect"

#: ``操作名 → (顶哪几个参数, 缘故)``。没列进来的操作**不假造异常**：要么靠设备
#: 状态（运行模式、连接表、访问权），要么请求侧根本没有可顶的参数。
_TRIGGERS: dict[str, tuple[dict[str, int], str]] = {
    "fins.read_memory": ({"area": UNKNOWN_AREA}, "区域码顶到这台 CPU 没有的区"),
    "fins.write_memory": ({"area": UNKNOWN_AREA}, "区域码顶到这台 CPU 没有的区"),
    "fins.fill_memory": ({"area": UNKNOWN_AREA}, "区域码顶到这台 CPU 没有的区"),
    "fins.memory_transfer": (
        {"src_word": UNKNOWN_LOG_START},
        "源起始字顶到区容量之外",
    ),
    "fins.forced_set": ({"count": OVERSIZED_FORCED}, "一次报的点数超过强制表容量"),
    "fins.param_read": ({"code": UNKNOWN_CODE}, "参数码顶到参数表之外"),
    "fins.param_write": ({"code": UNKNOWN_CODE}, "参数码顶到参数表之外"),
    "fins.data_link_table_read": ({"unit": UNKNOWN_UNIT}, "单元号顶到数据链路表之外"),
    "fins.program_read": ({"program_number": UNKNOWN_PROGRAM}, "程序号顶到没登记的一个"),
    "fins.program_write": ({"program_number": UNKNOWN_PROGRAM}, "程序号顶到没登记的一个"),
    "fins.program_clear": ({"program_number": UNKNOWN_PROGRAM}, "程序号顶到没登记的一个"),
    "fins.run": ({"mode": MODE_PROGRAM}, "运行目标模式顶成 PROGRAM"),
    "fins.controller_data_read": ({"sub_code": UNKNOWN_SUB_CODE}, "子选择顶到未定义的一个"),
    "fins.connection_data_read": ({"unit": LINK_UNIT}, "单元号顶到链路表之外"),
    "fins.cycle_time_read": ({"parameter": UNKNOWN_PARAMETER}, "时间参数的选择顶到未定义"),
    "fins.message_read": ({"message_select": UNKNOWN_MESSAGE}, "信息选择域顶到信息表之外"),
    "fins.clock_write": ({"month": BAD_MONTH}, "月份顶到 13 月"),
    "fins.error_clear": ({"fal_number": UNCLEARABLE_FAL}, "FAL 编号顶到挂着清不掉的那条"),
    "fins.error_log_read": ({"start": UNKNOWN_LOG_START}, "日志起点顶到已存记录之外"),
    "fins.file_delete": ({"no_files": DUPLICATE_FILE}, "报两个同名文件，第二个已不在目录里"),
    "fins.access_right_get": ({}, "访问权按节点号记：本会话已持有，得换源节点号索取"),
}

#: 不走「顶参数」而走「改帧里那个设备据以判断的真实字段」的操作。
#: 值是要用的 :func:`_trigger_frame` 分支名。
_SHAPES: dict[str, str] = {
    "fins.access_right_get": "foreign-node",
    "fins.tcp_release": "same-node",
}


# -------------------------------------------------------------- 参数与触发


def _exception_trigger(op: Operation, ctx: LiveContext) -> tuple[Operation, dict[str, Any] | None]:
    """把异常变体的参数顶到这台 CPU 真会拒绝的取值上。

    返回（要构造的操作，改动说明）。说明里的 ``from`` 取自
    :func:`effective_params`（catalog 缺省值 + 场景参数），这样「原始取值」才是
    构造那一帧真正用到的值，而不是场景没写时的一片空白。
    """
    if op.variant is not Variant.EXCEPTION:
        return op, None
    params = effective_params(ctx, op)
    shape = _SHAPES.get(op.op)
    hit = _TRIGGERS.get(op.op)
    moved = dict(hit[0]) if hit else {}
    op = replace(op, params={**op.params, **moved}) if moved else op
    if hit is None and shape is None:
        return op, {
            "params": {},
            "reason": (
                "这个操作的请求侧没有可顶的参数（状态类操作的异常形态由设备的运行"
                "模式与连接表决定），应答形态以设备实际给出的为准"
            ),
        }
    trigger: dict[str, Any] = {
        "params": {
            name: {"from": params.get(name), "to": value} for name, value in moved.items()
        },
        "reason": (hit[1] if hit else "请求侧的参数不动") + " → 错误应答由设备产生",
    }
    if shape is not None:
        trigger["frame"] = shape
    return op, trigger


def _codec_frame(ctx: LiveContext, op: Operation) -> bytes:
    """本仓 codec 造出的那一帧请求（异常变体顶过的参数已并进字节）。"""
    if ctx.adapter is None:
        raise LiveUnavailableError("FINS 的 live 路径需要适配器造请求字节")
    return ctx.adapter.build(op, ctx.build).payload


def _trigger_frame(ctx: LiveContext, op: Operation, shape: str | None) -> bytes:
    """按触发方式造请求帧：顶参数 / 改节点号 / 直接拼包装层。"""
    if shape == "same-node":
        # 断链请求里 client 与 server 写成同一个节点号：设备据此回 0x00000024
        return framing.build_tcp_control(
            framing.TCP_CONNECTION_CONFIRM,
            client=TCP_SERVER_NODE,
            server=TCP_SERVER_NODE,
        )
    frame = _codec_frame(ctx, op)
    if shape == "foreign-node":
        return _spoof_source_node(frame)
    return frame


def _spoof_source_node(payload: bytes, node: int = FOREIGN_NODE) -> bytes:
    """把消息头的源节点号（SA1，偏移 7）换成另一个节点。

    访问权是设备按节点号记的：本会话已经拿在手里，要让 0x3001「访问权被别的
    设备占着」真出现，索取方就得是另一个节点。只动这一个字节，帧长与其余字段
    都不变，包装层的长度字段照旧对得上。
    """
    info = framing.parse_frame(payload)
    offset = int(info["message_offset"]) + 7
    return payload[:offset] + bytes([node]) + payload[offset + 1 :]


# ---------------------------------------------------------------- 服务端


class FinsLiveServer(DeviceServer):
    """命名空间里的自研 Omron PLC。

    监听载体取场景声明的那一种（一次生成不会两种载体混用），端口取
    ``spec.dport``（FINS 的 Well-Known Port Number 9600）。
    """

    def __init__(self, config: DeviceConfig) -> None:
        self.config = config
        transports = (config.transport,) if config.transport in ("tcp", "udp") else ("tcp", "udp")
        self._server = server.FinsPlcServer(
            host=config.listen_ip or "0.0.0.0",
            port=config.port or server.DEFAULT_PORT,
            transports=transports,
        )

    def start(self) -> None:
        self._server.start()

    def stop(self) -> None:
        self._server.stop()

    def describe(self) -> dict[str, Any]:
        return self._server.describe()


# ---------------------------------------------------------------- 客户端


class _FinsClient:
    """主站侧：本仓 codec 造整帧，经真套接字发出，等设备回话。

    一个实例一条会话：TCP 上一条连接用到整个会话（抓下来的 pcap 因此是一条
    完整真会话：真握手、真 ACK、真临时端口），UDP 上是一个绑好源地址的
    ``connect`` 数据报套接字 —— 只有服务端这一对端能进窗口，噪声不会混进来。
    """

    level = "codec"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self.kind = "udp" if ctx.spec.kind == "udp" else "tcp"
        self._sock: socket.socket | None = None

    def connect(self) -> None:
        target = (self.ctx.topology.dst_ip, self.ctx.spec.dport)
        family = socket.SOCK_STREAM if self.kind == "tcp" else socket.SOCK_DGRAM
        sock = socket.socket(socket.AF_INET, family)
        try:
            sock.settimeout(RESPONSE_TIMEOUT)
            sock.bind((self.ctx.topology.src_ip, 0))
            sock.connect(target)
            if self.kind == "tcp":
                # 一问一答的小帧不能被 Nagle 攒着：合并会让窗口配对把两次交互读成一次
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError as exc:
            sock.close()
            raise LiveUnavailableError(
                f"连不上 {target[0]}:{target[1]}：{exc}"
                "（PLC 没在监听，或拓扑里的地址没配到网卡上）"
            ) from exc
        self._sock = sock

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._sock is None:
            raise LiveUnavailableError("FINS 会话还没建立，先 open()")
        target, trigger = _exception_trigger(op, ctx)
        shape = str(trigger.get("frame") or "") if trigger else ""
        frame = _trigger_frame(ctx, target, shape or None)
        metadata: dict[str, Any] = {"live_level": self.level, "transport": self.kind}
        if trigger:
            metadata["exception_trigger"] = trigger
        try:
            if self.kind == "tcp":
                self._sock.sendall(frame)
            else:
                self._sock.send(frame)
        except OSError as exc:
            raise LiveUnavailableError(f"请求发不出去：{exc}") from exc
        if not op.expect_response:
            return DriveResult(request=frame, metadata=metadata)
        try:
            response = self._recv()
        except (OSError, ValueError) as exc:
            # TimeoutError 是 OSError 的子类：等满 RESPONSE_TIMEOUT 就是设备对
            # 这一帧不回话，而不是链路慢
            metadata["server_silent"] = True
            return DriveResult(
                request=frame,
                note=(
                    f"设备在 {RESPONSE_TIMEOUT}s 内没给出可解析的应答："
                    f"{type(exc).__name__}: {exc}"
                ),
                metadata=metadata,
            )
        facts = {f"response_{name}": value for name, value in _frame_facts(response).items()}
        metadata.update(facts)
        return DriveResult(request=frame, metadata=metadata)

    def reserve_link(self) -> None:
        """窗口之前先把连接表那一格占住（只给 ``tcp_connect`` 的异常变体用）。

        0x00000020 说的是「PLC 的 FINS/TCP 连接表已满」，而这台 CPU 只有
        :data:`~icsgen.protocols.fins.server.MAX_CONNECTIONS` 格：一个新建的会话
        自己不开一条真链接，那一帧就只会拿到 0。与 :mod:`icsgen.live.endpoints.dnp3`
        里「首个非请求应答要在窗口之前先制造一次」同一口径 —— 这是真帧真状态，
        只是那些字节归会话前导而不是本操作的 request。
        """
        if self._sock is None:
            raise LiveUnavailableError("FINS 会话还没建立，先 connect()")
        frame = framing.build_tcp_control(framing.TCP_NODE_ADDRESS_SEND, client=0)
        self._sock.sendall(frame)
        self._recv()

    def _recv(self) -> bytes:
        if self._sock is None:
            raise LiveUnavailableError("FINS 会话还没建立，先 open()")
        if self.kind == "udp":
            # 一个数据报就是一条裸消息，UDP 报文边界本身就是长度字段
            data, _peer = self._sock.recvfrom(65535)
            return data
        buffer = bytearray()
        while True:
            chunk = self._sock.recv(65535)
            if not chunk:
                raise ValueError("连接被对端关闭，没有等到应答")
            buffer += chunk
            frames = framing.take_frames(buffer)
            if frames:
                return frames[0]

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


# ---------------------------------------------------------------- 解释


#: 判「是不是同一问一答」用的字段：包装层四件 + 消息层地址域
_HEAD_KEYS = (
    "wrapped",
    "tcp_command",
    "tcp_error",
    "tcp_length",
    "client",
    "server",
    "icf",
    "gct",
    "dna",
    "da1",
    "da2",
    "sna",
    "sa1",
    "sa2",
    "sid",
)

#: 只有 TCP 包装层才有的字段；UDP 裸消息比这些恒为 None
_WRAPPED_KEYS = (
    "wrapped",
    "tcp_command",
    "tcp_error",
    "tcp_length",
    "client",
    "server",
)


def _frame_facts(frame: bytes) -> dict[str, Any]:
    """一帧的客观事实：包装层命令与错误、消息层地址域、服务码、结束码。

    不成形的字节不抛：记一条 ``unparsed`` 就返回。畸形帧是数据集的一部分，解释
    器不能因为读到一帧怪东西就把整次生成抹掉。
    """
    try:
        info = framing.parse_frame(frame)
    except ValueError:
        return {"unparsed": frame[:32].hex()}
    facts: dict[str, Any] = {key: info.get(key) for key in _HEAD_KEYS}
    command = info.get("tcp_command")
    if command is not None:
        facts["tcp_command_name"] = TCP_COMMANDS.get(int(command), f"0x{int(command):08X}")
    service = info.get("command")
    if service is None:
        return facts
    number = int(service)
    body = bytes(info["data"])
    facts["service"] = number
    facts["service_name"] = SERVICE_NAMES.get(number, f"0x{number:04X}")
    facts["is_response"] = bool(info["is_response"])
    facts["body_length"] = len(body)
    if len(body) >= 2:
        code = int.from_bytes(body[:2], "big")
        facts["end_code"] = code
        facts["end_name"] = RESPONSE_CODES.get(code, f"0x{code:04X}")
    return facts


def _head_equal(want: Mapping[str, Any], got: Mapping[str, Any]) -> bool:
    """判「是不是同一问一答」：只比两侧都有的那一层字段。

    UDP 载体没有包装层，拿一堆 ``None`` 相比恒真，所以退到只比消息层地址域。
    """
    keys = _HEAD_KEYS if want.get("wrapped") else tuple(
        name for name in _HEAD_KEYS if name not in _WRAPPED_KEYS
    )
    return all(want.get(name) == got.get(name) for name in keys)


def _deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """一句话讲清预期与线上的区别在哪一层。"""
    if "unparsed" in want or "unparsed" in got:
        return "有一侧不是本仓认得的 FINS 帧，只能整帧比"
    if want.get("tcp_command") != got.get("tcp_command"):
        return (
            f"包装层命令不同：预期 {want.get('tcp_command_name')}"
            f"，线上 {got.get('tcp_command_name')}"
        )
    if want.get("tcp_error") != got.get("tcp_error"):
        return (
            f"包装层错误码不同：预期 0x{int(want.get('tcp_error') or 0):08X}"
            f"，线上 0x{int(got.get('tcp_error') or 0):08X}"
            "（连接表被占满、节点号冲突这类问题就记在这里）"
        )
    if want.get("service") != got.get("service"):
        return f"服务码不同：预期 {want.get('service_name')}，线上 {got.get('service_name')}"
    if want.get("client") != got.get("client") or want.get("server") != got.get("server"):
        # 包装层尾部的两个节点号：设备回的是它连接表上记着的那一对，而合成
        # 预期只会按布局缺省铺 —— 断链异常那一帧（client == server）就差在这里
        return (
            "包装层的节点号回显不同：预期 "
            f"client={want.get('client')} server={want.get('server')}，"
            f"线上 client={got.get('client')} server={got.get('server')}"
            "（这一对是连接表上的事实，链路上那一份为准）"
        )
    if not _head_equal(want, got):
        return (
            "消息层的地址域不同：预期 "
            f"{ {key: want.get(key) for key in ('icf', 'da1', 'sa1', 'sid')} }，"
            f"线上 { {key: got.get(key) for key in ('icf', 'da1', 'sa1', 'sid')} }"
            "（应答的地址域是请求的镜像，链路上那一份才是事实）"
        )
    if want.get("end_code") != got.get("end_code"):
        return _end_deviation(want, got)
    if want.get("body_length") != got.get("body_length"):
        return (
            f"结束码一致而命令数据长度不同：预期 {want.get('body_length')} 字节，"
            f"线上 {got.get('body_length')} 字节"
            "（读出数据的长度由设备按请求的计数器铺）"
        )
    return (
        f"结束码与长度一致而内容不同：这台 CPU 回的是自己表上的取值，"
        f"或者把请求里的字段原样抄进了应答（{want.get('service_name')}，"
        f"{got.get('body_length')} 字节命令数据）"
    )


def _end_deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """结束码的偏差：合成预期与本仓设备的判定分岔说清楚。"""
    want_code = int(want.get("end_code") or 0)
    got_code = int(got.get("end_code") or 0)
    text = (
        f"结束码不同：预期 0x{want_code:04X}（{want.get('end_name')}），"
        f"线上 0x{got_code:04X}（{got.get('end_name')}）"
    )
    if got_code == 0:
        return text + " —— 这台 CPU 受理了：请求侧没有能让它拒绝的取值"
    return text + " —— 同一件事设备有自己的判定表，以链路上的那份为准"


class FinsEndpoint:
    """FINS 的 live 对端。"""

    protocol = "fins"
    transports = ("tcp", "udp")

    def __init__(self) -> None:
        self._client: _FinsClient | None = None

    def supports(self, transport: str) -> bool:
        return transport in ("tcp", "udp")

    def bpf(self, op: Operation | None, topo: Topology, spec: TransportSpec) -> str:
        return default_bpf(op, topo, spec)

    def open(self, ctx: LiveContext) -> None:
        client = _FinsClient(ctx)
        client.connect()
        # 建链失败要的是「表已满」，而这个会话自己就是那个填满表的客户端 —— 只能
        # 在抓包窗口之前先真开一条链接（那些字节归会话前导）
        first = ctx.first_op
        if (
            client.kind == "tcp"
            and first is not None
            and first.op == _LINK_FULL_TRIGGER
            and first.variant is Variant.EXCEPTION
        ):
            client.reserve_link()
        self._client = client

    def drive(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._client is None:
            raise LiveUnavailableError("FINS 的 live 会话还没建立，先 open()")
        return self._client.exchange(op, ctx)

    def close(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            client.close()

    def make_server(self, config: DeviceConfig) -> DeviceServer:
        return FinsLiveServer(config)

    def explain(self, kind: str, expected: bytes | None, observed: bytes | None) -> dict[str, Any]:
        """把「本仓预期与线上抓到的不一样」落到 FINS 的层上。

        差异可能出在四处：包装层（命令号与错误码）、消息层地址域（ICF、地址
        镜像、SID）、服务码、结束码与其后的命令数据。前三处不一样说明连「这是
        同一问一答」都谈不上；只有结束码与数据不同，语义仍是设备按自己的表给的
        —— 最常见的一种是 boundary 层把参数顶到了这台 CPU 的表之外。
        """
        if expected is None:
            # 本仓造不出这一侧的字节：链路上那份仍是事实，但「没有预期」本身
            # 就得留话
            return {f"{kind}_deviation": "本仓没有这一侧的预期字节，只记录链路上实际抓到的"}
        if observed is None:
            return {}
        want, got = _frame_facts(expected), _frame_facts(observed)
        facts: dict[str, Any] = {
            f"{kind}_observed": dict(got),
            f"{kind}_head_matches": _head_equal(want, got),
            f"{kind}_service_matches": want.get("service") == got.get("service"),
        }
        facts[f"{kind}_deviation"] = _deviation(want, got)
        return facts


register_endpoint("fins", FinsEndpoint)
