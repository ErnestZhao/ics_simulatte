"""自研 HART-IP 现场设备（网关后面那台变送器）：真 TCP 5094 + 真 UDP 5094 双监听。

外部没有可用的纯 Python HART-IP 栈（计划第四节裁定自研），所以两端都落在「自研
对端复用本仓 codec」那一档：字节仍由 :mod:`.framing` + :mod:`.layouts` +
:mod:`icsgen.codec` 拼，**但这一帧到底受不受理、回哪个响应码，由这台设备的状态
说了算** —— 会话开没开、占会话的是主站还是副主站、组态改写后在不在重构、命令数
据里点的变量号本设备有没有，都是状态判断，不是查
:data:`icsgen.protocols.hartip.adapter.EXCEPTION_CODES` 的表。

会话与状态
==========

HART-IP 没有 FINS/TCP 那种包装层，一个 TCP 段就是一条报文，但逻辑上仍要先建会
话：**Session Initiate → 若干 Pass Through → Keep Alive → Session Close**。这段
状态挂在**每条连接**上（TCP）/ **每个源地址**上（UDP）—— 真网关就是按主机地址
管会话的，所以新连接必然从出厂组态重新开始，前一条连接改写的东西不会漏过来。

受理判定（每一条都给出线上形态）
================================

* 会话没开就做透明段转发 / 保活 / 关会话 → 整条应答降级成 **Error 报文**
  （message_type 3，体 1 字节 ``error_code = 0`` = Session closed）。这是
  HART-IP 表达「这个会话请求做不了」的唯一通道；
* 会话已经被一个主站占着，再来一次 Session Initiate → Error 报文
  ``error_code = 1``（Primary session unavailable）—— 副主站本来就不能挤掉主站；
* 写类命令（6 / 7 / 19）落在**副主站会话**里（Session Initiate 的
  ``host_type = 0``）→ 响应码 14（需要访问密码）；
* 命令 6 / 7 的模式码不在本设备的表上（只实装 0..4，5..7 保留）→ 响应码 3；
* 命令 9 请求里点的变量号超出本设备的设备变量数 → 响应码 2（选中的变量非法）；
* 命令 6 一旦受理，本设备进入**重构状态**（``busy``），直到下一次 Session
  Initiate 才清 —— 重构期间：读主变量回 10（数值还没重新采样，Stale values）、
  读信息文本 / 长 Tag 这两条记录类命令回 16（记录区不可访问）、其余读值命令回
  1（设备忙）。这三档正是 HART 规范里「设备不在服务状态」的三种线上形态。

校验和与命令形状
================

⚠️ **校验和不符的帧不进命令层**：本设备按 :func:`framing.checksum` 现算一遍，
对不上就当噪声丢掉（真机如此）。tshark **不**校验这一位（实测坏校验和零告
警），所以这一判据只有本仓的实现能给。

应答的透明段一律**照抄请求**的前导个数、地址、地址类型、扩展字节与物理层 ——
命令数据回的是设备自己表上的取值，透明段的骨架却属于这一问一答本身。写类命令
的应答还回显请求里的参数（命令 6 的两个字节、命令 19 的三个字节），这与
:meth:`icsgen.protocols.hartip.adapter.HartipAdapter.build_response` 的 echo 规则
同源，所以正常受理的那些能逐字节对上合成预期。

突发模式
========

模式码 3 = Burst：命令 7 把它写进去之后，设备紧接着**主动推一帧 Publish**（
message_type 2、帧类型 BACK、命令 3）—— 这一帧没有对应的请求，在抓包窗口里只能
记成 ``other``，所以 :mod:`icsgen.live.endpoints.hartip` 把「让设备进入突发模式」
的那一问一答作为操作载荷，推流本身记在 metadata 上。
"""

from __future__ import annotations

import contextlib
import socket
import threading
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Mapping, Sequence

from ...codec.decoder import DecodeError, decode
from ...codec.encoder import CodecError, encode
from ...codec.fields import Layout
from . import framing
from .adapter import load_hartip_adapter
from .layouts import get_layout

#: 默认监听端口（HART-IP 的 Well-Known Port Number）
DEFAULT_PORT = 5094

#: 会话状态：透明段命令必须先有会话（真帧里第一个报文就是 Session Initiate）
STAGE_CLOSED = "closed"
STAGE_OPEN = "open"

# ---- HART 响应码 -------------------------------------------------------
#: ``hart_ip.pt.response_code`` 是裸 uint8（Wireshark 4.4 不带这张值表），
#: 下面每一句注释就是 HART 规范里那条响应码的说法，与
#: :data:`icsgen.protocols.hartip.adapter.EXCEPTION_CODES` 的注释同口径
RC_OK = 0x00
RC_BUSY = 0x01  # 设备忙 / 硬件故障：重构期间的读值命令
RC_BAD_VARIABLE = 0x02  # 选中的变量号非法
RC_OUT_OF_RANGE = 0x03  # 参数越界：模式码不在本设备的表上
RC_STALE = 0x0A  # 数值已过期：重构期间主变量还没重新采样
RC_ACCESS = 0x0E  # 需要访问密码：副主站想改组态
RC_NO_RECORD = 0x10  # 没有这个块 / 记录：重构期间记录区不可访问

#: 环路电流 / 突发模式码（命令 6 与命令 7 的那个字节）
MODE_BURST = 3
#: 本设备实装的模式码。5..7 在这台变送器上是保留值 —— 场景把它们当边界顶，
#: 于是 boundary 层真会被设备拒（登记为已知偏差，不是这里的缺陷）
VALID_MODES: frozenset[int] = frozenset({0, 1, 2, 3, 4})

#: 需要写权限的命令（副主站会话里做不了）
WRITE_COMMANDS: frozenset[int] = frozenset({6, 7, 19})
#: 只有「记录区」读得出内容的命令：重构期间记录区不可访问 → 16
RECORD_COMMANDS: frozenset[int] = frozenset({12, 20})
#: 读主变量：重构期间数值未重新采样 → 10
PRIMARY_COMMANDS: frozenset[int] = frozenset({1})
#: 受理后让配置改变计数器加一的命令
CONFIG_COMMANDS: frozenset[int] = frozenset({6, 19})
#: 受理之后设备进入重构状态的命令（写轮询地址要重新组态输出级）
RECONFIGURE_COMMANDS: frozenset[int] = frozenset({6})

#: 本设备的设备变量数：命令 9 请求里点的变量号必须小于这个数
DEVICE_VARIABLES = 4
#: 不活动超时的设备侧取值（毫秒）：真帧应答里那个数，也是布局的应答侧缺省
DEVICE_INACTIVITY_TIMER = 60000
#: 出厂组态里的轮询地址（0 = 未分配，与布局的应答侧缺省同值）
DEFAULT_POLL_ADDRESS = 0x00
#: 突发帧的地址字节：真机的突发帧按轮询地址 0x01 广播（覆盖抓包那台设备），
#: 而组态里的 0 是「未分配」，不能直接当地址用
BURST_ADDRESS = 0x01
#: 突发发布里带的命令号：HART 的 burst 固定发布命令 3（四个动态变量）
BURST_COMMAND = 3

#: 会话层与错误层在 catalog 里的布局名（这些不是命令号，别混进命令表）
_NON_COMMAND_LAYOUTS = frozenset({"session_initiate", "empty", "error_body"})


def command_table() -> dict[int, str]:
    """HART 命令号 → 布局名（从 catalog 取，避免两处真相）。

    ⚠️ ``func_code`` 在 HART-IP 的 catalog 里承载两种编号：透明段操作是命令号，
    会话层与错误操作是 message_id。后者必须跳过 —— 否则 Session Initiate 的 0
    会被当成「命令 0 读设备类型」。
    """
    table: dict[int, str] = {}
    for entry in load_hartip_adapter().catalog.operations.values():
        if entry.layout in _NON_COMMAND_LAYOUTS or entry.func_code is None:
            continue
        table[int(entry.func_code)] = entry.layout
    return table


@dataclass
class DeviceState:
    """这台设备的状态：会话、组态寄存器、服务状态。

    寄存器都是标量，所以 :meth:`clone` 用 :func:`dataclasses.replace` 就够 —— 新
    连接与新的 UDP 源地址各拿一份出厂状态，彼此看不见对方的改写。
    """

    #: 会话阶段
    stage: str = STAGE_CLOSED
    #: 占住会话的主站类型（0 = Secondary、1 = Primary）
    host_type: int = framing.HOST_PRIMARY
    #: 设备自己的不活动超时（应答里回的就是它，不看请求顶到多少）
    timer: int = DEVICE_INACTIVITY_TIMER
    #: 重构状态：命令 6 受理后为真，下一次建会话清掉
    busy: bool = False
    #: 突发模式已开启（模式码 3）
    burst: bool = False
    poll_address: int = DEFAULT_POLL_ADDRESS
    loop_current_mode: int = 0x04
    final_assembly_number: bytes = b"001"
    #: 配置改变计数：每改一次组态加一（场景里那条注释说的就是这件事）
    change_counter: int = 0x0002
    #: 本设备有的设备变量数（命令 9 的选择域按它判非法）
    variables: int = DEVICE_VARIABLES

    def clone(self) -> "DeviceState":
        """出厂组态的一份副本（每条连接 / 每个源地址各一份）。"""
        return replace(self)

    def open_session(self, host_type: int) -> None:
        """建会话：主站类型记下来，重构状态随之结束。"""
        self.stage = STAGE_OPEN
        self.host_type = host_type
        self.busy = False
        self.burst = False

    def close_session(self) -> None:
        """关会话：突发与重构一起结束（设备回到了一个没人说话的待机态）。"""
        self.stage = STAGE_CLOSED
        self.busy = False
        self.burst = False

    def registers(self) -> dict[str, Any]:
        """应答里要按设备取值覆盖的那些字段。"""
        return {
            "poll_address": self.poll_address,
            "loop_current_mode": self.loop_current_mode,
            "final_assembly_number": self.final_assembly_number,
            "configuration_change_counter": self.change_counter,
        }


@dataclass(frozen=True)
class Decision:
    """一次受理判定：响应码 + 要不要接着推一帧突发发布。

    ``values`` 留给判定点名要盖掉的应答字段（与
    :mod:`icsgen.protocols.fins.server` 的 ``Decision.values`` 同形）：这台设备的
    判定目前不需要盖字段，但形状得留着 —— 响应码之外的差异（比如只回一部分
    字节）以后要靠它落地。
    """

    response_code: int = RC_OK
    values: dict[str, Any] = field(default_factory=dict)
    publish: bool = False


OK = Decision()


def _refuse(code: int, **values: Any) -> Decision:
    return Decision(code, dict(values))


# -------------------------------------------------------------- 受理判定

_Handler = Callable[[dict[str, Any], DeviceState], Decision]


def _permission(state: DeviceState) -> Decision | None:
    """写权限：副主站会话里任何组态改写都要访问密码。"""
    if state.host_type != framing.HOST_PRIMARY:
        return _refuse(RC_ACCESS)
    return None


def _mode_of(req: dict[str, Any], state: DeviceState) -> int:
    """请求里的环路电流模式码；请求没带这一字节就用设备当前的。"""
    value = req.get("loop_current_mode")
    return state.loop_current_mode if value is None else int(value)


def _h_write_poll_address(req: dict[str, Any], state: DeviceState) -> Decision:
    mode = _mode_of(req, state)
    held = _permission(state)
    if held is not None:
        return held
    if mode not in VALID_MODES:
        return _refuse(RC_OUT_OF_RANGE)
    state.poll_address = int(req.get("poll_address", state.poll_address)) & 0xFF
    state.loop_current_mode = mode
    state.burst = mode == MODE_BURST
    state.busy = True
    state.change_counter = (state.change_counter + 1) & 0xFFFF
    return OK


def _h_set_burst_mode(req: dict[str, Any], state: DeviceState) -> Decision:
    """命令 7：只改模式码（轮询地址是命令 6 的事），模式 3 开启突发发布。"""
    mode = _mode_of(req, state)
    held = _permission(state)
    if held is not None:
        return held
    if mode not in VALID_MODES:
        return _refuse(RC_OUT_OF_RANGE)
    state.loop_current_mode = mode
    state.burst = mode == MODE_BURST
    return Decision(RC_OK, publish=state.burst)


def _h_write_final_assembly(req: dict[str, Any], state: DeviceState) -> Decision:
    held = _permission(state)
    if held is not None:
        return held
    value = req.get("final_assembly_number")
    if isinstance(value, (bytes, bytearray)) and len(value) == 3:
        state.final_assembly_number = bytes(value)
        state.change_counter = (state.change_counter + 1) & 0xFFFF
    return OK


def _h_statistics(req: dict[str, Any], state: DeviceState) -> Decision:
    """命令 9：请求的四个字节就是四个变量号，本设备只有前 4 个变量。"""
    selection = bytes(req.get("selection", b"") or b"")
    if any(number >= state.variables for number in selection):
        return _refuse(RC_BAD_VARIABLE)
    return _h_value(req, state)


def _h_record(req: dict[str, Any], state: DeviceState) -> Decision:
    """记录类命令（12 / 20）：重构期间记录区不可访问。"""
    if state.busy:
        return _refuse(RC_NO_RECORD)
    return OK


def _h_primary_variable(req: dict[str, Any], state: DeviceState) -> Decision:
    """命令 1：重构期间主变量还没重新采样，回的是旧值 —— Stale values。"""
    if state.busy:
        return _refuse(RC_STALE)
    return OK


def _h_value(req: dict[str, Any], state: DeviceState) -> Decision:
    """其余读值命令：重构期间设备不在服务状态。"""
    if state.busy:
        return _refuse(RC_BUSY)
    return OK


HANDLERS: dict[int, _Handler] = {
    6: _h_write_poll_address,
    7: _h_set_burst_mode,
    19: _h_write_final_assembly,
    9: _h_statistics,
    12: _h_record,
    20: _h_record,
    1: _h_primary_variable,
}


# -------------------------------------------------------------- 应答组装


def _response_values(
    layout: Layout, req: Mapping[str, Any], state: DeviceState, decision: Decision
) -> dict[str, Any]:
    """应答的命令数据：布局缺省 → 设备寄存器 → 回显请求 → 判定点名。

    四层的优先级顺序与
    :meth:`icsgen.protocols.hartip.adapter.HartipAdapter._response_values` 对齐
    （那里是「回显 → 边界上界 → 显式参数 → 布局缺省」），差别只在中间换成了
    **设备自己表上的取值**：读类命令的请求是空体，能盖住应答的只有这台设备
    的组态。boundary 层由构造器顶应答侧的上界，而设备的取值不会因为某个变
    体改名 —— 那一类偏差登记在端点侧。
    """
    values: dict[str, Any] = {}
    registers = state.registers()
    for spec in layout.response:
        if spec.name == "response_code":
            continue  # 由 decision.response_code 单独给
        if spec.name in registers:
            values[spec.name] = registers[spec.name]
        else:
            values[spec.name] = spec.default if spec.default is not None else 0
    for spec in layout.response:
        if spec.name in req:
            values[spec.name] = req[spec.name]
    values.update(decision.values)
    values["response_code"] = decision.response_code
    return values


def publish_frame(state: DeviceState, transaction_id: int) -> bytes:
    """一帧突发发布：命令 3、message_type Publish、帧类型 BACK、轮询地址。

    形状与 :meth:`icsgen.protocols.hartip.adapter.HartipAdapter.build` 给
    ``hartip.burst_publish`` 产的那一帧同源（同样回命令 3 的应答侧数据、
    response_code 为 0），差别只在地址字节用的是设备的突发地址而不是场景参
    数 —— 真机的发布帧不带 5 字节唯一地址。
    """
    layout = get_layout("read_dynamic_variables")
    values: dict[str, Any] = {
        spec.name: (spec.default if spec.default is not None else 0)
        for spec in layout.response
    }
    values["response_code"] = RC_OK
    segment = framing.build_pass_through(
        BURST_COMMAND,
        encode(layout.response, values),
        address=BURST_ADDRESS,
        frame_type=framing.FRAME_TYPE_BACK,
        address_type=framing.ADDRESS_POLLING,
    )
    return framing.build_frame(
        framing.TYPE_PUBLISH,
        framing.ID_PASS_THROUGH,
        segment,
        transaction_id=transaction_id,
    )


def _error(message_id: int, error_code: int, transaction_id: int) -> bytes:
    """会话层唯一的「做不了」通道：整条应答降级成 Error 报文。"""
    return framing.build_error(message_id, error_code, transaction_id)


def _initiate(info: Mapping[str, Any], state: DeviceState, transaction_id: int) -> bytes:
    """Session Initiate：地址上已经有一个主机在会话里就不再给第二个。"""
    if state.stage == STAGE_OPEN:
        return _error(
            framing.ID_SESSION_INITIATE, framing.ERROR_PRIMARY_UNAVAILABLE, transaction_id
        )
    host_type = int(
        info["host_type"] if info["host_type"] is not None else framing.HOST_PRIMARY
    )
    state.open_session(host_type)
    return framing.build_session_initiate(
        transaction_id,
        host_type=host_type,
        inactivity_close_timer=state.timer,
        message_type=framing.TYPE_RESPONSE,
    )


def _session_message(message_id: int, state: DeviceState, transaction_id: int) -> bytes:
    """Keep Alive 与 Session Close：体恒空，会话没开就报错文。"""
    if state.stage != STAGE_OPEN:
        return _error(message_id, framing.ERROR_SESSION_CLOSED, transaction_id)
    if message_id == framing.ID_SESSION_CLOSE:
        state.close_session()
    return framing.build_session_message(
        message_id, transaction_id, message_type=framing.TYPE_RESPONSE
    )


def _pass_through(
    info: Mapping[str, Any], state: DeviceState, transaction_id: int
) -> list[bytes]:
    """一条透明段请求 → 该发回去的那些帧（0 条 = 本设备对这一帧不回话）。"""
    if not info["checksum_ok"]:
        # 校验和不符：真机把它当线上噪声，不回话也不报错文 —— 错误报文是
        # 「会话请求做不了」的说法，不是「字节没对齐」的说法
        return []
    if state.stage != STAGE_OPEN:
        return [_error(framing.ID_PASS_THROUGH, framing.ERROR_SESSION_CLOSED, transaction_id)]
    command = int(info["command"] or 0)
    layout_name = COMMANDS.get(command)
    if layout_name is None:
        # 本设备不认得的命令号：HART 没有「未知命令」的通用响应码，真机的做法
        # 就是不回（catalog 里的 17 条命令之外都是这一档）
        return []
    layout = get_layout(layout_name)
    try:
        req = decode(layout.request, bytes(info["data"]))
    except DecodeError:
        return []
    decision = HANDLERS.get(command, _h_value)(req, state)
    try:
        data = encode(layout.response, _response_values(layout, req, state, decision))
        segment = framing.build_pass_through(
            command,
            data,
            address=int(info["address"] or 0),
            frame_type=framing.FRAME_TYPE_ACK,
            address_type=int(info["address_type"] or 0),
            physical_layer=int(info["physical_layer"] or 0),
            preambles=len(bytes(info["preambles"] or b"")),
            expansion_bytes=bytes(info["expansion_bytes"] or b""),
        )
        reply = framing.build_frame(
            framing.TYPE_RESPONSE, framing.ID_PASS_THROUGH, segment, transaction_id=transaction_id
        )
    except (CodecError, ValueError):
        # 请求里那两个旋钮装不进应答的骨架（地址宽度与扩展字节数都由请求
        # 决定）：这台设备拼不出一条自己负责的帧，宁可不回话，也不回一条谎帧
        return []
    frames = [reply]
    if decision.publish and state.burst:
        frames.append(publish_frame(state, transaction_id))
    return frames


#: 命令号 → 布局名（模块导入时从 catalog 取一次，与 FINS 的 SERVICES 同做法）
COMMANDS: dict[int, str] = command_table()


def answer_frame(raw: bytes, state: DeviceState, lock: threading.Lock) -> list[bytes]:
    """一条 HART-IP 请求 → 设备要发回去的那几帧（空列表 = 不回话）。

    纯函数式的裁决核心：一帧字节进、若干帧字节出，单测直接测它，
    :class:`HartipDeviceServer` 只是把同一套判定架到真套接字上。

    不回话的三种情况都是真设备行为，不是本仓偷懒：非 Request 报文（发布与
    错误通知没有可应答的对象）、解不出结构的帧、以及校验和错的帧。
    """
    try:
        info = framing.parse_frame(raw)
    except ValueError:
        return []
    if int(info["message_type"]) != framing.TYPE_REQUEST:
        return []
    transaction_id = int(info["transaction_id"])
    message_id = int(info["message_id"])
    with lock:
        if message_id == framing.ID_SESSION_INITIATE:
            return [_initiate(info, state, transaction_id)]
        if message_id in (framing.ID_SESSION_CLOSE, framing.ID_KEEP_ALIVE):
            return [_session_message(message_id, state, transaction_id)]
        if message_id != framing.ID_PASS_THROUGH:
            # 没实现的消息标识只能用「服务不可用」说这件事
            return [_error(message_id, framing.ERROR_SERVICE_UNAVAILABLE, transaction_id)]
        return _pass_through(info, state, transaction_id)


# ------------------------------------------------------------------ 服务端


class HartipDeviceServer:
    """自研 HART-IP 现场设备：真 TCP + 真 UDP 监听 5094。

    与 :class:`icsgen.protocols.fins.server.FinsPlcServer` 同一个用法：
    :func:`answer_frame` 是裁决核心，:meth:`start` 把同一套判定架到真套接字上。
    会话状态**按连接 / 按源地址**分开（见模块 docstring），所以 ``self.state``
    只是出厂组态的样板。
    """

    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = DEFAULT_PORT,
        transports: Sequence[str] = ("tcp", "udp"),
        state: DeviceState | None = None,
    ) -> None:
        self.host = host
        self.transports = tuple(transports)
        self.state = state if state is not None else DeviceState()
        self._requested_port = int(port)
        self._tcp_port = 0
        self._udp_port = 0
        self._lock = threading.Lock()
        self._running = threading.Event()
        self._listen: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        #: UDP 侧按源地址记的会话（真网关就是按主机地址管会话的）
        self._peers: dict[tuple[str, int], DeviceState] = {}

    @property
    def port(self) -> int:
        """实际监听端口（传 0 时由内核分配，供测试取用）。"""
        return self._tcp_port or self._udp_port or self._requested_port

    # ------------------------------------------------------------ 监听

    def start(self) -> "HartipDeviceServer":
        """按 ``transports`` 起真监听，全部绑定成功才返回。"""
        self._running.set()
        try:
            if "tcp" in self.transports:
                self._start_tcp()
            if "udp" in self.transports:
                self._start_udp()
        except OSError:
            self.stop()
            raise
        return self

    def _start_tcp(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self._requested_port))
        sock.listen(4)
        # accept 也要能醒：stop() 清 _running 后得有人从监听上退下来
        sock.settimeout(0.5)
        self._tcp_port = sock.getsockname()[1]
        self._listen.append(sock)
        self._spawn(self._accept_loop, sock)

    def _start_udp(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self._requested_port))
        sock.settimeout(0.5)
        self._udp_port = sock.getsockname()[1]
        self._listen.append(sock)
        self._spawn(self._udp_loop, sock)

    def _spawn(self, target: Callable[..., None], *args: Any) -> None:
        thread = threading.Thread(target=target, args=args, daemon=True)
        self._threads.append(thread)
        thread.start()

    def _accept_loop(self, sock: socket.socket) -> None:
        while self._running.is_set():
            try:
                conn, _addr = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            conn.settimeout(0.5)
            self._spawn(self._serve_conn, conn)

    def _serve_conn(self, conn: socket.socket) -> None:
        """一条 TCP 连接 = 一个主机会话：状态从出厂组态复制一份开始。"""
        state = self.state.clone()
        buffer = bytearray()
        with contextlib.closing(conn):
            while self._running.is_set():
                try:
                    chunk = conn.recv(4096)
                except TimeoutError:
                    continue
                except OSError:
                    return
                if not chunk:
                    return
                buffer += chunk
                try:
                    frames = framing.take_frames(buffer)
                except ValueError:
                    # 长度字段在撒谎：不猜下一条报文从哪儿开始，丢掉重找
                    buffer.clear()
                    continue
                for frame in frames:
                    for reply in answer_frame(frame, state, self._lock):
                        try:
                            conn.sendall(reply)
                        except OSError:
                            return

    def _udp_loop(self, sock: socket.socket) -> None:
        """UDP 5094：一个数据报就是一条报文，会话按源地址记。"""
        while self._running.is_set():
            try:
                data, peer = sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                return
            state = self._peer_state(peer)
            for reply in answer_frame(data, state, self._lock):
                try:
                    sock.sendto(reply, peer)
                except OSError:
                    return

    def _peer_state(self, peer: tuple[str, int]) -> DeviceState:
        with self._lock:
            state = self._peers.get(peer)
            if state is None:
                state = self.state.clone()
                self._peers[peer] = state
            return state

    # ------------------------------------------------------------ 收尾

    def stop(self) -> None:
        self._running.clear()
        for sock in self._listen:
            try:
                sock.close()
            except OSError:
                pass
        self._listen.clear()
        for thread in self._threads:
            thread.join(timeout=2.0)
        self._threads.clear()
        with self._lock:
            self._peers.clear()
        self._tcp_port = 0
        self._udp_port = 0

    def describe(self) -> dict[str, Any]:
        """给就绪行用的状态快照（不参与任何判定）。"""
        with self._lock:
            peers = len(self._peers)
        return {
            "backend": "icsgen 自研",
            "transports": list(self.transports),
            "tcp_port": self._tcp_port or self._requested_port,
            "udp_port": self._udp_port or self._requested_port,
            "commands": sorted(COMMANDS),
            "modes": sorted(VALID_MODES),
            "device_variables": self.state.variables,
            "inactivity_timer": self.state.timer,
            "peer_sessions": peers,
        }
