"""HART-IP 的 live 对端：自研现场设备服务端 + 本仓 codec 造请求的真套接字收发。

外部没有可用的纯 Python HART-IP 栈（计划第四节据此裁定自研），所以两端都落在
「自研对端复用本仓 codec」那一档：请求字节仍由
:class:`icsgen.protocols.hartip.adapter.HartipAdapter` 编，经**真 TCP/UDP 套接字
5094** 发进命名空间里的 :class:`icsgen.protocols.hartip.server.HartipDeviceServer`，
设备按自己的会话阶段、主站类型、服务状态与设备变量数决定受不受理。HART-IP 的
TCP 载体不套包装层（与 FINS/TCP 相反），一个段就是一条报文，所以 TCP 与 UDP 共用
同一套客户端机制 —— 槽位分的不是「用哪套字节」，而是**这条会话要把设备预先推到
哪个状态**。

异常从哪来（槽位 = 会话前置，全在抓包窗口之前用真帧铺出来）：

* ``""``（建过会话的主站连接）→ ``session_initiate`` 与 ``session_initiate_error``
  的异常：会话已被占，第二次建会话只能拿到 Error 报文 ``error_code = 1``；
  ``write_poll_address`` 与 ``read_device_variable_statistics`` 的异常靠**顶参数**
  （:data:`_TRIGGERS`）：模式码顶到本设备没实装的 7 → 响应码 3，变量号顶到本设备
  没有的槽位 → 响应码 2；
* ``secondary``（以 ``host_type = 0`` 建会话）→ ``set_burst_mode`` 与
  ``write_final_assembly_number`` 的异常：副主站改组态 → 响应码 14；
* ``busy``（建会话后真发一次命令 6，设备进入重构状态）→ 其余读命令的异常，
  三档线上形态同时拿到：命令 1 回 10（Stale values）、命令 12 / 20 回 16（记录区
  不可访问）、其余读值命令回 1（设备忙）；
* ``closed``（建会话后真关一次）→ ``keep_alive`` 与 ``session_close`` 的异常：
  会话不在了，只能降级成 Error 报文 ``error_code = 0``；
* ``fresh``（不建会话）→ ``session_initiate`` 的正常与边界：建会话本身就是这次
  操作，设备只能从出厂态起答；
* ``error``（也不建会话，但是另一条连接）→ ``pass_through_error``：无会话的转发
  请求逼出设备的 Error(message_id 回指 3)；
* ``write`` / ``closing`` → 把有副作用的操作各自关进一条真连接：命令 6 一旦被受
  理，设备整条会话都留在重构态，读命令的正常变体会跟着回 1 而不是 0（所以
  读写不同连接，:meth:`HartipEndpoint.session_slot` 那张表就是为了这件事）。
  顶参数拿到的两个异常（``write_poll_address`` 的模式码、
  ``read_device_variable_statistics`` 的变量号）不改变设备状态，排在各自槽位的
  尾巴上就行。

三个「catalog 把它建模成设备发的那一帧」的操作（``burst_publish`` /
``session_initiate_error`` / ``pass_through_error``，即
:data:`icsgen.protocols.hartip.adapter.UNSOLICITED_OPERATIONS`）在 live 里没有
对应的客户端帧可发：:data:`_PROVOKERS` 给出**逼出那一帧的真请求**，设备发回来的
那一帧进 ``metadata``，:meth:`HartipEndpoint.explain` 负责说明「预期是发布/错误报
文、线上抓到的是主站为逼出它而发的请求」。

⚠️ 已知偏差（登记在案，不改设备去凑，:meth:`HartipEndpoint.explain` 分层讲）：

1. **boundary 层的应答侧顶值落不到设备上** —— HART-IP 的读类命令请求是空体，
   合成预期由 :meth:`icsgen.protocols.hartip.adapter.HartipAdapter._response_values`
   把应答侧标量顶到 catalog 上界（0xFF / 0x437F0000…），而设备回的是自己表上的
   组态取值；``session_initiate`` 的边界同理（合成预期把不活动超时顶到 600000，
   设备只回自己的 60000）。响应码、命令号、长度都一致，差的是数值字节。
2. **boundary 层的请求侧顶值会被真设备拒** —— ``write_poll_address`` 与
   ``set_burst_mode`` 的 ``loop_current_mode`` 上界是 7，本设备只实装 0..4，于是
   legit 段的边界变体拿到响应码 3。先例见 :mod:`icsgen.live.endpoints.fins` 与
   dnp3 端点的同一条。
3. **命令 3 与命令 8 的异常变体只能拿到 1** —— catalog 声明的是 2（选中的变量
   号非法），可这两条命令的布局 ``request=()``：线上没有任何请求内容能让设备点
   一个它没有的变量号，重构态下它只能回「设备忙」。与 fins 的「请求侧没有可顶参
   数的操作」同一口径，只有命令 9 真拿得到 2。
4. **``session_close`` 的异常变体只能拿到 Error code 0** —— catalog 声明 2（服务
   不可用），而 HART-IP 对「会话已经关了你还要我关」的诚实答复只有 0（Session
   closed）；本设备不会为了让码对上而编一个服务不可用出来。
5. **改过组态之后，配置改变计数器读回的是加一后的值** —— ``busy`` 槽位的前置就
   是一次真受理的命令 6，于是命令 0 与命令 38 的应答里那两个字节比合成预期大
   1（响应码仍然一致）。
"""

from __future__ import annotations

import socket
from dataclasses import replace
from typing import Any, Mapping

from ...protocols.hartip import framing, server
from ...protocols.hartip.inspect import ERROR_CODES, MESSAGE_IDS, MESSAGE_TYPES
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

#: 真套接字等应答的上限（秒）。同一对 veth 上的 RTT 是微秒量级，等满这个数就是
#: 这台设备对这一帧不回话（校验和错的帧、不认得的命令号都是这一档），不是链路慢
RESPONSE_TIMEOUT = 1.5
#: 受理之后紧接着那一帧突发发布的等待窗口（秒）。设备是回完 ACK 立刻推的
PUSH_WINDOW = 0.4

# ---- 会话槽位：每个名字都是一条真连接，差别在「窗口之前把设备推到哪个状态」 ----
#: 已建会话（Primary Host）——绝大多数操作
SLOT_OPEN = ""
#: 不建会话 ——建会话本身这条操作，以及无会话转发要逼出的错误报文
SLOT_FRESH = "fresh"
#: 已建会话，写类命令与突发发布都归这里（命令 6 会把设备留在重构态）
SLOT_WRITE = "write"
#: 已建会话并受理过一次命令 6 ——重构期间的三档「不在服务状态」
SLOT_BUSY = "busy"
#: 以 ``host_type = 0`` 建会话 ——组态改写要访问密码
SLOT_SECONDARY = "secondary"
#: 建过又关掉 ——会话层的 Error(error_code = 0)
SLOT_CLOSED = "closed"
#: 已建会话，专门给 ``session_close`` 的正常变体收尾（关掉之后谁也别再用这条连接）
SLOT_CLOSING = "closing"
#: 不建会话，只用来收设备那句「无会话转发」的 Error(message_id 回指 3)
SLOT_ERROR = "error"

#: 槽位 → 窗口之前要真发的那几帧（(操作名, 附加参数)）。空串键不参与前缀匹配，
#: 由 :func:`_prelude_for` 兜底。``fresh`` 与 ``error`` 都是空前置，但必须分两条
#: 连接：同一条里先建了会话，后面的无会话转发就只会拿到正常应答。
_PRELUDES: dict[str, tuple[tuple[str, dict[str, Any]], ...]] = {
    SLOT_FRESH: (),
    SLOT_ERROR: (),
    SLOT_SECONDARY: (("hartip.session_initiate", {"host_type": framing.HOST_SECONDARY}),),
    SLOT_BUSY: (
        ("hartip.session_initiate", {}),
        ("hartip.write_poll_address", {}),
    ),
    SLOT_CLOSED: (
        ("hartip.session_initiate", {}),
        ("hartip.session_close", {}),
    ),
    SLOT_CLOSING: (("hartip.session_initiate", {}),),
    SLOT_WRITE: (("hartip.session_initiate", {}),),
    SLOT_OPEN: (("hartip.session_initiate", {}),),
}

# ---- 越界取值：都落在 catalog 声明的区间里，但不在设备的表上 ----
#: 本设备只实装 0..4 这几个环路电流 / 突发模式码，7 是 catalog 上界
BAD_MODE = 7
#: 本设备只有 4 个设备变量（0..3），命令 9 的选择域点四个不存在的槽位 → 响应码 2
BAD_SELECTION = b"\x04\x05\x06\x07"

#: ``操作名 → (顶哪几个参数, 缘故)``。没列进来的操作**不假造异常**：它们的异常
#: 形态由会话状态给出（见 :data:`_PRELUDES` 那张槽位表）。
_TRIGGERS: dict[str, tuple[dict[str, Any], str]] = {
    "hartip.write_poll_address": (
        {"loop_current_mode": BAD_MODE},
        "模式码顶到本设备没实装的一个",
    ),
    "hartip.read_device_variable_statistics": (
        {"selection": BAD_SELECTION},
        "变量号顶到本设备没有的槽位",
    ),
}

#: 需要写权限的操作：副主站会话里做不了 → 响应码 14
_SECONDARY_DENIED = frozenset(
    {"hartip.set_burst_mode", "hartip.write_final_assembly_number", "hartip.write_poll_address"}
)
#: 会话层的空体报文（体恒空，靠会话阶段判）
_SESSION_OPS = frozenset({"hartip.keep_alive", "hartip.session_close"})
#: 有组态副作用的操作（写类三条），单独关进一条连接
_WRITE_OPS = _SECONDARY_DENIED
#: 顶参数就能拿到异常应答的操作（不需要专门的会话状态）
_PARAM_TRIGGERED = frozenset(_TRIGGERS)

#: 「设备单向发出的那一帧」→ (拿去发的操作, 参数, 缘故)。
#: catalog 把这三条做成了设备侧的字节，live 里没有主站会发它们；换成能真发出去的
#: 那一问，设备回的那一帧照样落在同一个抓包窗口里（角色 ``other``）。
_PROVOKERS: dict[str, tuple[str, dict[str, Any], str]] = {
    "hartip.burst_publish": (
        "hartip.set_burst_mode",
        {"loop_current_mode": server.MODE_BURST},
        "突发发布没有对应的请求：线上真发出去的是把设备切进突发模式的命令 7，"
        "设备紧接着推的那一帧 Publish 在本产物里记为 other",
    ),
    "hartip.session_initiate_error": (
        "hartip.session_initiate",
        {},
        "错误报文是设备对第二次建会话的答复：线上真发出去的是那一次请求，"
        "设备回的那一帧 Error 在本产物里记为 other",
    ),
    "hartip.pass_through_error": (
        "hartip.read_device_type",
        {},
        "错误报文是设备对无会话转发的答复：线上真发出去的是那次命令 0 转发，"
        "设备回的那一帧 Error 在本产物里记为 other",
    ),
}


# -------------------------------------------------------------- 槽位与触发


def _slot_for(op: Operation) -> str:
    """这次操作归哪一条真连接（会话前置决定了设备能给出的那个响应码）。"""
    name = op.op
    if name in _PROVOKERS:
        if name == "hartip.pass_through_error":
            # 这一条要的是「会话没开」，与建会话本身不能共享一条连接
            return SLOT_ERROR
        # 错误报文要有会话可占，发布要有写权限 —— 与各自的前置同一条连接
        return SLOT_WRITE
    if name == "hartip.session_initiate":
        if op.variant is Variant.EXCEPTION:
            return SLOT_OPEN
        # 建会话本身一条连接只能问一次：第二次问就只能拿到 Error，而边界变体要的
        # 仍然是一次成功的建会话 —— 每个变体各占一条没建过会话的连接（前缀仍是
        # fresh，走同一套空前置）
        return f"{SLOT_FRESH}_{op.variant.value}"
    if name in _SESSION_OPS:
        if op.variant is Variant.EXCEPTION:
            return SLOT_CLOSED
        return SLOT_CLOSING if name == "hartip.session_close" else SLOT_OPEN
    if op.variant is not Variant.EXCEPTION:
        return SLOT_WRITE if name in _WRITE_OPS else SLOT_OPEN
    if name in _SECONDARY_DENIED and name not in _PARAM_TRIGGERED:
        return SLOT_SECONDARY
    if name in _PARAM_TRIGGERED:
        return SLOT_WRITE if name in _WRITE_OPS else SLOT_OPEN
    return SLOT_BUSY


def _prelude_for(slot: str) -> tuple[tuple[str, dict[str, Any]], ...]:
    """取这一条会话的前置帧。

    只能比前缀：:func:`icsgen.live.runner._slot_instance` 会给不连续复用的槽位换
    名字（``busy`` 的第二段叫 ``busy2``、空槽位的第二段叫 ``r2``），传进来的往往
    已经不是 :func:`_slot_for` 当初返回的那个串。空串不参与匹配，落到默认档。
    """
    for prefix, frames in _PRELUDES.items():
        if prefix and slot.startswith(prefix):
            return frames
    return _PRELUDES[SLOT_OPEN]


def _jsonable(value: Any) -> Any:
    """写成能进 ``manifest.json`` 的形状：字节域记成十六进制串。

    端点放进 metadata 的值会原样进 manifest，而 manifest 是 JSON —— 命令 9 的
    ``selection`` 这类字节域照抄进去会让整份数据集落不了盘（JSON 不认 bytes）。
    """
    if isinstance(value, (bytes, bytearray)):
        return "0x" + bytes(value).hex()
    return value


def _exception_trigger(op: Operation, ctx: LiveContext) -> tuple[Operation, dict[str, Any] | None]:
    """把异常变体的参数顶到这台设备真会拒绝的取值上。

    返回（要构造的操作，改动说明）。说明里的 ``from`` 取自
    :func:`effective_params`（catalog 缺省值 + 场景参数），这样「原始取值」才是
    构造那一帧真正用到的值，而不是场景没写时的一片空白。顶不到参数的操作照旧
    给出说明：它们的异常来自会话状态，来自哪条槽位写在说明里。
    """
    if op.variant is not Variant.EXCEPTION:
        return op, None
    params = effective_params(ctx, op)
    hit = _TRIGGERS.get(op.op)
    moved = dict(hit[0]) if hit else {}
    op = replace(op, params={**op.params, **moved}) if moved else op
    if hit is None:
        slot = _slot_for(op) or "open"
        return op, {
            "params": {},
            "reason": (
                f"这个操作的请求侧没有可顶的参数，异常形态由会话状态给出"
                f"（槽位 {slot}）→ 错误应答由设备产生"
            ),
        }
    return op, {
        "params": {
            name: {"from": _jsonable(params.get(name)), "to": _jsonable(value)}
            for name, value in moved.items()
        },
        "reason": hit[1] + " → 错误应答由设备产生",
    }


def _frame_for(ctx: LiveContext, op: Operation, transaction_id: int) -> bytes:
    """按会话上下文造一帧（事务号单独给，避开整段会话同号）。"""
    if ctx.adapter is None:
        raise LiveUnavailableError("HART-IP 的 live 路径需要适配器造请求字节")
    build = replace(ctx.build, transaction_id=transaction_id & 0xFFFF)
    return ctx.adapter.build(op, build).payload


# ---------------------------------------------------------------- 服务端


class HartipLiveServer(DeviceServer):
    """命名空间里的自研 HART-IP 现场设备。

    监听载体取场景声明的那一种（一次生成不会两种载体混用），端口取
    ``spec.dport``（HART-IP 的 Well-Known Port Number 5094）。
    """

    def __init__(self, config: DeviceConfig) -> None:
        self.config = config
        transports = (config.transport,) if config.transport in ("tcp", "udp") else ("tcp", "udp")
        self._server = server.HartipDeviceServer(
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


class _HartipClient:
    """主站侧：本仓 codec 造整帧，经真套接字发出，等设备回话。

    一个实例一条会话：TCP 上一条连接用到整个会话（抓下来的 pcap 因此是一条完整
    真会话：真握手、真 ACK、真临时端口），UDP 上是一个绑好源地址的 ``connect``
    数据报套接字 —— 设备的会话状态按源地址记，所以绑定与 TCP 的连接一样能撑起
    「这条连接 = 这一个主机会话」。
    """

    level = "codec"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self.kind = "udp" if ctx.spec.kind == "udp" else "tcp"
        self._sock: socket.socket | None = None
        #: TCP 上已收到但还没被取走的报文（一问两答时会剩一帧）
        self._pending: list[bytes] = []
        self._buffer = bytearray()
        self._round = 0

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
                "（设备没在监听，或拓扑里的地址没配到网卡上）"
            ) from exc
        self._sock = sock

    def establish(self, slot: str) -> None:
        """按槽位把设备推到这一会话该有的状态（全部落在抓包窗口之前）。

        与 fins 端点的 :meth:`icsgen.live.endpoints.fins._FinsClient.reserve_link`
        同一口径：这些是真帧真状态，只是它们的字节归会话前导而不属于任何一条产物。
        """
        for name, extra in _prelude_for(slot):
            self._round += 1
            op = Operation(op=name, variant=Variant.NORMAL, params=dict(extra))
            self._send(self._frame(op))
            self._read_frame(RESPONSE_TIMEOUT)

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        """发一帧、收设备回的那些帧，把两侧的事实记进 metadata。"""
        if self._sock is None:
            raise LiveUnavailableError("HART-IP 会话还没建立，先 open()")
        metadata: dict[str, Any] = {"live_level": self.level, "transport": self.kind}
        provoker = _PROVOKERS.get(op.op)
        if provoker is not None:
            name, extra, reason = provoker
            # 事务号也要占一个：逼出设备那一帧的请求就是这一问一答本身
            self._round += 1
            sent = self._frame(Operation(op=name, variant=Variant.NORMAL, params=dict(extra)))
            shape = _provoking_shape(ctx, name, extra)
            shape["reason"] = reason
            metadata["live_shape"] = shape
        else:
            target, trigger = _exception_trigger(op, ctx)
            if trigger:
                metadata["exception_trigger"] = trigger
            sent = self._frame(target)
        self._send(sent)
        # 发布与错误报文是设备紧接着推的第二帧，多等一个短窗口才收得到
        frames = self._collect(1 + int(provoker is not None))
        facts = [_frame_facts(frame) for frame in frames]
        metadata.update(_reply_facts(facts))
        if provoker is not None:
            # request 留空：本仓这一侧的预期是设备发出的那一帧，让 runner 拿它去
            # 对照线上真正抓到的一帧，偏差交给 explain 说清楚
            return DriveResult(
                request=None,
                note=provoker[2],
                metadata=metadata,
            )
        return DriveResult(request=sent, metadata=metadata)

    def _frame(self, op: Operation) -> bytes:
        """按会话上下文造一帧（事务号随本会话内的第几帧走，避开整段会话同号）。"""
        return _frame_for(
            self.ctx, op, int(self.ctx.build.transaction_id) + self._round
        )

    def _send(self, frame: bytes) -> None:
        if self._sock is None:
            raise LiveUnavailableError("HART-IP 会话还没建立，先 open()")
        try:
            if self.kind == "tcp":
                self._sock.sendall(frame)
            else:
                self._sock.send(frame)
        except OSError as exc:
            raise LiveUnavailableError(f"请求发不出去：{exc}") from exc

    def _collect(self, want: int) -> list[bytes]:
        """再取 ``want`` 帧；第一帧之后改用 :data:`PUSH_WINDOW`（推流晚到一点点）。"""
        frames: list[bytes] = []
        for index in range(want):
            frame = self._read_frame(RESPONSE_TIMEOUT if index == 0 else PUSH_WINDOW)
            if frame is None:
                break
            frames.append(frame)
        return frames

    def _read_frame(self, timeout: float) -> bytes | None:
        """等一帧完整的 HART-IP；等满就返回 None（设备对这一帧不回话）。"""
        if self._sock is None:
            raise LiveUnavailableError("HART-IP 会话还没建立，先 open()")
        if self._pending:
            return self._pending.pop(0)
        self._sock.settimeout(timeout)
        while True:
            try:
                if self.kind == "udp":
                    chunk, _peer = self._sock.recvfrom(65535)
                else:
                    chunk = self._sock.recv(65535)
            except OSError:
                return None
            if not chunk:
                return None
            self._buffer += chunk
            try:
                self._pending.extend(framing.take_frames(self._buffer))
            except ValueError:
                # 长度字段在撒谎：不猜下一条报文从哪儿开始，丢掉重找
                self._buffer.clear()
                self._pending.clear()
                return None
            if self._pending:
                return self._pending.pop(0)

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        self._pending.clear()
        self._buffer.clear()
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


def _provoking_shape(ctx: LiveContext, name: str, extra: Mapping[str, Any]) -> dict[str, Any]:
    """把逼出设备那一帧的请求写成说明：参数相对 catalog 缺省改了什么。

    ``from`` 取的是那条逼问操作**自己在 catalog 上的缺省**（不带 :data:`_PROVOKERS`
    里的顶值），不然会写成「从 3 改成 3」这种看不出改了什么的话。
    """
    params = effective_params(ctx, Operation(op=name, variant=Variant.NORMAL))
    return {
        "sent_op": name,
        "params": {
            key: {"from": _jsonable(params.get(key)), "to": _jsonable(value)}
            for key, value in extra.items()
            if params.get(key) != value
        },
    }


def _reply_facts(facts: list[dict[str, Any]]) -> dict[str, Any]:
    """设备回的那些帧：第一条按应答记账，多出来的一律按设备主动推记账。"""
    if not facts:
        return {"server_silent": True}
    out = {f"response_{name}": value for name, value in facts[0].items()}
    for index, extra in enumerate(facts[1:], start=1):
        out[f"push_{index}"] = extra
    if len(facts) > 1:
        out["pushed_frames"] = len(facts) - 1
    return out


# ---------------------------------------------------------------- 解释


#: 判「是不是同一条报文」用的字段：头三件 + 透明段的骨架
#: （事务号不在这儿：它由 :meth:`_HartipClient._frame` 逐帧递增，不同号是常态）
_HEAD_KEYS = (
    "version",
    "message_type",
    "message_id",
    "status",
    "has_transparent",
    "command",
    "address_type",
    "frame_type",
    "word_count",
)

#: 有名字的字段（表只来自 tshark，见 :mod:`icsgen.protocols.hartip.inspect` 的
#: 模块 docstring；``response_code`` 刻意不给名字表，Wireshark 也没有）
_NAME_KEYS = {
    "message_type": MESSAGE_TYPES,
    "message_id": MESSAGE_IDS,
    "error_code": ERROR_CODES,
}

#: 帧头里事务号的字节位置（版本 1 + 类型 1 + 标识 1 + 状态 1 之后那两个字节）
_TRANSACTION_SLICE = slice(4, 6)


def _shape_of(frame: bytes) -> bytes:
    """把事务号抹掉后的整帧：剩下的就是「这一问一答的语义形状」。

    端点给事务号按会话内第几帧走（连抓包窗口之前的前置帧也占号），合成
    预期按操作序号走 —— 两侧每一位都一样而只有这两个字节对不上时，拿到的
    其实是一条成功的交互，不能记成偏差。
    """
    return frame[: _TRANSACTION_SLICE.start] + b"\x00\x00" + frame[_TRANSACTION_SLICE.stop :]


def _frame_facts(frame: bytes) -> dict[str, Any]:
    """一帧的客观事实：头、透明段骨架、响应码 / 错误码。

    不成形的字节不抛：记一条 ``unparsed`` 就返回。畸形帧是数据集的一部分，解释
    器不能因为读到一帧怪东西就把整次生成抹掉。
    """
    try:
        info = framing.parse_frame(frame)
    except ValueError:
        return {"unparsed": frame[:32].hex()}
    facts: dict[str, Any] = {key: info.get(key) for key in _HEAD_KEYS}
    facts["transaction_id"] = int(info["transaction_id"] or 0)
    for key, table in _NAME_KEYS.items():
        value = info.get(key)
        if value is None:
            continue
        number = int(value)
        facts[f"{key}_name"] = table.get(number, f"未知({number})")
    if info["is_error"]:
        code = info["error_code"]
        facts["error_code"] = None if code is None else int(code)
        return facts
    if not info["has_transparent"]:
        host_type = info["host_type"]
        if host_type is not None:
            facts["host_type"] = int(host_type)
        timer = info["inactivity_close_timer"]
        if timer is not None:
            facts["inactivity_close_timer"] = int(timer)
        return facts
    data = bytes(info["data"])
    facts["checksum_ok"] = info["checksum_ok"]
    facts["body_length"] = len(data)
    if data:
        facts["response_code"] = data[0]
    if len(data) > 1:
        facts["device_status"] = data[1]
    return facts


def _head_equal(want: Mapping[str, Any], got: Mapping[str, Any]) -> bool:
    """判「是不是同一条报文」：只比头与透明段骨架，不比数值。"""
    return all(want.get(key) == got.get(key) for key in _HEAD_KEYS)


def _byte_diff(expected: bytes, observed: bytes) -> str:
    """两侧字节不同的位置（最多报 8 处）：偏移 预期值→线上值。"""
    if len(expected) != len(observed):
        return f"长度不同：{len(expected)} → {len(observed)}"
    hits = [
        f"{offset} 0x{want:02X}→0x{got:02X}"
        for offset, (want, got) in enumerate(zip(expected, observed))
        if want != got
    ]
    if not hits:
        return "逐位一致"
    return "、".join(hits[:8]) + ("…" if len(hits) > 8 else "")


def _deviation(
    want: Mapping[str, Any],
    got: Mapping[str, Any],
    same_shape: bool = False,
    diff: str = "",
) -> str:
    """一句话讲清预期与线上的区别在哪一层。"""
    if "unparsed" in want or "unparsed" in got:
        return "有一侧不是本仓认得的 HART-IP 帧，只能整帧比"
    want_type = int(want.get("message_type") or 0)
    got_type = int(got.get("message_type") or 0)
    if want_type in (
        framing.TYPE_PUBLISH,
        framing.TYPE_ERROR,
        framing.TYPE_ERROR_LEGACY,
    ) and got_type == framing.TYPE_REQUEST:
        # 三条「设备单向发出的那一帧」的操作在 live 里必然走到这一支
        return (
            f"预期是设备发出的{want.get('message_type_name')}报文，"
            f"线上抓到的是主站为逼出它而发的{got.get('message_type_name')}："
            "这一条操作在 catalog 里建模的是设备那一侧的字节，"
            "设备发回来的那几帧记在同一条产物的 other 角色上"
        )
    if want_type != got_type:
        return (
            f"消息类型不同：预期 {want.get('message_type_name')}，"
            f"线上 {got.get('message_type_name')}"
        )
    if want.get("message_id") != got.get("message_id"):
        return (
            f"消息标识不同：预期 {want.get('message_id_name')}，"
            f"线上 {got.get('message_id_name')}"
        )
    if bool(want.get("error_code") is not None) != bool(got.get("error_code") is not None):
        return (
            f"一侧是会话层 Error 报文（error_code 预期 {want.get('error_code')}、"
            f"线上 {got.get('error_code')}），另一侧是命令应答 —— 设备用整条报文"
            "降级来说话，而不只是换一个响应码"
        )
    if want.get("error_code") != got.get("error_code"):
        return (
            f"会话层错误码不同：预期 {want.get('error_code')}"
            f"（{want.get('error_code_name')}），线上 {got.get('error_code')}"
            f"（{got.get('error_code_name')}）—— 同一件事设备有自己的判据，"
            "以链路上的那一份为准"
        )
    if want.get("command") != got.get("command"):
        return f"命令号不同：预期 {want.get('command')}，线上 {got.get('command')}"
    if want.get("inactivity_close_timer") != got.get("inactivity_close_timer") or (
        want.get("host_type") != got.get("host_type")
    ):
        # 会话应答的那两个字段：设备只认自己的配置，不看请求顶到多少（偏差 2）
        return (
            f"会话应答的字段不同：预期 host_type={want.get('host_type')} "
            f"不活动超时={want.get('inactivity_close_timer')}，线上 "
            f"host_type={got.get('host_type')} "
            f"不活动超时={got.get('inactivity_close_timer')} —— 那两个数回的是这台"
            "设备自己的配置（边界变体把请求侧顶到 catalog 上界也盖不掉它）"
        )
    if want.get("address_type") != got.get("address_type"):
        return (
            f"透明段的地址形态不同：预期 {want.get('address_type')}，"
            f"线上 {got.get('address_type')}（应答照抄请求，这一位不同就是帧不同）"
        )
    if want.get("response_code") != got.get("response_code"):
        return _code_deviation(want, got)
    if want.get("word_count") != got.get("word_count"):
        return (
            f"响应码一致而命令数据长度不同：预期 {want.get('word_count')} 字节，"
            f"线上 {got.get('word_count')} 字节（应答按设备表上的字段铺）"
        )
    if same_shape:
        # 逐字节只差事务号：这一问一答本身完全落对了，别把它说成语义偏差
        return (
            f"只有事务号不同：预期 {want.get('transaction_id')}、线上 "
            f"{got.get('transaction_id')} —— 端点按会话内第几帧给事务号（窗口之前的"
            "前置帧也占号），合成预期按操作序号；其余字节逐位一致"
        )
    return (
        f"响应码与长度一致而内容不同：这台设备回的是自己组态表上的取值，"
        f"或者把请求里的字段原样抄进了应答（命令 {got.get('command')}，"
        f"{got.get('body_length')} 字节命令数据）"
        + (f"；差异字节 {diff}" if diff else "")
    )


def _code_deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """响应码的偏差：合成预期与本仓设备的判定分岔说清楚。"""
    want_code = want.get("response_code")
    got_code = got.get("response_code")
    text = f"响应码不同：预期 {want_code}，线上 {got_code}"
    if got_code == 0:
        return text + " —— 这台设备受理了：请求侧没有能让它拒绝的取值"
    if want_code is not None and want_code != 0:
        return (
            text
            + " —— 同一件事设备落在自己的状态机上：重构期间的读命令分「设备忙 /"
            " 数值未重新采样 / 记录区不可访问」三档，而合成预期只查一张表"
        )
    return text + " —— 以链路上的那一份为准"


class HartipEndpoint:
    """HART-IP 的 live 对端。"""

    protocol = "hartip"
    transports = ("tcp", "udp")

    def __init__(self) -> None:
        self._client: _HartipClient | None = None

    def supports(self, transport: str) -> bool:
        return transport in ("tcp", "udp")

    def bpf(self, op: Operation | None, topo: Topology, spec: TransportSpec) -> str:
        return default_bpf(op, topo, spec)

    def session_slot(self, op: Operation, spec: TransportSpec) -> str:
        return _slot_for(op)

    def open(self, ctx: LiveContext) -> None:
        client = _HartipClient(ctx)
        client.connect()
        # 响应码 14 / 10 / 16 / 1 这些形态都来自设备的状态，而不是请求里的某个
        # 字节 —— 状态只能在抓包窗口之前用真帧铺出来（那些字节归会话前导）
        client.establish(ctx.slot)
        self._client = client

    def drive(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._client is None:
            raise LiveUnavailableError("HART-IP 的 live 会话还没建立，先 open()")
        return self._client.exchange(op, ctx)

    def close(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            client.close()

    def make_server(self, config: DeviceConfig) -> DeviceServer:
        return HartipLiveServer(config)

    def explain(self, kind: str, expected: bytes | None, observed: bytes | None) -> dict[str, Any]:
        """把「本仓预期与线上抓到的不一样」落到 HART-IP 的层上。

        差异可能出在四处：报文类型（应答 ↔ Error ↔ Publish）、会话层错误码、透明段
        的响应码、以及响应码之后那串命令数据。前三处不一样说明「这是同一条报文」都
        谈不上；只有数据不同，语义仍是设备按自己的组态给的 —— 最常见的一种是
        boundary 层把应答侧顶到了 catalog 上界，而设备只认自己表上的取值。
        """
        if expected is None:
            # 本仓造不出这一侧的字节：链路上那份仍是事实，但「没有预期」本身
            # 就得留话
            return {f"{kind}_deviation": "本仓没有这一侧的预期字节，只记录链路上实际抓到的"}
        if observed is None:
            return {}
        want, got = _frame_facts(expected), _frame_facts(observed)
        # 差异只在事务号上：这一问一答的语义完全落对了，不该记成语义偏差
        same_shape = _shape_of(expected) == _shape_of(observed)
        facts: dict[str, Any] = {
            f"{kind}_observed": dict(got),
            f"{kind}_head_matches": _head_equal(want, got),
            f"{kind}_code_matches": want.get("response_code") == got.get("response_code"),
        }
        facts[f"{kind}_deviation"] = _deviation(
            want, got, same_shape, "" if same_shape else _byte_diff(expected, observed)
        )
        return facts


register_endpoint("hartip", HartipEndpoint)
