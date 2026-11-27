"""IEC 60870-5-104 的 live 对端：真 TCP 连接 + 自研受控站。

服务端是**自研**的 :class:`icsgen.protocols.iec104.server.Iec104SlaveServer`
—— 外部没有可用的纯 Python 104 从站（``libiec104`` 的绑定要额外装系统库，
一类的异步实现只覆盖读写极小子集，计划第四节据此裁定自研），所以两端都落在
计划第四节「自研对端复用本仓 framing」那一档：请求字节仍由
:class:`icsgen.protocols.iec104.adapter.Iec104Adapter` 编，经**真 TCP 连接**
发进命名空间里的受控站，受控站按自己的点表与受理表判定回话。客户端只有一套
机制，因此不需要会话槽位分流（:meth:`Iec104Endpoint.session_slot` 用契约的默
认空串）。

传输只有 ``tcp``：IEC 60870-5-104 就是「跑在 TCP 上的 103 规约」，串口那一
份是 5-101，不在本协议范围内。

:meth:`Iec104Endpoint.open` 只做三次握手，**不发 STARTDT**：启动数据传输是
catalog 里的一个操作（``iec104.start_delivery``），握手落在抓包窗口之前才算
会话前导，把 STARTDT 也塞进前导就等于这一条操作什么字节都没生成 —— 而
STARTDT act/con 正是本协议最有特征的一对 U 帧。受控站不强制先 STARTDT（见
:mod:`.server` 开头「明确不做的事」第 2 条），所以 abnormal 那条不带前导的连
接照样能拿到应答。

异常从哪来：``exception`` 变体在这里被翻成「把参数顶到受控站点表之外」，拒绝
由受控站自己算（实测口径见 :data:`_TRIGGERS` 每一项上面那句）：

* 四条读命令与十三条命令/设定点/参数 → 信息对象地址顶到 999000（十二张表都
  不含它）→ 回显这条 ASDU、COT 换 0x6F；
* 两类总查询 → ``qoi`` 顶到 17（本从站只定义组 1..16 与全站 20）；
* 计数量总查询 → ``qcc`` 顶到 RQT=63（本从站只有 0..5）；
* 进程复位 → ``rpi`` 顶到 0（保留值）；
* 时钟同步**没有可顶的参数**（受控站不校验 CP56Time2a 的合法域，见
  :mod:`.server` 第 4 条）→ 不假造异常，与 :mod:`icsgen.live.endpoints.dnp3`
  里「冷/热重启没有可顶参数」同一口径。

⚠️ 已知偏差（登记在案，不改受控站去凑，:meth:`Iec104Endpoint.explain` 分层
讲）。前两条是设计内的，每条产物的 metadata 里都有对应的一句话：

1. **boundary 会被真受控站拒** —— 它属于 legit tier，而
   :func:`icsgen.protocols.variants._apply_boundary` 把 ``ioa`` 顶到
   16777215、``qcc`` 顶到 63，点表里没有这些地址，于是应答是 0x6F 的否定确认
   而合成预期是正向确认。工具对这种帧照解不判畸形（实测：本仓真实字节做成
   的 131 帧 pcap 上 ``_ws.expert`` 为空，Info 列读成 ``UkIOA_NEGA``），所以
   legit 层仍然干净。先例是 :mod:`icsgen.live.endpoints.enip` 里「设备不实现
   的服务在 legit 层拿到 0x08」那一条。
2. **异常触发改的是回显里的字节** —— 合成侧的否定确认只把 COT 换成 0x6F，
   live 侧为了让设备真拒绝，得先把 IOA/QOI/QCC/RPI 顶出界，而否定确认按规范
   是**原样回显收到的那条 ASDU**，于是应答里的信息对象地址三字节也跟着不
   同。DNP3 靠「异常应答不含对象段」侥幸同形，IEC 104 的 mirroring 做不到。
3. **总查询只回确认** —— 真设备是 ActCon + 一串 COT 20/21..36 的数据帧 +
   ActTerm 三连，本受控站一问一答（理由是配对模型而不是协议，见
   :mod:`.server` 开头那节），故 ``general_interrogation`` 与
   ``counter_interrogation`` 的应答里只有那条确认。这一条与合成预期**一致**
   （适配器每操作也只给一帧），列在这里是为了让看数据集的人别去找数据帧。
4. **序号是简化过的** —— U 帧与 S 帧不占 N(S)，而本仓的 N(S) 取
   ``ctx.transaction_id`` 低 15 位、每操作加一，于是 I 帧的 N(S) 会跳过 U/S
   帧那些值；应答的 N(S)/N(R) 沿用请求那一条（见 :mod:`.adapter` 的「序号」
   一节）。工具对此一声不响（实测），真设备则会按窗口判违规。
"""

from __future__ import annotations

import socket
from dataclasses import replace
from typing import Any, Mapping

from ...protocols.iec104 import framing, server
from ...protocols.iec104.inspect import (
    CAUSE_NEGATIVE,
    CAUSE_NAMES,
    CAUSE_REASON_MASK,
    CAUSE_TEST,
    INRO_FIRST_GROUP,
    TYPE_ID_NAMES,
    U_FRAME_NAMES,
)
from ...protocols.iec104.layouts import COMMON_ADDRESS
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
#: 是受控站对这一帧不回话，而不是链路慢
RESPONSE_TIMEOUT = 1.5

#: 一次收帧的读上限：整帧最长 255 字节，4096 足够把几帧一起收进来
RECV_CHUNK = 4096

# ---- 越界取值：点表里最远的地址是 15009，取一个明显不在十二张表里的 ----
#: 信息对象地址顶到这里 → 任何一张表都不命中 → 0x6F（UkIOA 的否定确认）。
#: 24 位内可寻址，boundary 用的 0xFFFFFF 也能被拒，但那是变体顶的，不是这里
OUT_OF_TABLE_IOA = 999000
#: QOI 顶到这里：本从站只定义组 1..16 与全站 20，17 起没有意义
UNKNOWN_QOI = 17
#: QCC 的低 6 位（RQT）顶到这里：本从站只有 0..5
UNKNOWN_RQT = 63
#: RPI 的 0 是保留值（「无具体程序」），受控站按同样那个未知码拒
INVALID_RPI = 0

_IOA_TRIGGER = {"ioa": OUT_OF_TABLE_IOA}
_IOA_GIST = "信息对象地址顶到点表之外（十二张表都不含 999000）"

#: 带信息对象地址的操作：读四条 + 命令/设定点/参数九条
_IOA_OPS = (
    "iec104.read_binary_input",
    "iec104.read_double_input",
    "iec104.read_measurement",
    "iec104.read_counter",
    "iec104.single_command_select",
    "iec104.single_command_execute",
    "iec104.double_command",
    "iec104.regulating_command",
    "iec104.setpoint_normalized",
    "iec104.setpoint_scaled",
    "iec104.setpoint_float",
    "iec104.bitstring_command",
    "iec104.parameter_float",
)

#: ``操作名 → (顶哪几个参数, 缘故)``。没列进来的操作**不假造异常**（见模块开
#: 头第 5 条），受控站实际答成什么样就记什么样。
_TRIGGERS: dict[str, tuple[dict[str, int], str]] = {
    "iec104.general_interrogation": (
        {"qoi": UNKNOWN_QOI},
        "查询对象标识符顶到 17（本从站只定义分组 1..16 与全站 20）",
    ),
    "iec104.interrogation_of_group": (
        {"qoi": UNKNOWN_QOI},
        "查询对象标识符顶到 17（本从站的分组只有 1..16）",
    ),
    "iec104.counter_interrogation": (
        {"qcc": UNKNOWN_RQT},
        "计数量查询限定符顶到 RQT=63（本从站只有 0..5）",
    ),
    "iec104.reset_process": ({"rpi": INVALID_RPI}, "复位指标顶到 0（保留值）"),
    **{name: (dict(_IOA_TRIGGER), _IOA_GIST) for name in _IOA_OPS},
}

#: APCI 格式的显示名，进 metadata 与偏差描述用
_KIND_NAMES = {framing.TYPE_I: "I", framing.TYPE_S: "S", framing.TYPE_U: "U"}

#: 比较应答时看的应用层字段；序号与长度算传输层
_APP_KEYS = (
    "type_id",
    "cause",
    "vsq",
    "origin",
    "common_address",
    "ioa",
    "body",
)


# -------------------------------------------------------------- 参数与触发


def _exception_trigger(op: Operation, ctx: LiveContext) -> tuple[Operation, dict[str, Any] | None]:
    """把异常变体的参数顶到受控站真会拒绝的取值上。

    返回（要构造的操作，改动说明）。说明里的 ``from`` 取自
    :func:`effective_params`（catalog 缺省值 + 场景参数），这样「原始取值」才是
    构造那一帧真正用到的值，而不是场景没写时的一片空白。
    """
    if op.variant is not Variant.EXCEPTION:
        return op, None
    hit = _TRIGGERS.get(op.op)
    if hit is None:
        return op, {
            "params": {},
            "reason": (
                "这个操作的参数受控站不做合法域校验（时钟同步那七个字节的"
                "日/月/年超范围照收），顶不出否定确认，"
                "应答形态以受控站实际给出的为准"
            ),
        }
    push, gist = hit
    params = effective_params(ctx, op)
    moved = replace(op, params={**op.params, **push})
    return moved, {
        "params": {name: {"from": params.get(name), "to": value} for name, value in push.items()},
        "reason": f"{gist} → 受控站回 0x6F（UkIOA 的否定确认，原样回显这条 ASDU），"
        "错误应答由设备产生",
    }


def _codec_frame(ctx: LiveContext, op: Operation) -> bytes:
    """本仓 codec 造出的那一帧请求（异常变体顶过的参数已并进字节）。"""
    if ctx.adapter is None:
        raise LiveUnavailableError("IEC 104 的 live 路径需要适配器造请求字节")
    return ctx.adapter.build(op, ctx.build).payload


# ---------------------------------------------------------------- 服务端


class Iec104LiveServer(DeviceServer):
    """命名空间里的自研受控站。

    公共地址**不跟 ``unit_id`` 走**，恒取 :data:`COMMON_ADDRESS`（1）：适配器
    写请求时用的就是布局缺省的那一个值，而 DNP3 那边链路地址与单元号同源的做
    法在 104 上没有对应参数可取（``unit_id`` 是 Modbus 一脉的口径）。改成别的
    值会让每条请求都撞上一条 0x6E（UkComAdrASDU），数据集里就只剩拒绝。
    """

    def __init__(self, config: DeviceConfig) -> None:
        self.config = config
        self._server = server.Iec104SlaveServer(
            host=config.listen_ip or "0.0.0.0",
            port=config.port or server.DEFAULT_PORT,
            address=COMMON_ADDRESS,
        )

    def start(self) -> None:
        self._server.start()

    def stop(self) -> None:
        self._server.stop()

    def describe(self) -> dict[str, Any]:
        return {
            "backend": "icsgen 自研",
            "port": self._server.port,
            "common_address": self._server.address,
            "dictionary": server.describe_dictionary(self._server.data),
        }


# ---------------------------------------------------------------- 客户端


class _MasterClient:
    """主站侧：本仓 codec 造整帧，经真 TCP 连接发出，等受控站回话。

    一个实例一条连接，整个会话共用 —— 抓下来的 pcap 因此是一条完整的真会话：
    真握手、真 ACK、真临时端口。帧按 :mod:`.framing` 的 ``len`` 字段从流里切，
    半包等下一批字节、粘包留在 :attr:`_pending` 里 —— 受控站严格一问一答，正
    常情况下这个队列永远只有一帧，留着是为了万一超发时不把多出来的帧丢在
    内核缓冲里（那会被下一次交互读成「这一问的应答」，一次错位就错到结尾）。
    """

    level = "codec"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self._sock: socket.socket | None = None
        self._buffer = bytearray()
        self._pending: list[bytes] = []

    def connect(self) -> None:
        target = (self.ctx.topology.dst_ip, self.ctx.spec.dport)
        try:
            sock = socket.create_connection(
                target,
                timeout=RESPONSE_TIMEOUT,
                source_address=(self.ctx.topology.src_ip, 0),
            )
        except OSError as exc:
            raise LiveUnavailableError(
                f"连不上 {target[0]}:{target[1]}：{exc}"
                "（受控站没在监听，或拓扑里的地址没配到网卡上）"
            ) from exc
        # 一问一答的小帧不能被 Nagle 攒着：合并会让窗口配对把两次交互读成一次
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._sock = sock

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._sock is None:
            raise LiveUnavailableError("IEC 104 会话还没建立，先 open()")
        target, trigger = _exception_trigger(op, ctx)
        frame = _codec_frame(ctx, target)
        metadata: dict[str, Any] = {"live_level": self.level}
        if trigger:
            metadata["exception_trigger"] = trigger
        self._sock.sendall(frame)
        if not op.expect_response:
            return DriveResult(request=frame, metadata=metadata)
        if op.variant is Variant.MALFORMED:
            # 长度在撒谎的那一帧切出来装不下 ASDU 头，受控站答不了（合成侧
            # 同样没有预期字节，见 :meth:`.adapter.Iec104Adapter.build_response`）
            metadata["server_silent"] = True
            return DriveResult(
                request=frame,
                note="畸形帧的 APDU 长度字段在撒谎，受控站解不出 ASDU 头就不回话",
                metadata=metadata,
            )
        try:
            response = self._next_frame()
        except (OSError, ValueError) as exc:
            # TimeoutError 是 OSError 的子类：等满 RESPONSE_TIMEOUT 就是受控站对
            # 这一帧不回话（未定义的 U 帧功能位组合之类），而不是链路慢
            metadata["server_silent"] = True
            return DriveResult(
                request=frame,
                note=(
                    f"受控站在 {RESPONSE_TIMEOUT}s 内没给出可解析的应答："
                    f"{type(exc).__name__}: {exc}"
                ),
                metadata=metadata,
            )
        metadata.update(
            {f"response_{name}": value for name, value in _frame_facts(response).items()}
        )
        return DriveResult(request=frame, metadata=metadata)

    def _next_frame(self) -> bytes:
        """从流里取下一整帧；半包继续等，多出来的帧排队留给下一次交互。"""
        sock = self._sock
        if sock is None:
            raise LiveUnavailableError("IEC 104 会话已经断了")
        while not self._pending:
            chunk = sock.recv(RECV_CHUNK)
            if not chunk:
                raise ValueError("连接被对端关闭，没有等到应答")
            self._buffer += chunk
            try:
                self._pending.extend(framing.take_frames(self._buffer))
            except ValueError:
                # 启动字符对不上号（上一帧的长度字段撒谎导致切点错位）：与受控
                # 站同口径，不猜下一帧从哪儿开始，丢掉重找帧头
                self._buffer.clear()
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


# ---------------------------------------------------------------- 解释


def _frame_facts(frame: bytes) -> dict[str, Any]:
    """一帧的客观事实：APCI 格式 + 序号 + ASDU 头 + 体。

    不成形的字节不抛：记一条 ``unparsed`` 就返回。畸形帧是数据集的一部分，解
    释器不能因为读到一帧怪东西就把整次生成抹掉。取值全部是整数/字符串/布尔，
    体那一段转成十六进制串 —— 这些字段要原样进 ``manifest.json``。
    """
    try:
        parsed = framing.parse_frame(frame)
    except ValueError:
        return {"unparsed": frame[:32].hex()}
    kind = int(parsed["type"])
    facts: dict[str, Any] = {
        "kind": _KIND_NAMES.get(kind, "?"),
        "apdu_len": int(parsed["apdu_len"]),
        "frame_length": int(parsed["frame_length"]),
        "trailing": int(parsed["trailing"]),
    }
    if kind == framing.TYPE_U:
        func = int(parsed["function"] or 0)
        facts["function"] = func
        facts["function_name"] = U_FRAME_NAMES.get(func, f"0x{func:02X}")
        return facts
    facts["ns"] = parsed["ns"]
    facts["nr"] = parsed["nr"]
    if kind == framing.TYPE_S:
        return facts
    asdu = bytes(parsed["asdu"] or b"")
    try:
        head = server.parse_asdu(asdu)
    except ValueError:
        facts["asdu_hex"] = asdu.hex()
        return facts
    facts.update(
        {
            "type_id": head.type_id,
            "type_name": TYPE_ID_NAMES.get(head.type_id, f"0x{head.type_id:02X}"),
            "cause": head.cause,
            "cause_name": _cause_name(head.cause),
            "negative": head.negative,
            "test": head.test,
            "vsq": head.vsq,
            "object_count": head.object_count,
            "sequential": head.sequential,
            "origin": head.origin,
            "common_address": head.common_address,
            "ioa": head.ioa,
            "body": head.body.hex(),
        }
    )
    return facts


def _cause_name(cause: int) -> str:
    """COT 字节 → tshark Info 列那种短名（``ActCon`` / ``UkIOA_NEGA`` / ``ActCon_TEST``）。

    与 :func:`icsgen.protocols.iec104.inspect._cause_text` 是同一份信息，只是
    换成工具的字形：本机实测只见过 P/N 与测试位**单独**置位的样子（否定确
    认 ``Uk*_NEGA``、测试帧 ``Act_TEST``），两位齐时按 NEG 在前 TEST 在后拼，
    与 tshark 分行显示的顺序一致（这一种没有实测样本）。
    """
    reason = cause & CAUSE_REASON_MASK
    if INRO_FIRST_GROUP <= reason <= 36:
        name = f"Inro{reason - INRO_FIRST_GROUP + 1}"
    else:
        name = CAUSE_NAMES.get(reason, f"Unknown ({reason})")
    flags = []
    if cause & CAUSE_NEGATIVE:
        flags.append("NEGA")
    if cause & CAUSE_TEST:
        flags.append("TEST")
    return f"{name}_{'_'.join(flags)}" if flags else name


class Iec104Endpoint:
    """IEC 60870-5-104 的 live 对端。"""

    protocol = "iec104"
    transports = ("tcp",)

    def __init__(self) -> None:
        self._client: _MasterClient | None = None

    def supports(self, transport: str) -> bool:
        return transport == "tcp"

    def bpf(self, op: Operation | None, topo: Topology, spec: TransportSpec) -> str:
        return default_bpf(op, topo, spec)

    def open(self, ctx: LiveContext) -> None:
        client = _MasterClient(ctx)
        client.connect()
        self._client = client

    def drive(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._client is None:
            raise LiveUnavailableError("IEC 104 的 live 会话还没建立，先 open()")
        return self._client.exchange(op, ctx)

    def close(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            client.close()

    def make_server(self, config: DeviceConfig) -> DeviceServer:
        return Iec104LiveServer(config)

    def explain(self, kind: str, expected: bytes | None, observed: bytes | None) -> dict[str, Any]:
        """把「本仓预期与线上抓到的不一样」落到 IEC 104 的层上。

        差异可能出在四处：APCI 格式（I/S/U）、序号、ASDU 头（typeId / 传送原
        因 / 公共地址 / 信息对象地址）、对象体的字节。格式与地址不一样说明连
        「这是同一问一答」都谈不上；只有 COT 与体不一样，语义仍是受控站按点表
        给的 —— 最常见的一种是被拒成 0x6F 的否定确认，那不代表这次交互走歪了。
        """
        if expected is None:
            # 本仓造不出这一侧的字节（S 帧、畸形帧、未定义 U 帧组合都没有预
            # 期应答）：链路上那份仍是事实，但「没有预期」本身就得留话
            return {f"{kind}_deviation": "本仓没有这一侧的预期字节，只记录链路上实际抓到的"}
        if observed is None:
            return {}
        want, got = _frame_facts(expected), _frame_facts(observed)
        facts: dict[str, Any] = {
            f"{kind}_observed": dict(got),
            f"{kind}_apci_matches": want.get("kind") == got.get("kind"),
            f"{kind}_app_matches": all(want.get(name) == got.get(name) for name in _APP_KEYS),
        }
        facts[f"{kind}_deviation"] = _deviation(want, got)
        return facts


def _deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """一句话讲清预期与线上的区别在哪一层。"""
    if "unparsed" in want or "unparsed" in got:
        return "有一侧不是本仓认得的 IEC 104 帧，只能整帧比"
    if want.get("kind") != got.get("kind"):
        return f"APCI 格式不同：预期 {want.get('kind')} 帧，线上 {got.get('kind')} 帧"
    if want.get("kind") == "U":
        return _u_deviation(want, got)
    if want.get("trailing") or got.get("trailing"):
        return _length_deviation(want, got)
    if want.get("type_id") != got.get("type_id"):
        return (
            f"类型标识不同：预期 {want.get('type_name')}({want.get('type_id')})，"
            f"线上 {got.get('type_name')}({got.get('type_id')})"
        )
    if want.get("cause") != got.get("cause"):
        return (
            f"传送原因不同：预期 {want.get('cause_name')}"
            f"({want.get('cause'):#04x})，线上 {got.get('cause_name')}"
            f"({got.get('cause'):#04x}){_cause_reason(got)}"
        )
    if want.get("asdu_hex") is not None or got.get("asdu_hex") is not None:
        return f"ASDU 装不下九字节的头：预期 {want.get('asdu_hex')}，线上 {got.get('asdu_hex')}"
    if want.get("common_address") != got.get("common_address"):
        return (
            f"公共地址不同：预期 {want.get('common_address')}，"
            f"线上 {got.get('common_address')}"
        )
    if want.get("ioa") != got.get("ioa"):
        return (
            f"信息对象地址不同：预期 {want.get('ioa')}，线上 {got.get('ioa')}"
            "（否定确认是原样回显，发出去顶过哪个地址就回显哪个）"
        )
    if want.get("body") != got.get("body"):
        return (
            f"头一致而对象体不同：预期 {want.get('body')}，线上 {got.get('body')}"
            "（取值由受控站按点表给，回显的限定符是这一次实际收到的）"
        )
    if want.get("ns") != got.get("ns") or want.get("nr") != got.get("nr"):
        return (
            f"应用层一字不差而序号不同：预期 N(S)={want.get('ns')} N(R)={want.get('nr')}，"
            f"线上 N(S)={got.get('ns')} N(R)={got.get('nr')}"
            "（N(S) 取事务号低 15 位，链路上那一份才是事实）"
        )
    return "帧一字不差"


def _u_deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """U 帧只看功能位组合：那四个字节之外没有别的信息。"""
    if want.get("function") == got.get("function"):
        return "U 帧一字不差"
    return f"功能位组合不同：预期 {want.get('function_name')}，线上 {got.get('function_name')}"


def _length_deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """长度字段撒谎的那一档：声明值与实际字节数对不上。"""
    return (
        f"APDU 长度字段与实际字节数不符：预期声明 {want.get('apdu_len')}"
        f"（尾随 {want.get('trailing')} 字节），线上声明 {got.get('apdu_len')}"
        f"（尾随 {got.get('trailing')} 字节）"
        "—— tshark 对这种帧报 Invalid Apdulen 并置 _ws.malformed，正是畸形变体"
        "要的形态"
    )


def _cause_reason(got: Mapping[str, Any]) -> str:
    """把线上那个 COT 翻成人话：四种未知码各对应受控站的哪一道关卡。"""
    reason = int(got.get("cause") or 0) & CAUSE_REASON_MASK
    if not got.get("negative"):
        return ""
    gist = {
        44: "类型标识不在受理表里",
        45: "传送原因与类型不配（或请求自己带了 P/N 位）",
        46: "公共地址不是本从站",
        47: "信息对象地址不在点表里，或对象体长度/个数与该类型不符",
    }.get(reason)
    return f"（受控站拒绝：{gist}）" if gist else ""


register_endpoint("iec104", Iec104Endpoint)
