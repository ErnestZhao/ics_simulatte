"""IEEE C37.118（Synchrophasor）的 live 对端：自研 PMU + 本仓 codec 造命令帧。

外部没有可用的纯 Python C37.118 设备栈（计划第四节据此裁定自研），所以两端都落在
「自研对端复用本仓 codec」那一档：命令字节由
:class:`icsgen.protocols.c37118.adapter.C37118Adapter` 编，经**真 TCP 套接字 4712**
发进命名空间里的 :class:`icsgen.protocols.c37118.server.C37118PmuServer`；这台装置
按自己的配置表、时钟与每条连接的订阅状态决定这条命令落不落到动作上、紧接着发哪一帧。
C37.118 在 TCP 上不套任何包装层（与 FINS/TCP 相反），一个段就是一帧，所以设备侧与
客户端侧共用 :func:`icsgen.protocols.c37118.framing.take_frames` 切帧。

角色与方向
==========

PMU = 服务端（设备命名空间里 bind ``dst_ip:4712``），数据中心 PDC = 客户端（宿主侧
bind ``src_ip``）。协议是**单向发布**：帧里没有事务号，命令的「应答」是另一帧型的帧
（收到 send CFG-2 发的是 CONFIG-2），catalog 因此把 `build_response` 做成恒
``None``、场景每条都写 ``expect_response: false``。live 侧沿用这一语义：设备发回来的
那几帧在本产物里记成 ``other``，逐帧事实写进 ``metadata``。

异常从哪来（槽位 = 会话前置，全在抓包窗口之前用真帧铺出来）：

* ``""``（新开一条连接，设备什么都还没干）→ 七条命令的正常变体里那些「问了就有
  回话」的（CMD 3 / 4 / 5）与「停了就算」的 CMD 1；
* ``stream``（前置真发一次 CMD 5，于是这一段 pcap 里先躺着一份 CONFIG-2）→ 四条
  **设备侧帧型**操作（``data_frame`` / ``header_frame`` / ``config_frame_1`` /
  ``config_frame_2``）与 ``data_transmission_on``：DATA 帧不描述自己的规模，tshark
  只按同会话那份 CONFIG 数它的字节，实测错配的后果是「整帧不深解而且一条 expert
  都不报」—— 所以每一段有 DATA 的 pcap 都必须自带 CONFIG；
* ``fault``（前置 CMD 5 + CMD 6，本装置没有 CONFIG-3，于是锁存一条自检故障）→
  ``data_frame`` 的异常变体：设备此后推的每一帧 DATA 都自报不可信（FLAGS 的
  status=3 + sync 置位、TIMEQAL 换成 0x0F），这是**设备状态**给的异常，不是请求里
  的某个字节；
* ``nosupport``（不前置）→ CMD 6 与 CMD 8 的正常变体：规范没给它们在本装置上定义
  动作，线上形态就是**不回话**（异常锁存单独关在这条连接里，别污染别的会话）；
* ``reserved``（不前置）→ 七条命令的 illegal_fc 变体：命令字被适配器换成保留码
  ``0x0007``（:data:`icsgen.protocols.c37118.adapter.RESERVED_COMMAND_CODE`），
  本装置对它没有定义动作 → 同样不回话。tshark 实测念 ``reserved codes`` 且不报
  expert，所以这套协议的「非法命令」在线上的样子就是沉默。

UDP 为什么不在 live 里
======================

UDP 4713 只有发布方向：PMU 往组播 / 单播地址推 DATA，数据中心在那一侧只听不问 ——
协议在 UDP 上没有任何「客户端先发」的报文。而 live 的配对契约
（:func:`icsgen.live.pairing.build_live_artifact`）要求每个窗口里必须有**客户端发出
的应用数据**才能把这一窗切给一条具体操作，否则切出来的 pcap 无法指认是谁问的。所以
`transports` 只声明 ``tcp``，UDP 那份场景继续走构造。这是计划第六节那一类
「不可满足项」，与串口 RTU 同档：不是没做，是这一侧没有请求方。

⚠️ 已知偏差（登记在案，不改设备去凑，:meth:`C37118Endpoint.explain` 分层讲）：

1. **四条设备侧操作的产物载荷是命令帧，不是设备那一帧** —— catalog 把它们建模成
   「设备发出的那一帧」，live 里没有数据中心会发 DATA / CONFIG / HEADER，于是
   :data:`_PROVOKERS` 给出**逼出那一帧的真命令**；设备发回来的那一帧照样落在同一个
   抓包窗口里（角色 ``other``，逐帧事实在 ``metadata``）。与
   :mod:`icsgen.live.endpoints.hartip` 的 ``burst_publish`` 同口径。
2. **时标由设备自己的时钟走，不看请求也不看场景参数** —— 场景给 DATA / CONFIG 写的
   ``fracsec`` 顶值落不进链路上那一帧：装置每发一帧就把时钟推一拍（1e6 / FOM 微秒），
   所以同一份 CONFIG 问第二次拿到的 fracsec 与第一次不同。合成预期按操作参数走，
   两者对不上的是 SOC / 分数秒那 7 个字节。
3. **boundary 层的内容顶值落不到设备上** —— 设备的 DATA 来自它自己的测量表（出厂
   值 = catalog 缺省），boundary 把相量、频率偏差、FLAGS 九位顶到上界这件事只发生在
   合成预期里；tshark 上那两条 Note 级提示（``Data Error flag set`` /
   ``PMU not sync flag set``）因此在 boundary 产物上看不到了，改在**故障槽位**的异常
   产物上看（那里设备是真的自报不可信）。
4. **每次受理 CMD 2 只推一帧 DATA** —— 真 PMU 按 FOM 连续推流（10..60 帧/秒）。抓包
   窗口靠 250 ms 静默切分、硬超时 3 s，一路不停的流会把每个窗口都顶到超时并把后面
   操作的字节吃进来，所以本装置把「开流」实现成「紧接着推一帧」。
5. **HEADER 的 CMDWORD 回指把它要来的那条命令**（这里恒是 3），而 catalog 的缺省是
   4；``frame_size`` / ``status`` 仍按设备表给。tshark 4.4 不深解 HEADER 那三个字
   （只导 ``synphasor.data``），这一位差异只能在本仓预览与 metadata 上看。
"""

from __future__ import annotations

import socket
from typing import Any, Mapping

from ...protocols.c37118 import framing, server
from ...protocols.c37118.layouts import parse_data_flags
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

#: 真套接字等那一帧发布的上限（秒）。同一对 veth 上的 RTT 是微秒量级，等满这个数
#: 就是这台装置对这条命令不回话（保留码、CFG-3、扩展命令都是这一档），不是链路慢
RESPONSE_TIMEOUT = 1.5
#: 判定「设备确实没回话」用的短窗口（秒）：明知它不该答，不能每次都干等 1.5 秒
SILENCE_CONFIRM = 0.25

# ---- 会话槽位：每个名字都是一条真连接，差别在「窗口之前把装置推到哪个状态」 ----
#: 新连接，什么都没干 ——命令层的正常变体
SLOT_IDLE = ""
#: 前置一次 CMD 5：这一段 pcap 里先躺着一份 CONFIG-2，后面的 DATA 才深解得开
SLOT_STREAM = "stream"
#: 前置 CMD 5 + CMD 6 ——自检故障锁存，DATA 自报不可信
SLOT_FAULT = "fault"
#: 本装置没实装的命令（CMD 6 / CMD 8），锁存只留在这条连接里
SLOT_UNSUPPORTED = "nosupport"
#: 保留命令码（illegal_fc 的 0x0007）：不回话，也不该污染别的会话
SLOT_RESERVED = "reserved"

#: 槽位 → 窗口之前要真发的那几帧（(操作名, 附加参数)）。空串键不参与前缀匹配，
#: 由 :func:`_prelude_for` 兜底。
_PRELUDES: dict[str, tuple[tuple[str, dict[str, Any]], ...]] = {
    SLOT_IDLE: (),
    SLOT_UNSUPPORTED: (),
    SLOT_RESERVED: (),
    SLOT_STREAM: (("c37118.get_config_frame_2", {}),),
    SLOT_FAULT: (
        ("c37118.get_config_frame_2", {}),
        ("c37118.get_config_frame_3", {}),
    ),
}

#: 「catalog 把它建模成设备发出的那一帧」的四条操作 → (拿去发的命令, 参数, 缘故)。
#: live 里没有数据中心会发 DATA / CONFIG / HEADER，换成能真发出去的那一问，设备发的
#: 那一帧进同一个窗口（角色 ``other``）。
_PROVOKERS: dict[str, tuple[str, dict[str, Any], str]] = {
    "c37118.data_frame": (
        "c37118.data_transmission_on",
        {},
        "DATA 帧没有对应的请求：线上真发出去的是开流命令 CMD 2，装置紧接着推的那一帧"
        " DATA 在本产物里记为 other（时标按装置自己的时钟，见模块头的偏差 2）",
    ),
    "c37118.header_frame": (
        "c37118.get_header_frame",
        {},
        "HEADER 帧是装置对 send HDR frame（CMD 3）的回答：线上真发出去的是那条命令，"
        "装置推的那一帧 HEADER 在本产物里记为 other",
    ),
    "c37118.config_frame_1": (
        "c37118.get_config_frame_1",
        {},
        "CONFIG-1 帧是装置对 send CFG-1 frame（CMD 4）的回答：线上真发出去的是那条命令，"
        "装置推的那一帧 CONFIG-1 在本产物里记为 other",
    ),
    "c37118.config_frame_2": (
        "c37118.get_config_frame_2",
        {},
        "CONFIG-2 帧是装置对 send CFG-2 frame（CMD 5）的回答：线上真发出去的是那条命令，"
        "装置推的那一帧 CONFIG-2 在本产物里记为 other",
    ),
}

#: 这些命令字会让装置紧接着推一帧（其余都是「问了就没下文」），决定客户端要不要
#: 等 :data:`RESPONSE_TIMEOUT` 还是只做 :data:`SILENCE_CONFIRM` 的静默确认
_PUSHING: frozenset[int] = frozenset(
    {server.CMD_DATA_ON, server.CMD_GET_HEADER, server.CMD_GET_CONFIG_1, server.CMD_GET_CONFIG_2}
)

#: 设备侧帧型的四条操作（catalog 里 ``layout`` 不是 command 的那些）
_DEVICE_OPS = frozenset(_PROVOKERS)


# -------------------------------------------------------------- 槽位与前置


def _slot_for(op: Operation) -> str:
    """这次操作归哪一条真连接（会话前置决定这台装置能给出什么形态的帧）。"""
    name = op.op
    if name in _DEVICE_OPS:
        if name == "c37118.data_frame" and op.variant is Variant.EXCEPTION:
            # 异常形态来自装置的自检故障锁存，不是请求里的某个字节
            return SLOT_FAULT
        return SLOT_STREAM
    if op.variant is Variant.ILLEGAL_FC:
        # 保留码 0x0007 在任何命令上都是「没定义动作」，与它原本替的是哪条命令无关
        return SLOT_RESERVED
    if name == "c37118.get_config_frame_3" or name == "c37118.extended_frame":
        return SLOT_UNSUPPORTED
    if name == "c37118.data_transmission_on":
        # 开流之后装置推的那一帧 DATA 也要能按 CONFIG 深解
        return SLOT_STREAM
    return SLOT_IDLE


def _prelude_for(slot: str) -> tuple[tuple[str, dict[str, Any]], ...]:
    """取这一条会话的前置帧。

    只能比前缀：:func:`icsgen.live.runner._slot_instance` 会给不连续复用的槽位换
    名字（``stream`` 的第二段叫 ``stream2``、空槽位的第二段叫 ``r2``），传进来的
    往往已经不是 :func:`_slot_for` 当初返回的那个串。空串不参与匹配，落到默认档。
    """
    for prefix, frames in _PRELUDES.items():
        if prefix and slot.startswith(prefix):
            return frames
    return _PRELUDES[SLOT_IDLE]


def _jsonable(value: Any) -> Any:
    """写成能进 ``manifest.json`` 的形状：字节域记成十六进制串。

    端点放进 metadata 的值会原样进 manifest，而 manifest 是 JSON —— 站名这类字节
    域照抄进去会让整份数据集落不了盘。
    """
    if isinstance(value, (bytes, bytearray)):
        return "0x" + bytes(value).hex()
    return value


def _frame_for(ctx: LiveContext, op: Operation) -> bytes:
    """按会话上下文造一帧（本协议没有事务号，字节只由操作与参数决定）。"""
    if ctx.adapter is None:
        raise LiveUnavailableError("C37.118 的 live 路径需要适配器造命令字节")
    return ctx.adapter.build(op, ctx.build).payload


def _pushing(frame: bytes) -> bool:
    """这一帧发出去之后，装置会不会紧接着推一帧。"""
    command = _frame_facts(frame).get("command")
    return command in _PUSHING


# ---------------------------------------------------------------- 服务端


class C37118LiveServer(DeviceServer):
    """命名空间里的自研 PMU。

    监听载体只有 TCP（UDP 4713 是发布方向，本装置不在那儿听命令），端口取
    ``spec.dport``（C37.118 的 TCP 端口 4712）。
    """

    def __init__(self, config: DeviceConfig) -> None:
        self.config = config
        self._server = server.C37118PmuServer(
            host=config.listen_ip or "0.0.0.0",
            port=config.port or server.DEFAULT_PORT,
        )

    def start(self) -> None:
        self._server.start()

    def stop(self) -> None:
        self._server.stop()

    def describe(self) -> dict[str, Any]:
        return self._server.describe()


# ---------------------------------------------------------------- 客户端


class _PmuClient:
    """数据中心侧：本仓 codec 造命令帧，经真 TCP 发出，收装置推回来的帧。

    一个实例一条连接：抓下来的 pcap 因此是一条完整真会话（真握手、真 ACK、真临时
    端口）。装置那边的订阅状态（流开没开、故障锁存）按连接记，所以换一条连接就是
    一次干净的接入。
    """

    level = "codec"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self._sock: socket.socket | None = None
        self._buffer = bytearray()
        self._pending: list[bytes] = []

    def connect(self) -> None:
        target = (self.ctx.topology.dst_ip, self.ctx.spec.dport)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(RESPONSE_TIMEOUT)
            sock.bind((self.ctx.topology.src_ip, 0))
            sock.connect(target)
            # 一问一答的小帧不能被 Nagle 攒着：合并会让窗口配对把两次交互读成一次
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError as exc:
            sock.close()
            raise LiveUnavailableError(
                f"连不上 {target[0]}:{target[1]}：{exc}"
                "（PMU 没在监听，或拓扑里的地址没配到网卡上）"
            ) from exc
        self._sock = sock

    def establish(self, slot: str) -> None:
        """按槽位把装置推到这一段会话该有的状态（全部落在抓包窗口之前）。

        与 :mod:`icsgen.live.endpoints.hartip` 的 ``establish`` 同一口径：这些是真帧
        真状态，只是它们的字节归会话前导而不属于任何一条产物。
        """
        for name, extra in _prelude_for(slot):
            sent = _frame_for(self.ctx, Operation(op=name, variant=Variant.NORMAL, params=dict(extra)))
            self._send(sent)
            if _pushing(sent):
                self._read_frame(RESPONSE_TIMEOUT)

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        """发一条命令，收装置因此推的帧，把两侧的事实记进 metadata。"""
        if self._sock is None:
            raise LiveUnavailableError("C37.118 的连接还没建立，先 open()")
        metadata: dict[str, Any] = {"live_level": self.level, "transport": "tcp"}
        provoker = _PROVOKERS.get(op.op)
        if provoker is not None:
            name, extra, reason = provoker
            target = Operation(op=name, variant=Variant.NORMAL, params=dict(extra))
            shape = _provoking_shape(ctx, name, extra)
            shape["reason"] = reason
            metadata["live_shape"] = shape
        else:
            target = op
        sent = _frame_for(ctx, target)
        metadata["sent_frame"] = dict(_frame_facts(sent))
        self._send(sent)
        want_reply = _pushing(sent)
        first = self._read_frame(RESPONSE_TIMEOUT if want_reply else SILENCE_CONFIRM)
        frames = [] if first is None else [first]
        if first is not None and want_reply:
            # 装置多推一帧时不能把晚到的字节留在抓包窗口里，否则下一条操作会读到它
            extra = self._read_frame(SILENCE_CONFIRM)
            if extra is not None:
                frames.append(extra)
        metadata["server_silent"] = not frames
        metadata.update(_reply_facts([_frame_facts(frame) for frame in frames]))
        if provoker is not None:
            # request 留空：本仓这一侧的预期是装置发出的那一帧，让流水线拿它去对照
            # 线上真正抓到的一帧，偏差交给 explain 说清楚
            return DriveResult(request=None, note=provoker[2], metadata=metadata)
        return DriveResult(request=sent, metadata=metadata)

    def _send(self, frame: bytes) -> None:
        if self._sock is None:
            raise LiveUnavailableError("C37.118 的连接还没建立，先 open()")
        try:
            self._sock.sendall(frame)
        except OSError as exc:
            raise LiveUnavailableError(f"命令发不出去：{exc}") from exc

    def _read_frame(self, timeout: float) -> bytes | None:
        """等一帧完整的 C37.118；等满就返回 None（装置对这一条命令不回话）。"""
        if self._sock is None:
            raise LiveUnavailableError("C37.118 的连接还没建立，先 open()")
        if self._pending:
            return self._pending.pop(0)
        self._sock.settimeout(timeout)
        while True:
            try:
                chunk = self._sock.recv(65535)
            except OSError:
                return None
            if not chunk:
                return None
            self._buffer += chunk
            try:
                self._pending.extend(framing.take_frames(self._buffer))
            except ValueError:
                # frsize 在撒谎：不猜下一帧从哪儿开始，丢掉重找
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
    """把逼出装置那一帧的命令写成说明：参数相对 catalog 缺省改了什么。"""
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
    """装置推回来的那些帧：第一条按应答记账，多出来的一律按主动推记账。"""
    out: dict[str, Any] = {}
    if not facts:
        return out
    out["device_frames"] = facts
    out["published_frames"] = len(facts)
    for name, value in facts[0].items():
        out[f"device_{name}"] = value
    return out


# ---------------------------------------------------------------- 解释


#: 判「是不是同一帧」用的字段：帧型 + 命令字（本协议没有事务号，帧型一致而命令字
#: 不同就是两件不同的事）
_HEAD_KEYS = ("frtype", "frame", "command")

#: 帧型（``synphasor.frtype``）的说法，逐字对照 tshark 的列名
_FRAME_NAMES: dict[int, str] = {
    framing.FT_DATA: "Data Frame",
    framing.FT_HEADER: "Header Frame",
    framing.FT_CONFIG_1: "Configuration Frame 1",
    framing.FT_CONFIG_2: "Configuration Frame 2",
    framing.FT_COMMAND: "Command Frame",
    framing.FT_CONFIG_3: "Configuration Frame 3",
}


def _frame_facts(frame: bytes) -> dict[str, Any]:
    """一帧的客观事实：公共头、时标、命令字、DATA 的那两个「不可信」位。

    不成形的字节不抛：记一条 ``unparsed`` 就返回。畸形帧是数据集的一部分，解释器
    不能因为读到一帧怪东西就把整次生成抹掉。
    """
    try:
        info = framing.parse_frame(frame)
    except ValueError as exc:
        return {"unparsed": str(exc), "head": frame[:16].hex()}
    frtype = int(info["frtype"])
    facts: dict[str, Any] = {
        "frtype": frtype,
        "frame": _FRAME_NAMES.get(frtype, f"未知帧型({frtype})"),
        "frsize": int(info["frsize"]),
        "idcode": int(info["idcode"]),
        "soc": int(info["soc"]),
        "fracsec": int(info["fracsec"]),
        "timeqal": int(info["timeqal"]),
        "clock_locked": int(info["timequalindic"]) == framing.TQ_NORMAL,
        "crc_ok": int(info["checksum"]) == int(info["crc_expected"]),
    }
    body = bytes(info["body"])  # type: ignore[arg-type]
    if frtype == framing.FT_COMMAND and len(body) >= 2:
        word = int.from_bytes(body[:2], "big")
        facts["command"] = word
        facts["command_name"] = server.command_label(word)
    if frtype == framing.FT_DATA and len(body) >= 2:
        # 复用 layouts 的拆法（与 tshark 那两条 Note 级提示同一个掩码），不另写一份
        flags = parse_data_flags(int.from_bytes(body[:2], "big"))
        facts["status"] = flags["status"]
        facts["sync"] = flags["sync"]
        facts["cfgchange"] = flags["cfgchange"]
    return facts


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


def _deviation(want: Mapping[str, Any], got: Mapping[str, Any], diff: str) -> str:
    """一句话讲清预期与线上的区别在哪一层。"""
    if "unparsed" in want or "unparsed" in got:
        return "有一侧不是本仓认得的一帧 C37.118，只能整帧比"
    want_type, got_type = int(want.get("frtype") or 0), int(got.get("frtype") or 0)
    if want_type != got_type:
        if want_type != framing.FT_COMMAND and got_type == framing.FT_COMMAND:
            # 四条设备侧操作在 live 里必然走到这一支（模块头偏差 1）
            return (
                f"预期是装置发出的{want.get('frame')}，线上抓到的是数据中心为逼出它而发的"
                f"{got.get('command_name')}命令帧（CMDWORD=0x{got.get('command'):04X}）："
                "这一条操作在 catalog 里建模的是装置那一侧的字节，装置推回来的那一帧"
                "在同一条产物里记为 other，逐帧事实在 metadata"
            )
        return f"帧型不同：预期 {want.get('frame')}，线上 {got.get('frame')}"
    if want.get("command") != got.get("command"):
        return (
            f"命令字不同：预期 0x{want.get('command') or 0:04X}"
            f"（{want.get('command_name')}），线上 0x{got.get('command') or 0:04X}"
            f"（{got.get('command_name')}）"
        )
    return (
        f"帧型与命令字一致而其余字节不同：{diff or '见逐字节差异'}"
        "（时标由装置自己的时钟走，场景给的那个数落不进链路上这一帧）"
    )


class C37118Endpoint:
    """IEEE C37.118 的 live 对端。"""

    protocol = "c37118"
    transports = ("tcp",)

    def __init__(self) -> None:
        self._client: _PmuClient | None = None

    def supports(self, transport: str) -> bool:
        return transport == "tcp"

    def bpf(self, op: Operation | None, topo: Topology, spec: TransportSpec) -> str:
        return default_bpf(op, topo, spec)

    def session_slot(self, op: Operation, spec: TransportSpec) -> str:
        return _slot_for(op)

    def open(self, ctx: LiveContext) -> None:
        client = _PmuClient(ctx)
        client.connect()
        # 故障锁存与「这一段 pcap 里有没有 CONFIG」都不是请求里的字节能决定的，
        # 只能靠窗口之前的真帧（那些字节归会话前导）
        client.establish(ctx.slot)
        self._client = client

    def drive(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._client is None:
            raise LiveUnavailableError("C37.118 的 live 连接还没建立，先 open()")
        return self._client.exchange(op, ctx)

    def close(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            client.close()

    def make_server(self, config: DeviceConfig) -> DeviceServer:
        return C37118LiveServer(config)

    def explain(self, kind: str, expected: bytes | None, observed: bytes | None) -> dict[str, Any]:
        """把「本仓预期与线上抓到的不一样」落到 C37.118 的帧型上。

        差异可能出在三处：帧型（设备侧操作必然走到「预期是 CONFIG/DATA、线上是命令」
        这一支）、命令字、以及帧型与命令字都一致而时标不同。本协议没有事务号，所以
        同帧型同命令字的差异基本都是时钟。
        """
        if expected is None:
            return {f"{kind}_deviation": "本仓没有这一侧的预期字节，只记录链路上实际抓到的"}
        if observed is None:
            return {}
        want, got = _frame_facts(expected), _frame_facts(observed)
        same_shape = all(want.get(key) == got.get(key) for key in _HEAD_KEYS)
        facts: dict[str, Any] = {
            f"{kind}_observed": dict(got),
            f"{kind}_frame_matches": want.get("frtype") == got.get("frtype"),
            f"{kind}_command_matches": want.get("command") == got.get("command"),
        }
        facts[f"{kind}_deviation"] = _deviation(
            want, got, "" if same_shape else _byte_diff(expected, observed)
        )
        return facts


register_endpoint("c37118", C37118Endpoint)
