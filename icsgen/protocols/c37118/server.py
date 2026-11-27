"""自研 IEEE C37.118 PMU（同步相量测量装置）：真 TCP 4712 监听 + 命令触发的发布。

外部没有可用的纯 Python C37.118 设备栈（计划第四节据此裁定自研），所以两端都落在
「自研对端复用本仓 codec」那一档：帧字节仍由
:class:`icsgen.protocols.c37118.adapter.C37118Adapter` 编（形状、FLAGS、时间标签
全部与 catalog 同源），**但这条命令落不落到设备上、紧接着发哪一帧，由这台设备自己
的表与状态说了算** —— 不是查一张「命令 → 帧」的硬表。

角色与「应答」的形状
====================

PMU 是服务端（监听 4712），数据中心 PDC 是客户端。C37.118 没有请求—应答配对：帧里
既没有事务号，命令帧也没有「应答」这一说 —— PMU 收到命令之后发的是**另一帧型的
帧**（收到 send CFG-2 发 CONFIG-2，收到 data transmission on 推 DATA）。所以本设备
的裁决接口 :func:`decide` 输入一帧命令、输出「这台设备因此要做的事」，字节由
:meth:`PmuDevice.answer` 现造。UDP 4713 上只有发布方向、没有命令入口（见
:mod:`icsgen.live.endpoints.c37118` 模块头的「UDP 为什么不在 live 里」）。

受理判定（每一条都给出线上形态）
================================

* 同步字不对、帧型不是 Command Frame、命令字读不出来 → 当噪声丢掉，不回话；
* ``idcode`` 既不是本装置的 :attr:`PmuState.address` 也不是 65535（「广播到本链路上
  所有 PMU」，规范里就是这一档）→ 这一条命令不是对我说的，静默。边界变体把
  ``idcode`` 顶到上界 65535 恰好落在广播档上，所以照样受理；
* CMD 1 = 停流：``transmitting`` 置否，**自检故障一并清除**（真装置把「数据流关掉」
  当作一次重新整备）；
* CMD 2 = 开流：``transmitting`` 置真，紧接着推**一帧** DATA；
* CMD 3 / 4 / 5 = 分别发 HEADER / CONFIG-1 / CONFIG-2；HEADER 的 CMDWORD 填的
  就是把要它来的那一条命令号（3），与规范里「HEADER 说明它是应答哪条命令」一致；
* CMD 6（send CFG-3）：本装置没有 CONFIG-3 —— 不回话，并**锁存一条自检故障**，
  此后这条连接上的每一帧 DATA 都自报不可信（FLAGS 的 status=3 + sync 置位，
  TIMEQAL 换成 0x0F「Clock failure, time not reliable」），直到 CMD 1 清除；
* CMD 8（extended frame）与保留码（0x0000 / 0x0007 / 0x1000 以上）：规范没给它们
  定义动作 → 静默。tshark 对 0x0007 念 ``reserved codes`` 而不报 expert（实测），
  所以「非法命令」在这套协议里的线上形态就是**没有回话**，不是错误应答。

状态按连接分开（``transmitting`` / ``faulted`` 都是 :class:`PdcLink` 的），配置表与
时钟是设备全局的 —— 一条 TCP 连接就是一个 PDC 的订阅，另一台数据中心问了不该看到
这一台开着的流。

⚠️ **每次受理 CMD 2 只推一帧 DATA**（真 PMU 按 FOM 连续推流，10..60 帧/秒）。理由是
live 侧的：抓包窗口靠 250 ms 静默切分，一路不停的流会把窗口顶到硬超时，一帧一窗口
才切得开。这条与「HEADER 的 CMDWORD 回指命令号」一起登记为已知偏差，见
:mod:`icsgen.live.endpoints.c37118` 的模块头。
"""

from __future__ import annotations

import contextlib
import socket
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from ...spec.model import Operation, Variant
from ..base import BuildContext
from . import framing
from .adapter import FRAME_KNOBS, load_c37118_adapter
from .inspect import COMMAND_NAMES
from .layouts import SHAPE_PARAMS

#: 默认监听端口（C37.118 的 TCP 端口，tshark 只在这个端口上深解）
DEFAULT_PORT = 4712

# ---- 命令字（逐字对照 tshark 念出来的名字，见 inspect.COMMAND_NAMES）----
CMD_DATA_OFF = 0x0001
CMD_DATA_ON = 0x0002
CMD_GET_HEADER = 0x0003
CMD_GET_CONFIG_1 = 0x0004
CMD_GET_CONFIG_2 = 0x0005
CMD_GET_CONFIG_3 = 0x0006
CMD_EXTENDED = 0x0008

#: 「广播到本链路上所有 PMU」的那一档数据流标识
BROADCAST_IDCODE = 0xFFFF

#: 故障锁存之后 DATA 自报不可信的那两位（与适配器异常变体用的同值）
FAULT_STATUS = 0x3  # PMU error (do not use values)
FAULT_SYNC = 0x1
#: 故障锁存之后 TIMEQAL 换成的质量码：失锁了就不能再报 clock locked
FAULT_TIMEQAL = framing.TQ_CLOCK_FAILURE

#: 出厂时钟的 UTC 秒（与 catalog 里 ``soc`` 的缺省同源，两个缺省不会来自两处）
DEFAULT_SOC = 1217606479
#: 发布节奏没能从 CONFIG 读到 FOM 时的兜底（每秒帧数）
DEFAULT_FOM = 50

#: 设备发布的四种帧 → catalog 里的操作名（字节复用本仓 codec，取值来自设备的表）
_PUBLISH_OPS: dict[str, str] = {
    "data": "c37118.data_frame",
    "header": "c37118.header_frame",
    "config_1": "c37118.config_frame_1",
    "config_2": "c37118.config_frame_2",
}


# ---------------------------------------------------------------- 状态


@dataclass
class PmuState:
    """这台 PMU 自己的表：配置、测量值、时钟。

    配置表就是 CONFIG 帧的内容来源，同时**决定 DATA 的形状** —— 那三个计数与
    CFGDATFW 只存在于 CONFIG 帧里（DATA 不自描述），两张表分家就会让 tshark
    整帧不深解（实测），所以 DATA 的形状只能从 :attr:`config` 取。
    """

    #: 本装置的数据流标识（命令帧的 ``idcode`` 与它相符、或是广播档才受理）
    address: int = framing.DEFAULT_IDCODE
    soc: int = DEFAULT_SOC
    fracsec: int = 0
    #: 已发出的帧数（只为 :meth:`C37118PmuServer.describe` 服务，不参与判定）
    published: int = 0
    #: CONFIG-1 / CONFIG-2 的内容表（含形状与 FOM）
    config: dict[str, Any] = field(default_factory=dict)
    #: DATA 的载荷表（相量、模拟量、数字状态字、频率）
    measurements: dict[str, Any] = field(default_factory=dict)
    #: HEADER 里属于设备自己的那两个字（STATWS / FRAMESIZE）
    header: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def factory_reset(cls, adapter: Any, **overrides: Any) -> "PmuState":
        """按 catalog 的缺省取值起一张出厂表。

        ✅ 这就是「自研对端复用本仓 codec」的落点：出厂值与合成预期同源，
        于是设备上真发出来的帧与 :meth:`build` 出来的预期只有在**该由设备说话**
        的地方不同（时标、故障位），不会在缺省数值上漂移。
        """
        table = {
            "config": _catalog_table(adapter, "c37118.config_frame_2"),
            # 测量表只留**内容**：形状那四个计数属于配置表（DATA 按 CONFIG
            # 解），时标那五个旋钮属于设备时钟 —— 两张表都带着 catalog 缺省的
            # num_phasors / soc，直接 update 会把设备自己的配置表与时标盖掉
            "measurements": _only_content(_catalog_table(adapter, "c37118.data_frame")),
            "header": _only_content(_catalog_table(adapter, "c37118.header_frame")),
        }
        address = int(table["config"]["idcode"])
        kwargs = {"address": address}
        kwargs.update({key: dict(value) for key, value in table.items()})
        for name, value in overrides.items():
            if name in kwargs and isinstance(kwargs[name], dict):
                kwargs[name].update(value)
            else:
                kwargs[name] = value
        return cls(**kwargs)

    def shape(self) -> dict[str, Any]:
        """DATA 与 CONFIG 必须共用的那几个形状参数。"""
        return {key: self.config[key] for key in SHAPE_PARAMS if key in self.config}

    def tick(self) -> dict[str, Any]:
        """取本次发布的时标并把时钟推到下一拍（步长 = 1e6 / FOM 微秒）。"""
        soc, fracsec = self.soc, self.fracsec
        self.published += 1
        fom = int(self.config.get("fom") or DEFAULT_FOM) or DEFAULT_FOM
        timebase = int(self.config.get("timebase") or 1_000_000) or 1_000_000
        fracsec += timebase // fom
        if fracsec >= timebase:
            fracsec %= timebase
            soc = (soc + 1) & 0xFFFFFFFF
        self.soc, self.fracsec = soc, fracsec
        return {"idcode": self.address, "soc": soc, "fracsec": fracsec}

    def frame(
        self,
        adapter: Any,
        layout: str,
        *,
        faulted: bool = False,
        header_command: int | None = None,
    ) -> bytes:
        """按设备自己的表造一帧发布的字节。

        叠放顺序是「内容表 → 设备时钟 → 故障位」：时标只认 :meth:`tick`（请求
        里顶到多少不算数），而故障位是这台装置的状态，比谁都可能给的参数都大。

        ``faulted`` 是**这条连接**的状态（:attr:`PdcLink.faulted`），不是全局的 ——
        DATA 自报不可信只对被 CFG-3 问过的那台数据中心成立。
        """
        params: dict[str, Any] = {}
        if layout == "data":
            params.update(self.shape())
            params.update(self.measurements)
        elif layout == "header":
            params.update(self.header)
            if header_command is not None:
                # HEADER 的 CMDWORD 回指把它要来的那条命令（规范里 HEADER 就是
                # 为某条命令而发的）
                params["command"] = header_command
        else:
            params.update(self.config)
        params.update(self.tick())
        if faulted:
            if layout == "data":
                params["status"] = FAULT_STATUS
                params["sync"] = FAULT_SYNC
            # 配置帧与 HEADER 不带 FLAGS，失锁这件事只写在时间标签里
            params["timeqal"] = FAULT_TIMEQAL
        op = Operation(op=_PUBLISH_OPS[layout], variant=Variant.NORMAL, params=params)
        return adapter.build(op, BuildContext(transport="tcp")).payload


@dataclass
class PdcLink:
    """一条 TCP 连接（一个 PDC 订阅）的状态。

    出厂副本 :meth:`clone` 给新连接 —— 真装置不会把上一台数据中心的流开状态
    留给下一台，故障锁存同理。
    """

    #: 数据流是否开着（CMD 2 置真、CMD 1 置假）
    transmitting: bool = False
    #: 自检故障锁存（CMD 6 置真、CMD 1 清除）
    faulted: bool = False
    #: 这条连接受理过的命令数（只为排障与 describe）
    served: int = 0
    #: 最后收到的那个命令字（metadata 与 describe 里指认「这一帧是谁问的」）
    last_command: int | None = None

    def clone(self) -> "PdcLink":
        """新连接的起点：没开流、没故障。"""
        return PdcLink()


# ---------------------------------------------------------------- 裁决


@dataclass(frozen=True)
class Decision:
    """一帧命令换来什么判决。

    ``served`` 说的是「命令落到了设备的动作上」；``publish`` 是紧接着要发的那
    一帧（布局名），``None`` 就是**不回话** —— 这套协议里「命令没被实行」的
    线上形态本来就只有沉默，没有错误应答。
    """

    served: bool = True
    reason: str = ""
    publish: str | None = None
    #: 受理后这两个状态位改成什么（None = 不动）
    transmitting: bool | None = None
    faulted: bool | None = None


REFUSE = Decision(served=False)


def _refuse(reason: str, **effects: Any) -> Decision:
    return Decision(served=False, reason=reason, **effects)


#: 命令字 → 判决（不改状态的那部分）。故障锁存与开流标志在 :data:`_EFFECTS` 里。
_COMMANDS: dict[int, Decision] = {
    CMD_DATA_OFF: Decision(
        reason="停流：transmitting 置否，自检故障一并清除",
        transmitting=False,
        faulted=False,
    ),
    CMD_DATA_ON: Decision(
        reason="开流：transmitting 置真，紧接着推一帧 DATA",
        publish="data",
        transmitting=True,
    ),
    CMD_GET_HEADER: Decision(reason="要 HEADER：发一帧 Header Frame", publish="header"),
    CMD_GET_CONFIG_1: Decision(reason="要 2005 版配置：发一帧 Configuration Frame 1", publish="config_1"),
    CMD_GET_CONFIG_2: Decision(reason="要 2011 版配置：发一帧 Configuration Frame 2", publish="config_2"),
    CMD_GET_CONFIG_3: _refuse(
        "本装置没有 CONFIG-3（tshark 也不深解帧型 5）：不回话，并锁存一条自检故障",
        faulted=True,
    ),
    CMD_EXTENDED: _refuse("本装置没实装扩展命令：不回话"),
}


def command_word(info: Mapping[str, Any]) -> int:
    """命令帧体里的那两个字（CMDWORD，大端）。"""
    body = bytes(info["body"])  # type: ignore[arg-type]
    if len(body) < 2:
        raise ValueError(f"命令帧体只有 {len(body)} 字节，读不出 16 位命令字")
    return int.from_bytes(body[:2], "big")


def command_label(word: int) -> str:
    """命令字的说法：离散值查 tshark 那张表，区间值按 tshark 的念法补。"""
    named = COMMAND_NAMES.get(word)
    if named is not None:
        return named
    if 0x0100 <= word <= 0x0FFF:
        return "user designation"
    return "reserved codes"


def decide(info: Mapping[str, Any], state: PmuState) -> Decision:
    """已解析的命令帧 → 判决（不改状态、不造字节，方便单测逐条钉）。

    判决不看连接状态：这套协议里每一条命令的动作都是幂等的（开流就是推一帧、
    停流就是停），所以 :class:`PdcLink` 只用来记受理之后的结果。
    """
    if int(info["frtype"]) != framing.FT_COMMAND:
        return _refuse(
            f"帧型是 {info['frtype']}（Command Frame 才是发给 PMU 的命令）：本装置不听"
        )
    idcode = int(info["idcode"])
    if idcode not in (state.address, BROADCAST_IDCODE):
        return _refuse(
            f"数据流标识 {idcode} 既不是本装置（{state.address}）也不是广播（{BROADCAST_IDCODE}）"
        )
    try:
        word = command_word(info)
    except ValueError as exc:
        return _refuse(str(exc))
    hit = _COMMANDS.get(word)
    if hit is None:
        return _refuse(f"命令字 0x{word:04X}（{command_label(word)}）本装置没有定义动作：静默")
    return hit


def parse_command(raw: bytes, state: PmuState) -> tuple[Decision, Mapping[str, Any]]:
    """字节 → （判决，解析出的公共结构）。结构不符时判决是「丢弃」。"""
    try:
        info = framing.parse_frame(raw)
    except ValueError as exc:
        return _refuse(f"不是合法的一帧 C37.118：{exc}"), {}
    return decide(info, state), info


# ---------------------------------------------------------------- 设备


class PmuDevice:
    """这台 PMU 的裁决核心：出厂表 + 每连接的订阅状态 + 复用本仓 codec 造字节。

    :meth:`answer` 是 :class:`C37118PmuServer` 与单测共用的唯一入口 —— 真套接字
    那层只是把它的字节送出去。
    """

    def __init__(self, state: PmuState | None = None, *, adapter: Any = None) -> None:
        self.adapter = adapter if adapter is not None else load_c37118_adapter()
        self.state = state if state is not None else PmuState.factory_reset(self.adapter)
        self.lock = threading.Lock()

    def link(self) -> PdcLink:
        """新连接用的出厂订阅状态。"""
        return PdcLink()

    def answer(self, raw: bytes, link: PdcLink) -> tuple[Decision, list[bytes]]:
        """一帧命令 → （判决，设备因此要发的帧）。"""
        decision, info = parse_command(raw, self.state)
        if not info:
            return decision, []
        word = command_word(info) if int(info["frtype"]) == framing.FT_COMMAND else None
        with self.lock:
            link.served += 1
            link.last_command = word
            if decision.transmitting is not None:
                link.transmitting = decision.transmitting
            if decision.faulted is not None:
                link.faulted = decision.faulted
            if not decision.served or decision.publish is None:
                return decision, []
            frames = [
                self.state.frame(
                    self.adapter,
                    decision.publish,
                    faulted=link.faulted,
                    header_command=word,
                )
            ]
        return decision, frames


# ---------------------------------------------------------------- 服务端


class C37118PmuServer:
    """自研 PMU：真 TCP 4712 监听，一帧命令换这台设备要发的帧。

    与 :class:`icsgen.protocols.hartip.server.HartipDeviceServer` 同一个用法：
    :meth:`PmuDevice.answer` 是裁决核心，:meth:`start` 把同一套判定架到真套接字上。
    只监听 TCP —— UDP 4713 是发布方向的数据通道，本装置不在那里听命令。
    """

    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = DEFAULT_PORT,
        device: PmuDevice | None = None,
        state: PmuState | None = None,
    ) -> None:
        self.host = host
        self.device = device if device is not None else PmuDevice(state)
        self.state = self.device.state
        self._requested_port = int(port)
        self._port = 0
        self._running = threading.Event()
        self._listen: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        #: 活着的连接（describe 里报「几台数据中心在看着这台装置」）
        self._links: list[PdcLink] = []

    @property
    def port(self) -> int:
        """实际监听端口（传 0 时由内核分配，供测试取用）。"""
        return self._port or self._requested_port

    # ------------------------------------------------------------ 监听

    def start(self) -> "C37118PmuServer":
        """起真监听，绑定成功才返回。"""
        self._running.set()
        try:
            self._start_tcp()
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
        self._port = sock.getsockname()[1]
        self._listen.append(sock)
        self._spawn(self._accept_loop, sock)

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
        """一条 TCP 连接 = 一个 PDC 订阅：状态从出厂那份开始。"""
        link = self.device.link()
        buffer = bytearray()
        with self._track(link), contextlib.closing(conn):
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
                    # frsize 在撒谎：不猜下一帧从哪儿开始，丢掉重找
                    buffer.clear()
                    continue
                for frame in frames:
                    for reply in self.device.answer(frame, link)[1]:
                        try:
                            conn.sendall(reply)
                        except OSError:
                            return

    @contextlib.contextmanager
    def _track(self, link: PdcLink) -> Any:
        """连接活着的时候把它记进 :attr:`_links`（只为 describe 服务）。"""
        with self.device.lock:
            self._links.append(link)
        try:
            yield
        finally:
            with self.device.lock:
                if link in self._links:
                    self._links.remove(link)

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
        with self.device.lock:
            self._links.clear()
        self._port = 0

    def describe(self) -> dict[str, Any]:
        """给就绪行用的状态快照（不参与任何判定）。"""
        with self.device.lock:
            links = [dict(_link_view(link)) for link in self._links]
        return {
            "backend": "icsgen 自研",
            "transports": ["tcp"],
            "tcp_port": self._port or self._requested_port,
            "address": self.state.address,
            "commands": sorted(_COMMANDS),
            "silent_commands": [CMD_GET_CONFIG_3, CMD_EXTENDED],
            "shape": self.state.shape(),
            "fom": self.state.config.get("fom"),
            "timebase": self.state.config.get("timebase"),
            "station_name": str(self.state.config.get("station_name", "")),
            "published_frames": self.state.published,
            "peer_links": links,
        }


def _link_view(link: PdcLink) -> dict[str, Any]:
    return {
        "transmitting": link.transmitting,
        "faulted": link.faulted,
        "served": link.served,
        "last_command": link.last_command,
    }


def _catalog_table(adapter: Any, op_name: str) -> dict[str, Any]:
    """catalog 里那条操作的缺省取值表（设备的出厂表就是从这儿来的）。"""
    return dict(adapter.effective_params(Operation(op=op_name, variant=Variant.NORMAL)))


def _only_content(table: Mapping[str, Any]) -> dict[str, Any]:
    """只留内容参数：形状归配置表、时标旋钮归设备时钟。"""
    skip = set(SHAPE_PARAMS) | set(FRAME_KNOBS)
    return {name: value for name, value in table.items() if name not in skip}
