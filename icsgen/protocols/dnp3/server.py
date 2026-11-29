"""DNP3 从站（Outstation）服务端 —— 带真状态的对象字典与功能码受理判定。

⚠️ 外部没有可用的纯 Python DNP3 从站：``dnp3-python``（ASTSSoftware）的 wheel
最高只到 cp310，本机 Python 3.11 装不上（计划第四节据此裁定自研）。于是这一
份走「自研对端复用本仓 codec」那一档：帧形一律由 :mod:`.framing` 组（CRC、
分块、长度字段都在那儿），本模块只补 framing 没有的两件事 —— **对象字典的真
状态** 与 **这次请求到底受不受理**。应答的 IIN、点数、命令状态都由这里算。

## 每条应答都落在单个传输块里

三轮探针（``.scratch/probe_dnp3.py`` 与它的两个后续）在本机 tshark 4.4 上量
出来的口径：

* 应用段（应用控制 + 功能码 + IIN + 对象）≤ :data:`framing.MAX_CHUNK_DATA`
  = 15 字节时，tshark 逐字段解得干净且一声不响；
* 一旦超过 15 字节就必须分块，而**同一个 TCP 段里**的多块报文 tshark 不做
  应用层续接：8 点的 g1v1 被读成 ``dnp3.al.index`` = 1,2,3,65,16,16,16,16
  （把块 CRC 与块头当数据，而且一条告警都不报），2 点的 g30v5 直接
  ``Unknown Object\\Variation`` + ``Malformed Packet``。

所以对象字典的容量不是随手取的：一个应答能装的点数 =
``(15 - 应用控制 1 - 功能码 1 - IIN 2 - 对象头 5) // 每点字节数``，于是
g1v1 / g10v2（每点 2 字节）3 点、g30v5 / g40v1 / g22v1（每点 6 字节）1 点。
更大的对象得靠跨帧分块（真实 DNP3 的做法），本仓的 framing 与窗口配对都还没有
那一套，一期不做。

## 异常一律由本服务端按对象字典判

IIN2 的三位（位名以本机 ``tshark -V`` 的解译树为准，与
:mod:`icsgen.protocols.dnp3.inspect` 的位表一字不差）：

* ``0x01`` Function Code not implemented —— 功能码不在受理表里；
* ``0x02`` Requested Objects Unknown —— 请求范围里的点一个都没有（越界的指标、
  不存在的类轮询等级）；范围只越一半时仍把有的点回全，同时置这一位；
* ``0x04`` Parameters Invalid or Out of Range —— 限定符读不出，或一次请求带了
  多个对象组（单块预算里装不下两组）。

置任何一位都会带出一条 ``IIN Abnormality``（Warning/Protocol）—— abnormal 层
要的就是这个形态；legit 层的轮询范围因此必须落在字典内。IIN1 的等级位
（0x02 / 0x04 / 0x08）与设备重启位（0x80）**不**带告警，实测过。

## 明确不做的事（与 :mod:`icsgen.protocols.pnio.server` 同一口径）

1. **不做跨帧的分块应答**（理由见上一节，那是 tshark 的解译边界，不是偏好）。
2. **不做事件队列**：类轮询与非请求上报都直接报当前的静态字典，IIN1 的等级位
   按被轮询的那个等级置。做事件队列得先有「变化检测 + 缓冲 + 确认清除」这一整套
   状态机，而 catalog 里没有操作能驱动它 —— 做了也没人喂。
3. **不强制 select-before-operate**：Operate 找不到选中记录时按 DirectOperate
   执行（命令状态字节照回 OPR），而不是拒答。真从站这里两种配置都有，本仓取宽松
   的那一种：会话被按 tier 切成两条时（legit 与 abnormal 各一条真连接），严格的
   那一种会让 abnormal 会话里的 Operate 全部莫名其妙地被拒。
4. **不实现 g12v1（带时延的 CROB）与 g11v1 的应答形式**：tshark 对响应方向的
   g11v1 用的是 Binary Output Change 的品质表（``dnp3.al.ctrlstatus`` 压根不
   填），g12v1 更直接判 Malformed（实测）—— 控制应答因此沿用本仓布局的 g10v2
   输出状态形式，与合成预期同形。
"""

from __future__ import annotations

import contextlib
import socket
import struct
import threading
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from . import framing
from .adapter import MASTER_ADDRESS, OUTSTATION_ADDRESS

#: DNP3 over TCP 的缺省端口（IEEE 1815，与 :mod:`icsgen.protocols.registry` 同口径）
DEFAULT_PORT = 20000

# ---- IIN1 位（IEEE 1815 表 A.12；tshark 逐位解出，都不带告警）----
IIN1_DEVICE_RESTART = 0x80  # 设备需要重启
IIN1_DEVICE_TROUBLE = 0x40  # 设备异常
IIN1_OUTPUTS_LOCAL = 0x20  # 数字输出被就地接管
IIN1_TIME_SYNC = 0x10  # 时间未同步
IIN1_CLASS3_EVENTS = 0x08  # 有 class 3 数据
IIN1_CLASS2_EVENTS = 0x04  # 有 class 2 数据
IIN1_CLASS1_EVENTS = 0x02  # 有 class 1 数据
IIN1_BROADCAST = 0x01  # 收到广播报文

# ---- IIN2 位（IEEE 1815 表 A.13；置位就带出一条 IIN Abnormality）----
IIN2_NO_FUNCTION = 0x01  # Function Code not implemented
IIN2_OBJECT_UNKNOWN = 0x02  # Requested Objects Unknown
IIN2_PARAM_INVALID = 0x04  # Parameters Invalid or Out of Range
IIN2_BUFFER_OVERFLOW = 0x08  # Event Buffer Overflow
IIN2_ALREADY_EXECUTING = 0x10  # Operation Already Executing
IIN2_CONFIG_CORRUPT = 0x20  # Configuration Corrupt

# ---- 对象族（组号 / 本从站实现的变体）----
GROUP_BINARY_INPUT = 1  # g1v1 单点输入
GROUP_BINARY_OUTPUT = 10  # g10v2 二进制输出状态
GROUP_BINARY_OUTPUT_CHANGE = 11  # g11v1 = 无时延的输出命令（请求侧）
GROUP_COUNTER = 22  # g22v1 累计量
GROUP_ANALOG_INPUT = 30  # g30v5 32 位浮点输入
GROUP_ANALOG_OUTPUT = 40  # g40v1 32 位整数输出状态
GROUP_ANALOG_OUTPUT_CONTROL = 43  # g43v5 浮点设定点写入
GROUP_CLASS = 60  # g60v1..v4 = 轮询 class 0..3

#: 限定符：0x01 = 16 位起止指标；0x18 / 0x17 = 1 字节指标前缀 + 条目数；
#: 0x06 / 0x00 = 不带范围字段（整组）
QFI_START_STOP = 0x01
QFI_COUNT_16_INDEX = 0x18
QFI_COUNT_8_INDEX = 0x17
QFI_ASSUMED = (0x00, 0x06)

#: g11v1 的输出命令码（IEEE 1815 表 A.22 短形式）
CODE_CLOSE = 0x01  # 闭合
CODE_TRIP = 0x02  # 断开
CODE_STOP = 0x03  # 不动作
CODE_ACTION_MASK = 0x03  # 低两位才是动作，高位是时延与使能位

#: 控制应答里的命令状态字节（本仓把它写进 g10v2 的取值，见模块开头第 4 条）
CMD_OPERATED = 0x01  # 已执行
CMD_SELECTED = 0x04  # 已选中，等 Operate

#: 输出状态的两种落点：0x01 = 闭合（与 ``layouts`` 的缺省一致），0x00 = 断开
OUTPUT_CLOSED = 0x01
OUTPUT_OPEN = 0x00

#: 带品质的对象共用的品质字节。取 0x00 是为了与布局的缺省值对齐 ——
#: 填「在线」（0x01）更贴真设备，但会让每条正常应答都多出一处与语义无关的
#: 字节漂移，把「live 与合成到底差在哪」这件事淹掉。
QUALITY_DEFAULT = 0x00

#: 应答里一个对象之外的固定开销：应用控制 1 + 功能码 1 + IIN 2 + 对象头 5
_OBJECT_FIXED = 1 + 1 + 2 + 3 + 2
#: 一个传输块里还能塞几个点
_POINT_BUDGET = framing.MAX_CHUNK_DATA - _OBJECT_FIXED


@dataclass(frozen=True)
class ObjectForm:
    """一个对象组在本从站里的形状。

    ``point_size`` 含 1 字节的指标前缀，它决定单块装得下几个点；
    ``encode`` 把字典里的取值换成指标之后的那几个字节。
    """

    group: int
    variation: int
    point_size: int
    encode: "Any"

    @property
    def max_points(self) -> int:
        return _POINT_BUDGET // self.point_size


def _encode_flags(value: int) -> bytes:
    return bytes([int(value) & 0xFF])


def _encode_int32(value: int) -> bytes:
    return bytes([QUALITY_DEFAULT]) + (int(value) & 0xFFFFFFFF).to_bytes(4, "little")


def _encode_float32(value: float) -> bytes:
    return bytes([QUALITY_DEFAULT]) + struct.pack("<f", float(value))


def _encode_setpoint(item: "Setpoint") -> bytes:
    """g43v5 的应答回显：控制码 + 32 位浮点。"""
    return bytes([item.code & 0xFF]) + struct.pack("<f", float(item.value))


#: 组号 → 本从站实现的形式
OBJECT_FORMS: dict[int, ObjectForm] = {
    GROUP_BINARY_INPUT: ObjectForm(GROUP_BINARY_INPUT, 1, 2, _encode_flags),
    GROUP_BINARY_OUTPUT: ObjectForm(GROUP_BINARY_OUTPUT, 2, 2, _encode_flags),
    GROUP_COUNTER: ObjectForm(GROUP_COUNTER, 1, 6, _encode_int32),
    GROUP_ANALOG_INPUT: ObjectForm(GROUP_ANALOG_INPUT, 5, 6, _encode_float32),
    GROUP_ANALOG_OUTPUT: ObjectForm(GROUP_ANALOG_OUTPUT, 1, 6, _encode_int32),
}

#: 类号 → IIN1 的等级位（class 0 轮询不带指示）
CLASS_EVENT_BITS = {1: IIN1_CLASS1_EVENTS, 2: IIN1_CLASS2_EVENTS, 3: IIN1_CLASS3_EVENTS}

#: ``(组, 变体)`` → 应答里一个点的**取值**字节数（指标前缀之后）。
#: 与 :data:`OBJECT_FORMS` 的 ``point_size`` 差一个指标字节；命令与设定点不在
#: ``OBJECT_FORMS`` 里（从站不把它们当可读对象），故单独列在这。
POINT_VALUE_SIZES: dict[tuple[int, int], int] = {
    (GROUP_BINARY_INPUT, 1): 1,
    (GROUP_BINARY_OUTPUT, 2): 1,
    (GROUP_BINARY_OUTPUT_CHANGE, 1): 1,
    (GROUP_COUNTER, 1): 5,
    (GROUP_ANALOG_INPUT, 5): 5,
    (GROUP_ANALOG_OUTPUT, 1): 5,
    (GROUP_ANALOG_OUTPUT_CONTROL, 5): 5,
}


@dataclass(frozen=True)
class Setpoint:
    """g43v5 请求里的一个设定点：指标、控制码、浮点取值。"""

    index: int
    code: int
    value: float


@dataclass(frozen=True)
class Command:
    """g11v1 请求里的一个命令：指标 + 输出命令码。"""

    index: int
    code: int


@dataclass(frozen=True)
class RequestedObject:
    """请求里的一个对象：组号、变体、限定符，以及它点到的范围。

    三种形态互斥：起止范围（``start`` / ``stop``）、显式指标（``indices``）、
    整组（``assumed``）。命令与设定点的取值挂在 ``commands`` / ``setpoints``。
    """

    group: int
    variation: int
    qfi: int
    start: int | None = None
    stop: int | None = None
    indices: tuple[int, ...] = ()
    assumed: bool = False
    commands: tuple[Command, ...] = ()
    setpoints: tuple[Setpoint, ...] = ()


@dataclass
class OutstationData:
    """从站对象字典：写入与命令会真的改它，冷重启把它复位。

    初始取值一律与 :mod:`.layouts` 各布局的缺省值对齐（g1 全 0x00、g10 全
    0x01、g30 = 17.0、g40 = 17、g22 = 1000）—— 真设备出厂也不是零，而这样
    一次正常读下来的字节才只与「点数」这一处偏差有关。
    """

    binary_input: dict[int, int] = field(default_factory=dict)
    binary_output: dict[int, int] = field(default_factory=dict)
    analog_input: dict[int, float] = field(default_factory=dict)
    analog_output: dict[int, int] = field(default_factory=dict)
    counter: dict[int, int] = field(default_factory=dict)

    @classmethod
    def with_defaults(cls) -> "OutstationData":
        """按单块容量造一份满字典：g1 / g10 各 3 点，其余各 1 点。"""
        inputs = {index: 0x00 for index in _default_indices(GROUP_BINARY_INPUT)}
        outputs = {index: OUTPUT_CLOSED for index in _default_indices(GROUP_BINARY_OUTPUT)}
        return cls(
            binary_input=inputs,
            binary_output=outputs,
            analog_input={index: 17.0 for index in _default_indices(GROUP_ANALOG_INPUT)},
            analog_output={index: 17 for index in _default_indices(GROUP_ANALOG_OUTPUT)},
            counter={index: 1000 for index in _default_indices(GROUP_COUNTER)},
        )

    def reset(self) -> None:
        """冷重启的复位：写进去的值与命令落下的状态都回到出厂。"""
        fresh = OutstationData.with_defaults()
        self.binary_input = fresh.binary_input
        self.binary_output = fresh.binary_output
        self.analog_input = fresh.analog_input
        self.analog_output = fresh.analog_output
        self.counter = fresh.counter

    def table(self, group: int) -> dict[int, Any]:
        """按组号取那张点表（本从站只有这五组）。"""
        return {
            GROUP_BINARY_INPUT: self.binary_input,
            GROUP_BINARY_OUTPUT: self.binary_output,
            GROUP_ANALOG_INPUT: self.analog_input,
            GROUP_ANALOG_OUTPUT: self.analog_output,
            GROUP_COUNTER: self.counter,
        }[group]


def dump_objects(data: bytes) -> list[dict[str, Any]]:
    """把**应答**里的对象段拆成「组 / 变体 / 限定符 / 逐点指标与取值」。

    与 :func:`parse_objects` 方向相反：那个解请求（读取对象只有指标、不带
    取值），这个解应答（每个点都带取值）。点宽由 :data:`POINT_VALUE_SIZES`
    定；字典外的组/变体、拆到一半不够长的对象都只把原文记在 ``raw`` 里——
    预览与偏差说明要的是「线上到底有几个点」，而不是猜一个取值。
    """
    objects: list[dict[str, Any]] = []
    pos = 0
    while len(data) - pos >= 3:
        group, variation, qfi = data[pos], data[pos + 1], data[pos + 2]
        entry: dict[str, Any] = {"group": group, "variation": variation, "qfi": qfi}
        objects.append(entry)
        pos += 3
        prefix, range_code = qfi >> 4, qfi & 0x0F
        if prefix != 0x01 or range_code not in (0x07, 0x08):
            entry["raw"] = data[pos:].hex()
            return objects
        size = 1 if range_code == 0x07 else 2
        value_size = POINT_VALUE_SIZES.get((group, variation))
        if len(data) - pos < size or value_size is None:
            entry["raw"] = data[pos:].hex()
            return objects
        count = int.from_bytes(data[pos : pos + size], "little")
        pos += size
        step = 1 + value_size
        if len(data) - pos < count * step:
            entry["count"] = count
            entry["raw"] = data[pos:].hex()
            return objects
        entry["count"] = count
        entry["points"] = [
            (data[pos + offset], data[pos + offset + 1 : pos + offset + step].hex())
            for offset in range(0, count * step, step)
        ]
        pos += count * step
    if pos < len(data):
        objects.append({"raw": data[pos:].hex()})
    return objects


def _default_indices(group: int) -> range:
    """一组默认的指标号 1..``max_points``（容量由单块预算定死，见模块开头）。"""
    return range(1, OBJECT_FORMS[group].max_points + 1)


def object_bytes(group: int, variation: int, points: Sequence[tuple[int, bytes]]) -> bytes:
    """按 qfi 0x18（1 字节指标前缀 + 16 位条目数）拼一个对象。

    与本仓布局 :func:`icsgen.protocols.dnp3.layouts._object` 是同一个写法 ——
    先组号、变体、限定符，再 16 位小端的条目数，然后逐点「指标 + 载荷」。
    """
    out = bytearray([group, variation, QFI_COUNT_16_INDEX])
    out += len(points).to_bytes(2, "little")
    for index, payload in points:
        out.append(index & 0xFF)
        out += payload
    return bytes(out)


def parse_objects(data: bytes) -> list[RequestedObject]:
    """把功能码之后的对象段拆开。

    只认本仓 catalog 会用到的三种限定符（``0x01`` 起止、``0x18`` / ``0x17``
    指标前缀 + 条目数、``0x00`` / ``0x06`` 整组），其余抛 ValueError —— 由调用方
    换成 IIN2 的参数非法位。不是偷懒：tshark 对限定符范围码的表与教科书并不
    一致（``layouts.py`` 登记过 0x0C 这一例），照教科书猜着解只会解出静默错帧。
    """
    objects: list[RequestedObject] = []
    pos = 0
    while pos < len(data):
        if len(data) - pos < 3:
            raise ValueError(f"对象头不全：只剩 {len(data) - pos} 字节")
        group, variation, qfi = data[pos], data[pos + 1], data[pos + 2]
        pos += 3
        prefix, range_code = qfi >> 4, qfi & 0x0F
        item: dict[str, Any] = {"group": group, "variation": variation, "qfi": qfi}
        if range_code in (0x00, 0x06):
            item["assumed"] = True
        elif range_code == 0x01:
            if prefix != 0x00:
                raise ValueError(f"限定符 0x{qfi:02X} 的起止指标带前缀，本从站不解")
            if len(data) - pos < 4:
                raise ValueError("起止指标不全（要 2 + 2 字节）")
            item["start"] = int.from_bytes(data[pos : pos + 2], "little")
            item["stop"] = int.from_bytes(data[pos + 2 : pos + 4], "little")
            pos += 4
        elif range_code in (0x07, 0x08):
            if prefix != 0x01:
                raise ValueError(f"限定符 0x{qfi:02X} 的指标前缀不是 1 字节，本从站不解")
            size = 1 if range_code == 0x07 else 2
            if len(data) - pos < size:
                raise ValueError("条目数字节不全")
            count = int.from_bytes(data[pos : pos + size], "little")
            pos += size
            indices = _read_indices(data, pos, count)
            pos += count
            item["indices"] = indices
            pos = _read_point_values(data, pos, group, variation, indices, item)
        else:
            raise ValueError(f"不支持的限定符 0x{qfi:02X}（范围码 {range_code}）")
        objects.append(
            RequestedObject(
                group=item["group"],
                variation=item["variation"],
                qfi=item["qfi"],
                start=item.get("start"),
                stop=item.get("stop"),
                indices=tuple(item.get("indices") or ()),
                assumed=bool(item.get("assumed")),
                commands=tuple(item.get("commands") or ()),
                setpoints=tuple(item.get("setpoints") or ()),
            )
        )
    return objects


def _read_indices(data: bytes, pos: int, count: int) -> tuple[int, ...]:
    if len(data) - pos < count:
        raise ValueError(f"指标不够：声明 {count} 个点，只剩 {len(data) - pos} 字节")
    return tuple(data[pos + step] for step in range(count))


def _read_point_values(
    data: bytes, pos: int, group: int, variation: int, indices: Sequence[int], item: dict[str, Any]
) -> int:
    """指标之后跟着的取值字节：命令 g11v1 一字节、设定点 g43v5 五字节。

    读取对象（g1v1 / g10v2 / g22v1 / g30v5 / g40v1）在请求里只有指标，没有
    取值，直接返回。
    """
    if group == GROUP_BINARY_OUTPUT_CHANGE and variation == 1:
        if len(data) - pos < len(indices):
            raise ValueError("命令码不全")
        item["commands"] = tuple(
            Command(index, data[pos + step]) for step, index in enumerate(indices)
        )
        return pos + len(indices)
    if group == GROUP_ANALOG_OUTPUT_CONTROL and variation == 5:
        need = 5 * len(indices)
        if len(data) - pos < need:
            raise ValueError(f"设定点数据不全：要 {need} 字节，只剩 {len(data) - pos}")
        points: list[Setpoint] = []
        for step, index in enumerate(indices):
            base = pos + 5 * step
            code = data[base]
            value = struct.unpack("<f", data[base + 1 : base + 5])[0]
            points.append(Setpoint(index, code, value))
        item["setpoints"] = tuple(points)
        return pos + need
    return pos


@dataclass(frozen=True)
class Decision:
    """一次请求的裁决：回什么功能码、IIN 怎么写、带哪些对象。

    ``silent`` 为真表示这一帧本从站**不该答**（DirectOperateNoResponse 之类），
    与「答一个空对象应答」是两回事。
    """

    function_code: int = framing.FUNC_RESPONSE
    iin1: int = 0x00
    iin2: int = 0x00
    objects: bytes = b""
    unsolicited: bool = False
    silent: bool = False


class Dnp3OutstationServer:
    """DNP3 从站（Outstation）模拟端。

    :meth:`decide` 与 :meth:`handle_frame` 是纯函数式的核心 —— 一帧进、一帧出，
    互通校验直接测它们；:meth:`start` 把同一套判定架在真 TCP 监听上。
    字典状态挂在实例上，所以同一个监听里的先后操作看得见彼此的效果（写设定点
    之后读 g40 是新值，冷重启之后又回到出厂值）。
    """

    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = DEFAULT_PORT,
        address: int = OUTSTATION_ADDRESS,
        master_address: int = MASTER_ADDRESS,
        data: OutstationData | None = None,
    ) -> None:
        self.host = host
        self._requested_port = port
        self.address = int(address)
        self.master_address = int(master_address)
        self.data = data if data is not None else OutstationData.with_defaults()
        #: select 之后待执行的命令：``{指标: 命令码}``
        self.selections: dict[int, int] = {}
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._handlers: list[threading.Thread] = []
        self._running = threading.Event()

    # -------------------------------------------------------------- 地址

    @property
    def port(self) -> int:
        """实际绑定端口（传 0 时由内核分配，供测试取用）。"""
        if self._sock is not None:
            return self._sock.getsockname()[1]
        return self._requested_port

    @property
    def address_pair(self) -> tuple[int, int]:
        """``(本从站链路地址, 主站链路地址)``，给就绪行与说明用。"""
        return (self.address, self.master_address)

    # ------------------------------------------------------------ 裁决

    def decide(self, request: Mapping[str, object]) -> Decision:
        """一帧已解析的请求 → 该怎么回。字节封装由 :meth:`respond` 负责。"""
        func = int(request["function_code"])  # type: ignore[arg-type]
        body = bytes(request["user_data"])  # type: ignore[arg-type]
        with self._lock:
            if func == framing.FUNC_READ:
                return self._on_read(body)
            if func == framing.FUNC_WRITE:
                return self._on_write(body)
            if func in (
                framing.FUNC_SELECT,
                framing.FUNC_OPERATE,
                framing.FUNC_DIRECT_OPERATE,
            ):
                return self._on_control(func, body)
            if func == framing.FUNC_DIRECT_OPERATE_NO_RESPONSE:
                self._on_control(func, body)
                return Decision(silent=True)
            if func == framing.FUNC_CONFIRM:
                return self._on_confirm()
            if func in (framing.FUNC_COLD_RESTART, framing.FUNC_WARM_RESTART):
                return self._on_restart(cold=func == framing.FUNC_COLD_RESTART)
            return Decision(iin2=IIN2_NO_FUNCTION)

    def _on_read(self, body: bytes) -> Decision:
        if not body:
            # Read 不带对象 = 什么都没问。真从站回一个空应答，本仓同口径
            return Decision()
        objects = self._parse(body)
        if objects is None:
            return Decision(iin2=IIN2_PARAM_INVALID)
        item = objects[0]
        if item.group == GROUP_CLASS:
            return self._on_class_poll(item)
        return self._on_read_object(item)

    def _on_read_object(self, item: RequestedObject) -> Decision:
        form = OBJECT_FORMS.get(item.group)
        if form is None or item.variation != form.variation:
            return Decision(iin2=IIN2_OBJECT_UNKNOWN)
        table = self.data.table(item.group)
        hits, missing = self._hit_indices(item, sorted(table))
        if not hits:
            return Decision(iin2=IIN2_OBJECT_UNKNOWN)
        points = [(index, form.encode(table[index])) for index in hits]
        return Decision(
            iin2=IIN2_OBJECT_UNKNOWN if missing else 0x00,
            objects=object_bytes(item.group, form.variation, points),
        )

    def _on_class_poll(self, item: RequestedObject) -> Decision:
        """g60v1..v4 = 轮询 class 0..3；本从站把二进制输入当成该等级的数据。"""
        class_no = item.variation - 1
        if not 0 <= class_no <= 3:  # g60v5 起就是本从站没有的等级
            return Decision(iin2=IIN2_OBJECT_UNKNOWN)
        points = [
            (index, _encode_flags(value))
            for index, value in sorted(self.data.binary_input.items())
        ]
        return Decision(
            iin1=CLASS_EVENT_BITS.get(class_no, 0x00),
            objects=object_bytes(GROUP_BINARY_INPUT, 1, points),
        )

    def _on_write(self, body: bytes) -> Decision:
        objects = self._parse(body)
        if objects is None:
            return Decision(iin2=IIN2_PARAM_INVALID)
        item = objects[0]
        if item.group != GROUP_ANALOG_OUTPUT_CONTROL or item.variation != 5:
            return Decision(iin2=IIN2_OBJECT_UNKNOWN)
        if not item.setpoints:
            return Decision(iin2=IIN2_PARAM_INVALID)
        echoed: list[tuple[int, bytes]] = []
        missing = False
        for point in item.setpoints:
            if point.index not in self.data.analog_output:
                missing = True
                continue
            # g43v5 是浮点设定点，g40v1 报的是 32 位整数 —— 按四舍五入落值
            self.data.analog_output[point.index] = int(round(point.value))
            echoed.append((point.index, _encode_setpoint(point)))
        if not echoed:
            return Decision(iin2=IIN2_OBJECT_UNKNOWN)
        return Decision(
            iin2=IIN2_OBJECT_UNKNOWN if missing else 0x00,
            objects=object_bytes(GROUP_ANALOG_OUTPUT_CONTROL, 5, echoed),
        )

    def _on_control(self, func: int, body: bytes) -> Decision:
        objects = self._parse(body)
        if objects is None:
            return Decision(iin2=IIN2_PARAM_INVALID)
        item = objects[0]
        if item.group != GROUP_BINARY_OUTPUT_CHANGE or item.variation != 1:
            return Decision(iin2=IIN2_OBJECT_UNKNOWN)
        if not item.commands:
            return Decision(iin2=IIN2_PARAM_INVALID)
        echoed: list[tuple[int, bytes]] = []
        missing = False
        for command in item.commands:
            if command.index not in self.data.binary_output:
                missing = True
                continue
            if func == framing.FUNC_SELECT:
                self.selections[command.index] = command.code
                status = CMD_SELECTED | (command.code & CODE_ACTION_MASK)
            else:
                # Operate 取 select 时记下的码；没选中过就按这一次给的码直接执行
                code = self.selections.pop(command.index, command.code)
                self._apply(command.index, code)
                status = CMD_OPERATED | (code & CODE_ACTION_MASK)
            echoed.append((command.index, _encode_flags(status)))
        if not echoed:
            return Decision(iin2=IIN2_OBJECT_UNKNOWN)
        return Decision(
            iin2=IIN2_OBJECT_UNKNOWN if missing else 0x00,
            objects=object_bytes(GROUP_BINARY_OUTPUT, 2, echoed),
        )

    def _apply(self, index: int, code: int) -> None:
        """把输出命令码落到点表上；``CODE_STOP``（含高位为 1 的取值）不动作。"""
        action = code & CODE_ACTION_MASK
        if action == CODE_CLOSE:
            self.data.binary_output[index] = OUTPUT_CLOSED
        elif action == CODE_TRIP:
            self.data.binary_output[index] = OUTPUT_OPEN

    def _on_confirm(self) -> Decision:
        """Confirm（功能码 0）→ 非请求应答（UNS 位置位的 0x82）。

        规范里 Confirm 是主站对上一条非请求应答的确认，同时请从站把剩下的事件
        发完 —— 所以这里回的是 0x82 而不是 0x81。本从站没有事件队列（模块开头
        第 2 条），报的就是当前输入。
        """
        points = [
            (index, _encode_flags(value))
            for index, value in sorted(self.data.binary_input.items())
        ]
        return Decision(
            function_code=framing.FUNC_UNSOLICITED_RESPONSE,
            unsolicited=True,
            objects=object_bytes(GROUP_BINARY_INPUT, 1, points),
        )

    def _on_restart(self, *, cold: bool) -> Decision:
        """冷重启连写入值一起复位，热重启只清待执行的选中记录。"""
        self.selections.clear()
        if cold:
            self.data.reset()
        return Decision(iin1=IIN1_DEVICE_RESTART)

    def _parse(self, body: bytes) -> list[RequestedObject] | None:
        """解对象段；解不出或一次带了多个对象组都返回 ``None``。

        只回一个对象组不是省事：单块的 15 字节预算装不下两组（模块开头），
        与其悄悄丢掉后面那组，不如按参数非法拒掉整次请求。
        """
        try:
            objects = parse_objects(body)
        except ValueError:
            return None
        if len(objects) != 1:
            return None
        return objects

    @staticmethod
    def _hit_indices(item: RequestedObject, available: Sequence[int]) -> tuple[list[int], bool]:
        """请求点到的指标里有哪些在字典里，以及有没有点不到的。"""
        if item.start is not None and item.stop is not None:
            low, high = sorted((int(item.start), int(item.stop)))
            hits = [index for index in available if low <= index <= high]
            # 请求区间里的点数多于命中的点数，就是有越界的指标
            return hits, (high - low + 1) > len(hits)
        if item.indices:
            hits = [index for index in item.indices if index in available]
            return hits, len(hits) < len(item.indices)
        return list(available), False  # 无范围字段：整组都给，谈不上越界

    # ------------------------------------------------------------ 成帧

    def respond(self, request: Mapping[str, object], decision: Decision) -> bytes:
        """把裁决封成一帧应答（链路地址互换、序号回显请求那一个）。"""
        seq = int(request["app_seq"]) & framing.SEQ_MASK  # type: ignore[arg-type]
        app_ctrl = framing.FIR | framing.FIN | seq
        if decision.unsolicited:
            app_ctrl |= framing.UNS
        fragment = (
            bytes([app_ctrl, decision.function_code, decision.iin1 & 0xFF, decision.iin2 & 0xFF])
            + decision.objects
        )
        return framing.build_raw_frame(
            fragment,
            link_ctrl=framing.LINK_FUNC_USER_DATA,
            dst=int(request["src"]) & 0xFFFF,  # type: ignore[arg-type]
            src=int(request["dst"]) & 0xFFFF,  # type: ignore[arg-type]
            seq=seq,
        )

    def handle_frame(self, frame: bytes) -> bytes | None:
        """一帧请求 → 一帧应答；``None`` = 这一帧本从站不该答。

        不该答的两种：链路地址不是自己（真从站听见发给别人的帧就闭嘴），以及
        DirectOperateNoResponse 这类点名不要回话的功能码。
        """
        parsed = framing.parse_frame(frame)
        if int(parsed["dst"]) != self.address:
            return None
        decision = self.decide(parsed)
        if decision.silent:
            return None
        return self.respond(parsed, decision)

    # -------------------------------------------------------- 真监听循环

    def start(self) -> "Dnp3OutstationServer":
        """起一个真 TCP 监听，逐连接按链路层的长度字段切帧应答。"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self._requested_port))
        sock.listen(4)
        self._sock = sock
        self._running.set()
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()
        return self

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while self._running.is_set():
            try:
                conn, _addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            conn.settimeout(0.5)
            thread = threading.Thread(target=self._serve_conn, args=(conn,), daemon=True)
            self._handlers.append(thread)
            thread.start()

    def _serve_conn(self, conn: socket.socket) -> None:
        """一条连接上的帧循环：粘包与半包都吃得下。

        连接套接字必须由本线程关掉 —— :meth:`stop` 只关得住监听套接字，已
        accept 的那些留在线程手里，不关就会在回收时报 ResourceWarning
        （``filterwarnings = error`` 下直接变成测试错误）。
        """
        buffer = bytearray()
        with contextlib.closing(conn):
            while self._running.is_set():
                try:
                    chunk = conn.recv(65535)
                except (TimeoutError, OSError):
                    continue
                if not chunk:
                    break
                buffer += chunk
                try:
                    frames, rest = framing.slice_frames(bytes(buffer))
                except ValueError:
                    # 长度字段与内容对不上（畸形帧）：本从站不猜接下来该在哪儿切，
                    # 直接把这段丢掉，等对得上的字节再来
                    buffer.clear()
                    continue
                buffer = bytearray(rest)
                for frame in frames:
                    try:
                        response = self.handle_frame(frame)
                    except ValueError:
                        continue
                    if response is None:
                        continue
                    try:
                        conn.sendall(response)
                    except OSError:
                        return

    def stop(self) -> None:
        self._running.clear()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None
        for thread in self._handlers:
            thread.join(timeout=1.0)
        self._handlers.clear()


def build_read_request(group: int, variation: int, low: int, high: int) -> bytes:
    """主站侧的点位读取请求（qfi 0x01 + 16 位起止指标）。

    给测试与非本仓 codec 的调用方用；帧形与 :func:`icsgen.protocols.dnp3.
    framing.build_frame` 走的是同一条路。
    """
    objects = bytes([group, variation, QFI_START_STOP])
    objects += int(low).to_bytes(2, "little") + int(high).to_bytes(2, "little")
    return framing.build_frame(
        bytes([framing.FUNC_READ]) + objects, dst=OUTSTATION_ADDRESS, src=MASTER_ADDRESS
    )


def describe_dictionary(data: OutstationData) -> dict[str, Any]:
    """点表的当前状态（给就绪行与排障用，不参与任何判定）。"""
    return {
        "binary_input": dict(sorted(data.binary_input.items())),
        "binary_output": dict(sorted(data.binary_output.items())),
        "analog_input": dict(sorted(data.analog_input.items())),
        "analog_output": dict(sorted(data.analog_output.items())),
        "counter": dict(sorted(data.counter.items())),
        "capacity": {group: form.max_points for group, form in sorted(OBJECT_FORMS.items())},
    }
