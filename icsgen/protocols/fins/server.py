"""自研 Omron PLC（CS/CJ 系列）的 FINS 从站：真 TCP 9600 + 真 UDP 9600 双监听。

外部没有可用的纯 Python FINS 栈（计划第四节裁定自研），两端都落在「自研对端
复用本仓 codec」那一档：字节仍由 :mod:`.framing` + :mod:`.layouts` +
:mod:`icsgen.codec` 拼，**但该不该受理由这个类的状态说了算** —— 区域码在不在
这台 CPU 上、程序号登记过没有、参数码认不认、当前是什么模式，都是状态判断，
不是查 :data:`.adapter.EXCEPTION_CODES` 的表。

状态与初值
==========

字内容 / 参数 / 日志记录的出厂取值一律与 :mod:`.layouts` 各布局的缺省值对齐
（DM 区每字 0xCCCC、时钟 26-01-01、循环时间 0x3A98/0x4E20/0x2710、机种串
CS1G-CPU44H …）。真设备出厂也不是零；对齐之后「一次正常读下来的字节」只剩操
作本身的差异，不会淹在无关的字节漂移里。先例见
:mod:`icsgen.protocols.dnp3.server` 的 ``OutstationData.with_defaults``。

应答形状
========

⚠️ 拒绝时**也带全该服务的应答形状**（结束码 + 参数区 + 数据段）。这是实测裁
定的：只回两字节结束码在 26 个服务里有 10 个会被 tshark 4.4 判
`[Expert Info (Warning/Malformed): Unexpected Length]`（0x0201 / 0x0220 /
0x0306 / 0x0307 / 0x0501 / 0x0502 / 0x0601 / 0x0701 / 0x2102 / 0x2205），而带全
形状时 26 个服务 × TCP/UDP 两种载体**零告警**。0x0502 尤其硬：它的应答必须正好
是 ``3 + 21×N`` 字节且 N ≥ 1，少一个字节 dissector 就整个放弃（实测扫描过
2..44 字节的全长度序列）。真机拒绝时通常只回结束码，这一处是本仓的形状选
择，写在 :meth:`FinsPlcServer.describe` 的 ``response_shape`` 里，别当成设备行
为。

包装层
======

TCP 侧按 ``length + 8`` 切帧：命令 0 分配节点号（连接表只有 :data:`MAX_CONNECTIONS`
格，满了回 0x00000020「连接全被占用」），命令 2 承载裸消息，命令 6 断开（请求
里 client 与 server 节点号相同 → 0x00000024，且**不**真的断开），命令 3 与一切
未知命令 → 0x00000003「命令不支持」（这一条与 catalog 给 0x03 的异常码同值，
所以 :meth:`icsgen.live.endpoints.fins.FinsEndpoint` 的 normal 变体会拿到非零回
执，登记为已知偏差）。
"""

from __future__ import annotations

import contextlib
import socket
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from ...codec.decoder import DecodeError, decode
from ...codec.encoder import CodecError, encode
from . import framing
from .adapter import (
    TCP_CLIENT_NODE,
    TCP_CONTROL_LAYOUT,
    TCP_EXCEPTION_ERRORS,
    TCP_SERVER_NODE,
    load_fins_adapter,
)
from .layouts import fixed_size, get_layout, get_tails, tail_bytes

#: 默认监听端口（FINS 的 Well-Known Port Number）
DEFAULT_PORT = 9600

#: 这台 CPU 的 FINS/TCP 连接表格数。CS1G 的以太网口只跑得起少量并发会话，
#: 取 1 是为了让「再要一次节点号」真的走到 0x00000020（连接全被占用）。
MAX_CONNECTIONS = 1

#: 字的出厂内容：与 ``layouts`` 各读类应答的尾缀填充 ``b"\\xcc\\xcc"`` 同值
WORD_DEFAULT = 0xCCCC

#: 这台 CPU 实际存在的内存区（区码 → 字数）。区码取自
#: :data:`icsgen.protocols.fins.inspect.MEMORY_AREAS`，字数按 CS1G-CPU44H 的
#: 出厂配置（DM 就是控制器数据读出里报的 ``dm_words`` = 0x3000）。
#: **不在这张表里的区码就是「区域码非法」(0x1101)** —— 边界变体把 ``area`` 顶
#: 到 255 走的正是这条路。
AREA_WORDS: dict[int, int] = {
    0x00: 1024,  # CIO / TR / 辅助区 位状态
    0x02: 0x3000,  # DM 位内容
    0x80: 1024,  # CIO 字内容
    0x81: 1024,  # 定时器 / 计数器当前值
    0x82: 0x3000,  # DM 字内容
    0xB0: 1024,  # CIO 字
    0xB1: 10240,  # 工作区 W
    0xB2: 2048,  # 保持区 H
    0xB3: 1024,  # 辅助区 A
    0xDC: 16,  # 变址寄存器
}

#: 参数表（参数码 → 名称）。参数码不在表里 → 0x110C「参数码不对」。
PARAM_CODES: dict[int, str] = {
    0x8000: "CPU 机种 / 版本",
    0x8010: "PC 设置（CPU 型号、模式、循环时间上限）",
    0x8100: "启动 / 循环时间设定",
    0x8200: "I/O 登记",
    0x8300: "数据链路 / 网络设定",
    0x8400: "功能块设定",
    0x9000: "字符串参数（名段表 / 注释）",
}

#: 登记在跑的程序号 → 名称。程序号不在表里 → 0x1106「程序号不存在」。
PROGRAM_NUMBERS: dict[int, str] = {0: "主程序"}

#: 数据链路表的单元号。表里没有这个单元 → 0x2401「数据链路表不对」。
LINK_UNITS: tuple[int, ...] = (0, 1)
#: 一条数据链路表记录的字节数（CIO 起始字 2 + 单元种类 1 + DM 起始字 2 + 总字数 2）
LINK_RECORD_SIZE = 8

#: 磁盘 0 上的文件目录。要删的文件不在目录里 → 0x2006「文件不存在」。
DEFAULT_FILES: tuple[str, ...] = ("REPORT.BIN", "SYSTEM.DAT", "LADDER.PRG")
#: 文件名的字段宽度（``layouts`` 的对拍结论：12 字节一格，不是规格书的 16）
FILE_NAME_SIZE = 12

#: 信息读出（0x0920）的信息选择域 → 一条 32 字节文本。选择域查不到 →
#: 0x2004「找不到该数据」。
MESSAGES: dict[int, bytes] = {
    0x00FF: b"HOMING CYCLE OK".ljust(32, b" "),
    0x0001: b"CYCLE END".ljust(32, b" "),
    0x0002: b"FAL 0001 OCCURRED".ljust(32, b" "),
}

#: 错误日志：容量（与布局缺省 ``max_records`` = 0x64 同值）与出厂记录条数
LOG_CAPACITY = 0x64
#: 一条日志记录的字节数
LOG_RECORD_SIZE = 10

#: 挂着的 FAL：``fal_number`` → 能不能清。20 号是一条还在的硬件故障，清不掉
#: → 0x260B「错误还在，清不掉」；不在表里的编号没有错误挂着，清除按完成回。
UNCLEARABLE_FALS: frozenset[int] = frozenset({20})

#: 控制器数据读出（0x0501）与循环时间读出（0x0620）认得的子选择。顶到界外 →
#: 分别是 0x0402「该命令处理不了」与 0x0401「用了未定义的命令」。
CONTROLLER_SUB_CODES: frozenset[int] = frozenset({0x00, 0x01})
CYCLE_PARAMETERS: frozenset[int] = frozenset({0x00, 0x01, 0x02})

#: 连接数据读出（0x0502）里本 CPU 那一条单元记录（单元地址 1 + 机种名 20）
CONNECTION_UNIT = b"\x00" + b"CS1G-CPU44H".ljust(20, b" ")

#: 结束码。取的都是 :data:`icsgen.protocols.fins.inspect.RESPONSE_CODES` 里有
#: 名字的值，理由写在每一条后面。
NORMAL = 0x0000
CODE_UNDEFINED_COMMAND = 0x0401  # 用了未定义的命令 / 子选择
CODE_CANNOT_PROCESS = 0x0402  # 这个命令处理不了（子选择、单元不对）
CODE_AREA = 0x1101  # 区域码非法 / DM 不可用
CODE_ACCESS_SIZE = 0x1102  # 命令里的访问尺寸不对
CODE_FIRST_ADDRESS = 0x1103  # 起始地址落在不可访问区
CODE_RANGE = 0x1104  # 指定字范围的末端超出可接受范围
CODE_PROGRAM = 0x1106  # 程序号不存在
CODE_PARAM_CODE = 0x110C  # 参数码不对
CODE_NO_DATA = 0x2004  # 查不到该数据（信息选择域、日志起点）
CODE_NO_FILE = 0x2006  # 文件不存在
CODE_MODE_EXECUTING = 0x2201  # 模式不对（正在执行）
CODE_MODE_STOPPED = 0x2202  # 模式不对（已停止）
CODE_PROGRAM_MODE = 0x2203  # PC 在 PROGRAM 模式
CODE_NO_CLOCK = 0x2303  # 没有时钟
CODE_LINK_TABLE = 0x2401  # 数据链路表不对
CODE_CLEAR_FAILED = 0x260B  # 清不掉，错误还在
CODE_DATA_FIXED = 0x2108  # 数据不能改（RUN 模式下改名）
CODE_ACCESS_HELD = 0x3001  # 访问权被别的设备占着
CODE_FORMAT = 0x1004  # 命令格式不对（命令数据长度与布局对不上）
CODE_BAD_LENGTH = 0x1003  # 命令数据长度不对（声明的条数与实际条数对不上）

#: 运行模式码（``omron.mode_code``）
MODE_PROGRAM = 0x00
MODE_MONITOR = 0x02
MODE_RUN = 0x04
#: 这台 CPU 认得的模式码。PROGRAM 不在其中 —— 它不是「运行」的目标模式，
#: 所以 0x0401 带 mode=0 走到的是 0x2203（模式不对）而不是 0x110C
VALID_MODES: frozenset[int] = frozenset({0x01, MODE_MONITOR, MODE_RUN})

#: 一条强制置位 / 复位命令最多能报几个点。CS 系列的强制表一次只吃这么几路，
#: 报得比这多就是「命令里的访问尺寸不对」(0x1102) —— catalog 给 ``count`` 的上界
#: 是 16，所以越界由设备判，不是查表查出来的
MAX_FORCED_POINTS = 8


def service_table() -> dict[int, str]:
    """服务码 → 布局名（从 catalog 取，避免两处真相）。

    纯包装层的三个操作没有服务码含义，``func_code`` 那里装的是包装层命令号，
    必须跳过 —— 否则 0x0003 会被当成一个服务。
    """
    table: dict[int, str] = {}
    for entry in load_fins_adapter().catalog.operations.values():
        if entry.layout == TCP_CONTROL_LAYOUT or entry.func_code is None:
            continue
        table[int(entry.func_code)] = entry.layout
    return table


@dataclass
class PlcState:
    """这台 CPU 的状态：内存、参数、程序、文件、模式、时钟。

    区内容 / 参数 / 程序步都是「地址 → 字」的稀疏字典，读不到就取
    :data:`WORD_DEFAULT`（出厂内容），所以不必预铺三万个字。
    """

    areas: dict[int, dict[int, int]] = field(default_factory=dict)
    params: dict[int, dict[int, int]] = field(default_factory=dict)
    programs: dict[int, dict[int, int]] = field(default_factory=dict)
    files: list[str] = field(default_factory=lambda: list(DEFAULT_FILES))
    log: list[bytes] = field(default_factory=lambda: [bytes(LOG_RECORD_SIZE)])
    mode: int = MODE_RUN
    #: 时钟的七个字节（年只占 1 字节，公元年后两位）
    clock: list[int] = field(default_factory=lambda: [0x1A, 0x01, 0x01, 0x00, 0x00, 0x00, 0x01])
    cycles: dict[str, int] = field(
        default_factory=lambda: {"average": 0x3A98, "maximum": 0x4E20, "minimum": 0x2710}
    )
    model: bytes = b"CS1G-CPU44H".ljust(20, b" ")
    version: bytes = b"1.23".ljust(20, b" ")
    dm_words: int = 0x3000
    steps: int = 0x7530
    name: bytes = b"CPU01".ljust(8, b" ")
    forced: list[bytes] = field(default_factory=list)
    #: 持有访问权的节点号；None = 没人持有
    access_holder: int | None = None

    def word(self, area: int, address: int) -> int:
        """读一个字（越不出界：没写过的字就是出厂内容）。"""
        return self.areas.get(area, {}).get(address, WORD_DEFAULT)

    def write(self, area: int, address: int, value: int) -> None:
        self.areas.setdefault(area, {})[address] = value & 0xFFFF

    def block(self, table: dict[int, int], start: int, count: int) -> bytes:
        """按字取一段（FINS 的字是大端）。"""
        out = bytearray()
        for offset in range(count):
            value = table.get(start + offset, WORD_DEFAULT) if table else WORD_DEFAULT
            out += (value & 0xFFFF).to_bytes(2, "big")
        return bytes(out)


@dataclass(frozen=True)
class Decision:
    """一次受理判定：结束码 + 要盖到应答字段上的取值。"""

    end_code: int
    values: dict[str, Any] = field(default_factory=dict)


OK = Decision(NORMAL)


def _refuse(code: int, **values: Any) -> Decision:
    return Decision(code, dict(values))


# ---------------------------------------------------------- 受理判定

_Handler = Callable[[dict[str, Any], bytes, PlcState, dict[str, int]], Decision]


def _h_memory_read(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    area = int(req.get("area", 0x82))
    word = int(req.get("word", 0))
    count = int(req.get("count", 0))
    capacity = AREA_WORDS.get(area)
    if capacity is None:
        return _refuse(CODE_AREA)
    if word >= capacity:
        return _refuse(CODE_FIRST_ADDRESS)
    if count and word + count > capacity:
        return _refuse(CODE_RANGE)
    table = state.areas.get(area, {})
    return Decision(NORMAL, {"data": state.block(table, word, count)})


def _h_memory_write(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    area = int(req.get("area", 0x82))
    word = int(req.get("word", 0))
    count = int(req.get("count", 0))
    capacity = AREA_WORDS.get(area)
    if capacity is None:
        return _refuse(CODE_AREA)
    if word >= capacity or (count and word + count > capacity):
        return _refuse(CODE_RANGE)
    table = state.areas.setdefault(area, {})
    for offset in range(count):
        chunk = rest[offset * 2 : offset * 2 + 2]
        if len(chunk) == 2:
            table[word + offset] = int.from_bytes(chunk, "big")
    return OK


def _h_memory_fill(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    area = int(req.get("area", 0x82))
    word = int(req.get("word", 0))
    count = int(req.get("count", 0))
    capacity = AREA_WORDS.get(area)
    if capacity is None:
        return _refuse(CODE_AREA)
    if word >= capacity or word + count > capacity:
        return _refuse(CODE_RANGE)
    fill = int(req.get("fill", 0)) & 0xFFFF
    table = state.areas.setdefault(area, {})
    for offset in range(count):
        table[word + offset] = fill
    return OK


def _h_memory_transfer(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    src = int(req.get("src_area", 0x82))
    dst = int(req.get("dst_area", 0x82))
    src_word = int(req.get("src_word", 0))
    dst_word = int(req.get("dst_word", 0))
    count = int(req.get("count", 0))
    for area, word in ((src, src_word), (dst, dst_word)):
        capacity = AREA_WORDS.get(area)
        if capacity is None:
            return _refuse(CODE_AREA)
        if word >= capacity:
            # 起始字本身就落在不可访问的地址上 —— 0x1103 说的就是这件事
            return _refuse(CODE_FIRST_ADDRESS)
        if count and word + count > capacity:
            return _refuse(CODE_RANGE)
    source = state.areas.get(src, {})
    target = state.areas.setdefault(dst, {})
    for offset in range(count):
        target[dst_word + offset] = source.get(src_word + offset, WORD_DEFAULT)
    return OK


def _h_forced_set(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    count = int(req.get("count", 0))
    if count > MAX_FORCED_POINTS:
        # 一次报上来的点数超过强制表的容量 —— 「访问尺寸不对」说的就是这一条
        return _refuse(CODE_ACCESS_SIZE)
    records = [rest[offset : offset + 6] for offset in range(0, len(rest), 6)]
    if count != len(records):
        # 声明的条数与实际条数对不上（0x1003 的意思）
        return _refuse(CODE_BAD_LENGTH)
    for record in records:
        if len(record) < 6:
            return _refuse(CODE_ACCESS_SIZE)
        area = record[2]
        if AREA_WORDS.get(area) is None:
            return _refuse(CODE_AREA)
        if record[5] > 15:
            return _refuse(CODE_ACCESS_SIZE)
    state.forced = records
    return OK


def _h_forced_cancel(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    """取消强制表：只有停下来（PROGRAM 模式）才做得了（``The mode is wrong (executing)``）。"""
    if state.mode != MODE_PROGRAM:
        return _refuse(CODE_MODE_EXECUTING)
    state.forced = []
    return OK


def _h_param_read(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    code = int(req.get("code", 0))
    if code not in PARAM_CODES:
        return _refuse(CODE_PARAM_CODE)
    word = int(req.get("word", 0))
    # ``count`` 是「组数」，布局尾缀按每组 2 字节铺（TAILS 的 unit=2），所以
    # 取词数就是 count，不是 count*2
    count = int(req.get("count", 0))
    return Decision(
        NORMAL, {"data": state.block(state.params.get(code, {}), word, count)}
    )


def _h_param_write(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    code = int(req.get("code", 0))
    if code not in PARAM_CODES:
        return _refuse(CODE_PARAM_CODE)
    table = state.params.setdefault(code, {})
    word = int(req.get("word", 0))
    for offset in range(int(req.get("count", 0))):
        chunk = rest[offset * 2 : offset * 2 + 2]
        if len(chunk) == 2:
            table[word + offset] = int.from_bytes(chunk, "big")
    return OK


def _h_data_link_read(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    unit = int(req.get("unit", 0))
    if unit not in LINK_UNITS:
        return _refuse(CODE_LINK_TABLE)
    first = int(req.get("first", 0))
    count = int(req.get("count", 0)) or 1
    table = _link_table()
    picked = table[first : first + count] or table[-1:]
    return Decision(NORMAL, {"record_count": len(picked), "records": b"".join(picked)})


def _link_table() -> list[bytes]:
    """这张表的记录：每个单元一条，头两字节是单元号，其余为零（未配链路）。"""
    return [
        unit.to_bytes(2, "big") + bytes(LINK_RECORD_SIZE - 2) for unit in LINK_UNITS
    ]


def _h_program_read(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    number = int(req.get("program_number", 0))
    if number not in PROGRAM_NUMBERS:
        return _refuse(CODE_PROGRAM)
    begin = int(req.get("begin", 0))
    count = int(req.get("count", 0))
    return Decision(
        NORMAL, {"data": state.block(state.programs.get(number, {}), begin, count)}
    )


def _h_program_write(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    number = int(req.get("program_number", 0))
    if number not in PROGRAM_NUMBERS:
        return _refuse(CODE_PROGRAM)
    table = state.programs.setdefault(number, {})
    begin = int(req.get("begin", 0))
    for offset in range(int(req.get("count", 0))):
        chunk = rest[offset * 2 : offset * 2 + 2]
        if len(chunk) == 2:
            table[begin + offset] = int.from_bytes(chunk, "big")
    return OK


def _h_program_clear(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    number = int(req.get("program_number", 0))
    if number not in PROGRAM_NUMBERS:
        return _refuse(CODE_PROGRAM)
    state.programs[number] = {}
    return OK


def _h_run(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    number = int(req.get("program_number", 0))
    mode = int(req.get("mode", MODE_RUN))
    if number not in PROGRAM_NUMBERS:
        return _refuse(CODE_PROGRAM)
    if mode == MODE_PROGRAM:
        # 运行命令的第二个操作数就是「要切到哪个模式」：PROGRAM 不是运行的
        # 目标，所以这一条本身就是模式不对 → 0x2203
        return _refuse(CODE_PROGRAM_MODE)
    if mode not in VALID_MODES:
        return _refuse(CODE_PARAM_CODE)
    state.mode = mode
    return OK


def _h_stop(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    if state.mode != MODE_RUN:
        return _refuse(CODE_MODE_STOPPED)
    state.mode = MODE_PROGRAM
    return OK


def _h_controller_data(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    if int(req.get("sub_code", 0)) not in CONTROLLER_SUB_CODES:
        return _refuse(CODE_CANNOT_PROCESS)
    return Decision(
        NORMAL,
        {
            "model": state.model,
            "version": state.version,
            "dm_words": state.dm_words,
            "steps": state.steps,
        },
    )


def _h_connection_data(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    unit = int(req.get("unit", 0))
    if unit not in LINK_UNITS:
        return _refuse(CODE_CANNOT_PROCESS)
    # 应答里的单元数固定 1（这台 CPU 在链路表里就一条），尾缀必须与之相符：
    # tshark 的入口条件是「剩余长度 ≥ 3 + 21」，回 0 条会被判 Unexpected Length
    return Decision(NORMAL, {"unit_count": 1, "units": CONNECTION_UNIT})


def _h_status_read(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    return Decision(
        NORMAL,
        {
            "status": 0x00,
            "mode": state.mode,
            "fatal_error": 0x0000,
            "non_fatal_error": 0x0000,
        },
    )


def _h_cycle_time(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    if int(req.get("parameter", 0)) not in CYCLE_PARAMETERS:
        return _refuse(CODE_UNDEFINED_COMMAND)
    return Decision(
        NORMAL,
        {
            "average": state.cycles["average"],
            "maximum": state.cycles["maximum"],
            "minimum": state.cycles["minimum"],
        },
    )


def _h_clock_read(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    keys = ("year", "month", "date", "hour", "minute", "second", "day")
    return Decision(NORMAL, dict(zip(keys, state.clock)))


def _h_clock_write(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    keys = ("year", "month", "date", "hour", "minute", "second", "day")
    limits = (99, 12, 31, 23, 59, 59, 7)
    values = [int(req.get(name, 0)) for name in keys]
    if any(value > limit for value, limit in zip(values, limits)):
        # 时钟没有第二个可顶的参数，越界只能落在这些字段上
        return _refuse(CODE_PARAM_CODE)
    state.clock = values
    return OK


def _h_message_read(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    select = int(req.get("message_select", 0))
    text = MESSAGES.get(select)
    if text is None:
        return _refuse(CODE_NO_DATA)
    return Decision(NORMAL, {"message_text": text})


def _h_access_right(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    number = int(req.get("program_number", 0))
    if number not in PROGRAM_NUMBERS:
        return _refuse(CODE_PROGRAM)
    node = addr["sa1"]
    if state.access_holder not in (None, node):
        return _refuse(CODE_ACCESS_HELD)
    state.access_holder = node
    # 应答里的单元 / 节点 / 网络号就是被取得访问权的那个地址
    return Decision(NORMAL, {"unit": addr["da2"], "node": addr["da1"], "network": addr["dna"]})


def _h_error_clear(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    if int(req.get("fal_number", 0)) in UNCLEARABLE_FALS:
        return _refuse(CODE_CLEAR_FAILED)
    return OK


def _h_error_log_read(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    start = int(req.get("start", 0))
    count = int(req.get("count", 0)) or 1
    if start >= len(state.log):
        return _refuse(CODE_NO_DATA)
    picked = state.log[start : start + count] or state.log[-1:]
    return Decision(
        NORMAL,
        {
            "max_records": LOG_CAPACITY,
            "stored_records": len(state.log),
            "no_records": len(picked),
            "records": b"".join(picked),
        },
    )


def _h_file_delete(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    if int(req.get("disk", 0)) != 0:
        # 这台 CPU 只有一个存储卡：磁盘号 0
        return _refuse(0x2301)
    names = [
        rest[offset : offset + FILE_NAME_SIZE].rstrip(b" ").decode("ascii", "replace")
        for offset in range(0, len(rest), FILE_NAME_SIZE)
    ]
    removed = 0
    for name in names:
        if name in state.files:
            state.files.remove(name)
            removed += 1
    if removed != len(names):
        # 报上来的文件名有一个不在目录里 —— 应答里的个数就是实际删掉的个数
        return _refuse(CODE_NO_FILE, no_files=removed)
    return Decision(NORMAL, {"no_files": removed})


def _h_name_set(req: dict, rest: bytes, state: PlcState, addr: dict) -> Decision:
    """名称登记：RUN 模式下名字不许改（``Data cannot be changed``）。"""
    if state.mode != MODE_PROGRAM:
        return _refuse(CODE_DATA_FIXED)
    name = req.get("name")
    if isinstance(name, (bytes, bytearray)) and name:
        # 名字是定长 8 字节的 bytes 字段，解得出来就用解出来的那份
        state.name = bytes(name)[:8]
    return OK


#: 服务码 → 受理判定
HANDLERS: dict[int, _Handler] = {
    0x0101: _h_memory_read,
    0x0102: _h_memory_write,
    0x0103: _h_memory_fill,
    0x0105: _h_memory_transfer,
    0x2301: _h_forced_set,
    0x2302: _h_forced_cancel,
    0x0201: _h_param_read,
    0x0202: _h_param_write,
    0x0220: _h_data_link_read,
    0x0306: _h_program_read,
    0x0307: _h_program_write,
    0x0308: _h_program_clear,
    0x0401: _h_run,
    0x0402: _h_stop,
    0x0501: _h_controller_data,
    0x0502: _h_connection_data,
    0x0601: _h_status_read,
    0x0620: _h_cycle_time,
    0x0701: _h_clock_read,
    0x0702: _h_clock_write,
    0x0920: _h_message_read,
    0x0C01: _h_access_right,
    0x2101: _h_error_clear,
    0x2102: _h_error_log_read,
    0x2205: _h_file_delete,
    0x2601: _h_name_set,
}


# ---------------------------------------------------------- 应答字节

#: 服务码 → 布局名。模块级算一次：catalog 不会在运行期变，逐帧去读它既慢，
#: 又把「这张表从哪来」摊到每一个调用点上
SERVICES: dict[int, str] = service_table()


def _request_values(layout_name: str, data: bytes) -> tuple[dict[str, Any], bytes]:
    """按布局解出请求的参数区，连同其后的变长数据段。

    不带 ``count`` 的 bytes 字段不计入定长部分（见
    :func:`icsgen.protocols.fins.layouts.fixed_size`），所以尾段只能自己切。
    命令数据比布局还短（形帧）时退化成「无字段可回显」而不是抛出去 ——
    抛了这一帧就没有应答，抓包窗口里只剩一条光秃秃的请求，比回一份
    缺省形状更难解释。
    """
    layout = get_layout(layout_name)
    size = fixed_size(layout.request)
    try:
        values = decode(layout.request, data)
    except (DecodeError, CodecError):
        return {}, b""
    return values, data[size:]


def _response_body(layout_name: str, req: dict[str, Any], decision: Decision) -> bytes:
    """拼应答的命令数据：结束码打头，其后是回显与数据段。

    回显规则与 :meth:`icsgen.protocols.fins.adapter.FinsAdapter._values` 同源：
    凡请求与应答布局同名的字段（参数码 / 起始字 / 词数 / 程序号 / 信息选择域）
    一律照抄请求，FINS 的应答真就是这么回的。判定给出的取值优先于回显，尾缀
    只在判定没有点名时按合并后的计数器铺出来。

    ⚠️ 拒绕时也走这一个函数（见模块 docstring 的「应答形状」）：结束码非零而
    形状不变，是 tshark 4.4 下 26 个服务零告警的唯一形态。
    """
    layout = get_layout(layout_name)
    _, response_tail = get_tails(layout_name)
    values: dict[str, Any] = {
        f.name: req[f.name]
        for f in layout.response
        if f.name != "end_code" and f.name in req
    }
    values["end_code"] = decision.end_code
    values.update(decision.values)
    if response_tail is not None and response_tail.name not in values:
        values[response_tail.name] = tail_bytes(response_tail, {**req, **values})
    return encode(layout.response, values)


def answer_message(raw: bytes, state: PlcState, lock: threading.Lock) -> bytes | None:
    """一条裸 FINS 请求 → 一条裸应答；不该回话的帧返回 None。

    应答的地址域是请求的镜像（目的 ⇄ 源互换）、ICF 换成 0xC1、SID 原样回显
    —— 与 :meth:`icsgen.protocols.fins.adapter.FinsAdapter.build_response` 同一
    套写法，所以正常受理的那些能逐字节对上合成预期。TCP 与 UDP 共用这个
    函数：区别只在外面套不套包装层。
    """
    try:
        info = framing.parse_frame(raw)
    except ValueError:
        return None
    command = info.get("command")
    if command is None or bool(info.get("is_response")):
        # 不是请求：要么本身就是应答，要么是纯包装层控制报文切出来的空消息
        return None
    service = int(command)
    head = {key: int(info[key] or 0) for key in ("dna", "da1", "da2", "sna", "sa1", "sa2")}
    mirror = {
        "dna": head["sna"],
        "da1": head["sa1"],
        "da2": head["sa2"],
        "sna": head["dna"],
        "sa1": head["da1"],
        "sa2": head["da2"],
        "sid": int(info["sid"] or 0),
    }
    with lock:
        handler = HANDLERS.get(service)
        layout_name = SERVICES.get(service)
        if handler is None or layout_name is None:
            # 目录里没有这个服务码 = 这台 CPU 不认得的命令。只回结束码：未知
            # 服务在 dissector 的分支表里落到 default，没有长度预期可违
            only = CODE_UNDEFINED_COMMAND.to_bytes(2, "big")
            return framing.build_response(service, only, **mirror)
        req, rest = _request_values(layout_name, bytes(info["data"]))
        decision = handler(req, rest, state, head)
        body = _response_body(layout_name, req, decision)
    return framing.build_response(service, body, **mirror)


# ---------------------------------------------------------- 包装层


@dataclass
class _Link:
    """一条已经拿到节点号的 FINS/TCP 链路（连接表里的一格）。"""

    client: int
    server: int


def _tcp_error(command: int) -> int:
    """包装层命令的「做不了」回执码，与适配器给异常变体选的同一张表。"""
    return int(TCP_EXCEPTION_ERRORS.get(command, framing.TCP_ERROR_UNSUPPORTED))


class FinsPlcServer:
    """自研 Omron PLC 的 FINS 服务端：真 TCP + 真 UDP 监听。

    与 :class:`icsgen.protocols.dnp3.server.Dnp3OutstationServer` 同一个用法：
    :func:`answer_message` 是纯函数式的裁决核心（一帧裸消息进、一帧裸消息出，
    单测直接测它），:meth:`start` 把同一套判定架到真套接字上。状态挂在实例上，
    所以同一个会话里的先后操作看得见彼此的效果（程序停下来之后才改得了名，
    也才取消得了强制表）。

    ``transports`` 决定起哪几种监听：一次生成只用一种载体，另一种不必占端口。
    """

    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = DEFAULT_PORT,
        transports: Sequence[str] = ("tcp", "udp"),
        state: PlcState | None = None,
        max_connections: int = MAX_CONNECTIONS,
    ) -> None:
        self.host = host
        self.transports = tuple(transports)
        self.state = state if state is not None else PlcState()
        self.max_connections = int(max_connections)
        self._requested_port = int(port)
        self._tcp_port = 0
        self._udp_port = 0
        self._lock = threading.Lock()
        self._running = threading.Event()
        self._listen: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        #: 被占住的连接表格（全局计数，断开与掉线都会释放）
        self._links: list[_Link] = []

    @property
    def port(self) -> int:
        """实际监听端口（传 0 时由内核分配，供测试取用）。"""
        return self._tcp_port or self._udp_port or self._requested_port

    # ------------------------------------------------------------ 监听

    def start(self) -> "FinsPlcServer":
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
        """一条 TCP 连接上的帧循环。

        连接套接字必须由本线程关掉（:meth:`stop` 只关得住监听套接字），链路
        占用也在这里释放：真 PLC 在 TCP 断掉时会把那一格连接表还回去。
        """
        session: dict[str, Any] = {"link": None}
        try:
            self._conn_frames(conn, session)
        finally:
            self._free_link(session)

    def _conn_frames(self, conn: socket.socket, session: dict[str, Any]) -> None:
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
                    # 包装层不可识别：不猜下一帧从哪儿开始，把这段丢掉重找帧头
                    buffer.clear()
                    continue
                for frame in frames:
                    reply = self._tcp_reply(frame, session)
                    if reply is None:
                        continue
                    try:
                        conn.sendall(reply)
                    except OSError:
                        return

    def _udp_loop(self, sock: socket.socket) -> None:
        """UDP 9600：一个数据报就是一条裸消息，不套包装层。"""
        while self._running.is_set():
            try:
                data, peer = sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                return
            answer = answer_message(data, self.state, self._lock)
            if answer is None:
                continue
            try:
                sock.sendto(answer, peer)
            except OSError:
                return

    # -------------------------------------------------------- 包装层裁决

    def _tcp_reply(self, frame: bytes, session: dict[str, Any]) -> bytes | None:
        """一整帧包装层报文 → 该发回去的那一整帧（不回话时 None）。"""
        try:
            info = framing.parse_frame(frame)
        except ValueError:
            return None
        command = info.get("tcp_command")
        if command is None:
            # 流里出现没包装层的裸消息：真机不会这样，回什么都是猜
            return None
        number = int(command)
        if number == framing.TCP_FRAME_SEND:
            message = frame[int(info["message_offset"]) :]
            answer = answer_message(message, self.state, self._lock)
            return None if answer is None else framing.wrap_tcp(answer)
        if number == framing.TCP_NODE_ADDRESS_SEND:
            return self._node_address_reply(session)
        if number == framing.TCP_CONNECTION_CONFIRM:
            return self._release_reply(session, info["client"], info["server"])
        if number == framing.TCP_FRAME_SEND_ERROR:
            # 帧发送错误通知在真机上是由服务器单向发出的：客户端把它回发
            # 过来，PLC 不回话（场景里那两条 expect_response: false 说的就是这件事）
            return None
        # 一切没实现的控制命令：同命令回一条「命令不支持」
        return framing.build_tcp_control(number, error=_tcp_error(number))

    def _node_address_reply(self, session: dict[str, Any]) -> bytes:
        """节点地址数据发送（命令 0）→ 命令 1 带回分配好的节点号。

        同一条连接重复索取也会拿到 0x00000020：本实现只在连接断开时归还那一
        格（见 :meth:`_free_link`），所以下一条索取真的把表顶满了 —— 连接表只有
        :data:`MAX_CONNECTIONS` 格，不是查表查出来的。
        """
        with self._lock:
            if len(self._links) >= self.max_connections:
                # 连接表只有 MAX_CONNECTIONS 格，被占满了就不再多给一个节点号
                return framing.build_tcp_control(
                    framing.TCP_NODE_ADDRESS_REPLY,
                    error=_tcp_error(framing.TCP_NODE_ADDRESS_SEND),
                    client=TCP_CLIENT_NODE,
                    server=TCP_SERVER_NODE,
                )
            link = _Link(client=TCP_CLIENT_NODE, server=TCP_SERVER_NODE)
            self._links.append(link)
            session["link"] = link
            return framing.build_tcp_control(
                framing.TCP_NODE_ADDRESS_REPLY, client=link.client, server=link.server
            )

    def _release_reply(self, session: dict[str, Any], client: Any, server: Any) -> bytes:
        """连接确认（命令 6）= 断链：客户端与服务器节点号相同 → 0x00000024。

        回 0x24 那一条**不**释放链路：请求说的是一笔不存在的对应关系，本连接
        的节点号还得留着。尾巴原样回显请求里那两个节点号，不换成服务器自己
        的缺省值。
        """
        if client is not None and server is not None and int(client) == int(server):
            return framing.build_tcp_control(
                framing.TCP_CONNECTION_CONFIRM,
                error=_tcp_error(framing.TCP_CONNECTION_CONFIRM),
                client=int(client),
                server=int(server),
            )
        self._free_link(session)
        return framing.build_tcp_control(
            framing.TCP_CONNECTION_CONFIRM,
            client=int(client or TCP_CLIENT_NODE),
            server=int(server or TCP_SERVER_NODE),
        )

    def _free_link(self, session: dict[str, Any]) -> None:
        """把这一格连接表还回去（断开与 TCP 掉线都走这里）。"""
        held = session.pop("link", None)
        if held is None:
            return
        with self._lock:
            with contextlib.suppress(ValueError):
                self._links.remove(held)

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
            self._links.clear()
        self._tcp_port = 0
        self._udp_port = 0

    def describe(self) -> dict[str, Any]:
        """给就绪行用的状态快照（不参与任何判定）。"""
        with self._lock:
            links = len(self._links)
        return {
            "backend": "icsgen 自研",
            "transports": list(self.transports),
            "tcp_port": self._tcp_port or self._requested_port,
            "udp_port": self._udp_port or self._requested_port,
            "server_node": TCP_SERVER_NODE,
            "client_node": TCP_CLIENT_NODE,
            "links": links,
            "max_connections": self.max_connections,
            "mode": self.state.mode,
            "files": list(self.state.files),
            # 本仓的形状选择：拒绝也带全应答形状（见模块 docstring 的 ⚠️）
            "response_shape": "full",
        }
