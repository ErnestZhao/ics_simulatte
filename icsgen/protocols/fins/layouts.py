"""Omron FINS 的命令数据布局。

布局描述**命令字之后**的字节。请求侧就是命令数据；应答侧的第一个字段一律
是 2 字节的结束码（`omron.response.code`），其后才是该服务的数据 —— 这是
FINS 与 Modbus 最大的结构差别：Modbus 的异常靠功能码 + 异常码两字节表达，
FINS 的应答**永远是**结束码打头，正常与否只看它的值。

⚠️ 每个布局的单边长度都取自与 tshark 4.4 的逐帧对拍（真帧来自
emrek/OMRON/omron.pcap、omron1/omron2 与 omron/omron_test.pcap，另加本机
构造的定形帧）。判据是「命令数据的长度与该服务的固定布局相符」：多一个字节
或少一个字节，UDP 与 TCP 载体下 tshark 都给
`[Expert Info (Warning/Malformed): Unexpected Length]`，长度相符时零告警。

⚠️ 三个反直觉的点，都是对拍出来的：

  · **0x0501 的应答只认 94 字节那一种形状**（model 20 + version 20 +
    for_system_use 40 + Area Data 12）。真帧里另有一种 69 字节的 CPU Bus 形态，
    它脱离配对请求就报 Unexpected Length —— 单帧构造的生成器复现不了，
    故本仓只产 94 字节形态。
  · **0x0201 / 0x0306 / 0x0307 的应答必须回显请求里的参数区**，只回结束码
    会被判脏；而 0x0102 / 0x0307 之外的多数写类应答只回结束码是干净的。
    这就是 `adapter` 里「应答侧与请求侧同名字段按回显取值」那条规则的来源。
  · **0x0702 的年份只占 1 字节**（公元年的后两位），凑成 7 字节；写成 2 字节
    的 2026 会让命令数据多出一个字节而被判脏。

## 末尾那段「长度不在帧里」的数据

FINS 的读类应答不回传数据长度（0x0101 的应答就是「结束码 + 数据」，
数据有多长由请求的词数决定）。内核的 decoder 需要一个**同帧**的长度字段才能
解变长数组，这种「剩余字节全是数据」的形态装不进声明式布局 —— 与 ENIP 的
CIP 响应数据是同一个处理方式：**由协议层自己按剩余长度组装**。

具体分工写在 :data:`TAILS` 里，布局中那个尾缀字段声明成不带 `count` 的
``bytes``（编码器原样写出收到的字节串，正好合用）：

  · `layouts.tail_bytes()` 按驱动它的计数标量算出应有长度；
  · `adapter` 在编码前把这段填进取值；
  · `inspect` 用 :func:`fixed_size` 跳过定长部分，把剩余字节整段展示成它。

驱动计数字段的解析顺序是「应答侧同名字段 → 请求侧同名字段」：前者对应
0x0220 的 `record_count`（应答自己带的条数），后者对应 0x0101 的 `count`
（词数只在请求里出现）。
"""

from __future__ import annotations

from dataclasses import dataclass

from icsgen.codec.fields import FIELD_SIZES, Field, Layout


@dataclass(frozen=True)
class Tail:
    """布局末尾那段「长度不在帧里」的数据。

    ``field`` 是驱动长度的计数字段名；为 ``None`` 时长度恒定为 ``unit``。
    ``unit`` 是一个计数单位占的字节数（词 = 2，强制位记录 = 6，
    数据链路表条目 = 8，连接单元 = 21，错误日志记录 = 10）。
    ``fill`` 是填充内容，按字节循环铺满整段 —— 真帧的读出数据是 0xCCCC 序列，
    这里就用它，免得整段零字节看起来像截断。
    """

    name: str
    field: str | None = None
    unit: int = 0
    fill: bytes = b"\x00\x00"


def fixed_size(fields: tuple[Field, ...]) -> int:
    """定长部分的字节数（不带 ``count`` 的尾缀 bytes 字段不计入）。"""
    total = 0
    for field in fields:
        if field.type == "bytes" and field.count is None and field.count_from is None:
            continue
        if field.type.startswith("array["):
            total += FIELD_SIZES[field.type[6:-1]] * (field.count or 0)
        elif field.type == "bitfield":
            total += (field.bit_width or 0) // 8
        elif field.type == "bytes":
            total += field.count or 0
        else:
            total += FIELD_SIZES[field.type]
    return total


def tail_bytes(tail: Tail | None, values: dict[str, object]) -> bytes:
    """按计数标量铺出尾缀数据段。取不到计数器时给一个单位，绝不返回空。"""
    if tail is None:
        return b""
    if tail.field is None:
        length = tail.unit
    else:
        raw = values.get(tail.field)
        length = tail.unit * int(raw or 0) if raw is not None else tail.unit
    if length <= 0:
        return b""
    return (tail.fill * (length // len(tail.fill) + 1))[:length]


# ---- 应答侧公共字段 ----------------------------------------------------

#: 结束码（`omron.response.code`，uint16 = 主码 << 8 | 次码）。
#: 真帧统计里绝大多数是 0x0000（Normal completion）—— 正常应答就是它。
_END = Field("end_code", "uint16", default=0x0000)


# ---- 内存区访问（0x01xx）-----------------------------------------------

#: 0x0101 内存区读出：请求 = 区域码 + 起始字 + 位 + 词数；应答 = 结束码 + 数据
_MEMORY_READ = Layout(
    request=(
        Field("area", "uint8", default=0x82),
        Field("word", "uint16", default=0x0000),
        Field("bit", "uint8", default=0x00),
        Field("count", "uint16", default=4),
    ),
    response=(_END, Field("data", "bytes", default=b"\xcc\xcc")),
)

#: 0x0102 内存区写入：请求在词数之后跟着 2×词数 字节的数据；应答只有结束码
_MEMORY_WRITE = Layout(
    request=(
        Field("area", "uint8", default=0x82),
        Field("word", "uint16", default=0x0000),
        Field("bit", "uint8", default=0x00),
        Field("count", "uint16", default=2),
        Field("data", "bytes", default=b"\xcc\xcc"),
    ),
    response=(_END,),
)

#: 0x0103 内存区填充：数据段是一个 2 字节的填充字（不是变长），共 8 字节
_MEMORY_FILL = Layout(
    request=(
        Field("area", "uint8", default=0x82),
        Field("word", "uint16", default=0x0000),
        Field("bit", "uint8", default=0x00),
        Field("count", "uint16", default=8),
        Field("fill", "uint16", default=0x0000),
    ),
    response=(_END,),
)

#: 0x0105 内存区传送：源与目的各 4 字节（区域码 + 起始字 + 位），再加词数
_MEMORY_TRANSFER = Layout(
    request=(
        Field("src_area", "uint8", default=0x82),
        Field("src_word", "uint16", default=0x0000),
        Field("src_bit", "uint8", default=0x00),
        Field("dst_area", "uint8", default=0x82),
        Field("dst_word", "uint16", default=0x0100),
        Field("dst_bit", "uint8", default=0x00),
        Field("count", "uint16", default=4),
    ),
    response=(_END,),
)

#: 0x2301 强制置位 / 复位：计数 2 字节 + 每条 6 字节
#: （规格 2 + 区域码 1 + 字地址 2 + 位 1，规格取自 `omron.set_reset_specification`）
_FORCED_SET = Layout(
    request=(
        Field("count", "uint16", default=1),
        Field("points", "bytes", default=b"\x00\x01\x82\x00\x00\x01"),
    ),
    response=(_END,),
)

#: 0x2302 强制置位 / 复位取消：无命令数据，应答只有结束码
_FORCED_CANCEL = Layout(request=(), response=(_END,))


# ---- 参数区与数据链路表（0x02xx）---------------------------------------

#: 0x0201 参数区读出：参数码 + 起始字 + 组数；应答回显这三项再跟数据
_PARAM_READ = Layout(
    request=(
        Field("code", "uint16", default=0x8010),
        Field("word", "uint16", default=0x0000),
        Field("count", "uint16", default=2),
    ),
    response=(
        _END,
        Field("code", "uint16", default=0x8010),
        Field("word", "uint16", default=0x0000),
        Field("count", "uint16", default=2),
        Field("data", "bytes", default=b"\xcc\xcc"),
    ),
)

#: 0x0202 参数区写入：请求在参数区三件套之后跟数据；应答只有结束码
_PARAM_WRITE = Layout(
    request=(
        Field("code", "uint16", default=0x8010),
        Field("word", "uint16", default=0x0000),
        Field("count", "uint16", default=2),
        Field("data", "bytes", default=b"\xcc\xcc"),
    ),
    response=(_END,),
)

#: 0x0220 数据链路表读出：应答 = 结束码 + 条数(1) + 每条 8 字节
#: （CIO 起始字 2 + 单元种类 1 + DM 起始字 2 + 总字数 2）
_DATA_LINK_READ = Layout(
    request=(
        Field("reserved", "uint16", default=0x0000),
        Field("unit", "uint16", default=0x0000),
        Field("first", "uint16", default=0x0000),
        Field("count", "uint16", default=1),
    ),
    response=(
        _END,
        Field("record_count", "uint8", default=1),
        Field("records", "bytes", default=b"\x00\x00\x00\x00\x00\x00\x00\x00"),
    ),
)


# ---- 程序区与运行模式（0x03xx / 0x04xx）--------------------------------

#: 0x0306 程序区读出：程序号 + 起始步 + 步数；应答回显这三项再跟数据
_PROGRAM_READ = Layout(
    request=(
        Field("program_number", "uint16", default=0x0000),
        Field("begin", "uint32", default=0x00000000),
        Field("count", "uint16", default=2),
    ),
    response=(
        _END,
        Field("program_number", "uint16", default=0x0000),
        Field("begin", "uint32", default=0x00000000),
        Field("count", "uint16", default=2),
        Field("data", "bytes", default=b"\xcc\xcc"),
    ),
)

#: 0x0307 程序区写入：应答必须回显程序号 + 起始步 + 步数（只回结束码是脏的）
_PROGRAM_WRITE = Layout(
    request=(
        Field("program_number", "uint16", default=0x0000),
        Field("begin", "uint32", default=0x00000000),
        Field("count", "uint16", default=2),
        Field("data", "bytes", default=b"\xcc\xcc"),
    ),
    response=(
        _END,
        Field("program_number", "uint16", default=0x0000),
        Field("begin", "uint32", default=0x00000000),
        Field("count", "uint16", default=2),
    ),
)

#: 0x0308 程序区清除：程序号 + 清除规格，共 3 字节
_PROGRAM_CLEAR = Layout(
    request=(
        Field("program_number", "uint16", default=0x0000),
        Field("clear_code", "uint8", default=0x00),
    ),
    response=(_END,),
)

#: 0x0401 运行：程序号 + 模式码（`omron.mode_code`：0 PROGRAM / 1 DEBUG /
#: 2 MONITOR / 4 RUN），共 3 字节
_RUN = Layout(
    request=(
        Field("program_number", "uint16", default=0x0000),
        Field("mode", "uint8", default=0x04),
    ),
    response=(_END,),
)

#: 0x0402 停止：无命令数据
_STOP = Layout(request=(), response=(_END,))


# ---- 控制器与网络状态（0x05xx / 0x06xx / 0x07xx）-----------------------

#: 0x0501 控制器数据读出：应答是定长 94 字节（见模块 docstring 的第一条 ⚠️）。
#: Area Data 的 12 字节拆成八个字段 —— tshark 也是逐个解出来的。
_CONTROLLER_DATA = Layout(
    request=(Field("sub_code", "uint8", default=0x00),),
    response=(
        _END,
        Field("model", "bytes", count=20, default=b"CS1G-CPU44H".ljust(20, b" ")),
        Field("version", "bytes", count=20, default=b"1.23".ljust(20, b" ")),
        Field("for_system_use", "bytes", count=40, default=bytes(40)),
        Field("program_area_size", "uint16", default=0x0FA0),
        Field("iom_size", "uint8", default=0x08),
        Field("dm_words", "uint16", default=0x3000),
        Field("timer_counter_size", "uint8", default=0x04),
        Field("expansion_dm_size", "uint8", default=0x00),
        Field("steps", "uint16", default=0x7530),
        Field("card_kind", "uint8", default=0x00),
        Field("card_size", "uint16", default=0x0000),
    ),
)

#: 0x0502 连接数据读出：应答 = 结束码 + 单元数(1) + 每个单元 21 字节
#: （单元地址 1 + 机种名 20）
_CONNECTION_DATA = Layout(
    request=(
        Field("unit", "uint8", default=0x00),
        Field("count", "uint8", default=1),
    ),
    response=(
        _END,
        Field("unit_count", "uint8", default=1),
        Field("units", "bytes", default=b"\x00" + b"CS1G-CPU44H".ljust(20, b" ")),
    ),
)

#: 0x0601 控制器状态读出：应答 = 结束码 + 状态 1 + 模式 1 + 致命错 2 +
#: 非致命错 2 + 信息号 2 + FALS 2 + 错误信息 16 = 28 字节
_STATUS_READ = Layout(
    request=(),
    response=(
        _END,
        Field("status", "uint8", default=0x00),
        Field("mode", "uint8", default=0x04),
        Field("fatal_error", "uint16", default=0x0000),
        Field("non_fatal_error", "uint16", default=0x0000),
        Field("message", "uint16", default=0x0000),
        Field("fals", "uint16", default=0x0000),
        Field("error_message", "bytes", count=16, default=b"\x00" * 16),
    ),
)

#: 0x0620 循环时间读出：应答 = 结束码 + 平均 / 最大 / 最小各 4 字节 = 14
_CYCLE_TIME = Layout(
    request=(Field("parameter", "uint8", default=0x00),),
    response=(
        _END,
        Field("average", "uint32", default=0x00003A98),
        Field("maximum", "uint32", default=0x00004E20),
        Field("minimum", "uint32", default=0x00002710),
    ),
)

#: 0x0701 时钟读出：应答 = 结束码 + 年月日时分秒 + 星期，各 1 字节 = 9
_CLOCK_READ = Layout(
    request=(),
    response=(
        _END,
        Field("year", "uint8", default=0x1A),
        Field("month", "uint8", default=0x01),
        Field("date", "uint8", default=0x01),
        Field("hour", "uint8", default=0x00),
        Field("minute", "uint8", default=0x00),
        Field("second", "uint8", default=0x00),
        Field("day", "uint8", default=0x01),
    ),
)

#: 0x0702 时钟写入：七字节，年份只占 1 字节（公元年后两位，见模块 docstring）
_CLOCK_WRITE = Layout(
    request=(
        Field("year", "uint8", default=0x1A),
        Field("month", "uint8", default=0x01),
        Field("date", "uint8", default=0x01),
        Field("hour", "uint8", default=0x12),
        Field("minute", "uint8", default=0x00),
        Field("second", "uint8", default=0x00),
        Field("day", "uint8", default=0x01),
    ),
    response=(_END,),
)

#: 0x0920 信息读出 / 清除 / FAL·FALS 读出：请求是 2 字节的信息选择域
#: （1 字节会被判脏）。
#: ⚠️ 应答只有三种合法长度：2（只回结束码）、20（结束码 + FAL/FALS 编号 2
#: + 错误信息 16）、以及 **4 + 32N**（结束码 + 信息选择域回显 + N 条 32
#: 字节的读出信息）。本仓取 N=1 的那种，共 36 字节 —— 少了中间那 2 字节
#: 的回显（= 34），dissector 的 `while (remaining >= 32)` 一次都不进，剩下的
#: 30 字节直接判 Unexpected Length。
_MESSAGE_READ = Layout(
    request=(Field("message_select", "uint16", default=0x00FF),),
    response=(
        _END,
        Field("message_select", "uint16", default=0x00FF),
        Field("message_text", "bytes", count=32, default=b"HOMING CYCLE OK".ljust(32)),
    ),
)

#: 0x0C01 访问权获取：应答 = 结束码 + 单元号 + 节点号 + 网络号 各 1 字节 = 5
_ACCESS_RIGHT = Layout(
    request=(Field("program_number", "uint16", default=0x0000),),
    response=(
        _END,
        Field("unit", "uint8", default=0x00),
        Field("node", "uint8", default=0x0C),
        Field("network", "uint8", default=0x00),
    ),
)


# ---- 错误与文件（0x21xx / 0x22xx / 0x26xx）------------------------------

#: 0x2101 错误清除：FAL 编号 2 字节
_ERROR_CLEAR = Layout(
    request=(Field("fal_number", "uint16", default=0x0000),),
    response=(_END,),
)

#: 0x2102 错误日志读出：应答 = 结束码 + 最多记录数 + 已存记录数 + 本次返回
#: 条数（各 2 字节），其后每条 10 字节的日志记录
_ERROR_LOG_READ = Layout(
    request=(
        Field("start", "uint16", default=0x0000),
        Field("count", "uint16", default=1),
    ),
    response=(
        _END,
        Field("max_records", "uint16", default=0x0064),
        Field("stored_records", "uint16", default=0x0001),
        Field("no_records", "uint16", default=0x0001),
        Field("records", "bytes", default=bytes(10)),
    ),
)

#: 0x2205 文件删除：磁盘号 + 文件数，其后每个文件名 **12** 字节。
#: ⚠️ 文件数必须与后面的文件名个数一致，对不上就是 Unexpected Length
#: （实测：`No. of files` 写 0x0304 却只给 11 字节名字 → 判脏）。
#: 长度也不是任意的：入口条件 `remaining >= 16` 加 12 字节一格，
#: 故合法总长是 4 + 12N（N ≥ 1）。
_FILE_DELETE = Layout(
    request=(
        Field("disk", "uint16", default=0x0000),
        Field("no_files", "uint16", default=1),
        Field("names", "bytes", default=b"REPORT.BIN".ljust(12, b" ")),
    ),
    response=(_END, Field("no_files", "uint16", default=1)),
)

#: 0x2601 名称登记：8 字节的名字
_NAME_SET = Layout(
    request=(Field("name", "bytes", count=8, default=b"CPU01   ".ljust(8, b" ")),),
    response=(_END,),
)


# ---- 纯 FINS/TCP 包装层（没有裸消息，布局只给 inspect 兜底）-------------

#: 连接建立 / 断开 / 错误通知：命令数据全在包装层里，消息层为空
_TCP_CONTROL = Layout(request=(), response=())


#: 布局名 → 布局
LAYOUTS: dict[str, Layout] = {
    "memory_read": _MEMORY_READ,
    "memory_write": _MEMORY_WRITE,
    "memory_fill": _MEMORY_FILL,
    "memory_transfer": _MEMORY_TRANSFER,
    "forced_set": _FORCED_SET,
    "forced_cancel": _FORCED_CANCEL,
    "param_read": _PARAM_READ,
    "param_write": _PARAM_WRITE,
    "data_link_read": _DATA_LINK_READ,
    "program_read": _PROGRAM_READ,
    "program_write": _PROGRAM_WRITE,
    "program_clear": _PROGRAM_CLEAR,
    "run": _RUN,
    "stop": _STOP,
    "controller_data": _CONTROLLER_DATA,
    "connection_data": _CONNECTION_DATA,
    "status_read": _STATUS_READ,
    "cycle_time": _CYCLE_TIME,
    "clock_read": _CLOCK_READ,
    "clock_write": _CLOCK_WRITE,
    "message_read": _MESSAGE_READ,
    "access_right": _ACCESS_RIGHT,
    "error_clear": _ERROR_CLEAR,
    "error_log_read": _ERROR_LOG_READ,
    "file_delete": _FILE_DELETE,
    "name_set": _NAME_SET,
    "tcp_control": _TCP_CONTROL,
}

#: 布局名 → (请求侧尾缀, 应答侧尾缀)。没登记的布局没有尾缀段。
#: 单位字节数与驱动字段全都来自对拍：词 = 2 字节，强制位记录 = 6 字节，
#: 数据链路表条目 = 8 字节，连接单元 = 21 字节，错误日志记录 = 10 字节，
#: 文件名 = 12 字节（不是规格书里的 16 —— 以 dissector 的 12 字节一格为准）。
TAILS: dict[str, tuple[Tail | None, Tail | None]] = {
    "memory_read": (None, Tail("data", "count", 2, b"\xcc\xcc")),
    "memory_write": (Tail("data", "count", 2, b"\xcc\xcc"), None),
    "param_read": (None, Tail("data", "count", 2, b"\xcc\xcc")),
    "param_write": (Tail("data", "count", 2, b"\xcc\xcc"), None),
    "data_link_read": (None, Tail("records", "record_count", 8, bytes(8))),
    "program_read": (None, Tail("data", "count", 2, b"\xcc\xcc")),
    "program_write": (Tail("data", "count", 2, b"\xcc\xcc"), None),
    "forced_set": (Tail("points", "count", 6, b"\x00\x01\x82\x00\x00\x01"), None),
    "connection_data": (
        None,
        Tail("units", "unit_count", 21, b"\x00" + b"CS1G-CPU44H".ljust(20, b" ")),
    ),
    "error_log_read": (None, Tail("records", "no_records", 10, bytes(10))),
    "file_delete": (Tail("names", "no_files", 12, b"REPORT.BIN".ljust(12, b" ")), None),
}


def get_layout(name: str) -> Layout:
    """按名称取布局，不存在时抛 KeyError。"""
    try:
        return LAYOUTS[name]
    except KeyError as exc:
        raise KeyError(f"不存在布局 {name!r}，可用布局：{sorted(LAYOUTS)}") from exc


def get_tails(name: str) -> tuple[Tail | None, Tail | None]:
    """按布局名取（请求侧, 应答侧）尾缀声明，没登记时两侧都是 None。"""
    return TAILS.get(name, (None, None))
