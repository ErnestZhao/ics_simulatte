"""IEEE C37.118 的帧体布局（公共头与时间标签之后的那段）。

## 为什么这里的布局是「算出来的」而不是写死的

C37.118 的帧体规模由**计数标量**决定：CONFIG 帧里 NUMPH / NUMANCVA /
NUMDIGSTA 三个数直接决定后面名字块、转换因子块、数字掩码块的长度；DATA
帧里根本没有这三个数 —— 它的内容规模由**同会话那份 CONFIG** 决定，元素
宽度又由 CONFIG 的 CFGDATFW 四个格式位决定。内核的 ``Field`` 只能表达
「本帧内的计数标量 → 本帧内的数组」这一种关系，所以：

  · **CONFIG 用声明式计数**：三个计数标量是帧内的真字段，数组用
    ``count_from``（解码）+ ``len_from_request``（构造）挂到它们上面 ——
    与 Modbus FC10 的 quantity/values 同一套机制，帧自描述，解预览不需要
    任何外部参数。
  · **DATA / CMD 用工厂**：数组的元素个数在构造布局时就钉死（``count=N``），
    因为帧里没有可挂的计数标量。于是同一份布局的字节长度等于这份数据集里
    这一帧的实测长度，一个字节都不能差 —— 差了本仓照样自洽（frsize 跟着
    实际长度写），但 tshark 会按 CONFIG 声明的规模去数 DATA 的字节，
    读出来的每个字段都错位。

:func:`shape_layout` 是唯一的入口：适配器按「catalog 缺省值 + 场景参数」
算出形状，预览侧按同一份 catalog 缺省值算 —— 两边共用一份形状表，不会分叉。

## CFGDATFW 的四个格式位（实测掩码取自 ``tshark -G fields``）

::

    bit3 dfreq_format   0x8   1 = 32 位 IEEE 浮点，0 = 16 位整数
    bit2 analog_format  0x4   同上
    bit1 phasor_format  0x2   同上
    bit0 phasor_notation 0x1  1 = 极坐标（幅值 + 相角），0 = 直角坐标（实部 + 虚部）

⚠️ **bit0 不改变任何元素的字节宽度**：极坐标与直角坐标都是每相量两个数，
tshark 只在显示时换算（实测同一份 DATA 帧 bit0 写 0 / 写 1，
它从「notation: rectangular」换成「notation: polar」，字节解读不变）。

⚠️ **16 位数值是有符号的**（int16），32 位的按 IEEE-754 **位模式**建模成
uint32 —— 内核的 ``FIELD_SIZES`` 没有浮点类型，与 HART-IP 的浮点同处理。
缺省值取有意义的位模式而不是 0xFFFFFFFF：顶格到 0xFFFFFFFF 会让 tshark
念出 ``NaN``，那不是边界，是坏传感器。

## DATA 体的元素顺序（实测，与规范目录顺序不同）

::

    FLAGS(2) | 相量块 | FREQ(2或4) | DFREQ(2或4) | 模拟块 | 数字块

这个顺序是用**标记值交叉读**钉下来的：往五个块里各写一个可辨认的数，
tshark 念成 freq / dfreq / analog / digital 的位置与书写顺序一致。按规范
目录里「PH | AN | DIG | FREQ | DFREQ」的直觉写会让每个字段都错位，而
tshark 不报任何错 —— 它只是把 1000 念成 1000 毫Hz 的频率偏差。

⚠️ **数字通道标签是 ``16 × NUMDIGSTA`` 个 16 字节名字**（每个数字状态字
对应 16 个位），且**没有组名块**；4 字节的「正常位 / 有效位」掩码跟在
**所有转换因子之后**，不是在标签之后（实测：把掩码放前面会让 tshark 把
掩码的字节当成转换因子念出来，Valid bits 读成 0x04c4）。
"""

from __future__ import annotations

import struct
from collections.abc import Mapping
from typing import Any

from icsgen.codec.fields import Field, Layout

#: 一个名字（CNAM / 模拟名 / 数字通道名）的字节数
NAME_LEN = 16
#: 每个数字状态字带的通道名个数
DIGITAL_NAMES_PER_WORD = 16
#: 每个数字状态字带的掩码字节数（正常位 2 + 有效位 2）
DIGITAL_MASK_BYTES = 4
#: 缺省站名。✅ 实测语料的 STA 逐字是 `"PMU1            "`（`1PMU_UDP`）与
#: `"Blue PMU        "`（`1PMU_TCP`），都是定长 16 字节、空格填充；本仓用自定
#: 的 "Qoder PMU" 以免与某一份公开样本混淆，线上形态（补空格、超长截断）一致。
DEFAULT_STATION_NAME = b"Qoder PMU".ljust(NAME_LEN, b" ")
#: 转换因子缺省值：1.22e-3。✅ 实测 `1PMU_UDP` 的三个相量因子逐字就是
#: 0x000004c4（`1PMU_TCP` 用的是 0x00000001）
DEFAULT_FACTOR = 0x000004C4

#: CFGDATFW 的格式位
CFGDATFW_NOTATION = 0x1
CFGDATFW_PHASOR_FLOAT = 0x2
CFGDATFW_ANALOG_FLOAT = 0x4
CFGDATFW_FREQ_FLOAT = 0x8

#: 影响**字节结构**的参数。边界变体不顶它们（理由见 `PARAM_DEFAULTS`）。
SHAPE_PARAMS = frozenset(
    {"cfgdatfw", "num_phasors", "num_analog", "num_digital", "extended_bytes"}
)

#: 每个布局的**形状 + 内容**参数缺省值 —— 必须与 catalog.yaml 里各操作同名
#: 参数的 default 一致，tests/test_c37118_catalog.py 逐条钉这件事：预览侧
#: 拿不到场景参数，两边漂移会让预览与生成的帧按不同的形状解。
#: 缺省值本身就是「说得出口的一组数」：相量 10+j5、模拟量 1000（配上
#: 1.22e-3 的因子是 1.22 V）、频率偏差 10 mHz、数字全 1。
PARAM_DEFAULTS: dict[str, dict[str, Any]] = {
    "data": {
        "cfgdatfw": 0x0002,
        "num_phasors": 3,
        "num_analog": 1,
        "num_digital": 1,
        "phasor_real": 10,
        "phasor_imag": 5,
        "analog_value": 1000,
        "digital_word": 0xFFFF,
        "frequency_deviation": 10,
        "frequency_change_rate": 0,
    },
    "config_1": {
        "cfgdatfw": 0x0002,
        "num_phasors": 3,
        "num_analog": 1,
        "num_digital": 1,
        "timebase": 1000000,
        "station_name": "Qoder PMU",
        "idcode_data_source": 241,
        "conversion_factor": DEFAULT_FACTOR,
        "digital_mask": 0,
        "fnom": 1,
        "cfgcnt": 1,
        "fom": 50,
    },
    "config_2": {
        "cfgdatfw": 0x0002,
        "num_phasors": 3,
        "num_analog": 1,
        "num_digital": 1,
        "timebase": 1000000,
        "station_name": "Qoder PMU",
        "idcode_data_source": 241,
        "conversion_factor": DEFAULT_FACTOR,
        "digital_mask": 0,
        "fnom": 1,
        "cfgcnt": 1,
        "fom": 50,
    },
    # ⚠️ 命令帧缺省不带尾缀（体只有 2 字节的命令字，整帧 20 字节）：
    # 只有 `extended_frame`（命令 0x0008）这一个操作在 catalog 里把
    # `extended_bytes` 显式写成 4 —— 那个位是 CMDWORD 的家，别的命令帧
    # 多写四字节 tshark 只会把它们归进 synphasor.data。
    "command": {"extended_bytes": 0},
    "header": {"status": 0x0000, "frame_size": 1, "command": 0x0004},
}

#: 数值参数的值域（两侧共用，同时也是 catalog 里同名参数的边界）：
#: 元素值按两种格式都能装进这个区间 —— 16 位格式直接当 raw 整数写，
#: 32 位格式当**工程序数**转成 IEEE-754 位模式（见 :func:`_one`）。
NUMBER_MIN = -32768
NUMBER_MAX = 32767

#: 相量 / 模拟量的 16 位格式是有符号整数，32 位格式是浮点位模式
_INT16 = "int16"
_UINT32 = "uint32"


def _number_type(is_float: bool) -> str:
    """数值元素的类型：32 位格式走浮点位模式，16 位格式走有符号整数。"""
    return _UINT32 if is_float else _INT16


def _sized_names(prefix: str, count: int) -> bytes:
    """`count` 个 ``prefix<i>`` 名字，每个补齐到 16 字节后串成一整段。

    tshark 念出来的名字带一串尾随空格（实测
    ``Phasor #1: "PH0             "``）—— 名字格是定长 16 字节、空格填充，
    不靠 NUL 截断，所以缺省串的长度必须是 ``16 × 名字个数``。
    """
    return b"".join(f"{prefix}{index}".encode().ljust(NAME_LEN, b" ") for index in range(count))


def _name_block(
    name: str, count_field: str, prefix: str, *, per_unit: int = 1, units: int = 1
) -> Field:
    """一个「每格 16 字节」的名字块（相量名 / 模拟名 / 数字通道名）。

    `count_field` 是本帧里的计数标量名，名字块**自己另起一个 `name`**：
    内核按字段名往取值字典里写，与标量重名会让 :func:`variants._build_values`
    的第二遍把标量覆盖成字节串，第三遍再拿字节串去数长度 —— 整帧的计数
    当场作废。

    `per_unit` 是每个计数单位带的名字个数：数字状态字每字 16 个通道名，
    相量与模拟量都是 1。`units` 是缺省形状下的单位个数，只用来生成缺省
    字节串（构造时由场景参数换算实际长度）。
    """
    return Field(
        name,
        "bytes",
        count_from=count_field,
        count_is_elements=True,
        count_adjust=lambda n: n * per_unit * NAME_LEN,
        len_from_request=count_field,
        len_adjust=lambda n: n * per_unit * NAME_LEN,
        default=_sized_names(prefix, per_unit * units),
    )


def station_name_bytes(value: Any) -> bytes:
    """把站名参数念成正好 16 字节的线上形态。

    ⚠️ 不补零、也不留 NUL：STA 是定长 16 字节、**空格填充**的 ASCII，
    tshark 念出来的就是带尾随空格的 ``"Qoder PMU       "``。超出 16 字节的
    名字只能截断（2011 版的派生名才是变长的，本仓不产），截断与补零在
    帧上看不出区别，所以宁可在注释里明说。
    """
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        raw = str(value).encode("utf-8")
    return raw[:NAME_LEN].ljust(NAME_LEN, b" ")


def configuration_layout(
    *,
    num_phasors: int,
    num_analog: int,
    num_digital: int,
    cfgdatfw: int = 0x0002,
    timebase: int = 1000000,
    station_name: Any = DEFAULT_STATION_NAME,
    idcode_data_source: int = 241,
    conversion_factor: int = DEFAULT_FACTOR,
    digital_mask: int = 0,
    fnom: int = 1,
    cfgcnt: int = 1,
    fom: int = 50,
) -> Layout:
    """CONFIG-1 / CONFIG-2 的体：两份配置帧在 tshark 4.4 里走**同一个解包路径**。

    实测同一份载荷给 frtype=2 与 frtype=3，导出的字段只有一个差别
    （frtype=3 多一个 ``synphasor.fracsec_ms``），其余 32 个字段逐字节相同
    —— 2005 与 2011 的配置帧结构差异（派生名块、CMDWORD）这个 dissector
    不实现，所以两个操作共用下面这一张表。

    三个计数直接决定后面名字块 / 转换因子块 / 数字掩码块的长度，所以它们
    既是布局字段、又是本函数的入参（⚠️ 必须是普通字段而不是 ``count_of``：
    :func:`variants._build_values` 的第二遍拿不到 ``count_of`` 字段的值，
    挂了它的数组会退化成 1 个元素）。

    ⚠️ **相量名 / 模拟量名 / 数字通道名不开参数**：名字块的内容由
    :func:`_sized_names` 按 ``PH<i>`` / ``AN<i>`` / ``DG<i>`` 生成，个数与计数
    标量天然对齐（给名字列表参数就多一个「列表长度≠计数」的错误入口）。

    ⚠️ **只产单 PMU 配置帧**：NUMPMU 之后的每块都自带站名 / 数据源标识 /
    三个计数，内核的布局是扁平字段表、表达不了「按 NUMPMU 重复一整块」，
    所以这里把 NUMPMU 钉成常量 1（实测多 PMU 真帧两块直接拼接是可解的，
    插进 2005 的 CMDWORD 则整帧不解）。
    """
    phasor_names = _name_block("phasor_names", "num_phasors", "PH", units=num_phasors)
    analog_names = _name_block("analog_names", "num_analog", "AN", units=num_analog)
    digital_names = _name_block(
        "digital_names",
        "num_digital",
        "DG",
        per_unit=DIGITAL_NAMES_PER_WORD,
        units=num_digital,
    )
    fields = (
        Field("timebase", "uint32", default=int(timebase)),
        Field("num_pmu", "uint16", default=1),
        Field("station_name", "bytes", count=NAME_LEN, default=station_name_bytes(station_name)),
        Field("idcode_data_source", "uint16", default=int(idcode_data_source)),
        Field("cfgdatfw", "uint16", default=int(cfgdatfw)),
        Field("num_phasors", "uint16", default=num_phasors),
        Field("num_analog", "uint16", default=num_analog),
        Field("num_digital", "uint16", default=num_digital),
        phasor_names,
        analog_names,
        digital_names,
        Field(
            "phasor_factors",
            _UINT32,
            count_from="num_phasors",
            count_is_elements=True,
            len_from_request="num_phasors",
            default=[int(conversion_factor)] * num_phasors,
        ),
        Field(
            "analog_factors",
            _UINT32,
            count_from="num_analog",
            count_is_elements=True,
            len_from_request="num_analog",
            default=[int(conversion_factor)] * num_analog,
        ),
        Field(
            "digital_masks",
            _UINT32,
            count_from="num_digital",
            count_is_elements=True,
            len_from_request="num_digital",
            default=[int(digital_mask)] * num_digital,
        ),
        Field("fnom", "uint16", default=int(fnom)),
        Field("cfgcnt", "uint16", default=int(cfgcnt)),
        Field("fom", "uint16", default=int(fom)),
    )
    return Layout(request=fields, response=fields)


def data_layout(
    *,
    cfgdatfw: int,
    num_phasors: int,
    num_analog: int,
    num_digital: int,
    phasor_real: int = 10,
    phasor_imag: int = 5,
    analog_value: int = 1000,
    digital_word: int = 0xFFFF,
    frequency_deviation: int = 10,
    frequency_change_rate: int = 0,
) -> Layout:
    """DATA 帧的体：元素宽度由 cfgdatfw 决定，个数由同会话 CONFIG 决定。

    个数与宽度都**钉在布局里**（帧内没有可挂的计数标量，见模块 docstring）。
    每相量两个数（幅值 + 相角 / 实部 + 虚部），所以相量块的元素个数是
    ``2 × num_phasors``。

    ⚠️ 两个相量参数的名字按直角坐标取（``phasor_real`` / ``phasor_imag``）：
    CFGDATFW bit0 = 1（极坐标）时同一对字节被 tshark 念成「幅值 ∠ 相角」，
    含义跟着那个位走，本仓不为它另开门（多一个「参数名与格式位互相
    矛盾」的错误入口不如直接在描述里写清楚）。

    数值参数一律按**工程序数**给：16 格式直接当 raw 整数写，32 格式经
    :func:`_one` 转成 IEEE-754 位模式 —— 缺省值 10.0 / 5.0（位模式
    ``0x41200000`` / ``0x40a00000``）配上 CONFIG 里 1.22e-3 的转换因子，
    tshark 念出来是 ``11.180V ∠ 26.565° alt 10.000+j 5.000V``。
    """
    phasor_type = _number_type(bool(cfgdatfw & CFGDATFW_PHASOR_FLOAT))
    analog_type = _number_type(bool(cfgdatfw & CFGDATFW_ANALOG_FLOAT))
    freq_type = _number_type(bool(cfgdatfw & CFGDATFW_FREQ_FLOAT))
    phasor_default = [
        _one(phasor_type, phasor_real if index % 2 == 0 else phasor_imag)
        for index in range(2 * num_phasors)
    ]
    analog_default = [_one(analog_type, analog_value)] * num_analog
    # 个数钉死的数组必须写成 ``array[T]``：普通的 T 加上 count 在编码器眼里
    # 是「一个标量收到了列表」，直接在 int(list) 上抱 CodecError。
    fields = (
        Field("flags", "uint16", default=0x0000),
        Field(
            "phasor_values",
            f"array[{phasor_type}]",
            count=2 * num_phasors,
            default=phasor_default,
        ),
        Field("frequency", freq_type, default=_one(freq_type, frequency_deviation)),
        Field("dfrequency", freq_type, default=_one(freq_type, frequency_change_rate)),
        Field(
            "analog_values",
            f"array[{analog_type}]",
            count=num_analog,
            default=analog_default,
        ),
        Field(
            "digital_values",
            "array[uint16]",
            count=num_digital,
            default=[int(digital_word)] * num_digital,
        ),
    )
    return Layout(request=fields, response=fields)


# ---- DATA 体的 FLAGS 位（`synphasor.data.*`）-----------------------------
#
# 掩码逐字取自 `tshark -G fields` 的 field id 列。**本仓把 FLAGS 当普通 uint16
# 建模、不在布局里开 bitfield**：位的名字表只在预览时需要，而异常 / 边界
# 变体都是对整个字做算术（顶格 = 0xFFFF、异常 = 置上 error 位），字典值在
# 那里反而表达不了 —— 与 HART-IP 把分隔符位域放在解析层同一取向。

#: 数据错误码（bits15-14，`synphasor.data.status`）。名字逐字来自 tshark。
FLAG_STATUS_MASK = 0xC000
DATA_STATUS_GOOD = 0x0
DATA_STATUS_ERROR = 0x1
DATA_STATUS_TEST_MODE = 0x2
DATA_STATUS_PMU_ERROR = 0x3
#: 时标失锁（bit13）：1 = 「Synchronization lost」（tshark 同时给一条
#: `PMU not sync flag set` 的 expert）
FLAG_SYNC_MASK = 0x2000
#: 排序方式（bit12）、触发标志（bit11）、一分钟内改过配置（bit10）、
#: 数据经后处理设备修改（bit9）
FLAG_SORTING_MASK = 0x1000
FLAG_TRIGGER_MASK = 0x0800
FLAG_CFGCHANGE_MASK = 0x0400
FLAG_DATA_MODIFIED_MASK = 0x0200
#: PMU 时间质量码（bits8-6，**3 位**）、失锁时长档（bits5-4）、触发原因（bits3-0）
FLAG_PMU_TQ_MASK = 0x01C0
FLAG_T_UNLOCK_MASK = 0x0030
FLAG_TRIGGER_REASON_MASK = 0x000F

#: 按 msb 优先声明的位表（名字与上面的掩码同名，供预览逐项展开）
DATA_FLAG_BITS: tuple[tuple[str, int, int], ...] = (
    ("status", 14, FLAG_STATUS_MASK),
    ("sync", 13, FLAG_SYNC_MASK),
    ("sorting", 12, FLAG_SORTING_MASK),
    ("trigger", 11, FLAG_TRIGGER_MASK),
    ("cfgchange", 10, FLAG_CFGCHANGE_MASK),
    ("data_modified", 9, FLAG_DATA_MODIFIED_MASK),
    ("pmu_tq", 6, FLAG_PMU_TQ_MASK),
    ("t_unlock", 4, FLAG_T_UNLOCK_MASK),
    ("trigger_reason", 0, FLAG_TRIGGER_REASON_MASK),
)


def build_data_flags(
    *,
    status: int = DATA_STATUS_GOOD,
    sync: int = 0,
    sorting: int = 0,
    trigger: int = 0,
    cfgchange: int = 0,
    data_modified: int = 0,
    pmu_tq: int = 0,
    t_unlock: int = 0,
    trigger_reason: int = 0,
) -> int:
    """拼 DATA 帧的 FLAGS 字（位序与 :func:`parse_data_flags` 严格互逆）。

    全 0 = 「Good measurement data, no errors」+ 时钟已同步 + 按时标排序 +
    无触发 + 配置未变 + 数据未被修改，实测这样的帧在 tshark 上零 expert。
    """
    return (
        ((status & 0x3) << 14)
        | ((sync & 0x1) << 13)
        | ((sorting & 0x1) << 12)
        | ((trigger & 0x1) << 11)
        | ((cfgchange & 0x1) << 10)
        | ((data_modified & 0x1) << 9)
        | ((pmu_tq & 0x7) << 6)
        | ((t_unlock & 0x3) << 4)
        | (trigger_reason & 0xF)
    )


def parse_data_flags(value: int) -> dict[str, int]:
    """拆 DATA 帧的 FLAGS 字，键名逐字对齐 `synphasor.data.*` 的字段后缀。"""
    word = int(value)
    return {name: (word & mask) >> shift for name, shift, mask in DATA_FLAG_BITS}


def header_layout(
    *, status: int = 0x0000, frame_size: int = 1, command: int = 0x0004
) -> Layout:
    """HEADER 帧的体：STS + SIZE + CMD 三个 16 位字。

    ⚠️ **tshark 4.4 一个都不解**：这三个字全部落在 ``synphasor.data`` 里
    （实测六字节体它念 ``Data: ffff00030004`` + 「Header Frame」），既不报
    Malformed 也不报 Warning —— 规范允许的头帧形状与 dissector 的实现就是
    差这一段。本仓照规范产（帧是自洽的），预览侧按下面的字段名展示，
    与 tshark 的口径差在测试里显式留痕。
    """
    fields = (
        Field("status", "uint16", default=int(status)),
        Field("frame_size", "uint16", default=int(frame_size)),
        Field("command", "uint16", default=int(command)),
    )
    return Layout(request=fields, response=fields)


def command_layout(*, extended_bytes: int = 0) -> Layout:
    """COMMAND 帧的体：16 位命令字，命令 0x0008（extended frame）后面跟 CMDWORD。

    ⚠️ `extended_bytes` **只在命令字为 0x0008 时才有意义**：实测同一份
    4 字节尾缀，命令字写 0x0008 时 tshark 导出
    ``Extended frame data: 00000000``，写别的命令字时它把命令字之后的字节
    直接归进 ``synphasor.data``。它取的是**命令字之后的全部剩余字节**
    （实测给 8 字节它就念 8 字节），本仓钉成 4 字节 —— 2011 的 CMDWORD
    正好 4 字节，多写只是把用户自定义位一块塞进去。
    """
    fields: list[Field] = [Field("command", "uint16", default=0x0008)]
    if extended_bytes > 0:
        fields.append(
            Field("extended_data", "bytes", count=extended_bytes, default=b"\x00" * extended_bytes)
        )
    return Layout(request=tuple(fields), response=tuple(fields))


def _one(ftype: str, value: int) -> Any:
    """单个数值的缺省值按类型换算（16 位给整数、32 位给位模式）。"""
    if ftype != _UINT32:
        return value
    return int.from_bytes(struct.pack(">f", float(value)), "big")


def shape_layout(name: str, params: Mapping[str, Any] | None = None) -> Layout:
    """按布局名与参数产出布局 —— 适配器与预览侧的唯一入口。

    `params` 里只取本布局认识的那几个键（其余是帧级旋钮或根本不属于这个
    操作，不参与布局），缺的键按 :data:`PARAM_DEFAULTS` 补。⚠️ 因此
    `PARAM_DEFAULTS[name]` 的键集必须是工厂函数形参的子集 —— 多一个键就是
    一个 TypeError，tests/test_c37118_catalog.py 用这条约束反查 catalog。

    不做进程内缓存：内容参数（站名、转换因子、相量读数）现在也进布局的
    缺省值，按形状键的缓存会让两个操作共用一份载荷；一次构造十来个
    ``Field`` 的开销比读一份 pcap 小得多，不值得为它加一层可变状态。
    """
    if name not in PARAM_DEFAULTS:
        raise KeyError(f"不存在布局 {name!r}，可用布局：{sorted(PARAM_DEFAULTS)}")
    merged = dict(PARAM_DEFAULTS[name])
    if params:
        for key in merged:
            supplied = params.get(key)
            if supplied is None:
                continue
            # bool 也是 int 的子类，但这里没有布尔参数，不需要额外排除
            merged[key] = int(supplied) if isinstance(supplied, (int, float)) else supplied
    return _FACTORIES[name](**merged)


#: 布局名 → 布局工厂（形参名与 `PARAM_DEFAULTS` 的键逐字对齐）
_FACTORIES = {
    "data": data_layout,
    "header": header_layout,
    "config_1": configuration_layout,
    "config_2": configuration_layout,
    "command": command_layout,
}


#: 布局名 → 按缺省参数构造的布局（供测试与预览按名字直接取用）
LAYOUTS: dict[str, Layout] = {name: shape_layout(name) for name in PARAM_DEFAULTS}


def get_layout(name: str) -> Layout:
    """按名称取**缺省形状**的布局，不存在时抛 KeyError。"""
    try:
        return LAYOUTS[name]
    except KeyError as exc:
        raise KeyError(f"不存在布局 {name!r}，可用布局：{sorted(LAYOUTS)}") from exc
