"""IEEE C37.118 帧的预览解析。

预览页要展示「公共头 / 时间标签的四个位域 / 帧体的逐字段 / FLAGS 与
CFGDATFW 的位展开 / 校验和」，这些是协议知识，留在协议层而不是 Web 层。

⚠️ 值表**逐字抄自**本机 `tshark -G values` 里 `synphasor.*` 的那十几张表，
命令码的显示名逐字抄自 `tshark -V` 的树文本（``Command: send HDR frame
(0x0003)``；`-G values` 里 `synphasor.command` 的 string 列是区间端点，不
是名字）。Wireshark **不带** C37.118 的相量名 / 通道名以外的文字表，所以
名字表覆盖不到的取值一律按数值展示 —— 自己补一张规范里的表会造出无法与
tshark 对照的第二事实源。

⚠️ **`direction` 对本协议没有意义**：C37.118 是单向发布流，同一操作的请求与
应答共用一张布局（体里没有方向位），本参数只为满足 :class:`base.ProtocolAdapter`
的契约。命令帧的「应答」是另一帧型的帧（PMU 收到「send CFG-2」后发的是
CONFIG-2 帧），那是另一个操作，不是本操作的 response。

⚠️ **分数秒的毫秒值只在 DATA 与 CONFIG-2 两种帧型上展示**：``synphasor.fracsec_ms``
实测就只在这两条解包路径上导出（CMD / HDR / CONFIG-1 只有
``synphasor.fracsec_raw``），跟着 tshark 的口径走，预览页不去补它不导的数。
CONFIG-2 的换算分母 TIMEBASE **就在本帧体内**（体的第一个字段），预览与
tshark 在此完全同值；DATA 帧里没有 TIMEBASE、它得借同会话那份 CONFIG 的，
预览是单帧的、拿不到它，于是按 :data:`framing.DEFAULT_TIMEBASE` 折算并明说
—— 这是一个已知的口径差，不是本仓算错。

⚠️ **DATA 体的形状不在帧里**：元素个数与宽度都来自同会话那份 CONFIG，预览
只能按 catalog 的缺省形状解（`web.service` 调 inspect 时传不进场景参数）。
体比缺省形状**短**时不报错，退化成一行原始字节 —— 与 tshark 在「没找到配置
帧」时只给 ``synphasor.data`` 的处理同向；**长**时把缺省形状能吃掉的部分照
解、多余字节另列一行（命令帧那 4 字节的 CMDWORD 就走这一行）。
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from ...codec.decoder import DecodeError, decode
from ...codec.fields import FIELD_SIZES, Layout, parse_array_type
from ..base import FrameField, FrameView
from . import framing
from .layouts import (
    CFGDATFW_ANALOG_FLOAT,
    CFGDATFW_FREQ_FLOAT,
    CFGDATFW_NOTATION,
    CFGDATFW_PHASOR_FLOAT,
    DATA_FLAG_BITS,
    parse_data_flags,
)

#: 帧型（`synphasor.frtype`）
FRTYPE_NAMES: dict[int, str] = {
    framing.FT_DATA: "Data Frame",
    framing.FT_HEADER: "Header Frame",
    framing.FT_CONFIG_1: "Configuration Frame 1",
    framing.FT_CONFIG_2: "Configuration Frame 2",
    framing.FT_COMMAND: "Command Frame",
    framing.FT_CONFIG_3: "Configuration Frame 3",
}

#: 版本号（`synphasor.version`）。0 与 3..0xF 在 tshark 上没有名字，按数值展示。
VERSION_NAMES: dict[int, str] = {
    framing.VERSION_2005: "Defined in IEEE Std C37.118-2005",
    framing.VERSION_2011: "Added in IEEE Std C37.118.2-2011",
}

#: 时间质量码（`synphasor.timeqal.timequalindic`），1..0xb 是各级失锁误差上限
TIME_QUALITY_NAMES: dict[int, str] = {
    0x0: "Normal operation, clock locked",
    0x1: "Clock unlocked, time within 10^-9 s",
    0x2: "Clock unlocked, time within 10^-8 s",
    0x3: "Clock unlocked, time within 10^-7 s",
    0x4: "Clock unlocked, time within 10^-6 s",
    0x5: "Clock unlocked, time within 10^-5 s",
    0x6: "Clock unlocked, time within 10^-4 s",
    0x7: "Clock unlocked, time within 10^-3 s",
    0x8: "Clock unlocked, time within 10^-2 s",
    0x9: "Clock unlocked, time within 10^-1 s",
    0xA: "Clock unlocked, time within 1 s",
    0xB: "Clock unlocked, time within 10 s",
    0xF: "Clock failure, time not reliable",
}

#: 命令码（树文本 `Command: …`）。0x9..0xFF 与 0x1000..0xFFFF 都是
#: reserved codes、0x100..0xFFF 是 user designation，由 :func:`_command_name`
#: 按区间补，表里只收离散值。
COMMAND_NAMES: dict[int, str] = {
    0x0000: "reserved codes",
    0x0001: "data transmission off",
    0x0002: "data transmission on",
    0x0003: "send HDR frame",
    0x0004: "send CFG-1 frame",
    0x0005: "send CFG-2 frame",
    0x0006: "send CFG-3 frame",
    0x0007: "reserved codes",
    0x0008: "extended frame",
}

#: 数据错误码（`synphasor.data.status`）
DATA_STATUS_NAMES: dict[int, str] = {
    0x0: "Good measurement data, no errors",
    0x1: "PMU error, no information about data",
    0x2: "PMU in test mode or absent data tags have been inserted (do not use values)",
    0x3: "PMU error (do not use values)",
}

#: PMU 时间质量码（`synphasor.data.pmu_tq`，3 位）
PMU_TQ_NAMES: dict[int, str] = {
    0x0: "Not used (indicates code from previous version of profile)",
    0x1: "Estimated maximum time error < 100 ns",
    0x2: "Estimated maximum time error < 1 µs",
    0x3: "Estimated maximum time error < 10 µs",
    0x4: "Estimated maximum time error < 100 µs",
    0x5: "Estimated maximum time error < 1 ms",
    0x6: "Estimated maximum time error < 10 ms",
    0x7: "Estimated maximum time error > 10 ms or time error unknown",
}

#: 失锁时长档（`synphasor.data.t_unlock`）
T_UNLOCK_NAMES: dict[int, str] = {
    0x0: "Locked or unlocked less than 10 s",
    0x1: "Unlocked for 10-100 s",
    0x2: "Unlocked for 100-1000 s",
    0x3: "Unlocked for over 1000 s",
}

#: 触发原因（`synphasor.data.trigger_reason`）。0x8..0xF 在 tshark 里同名。
TRIGGER_REASON_NAMES: dict[int, str] = {
    0x0: "Manual",
    0x1: "Magnitude low",
    0x2: "Magnitude high",
    0x3: "Phase-angel diff",
    0x4: "Frequency high or low",
    0x5: "df/dt high",
    0x6: "Reserved",
    0x7: "Digital",
    0x8: "User defined",
    0x9: "User defined",
    0xA: "User defined",
    0xB: "User defined",
    0xC: "User defined",
    0xD: "User defined",
    0xE: "User defined",
    0xF: "User defined",
}

#: FLAGS 里那六个「1 位 + 两个名字」的位（`synphasor.data.*`）：名字是
#: (真值名, 假值名)，逐字来自 tshark —— 它把 bit=0 的名字也念出来，
#: 所以不能用「True/False」糊过去。
FLAG_BOOL_NAMES: dict[str, tuple[str, str]] = {
    "sync": ("Synchronization lost", "Clock is synchronized"),
    "sorting": ("By arrival", "By timestamp"),
    "trigger": ("Trigger detected", "No trigger"),
    "cfgchange": ("Within 1 minute", "No"),
    "data_modified": (
        "Data modified by a post-processing device",
        "Data not modified",
    ),
}

#: FLAGS 里按码表展示的位 → 码表
FLAG_CODE_NAMES: dict[str, dict[int, str]] = {
    "status": DATA_STATUS_NAMES,
    "pmu_tq": PMU_TQ_NAMES,
    "t_unlock": T_UNLOCK_NAMES,
    "trigger_reason": TRIGGER_REASON_NAMES,
}

#: 位名 → 中文标签（预览页展示用，不影响取值）
FLAG_LABELS: dict[str, str] = {
    "status": "数据错误码",
    "sync": "时标同步",
    "sorting": "数据排序",
    "trigger": "触发标志",
    "cfgchange": "配置已改变",
    "data_modified": "数据被修改",
    "pmu_tq": "PMU 时间质量",
    "t_unlock": "失锁时长档",
    "trigger_reason": "触发原因",
}

#: CFGDATFW 的四个格式位 →（中文标签, 真值名, 假值名）。名字逐字来自 tshark。
CFGDATFW_BITS: tuple[tuple[str, str, int, str, str], ...] = (
    ("dfreq", "FREQ/DFREQ 格式", CFGDATFW_FREQ_FLOAT,
     "32-bit IEEE floating point", "16-bit integer"),
    ("analog", "模拟量格式", CFGDATFW_ANALOG_FLOAT, "32-bit IEEE floating point", "16-bit integer"),
    ("phasor", "相量格式", CFGDATFW_PHASOR_FLOAT, "32-bit IEEE floating point", "16-bit integer"),
    ("notation", "相量表示法", CFGDATFW_NOTATION, "polar", "rectangular"),
)

#: 体里这些字段是 16 字节一格的名字块，按文本展示而不是 hex
_TEXT_FIELDS = frozenset({"station_name", "phasor_names", "analog_names", "digital_names"})

#: 体字段名的中文标签（没收录的按原名展示）
_BODY_LABELS: dict[str, str] = {
    "timebase": "分数秒分辨率",
    "num_pmu": "PMU 块数",
    "station_name": "站名",
    "idcode_data_source": "数据源标识",
    "cfgdatfw": "数据格式字",
    "num_phasors": "相量个数",
    "num_analog": "模拟量个数",
    "num_digital": "数字状态字数",
    "phasor_names": "相量名",
    "analog_names": "模拟量名",
    "digital_names": "数字通道名",
    "phasor_factors": "相量转换因子",
    "analog_factors": "模拟量转换因子",
    "digital_masks": "数字状态字掩码",
    "fnom": "额定频率",
    "cfgcnt": "配置改变计数",
    "fom": "传输率",
    "flags": "FLAGS",
    "phasor_values": "相量数值",
    "frequency": "频率偏差",
    "dfrequency": "频率变化率",
    "analog_values": "模拟量数值",
    "digital_values": "数字状态字",
    "status": "状态字",
    "frame_size": "帧长",
    "command": "命令字",
    "extended_data": "扩展体",
}

# 命令 0x0008（extended frame）：只有它后面的尾缀会被 tshark 念成
# ``Extended frame data``，其余命令字后面的字节全部归进 ``synphasor.data``。
CMD_EXTENDED_FRAME = 0x0008

#: 额定频率（`synphasor.conf.fnom`）：tshark 只读 bit0，真 = 50Hz、假 = 60Hz
FNOM_TRUE = "50Hz"
FNOM_FALSE = "60Hz"


def _label(name: str) -> str:
    """体字段的展示名。"""
    return _BODY_LABELS.get(name, name)


def _format(value: Any) -> str:
    """把解码出的取值格式化成显示用的一行。"""
    if isinstance(value, bytes):
        return value.hex(" ")
    if isinstance(value, list):
        return ", ".join(_format(item) for item in value)
    return str(value)


def _names_text(raw: bytes) -> str:
    """把 16 字节一格的名字块念成一串带引号的名字。

    tshark 就是这么念的（实测 ``Phasor #1: "PH0             "``）：名字格定长
    16 字节、空格填充，尾随空格是内容的一部分，不能截。
    """
    cells = [raw[index : index + 16] for index in range(0, len(raw), 16)]
    if not cells:
        return "（空）"
    return ", ".join(f'"{cell.decode("latin-1")}"' for cell in cells)


def _named_code(table: dict[int, str], value: int) -> str:
    """按码表给名字，表里没有时只念数值（与 tshark 同口径）。"""
    label = table.get(int(value))
    return f"{value} ({label})" if label is not None else str(value)


def _bool_name(names: tuple[str, str], value: int) -> str:
    """一位两个名字的字段：tshark 把真/假两侧的名字都念出来。

    ⚠️ 名字表按「(真值名, 假值名)」存，所以 bit=0 取的是**第二个**：实测
    ``..0. .... = Time synchronized: Clock is synchronized``、
    ``...0 .... = Data sorting: By timestamp`` —— 反接会把一个全 0 的 FLAGS
    念成「失锁 + 按到达顺序」，与 tshark 逐字段对拍的测试当场就红。
    """
    return f"{int(value)} ({names[1] if int(value) == 0 else names[0]})"


def _command_name(value: int) -> str:
    """命令码的显示名：离散值查表，其余按 tshark 的区间表补。

    区间逐字来自 `tshark -G values` 的 `synphasor.command`（0x9-0xff 与
    0x1000-0xffff 是 reserved codes、0x100-0xfff 是 user designation）。
    """
    code = int(value)
    label = COMMAND_NAMES.get(code)
    if label is None:
        if 0x100 <= code <= 0xFFF:
            label = "user designation"
        else:
            label = "reserved codes"
    return f"{code} ({label})"


def _peek_timebase(frtype: int, body: bytes) -> int | None:
    """从 CONFIG 体的第一个字段（TIMEBASE，uint32）里抬出分数秒的换算分母。

    实测 tshark 也是这么做的：一份缺省形状（TIMEBASE=1000000）的 CONFIG_2
    它念 ``15.728 milliseconds``。DATA 帧里没有这个字段、它得借同会话
    CONFIG 的，预览借不到 → 返回 None 让调用方走近似分支并明说。

    不取 0：TIMEBASE=0 的帧 tshark 自己也会算出 inf/空，本仓把它当成「没有
    分母」处理（:func:`framing.fracsec_ms` 对非正分母返 0.0）。
    """
    if frtype not in (framing.FT_CONFIG_1, framing.FT_CONFIG_2) or len(body) < 4:
        return None
    timebase = int.from_bytes(body[:4], "big")
    return timebase or None


def _header_fields(parsed: dict[str, object], timebase: int | None = None) -> list[FrameField]:
    """公共头 + 时间标签的逐字段展示。

    `timebase` 是分数秒的换算分母；给了它（CONFIG 帧从体内读）就与 tshark 同值，
    不给（DATA 帧借不到）就按 :data:`framing.DEFAULT_TIMEBASE` 近似并在括号里明说。
    """
    frtype = int(parsed["frtype"])
    version = int(parsed["version"])
    soc = int(parsed["soc"])
    declared = int(parsed["frsize"])
    fields = [
        FrameField("同步字", f"0x{int(parsed['sync']):04X}"),
        FrameField("帧型", _named_code(FRTYPE_NAMES, frtype)),
        FrameField("版本", _named_code(VERSION_NAMES, version)),
        FrameField("帧长(frsize)", f"{declared} 字节"),
    ]
    trailing = int(parsed["trailing"] or 0)
    if trailing:
        # ⚠️ frsize 撒谎（声明小于实际）：tshark 照样逐字段解，但按声明范围
        # 校验 CRC，于是报 Bad checksum。本仓把它念出来，不与 tshark 争口径。
        fields.append(FrameField("帧体多余字节", f"{trailing}（frsize 撒谎）"))
    fields.extend(
        [
            FrameField("数据流标识", str(parsed["idcode"])),
            FrameField("UTC 秒(SOC)", f"{soc}（{_utc(soc)}）"),
            FrameField(
                "闰秒方向",
                f"{parsed['lsdir']} ({'Add' if int(parsed['lsdir']) else 'Delete'})",
            ),
            FrameField("闰秒已发生", str(parsed["lsocc"])),
            FrameField("闰秒待定", str(parsed["lspend"])),
            FrameField("时间质量码", _named_code(TIME_QUALITY_NAMES, int(parsed["timequalindic"]))),
            FrameField("分数秒(raw)", str(parsed["fracsec"])),
        ]
    )
    if frtype in (framing.FT_DATA, framing.FT_CONFIG_2):
        # 只有这两条解包路径导出 ms（见模块 docstring 的第三条 ⚠️）
        denominator = timebase if timebase else framing.DEFAULT_TIMEBASE
        shown = f"{framing.fracsec_ms(int(parsed['fracsec']), denominator):.3f} ms"
        if not timebase:
            shown = (
                f"{shown}（TIMEBASE 不在本帧内，按 0x{framing.DEFAULT_TIMEBASE:X} 折算）"
            )
        fields.append(FrameField("分数秒", shown))
    return fields


def _utc(soc: int) -> str:
    """SOC 的 UTC 读数。

    tshark 念 ``Aug  1, 2008 16:01:19.000000000 UTC``；本仓给 ISO 形态，
    **同一个时刻、不同排版** —— 测试里按这个口径钉，不去复刻 tshark 的
    宽空格对齐。
    """
    return datetime.fromtimestamp(soc, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _flag_fields(flags: int) -> list[FrameField]:
    """FLAGS 字的位展开（位序与掩码见 :mod:`.layouts`）。"""
    parsed = parse_data_flags(flags)
    fields: list[FrameField] = []
    for name, _shift, _mask in DATA_FLAG_BITS:
        value = parsed[name]
        label = FLAG_LABELS.get(name, name)
        if name in FLAG_BOOL_NAMES:
            shown = _bool_name(FLAG_BOOL_NAMES[name], value)
        elif name in FLAG_CODE_NAMES:
            shown = _named_code(FLAG_CODE_NAMES[name], value)
        else:  # pragma: no cover — 九位全部有表，走到这里说明位表被改坏了
            shown = str(value)
        fields.append(FrameField(label, shown))
    return fields


def _cfgdatfw_fields(word: int) -> list[FrameField]:
    """CFGDATFW 的四个格式位展开（掩码逐字取自 ``tshark -G fields``）。"""
    fields = []
    for _key, label, mask, true_name, false_name in CFGDATFW_BITS:
        bit = (int(word) & mask) >> (mask.bit_length() - 1)
        fields.append(FrameField(label, f"{bit} ({true_name if bit else false_name})"))
    return fields


def _fnom_fields(value: int) -> list[FrameField]:
    """额定频率：tshark 只读 bit0（真 50Hz / 假 60Hz），高位一概不看。"""
    bit = int(value) & 1
    return [FrameField("额定频率", f"{int(value)} ({FNOM_TRUE if bit else FNOM_FALSE})")]


def _fixed_body_len(layout: Layout) -> int | None:
    """定长布局的体字节数；布局里有变长字段时返回 None。

    CONFIG 的三个名字块与三个因子块都挂在帧内计数上（`count_from`）→
    返回 None：它**自描述**，不需要同一个长度校验。DATA / HEADER /
    COMMAND 的个数与宽度在构造布局时就钉死 → 返回精确字节数，于是
    「体比这份布局短」与「体比这份布局长」都能被看见。
    """
    total = 0
    for field in layout.request:
        if field.count_from is not None or field.count_of is not None:
            return None
        if field.bit_fields is not None:
            return None
        inner = parse_array_type(field.type)
        if inner is not None:
            # 定长数组：个数就是 `count`，少了它就没有可数的长度
            element = FIELD_SIZES.get(inner)
            if element is None or field.count is None:
                return None
            total += element * field.count
        elif field.type == "bytes":
            # 字节串只在钉了 `count` 时才是定长（没 count 的名字块靠上面的
            # `count_from` 分支返回 None）
            if field.count is None:
                return None
            total += field.count
        else:
            element = FIELD_SIZES.get(field.type)
            if element is None:
                return None
            # 标量没有 `count`（除了 uint24 这种一字节元素的类型，本仓不产），
            # 直接按类型宽度计 —— 要求标量也带 count 会让整个 DATA 布局
            # 被当成变长，长度对不上时预览反而不提示。
            total += element
    return total


def _tail_label(frtype: int, values: dict[str, Any]) -> str:
    """体里没被布局吃掉的尾缀的展示名（口径逐字对应 tshark 的念法）。"""
    if frtype == framing.FT_COMMAND and int(values.get("command", 0)) == CMD_EXTENDED_FRAME:
        return "扩展体(CMDWORD)"
    return "体(多余字节)"


def _body_fields(
    layout: Layout, frtype: int, body: bytes, *, deep: bool = True
) -> tuple[list[FrameField], str | None]:
    """按布局解帧体；解不出时返回空列表与失败原因。"""
    if not deep:
        # ⚠️ 帧型本身 tshark 不深解（CONFIG_3、6、7、0xF），预览也只给原始
        # 字节 —— 不去替它猜一个它自己都没实现的结构。
        return ([], None) if not body else ([FrameField("体(原始)", _format(body))], None)
    if not layout.request:
        return ([], None) if not body else ([FrameField("体", _format(body))], None)
    try:
        values = decode(layout.request, body)
    except DecodeError as exc:
        return [], str(exc)
    fields: list[FrameField] = []
    for name, value in values.items():
        if name in _TEXT_FIELDS and isinstance(value, bytes):
            fields.append(FrameField(_label(name), _names_text(value)))
        elif name == "flags":
            fields.append(FrameField(_label(name), f"0x{int(value):04X}"))
            fields.extend(_flag_fields(int(value)))
        elif name == "cfgdatfw":
            fields.append(FrameField(_label(name), f"0x{int(value):04X}"))
            fields.extend(_cfgdatfw_fields(int(value)))
        elif name == "fnom":
            fields.extend(_fnom_fields(int(value)))
        elif name == "command" and frtype == framing.FT_COMMAND:
            fields.append(FrameField(_label(name), _command_name(int(value))))
        else:
            fields.append(FrameField(_label(name), _format(value)))
    expected = _fixed_body_len(layout)
    if expected is not None and len(body) > expected:
        fields.append(FrameField(_tail_label(frtype, values), _format(body[expected:])))
    return fields, None


def inspect_frame(
    layout: Layout, payload: bytes, direction: str, layout_name: str
) -> FrameView:
    """解析一帧 C37.118。

    结构与协议不符（同步字不对、frsize 撒谎到超过实际长度、帧过短）不抛错，
    返回只含失败原因的 FrameView —— 畸形帧本就是数据集的一部分。

    `direction` 不参与判断（见模块 docstring），`layout_name` 只用于失败信息
    里指出「按哪个布局解的」。
    """
    try:
        parsed = framing.parse_frame(payload)
    except ValueError as exc:
        return FrameView(summary=f"解析失败：{exc}")

    frtype = int(parsed["frtype"])
    summary = (
        f"C37.118 {FRTYPE_NAMES.get(frtype, '未知帧型')}"
        f"（数据流 {parsed['idcode']}）"
    )
    deep = bool(parsed["frtype_deep"])
    if not deep:
        summary = f"{summary}（帧型 {frtype} 的载荷 tshark 不深解）"
    body = bytes(parsed["body"])
    fields = _header_fields(parsed, _peek_timebase(frtype, body))

    decoded, error = _body_fields(layout, frtype, body, deep=deep)
    fields.extend(decoded)
    if error:
        # ⚠️ DATA 的体规模由同会话 CONFIG 决定，预览按缺省形状解，长度常常
        # 对不上；这时与 tshark 的「no configuration frame found」同向，只给
        # 原始字节。
        fields.append(FrameField("体(原始)", _format(body)))
        summary = f"{summary}（按 {layout_name} 解析失败：{error}）"

    stored = int(parsed["checksum"])
    expected = int(parsed["crc_expected"])
    ok = stored == expected
    fields.append(
        FrameField("校验和", f"0x{stored:04X}（{'相符' if ok else f'不符，期望 0x{expected:04X}'}）")
    )

    is_exception = False
    exception_code: int | None = None
    if frtype == framing.FT_DATA and len(body) >= 2:
        flags = int.from_bytes(body[:2], "big")
        bits = parse_data_flags(flags)
        # 实测：status≠0 给 `Data Error flag set`、sync=1 给
        # `PMU not sync flag set`，两条都是 group=Response 的 expert。
        if bits["status"] or bits["sync"]:
            is_exception = True
            exception_code = bits["status"] or None
    return FrameView(
        summary=summary,
        fields=tuple(fields),
        is_exception=is_exception,
        exception_code=exception_code,
    )
