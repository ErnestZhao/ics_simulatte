"""IEC 60870-5-104 帧的预览解析。

预览页要展示「APDU 格式 / 收发序号 / typeId / 传送原因 / 公共地址 / 信息
对象地址 / 取值与品质」，这些是协议知识，留在协议层而不是 Web 层。

⚠️ **名字表一律抄本机 tshark 4.4 的实际输出**，不抄教科书：
``iec60870_asdu.causetx`` 与 ``iec60870_asdu.siq`` 这类位字段**不进
``tshark -G values``**（那里只有 ``iec60870_104.type`` / ``utype`` /
``iec60870_asdu.typeid`` 三张表），所以 COT 与品质位名是从解码树的
``CauseTx: ActCon (7)`` / ``1... .... = S/E: Select`` 这类文本里逐值抠出来的
（见 ``.scratch`` 的 iec104g / iec104h 两份探针）。预览与工具口径不一致会让
人怀疑帧有问题，故以 tshark 为准 —— 连它那些不好看的名目（``QU: Unknown (31)``
``RQT: Unknown (63)``）也照原样留着。
"""

from __future__ import annotations

import struct
from typing import Any

from ...codec.decoder import DecodeError, decode
from ...codec.fields import Layout
from ..base import BuildContext, FrameField, FrameView
from . import framing

#: ASDU 类型标识符 → tshark 的名字（``iec60870_asdu.typeid`` 值表，节选本仓用到的）
TYPE_ID_NAMES: dict[int, str] = {
    1: "M_SP_NA_1",  # 单点信息
    3: "M_DP_NA_1",  # 双点信息
    9: "M_ME_NA_1",  # 测量值·归一化
    11: "M_ME_NB_1",  # 测量值·标度化
    13: "M_ME_NC_1",  # 测量值·短浮点
    15: "M_IT_NA_1",  # 计数量
    45: "C_SC_NA_1",  # 单命令
    46: "C_DC_NA_1",  # 双命令
    47: "C_RC_NA_1",  # 调节阀的步位置命令
    48: "C_SE_NA_1",  # 设定点命令·归一化
    49: "C_SE_NB_1",  # 设定点命令·标度化
    50: "C_SE_NC_1",  # 设定点命令·短浮点
    51: "C_BO_NA_1",  # 比特串命令
    70: "M_EI_NA_1",  # 初始化结束
    100: "C_IC_NA_1",  # 总查询命令
    101: "C_CI_NA_1",  # 计数量总查询命令
    102: "C_RD_NA_1",  # 读命令
    103: "C_CS_NA_1",  # 时钟同步命令
    105: "C_RP_NA_1",  # 进程复位命令
    110: "P_ME_NA_1",  # 参数测量值·归一化
    111: "P_ME_NB_1",  # 参数测量值·标度化
    112: "P_ME_NC_1",  # 参数测量值·短浮点
    113: "P_AC_NA_1",  # 参数激活
}

#: typeId → tshark Info 列那句英文（同一份解码树抠出来的，便于对拍）
TYPE_ID_TEXTS: dict[int, str] = {
    1: "single-point information",
    3: "double-point information",
    13: "measured value, short floating point number",
    15: "interrogation value",
    45: "single command",
    46: "double command",
    47: "regulating step command",
    48: "set point command, normalized value",
    49: "set point command, scaled value",
    50: "set point command, short floating point number",
    51: "bitstring command",
    100: "interrogation command",
    101: "counter interrogation command",
    102: "read command",
    103: "clock sync command",
    105: "reset process command",
    112: "parameter of measured value, short floating point",
}

#: 传送原因（``iec60870_asdu.causetx`` 低 6 位）。名字逐字来自解码树。
CAUSE_NAMES: dict[int, str] = {
    1: "Per/Cyc",  # 周期、循环
    2: "Back",  # 后台扫描
    3: "Spont",  # 自发
    4: "Init",  # 初始载入
    5: "Req",  # 请求
    6: "Act",  # 激活
    7: "ActCon",  # 激活确认
    8: "Deact",  # 停止激活
    9: "DeactCon",  # 停止激活确认
    10: "ActTerm",  # 激活终止
    13: "File",  # 基于文件的传输
    14: "Auth",  # 认证错误
    15: "Seskey",  # 维护会话密钥
    16: "Usrkey",  # 要求用户密钥
    20: "Inrogen",  # 响应站总查询（全局）
    37: "Reqcogen",  # 要求计数总查询
    38: "Reqco1",  # 要求计数（分组 1）
    44: "UkTypeId",  # 未知类型标识
    45: "UkCauseTx",  # 未知传送原因
    46: "UkComAdrASDU",  # 未知公共地址
    47: "UkIOA",  # 未知信息对象地址
}

#: 传送原因字节的两个修饰位（tshark 把它们单独成行显示）
CAUSE_NEGATIVE = 0x40  # P/N：0 = 正确认，1 = 否定确认
CAUSE_TEST = 0x80  # 测试位
CAUSE_REASON_MASK = 0x3F

#: 21..36 = Inro1..Inro16（分组总查询的响应原因），按公式给而不是逐个写死
INRO_FIRST_GROUP = 21

#: U 帧控制字节 → 一句说明。功能位组合是本仓自己命名的：tshark 只给
#: ``utype`` 的六个数值（``iec60870_104.utype`` 值表），未定义组合它**不给
#: 任何名字也不报错**（实测 0x0F → utype = 3、0x17 → 5、0x47 → 0x11）。
U_FRAME_NAMES: dict[int, str] = {
    framing.U_STARTDT_ACT: "STARTDT act（启动数据传输）",
    framing.U_STARTDT_CON: "STARTDT con（启动数据传输确认）",
    framing.U_STOPDT_ACT: "STOPDT act（停止数据传输）",
    framing.U_STOPDT_CON: "STOPDT con（停止数据传输确认）",
    framing.U_TESTFR_ACT: "TESTFR act（测试帧）",
    framing.U_TESTFR_CON: "TESTFR con（测试帧确认）",
    framing.U_UNDEFINED_STARTDT: "STARTDT act + 未定义位 bit3（非法功能位组合）",
    framing.U_UNDEFINED_STOPDT: "STOPDT act + 未定义位 bit2（非法功能位组合）",
    framing.U_UNDEFINED_TESTFR: "TESTFR act + 未定义位 bit1（非法功能位组合）",
}

#: 单点信息品质（SIQ）。位掩码来自 ``tshark -G fields`` 的 ``iec60870_asdu.siq``。
SIQ_BITS = (
    (0x01, "SPI"),
    (0x10, "BL 被闭锁"),
    (0x20, "SB 被替代"),
    (0x40, "NT 非当前值"),
    (0x80, "IV 无效"),
)

#: 双点信息品质（DIQ）：低两位是状态（1=开、2=合、0/3=不确定）
DIQ_BITS = (
    (0x10, "BL 被闭锁"),
    (0x20, "SB 被替代"),
    (0x40, "NT 非当前值"),
    (0x80, "IV 无效"),
)

#: 测量值品质（QDS）
QDS_BITS = (
    (0x01, "OV 溢出"),
    (0x10, "BL 被闭锁"),
    (0x20, "SB 被替代"),
    (0x40, "NT 非当前值"),
    (0x80, "IV 无效"),
)

#: 设定点品质（QOS / QNS）：低 7 位是 QL、bit7 是 S/E
QOS_BITS = (
    (0x80, "S/E 选择"),
)

#: 命令限定符（SCO / DCO / RCO）共有的高位语义。⚠️ tshark **给 S/E 命名**
#: （``1... .... = S/E: Select``），但 QU 那 5 位在顶满时显示成
#: ``QU: Unknown (31)`` —— 那是边界帧的正常样子，不是解码失败。
COMMAND_QUAL_BITS = (
    (0x7C, "QU 限定词"),
    (0x80, "S/E 选择"),
)

#: 计数量总查询限定符（QCC）
QCC_BITS = (
    (0x3F, "RQT 请求限定词"),
    (0xC0, "FRZ 冻结限定词"),
)

#: 字段名 → 位表。名字与 ``iec60870_asdu.*`` 的位字段一致。
QUALITY_BITS: dict[str, tuple[tuple[int, str], ...]] = {
    "siq": SIQ_BITS,
    "qds": QDS_BITS,
    "qns": QOS_BITS,
    "qos": QOS_BITS,
    "sco": COMMAND_QUAL_BITS,
    "dco": COMMAND_QUAL_BITS,
    "rco": COMMAND_QUAL_BITS,
    "qcc": QCC_BITS,
}

#: 字段名 → 一句话含义（预览里给取值加注解，免得读者去查 typeId 表）
FIELD_LABELS: dict[str, str] = {
    "vsq": "可变结构限定符",
    "cause": "传送原因",
    "origin": "源发地址",
    "common_address": "公共地址",
    "ioa": "信息对象地址",
    "qoi": "总查询限定词",
    "qcc": "计数量总查询限定词",
    "rpi": "进程复位指标",
    "siq": "单点信息·品质",
    "di": "双点信息",
    "value": "取值",
    "qds": "测量值品质",
    "sei": "计数量状态",
    "sco": "单命令限定词",
    "dco": "双命令限定词",
    "rco": "阶梯命令限定词",
    "qns": "设定点品质",
    "qos": "设定点品质",
    "millisecond": "毫秒",
    "minute": "分",
    "hour": "时",
    "day": "日",
    "month": "月",
    "year": "年",
}

#: 这四个 4 字节 ``bytes`` 字段是 IEEE 754 单精度（内核的宽度表没有
#: float32，只能按字节声明，见 ``layouts.py`` 的第二条 ⚠️）。
FLOAT_FIELDS = frozenset({"value"})


def _format(name: str, value: Any) -> str:
    """把解码出的取值格式化成显示用的一行。"""
    if isinstance(value, bytes):
        if name in FLOAT_FIELDS and len(value) == 4:
            # 与 tshark 同口径：浮点字段既给读数也给原字节，方便对拍
            return f"{struct.unpack('<f', value)[0]:g} [{value.hex(' ')}]"
        return value.hex(" ")
    if isinstance(value, list):
        return ", ".join(_format(name, item) for item in value)
    return str(value)


def _cause_text(cot: int) -> str:
    """传送原因字节 → 「ActCon (7) · 否定确认」这样的一行。

    低 6 位是原因、bit6 是 P/N、bit7 是测试位 —— tshark 把三位分成三行显示，
    这里合成一行了同一份信息。
    """
    reason = cot & CAUSE_REASON_MASK
    if INRO_FIRST_GROUP <= reason <= 36:
        name = f"Inro{reason - INRO_FIRST_GROUP + 1}"
    else:
        name = CAUSE_NAMES.get(reason, "Unknown")
    parts = [f"{name} ({reason})"]
    if cot & CAUSE_NEGATIVE:
        parts.append("否定确认")
    if cot & CAUSE_TEST:
        parts.append("测试位")
    return " · ".join(parts)


def _quality_text(name: str, value: int) -> str:
    """把品质字节的置位翻出来；没有表或没有置位时返回空串。"""
    table = QUALITY_BITS.get(name)
    if not table:
        return ""
    bits = [label for mask, label in table if value & mask]
    return "、".join(bits)


def inspect_frame(
    layout: Layout, payload: bytes, ctx: BuildContext, direction: str
) -> FrameView:
    """解析一帧 IEC 60870-5-104 请求或应答。

    解析失败（启动字符不对、长度字段撒谎）不抛错，返回只含失败原因的
    FrameView —— 畸形帧本就是数据集的一部分，预览不该因此失败。
    """
    try:
        parsed = framing.parse_frame(payload)
    except ValueError as exc:
        return FrameView(summary=f"解析失败：{exc}")

    fields = [
        FrameField("APDU 长度", f"{parsed['apdu_len']}（实到 {parsed['frame_length'] - 2}）"),
    ]
    kind = int(parsed["type"])
    if kind == framing.TYPE_U:
        function = int(parsed["function"] or 0)
        fields.append(FrameField("控制字节", f"0x{function:02X}"))
        name = U_FRAME_NAMES.get(function, f"未定义功能位组合 0x{function:02X}")
        return FrameView(summary=f"IEC 104 U 帧 {name}", fields=tuple(fields))

    if kind == framing.TYPE_S:
        fields.append(FrameField("接收序号 N(R)", str(parsed["nr"])))
        return FrameView(summary="IEC 104 S 帧（编号确认）", fields=tuple(fields))

    fields.append(FrameField("发送序号 N(S)", str(parsed["ns"])))
    fields.append(FrameField("接收序号 N(R)", str(parsed["nr"])))

    asdu = bytes(parsed["asdu"] or b"")
    if len(asdu) < 2:
        return FrameView(summary="IEC 104 I 帧（ASDU 不足，无法解类型）", fields=tuple(fields))
    type_id = asdu[0]
    type_name = TYPE_ID_NAMES.get(type_id, f"未知类型 {type_id}")
    fields.append(FrameField("类型标识", f"{type_name} ({type_id})"))

    decoded, error = _decode_body(layout, asdu[1:], direction)
    fields.extend(_head_view(decoded))
    cot = decoded.get("cause")
    is_exception = isinstance(cot, int) and bool(cot & CAUSE_NEGATIVE)
    if is_exception:
        text = TYPE_ID_TEXTS.get(type_id, "")
        summary = f"IEC 104 {type_name} 否定确认{f'：{text}' if text else ''}"
    else:
        summary = f"IEC 104 {type_name}"
    if error:
        summary = f"{summary}（字段解析失败：{error}）"
    return FrameView(
        summary=summary,
        fields=tuple(fields),
        is_exception=is_exception,
        exception_code=cot if isinstance(cot, int) and is_exception else None,
    )


def _decode_body(
    layout: Layout, body: bytes, direction: str
) -> tuple[dict[str, Any], str | None]:
    """按布局解 typeId 之后的字节，返回（取值字典, 失败原因）。

    ⚠️ 否定确认（COT 带 P/N 位）按**请求布局**解：规范把否定确认定义成
    「原样回显收到的那条 ASDU」，形状就是请求那一侧的 —— 读命令（C_RD_NA_1）
    的请求只有九字节头，拿应答布局去解会多出 ``siq`` / ``value`` 那几个字节
    而报「数据不足」。适配器编应答时用的是同一份判据
    （:func:`icsgen.protocols.iec104.adapter._echo_response`），两侧口径必须一致，
    否则同一条帧在预览里会一边干净一边失败。
    """
    fields = layout.request if direction == "request" else layout.response
    if direction == "response" and len(body) >= 2 and body[1] & CAUSE_NEGATIVE:
        fields = layout.request
    try:
        return decode(fields, body), None
    except DecodeError as exc:
        return {}, str(exc)


def _head_view(values: dict[str, Any]) -> list[FrameField]:
    """取值字典 → 预览字段列表，头几个字段带上人话注解。"""
    out: list[FrameField] = []
    for name, value in values.items():
        if value is None:
            continue
        if name == "cause" and isinstance(value, int):
            out.append(FrameField(FIELD_LABELS[name], _cause_text(value)))
            continue
        text = _format(name, value)
        if isinstance(value, int):
            quality = _quality_text(name, value)
            if quality:
                text = f"{text}（{quality}）"
        label = FIELD_LABELS.get(name, name)
        out.append(FrameField(label, text))
    return out
