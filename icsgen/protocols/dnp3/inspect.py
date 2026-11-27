"""DNP3 帧的预览解析。

预览页要展示「链路地址 / 传输序号 / 功能码 / IIN / 对象字段」，
这些是协议知识，留在协议层而不是 Web 层。
"""

from __future__ import annotations

from typing import Any

from ...codec.decoder import DecodeError, decode
from ...codec.fields import Layout
from ..base import BuildContext, FrameField, FrameView
from . import framing

#: 应用功能码的显示名（IEEE 1815 表 A.1，节选本仓用到的）
FUNCTION_NAMES: dict[int, str] = {
    framing.FUNC_CONFIRM: "Confirm",
    framing.FUNC_READ: "Read",
    framing.FUNC_WRITE: "Write",
    framing.FUNC_SELECT: "Select",
    framing.FUNC_OPERATE: "Operate",
    framing.FUNC_DIRECT_OPERATE: "DirectOperate",
    framing.FUNC_DIRECT_OPERATE_NO_RESPONSE: "DirectOperateNoResponse",
    framing.FUNC_COLD_RESTART: "ColdRestart",
    framing.FUNC_WARM_RESTART: "WarmRestart",
    framing.FUNC_RESPONSE: "Response",
    framing.FUNC_UNSOLICITED_RESPONSE: "UnsolicitedResponse",
}

#: IIN1 的位名（高字节，tshark 同样逐位解出）
IIN1_BITS = (
    (0x80, "设备需要重启"),
    (0x40, "设备异常"),
    (0x20, "数字输出被就地接管"),
    (0x10, "时间未同步"),
    (0x08, "有 class 3 数据"),
    (0x04, "有 class 2 数据"),
    (0x02, "有 class 1 数据"),
    (0x01, "收到广播报文"),
)

#: IIN2 的位名（低字节）。位表与 tshark 的 `dnp3.al.iin.*` 一字不差 ——
#: 常见的资料把「配置损坏」写成 bit7、「错误」当 bit6，tshark 却不解
#: bit6/bit7（只解 bit0..bit5），那两位在它的解码树里根本不会出现。
#: 预览与 tshark 口径不一致会让人怀疑帧有问题，故以 tshark 为准。
IIN2_BITS = (
    (0x40, "设备错误（tshark 不解此位）"),
    (0x20, "配置损坏"),
    (0x10, "操作已在执行"),
    (0x08, "事件缓冲溢出"),
    (0x04, "参数非法或越界"),
    (0x02, "请求对象未知"),
    (0x01, "功能码未实现"),
)


#: 异常位的掩码 —— IIN2 的 bit0..bit5（tshark 把这几位归为
#: 「IIN Abnormality」告警），应答带任一置位就是设备拒绝了这次请求。
#: 与 `adapter.IIN_ERROR`（异常变体实际写入的那一位）不是同一个东西：
#: 那是一位，这是掩码。
IIN_ERROR_BITS = 0x3F


def _format(value: Any) -> str:
    """把解码出的取值格式化成显示用的一行。"""
    if isinstance(value, bytes):
        return value.hex(" ")
    if isinstance(value, list):
        return ", ".join(_format(item) for item in value)
    return str(value)


def _bits(value: int, table: tuple[tuple[int, str], ...]) -> str:
    """把一个 IIN 字节的置位翻译成中文位名，无置位时给「无」。"""
    names = [name for mask, name in table if value & mask]
    return "、".join(names) if names else "无"


def _decode_fields(
    layout: Layout, data: bytes, direction: str
) -> tuple[list[FrameField], str | None]:
    """按布局解字段；解不出时返回空列表与失败原因。"""
    fields = layout.request if direction == "request" else layout.response
    try:
        values = decode(fields, data)
    except DecodeError as exc:
        return [], str(exc)
    return [FrameField(name=name, value=_format(value)) for name, value in values.items()], None


def inspect_frame(
    layout: Layout, payload: bytes, ctx: BuildContext, direction: str
) -> FrameView:
    """解析一帧 DNP3 请求或应答。

    解析失败（magic 不符、CRC 不对、长度字段与内容对不上）不抛错，
    返回只含失败原因的 FrameView —— 畸形帧本就是数据集的一部分。
    """
    try:
        parsed = framing.parse_frame(payload)
    except ValueError as exc:
        return FrameView(summary=f"解析失败：{exc}")

    func_code = int(parsed["function_code"])
    fields = [
        FrameField("链路控制", f"0x{int(parsed['ctrl']):02X}"),
        FrameField("目的地址", str(parsed["dst"])),
        FrameField("源地址", str(parsed["src"])),
        FrameField("长度字段", str(parsed["length"])),
        FrameField("传输块数", str(parsed["chunks"])),
        FrameField(
            "传输控制",
            f"0x{int(parsed['transport_ctrl']):02X}"
            f"（{'FIR ' if int(parsed['transport_ctrl']) & framing.FIR else ''}"
            f"{'FIN ' if int(parsed['transport_ctrl']) & framing.FIN else ''}"
            f"{'CON ' if parsed['con'] else ''}"
            f"序号 {parsed['transport_seq']}）",
        ),
        FrameField(
            "应用控制",
            f"0x{int(parsed['app_ctrl']):02X}"
            f"（{'FIR ' if int(parsed['app_ctrl']) & framing.FIR else ''}"
            f"{'FIN ' if int(parsed['app_ctrl']) & framing.FIN else ''}"
            f"{'UNS ' if parsed['unsolicited'] else ''}"
            f"序号 {parsed['app_seq']}）",
        ),
        FrameField("功能码", f"0x{func_code:02X}"),
    ]

    name = FUNCTION_NAMES.get(func_code, "未知功能码")
    summary = f"DNP3 {name}"
    objects = bytes(parsed["user_data"])
    is_exception = False
    iin2 = 0
    if direction == "response" and len(objects) >= 2:
        iin1, iin2 = objects[0], objects[1]
        fields.append(FrameField("IIN", f"0x{iin1:02X} 0x{iin2:02X}"))
        if iin1 or iin2:
            fields.append(
                FrameField("IIN 指示", f"{_bits(iin1, IIN1_BITS)}；{_bits(iin2, IIN2_BITS)}")
            )
        is_exception = bool(iin2 & IIN_ERROR_BITS)

    decoded, error = _decode_fields(layout, objects, direction)
    if direction == "response" and len(objects) <= 2:
        # 应答体只有 IIN 两字节（异常应答、空应答）—— 本仓的异常变体就是
        # 这种形式，布局里的对象字段解不出来不是错，而是确实没有对象
        decoded, error = [], None
    fields.extend(decoded)
    if error:
        summary = f"{summary}（字段解析失败：{error}）"
    return FrameView(
        summary=summary,
        fields=tuple(fields),
        is_exception=is_exception,
        exception_code=iin2 if is_exception else None,
    )
