"""HART-IP 帧的预览解析。

预览页要展示「头六个字段 / 体的形态 / 透明段的分隔符位域、地址、命令号、
字数、校验和 / 命令数据逐字段」，这些是协议知识，留在协议层而不是 Web 层。

⚠️ 值表**逐字抄自**本机 `tshark -G values` 里 `hart_ip.*` 的那七张表 ——
只有 message_type、message_id、session_init.master_type、error.error_code、
pt.delimiter 的 frame_type / physical_layer_type / address_type 有名字。
Wireshark **不带** HART 命令名表，也不带 response_code、device_status、
单位码、分类码的表（`hart_ip.pt.response_code` 是裸 uint8），所以这些字段
在本模块里一律按数值展示 —— 编一张规范里的名字表会造出一个无法与 tshark
对照的第二事实源，宁可不做。

方向按 `direction` 参数判（它同时决定用哪一侧的布局），与 FINS 同口径；
但仅对**会话层**成立 —— 那层的请求与应答同形，靠方向区分就够了。

⚠️ **透明段只要是应答 / 发布形态就按应答布局解，不信 `direction`**：发布帧
（message_type 2 / BACK）是设备单向发来的，命令数据是应答形状（开头两字节
response_code + device_status），可它在预览页与场景里都是 `adapter.build` 产出、
按 request 方向送进来的。跟着 direction 走会让自家唯一的发布操作
（`hartip.burst_publish`）预览成「该操作不应有命令数据」。帧头说是请求（STX）
时仍听调用方的，所以「拿请求帧问 response 视图」这种故意错配的行为不变。
摘要里的「响应码 N」与异常标记同一判据，三者必须同边，否则名字与字段对不上。
"""

from __future__ import annotations

from typing import Any

from ...codec.decoder import DecodeError, decode
from ...codec.fields import Layout
from ..base import FrameField, FrameView
from . import framing

#: 消息类型（`hart_ip.message_type`）
MESSAGE_TYPES: dict[int, str] = {
    0: "Request",
    1: "Response",
    2: "Publish",
    3: "Error",
    15: "Error",  # 历史编码，tshark 与 3 同名
}

#: 消息标识（`hart_ip.message_id`）
MESSAGE_IDS: dict[int, str] = {
    0: "Session Initiate",
    1: "Session Close",
    2: "Keep Alive",
    3: "Pass Through",
}

#: 主站类型（`hart_ip.session_init.master_type`）
HOST_TYPES: dict[int, str] = {0: "Secondary Host", 1: "Primary Host"}

#: 会话层错误码（`hart_ip.error.error_code`）
ERROR_CODES: dict[int, str] = {
    0: "Session closed",
    1: "Primary session unavailable",
    2: "Service unavailable",
}

#: 分隔符位域（`hart_ip.pt.delimiter.*`）
FRAME_TYPES: dict[int, str] = {
    1: "BACK (Burst Frame)",
    2: "STX (Master to Field Device)",
    6: "ACK (Field Device to Master)",
}
PHYSICAL_LAYERS: dict[int, str] = {0: "Asynchronous", 1: "Synchronous (i.e, PSK)"}
ADDRESS_TYPES: dict[int, str] = {0: "Polling (1 Byte)", 1: "Unique (5 Bytes)"}

#: 布局里这些字段的取值有名字表可对（表只来自 tshark，见模块 docstring）
_NAMED_FIELDS: dict[str, dict[int, str]] = {
    "host_type": HOST_TYPES,
    "error_code": ERROR_CODES,
}


def _format(value: Any) -> str:
    """把解码出的取值格式化成显示用的一行。"""
    if isinstance(value, bytes):
        return value.hex(" ")
    if isinstance(value, list):
        return ", ".join(_format(item) for item in value)
    return str(value)


def _named(name: str, value: Any) -> str:
    """给主站类型 / 错误码这类字段附上值表里的名字。"""
    table = _NAMED_FIELDS.get(name)
    if table is not None and isinstance(value, int):
        label = table.get(value)
        if label is not None:
            return f"{value} ({label})"
    return _format(value)


def _header_fields(parsed: dict[str, object]) -> list[FrameField]:
    """头六字段 + 尾填充。"""
    message_type = int(parsed["message_type"])
    message_id = int(parsed["message_id"])
    fields = [
        FrameField("版本", str(parsed["version"])),
        FrameField(
            "消息类型",
            f"{message_type} ({MESSAGE_TYPES.get(message_type, '未知')})",
        ),
        FrameField(
            "消息标识",
            f"{message_id} ({MESSAGE_IDS.get(message_id, '未知')})",
        ),
        FrameField("状态", str(parsed["status"])),
        FrameField("事务号", str(parsed["transaction_id"])),
        FrameField("报文长度", str(parsed["msg_length"])),
    ]
    trailing = int(parsed["trailing"] or 0)
    if trailing:
        # 真实设备的填充字节（见 framing 模块 docstring 的第二条 ⚠️）
        fields.append(FrameField("载荷多余字节", str(trailing)))
    return fields


def _body_fields(parsed: dict[str, object]) -> list[FrameField]:
    """会话层体的展示：主站类型 + 定时器，或错误码。"""
    if parsed["is_error"]:
        code = parsed["error_code"]
        if code is None:
            return [FrameField("错误体", "缺失（体不足 1 字节）")]
        return [FrameField("错误码", _named("error_code", int(code)))]
    host_type = parsed["host_type"]
    if host_type is None:
        return []
    return [
        FrameField("主站类型", _named("host_type", int(host_type))),
        FrameField("不活动超时(ms)", _format(parsed["inactivity_close_timer"])),
    ]


def _transparent_fields(parsed: dict[str, object]) -> list[FrameField]:
    """透明段骨架：分隔符位域、地址、命令号、字数、校验和。"""
    delimiter = int(parsed["delimiter"] or 0)
    frame_type = int(parsed["frame_type"] or 0)
    physical = int(parsed["physical_layer"] or 0)
    address_type = int(parsed["address_type"] or 0)
    preambles = bytes(parsed["preambles"] or b"")
    expansions = bytes(parsed["expansion_bytes"] or b"")
    address = int(parsed["address"] or 0)
    width = framing.UNIQUE_ADDRESS_LEN if address_type else framing.POLLING_ADDRESS_LEN
    fields = [
        FrameField("前导", f"{len(preambles)} × 0xFF" if preambles else "无"),
        FrameField("分隔符", f"0x{delimiter:02X}"),
        FrameField(
            "帧类型",
            f"{frame_type} ({FRAME_TYPES.get(frame_type, '未知')})",
        ),
        FrameField(
            "物理层",
            f"{physical} ({PHYSICAL_LAYERS.get(physical, '未知')})",
        ),
        FrameField("扩展字节数", str(len(expansions))),
        FrameField(
            "地址类型",
            f"{address_type} ({ADDRESS_TYPES.get(address_type, '未知')})",
        ),
        FrameField("设备地址", f"0x{address:0{width * 2}X}"),
    ]
    if expansions:
        fields.append(FrameField("扩展字节", expansions.hex(" ")))
    fields.append(FrameField("命令号", str(parsed["command"])))
    fields.append(FrameField("字数", str(parsed["word_count"])))
    checksum = int(parsed["checksum"] or 0)
    ok = parsed["checksum_ok"]
    fields.append(
        FrameField("校验和", f"0x{checksum:02X}（{'相符' if ok else '不符'}）")
        if ok is not None
        else FrameField("校验和", f"0x{checksum:02X}")
    )
    return fields


def _data_fields(
    layout: Layout, data: bytes, direction: str
) -> tuple[list[FrameField], str | None]:
    """按布局解命令数据；解不出时返回空列表与失败原因。"""
    fields = layout.request if direction == "request" else layout.response
    if not fields:
        if data:
            return [], f"该操作不应有命令数据，实际 {len(data)} 字节"
        return [], None
    try:
        values = decode(fields, data)
    except DecodeError as exc:
        return [], str(exc)
    return [
        FrameField(name=name, value=_named(name, value)) for name, value in values.items()
    ], None


def inspect_frame(
    layout: Layout, payload: bytes, direction: str, layout_name: str
) -> FrameView:
    """解析一帧 HART-IP。

    结构与协议不符（长度撒谎、透明段残缺）不抛错，返回只含失败原因的
    FrameView —— 畸形帧本就是数据集的一部分。

    `layout_name` 只用于失败信息里指出「按哪个布局解的」：命令数据长度与
    布局对不上时，这一句能说清是帧被改坏了还是布局选错了。
    """
    try:
        parsed = framing.parse_frame(payload)
    except ValueError as exc:
        return FrameView(summary=f"解析失败：{exc}")

    message_type = int(parsed["message_type"])
    message_id = int(parsed["message_id"])
    summary = (
        f"HART-IP {MESSAGE_TYPES.get(message_type, '未知类型')}"
        f" {MESSAGE_IDS.get(message_id, '未知标识')}"
    )
    fields = _header_fields(parsed)
    is_exception = bool(parsed["is_error"])
    exception_code: int | None = None

    if is_exception:
        code = parsed["error_code"]
        exception_code = int(code) if code is not None else None
        reason = ERROR_CODES.get(exception_code, "未知错误") if code is not None else "错误体缺失"
        fields.extend(_body_fields(parsed))
        return FrameView(
            summary=f"{summary}：{reason}",
            fields=tuple(fields),
            is_exception=True,
            exception_code=exception_code,
        )

    if message_id != framing.ID_PASS_THROUGH:
        fields.extend(_body_fields(parsed))
        if message_id == framing.ID_SESSION_INITIATE and parsed["host_type"] is not None:
            host = HOST_TYPES.get(int(parsed["host_type"]), "未知主站")
            summary = f"{summary}（{host}）"
        if parsed["unexpected_body"]:
            # ⚠️ 关会话 / 保活带体是 tshark 的 Warning/Unexpected message body
            # （实测覆盖抓包里 4 条）。本仓不产这种帧，但预览得把它念出来，
            # 否则第三方抓包在这里会与 tshark 的告警对不上号。
            extra = int(parsed["msg_length"]) - framing.HEADER_LEN
            fields.append(FrameField("意外命令体", f"{extra} 字节"))
            summary = f"{summary}（带 {extra} 字节命令体）"
        return FrameView(summary=summary, fields=tuple(fields))

    fields.extend(_transparent_fields(parsed))
    command = int(parsed["command"] or 0)
    summary = f"{summary}：命令 {command}"
    data = bytes(parsed["data"])
    # ⚠️ 帧头说是应答 / 发布就按应答解，否则听调用方的（理由见模块 docstring）
    side = "response" if parsed["is_response"] else direction
    if parsed["is_response"] and data:
        # 应答的前两字节是命令数据的一部分（word_count 把它们算在内）
        summary = f"{summary}，响应码 {data[0]}"
    decoded, error = _data_fields(layout, data, side)
    fields.extend(decoded)
    if error:
        summary = f"{summary}（按 {layout_name} 解析失败：{error}）"
    if parsed["is_response"] and data and data[0] != 0:
        is_exception = True
        exception_code = data[0]
    return FrameView(
        summary=summary,
        fields=tuple(fields),
        is_exception=is_exception,
        exception_code=exception_code,
    )
