"""ENIP / CIP 帧的协议级解析：把裸帧拆成封装头、数据块与 CIP 消息。

预览页要展示「命令 / 会话句柄 / CIP 服务码 / 路径 / 通用状态」，
这些是协议知识，留在协议层而不是 Web 层。
"""

from __future__ import annotations

from typing import Any

from ..base import BuildContext, FrameField, FrameView
from . import cip, epath, framing
from .layouts import EnipLayout


def _format(value: Any) -> str:
    """把解码出的取值格式化成显示用的一行。"""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex(" ")
    if isinstance(value, list):
        return ", ".join(_format(item) for item in value)
    return str(value)


def _format_path(segments: list[dict]) -> str:
    """路径段 → 一行可读文本。"""
    parts: list[str] = []
    for segment in segments:
        if segment["family"] == "logical":
            parts.append(f"{segment['kind']}={segment['value']}")
        elif segment["family"] == "data":
            parts.append(f"{segment['kind']}[{segment['length']}]")
        elif segment["family"] == "symbolic":
            parts.append(f"symbol[{segment['length']}]")
        else:
            parts.append(f"port={segment['port']}")
    return " / ".join(parts)


def _cip_fields(
    direction: str, cip_data: bytes
) -> tuple[list[FrameField], str, bool, int | None]:
    """解析 CIP 消息，返回（字段，摘要片段，是否异常，异常码）。"""
    if direction == "request":
        parsed = cip.parse_request(cip_data)
        fields = [
            FrameField(
                "CIP 服务码",
                f"0x{parsed['service']:02X} {cip.service_name(parsed['service'])}",
            ),
            FrameField("路径", _format_path(epath.parse_path(parsed["path"]))),
        ]
        if parsed["data"]:
            fields.append(FrameField("请求数据", _format(parsed["data"])))
        return fields, cip.service_name(parsed["service"]), False, None

    parsed = cip.parse_reply(cip_data)
    fields = [
        FrameField(
            "CIP 服务码",
            f"0x{parsed['service']:02X} {cip.service_name(parsed['service'])}",
        ),
        FrameField(
            "通用状态",
            f"0x{parsed['general_status']:02X} "
            f"{cip.general_status_name(parsed['general_status'])}",
        ),
    ]
    if parsed["additional_status"]:
        fields.append(FrameField("扩展状态", _format(parsed["additional_status"])))
    if parsed["data"]:
        fields.append(FrameField("响应数据", _format(parsed["data"])))
    status = parsed["general_status"]
    return fields, cip.general_status_name(status), status != 0, status


def _slice(payload: bytes) -> tuple[dict, bytes]:
    """按头里的 length 字段切出本帧的数据块。

    TCP 流里两帧可能粘在一起，而 ``framing.parse_frame`` 给的 payload 是头
    之后的**全部**字节 —— 不切就会把下一帧当成这一帧的数据块（Task 7 的
    NIT-3 裁定把切帧的责任交给本层）。

    对端声明的 length 大于实际剩余时，帧被截断：报错，而不是把多出来的
    字节当成合法数据继续解析 —— 那会让「长度字段撒谎」变成**静默**的错值。
    """
    header = framing.parse_frame(payload)
    declared = int(header["length"])
    available = len(payload) - framing.HEADER_LEN
    if declared > available:
        raise ValueError(
            f"数据块被截断：声明 {declared} 字节，实际只剩 {available} 字节"
        )
    return header, payload[framing.HEADER_LEN : framing.HEADER_LEN + declared]


def inspect_frame(
    layout: EnipLayout, payload: bytes, ctx: BuildContext, direction: str
) -> FrameView:
    """解析一帧 ENIP 请求或响应。

    解析失败（帧过短、结构不符、长度字段撒谎）不抛错，返回只含失败原因的
    FrameView —— 畸形帧本就是数据集的一部分，预览不该因此失败。
    """
    try:
        header, data = _slice(payload)
    except ValueError as exc:
        return FrameView(summary=f"解析失败：{exc}")

    command = header["command"]
    fields = [
        FrameField("命令", f"0x{command:04X}"),
        FrameField("会话句柄", f"0x{header['session']:08X}"),
        FrameField("封装状态", f"0x{header['status']:08X}"),
        FrameField("长度", str(header["length"])),
    ]
    if not data:
        return FrameView(
            summary=f"ENIP 命令 0x{command:04X}（无数据块）",
            fields=tuple(fields),
            is_exception=header["status"] != 0,
            exception_code=header["status"] or None,
        )

    if not layout.carries_cip:
        # 封装层命令的数据块不是 CIP 消息
        fields.append(FrameField("数据块", _format(data)))
        return FrameView(
            summary=f"ENIP 命令 0x{command:04X}",
            fields=tuple(fields),
            is_exception=header["status"] != 0,
            exception_code=header["status"] or None,
        )

    try:
        send = framing.parse_send_data(data)
    except ValueError as exc:
        return FrameView(summary=f"解析失败：{exc}", fields=tuple(fields))

    cip_data = b""
    for item in send["items"]:
        if item["type_id"] == framing.ITEM_UNCONNECTED_DATA:
            cip_data = item["data"]
    if not cip_data:
        fields.append(FrameField("数据块", _format(data)))
        return FrameView(summary=f"ENIP 命令 0x{command:04X}（无 CIP 消息）", fields=tuple(fields))

    try:
        cip_fields, detail, is_exception, code = _cip_fields(direction, cip_data)
    except ValueError as exc:
        return FrameView(summary=f"解析失败：{exc}", fields=tuple(fields))

    fields.extend(cip_fields)
    return FrameView(
        summary=f"ENIP 命令 0x{command:04X}，CIP {detail}",
        fields=tuple(fields),
        is_exception=is_exception,
        exception_code=code,
    )
