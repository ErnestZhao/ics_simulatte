"""OPC UA 帧的结构预览（内核 FrameView 契约）。

预览拿的是**已构建好的字节**，用 :func:`framing.parse_message` 反解出消息
类型与安全层字段，逐个展示。⚠️ 它不查同会话的其它帧，也不做「请求—应答」
配对 —— 那需要 TCP 流状态，不是单帧预览的能力边界。

## 与 tshark 的口径差

· tshark 只有在**完整会话**（HEL→ACK→OPN req→OPN resp→MSG）里才深解 MSG 的
  服务体；孤立一帧 MSG 它会报 Malformed。本预览不管这个 —— 它按单帧结构
  解，能给就念，念不出的服务体退化成「服务 TypeId」一行；
· 服务 TypeId 本预览念数字 + 已知服务名（:data:`SERVICE_NAMES`），未知编号
  只念数字 —— 与 tshark 的 `TypeId: ... (nnn)` 同向。
"""

from __future__ import annotations

from icsgen.codec.fields import Layout

from ..base import FrameField, FrameView
from . import framing

#: 本仓认识的服务 TypeId → 名字（ns=0）
SERVICE_NAMES: dict[int, str] = {
    framing.SVC_OPEN_SECURE_CHANNEL_REQ: "OpenSecureChannelRequest",
    framing.SVC_OPEN_SECURE_CHANNEL_RESP: "OpenSecureChannelResponse",
    framing.SVC_CLOSE_SECURE_CHANNEL_REQ: "CloseSecureChannelRequest",
    framing.SVC_CLOSE_SECURE_CHANNEL_RESP: "CloseSecureChannelResponse",
    framing.SVC_GET_ENDPOINTS_REQ: "GetEndpointsRequest",
    framing.SVC_GET_ENDPOINTS_RESP: "GetEndpointsResponse",
    framing.SVC_CREATE_SESSION_REQ: "CreateSessionRequest",
    framing.SVC_CREATE_SESSION_RESP: "CreateSessionResponse",
    framing.SVC_ACTIVATE_SESSION_REQ: "ActivateSessionRequest",
    framing.SVC_ACTIVATE_SESSION_RESP: "ActivateSessionResponse",
    framing.SVC_CLOSE_SESSION_REQ: "CloseSessionRequest",
    framing.SVC_CLOSE_SESSION_RESP: "CloseSessionResponse",
    framing.SVC_READ_REQ: "ReadRequest",
    framing.SVC_READ_RESP: "ReadResponse",
    framing.SVC_WRITE_REQ: "WriteRequest",
    framing.SVC_WRITE_RESP: "WriteResponse",
}

#: 消息类型 → 中文一句话
_TYPE_LABELS: dict[str, str] = {
    "HEL": "Hello 握手请求",
    "ACK": "Acknowledge 握手应答",
    "ERR": "传输层错误",
    "OPN": "OpenSecureChannel",
    "CLO": "CloseSecureChannel",
    "MSG": "Service 消息",
}


def _service_name(type_id: int | None) -> str:
    if type_id is None:
        return "无"
    return f"{type_id} ({SERVICE_NAMES[type_id]})" if type_id in SERVICE_NAMES else str(type_id)


def inspect_frame(
    layout: Layout, payload: bytes, direction: str, layout_name: str
) -> FrameView:
    """解析一条 OPC UA 消息。结构与协议不符时返回只含失败原因的 FrameView。"""
    if len(payload) < framing.MSG_HEADER_LEN:
        return FrameView(summary=f"解析失败：不足 {framing.MSG_HEADER_LEN} 字节消息头")
    try:
        parsed = framing.parse_message(payload)
    except (ValueError, IndexError, KeyError) as exc:
        return FrameView(summary=f"解析失败：{exc}")

    mtype = parsed["type"]
    label = _TYPE_LABELS.get(mtype, "未知类型")
    summary = f"OPC UA {mtype}（{label}）"
    fields: list[FrameField] = [
        FrameField("消息类型", mtype),
        FrameField("块类型", str(parsed.get("chunk", "?"))),
        FrameField("总长度", str(parsed.get("size", len(payload)))),
    ]

    is_exception = False
    exception_code: int | None = None

    if mtype == "HEL":
        fields.append(FrameField("端点URL", str(parsed.get("endpoint_url"))))
    elif mtype == "ERR":
        code = parsed.get("status_code")
        is_exception = True
        exception_code = int(code) if code is not None else None
        fields.append(FrameField("状态码", f"0x{int(code):08X}" if code is not None else "?"))
        fields.append(FrameField("原因", str(parsed.get("reason"))))
        summary = f"OPC UA ERR（状态 0x{int(code):08X}）" if code is not None else summary
    elif mtype in ("OPN", "CLO"):
        fields.append(FrameField("安全通道ID", str(parsed.get("secure_channel_id"))))
        fields.append(FrameField("安全策略", str(parsed.get("security_policy_uri"))))
        fields.append(FrameField("序列号", str(parsed.get("sequence_number"))))
        fields.append(FrameField("请求号", str(parsed.get("request_id"))))
        svc = parsed.get("service_type_id")
        fields.append(FrameField("服务TypeId", _service_name(svc)))
    elif mtype == "MSG":
        fields.append(FrameField("安全通道ID", str(parsed.get("secure_channel_id"))))
        fields.append(FrameField("安全令牌ID", str(parsed.get("security_token_id"))))
        fields.append(FrameField("序列号", str(parsed.get("sequence_number"))))
        fields.append(FrameField("请求号", str(parsed.get("request_id"))))
        svc = parsed.get("service_type_id")
        name = SERVICE_NAMES.get(svc, "")
        fields.append(FrameField("服务TypeId", _service_name(svc)))
        if name:
            summary = f"OPC UA MSG（{name}）"

    return FrameView(
        summary=summary,
        fields=tuple(fields),
        is_exception=is_exception,
        exception_code=exception_code,
    )
