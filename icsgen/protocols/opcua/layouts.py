"""OPC UA 的字段布局（内核取值方案用）。

OPC UA 的线上编码是**变长自描述**的（String / ByteString / NodeId /
ExtensionObject 各自带长度或编码字节），装不进内核 ``FIELD_SIZES`` 的定长
字段表 —— 帧的字节全部由 :mod:`framing` 里的构建函数按 kwargs 拼。本模块
的布局只声明**能被内核顶格的标量旋钮**（UInt32 / UInt16 / UInt8），
供 ``plan_variant`` 生成 normal / boundary 取值、供变异与预览看见它们。

⚠️ **布局字段不是字节位置**：适配器把 ``plan.request_values`` 按字段名喂给
``framing`` 的关键字参数，字节怎么摆是 ``framing`` 的事。这与 DNP3 / BACnet /
HART-IP 把定长字节焊进布局不同 —— 那些协议的体是定长字段序列，本协议不是。

## 不进布局的参数

· **字符串 / 端点 URL**（``endpoint_url`` / ``reason``）：内核没有字符串字段，
  作「直传参数」由适配器从 ``params`` 取，交给 ``framing``；
· **浮点（Double）**：``maximum_age``（ReadRequest）与写入值、
  ``requested_session_timeout``（CreateSession）线上是 8 字节 IEEE-754，
  内核 ``FIELD_SIZES`` 没有 float64 —— 同样作直传参数，适配器负责换算；
· **安全通道号 / 令牌号 / 序列号 / 请求号**：会话级旋钮，由 ``ctx`` 与适配器
  统一管理（同一会话里所有帧共用），不是逐操作参数，故不进布局。
"""

from __future__ import annotations

from icsgen.codec.fields import Field, Layout

# ---- 传输层：HEL / ACK ----

_HELLO = Layout(
    request=(
        Field("version", "uint32", default=0),
        Field("receive_buffer", "uint32", default=65535),
        Field("send_buffer", "uint32", default=65535),
        Field("max_message", "uint32", default=0),
        Field("max_chunk", "uint32", default=0),
    ),
    response=(
        Field("version", "uint32", default=0),
        Field("receive_buffer", "uint32", default=65535),
        Field("send_buffer", "uint32", default=65535),
        Field("max_message", "uint32", default=0),
        Field("max_chunk", "uint32", default=0),
    ),
)

# ---- 传输层：ERR ----

_ERROR = Layout(
    request=(Field("status_code", "uint32", default=0x80000000),),
    response=(),
)

# ---- 非对称安全层：OPN ----

_OPEN_SECURE_CHANNEL = Layout(
    request=(
        Field("client_protocol_version", "uint32", default=0),
        Field("request_type", "uint32", default=0),  # Issue=0 Renew=1
        Field("security_mode", "uint32", default=1),  # None=1 Sign=2 SignEncrypt=3
        Field("lifetime", "uint32", default=3600000),
    ),
    response=(
        Field("server_protocol_version", "uint32", default=0),
        Field("revised_lifetime", "uint32", default=3600000),
    ),
)

# ---- 无参操作：CLO / GetEndpoints / ActivateSession ----

_EMPTY = Layout(request=(), response=())

# ---- CreateSession：只暴露整型旋钮（timeout 是 Double，直传）----

_CREATE_SESSION = Layout(
    request=(Field("max_response_message_size", "uint32", default=0),),
    response=(Field("max_response_message_size", "uint32", default=0),),
)

# ---- CloseSession：单布尔 ----

_CLOSE_SESSION = Layout(
    request=(Field("delete_subscriptions", "uint8", default=0),),
    response=(Field("result", "uint8", default=0),),
)

# ---- 服务：Read ----

_READ = Layout(
    request=(
        Field("timestamps_to_return", "uint32", default=0),
        Field("node_namespace", "uint16", default=0),
        Field("node_identifier", "uint32", default=1000),
        Field("attribute_id", "uint32", default=13),  # Value
    ),
    response=(
        Field("node_namespace", "uint16", default=0),
        Field("node_identifier", "uint32", default=1000),
        Field("attribute_id", "uint32", default=13),
    ),
)

# ---- 服务：Write ----

_WRITE = Layout(
    request=(
        Field("node_namespace", "uint16", default=0),
        Field("node_identifier", "uint32", default=1000),
        Field("attribute_id", "uint32", default=13),
    ),
    response=(
        Field("node_namespace", "uint16", default=0),
        Field("node_identifier", "uint32", default=1000),
        Field("attribute_id", "uint32", default=13),
    ),
)

_LAYOUTS: dict[str, Layout] = {
    "hello": _HELLO,
    "error": _ERROR,
    "open_secure_channel": _OPEN_SECURE_CHANNEL,
    "close_secure_channel": _EMPTY,
    "get_endpoints": _EMPTY,
    "create_session": _CREATE_SESSION,
    "activate_session": _EMPTY,
    "close_session": _CLOSE_SESSION,
    "read": _READ,
    "write": _WRITE,
}


def get_layout(name: str) -> Layout:
    """按布局名取 Layout。未知布局名直接抛 KeyError（catalog 与代码不同步的哨兵）。"""
    return _LAYOUTS[name]


def layout_names() -> tuple[str, ...]:
    """全部布局名（测试用来核对 catalog 的 layout 字段都注册过）。"""
    return tuple(_LAYOUTS)
