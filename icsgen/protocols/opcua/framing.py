"""OPC UA Binary 消息编解码（IEC 62541-6 §1–§3，SecurityPolicy#None）。

消息在 TCP 上的通用结构::

    3 字节 ASCII 类型 ("HEL"/"ACK"/"ERR"/"OPN"/"CLO"/"MSG")
    1 字节 chunk type ('F'=final)
    4 字节 UInt32 LE — 整条消息总长度

之后按类型分派：

· **HEL/ACK/ERR**（传输层，无安全头）::

    HEL: Version(4) + RecvBuf(4) + SendBuf(4) + MaxMsg(4) + MaxChunk(4) + EndpointUrl(String)
    ACK: Version(4) + RecvBuf(4) + SendBuf(4) + MaxMsg(4) + MaxChunk(4)
    ERR: StatusCode(4) + Reason(String)

· **OPN/CLO**（非对称安全头）::

    SecureChannelId(4)
    AsymmetricSecurityHeader: SecurityPolicyUri(String) + SenderCertificate(ByteString) + ReceiverThumbprint(ByteString)
    SequenceNumber(4) + RequestId(4)
    ServiceBody

· **MSG**（对称安全头）::

    SecureChannelId(4) + SecurityTokenId(4) + SequenceNumber(4) + RequestId(4)
    ServiceBody

ServiceBody 开头是服务的 TypeId（4 字节编码的 NodeId，ns=0），后面跟
RequestHeader/ResponseHeader 与服务特有字段。

⚠️ **本模块只处理 SecurityPolicy#None**（无签名、无加密、无 padding）。带
策略的 OPN 消息还需要在 AsymmetricSecurityHeader 后面跟 Signature/Data 的密文
分块——那是实现真实密码学的协议栈的工作，与流量生成无关。

⚠️ 消息头第四字节（chunk type）：规范规定 HEL/ACK/ERR 无 chunk 概念，
本应填 0x00；但 ✅ 实测语料与多数实现（包括 open62541 / UA-.NETStandard）
填的是 'F'(0x46)。本仓跟 tshark 口径：统一 'F'。

✅ tshark 4.4 的 opcua dissector 在 port 4840（默认）和 12001（需手动指定）
上工作。验证需完整 TCP 流（HEL→ACK→OPN req→OPN resp→MSG），否则后续帧报
Malformed。
"""

from __future__ import annotations

import struct
from typing import Any

# ---- OPC UA 数据类型原语 ----


def encode_uint32(value: int) -> bytes:
    return struct.pack("<I", value & 0xFFFFFFFF)


def encode_int32(value: int) -> bytes:
    return struct.pack("<i", value)


def encode_double(value: float) -> bytes:
    return struct.pack("<d", value)


def encode_datetime(value: int) -> bytes:
    return struct.pack("<q", value)


def encode_string(value: str | None) -> bytes:
    """OPC UA String: Int32(-1=null) + UTF-8 bytes。"""
    if value is None:
        return b"\xff\xff\xff\xff"
    raw = value.encode("utf-8")
    return struct.pack("<i", len(raw)) + raw


def encode_bytestring(value: bytes | None) -> bytes:
    """OPC UA ByteString: Int32(-1=null, 0=empty) + raw bytes。"""
    if value is None:
        return b"\xff\xff\xff\xff"
    return struct.pack("<i", len(value)) + value


def decode_string(data: bytes, offset: int) -> tuple[str | None, int]:
    """返回 (string_or_null, new_offset)。"""
    slen = struct.unpack_from("<i", data, offset)[0]
    offset += 4
    if slen < 0:
        return None, offset
    return data[offset : offset + slen].decode("utf-8"), offset + slen


def decode_bytestring(data: bytes, offset: int) -> tuple[bytes | None, int]:
    blen = struct.unpack_from("<i", data, offset)[0]
    offset += 4
    if blen < 0:
        return None, offset
    return data[offset : offset + blen], offset + blen


# ---- NodeId 编码 ----

# Encoding mask values
NODEID_TWO_BYTE = 0x00
NODEID_FOUR_BYTE = 0x01
NODEID_NUMERIC = 0x02
NODEID_STRING = 0x03
NODEID_GUID = 0x04
NODEID_BYTESTRING = 0x05


def encode_nodeid_numeric(namespace: int, identifier: int) -> bytes:
    """编码 Numeric NodeId，自动选最短形式（two-byte/four-byte/numeric）。"""
    if namespace == 0 and identifier <= 0xFF:
        return struct.pack("<BB", NODEID_TWO_BYTE, identifier)
    if namespace == 0 and identifier <= 0xFFFF:
        return struct.pack("<BBH", NODEID_FOUR_BYTE, namespace, identifier)
    return struct.pack("<BHI", NODEID_NUMERIC, namespace, identifier)


def encode_nodeid_null() -> bytes:
    """Null NodeId（ns=0, id=0，two-byte 形式）。"""
    return b"\x00\x00"


def encode_nodeid_string(namespace: int, identifier: str) -> bytes:
    """编码 String NodeId。"""
    raw = identifier.encode("utf-8")
    return struct.pack("<BH", NODEID_STRING, namespace) + struct.pack("<i", len(raw)) + raw


def decode_nodeid(data: bytes, offset: int) -> tuple[dict[str, Any], int]:
    """解码 NodeId，返回 (info_dict, new_offset)。"""
    encoding = data[offset] & 0x0F
    if encoding == NODEID_TWO_BYTE:
        ns = 0
        ident = data[offset + 1]
        return {"encoding": ns, "namespace": ns, "identifier": ident, "id_type": "numeric"}, offset + 2
    if encoding == NODEID_FOUR_BYTE:
        ns = data[offset + 1]
        ident = struct.unpack_from("<H", data, offset + 2)[0]
        return {"encoding": ns, "namespace": ns, "identifier": ident, "id_type": "numeric"}, offset + 4
    if encoding == NODEID_NUMERIC:
        ns = struct.unpack_from("<H", data, offset + 1)[0]
        ident = struct.unpack_from("<I", data, offset + 3)[0]
        return {"encoding": ns, "namespace": ns, "identifier": ident, "id_type": "numeric"}, offset + 7
    if encoding == NODEID_STRING:
        ns = struct.unpack_from("<H", data, offset + 1)[0]
        slen = struct.unpack_from("<i", data, offset + 3)[0]
        sval = data[offset + 7 : offset + 7 + slen].decode("utf-8") if slen >= 0 else None
        return {"encoding": ns, "namespace": ns, "identifier": sval, "id_type": "string"}, offset + 7 + max(slen, 0)
    # GUID / ByteString — 简化处理
    return {"encoding": encoding, "namespace": 0, "identifier": 0, "id_type": "raw"}, offset + 1


# ---- ExtensionObject ----


def encode_extension_null() -> bytes:
    """Null ExtensionObject: NodeId(null) + encoding(0)。"""
    return b"\x00\x00\x00"


def encode_qualifiedname(namespace: int | None, name: str | None) -> bytes:
    """OPC UA QualifiedName: UInt16 namespaceIndex + String name。

    null QualifiedName 按规范取 namespaceIndex=0xFFFF + name=null(-1)；
    ✅ 实测 tshark 4.4 的 ReadValueId.DataEncoding 接受这一形式并干净解码
    （用 `00 00 + -1` 反而会让整帧报 Malformed —— DataEncoding 的「无偏好
    编码」就是 namespace 65535 那个 null 值，不是 0 号命名空间下的空名）。
    """
    if namespace is None and name is None:
        return struct.pack("<Hi", 0xFFFF, -1)
    ns = 0 if namespace is None else namespace
    return struct.pack("<H", ns & 0xFFFF) + encode_string(name)


# ---- 消息头 ----

MSG_HEADER_LEN = 8  # 3 type + 1 chunk + 4 size

# 消息类型常量
MSG_HEL = b"HEL"
MSG_ACK = b"ACK"
MSG_ERR = b"ERR"
MSG_OPN = b"OPN"
MSG_CLO = b"CLO"
MSG_MSG = b"MSG"
CHUNK_F = ord("F")


def build_header(msg_type: bytes, total_size: int) -> bytes:
    """构建 8 字节通用消息头。"""
    return msg_type + bytes([CHUNK_F]) + struct.pack("<I", total_size)


def parse_header(data: bytes) -> dict[str, Any]:
    """解析消息头，返回 {type, chunk, size}。"""
    if len(data) < MSG_HEADER_LEN:
        raise ValueError(f"数据过短 ({len(data)} 字节) 无法解析消息头")
    msg_type = data[0:3].decode("ascii", errors="replace")
    chunk = chr(data[3])
    size = struct.unpack_from("<I", data, 4)[0]
    return {"type": msg_type, "chunk": chunk, "size": size}


# ---- 安全策略与 Service TypeId ----

SECURITY_POLICY_NONE = "http://opcfoundation.org/UA/SecurityPolicy#None"

# 本仓使用的服务 TypeId（ns=0）
SVC_OPEN_SECURE_CHANNEL_REQ = 446
SVC_OPEN_SECURE_CHANNEL_RESP = 449
SVC_CLOSE_SECURE_CHANNEL_REQ = 452
SVC_CLOSE_SECURE_CHANNEL_RESP = 455
SVC_GET_ENDPOINTS_REQ = 428
SVC_GET_ENDPOINTS_RESP = 431
SVC_CREATE_SESSION_REQ = 461
SVC_CREATE_SESSION_RESP = 464
SVC_ACTIVATE_SESSION_REQ = 467
SVC_ACTIVATE_SESSION_RESP = 470
SVC_CLOSE_SESSION_REQ = 473
SVC_CLOSE_SESSION_RESP = 476
SVC_READ_REQ = 631
SVC_READ_RESP = 634
SVC_WRITE_REQ = 688
SVC_WRITE_RESP = 691


# ---- 构建函数：传输层 ----


def build_hello(*, version: int = 0, recv_buf: int = 65535, send_buf: int = 65535,
                max_msg: int = 0, max_chunk: int = 0,
                endpoint_url: str = "opc.tcp://localhost:4840") -> bytes:
    """构建 HEL (Hello) 消息。"""
    ep = encode_string(endpoint_url)
    body = struct.pack("<IIII", version, recv_buf, send_buf, max_msg) + encode_uint32(max_chunk) + ep
    return build_header(MSG_HEL, 8 + len(body)) + body


def build_acknowledge(*, version: int = 0, recv_buf: int = 65535, send_buf: int = 65535,
                      max_msg: int = 0, max_chunk: int = 0) -> bytes:
    """构建 ACK (Acknowledge) 消息。"""
    body = struct.pack("<IIIII", version, recv_buf, send_buf, max_msg, max_chunk)
    return build_header(MSG_ACK, 8 + len(body)) + body


def build_error(*, status_code: int = 0x80000000, reason: str | None = None) -> bytes:
    """构建 ERR (Error) 消息。"""
    body = struct.pack("<I", status_code & 0xFFFFFFFF) + encode_string(reason)
    return build_header(MSG_ERR, 8 + len(body)) + body


# ---- 构建函数：SecureChannel ----


def build_open_secure_channel(
    *, request_id: int = 1, sequence_number: int = 1,
    secure_channel_id: int = 0,
    client_protocol_version: int = 0,
    security_mode: int = 1,  # None=1, Sign=2, SignAndEncrypt=3
    token_request_type: int = 0,  # Issue=0, Renew=1
    requested_lifetime: int = 3600000,
    client_nonce: bytes | None = None,
    client_description_uri: str = "",
) -> bytes:
    """构建 OPN 请求 (OpenSecureChannelRequest)。"""
    asn = _build_asymmetric_header()
    seq = struct.pack("<II", sequence_number, request_id)
    # RequestHeader
    rhdr = _build_request_header(
        auth_token=None, request_handle=1,
    )
    # OPN-specific body
    body_fields = (
        encode_uint32(client_protocol_version)
        + encode_uint32(token_request_type)
        + encode_uint32(security_mode)
        + encode_bytestring(client_nonce)
        + encode_uint32(requested_lifetime)
    )
    service_body = encode_nodeid_numeric(0, SVC_OPEN_SECURE_CHANNEL_REQ) + rhdr + body_fields
    total = 8 + 4 + len(asn) + len(seq) + len(service_body)
    return build_header(MSG_OPN, total) + encode_uint32(secure_channel_id) + asn + seq + service_body


def build_open_secure_channel_response(
    *, request_id: int = 1, sequence_number: int = 2,
    secure_channel_id: int = 1234, token_id: int = 1,
    server_protocol_version: int = 0,
    revised_lifetime: int = 3600000,
    server_nonce: bytes | None = None,
    timestamp: int = 0,
) -> bytes:
    """构建 OPN 应答 (OpenSecureChannelResponse)。"""
    asn = _build_asymmetric_header()
    seq = struct.pack("<II", sequence_number, request_id)
    # ResponseHeader
    rshr = _build_response_header(request_handle=1, service_result=0)
    # SecurityToken
    token = (encode_uint32(secure_channel_id) + encode_uint32(token_id)
             + encode_datetime(timestamp) + encode_uint32(revised_lifetime))
    body_fields = encode_uint32(server_protocol_version) + token + encode_bytestring(server_nonce)
    service_body = encode_nodeid_numeric(0, SVC_OPEN_SECURE_CHANNEL_RESP) + rshr + body_fields
    total = 8 + 4 + len(asn) + len(seq) + len(service_body)
    return build_header(MSG_OPN, total) + encode_uint32(secure_channel_id) + asn + seq + service_body


def build_close_secure_channel(
    *, secure_channel_id: int = 1234, sequence_number: int = 10,
    request_id: int = 10, auth_token: int = 5,
) -> bytes:
    """构建 CLO 请求 (CloseSecureChannelRequest)。"""
    asn = _build_asymmetric_header()
    seq = struct.pack("<II", sequence_number, request_id)
    rhdr = _build_request_header(auth_token=auth_token, request_handle=request_id)
    service_body = encode_nodeid_numeric(0, SVC_CLOSE_SECURE_CHANNEL_REQ) + rhdr
    total = 8 + 4 + len(asn) + len(seq) + len(service_body)
    return build_header(MSG_CLO, total) + encode_uint32(secure_channel_id) + asn + seq + service_body


# ---- 构建函数：MSG (服务调用) ----

MSG_SYMMETRIC_HEADER_LEN = 16  # SCID(4) + TokenId(4) + SeqNum(4) + ReqId(4)


def build_msg_request(
    *, service_type_id: int, secure_channel_id: int = 1234,
    token_id: int = 1, sequence_number: int = 1, request_id: int = 1,
    auth_token: int | None = None, timestamp: int = 0,
    request_handle: int = 1, return_diagnostics: int = 0,
    body: bytes = b"",
) -> bytes:
    """构建通用 MSG 请求帧（调用者提供 service body 字节）。"""
    hdr_fields = (encode_uint32(secure_channel_id) + encode_uint32(token_id)
                  + encode_uint32(sequence_number) + encode_uint32(request_id))
    rhdr = _build_request_header(
        auth_token=auth_token, timestamp=timestamp,
        request_handle=request_handle, return_diagnostics=return_diagnostics,
    )
    service_body = encode_nodeid_numeric(0, service_type_id) + rhdr + body
    total = 8 + len(hdr_fields) + len(service_body)
    return build_header(MSG_MSG, total) + hdr_fields + service_body


def build_msg_response(
    *, service_type_id: int, secure_channel_id: int = 1234,
    token_id: int = 1, sequence_number: int = 1, request_id: int = 1,
    timestamp: int = 0, request_handle: int = 1,
    service_result: int = 0, body: bytes = b"",
) -> bytes:
    """构建通用 MSG 应答帧。"""
    hdr_fields = (encode_uint32(secure_channel_id) + encode_uint32(token_id)
                  + encode_uint32(sequence_number) + encode_uint32(request_id))
    rshr = _build_response_header(request_handle=request_handle, service_result=service_result)
    service_body = encode_nodeid_numeric(0, service_type_id) + rshr + body
    total = 8 + len(hdr_fields) + len(service_body)
    return build_header(MSG_MSG, total) + hdr_fields + service_body


# ---- 具体服务 body ----


def read_body(*, max_age: float = 0.0, timestamps_to_return: int = 3,
              nodes: list[dict[str, int]] | None = None) -> bytes:
    """构建 ReadRequest body (after RequestHeader)。"""
    if nodes is None:
        nodes = [{"namespace": 0, "identifier": 1000, "attribute_id": 13}]
    out = encode_double(max_age) + encode_uint32(timestamps_to_return)
    out += struct.pack("<i", len(nodes))
    for n in nodes:
        out += encode_nodeid_numeric(n.get("namespace", 0), n["identifier"])
        out += encode_uint32(n.get("attribute_id", 13))
        out += encode_string(None)  # IndexRange
        out += encode_qualifiedname(None, None)  # DataEncoding (null QualifiedName)
    return out


def write_body(*, nodes: list[dict[str, Any]] | None = None) -> bytes:
    """构建 WriteRequest body (after RequestHeader)。"""
    if nodes is None:
        nodes = [{"namespace": 0, "identifier": 1000, "attribute_id": 13,
                  "value_type": 11, "value": 42.0}]
    out = struct.pack("<i", len(nodes))
    for n in nodes:
        out += encode_nodeid_numeric(n.get("namespace", 0), n["identifier"])
        out += encode_uint32(n.get("attribute_id", 13))
        out += encode_string(None)  # IndexRange
        out += encode_qualifiedname(None, None)  # DataEncoding (null QualifiedName)
        # DataValue: encoding + Variant(value)
        out += b"\x01"  # DataValue encoding: has value
        # Variant: type byte 11=Double
        out += struct.pack("<B", n.get("value_type", 11))
        if n.get("value_type", 11) == 11:
            out += struct.pack("<d", n.get("value", 0.0))
        elif n.get("value_type", 11) == 6:
            out += encode_int32(int(n.get("value", 0)))
        else:
            out += struct.pack("<d", n.get("value", 0.0))
    return out


def get_endpoints_body(*, endpoint_url: str | None = None) -> bytes:
    """构建 GetEndpointsRequest body (after RequestHeader)。"""
    out = encode_string(endpoint_url)
    out += struct.pack("<i", 0)  # LocaleIds: empty array
    out += struct.pack("<i", 0)  # ProfileUris: empty array
    return out


def create_session_body(
    *, client_nonce: bytes | None = None, client_description_app: str = "icsgen",
    endpoint_url: str = "opc.tcp://localhost:4840",
    session_name: str = "icsgen-session",
    requested_timeout: float = 600000.0,
    max_requests: int = 0,
) -> bytes:
    """构建 CreateSessionRequest body (after RequestHeader)。"""
    # ClientDescription (ApplicationDescription)
    out = encode_string(client_description_app)  # ApplicationUri
    out += encode_string("")  # ProductUri
    out += _encode_localized_text(None, client_description_app)  # ApplicationName
    out += encode_uint32(1)  # ApplicationType = Client
    out += encode_string(None)  # GatewayServerUri
    out += encode_string(None)  # DiscoveryProfileUri
    out += struct.pack("<i", 0)  # DiscoveryUrls: empty
    # ServerUri, EndpointUrl
    out += encode_string(endpoint_url)  # ServerUri (简化)
    out += encode_string(endpoint_url)  # EndpointUrl
    # SessionName
    out += encode_string(session_name)
    # ClientNonce, ClientCertificate
    out += encode_bytestring(client_nonce)
    out += encode_bytestring(None)  # no certificate
    # RequestedSessionTimeout, MaxResponseMessageSize
    out += encode_double(requested_timeout)
    out += encode_uint32(max_requests)
    return out


def create_session_response_body(
    *, session_id: int = 5, authentication_token: int = 5,
    revised_timeout: float = 600000.0, server_nonce: bytes = b"\x01",
) -> bytes:
    """构建 CreateSessionResponse body (after ResponseHeader)。

    ✅ 字段序按 **tshark 4.4 的 opcua dissector 实拼顺序**（对拍真帧
    `opc-ua-ap-method-wireshark-freeze.pcap` 第 33 帧）：SessionId +
    AuthenticationToken + RevisedSessionTimeout(Duration) + ServerNonce +
    ServerCertificate + ServerEndpoints[] + ServerSoftwareCertificates[] +
    ServerSignature + **MaxRequestMessageSize(UInt32)**。

    ⚠️ **RevisedSessionTimeout 之后没有 MaxResponseMessageSize**：现行
    Part 4 在这个位置有这个 UInt32，但 tshark 4.4 的模板在
    RevisedSessionTimeout 之后直接读 ServerNonce（早期规范形状）—— 多发那个
    UInt32 会让 ServerNonce 读成 MISSING、整帧 Malformed。而**末尾**
    MaxRequestMessageSize 是 tshark 模板确实存在的字段：✅ 实测真帧 33 尾部
    `00 00 40 00` = UInt32 LE 0x00400000 = 4194304，缺这 4 字节整帧报
    Malformed。本仓验收口径是逐字段对拍 tshark，故跟随它的模板。
    """
    out = encode_nodeid_numeric(0, session_id)
    out += encode_nodeid_numeric(0, authentication_token)
    out += encode_double(revised_timeout)
    out += encode_bytestring(server_nonce)
    out += encode_bytestring(None)  # ServerCertificate
    out += struct.pack("<i", 0)     # ServerEndpoints: empty
    out += struct.pack("<i", 0)     # ServerSoftwareCertificates: empty
    out += encode_string(None) + encode_bytestring(None)  # ServerSignature
    out += encode_uint32(4194304)   # MaxRequestMessageSize（tshark 模板末尾字段）
    return out


def activate_session_body() -> bytes:
    """构建 ActivateSessionRequest body (after RequestHeader)。

    ✅ 字段序按 **tshark 4.4 实拼**（对拍真帧同 pcap 第 35 帧）：
    ClientSignature(SignatureData) + ClientSoftwareCertificates[] +
    LocaleIds[] + UserIdentityToken(ExtensionObject) +
    UserTokenSignature(SignatureData)。

    ⚠️ **没有 ClientNonce**：现行 Part 4 有 ClientNonce，但 tshark 4.4 的
    模板在 ClientSignature 之后直接读 ClientSoftwareCertificates 数组（
    早期规范形状）—— 多发了 ClientNonce 的 ByteString 会被当成数组长度读出，
    整帧错位。与 CreateSessionResponse 同一种「跟 tshark 不跟现行规范」取舍。
    UserIdentityToken 用 null ExtensionObject（匿名登录本仓不附载荷）。
    """
    out = encode_string(None) + encode_bytestring(None)  # ClientSignature
    out += struct.pack("<i", 0)                         # ClientSoftwareCertificates: empty
    out += struct.pack("<i", 0)                         # LocaleIds: empty
    out += encode_extension_null()                      # UserIdentityToken: null
    out += encode_string(None) + encode_bytestring(None)  # UserTokenSignature
    return out


def close_session_body(*, delete_subscriptions: bool = False) -> bytes:
    """构建 CloseSessionRequest body (after RequestHeader)。"""
    return struct.pack("<B", 1 if delete_subscriptions else 0)


# ---- 具体服务应答 body ----


def read_response_body(*, count: int = 1) -> bytes:
    """ReadResponse body: 1 个 Results 数组（DataValue）。

    DataValue 取 encoding=0x02（仅带 StatusCode）、值 Good(0)——
    ✅ 实测这是 tshark 能干净深解的最小 DataValue（无 Variant）。
    """
    out = struct.pack("<i", count)
    for _ in range(count):
        out += b"\x02" + encode_uint32(0)  # has StatusCode = Good
    out += struct.pack("<i", -1)  # DiagnosticInfos: null array
    return out


def write_response_body(*, count: int = 1) -> bytes:
    """WriteResponse body: Results 数组（StatusCode）+ DiagnosticInfos。"""
    out = struct.pack("<i", count)
    for _ in range(count):
        out += encode_uint32(0)  # Good
    out += struct.pack("<i", -1)  # DiagnosticInfos: null
    return out


def get_endpoints_response_body() -> bytes:
    """GetEndpointsResponse body: 空 EndpointDescription 数组。"""
    return struct.pack("<i", 0)


def activate_session_response_body(*, server_nonce: bytes = b"\x01") -> bytes:
    """ActivateSessionResponse body: ServerNonce + 三个空/null 数组。"""
    out = encode_bytestring(server_nonce)
    out += struct.pack("<i", 0)  # ServerEndpoints: empty
    out += struct.pack("<i", -1)  # Results: null
    out += struct.pack("<i", -1)  # DiagnosticInfos: null
    return out


def close_session_response_body() -> bytes:
    """CloseSessionResponse body: 一个布尔。"""
    return b"\x00"


# ---- 内部辅助 ----


def _build_asymmetric_header() -> bytes:
    """SecurityPolicy#None 的非对称安全头。"""
    return (encode_string(SECURITY_POLICY_NONE)
            + encode_bytestring(None)   # SenderCertificate
            + encode_bytestring(None))  # ReceiverCertificateThumbprint


def _build_request_header(
    *, auth_token: int | None = None, timestamp: int = 0,
    request_handle: int = 1, return_diagnostics: int = 0,
) -> bytes:
    """RequestHeader: AuthToken + Timestamp + Handle + Diag + AuditEntry + Timeout + AddHeader。"""
    if auth_token is not None:
        tok = encode_nodeid_numeric(0, auth_token)
    else:
        tok = encode_nodeid_null()
    out = tok
    out += encode_datetime(timestamp)
    out += encode_uint32(request_handle)
    out += encode_uint32(return_diagnostics)
    out += encode_string(None)  # AuditEntryId
    out += encode_uint32(0)     # TimeoutHint
    out += encode_extension_null()  # AdditionalHeader
    return out


def _build_response_header(
    *, request_handle: int = 1, service_result: int = 0,
) -> bytes:
    """ResponseHeader: Timestamp + Handle + Result + DiagInfo + StringTable + AddHeader。"""
    out = encode_datetime(0)       # Timestamp
    out += encode_uint32(request_handle)
    out += encode_uint32(service_result & 0xFFFFFFFF)
    out += b"\x00"                 # DiagnosticInfo encoding=0 (null)
    out += b"\xff\xff\xff\xff"    # StringTable: Array(-1) = null
    out += encode_extension_null()  # AdditionalHeader
    return out


def _encode_localized_text(locale: str | None, text: str | None) -> bytes:
    """LocalizedText: encoding(1) + [locale] + [text]。"""
    enc = 0
    if locale is not None:
        enc |= 0x01
    if text is not None:
        enc |= 0x02
    out = struct.pack("<B", enc)
    if locale is not None:
        out += encode_string(locale)
    if text is not None:
        out += encode_string(text)
    return out


# ---- 解析函数（inspect 和测试用） ----


def parse_message(data: bytes) -> dict[str, Any]:
    """解析一条 OPC UA 二进制消息，返回结构化字典。"""
    hdr = parse_header(data)
    result = {**hdr}
    pos = 8

    if hdr["type"] in ("HEL", "ACK", "ERR"):
        result.update(_parse_transport(hdr["type"], data, pos))
    elif hdr["type"] in ("OPN", "CLO"):
        result.update(_parse_asymmetric(data, pos))
    elif hdr["type"] == "MSG":
        result.update(_parse_msg(data, pos))
    return result


def _parse_transport(msg_type: str, data: bytes, pos: int) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    if msg_type in ("HEL", "ACK"):
        fields["version"] = struct.unpack_from("<I", data, pos)[0]; pos += 4
        fields["receive_buffer"] = struct.unpack_from("<I", data, pos)[0]; pos += 4
        fields["send_buffer"] = struct.unpack_from("<I", data, pos)[0]; pos += 4
        fields["max_message"] = struct.unpack_from("<I", data, pos)[0]; pos += 4
        fields["max_chunk"] = struct.unpack_from("<I", data, pos)[0]; pos += 4
    if msg_type == "HEL":
        fields["endpoint_url"], pos = decode_string(data, pos)
    if msg_type == "ERR":
        fields["status_code"] = struct.unpack_from("<I", data, pos)[0]; pos += 4
        fields["reason"], pos = decode_string(data, pos)
    return fields


def _parse_asymmetric(data: bytes, pos: int) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    fields["secure_channel_id"] = struct.unpack_from("<I", data, pos)[0]; pos += 4
    fields["security_policy_uri"], pos = decode_string(data, pos)
    fields["sender_certificate"], pos = decode_bytestring(data, pos)
    fields["receiver_thumbprint"], pos = decode_bytestring(data, pos)
    fields["sequence_number"] = struct.unpack_from("<I", data, pos)[0]; pos += 4
    fields["request_id"] = struct.unpack_from("<I", data, pos)[0]; pos += 4
    if pos < len(data):
        node_info, pos = decode_nodeid(data, pos)
        fields["service_type_id"] = node_info["identifier"]
    return fields


def _parse_msg(data: bytes, pos: int) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    fields["secure_channel_id"] = struct.unpack_from("<I", data, pos)[0]; pos += 4
    fields["security_token_id"] = struct.unpack_from("<I", data, pos)[0]; pos += 4
    fields["sequence_number"] = struct.unpack_from("<I", data, pos)[0]; pos += 4
    fields["request_id"] = struct.unpack_from("<I", data, pos)[0]; pos += 4
    if pos < len(data):
        node_info, pos = decode_nodeid(data, pos)
        fields["service_type_id"] = node_info["identifier"]
    return fields


# ---- 常量 ----

#: 变异白名单的锚点：消息头起始
FRAME_START = 0
#: 消息长度字段的偏移（所有消息统一在 offset 4）
LENGTH_FIELD_OFFSET = 4
#: MSG 的 SecureChannelId 偏移
MSG_SCID_OFFSET = 8
#: MSG 的 SecurityTokenId 偏移
MSG_TOKEN_ID_OFFSET = 12
#: MSG 的 ServiceTypeId NodeId 起始偏移（SCID+TokenId+Seq+ReqId = 16 from offset 8）
MSG_SERVICE_ID_OFFSET = 8 + MSG_SYMMETRIC_HEADER_LEN
