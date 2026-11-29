"""OPC UA 单元测试合集：framing / catalog / adapter / inspect。"""

from __future__ import annotations

from __future__ import annotations
import struct
import pytest
from icsgen.protocols.opcua import framing as F, framing
from icsgen.protocols.opcua.adapter import CATALOG_PATH, UNSOLICITED_OPERATIONS, DEFAULT_SECURE_CHANNEL_ID, DEFAULT_TOKEN_ID, EXCEPTION_RESULTS, load_opcua_adapter
from icsgen.protocols.opcua.layouts import layout_names, get_layout
from icsgen.spec.catalog import load_catalog
from icsgen.protocols import registry
from icsgen.protocols.base import BuildContext, FrameView
from icsgen.spec.model import Operation, Variant
from icsgen.protocols.opcua.inspect import SERVICE_NAMES, inspect_frame


# ================= 源：tests/test_opcua_framing.py =================

class TestScalars:
    def test_uint32_little_endian(self):
        assert F.encode_uint32(0x1234) == bytes.fromhex("34120000")

    def test_uint32_masks_overflow(self):
        assert F.encode_uint32(0x1_1234_5678) == bytes.fromhex("78563412")

    def test_int32_negative(self):
        assert F.encode_int32(-1) == bytes.fromhex("ffffffff")

    def test_double_ieee754(self):
        # 600000.0 是 CreateSession 的会话超时量级
        assert F.encode_double(600000.0) == bytes.fromhex("00000000804f2241")

    def test_datetime_int64(self):
        assert len(F.encode_datetime(0)) == 8
        assert F.encode_datetime(1) == struct.pack("<q", 1)

class TestStrings:
    def test_string_null(self):
        assert F.encode_string(None) == b"\xff\xff\xff\xff"

    def test_string_empty(self):
        assert F.encode_string("") == bytes.fromhex("00000000")

    def test_string_ascii(self):
        assert F.encode_string("ab") == bytes.fromhex("02000000") + b"ab"

    def test_string_utf8_length_is_bytes(self):
        # 长度前缀是字节数，不是字符数
        enc = F.encode_string("é")
        assert enc[:4] == struct.pack("<i", 2)
        assert enc[4:] == "é".encode("utf-8")

    def test_bytestring_null(self):
        assert F.encode_bytestring(None) == b"\xff\xff\xff\xff"

    def test_bytestring_value(self):
        assert F.encode_bytestring(b"\x01") == bytes.fromhex("0100000001")

    @pytest.mark.parametrize("value", [None, "", "abc", "opc.tcp://x:4840"])
    def test_string_roundtrip(self, value):
        data = F.encode_string(value)
        got, off = F.decode_string(data, 0)
        assert got == value
        assert off == len(data)

    @pytest.mark.parametrize("value", [None, b"", b"\x00\x01\x02"])
    def test_bytestring_roundtrip(self, value):
        data = F.encode_bytestring(value)
        got, off = F.decode_bytestring(data, 0)
        assert got == value
        assert off == len(data)

class TestQualifiedName:
    def test_null_is_ffff_and_minus_one(self):
        # ✅ tshark 4.4 的 ReadValueId.DataEncoding 只接受这一形式
        assert F.encode_qualifiedname(None, None) == bytes.fromhex("ffffffffffff")

    def test_valued(self):
        assert F.encode_qualifiedname(1, "x") == bytes.fromhex("01000100000078")

    def test_namespace_none_defaults_zero(self):
        # namespace=None 但 name 非空 → ns 视为 0
        enc = F.encode_qualifiedname(None, "y")
        assert enc[:2] == struct.pack("<H", 0)

class TestNodeId:
    def test_two_byte_form(self):
        assert F.encode_nodeid_numeric(0, 5) == bytes.fromhex("0005")

    def test_four_byte_form(self):
        # 631 = 0x277 > 0xFF，ns=0 → four-byte
        assert F.encode_nodeid_numeric(0, 631) == bytes.fromhex("01007702")

    def test_numeric_form(self):
        # ns!=0 或非 16 位可容 → 完整 numeric (7 字节)
        enc = F.encode_nodeid_numeric(3, 70000)
        assert enc == bytes.fromhex("02030070110100")
        assert len(enc) == 7

    def test_null_nodeid(self):
        assert F.encode_nodeid_null() == bytes.fromhex("0000")

    def test_string_nodeid(self):
        enc = F.encode_nodeid_string(0, "urn")
        info, _ = F.decode_nodeid(enc, 0)
        assert info["id_type"] == "string"
        assert info["identifier"] == "urn"

    @pytest.mark.parametrize("ns,ident", [(0, 5), (0, 631), (0, 65535), (3, 70000), (2, 0x10000)])
    def test_numeric_roundtrip(self, ns, ident):
        enc = F.encode_nodeid_numeric(ns, ident)
        info, off = F.decode_nodeid(enc, 0)
        assert info["identifier"] == ident
        assert off == len(enc)

class TestExtensionObject:
    def test_null(self):
        assert F.encode_extension_null() == bytes.fromhex("000000")

class TestHeader:
    def test_build_header_layout(self):
        assert F.build_header(F.MSG_MSG, 100) == bytes.fromhex("4d53474664000000")

    def test_chunk_is_always_F(self):
        for mt in (F.MSG_HEL, F.MSG_ACK, F.MSG_ERR, F.MSG_OPN, F.MSG_CLO, F.MSG_MSG):
            assert F.build_header(mt, 8)[3] == F.CHUNK_F == ord("F")

    def test_parse_header_roundtrip(self):
        hdr = F.build_header(F.MSG_MSG, 12345)
        parsed = F.parse_header(hdr)
        assert parsed["type"] == "MSG"
        assert parsed["chunk"] == "F"
        assert parsed["size"] == 12345

    def test_parse_header_too_short(self):
        with pytest.raises(ValueError):
            F.parse_header(b"MSGF")

class TestTransportMessages:
    def test_hello_self_consistent(self):
        m = F.build_hello()
        assert m[:3] == b"HEL"
        assert F.parse_header(m)["size"] == len(m)
        p = F.parse_message(m)
        assert p["type"] == "HEL"
        assert p["endpoint_url"] == "opc.tcp://localhost:4840"

    def test_hello_golden_prefix(self):
        assert F.build_hello().hex().startswith(
            "48454c4638000000"  # 'HEL' 'F' size=56
        )

    def test_acknowledge_fixed_len(self):
        m = F.build_acknowledge()
        assert m[:3] == b"ACK"
        assert len(m) == 8 + 20  # 5 × UInt32
        assert F.parse_header(m)["size"] == len(m)

    def test_error_null_reason(self):
        m = F.build_error(status_code=0x80000000, reason=None)
        assert m == bytes.fromhex("455252461000000000000080ffffffff")
        p = F.parse_message(m)
        assert p["status_code"] == 0x80000000
        assert p["reason"] is None

    def test_error_with_reason(self):
        m = F.build_error(status_code=0x800B0000, reason="Bad")
        p = F.parse_message(m)
        assert p["reason"] == "Bad"
        assert p["status_code"] == 0x800B0000

class TestSecureChannel:
    def test_opn_request_self_consistent(self):
        m = F.build_open_secure_channel(request_id=7)
        assert m[:3] == b"OPN"
        assert F.parse_header(m)["size"] == len(m)
        p = F.parse_message(m)
        assert p["security_policy_uri"] == F.SECURITY_POLICY_NONE
        assert p["request_id"] == 7
        assert p["service_type_id"] == F.SVC_OPEN_SECURE_CHANNEL_REQ

    def test_opn_response_carries_resp_typeid(self):
        m = F.build_open_secure_channel_response(request_id=7, secure_channel_id=1234)
        p = F.parse_message(m)
        assert p["service_type_id"] == F.SVC_OPEN_SECURE_CHANNEL_RESP
        assert p["secure_channel_id"] == 1234
        assert F.parse_header(m)["size"] == len(m)

    def test_clo_request(self):
        m = F.build_close_secure_channel(secure_channel_id=0x1234, request_id=9)
        assert m[:3] == b"CLO"
        p = F.parse_message(m)
        assert p["service_type_id"] == F.SVC_CLOSE_SECURE_CHANNEL_REQ
        assert p["request_id"] == 9

class TestMsgFrames:
    def test_request_layout_offsets(self):
        body = b"\x11\x22"
        m = F.build_msg_request(service_type_id=F.SVC_READ_REQ, secure_channel_id=0x1234,
                                token_id=1, sequence_number=3, request_id=7, body=body)
        assert m[:3] == b"MSG"
        assert struct.unpack_from("<I", m, F.MSG_SCID_OFFSET)[0] == 0x1234
        assert struct.unpack_from("<I", m, F.MSG_TOKEN_ID_OFFSET)[0] == 1
        # 服务 TypeId 落在 MSG_SERVICE_ID_OFFSET
        node = m[F.MSG_SERVICE_ID_OFFSET] & 0x0F
        assert node == F.NODEID_FOUR_BYTE
        assert F.parse_header(m)["size"] == len(m)
        assert F.parse_message(m)["service_type_id"] == F.SVC_READ_REQ

    def test_response_embeds_service_result(self):
        m = F.build_msg_response(service_type_id=F.SVC_READ_RESP, service_result=0x803B0000,
                                 body=b"")
        p = F.parse_message(m)
        assert p["service_type_id"] == F.SVC_READ_RESP
        assert F.parse_header(m)["size"] == len(m)

class TestServiceBodies:
    def test_read_body_golden(self):
        # 单节点默认，DataEncoding 是 null QualifiedName (ffff + ffffffff)
        assert F.read_body() == bytes.fromhex(
            "000000000000000003000000010000000100e8030d000000ffffffffffffffffffff"
        )

    def test_read_body_node_count_matches_array(self):
        nodes = [{"namespace": 0, "identifier": i} for i in (1, 2, 3)]
        body = F.read_body(nodes=nodes)
        # max_age(8) + timestamps(4) + count(4) → count 在 offset 12
        assert struct.unpack_from("<i", body, 12)[0] == 3

    def test_write_body_golden(self):
        assert F.write_body() == bytes.fromhex(
            "010000000100e8030d000000ffffffffffffffffffff010b0000000000004540"
        )

    def test_write_body_int_variant(self):
        body = F.write_body(nodes=[{"namespace": 0, "identifier": 1, "attribute_id": 13,
                                    "value_type": 6, "value": 7}])
        assert body[-5] == 6  # Variant type byte Int32
        assert struct.unpack("<i", body[-4:])[0] == 7

    def test_get_endpoints_body_three_fields(self):
        body = F.get_endpoints_body(endpoint_url=None)
        # null String + LocaleIds(0) + ProfileUris(0)
        assert body == bytes.fromhex("ffffffff") + struct.pack("<ii", 0, 0)

    def test_create_session_body_self_parse(self):
        body = F.create_session_body()
        # 末尾是 MaxResponseMessageSize (UInt32)，请求侧确有此字段
        assert len(body) >= 4

    def test_create_session_response_ends_with_maxrequestmessagesize(self):
        # ✅ tshark 模板末尾字段 = MaxRequestMessageSize；缺它整帧 Malformed
        body = F.create_session_response_body()
        assert body[-4:] == struct.pack("<I", 4194304)

    def test_activate_session_body_shape(self):
        # ClientSignature(null str+null bs) + 2×empty array + null ext + UserTokenSig
        body = F.activate_session_body()
        assert body == bytes.fromhex(
            "ffffffff" "ffffffff" "00000000" "00000000" "000000" "ffffffff" "ffffffff"
        )

    def test_close_session_body_bool(self):
        assert F.close_session_body(delete_subscriptions=False) == b"\x00"
        assert F.close_session_body(delete_subscriptions=True) == b"\x01"

class TestResponseBodies:
    def test_read_response_default(self):
        assert F.read_response_body() == bytes.fromhex("010000000200000000ffffffff")

    def test_read_response_empty_still_has_diagnull(self):
        # 出错应答：Results 空数组 + DiagnosticInfos(null) 两个数组都要在
        body = F.read_response_body(count=0)
        assert body == struct.pack("<ii", 0, -1)

    def test_write_response_default(self):
        assert F.write_response_body() == bytes.fromhex("0100000000000000ffffffff")

    def test_write_response_empty(self):
        assert F.write_response_body(count=0) == struct.pack("<ii", 0, -1)

    def test_get_endpoints_response_single_array(self):
        assert F.get_endpoints_response_body() == struct.pack("<i", 0)

    def test_close_session_response_bool(self):
        assert F.close_session_response_body() == b"\x00"

    def test_activate_session_response_shape(self):
        body = F.activate_session_response_body()
        assert body[:4] == struct.pack("<i", 1)  # ServerNonce ByteString len=1

class TestServiceTypeIds:
    @pytest.mark.parametrize("req,resp", [
        (F.SVC_OPEN_SECURE_CHANNEL_REQ, F.SVC_OPEN_SECURE_CHANNEL_RESP),
        (F.SVC_GET_ENDPOINTS_REQ, F.SVC_GET_ENDPOINTS_RESP),
        (F.SVC_CREATE_SESSION_REQ, F.SVC_CREATE_SESSION_RESP),
        (F.SVC_ACTIVATE_SESSION_REQ, F.SVC_ACTIVATE_SESSION_RESP),
        (F.SVC_CLOSE_SESSION_REQ, F.SVC_CLOSE_SESSION_RESP),
        (F.SVC_READ_REQ, F.SVC_READ_RESP),
        (F.SVC_WRITE_REQ, F.SVC_WRITE_RESP),
    ])
    def test_resp_is_not_simply_plus_one(self, req, resp):
        # ReadRequest=631 而 ReadResponse=634，差 3；请求/应答不成 +1
        assert resp != req + 1
        assert resp > req

    def test_read_typeids_values(self):
        assert (F.SVC_READ_REQ, F.SVC_READ_RESP) == (631, 634)
        assert (F.SVC_WRITE_REQ, F.SVC_WRITE_RESP) == (688, 691)


# ================= 源：tests/test_opcua_catalog.py =================

ALL_OPS = {
    "opcua.hello", "opcua.error", "opcua.open_secure_channel", "opcua.close_secure_channel",
    "opcua.get_endpoints", "opcua.create_session", "opcua.activate_session",
    "opcua.close_session", "opcua.read", "opcua.write",
}

#: 承载服务 TypeId 的操作 → 期望 TypeId
SERVICE_IDS = {
    "opcua.open_secure_channel": framing.SVC_OPEN_SECURE_CHANNEL_REQ,
    "opcua.close_secure_channel": framing.SVC_CLOSE_SECURE_CHANNEL_REQ,
    "opcua.get_endpoints": framing.SVC_GET_ENDPOINTS_REQ,
    "opcua.create_session": framing.SVC_CREATE_SESSION_REQ,
    "opcua.activate_session": framing.SVC_ACTIVATE_SESSION_REQ,
    "opcua.close_session": framing.SVC_CLOSE_SESSION_REQ,
    "opcua.read": framing.SVC_READ_REQ,
    "opcua.write": framing.SVC_WRITE_REQ,
}

#: 传输层操作没有服务 TypeId
TRANSPORT_OPS = {"opcua.hello", "opcua.error"}

@pytest.fixture(scope="module")
def catalog():
    return load_catalog(CATALOG_PATH)

def test_protocol_name(catalog):
    assert catalog.protocol == "opcua"

def test_only_tcp(catalog):
    assert catalog.transports == ("tcp",)

def test_operation_set(catalog):
    assert set(catalog.operations) == ALL_OPS
    assert catalog.count() == 10

@pytest.mark.parametrize("op", sorted(ALL_OPS))
def test_every_layout_is_registered(catalog, op):
    assert catalog.operations[op].layout in layout_names()

@pytest.mark.parametrize("op", sorted(ALL_OPS))
def test_variants_nonempty_and_valid(catalog, op):
    vs = catalog.operations[op].variants
    assert vs, f"{op} 没声明变体"
    assert set(vs) <= {"normal", "boundary", "exception", "illegal_fc", "malformed"}

def test_normal_is_always_present(catalog):
    for op, entry in catalog.operations.items():
        assert "normal" in entry.variants, op

@pytest.mark.parametrize("op,tid", sorted(SERVICE_IDS.items()))
def test_service_ops_carry_typeid_as_func_code(catalog, op, tid):
    entry = catalog.operations[op]
    assert entry.func_code == tid
    assert entry.code_width == 4

@pytest.mark.parametrize("op", sorted(TRANSPORT_OPS))
def test_transport_ops_have_no_func_code(catalog, op):
    assert catalog.operations[op].func_code is None

def test_read_write_typeid_values(catalog):
    # 631/688 是易被写错成 +1 的两个，钉死
    assert catalog.operations["opcua.read"].func_code == 631
    assert catalog.operations["opcua.write"].func_code == 688

def test_exception_only_on_answerable_services(catalog):
    # exception 只给「有正常应答」的服务；单向操作不能声明 exception
    for op in UNSOLICITED_OPERATIONS:
        assert "exception" not in catalog.operations[op].variants

def test_boundary_ops(catalog):
    for op in ("opcua.hello", "opcua.open_secure_channel", "opcua.read", "opcua.write"):
        assert "boundary" in catalog.operations[op].variants, op

def test_coverage_count(catalog):
    # 17 = hello2 + error1 + opn2 + clo1 + ge2 + cs1 + as1 + cls1 + read3 + write3
    assert catalog.coverage_count() == 17

def test_integer_params_have_bounds(catalog):
    # boundary 顶格依赖 maximum；整型旋钮必须给上界
    for entry in catalog.operations.values():
        for pname, spec in entry.params.items():
            if isinstance(spec, dict) and spec.get("type") == "integer":
                assert "maximum" in spec, f"{entry.name}.{pname}"
                assert "minimum" in spec, f"{entry.name}.{pname}"

def test_default_within_bounds(catalog):
    for entry in catalog.operations.values():
        for pname, spec in entry.params.items():
            if not isinstance(spec, dict):
                continue
            if "default" in spec and spec.get("type") == "integer":
                lo, hi = spec.get("minimum"), spec.get("maximum")
                d = spec["default"]
                if lo is not None:
                    assert d >= lo, f"{entry.name}.{pname}"
                if hi is not None:
                    assert d <= hi, f"{entry.name}.{pname}"


# ================= 源：tests/test_opcua_adapter.py =================

@pytest.fixture(scope="module")
def adapter():
    return load_opcua_adapter()

@pytest.fixture
def ctx():
    return BuildContext(transaction_id=7, transport="tcp")

def _all_combos(adapter):
    for name, spec in adapter.operations.items():
        for vn in spec.variants:
            yield name, vn

def test_registry_returns_adapter():
    a = registry.get_adapter("opcua")
    assert a.name == "opcua"
    assert set(a.operations) == set(load_opcua_adapter().operations)

def test_metadata_fields(adapter, ctx):
    f = adapter.build(Operation(op="opcua.read"), ctx)
    md = f.metadata
    assert md["func_code"] == framing.SVC_READ_REQ
    assert md["code_width"] == 4
    assert md["message_kind"] == "msg"
    assert md["direction"] == "request"
    assert md["transport"] == "tcp"

@pytest.mark.parametrize("op,variant", sorted(_all_combos(load_opcua_adapter())))
def test_build_self_consistent(adapter, ctx, op, variant):
    frame = adapter.build(Operation(op=op, variant=Variant(variant)), ctx)
    hdr = framing.parse_header(frame.payload)
    assert hdr["size"] == len(frame.payload), f"{op}/{variant} MessageSize 与实际不符"
    assert hdr["type"] in {"HEL", "ACK", "ERR", "OPN", "CLO", "MSG"}

@pytest.mark.parametrize("op,variant", sorted(_all_combos(load_opcua_adapter())))
def test_inspect_returns_summary(adapter, ctx, op, variant):
    frame = adapter.build(Operation(op=op, variant=Variant(variant)), ctx)
    view = adapter.inspect(op, frame.payload, ctx, "request")
    assert view.summary
    assert any(f.name == "消息类型" for f in view.fields)

def test_hello_is_hel(adapter, ctx):
    assert adapter.build(Operation(op="opcua.hello"), ctx).payload[:3] == b"HEL"

def test_error_is_err(adapter, ctx):
    assert adapter.build(Operation(op="opcua.error"), ctx).payload[:3] == b"ERR"

def test_opn_is_opn(adapter, ctx):
    assert adapter.build(Operation(op="opcua.open_secure_channel"), ctx).payload[:3] == b"OPN"

def test_clo_is_clo(adapter, ctx):
    assert adapter.build(Operation(op="opcua.close_secure_channel"), ctx).payload[:3] == b"CLO"

@pytest.mark.parametrize("op", ["opcua.get_endpoints", "opcua.create_session",
                                "opcua.activate_session", "opcua.close_session",
                                "opcua.read", "opcua.write"])
def test_service_ops_are_msg(adapter, ctx, op):
    assert adapter.build(Operation(op=op), ctx).payload[:3] == b"MSG"

@pytest.mark.parametrize("op,tid", [
    ("opcua.open_secure_channel", framing.SVC_OPEN_SECURE_CHANNEL_REQ),
    ("opcua.get_endpoints", framing.SVC_GET_ENDPOINTS_REQ),
    ("opcua.create_session", framing.SVC_CREATE_SESSION_REQ),
    ("opcua.activate_session", framing.SVC_ACTIVATE_SESSION_REQ),
    ("opcua.close_session", framing.SVC_CLOSE_SESSION_REQ),
    ("opcua.read", framing.SVC_READ_REQ),
    ("opcua.write", framing.SVC_WRITE_REQ),
])
def test_request_service_typeid(adapter, ctx, op, tid):
    payload = adapter.build(Operation(op=op), ctx).payload
    assert framing.parse_message(payload)["service_type_id"] == tid

def test_opn_request_channel_zero(adapter, ctx):
    # OPN 请求建立前，SecureChannelId 必须是 0
    payload = adapter.build(Operation(op="opcua.open_secure_channel"), ctx).payload
    assert framing.parse_message(payload)["secure_channel_id"] == 0

def test_msg_request_channel_and_token(adapter, ctx):
    payload = adapter.build(Operation(op="opcua.read"), ctx).payload
    p = framing.parse_message(payload)
    assert p["secure_channel_id"] == DEFAULT_SECURE_CHANNEL_ID
    assert p["security_token_id"] == DEFAULT_TOKEN_ID

@pytest.mark.parametrize("req_svc,resp_svc", [
    (framing.SVC_OPEN_SECURE_CHANNEL_REQ, framing.SVC_OPEN_SECURE_CHANNEL_RESP),
    (framing.SVC_GET_ENDPOINTS_REQ, framing.SVC_GET_ENDPOINTS_RESP),
    (framing.SVC_CREATE_SESSION_REQ, framing.SVC_CREATE_SESSION_RESP),
    (framing.SVC_ACTIVATE_SESSION_REQ, framing.SVC_ACTIVATE_SESSION_RESP),
    (framing.SVC_CLOSE_SESSION_REQ, framing.SVC_CLOSE_SESSION_RESP),
    (framing.SVC_READ_REQ, framing.SVC_READ_RESP),
    (framing.SVC_WRITE_REQ, framing.SVC_WRITE_RESP),
])
def test_response_typeid_from_table(adapter, ctx, req_svc, resp_svc):
    assert adapter._response_type_id(req_svc) == resp_svc
    assert resp_svc != req_svc + 1  # 关键：不是 +1

def test_hello_response_is_ack(adapter, ctx):
    r = adapter.build_response(Operation(op="opcua.hello"), ctx)
    assert r.payload[:3] == b"ACK"

def test_request_id_paired(adapter):
    ctx = BuildContext(transaction_id=42, transport="tcp")
    req = adapter.build(Operation(op="opcua.read"), ctx).payload
    resp = adapter.build_response(Operation(op="opcua.read"), ctx).payload
    assert framing.parse_message(req)["request_id"] == 42
    assert framing.parse_message(resp)["request_id"] == 42

@pytest.mark.parametrize("op", sorted(set(load_opcua_adapter().operations) - UNSOLICITED_OPERATIONS))
def test_answerable_response_self_consistent(adapter, ctx, op):
    r = adapter.build_response(Operation(op=op), ctx)
    assert r is not None
    hdr = framing.parse_header(r.payload)
    assert hdr["size"] == len(r.payload)

@pytest.mark.parametrize("op", sorted(UNSOLICITED_OPERATIONS))
def test_unsolicited_returns_none(adapter, ctx, op):
    assert adapter.build_response(Operation(op=op), ctx) is None

@pytest.mark.parametrize("op", sorted(EXCEPTION_RESULTS))
def test_exception_response_flagged(adapter, ctx, op):
    r = adapter.build_response(Operation(op=op, variant=Variant("exception")), ctx)
    assert r.metadata["is_exception"] is True

def _service_result_of_response(payload: bytes) -> int:
    # MSG: hdr(8)+SCID(4)+Token(4)+Seq(4)+ReqId(4)=24, NodeId(4)=28, RespHdr ts(8)+handle(4)+result(4)
    return struct.unpack_from("<I", payload, 24 + 4 + 8 + 4)[0]

@pytest.mark.parametrize("op,result", sorted(EXCEPTION_RESULTS.items()))
def test_exception_response_service_result(adapter, ctx, op, result):
    r = adapter.build_response(Operation(op=op, variant=Variant("exception")), ctx)
    assert _service_result_of_response(r.payload) == (result & 0xFFFFFFFF)

def test_normal_response_service_result_good(adapter, ctx):
    r = adapter.build_response(Operation(op="opcua.read", variant=Variant("normal")), ctx)
    assert _service_result_of_response(r.payload) == 0

def test_exception_read_request_still_valid_typeid(adapter, ctx):
    # 出错只影响应答，请求侧仍是正常的 ReadRequest
    req = adapter.build(Operation(op="opcua.read", variant=Variant("exception")), ctx).payload
    assert framing.parse_message(req)["service_type_id"] == framing.SVC_READ_REQ

def test_boundary_hello_max_buffer(adapter, ctx):
    payload = adapter.build(Operation(op="opcua.hello", variant=Variant("boundary")), ctx).payload
    p = framing.parse_message(payload)
    assert p["receive_buffer"] == 4294967295  # catalog 上界

def test_boundary_read_max_node(adapter, ctx):
    payload = adapter.build(Operation(op="opcua.read", variant=Variant("boundary")), ctx).payload
    # 仍是合法 ReadRequest，节点号被顶格
    assert framing.parse_message(payload)["service_type_id"] == framing.SVC_READ_REQ

def test_error_inspect_is_exception(adapter, ctx):
    payload = adapter.build(Operation(op="opcua.error"), ctx).payload
    view = adapter.inspect("opcua.error", payload, ctx, "request")
    assert view.is_exception is True
    assert view.exception_code == 0x80000000

def test_request_id_zero_falls_back(adapter):
    # transaction_id=0 → 请求号退化为 1（0 不是有效请求句柄）
    ctx = BuildContext(transaction_id=0, transport="tcp")
    p = adapter.build(Operation(op="opcua.read"), ctx).payload
    assert framing.parse_message(p)["request_id"] == 1


# ================= 源：tests/test_opcua_inspect.py =================

def _ins(name, payload, direction="request"):
    return inspect_frame(get_layout(name), payload, direction, name)

def _fld(view, name):
    for f in view.fields:
        if f.name == name:
            return f.value
    raise KeyError(name)

def test_too_short_returns_failure_view():
    view = inspect_frame(get_layout("read"), b"MSG", "request", "read")
    assert isinstance(view, FrameView)
    assert "解析失败" in view.summary
    assert view.fields == ()

def test_empty_payload():
    view = inspect_frame(get_layout("hello"), b"", "request", "hello")
    assert "解析失败" in view.summary

def test_garbage_type_still_parses_header():
    # 长度够但不认识的类型串：不抛异常
    payload = b"XYZ" + bytes([ord("F")]) + (8).to_bytes(4, "little")
    view = _ins("read", payload)
    assert view.summary.startswith("OPC UA")

def test_hello_fields():
    view = _ins("hello", framing.build_hello(endpoint_url="opc.tcp://h:4840"))
    assert _fld(view, "消息类型") == "HEL"
    assert _fld(view, "块类型") == "F"
    assert _fld(view, "端点URL") == "opc.tcp://h:4840"
    assert "Hello" in view.summary

def test_ack_summary():
    view = _ins("hello", framing.build_acknowledge(), direction="response")
    assert _fld(view, "消息类型") == "ACK"

def test_err_is_exception_channel():
    view = _ins("error", framing.build_error(status_code=0x800B0000, reason="Bad"))
    assert view.is_exception is True
    assert view.exception_code == 0x800B0000
    assert _fld(view, "状态码") == "0x800B0000"
    assert _fld(view, "原因") == "Bad"

def test_err_null_reason():
    view = _ins("error", framing.build_error(status_code=0x80000000, reason=None))
    assert _fld(view, "原因") == "None"

def test_opn_fields():
    view = _ins("open_secure_channel", framing.build_open_secure_channel(request_id=5))
    assert _fld(view, "消息类型") == "OPN"
    assert _fld(view, "请求号") == "5"
    assert _fld(view, "安全策略") == framing.SECURITY_POLICY_NONE
    assert "OpenSecureChannelRequest" in _fld(view, "服务TypeId")

def test_clo_fields():
    view = _ins("close_secure_channel",
                framing.build_close_secure_channel(secure_channel_id=0x1234, request_id=9))
    assert _fld(view, "消息类型") == "CLO"
    assert _fld(view, "安全通道ID") == str(0x1234)
    assert "CloseSecureChannelRequest" in _fld(view, "服务TypeId")

def test_msg_read_named():
    view = _ins("read", framing.build_msg_request(service_type_id=framing.SVC_READ_REQ, body=b""))
    assert _fld(view, "消息类型") == "MSG"
    assert _fld(view, "服务TypeId") == "631 (ReadRequest)"
    assert "ReadRequest" in view.summary

def test_msg_response_token_field():
    view = _ins("read",
                framing.build_msg_response(service_type_id=framing.SVC_READ_RESP, body=b""),
                direction="response")
    assert _fld(view, "安全令牌ID") == str(1)
    assert "ReadResponse" in _fld(view, "服务TypeId")

def test_msg_unknown_serviceid_digits_only():
    view = _ins("read", framing.build_msg_request(service_type_id=999999, body=b""))
    assert _fld(view, "服务TypeId") == "999999"  # 未知名 → 只念数字

def test_service_names_covers_known_typeids():
    for tid in (framing.SVC_READ_REQ, framing.SVC_READ_RESP,
                framing.SVC_WRITE_REQ, framing.SVC_WRITE_RESP,
                framing.SVC_CREATE_SESSION_RESP, framing.SVC_ACTIVATE_SESSION_REQ):
        assert tid in SERVICE_NAMES

def test_every_service_name_is_string():
    for tid, nm in SERVICE_NAMES.items():
        assert isinstance(tid, int) and isinstance(nm, str) and nm

@pytest.mark.parametrize("tid,name", sorted(SERVICE_NAMES.items()))
def test_serviceid_rendering(tid, name):
    # 每个已知名都渲染成 "数字 (名字)"，且不报错
    view = _ins("read", framing.build_msg_request(service_type_id=tid, body=b""))
    assert _fld(view, "服务TypeId") == f"{tid} ({name})"
