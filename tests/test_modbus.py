"""Modbus 单元测试合集：framing / inspect / layouts / variants。"""

from __future__ import annotations

from icsgen.protocols.modbus.crc import crc16
from icsgen.protocols.modbus.framing import build_exception_pdu, build_mbap, build_pdu, build_rtu, parse_mbap, parse_rtu
from icsgen.protocols.base import BuildContext
from icsgen.protocols.modbus.adapter import load_modbus_adapter
from icsgen.protocols.modbus.inspect import inspect_frame
from icsgen.protocols.modbus.layouts import get_layout, DIAGNOSTIC_SUBFUNCTIONS, LAYOUTS
from icsgen.spec.model import Operation, Variant
from pathlib import Path
import pytest
from icsgen.codec.decoder import decode
from icsgen.codec.encoder import encode
from icsgen.spec.catalog import load_catalog
from icsgen.protocols.modbus.variants import plan_variant


# ================= 源：tests/test_modbus_framing.py =================

def test_crc16_known_vector():
    """CRC-16/MODBUS 的标准校验值：ASCII "123456789" 的 CRC 为 0x4B37。

    该值取自 CRC catalogue，与任何字节序约定无关，用来锚定算法本身。
    """
    assert crc16(b"123456789") == 0x4B37

def test_crc16_rtu_vector_is_low_byte_first():
    """0x01 0x04 0x02 0xFF 0xFF 的 CRC 值为 0x80B8，线上按低字节在前附加。"""
    assert crc16(b"\x01\x04\x02\xff\xff") == 0x80B8
    assert crc16(b"\x01\x04\x02\xff\xff").to_bytes(2, "little") == b"\xb8\x80"

def test_crc16_empty_is_init_value():
    assert crc16(b"") == 0xFFFF

def test_build_pdu_prefixes_function_code():
    assert build_pdu(0x03, b"\x00\x00\x00\x03") == b"\x03\x00\x00\x00\x03"

def test_build_mbap_header():
    """MBAP 头：事务 id、协议 id、长度、单元 id。"""
    pdu = build_pdu(0x03, b"\x00\x00\x00\x03")
    frame = build_mbap(transaction_id=1, unit_id=0xFF, pdu=pdu)
    assert frame[:7] == b"\x00\x01\x00\x00\x00\x06\xff"
    assert len(frame) == 7 + len(pdu)
    assert frame[7:] == pdu

def test_build_mbap_length_field_counts_unit_and_pdu():
    pdu = build_pdu(0x03, b"\x00\x00\x00\x03")
    frame = build_mbap(transaction_id=0, unit_id=0x0A, pdu=pdu)
    length = int.from_bytes(frame[4:6], "big")
    assert length == 1 + len(pdu)

def test_parse_mbap_round_trip():
    pdu = build_pdu(0x03, b"\x00\x00\x00\x03")
    frame = build_mbap(transaction_id=7, unit_id=0x11, pdu=pdu)
    parsed = parse_mbap(frame)
    assert parsed["transaction_id"] == 7
    assert parsed["unit_id"] == 0x11
    assert parsed["pdu"] == pdu

def test_build_rtu_appends_crc_little_endian():
    pdu = build_pdu(0x03, b"\x00\x00\x00\x03")
    frame = build_rtu(unit_id=0x11, pdu=pdu)
    assert frame[0] == 0x11
    assert frame[1:-2] == pdu
    expected = crc16(frame[:-2])
    assert frame[-2:] == expected.to_bytes(2, "little")

def test_build_rtu_matches_known_wire_frame():
    """整帧字节锚定：地址 0x01、FC04、02 FF FF 的 RTU 帧是 01 04 02 FF FF B8 80。"""
    frame = build_rtu(unit_id=0x01, pdu=build_pdu(0x04, b"\x02\xff\xff"))
    assert frame == b"\x01\x04\x02\xff\xff\xb8\x80"

def test_parse_rtu_round_trip():
    pdu = build_pdu(0x03, b"\x00\x00\x00\x03")
    frame = build_rtu(unit_id=0x11, pdu=pdu)
    parsed = parse_rtu(frame)
    assert parsed["unit_id"] == 0x11
    assert parsed["pdu"] == pdu

def test_parse_rtu_rejects_bad_crc():
    pdu = build_pdu(0x03, b"\x00\x00\x00\x03")
    frame = bytearray(build_rtu(unit_id=0x11, pdu=pdu))
    frame[-1] ^= 0xFF
    try:
        parse_rtu(bytes(frame))
    except ValueError as exc:
        assert "CRC" in str(exc)
    else:
        raise AssertionError("应当拒绝 CRC 错误的 RTU 帧")

def test_build_exception_pdu():
    """异常响应：功能码置最高位 + 异常码。"""
    assert build_exception_pdu(0x03, 0x02) == b"\x83\x02"

def _catalog_request_frames():
    """逐个操作构建 RTU 请求帧。"""
    from icsgen.protocols.base import BuildContext
    from icsgen.protocols.modbus.adapter import load_modbus_adapter
    from icsgen.spec.model import Operation, Variant

    adapter = load_modbus_adapter()
    ctx = BuildContext(transaction_id=0, unit_id=1, transport="rtu", seed=0)
    for name in sorted(adapter.operations):
        frame = adapter.build(Operation(op=name, variant=Variant.NORMAL), ctx)
        yield name, frame.payload

def test_rtu_frame_length_hint_matches_every_catalog_operation():
    """长度表要与本项目自己的布局一致。

    长度表与布局对不上，服务端就会把帧切错 —— 整条流失步。
    """
    from icsgen.protocols.modbus.framing import rtu_frame_length_hint

    for name, payload in _catalog_request_frames():
        assert rtu_frame_length_hint(payload[1], payload) == len(payload), name

def test_rtu_frame_length_matches_every_catalog_operation():
    """本项目每一个操作的请求帧都要能切出正确的长度。"""
    from icsgen.protocols.modbus.framing import rtu_frame_length

    for name, payload in _catalog_request_frames():
        assert rtu_frame_length(payload) == len(payload), name

def test_rtu_frame_length_needs_more_data():
    """不够 4 字节（地址 + 功能码 + CRC）时定不下来。"""
    from icsgen.protocols.modbus.framing import rtu_frame_length

    assert rtu_frame_length(b"") is None
    assert rtu_frame_length(b"\x01\x03\x00") is None

def test_rtu_frame_length_scans_an_unknown_function_code():
    """功能码不在表里时按 CRC 扫描找边界。"""
    from icsgen.protocols.modbus.framing import build_rtu, rtu_frame_length

    frame = build_rtu(1, bytes([0x99, 0x11, 0x22]))
    assert rtu_frame_length(frame) == len(frame)

def test_rtu_frame_length_falls_back_to_the_crc_scan():
    """长度表与对端排布不一致时靠 CRC 扫描救回来。

    表里 FC0x2B 是 7 字节（本项目布局），规范里的读设备标识请求是 8 字节。
    """
    from icsgen.protocols.modbus.framing import build_rtu, rtu_frame_length

    frame = build_rtu(1, bytes([0x2B, 0x0E, 0x01, 0x00, 0x00]))
    assert len(frame) == 8
    assert rtu_frame_length(frame) == 8

def test_rtu_frame_length_stops_at_the_first_frame():
    """两帧连在一起时只取第一帧的长度。"""
    from icsgen.protocols.modbus.framing import build_rtu, rtu_frame_length

    first = build_rtu(1, bytes([0x03, 0x00, 0x00, 0x00, 0x08]))
    second = build_rtu(1, bytes([0x06, 0x00, 0x05, 0x12, 0x34]))
    assert rtu_frame_length(first + second) == len(first)

def test_rtu_frame_length_rejects_a_frame_with_a_bad_crc():
    """CRC 对不上就不是帧 —— 帧尾的 CRC16 是这帧的自证。"""
    from icsgen.protocols.modbus.framing import build_rtu, rtu_frame_length

    frame = bytearray(build_rtu(1, bytes([0x03, 0x00, 0x00, 0x00, 0x08])))
    frame[-1] ^= 0xFF
    assert rtu_frame_length(bytes(frame)) is None

def test_find_rtu_frame_skips_leading_noise():
    """帧起点可能不在缓冲开头 —— 前面那截噪声得能跳过。"""
    from icsgen.protocols.modbus.framing import build_rtu, find_rtu_frame

    noise = bytes((i * 31 + 11) % 256 for i in range(50))
    frame = build_rtu(1, bytes([0x03, 0x00, 0x00, 0x00, 0x08]))
    assert find_rtu_frame(noise + frame) == (50, len(frame))

def test_find_rtu_frame_finds_a_frame_at_the_head():
    """开头就是帧时，起点是 0。"""
    from icsgen.protocols.modbus.framing import build_rtu, find_rtu_frame

    frame = build_rtu(1, bytes([0x03, 0x00, 0x00, 0x00, 0x08]))
    assert find_rtu_frame(frame) == (0, len(frame))

def test_find_rtu_frame_finds_nothing_in_pure_noise():
    """一整段噪声里没有自证的帧 —— 返回 None。"""
    from icsgen.protocols.modbus.framing import find_rtu_frame

    noise = bytes((i * 31 + 11) % 256 for i in range(64))
    assert find_rtu_frame(noise) is None

def test_find_rtu_frame_needs_more_data():
    """不够一帧时定不下来。"""
    from icsgen.protocols.modbus.framing import find_rtu_frame

    assert find_rtu_frame(b"") is None
    assert find_rtu_frame(b"\x01\x03\x00") is None

def test_find_rtu_frame_finds_an_unknown_function_code_frame_at_the_head():
    """功能码不在长度表里时，开头那一帧靠 CRC 扫描找。"""
    from icsgen.protocols.modbus.framing import build_rtu, find_rtu_frame

    frame = build_rtu(1, bytes([0x99, 0x11, 0x22]))
    assert find_rtu_frame(frame) == (0, len(frame))

def test_find_rtu_frame_finds_a_spec_shaped_frame_at_the_head():
    """对象标识两字节的 FC0x2B 请求（规范排布）也要找得到。"""
    from icsgen.protocols.modbus.framing import build_rtu, find_rtu_frame

    frame = build_rtu(1, bytes([0x2B, 0x0E, 0x01, 0x00, 0x00]))
    assert len(frame) == 8
    assert find_rtu_frame(frame) == (0, 8)

def test_find_rtu_frame_skips_a_corrupted_frame():
    """坏帧不算帧 —— 得能跳过去找到后面那帧好的。"""
    from icsgen.protocols.modbus.framing import build_rtu, find_rtu_frame

    corrupted = bytearray(build_rtu(1, bytes([0x03, 0x00, 0x00, 0x00, 0x08])))
    corrupted[-1] ^= 0xFF
    good = build_rtu(1, bytes([0x06, 0x00, 0x05, 0x12, 0x34]))
    assert find_rtu_frame(bytes(corrupted) + good) == (len(corrupted), len(good))

def test_find_rtu_frame_finds_a_short_frame():
    """只有请求头没有数据的帧（4 字节）也要找得到。"""
    from icsgen.protocols.modbus.framing import build_rtu, find_rtu_frame

    frame = build_rtu(1, bytes([0x07]))
    assert len(frame) == 4
    assert find_rtu_frame(frame) == (0, 4)

def test_find_rtu_frame_finds_a_long_frame():
    """长的未知功能码帧（超过 16 字节）也要找得到。"""
    from icsgen.protocols.modbus.framing import build_rtu, find_rtu_frame

    frame = build_rtu(1, bytes([0x99]) + bytes(range(20)))
    assert len(frame) == 24
    assert find_rtu_frame(frame) == (0, 24)

def test_find_rtu_frame_prefers_the_head_frame():
    """开头那帧要优先 —— 哪怕它的功能码不在长度表里。"""
    from icsgen.protocols.modbus.framing import build_rtu, find_rtu_frame

    head = build_rtu(1, bytes([0x55, 0x11, 0x22]))
    tail = build_rtu(1, bytes([0x03, 0x00, 0x00, 0x00, 0x08]))
    assert find_rtu_frame(head + tail) == (0, len(head))

def test_find_rtu_frame_prefers_a_spec_shaped_head_frame():
    """规范排布的 FC0x2B 请求（本项目表里是 7 字节）同样要优先。"""
    from icsgen.protocols.modbus.framing import build_rtu, find_rtu_frame

    head = build_rtu(1, bytes([0x2B, 0x0E, 0x01, 0x00, 0x00]))
    tail = build_rtu(1, bytes([0x03, 0x00, 0x00, 0x00, 0x08]))
    assert len(head) == 8
    assert find_rtu_frame(head + tail) == (0, len(head))

def test_find_rtu_frame_finds_a_four_byte_frame_at_the_end_of_the_buffer():
    """最短的帧（4 字节）落在缓冲末尾也要找得到。"""
    from icsgen.protocols.modbus.framing import build_rtu, find_rtu_frame

    noise = bytes((i * 31 + 11) % 256 for i in range(50))
    frame = build_rtu(1, bytes([0x07]))
    assert len(frame) == 4
    assert find_rtu_frame(noise + frame) == (50, 4)

def _noise_prefix_that_fakes_a_head_frame():
    """找 2 字节噪声前缀，让开头那 4 字节「CRC 自证」。

    扫描会一直试长度，直到碰上一个 CRC 对上的 —— 碰上了就以为开头是一帧。
    这里故意凑出这么一次碰撞：那 4 字节正好盖住后面那帧的头 2 字节，
    切错了就把真的请求切成了两半。

    凑法：噪声的 CRC 取成后面那帧头两字节的小端值 —— 噪声 2 字节 + 帧头
    2 字节，于是「噪声 + 帧头」这 4 字节的 CRC 恰好自洽。
    """
    from icsgen.protocols.modbus.crc import crc16
    from icsgen.protocols.modbus.framing import rtu_frame_length_hint

    probe = bytes(32)
    for second in range(256):
        if rtu_frame_length_hint(second, probe) is not None:
            continue  # 偏移 0 会被长度表误认成精确的帧
        prefix = bytes([0x00, second])
        value = crc16(prefix)
        if value >> 8 != 0x03:
            continue  # 高字节得是后面那帧的功能码
        address = value & 0xFF
        if rtu_frame_length_hint(address, probe) is not None:
            continue  # 偏移 1 会被长度表误认成精确的帧
        return prefix, address
    raise AssertionError("找不到能伪造开头帧的噪声前缀")

def test_find_rtu_frame_does_not_let_a_head_candidate_swallow_an_exact_frame():
    """开头那帧的候选盖住了真帧时，不能信它 —— 得保住真帧。

    开头那帧是 CRC 扫描蒙出来的：每个候选长度蒙对的概率约 1/65536。
    蒙出来的候选切在真帧中间，真请求就被切碎了 —— 客户端静默收不到应答。
    """
    from icsgen.protocols.modbus.framing import build_rtu, find_rtu_frame, rtu_frame_length

    prefix, address = _noise_prefix_that_fakes_a_head_frame()
    frame = build_rtu(address, bytes([0x03, 0x00, 0x00, 0x00, 0x08]))
    data = prefix + frame

    # 前提：开头那 4 字节确实 CRC 自证 —— 扫描会把它当成一帧
    assert rtu_frame_length(data) == 4
    # 那 4 字节盖住了真帧的头 2 字节 —— 切错了就把真帧切碎
    assert len(prefix) < 4 < len(prefix) + len(frame)
    # 所以要采信精确的那一帧
    assert find_rtu_frame(data) == (2, 8)

def test_find_rtu_frame_does_not_trust_an_uncorroborated_head_candidate():
    """开头那帧没有被后面那帧佐证时，不采信它。

    佐证只有一个：开头那帧的结束位置正好接上后面那帧的起点。
    没有这个佐证就采信，等于拿真的请求去赌那 0.0015%。
    """
    from icsgen.protocols.modbus.framing import build_rtu, find_rtu_frame, rtu_frame_length

    head = build_rtu(1, bytes([0x55, 0x12, 0x22]))   # 6 字节，功能码不在长度表里
    filler = b"\x5a\x5a"                              # 2 字节噪声，把两帧隔开
    frame = build_rtu(1, bytes([0x03, 0x00, 0x00, 0x00, 0x08]))
    data = head + filler + frame

    # 前提：开头那帧能被扫描认出来（6 字节），但它跟后面那帧不严丝合缝
    assert rtu_frame_length(data) == len(head)
    assert len(head) != len(head) + len(filler)   # 结束位置没接上后面那帧的起点
    # 没有佐证 → 采信精确的那一帧
    assert find_rtu_frame(data) == (8, 8)


# ================= 源：tests/test_modbus_inspect.py =================

def _field_map(view):
    return {field.name: field.value for field in view.fields}

def test_inspect_tcp_request_reports_mbap_fields():
    pdu = build_pdu(3, b"\x00\x00\x00\x03")
    frame = build_mbap(1, 0xFF, pdu)
    layout = get_layout("fc03")
    view = inspect_frame(layout, frame, BuildContext(transport="tcp"), "request")
    fields = _field_map(view)
    assert fields["事务 id"] == "1"
    assert fields["单元 id"] == "255"
    assert fields["功能码"] == "0x03"
    assert fields["start_addr"] == "0"
    assert fields["quantity"] == "3"
    assert view.is_exception is False

def test_inspect_tcp_response_decodes_layout_fields():
    pdu = build_pdu(3, b"\x06\x00\x01\x00\x02\x00\x03")
    frame = build_mbap(1, 0xFF, pdu)
    layout = get_layout("fc03")
    view = inspect_frame(layout, frame, BuildContext(transport="tcp"), "response")
    fields = _field_map(view)
    assert fields["byte_count"] == "6"
    assert fields["values"] == "1, 2, 3"

def test_inspect_detects_exception_response():
    pdu = build_pdu(0x83, b"\x02")
    frame = build_mbap(1, 0xFF, pdu)
    layout = get_layout("fc03")
    view = inspect_frame(layout, frame, BuildContext(transport="tcp"), "response")
    assert view.is_exception is True
    assert view.exception_code == 2
    assert "0x03" in view.summary

def test_inspect_exception_summary_distinguishes_base_code_and_wire_byte():
    """摘要里的基础功能码与线上字节要分得清，别让用户以为数据自相矛盾。"""
    pdu = build_pdu(0x83, b"\x02")
    frame = build_mbap(1, 0xFF, pdu)
    layout = get_layout("fc03")
    view = inspect_frame(layout, frame, BuildContext(transport="tcp"), "response")
    assert "0x03" in view.summary
    assert "0x83" in view.summary
    # 字段表的「功能码」是线上字节 —— 协议事实。
    assert _field_map(view)["功能码"] == "0x83"
    assert "None" not in view.summary

def test_inspect_exception_without_code_byte_omits_field():
    """异常响应只有功能码字节时，异常码字段不存在，也不能显示成 None。"""
    pdu = build_pdu(0x83, b"")
    frame = build_mbap(1, 0xFF, pdu)
    layout = get_layout("fc03")
    view = inspect_frame(layout, frame, BuildContext(transport="tcp"), "response")
    fields = _field_map(view)
    assert "异常码" not in fields
    assert view.exception_code is None
    assert "None" not in view.summary
    assert "异常码缺失" in view.summary
    assert "0x03" in view.summary
    assert "0x83" in view.summary

def test_inspect_rtu_frame_reports_unit_id():
    pdu = build_pdu(3, b"\x00\x00\x00\x03")
    frame = build_rtu(0x11, pdu)
    layout = get_layout("fc03")
    view = inspect_frame(layout, frame, BuildContext(transport="rtu"), "request")
    assert _field_map(view)["从站地址"] == "17"

def test_inspect_bad_crc_degrades_without_raising():
    """畸形帧也是数据集的一部分，解析失败不能抛异常。"""
    frame = b"\x11\x03\x00\x00\x00\x03\x00\x00"
    layout = get_layout("fc03")
    view = inspect_frame(layout, frame, BuildContext(transport="rtu"), "request")
    assert "解析失败" in view.summary
    assert view.fields == ()

def test_inspect_truncated_frame_degrades_without_raising():
    layout = get_layout("fc03")
    view = inspect_frame(layout, b"\x00\x01", BuildContext(transport="tcp"), "request")
    assert "解析失败" in view.summary

def test_adapter_inspect_resolves_layout_by_operation_name():
    """布局按操作名定位 —— 诊断子功能共享 fc08，按功能码反查会取错布局。"""
    adapter = load_modbus_adapter()
    pdu = build_pdu(3, b"\x00\x00\x00\x03")
    frame = build_mbap(1, 0xFF, pdu)
    view = adapter.inspect(
        "modbus.read_holding_registers", frame, BuildContext(transport="tcp"), "request"
    )
    assert _field_map(view)["quantity"] == "3"

def test_inspect_covers_every_catalog_layout():
    """验收指标 5：Modbus 全部 19 个布局的请求与响应字段都要解得出来。"""
    adapter = load_modbus_adapter()
    layouts = set()
    for name in adapter.catalog.operations:
        entry = adapter.catalog.get(name)
        layouts.add(entry.layout)
        operation = Operation(op=name, params={})
        ctx = BuildContext(transaction_id=1, unit_id=0xFF, transport="tcp", seed=0)

        request = adapter.build(operation, ctx)
        request_view = adapter.inspect(name, request.payload, ctx, "request")
        assert "解析失败" not in request_view.summary, name
        assert request_view.fields, name

        response = adapter.build_response(operation, ctx)
        if response is None:
            continue
        response_view = adapter.inspect(name, response.payload, ctx, "response")
        assert "解析失败" not in response_view.summary, name
        assert response_view.fields, name
    assert len(layouts) == 19


# ================= 源：tests/test_modbus_layouts.py =================

CATALOG_PATH = Path(__file__).resolve().parents[1] / "icsgen" / "protocols" / "modbus" / "catalog.yaml"

#: catalog 中允许出现的全部变体
KNOWN_VARIANTS = {"normal", "boundary", "exception", "illegal_fc", "malformed"}

def test_all_layouts_have_request_and_response():
    for name, layout in LAYOUTS.items():
        assert isinstance(layout.request, tuple), name
        assert isinstance(layout.response, tuple), name

def test_get_layout_unknown_raises():
    with pytest.raises(KeyError, match="fc99"):
        get_layout("fc99")

def test_fc03_round_trip():
    layout = get_layout("fc03")
    raw = encode(layout.request, {"start_addr": 0, "quantity": 3})
    assert raw == b"\x00\x00\x00\x03"
    assert decode(layout.request, raw) == {"start_addr": 0, "quantity": 3}

def test_fc10_byte_count_is_two_times_value_count():
    """FC10 的 byte_count 等于寄存器数量的两倍。"""
    layout = get_layout("fc10")
    raw = encode(
        layout.request,
        {"start_addr": 100, "quantity": 2, "values": [0xDEAD, 0xBEEF]},
    )
    assert raw == b"\x00\x64\x00\x02\x04\xde\xad\xbe\xef"

def test_fc0f_values_are_bytes():
    layout = get_layout("fc0f")
    raw = encode(
        layout.request,
        {"start_addr": 0, "quantity": 8, "values": b"\xff"},
    )
    assert raw == b"\x00\x00\x00\x08\x01\xff"

def test_fc08_carries_sub_function():
    layout = get_layout("fc08")
    raw = encode(layout.request, {"sub_function": 0x0004, "data": 0x0000})
    assert raw == b"\x00\x04\x00\x00"

def test_fc16_mask_write_carries_three_fields():
    """FC16 掩码写寄存器 = 起始地址 + 与掩码 + 或掩码。"""
    layout = get_layout("fc16")
    raw = encode(layout.request, {"start_addr": 1, "and_mask": 0xFF00, "or_mask": 0x00FF})
    assert raw == b"\x00\x01\xff\x00\x00\xff"
    assert decode(layout.request, raw) == {
        "start_addr": 1,
        "and_mask": 0xFF00,
        "or_mask": 0x00FF,
    }

def test_fc18_response_matches_spec():
    """FC18 响应 = byte_count(2 + 2×元素数) + fifo_count(元素数) + FIFO 数据。"""
    layout = get_layout("fc18")
    raw = encode(layout.response, {"fifo_values": [1, 2, 3]})
    assert raw == b"\x00\x08\x00\x03\x00\x01\x00\x02\x00\x03"
    assert decode(layout.response, raw) == {
        "byte_count": 8,
        "fifo_count": 3,
        "fifo_values": [1, 2, 3],
    }

def test_fc14_request_matches_spec():
    """FC14 读文件记录请求 = byte_count(7) + 引用类型 + 文件号 + 记录号 + 记录长度。"""
    layout = get_layout("fc14")
    raw = encode(
        layout.request,
        {"reference_type": 6, "file_number": 4, "record_number": 0, "record_length": 1},
    )
    assert raw == b"\x07\x06\x00\x04\x00\x00\x00\x01"

def test_fc14_response_length_fields():
    """FC14 响应的 byte_count = 数据长度 + 2，file_response_length = 数据长度 + 1。"""
    layout = get_layout("fc14")
    raw = encode(layout.response, {"record_data": b"\x00\x01\x00\x02"})
    assert raw == b"\x06\x05\x06\x00\x01\x00\x02"
    assert decode(layout.response, raw) == {
        "byte_count": 6,
        "file_response_length": 5,
        "reference_type": 6,
        "record_data": b"\x00\x01\x00\x02",
    }

def test_fc15_request_length_fields():
    """FC15 写文件记录：byte_count = 数据长度 + 7，record_length = 寄存器数。"""
    layout = get_layout("fc15")
    raw = encode(layout.request, {"record_data": b"\x00\x01\x00\x02"})
    assert raw == b"\x0b\x06\x00\x00\x00\x00\x00\x02\x00\x01\x00\x02"

def test_fc15_decodes_record_data():
    """FC15 记录长度以寄存器计，字节数是它的两倍。"""
    layout = get_layout("fc15")
    raw = b"\x0b\x06\x00\x00\x00\x00\x00\x02\x00\x01\x00\x02"
    assert decode(layout.request, raw) == {
        "byte_count": 11,
        "reference_type": 6,
        "file_number": 0,
        "record_number": 0,
        "record_length": 2,
        "record_data": b"\x00\x01\x00\x02",
    }

def test_fc11_report_slave_id_length():
    """FC11 响应 = byte_count(标识长度 + 1) + 标识 + 运行指示状态。"""
    layout = get_layout("fc11")
    raw = encode(layout.response, {"slave_id": b"PLC-1"})
    assert raw == b"\x06PLC-1\xff"
    assert decode(layout.response, raw) == {
        "byte_count": 6,
        "slave_id": b"PLC-1",
        "run_indicator_status": 0xFF,
    }

def test_fc0c_response_matches_spec():
    """FC0C 响应 = byte_count(6 + 事件字节数) + status + event_count + message_count + 事件字节。"""
    layout = get_layout("fc0c")
    raw = encode(layout.response, {"events": b"\x21\x20"})
    assert raw == b"\x08\x00\x00\x00\x00\x00\x00\x21\x20"
    assert decode(layout.response, raw) == {
        "byte_count": 8,
        "status": 0,
        "event_count": 0,
        "message_count": 0,
        "events": b"\x21\x20",
    }

def test_fc01_response_is_bit_packed():
    """FC01 响应数据按位打包：8 个线圈 = 1 字节，不是每线圈 2 字节。"""
    layout = get_layout("fc01")
    raw = encode(layout.response, {"values": b"\x05"})
    assert raw == b"\x01\x05"
    assert decode(layout.response, raw) == {
        "byte_count": 1,
        "values": b"\x05",
    }

def test_fc17_request_layout():
    """FC17 请求的 write_byte_count = 写入寄存器数 × 2。"""
    layout = get_layout("fc17")
    raw = encode(
        layout.request,
        {
            "read_addr": 0,
            "read_quantity": 2,
            "write_addr": 10,
            "write_quantity": 1,
            "write_values": [0x1234],
        },
    )
    assert raw == b"\x00\x00\x00\x02\x00\x0a\x00\x01\x02\x12\x34"

def test_fc17_response_layout():
    """FC17 响应与 FC03 同构：byte_count + 寄存器数组。"""
    layout = get_layout("fc17")
    raw = encode(layout.response, {"values": [1, 2]})
    assert raw == b"\x04\x00\x01\x00\x02"

def test_fc2b_response_carries_single_object():
    """FC2B 响应带一个对象：对象长度 + 对象值。"""
    layout = get_layout("fc2b")
    raw = encode(layout.response, {"object_value": b"\x01\x02"})
    assert raw == b"\x0e\x01\x83\x00\x00\x01\x00\x02\x01\x02"
    assert decode(layout.response, raw)["object_value"] == b"\x01\x02"

def test_diagnostic_subfunction_table_has_twenty_one_entries():
    assert len(DIAGNOSTIC_SUBFUNCTIONS) == 21
    assert DIAGNOSTIC_SUBFUNCTIONS[0x0004] == "Force Listen Only Mode"
    assert DIAGNOSTIC_SUBFUNCTIONS[0x0015] == "Get Clear Modbus Plus Request"

def test_catalog_declares_operation_types_and_transports():
    catalog = load_catalog(CATALOG_PATH)
    assert catalog.protocol == "modbus"
    assert catalog.count() == 41
    assert catalog.transports == ("tcp", "rtu")

def test_catalog_declares_ninety_six_variants():
    """catalog 声明的 (操作类型, 变体) 组合共 96 个。"""
    catalog = load_catalog(CATALOG_PATH)
    total = sum(len(entry.variants) for entry in catalog.operations.values())
    assert total == 96

def test_catalog_coverage_count_meets_floor():
    """覆盖条目数 = Σ(每个操作类型的变体数) × 传输数，是 §15 丰富度指标的度量口径。"""
    catalog = load_catalog(CATALOG_PATH)
    assert catalog.coverage_count() >= 90, f"覆盖条目数 {catalog.coverage_count()} 低于下限 90"

def test_every_catalog_entry_references_existing_layout():
    catalog = load_catalog(CATALOG_PATH)
    for name in catalog.operations:
        entry = catalog.get(name)
        assert entry.layout in LAYOUTS, f"{name} 引用了不存在的布局 {entry.layout}"

def test_diagnostic_operations_cover_all_subfunctions():
    """21 个诊断子功能各自是一个操作类型，且子功能码与诊断表一致。"""
    catalog = load_catalog(CATALOG_PATH)
    diag = [n for n in catalog.operations if n.startswith("modbus.diagnostics.")]
    assert len(diag) == 21
    declared = {
        catalog.get(name).params["sub_function"]["default"] for name in diag
    }
    assert declared == set(DIAGNOSTIC_SUBFUNCTIONS)

def test_every_catalog_entry_declares_known_variants():
    catalog = load_catalog(CATALOG_PATH)
    for name, entry in catalog.operations.items():
        assert entry.variants, f"{name} 未声明任何变体"
        for variant in entry.variants:
            assert variant in KNOWN_VARIANTS, f"{name} 声明了未知变体 {variant!r}"

def test_catalog_covers_all_variant_kinds():
    """normal/boundary/exception/illegal_fc 都由 catalog 声明；malformed 只由变异引擎产生。"""
    catalog = load_catalog(CATALOG_PATH)
    kinds = {v for entry in catalog.operations.values() for v in entry.variants}
    assert kinds == {"normal", "boundary", "exception", "illegal_fc"}

def test_illegal_function_code_entry_declares_abnormal_variants():
    """非法功能码是协议级异常，只能用 abnormal 层的变体。"""
    catalog = load_catalog(CATALOG_PATH)
    entry = catalog.get("modbus.illegal_function_code")
    assert entry.func_code == 99
    assert set(entry.variants) == {"illegal_fc", "exception"}


# ================= 源：tests/test_modbus_variants.py =================

def test_normal_plan_uses_given_params():
    layout = get_layout("fc03")
    plan = plan_variant(layout, "modbus.read_holding_registers", 3, {"start_addr": 5, "quantity": 3}, Variant.NORMAL)
    assert plan.func_code == 3
    assert plan.request_values["start_addr"] == 5
    assert plan.request_values["quantity"] == 3
    assert plan.is_exception is False

def test_boundary_plan_uses_upper_bound():
    """边界变体把 quantity 顶到上界 125。"""
    layout = get_layout("fc03")
    plan = plan_variant(
        layout,
        "modbus.read_holding_registers",
        3,
        {"start_addr": 0, "quantity": 3},
        Variant.BOUNDARY,
        maxima={"quantity": 125},
    )
    assert plan.request_values["quantity"] == 125

def test_exception_plan_marks_exception():
    layout = get_layout("fc03")
    plan = plan_variant(layout, "modbus.read_holding_registers", 3, {"quantity": 3}, Variant.EXCEPTION)
    assert plan.is_exception is True
    assert plan.metadata["exception_code"] == 2

def test_illegal_function_code_variant_marks_exception():
    """非法功能码由 catalog 条目的 func_code 决定，响应是异常响应。"""
    layout = get_layout("fc01")
    plan = plan_variant(
        layout,
        "modbus.illegal_function_code",
        99,
        {"quantity": 1},
        Variant.ILLEGAL_FC,
    )
    assert plan.func_code == 99
    assert plan.is_exception is True
    assert plan.metadata["illegal_function_code"] == 99
    assert plan.metadata["exception_code"] == 1

def test_malformed_variant_has_no_response():
    layout = get_layout("fc03")
    plan = plan_variant(layout, "modbus.read_holding_registers", 3, {"quantity": 3}, Variant.MALFORMED)
    assert plan.response_values == {}
    assert plan.metadata["malformed"] is True

def test_response_values_populated_for_normal():
    layout = get_layout("fc03")
    plan = plan_variant(layout, "modbus.read_holding_registers", 3, {"quantity": 3}, Variant.NORMAL)
    assert "values" in plan.response_values
    assert len(plan.response_values["values"]) == 3

def test_response_byte_count_matches_value_count():
    """FC03 响应的 byte_count 应等于寄存器数的两倍。"""
    layout = get_layout("fc03")
    plan = plan_variant(layout, "modbus.read_holding_registers", 3, {"quantity": 3}, Variant.NORMAL)
    assert plan.response_values["byte_count"] == 6
    assert len(plan.response_values["values"]) == 3

def test_bit_read_response_is_packed_to_bytes():
    """FC01 响应数据按位打包：9 个线圈占 2 字节，不是 9 字节。"""
    layout = get_layout("fc01")
    plan = plan_variant(layout, "modbus.read_coils", 1, {"quantity": 9}, Variant.NORMAL)
    assert plan.response_values["byte_count"] == 2
    assert plan.response_values["values"] == b"\x00\x00"

def test_boundary_plan_pushes_array_elements_to_maximum():
    """边界变体把数组参数的每个元素都顶到元素上界。"""
    layout = get_layout("fc10")
    plan = plan_variant(
        layout,
        "modbus.write_multiple_registers",
        16,
        {"quantity": 2, "values": [1, 2]},
        Variant.BOUNDARY,
        maxima={"values": 0xFFFF},
    )
    assert plan.request_values["values"] == [0xFFFF, 0xFFFF]

def test_file_write_response_length_fields_are_consistent():
    """FC15 响应的 byte_count 与 record_length 必须与记录数据自洽。"""
    layout = get_layout("fc15")
    plan = plan_variant(
        layout,
        "modbus.write_file_record",
        21,
        {"record_data": b"\x00\x01\x00\x02"},
        Variant.NORMAL,
    )
    assert plan.request_values["record_length"] == 2
    assert plan.request_values["byte_count"] == 11
    assert plan.response_values["record_length"] == 2
    assert plan.response_values["byte_count"] == 11
    assert len(plan.response_values["record_data"]) == 4

def test_circular_array_is_never_a_scalar():
    """数组的取值必须是序列而不是标量。

    FC17 的 write_values 长度由 write_byte_count 推出，而 write_byte_count 又由
    write_values 推出 —— 环状引用下无法从长度字段反推数组，只能由计数标量
    write_quantity 推出。给标量会让编码器在遍历数组时抛裸 TypeError。
    """
    layout = get_layout("fc17")
    plan = plan_variant(layout, "modbus.read_write_multiple_registers", 23, {}, Variant.NORMAL)
    assert plan.request_values["write_values"] == [0]
    assert encode(layout.request, plan.request_values) == b"\x00\x00\x00\x00\x00\x00\x00\x01\x02\x00\x00"

def test_boundary_grows_array_to_max_count():
    """边界变体把数组顶到最大元素个数，长度字段随之自洽。"""
    layout = get_layout("fc10")
    plan = plan_variant(
        layout,
        "modbus.write_multiple_registers",
        16,
        {"quantity": 2, "values": [1, 1]},
        Variant.BOUNDARY,
        maxima={"quantity": 123, "values": 0xFFFF},
        max_counts={"values": 123},
    )
    assert plan.request_values["quantity"] == 123
    assert plan.request_values["values"] == [0xFFFF] * 123
    assert plan.request_values["byte_count"] == 246

def test_boundary_grows_bytes_array_to_max_count():
    """字节数组（FC0F 的线圈位图）同样顶到最大元素个数。"""
    layout = get_layout("fc0f")
    plan = plan_variant(
        layout,
        "modbus.write_multiple_coils",
        15,
        {"quantity": 8, "values": b"\xff"},
        Variant.BOUNDARY,
        maxima={"quantity": 1968, "values": 255},
        max_counts={"values": 246},
    )
    assert plan.request_values["quantity"] == 1968
    assert plan.request_values["values"] == b"\xff" * 246
    assert plan.request_values["byte_count"] == 246

def test_fc14_response_record_data_follows_requested_length():
    """FC14 响应带回请求的记录长度：记录长度以寄存器计，字节数是它的两倍。"""
    layout = get_layout("fc14")
    plan = plan_variant(
        layout,
        "modbus.read_file_record",
        20,
        {"record_length": 2},
        Variant.NORMAL,
    )
    assert plan.response_values["record_data"] == b"\x00\x00\x00\x00"
    assert plan.response_values["file_response_length"] == 5
    assert plan.response_values["byte_count"] == 6

def test_fc10_request_array_follows_quantity():
    """FC10 的寄存器数组长度跟随 quantity：计数标量与实际内容必须一致。"""
    layout = get_layout("fc10")
    plan = plan_variant(
        layout,
        "modbus.write_multiple_registers",
        16,
        {"quantity": 5, "values": [1, 1]},
        Variant.NORMAL,
    )
    assert plan.request_values["values"] == [1, 1, 0, 0, 0]
    assert plan.request_values["byte_count"] == 10

def test_fc0f_request_bitmap_follows_quantity():
    """FC0F 的线圈位图字节数是线圈数除以 8 向上取整。"""
    layout = get_layout("fc0f")
    plan = plan_variant(
        layout,
        "modbus.write_multiple_coils",
        15,
        {"quantity": 16, "values": b"\xff"},
        Variant.NORMAL,
    )
    assert plan.request_values["values"] == b"\xff\x00"
    assert plan.request_values["byte_count"] == 2

def test_fc17_write_values_follows_write_quantity():
    """FC17 的写入数组长度跟随 write_quantity。"""
    layout = get_layout("fc17")
    plan = plan_variant(
        layout,
        "modbus.read_write_multiple_registers",
        23,
        {"write_quantity": 3, "write_values": [1]},
        Variant.NORMAL,
    )
    assert plan.request_values["write_values"] == [1, 0, 0]
    assert plan.request_values["write_byte_count"] == 6

def test_count_scalar_is_authoritative_over_array():
    """计数标量与数组矛盾时以计数标量为准：数组截断，不反过来改写计数标量。"""
    layout = get_layout("fc10")
    plan = plan_variant(
        layout,
        "modbus.write_multiple_registers",
        16,
        {"quantity": 1, "values": [1, 2, 3]},
        Variant.NORMAL,
    )
    assert plan.request_values["quantity"] == 1
    assert plan.request_values["values"] == [1]
    assert plan.request_values["byte_count"] == 2

def test_response_array_without_length_source_is_a_sequence():
    """长度来源不可得的响应数组退回占位值，占位值同样是序列。"""
    layout = get_layout("fc0c")
    plan = plan_variant(layout, "modbus.get_comm_event_log", 12, {}, Variant.NORMAL)
    assert plan.response_values["events"] == b"\x00"
    assert plan.response_values["byte_count"] == 7

def test_boundary_grows_fc17_write_values_to_max_count():
    """FC17 的写入数组在边界变体下同样跟随计数标量。"""
    layout = get_layout("fc17")
    plan = plan_variant(
        layout,
        "modbus.read_write_multiple_registers",
        23,
        {"write_quantity": 1, "write_values": [1]},
        Variant.BOUNDARY,
        maxima={"write_quantity": 121, "write_values": 0xFFFF},
        max_counts={"write_values": 121},
    )
    assert plan.request_values["write_quantity"] == 121
    assert plan.request_values["write_values"] == [0xFFFF] * 121
    assert plan.request_values["write_byte_count"] == 242

def test_metadata_carries_operation_name():
    """取值方案的元数据带上操作名，帧才能溯源到操作类型。"""
    layout = get_layout("fc03")
    plan = plan_variant(layout, "modbus.read_holding_registers", 3, {"quantity": 3}, Variant.NORMAL)
    assert plan.metadata["op"] == "modbus.read_holding_registers"
