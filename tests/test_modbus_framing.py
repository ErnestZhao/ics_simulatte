"""Modbus 组帧：MBAP、RTU 与 CRC16。"""

from icsgen.protocols.modbus.crc import crc16
from icsgen.protocols.modbus.framing import (
    build_exception_pdu,
    build_mbap,
    build_pdu,
    build_rtu,
    parse_mbap,
    parse_rtu,
)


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
