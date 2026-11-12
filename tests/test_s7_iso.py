"""S7comm 的 ISO-on-TCP 传输层：TPKT + COTP。

S7 全链路是**大端**（TPKT / COTP / S7 头）—— 这与 ENIP 的小端相反。
所以这里的断言一律**逐字节**：期望值写成十六进制常量，不做「解出来相等」
式的断言 —— 那样端序写反了也测不出来。

黄金值的出处：python-snap7 3.5.0 的 `snap7/connection.py` 的 `_build_cotp_cr`
（第 293-339 行）与 `snap7/server/__init__.py` 的 `_build_cotp_cc`
（第 2922-2947 行）。snap7 不是本仓的依赖，故这里只引用其字节布局，
不在测试里 import 它。
"""

import struct

import pytest

from icsgen.protocols.s7 import iso


def test_tpkt_header_is_four_bytes_big_endian():
    """TPKT 头：version(1)=3、reserved(1)=0、length(2) 大端，覆盖整帧。"""
    frame = iso.build_tpkt(b"\x01\x02\x03")
    assert frame[:4] == bytes([0x03, 0x00, 0x00, 0x07])
    assert len(frame) == 7


def test_cotp_dt_header_carries_the_eot_bit():
    """COTP DT 头 3 字节；第三字节的 bit7 是 EOT 位（末片为 1）。"""
    dt = iso.build_cotp_dt(b"\xaa\xbb")
    assert dt[0] == 0x02 and dt[1] == 0xF0 and dt[2] == 0x80
    assert dt[3:] == b"\xaa\xbb"


def test_parse_tpkt_rejects_a_short_frame():
    with pytest.raises(ValueError):
        iso.parse_tpkt(b"\x03\x00")


def test_parse_tpkt_rejects_a_wrong_version():
    with pytest.raises(ValueError):
        iso.parse_tpkt(b"\x04\x00\x00\x04")


# ---- TPKT ----


def test_tpkt_length_covers_the_whole_frame():
    """length 字段含这 4 字节头 —— 写成「只算载荷」会让对端切帧错位。"""
    frame = iso.build_tpkt(b"\x00" * 100)
    assert frame[2:4] == b"\x00\x68"  # 4 + 100 = 104
    assert len(frame) == 104


def test_tpkt_of_an_empty_payload_is_just_the_header():
    """空载荷的帧长 4 —— 长度字段不能少算头。"""
    frame = iso.build_tpkt(b"")
    assert frame == bytes.fromhex("03000004")
    assert len(frame) == iso.TPKT_HEADER_LEN


def test_tpkt_reserved_byte_is_zero():
    """reserved 恒为 0 —— 写别的值会让部分解析器怀疑自己解析错了。"""
    assert iso.build_tpkt(b"\x01")[1] == 0x00


def test_tpkt_length_field_is_big_endian():
    """长度是大端 —— 写成小端，0x0104 会变成 0x0401。"""
    frame = iso.build_tpkt(b"\x00" * 256)
    assert frame[2:4] == b"\x01\x04"  # 260 = 0x0104


def test_tpkt_rejects_a_payload_that_does_not_fit_the_length_field():
    """长度字段只有 2 字节 —— 超界必须报 ValueError，不能漏出 struct.error。"""
    with pytest.raises(ValueError):
        iso.build_tpkt(b"\x00" * 0x10000)


def test_tpkt_accepts_the_maximum_frame_length():
    """65535 是合法帧长 —— 边界不能被 `>=` 误伤。"""
    frame = iso.build_tpkt(b"\x00" * (0xFFFF - iso.TPKT_HEADER_LEN))
    assert frame[2:4] == b"\xff\xff"
    assert len(frame) == 0xFFFF


def test_parse_tpkt_returns_the_length_and_the_payload():
    """返回值是（整帧长度, 载荷）。"""
    length, payload = iso.parse_tpkt(iso.build_tpkt(b"\x11\x22\x33"))
    assert length == 7
    assert payload == b"\x11\x22\x33"


def test_parse_tpkt_rejects_a_truncated_frame():
    """声明长度大于实际字节数 —— 帧被截断，必须报错，不许静默返回短载荷。"""
    with pytest.raises(ValueError, match="截断"):
        iso.parse_tpkt(bytes.fromhex("03000010") + b"\x00" * 4)


def test_parse_tpkt_rejects_a_frame_with_trailing_bytes():
    """声明长度小于实际字节数 —— 后面粘了别的帧，不能把它算进本帧载荷。"""
    with pytest.raises(ValueError, match="不符"):
        iso.parse_tpkt(bytes.fromhex("03000005") + b"\x00" * 4)


def test_parse_tpkt_rejects_a_length_below_the_header_size():
    """声明长度不得小于头长 —— 那样的帧连头都装不下。"""
    with pytest.raises(ValueError, match="声明长度"):
        iso.parse_tpkt(bytes.fromhex("03000002") + b"\x00" * 4)


# ---- COTP DT ----


def test_cotp_dt_without_eot_is_a_middle_fragment():
    """eot=False 的第三字节是 0 —— 分片中间片不能带 EOT 位。"""
    dt = iso.build_cotp_dt(b"\xaa", eot=False)
    assert dt == bytes.fromhex("02f000aa")


def test_cotp_dt_header_length_is_three():
    """DT 头恒为 3 字节。"""
    assert iso.COTP_DT_HEADER_LEN == 3
    assert len(iso.build_cotp_dt(b"")) == 3


def test_parse_cotp_dt_reports_the_eot_bit_and_the_payload():
    """末片与非末片都要能解出来 —— EOT 位是分片重组的唯一依据。"""
    eot, data = iso.parse_cotp_dt(iso.build_cotp_dt(b"\x01\x02\x03"))
    assert eot is True
    assert data == b"\x01\x02\x03"
    eot, data = iso.parse_cotp_dt(iso.build_cotp_dt(b"\x01", eot=False))
    assert eot is False
    assert data == b"\x01"


def test_parse_cotp_dt_rejects_a_short_payload():
    """不足 3 字节连头都不全 —— 报错。"""
    with pytest.raises(ValueError):
        iso.parse_cotp_dt(b"\x02\xf0")


def test_parse_cotp_dt_rejects_a_non_dt_type():
    """类型码不是 0xF0 就不是 DT —— CR/CC/DR/DC 都不能当 DT 解。"""
    with pytest.raises(ValueError, match="不是 COTP DT"):
        iso.parse_cotp_dt(bytes.fromhex("11e00000000100"))


# ---- COTP CR / CC ----


def test_cotp_cr_matches_the_snap7_client_byte_layout():
    """CR 黄金字节：变参排布 Calling TSAP → Called TSAP → PDU 长度。

    照 snap7 客户端 `snap7/connection.py` 的 `_build_cotp_cr`（第 293-339 行）：
    变参顺序是 Calling(0xC1) → Called(0xC2) → PDU 长度(0xC0)。
    长度字节的值 = 固定头 6 字节 + 变参长度。
    """
    cr = iso.build_cotp_cr(
        dst_ref=0x0000,
        src_ref=0x0001,
        pdu_size=1024,
        calling_tsap=b"\x01\x00",
        called_tsap=b"\x01\x02",
    )
    assert cr == bytes.fromhex("11e00000000100" "c1020100" "c2020102" "c0010a")
    assert len(cr) == 18


def test_cotp_cc_matches_the_snap7_server_byte_layout():
    """CC 黄金字节：变参排布 PDU 长度 → Calling TSAP → Called TSAP。

    照 snap7 服务端 `snap7/server/__init__.py` 的 `_build_cotp_cc`
    （第 2922-2947 行）—— 与客户端的 CR 顺序**不同**，本模块两边都对齐参照系。
    """
    cc = iso.build_cotp_cc(
        dst_ref=0x0001,
        src_ref=0x0002,
        pdu_size=1024,
        calling_tsap=b"\x01\x00",
        called_tsap=b"\x01\x02",
    )
    assert cc == bytes.fromhex("11d00001000200" "c0010a" "c1020100" "c2020102")
    assert len(cc) == 18


def test_cotp_cr_length_byte_counts_the_fixed_part_and_the_parameters():
    """长度字节 = 固定头 6 + 变参长度；短一个字节，对端就会少读一个变参。"""
    cr = iso.build_cotp_cr(
        dst_ref=0x0000,
        src_ref=0x0001,
        pdu_size=1024,
        calling_tsap=b"\x01\x00",
        called_tsap=b"\x01\x02",
    )
    assert cr[0] == 6 + 11
    assert cr[0] == len(cr) - 1


def test_cotp_references_are_big_endian():
    """dst_ref / src_ref 是 2 字节大端 —— 写成小端，0x0001 会变成 0x0100。"""
    cr = iso.build_cotp_cr(
        dst_ref=0x0102,
        src_ref=0x0304,
        pdu_size=1024,
        calling_tsap=b"\x01\x00",
        called_tsap=b"\x01\x02",
    )
    assert cr[2:4] == b"\x01\x02"
    assert cr[4:6] == b"\x03\x04"


def test_cotp_class_option_byte_is_zero():
    """class_opt 恒为 0（class 0，无扩展格式）。"""
    cr = iso.build_cotp_cr(
        dst_ref=0,
        src_ref=1,
        pdu_size=1024,
        calling_tsap=b"\x01\x00",
        called_tsap=b"\x01\x02",
    )
    assert cr[6] == 0x00


def test_cotp_tsap_length_prefix_counts_the_tsap_bytes():
    """TSAP 变参是「码(1) + 长度(1) + 值」—— 长度必须与实际字节数一致。"""
    cr = iso.build_cotp_cr(
        dst_ref=0,
        src_ref=1,
        pdu_size=1024,
        calling_tsap=b"\x03\x04",
        called_tsap=b"\x01\x02",
    )
    assert cr[7:11] == bytes.fromhex("c1020304")
    assert cr[11:15] == bytes.fromhex("c2020102")


def test_cotp_accepts_a_long_called_tsap():
    """Called TSAP 可以是变长字符串（snap7 的 remote_tsap 支持 bytes）—— 长度前缀跟着变。"""
    called = b"SIMATIC-ROOT-HMI"
    cr = iso.build_cotp_cr(
        dst_ref=0,
        src_ref=1,
        pdu_size=1024,
        calling_tsap=b"\x01\x00",
        called_tsap=called,
    )
    assert cr[11] == 0xC2
    assert cr[12] == len(called)
    assert cr[13:13 + len(called)] == called


def test_cotp_pdu_size_parameter_is_the_iso_8073_exponent():
    """PDU 长度变参的值是**指数**：1024 字节 → 0x0A。

    snap7 的 `tpdu_size` 就是指数（0x0A = 2^10 = 1024），字节级必须一致。
    """
    cr = iso.build_cotp_cr(
        dst_ref=0,
        src_ref=1,
        pdu_size=1024,
        calling_tsap=b"\x01\x00",
        called_tsap=b"\x01\x02",
    )
    assert cr[-3:] == bytes.fromhex("c0010a")


def test_cotp_rejects_the_exponent_form_of_the_pdu_size():
    """`pdu_size` 只收**字节数** —— 指数写法（10 = 2^10）必须报错。

    两种语义混收会静默把错值编成完全不同的 TPDU 长度：指数 10 会被当成
    1024 字节，而本意可能只是「10 字节」。
    """
    with pytest.raises(ValueError, match="PDU 长度"):
        iso.build_cotp_cr(
            dst_ref=0,
            src_ref=1,
            pdu_size=0x0A,
            calling_tsap=b"\x01\x00",
            called_tsap=b"\x01\x02",
        )


def test_cotp_rejects_a_pdu_size_that_is_not_a_power_of_two():
    """480 不是合法的 COTP TPDU 长度（那是 S7 报文层的 PDU 长度）—— 必须报错。"""
    with pytest.raises(ValueError, match="PDU 长度"):
        iso.build_cotp_cr(
            dst_ref=0,
            src_ref=1,
            pdu_size=480,
            calling_tsap=b"\x01\x00",
            called_tsap=b"\x01\x02",
        )


def test_cotp_pdu_size_maps_both_ends_of_the_iso_8073_range():
    """128 → 指数 7、8192 → 指数 13 —— ISO 8073 允许的区间两端都要能编码。

    只测默认值的话，把区间收窄的变异体（8192 → 4096）会存活。
    """
    def exponent_of(pdu_size: int) -> int:
        cr = iso.build_cotp_cr(
            dst_ref=0,
            src_ref=1,
            pdu_size=pdu_size,
            calling_tsap=b"\x01\x00",
            called_tsap=b"\x01\x02",
        )
        return cr[-1]

    assert exponent_of(128) == 7
    assert exponent_of(8192) == 13


def test_cotp_rejects_a_pdu_size_outside_the_iso_8073_range():
    """64 与 16384 都在合法区间之外 —— 必须报错，不许悄悄编码成一个错的指数。"""
    for pdu_size in (64, 16384):
        with pytest.raises(ValueError, match="PDU 长度"):
            iso.build_cotp_cr(
                dst_ref=0,
                src_ref=1,
                pdu_size=pdu_size,
                calling_tsap=b"\x01\x00",
                called_tsap=b"\x01\x02",
            )


def test_cotp_rejects_out_of_range_references():
    """引用字段只有 2 字节 —— 越界必须报 ValueError，不能漏出 struct.error。"""
    with pytest.raises(ValueError, match="目的引用"):
        iso.build_cotp_cr(
            dst_ref=0x10000,
            src_ref=1,
            pdu_size=1024,
            calling_tsap=b"\x01\x00",
            called_tsap=b"\x01\x02",
        )
    with pytest.raises(ValueError, match="源引用"):
        iso.build_cotp_cc(
            dst_ref=0,
            src_ref=0x10000,
            pdu_size=1024,
            calling_tsap=b"\x01\x00",
            called_tsap=b"\x01\x02",
        )


def test_cotp_rejects_an_over_long_tsap():
    """TSAP 长度字段只有 1 字节 —— 256 字节的 TSAP 必须报错。"""
    with pytest.raises(ValueError, match="TSAP 过长"):
        iso.build_cotp_cr(
            dst_ref=0,
            src_ref=1,
            pdu_size=1024,
            calling_tsap=b"\x00" * 256,
            called_tsap=b"\x01\x02",
        )


# ---- 长度字节（LI）的容量边界 ----


def test_cotp_rejects_parameters_that_overflow_the_length_byte():
    """LI 字节只有 1 字节 —— 变参总长上限 249（固定部分 6 + 变参 ≤ 255）。

    单个 TSAP 的 0xFF 上限挡不住这一类：两个 TSAP 各自合法，合起来仍可能
    把 LI 顶出 1 字节。这里必须报 `ValueError`，不能漏出 `struct.error`
    —— 后者不是 `ValueError` 的子类，调用方的 `except ValueError` 接不住。
    """
    with pytest.raises(ValueError, match="变参过长") as excinfo:
        iso.build_cotp_cr(
            dst_ref=0,
            src_ref=1,
            pdu_size=1024,
            calling_tsap=b"\x00" * 243,
            called_tsap=b"",
        )
    assert not isinstance(excinfo.value, struct.error)


def test_cotp_cc_rejects_parameters_that_overflow_the_length_byte():
    """CC 侧同样受限 —— 两个各 122 字节的 TSAP 合起来就顶出 LI。"""
    with pytest.raises(ValueError, match="变参过长") as excinfo:
        iso.build_cotp_cc(
            dst_ref=0,
            src_ref=1,
            pdu_size=1024,
            calling_tsap=b"\x00" * 122,
            called_tsap=b"\x00" * 122,
        )
    assert not isinstance(excinfo.value, struct.error)


def test_cotp_accepts_the_largest_parameter_block_that_fits():
    """边界内合法：两个 TSAP 合计 242 字节 → LI = 255（1 字节的最大值）。

    用 `>=` 判越界的变异体会把这一条误伤，所以要钉住。
    """
    cr = iso.build_cotp_cr(
        dst_ref=0,
        src_ref=1,
        pdu_size=1024,
        calling_tsap=b"\x00" * 242,
        called_tsap=b"",
    )
    assert cr[0] == 0xFF
    assert len(cr) == 256


# ---- 端到端 ----


def test_tpkt_carries_a_cotp_dt_with_an_s7_payload():
    """一帧 = TPKT + COTP DT + S7 报文 —— 三层套起来字节位置不能错。"""
    s7 = bytes.fromhex("320100000001000e0000")
    frame = iso.build_tpkt(iso.build_cotp_dt(s7))
    assert frame == bytes.fromhex("03000011" "02f080" "320100000001000e0000")
    length, payload = iso.parse_tpkt(frame)
    assert length == len(frame)
    eot, data = iso.parse_cotp_dt(payload)
    assert eot is True
    assert data == s7


def test_cotp_dt_fragments_are_reassembled_in_order():
    """分片：每片一个 TPKT 帧，EOT 位只出现在最后一片上。"""
    first = iso.build_cotp_dt(b"\x01\x02", eot=False)
    second = iso.build_cotp_dt(b"\x03", eot=True)
    fragments = []
    for part in (first, second):
        _, payload = iso.parse_tpkt(iso.build_tpkt(part))
        fragments.append(iso.parse_cotp_dt(payload))
    assert [eot for eot, _ in fragments] == [False, True]
    assert b"".join(data for _, data in fragments) == b"\x01\x02\x03"


def test_cotp_pdu_type_constants():
    """PDU 类型码照 ISO 8073 / snap7 的 `ServerISOConnection`。"""
    assert iso.COTP_TYPE_CR == 0xE0
    assert iso.COTP_TYPE_CC == 0xD0
    assert iso.COTP_TYPE_DT == 0xF0
    assert iso.COTP_TYPE_DR == 0x80
    assert iso.COTP_TYPE_DC == 0xC0


def test_cotp_parameter_codes():
    """变参码照 snap7 的 `COTP_PARAM_*`。"""
    assert iso.COTP_PARAM_PDU_SIZE == 0xC0
    assert iso.COTP_PARAM_CALLING_TSAP == 0xC1
    assert iso.COTP_PARAM_CALLED_TSAP == 0xC2
