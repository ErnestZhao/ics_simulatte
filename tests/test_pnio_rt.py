"""PROFINET IO 的 RT 层字节层 —— 黄金字节逐字节钉死。

实测依据见 `icsgen/protocols/pnio/rt.py` 的模块 docstring（F1 / F2 的核实结论）。
"""

import struct

import pytest

from icsgen.protocols.pnio import rt

#: 去掉 IOxS 字节后的 RTCPDU 在整帧里的切片 —— Scapy 的 `PNIORealTimeCyclicPDU`
#: 没有 IOxS 字段（IOxS 属于循环数据区），故与 Scapy 对拍的范围就是这一段
RTCPDU_SLICE = slice(3, None)


def test_an_rt3_frame_is_stable_byte_for_byte():
    """RT 帧的字节必须逐字节钉死 —— 大端，帧 ID 在前。

    布局（tshark 4.4.14 实测）：frameID(2) | IOxS(1) | 循环数据 | CycleCounter(2)
    | DataStatus(1) | TransferStatus(1) —— **RT 头在帧尾**。
    """
    frame = rt.build_rt_frame(frame_id=0x0100, data=b"\x11\x22\x33\x44")
    assert frame == bytes.fromhex(
        "0100"  # frameID(2, 大端)
        "00"  # IOxS(1)
        "11223344"  # 循环数据(4)
        "0000"  # CycleCounter(2, 大端)
        "35"  # DataStatus(1)
        "00"  # TransferStatus(1)
    )
    assert len(frame) == 2 + 9


def test_the_rt_header_sits_after_the_cyclic_data():
    """RT 头在**帧尾** 4 字节 —— 循环数据在它前面（F1 实测结论）。"""
    frame = rt.build_rt_frame(
        frame_id=0x0100, data=b"\x11\x22\x33\x44", cycle_counter=0x0102
    )
    assert frame[-4:] == bytes.fromhex("01023500")
    assert frame[3:-4] == bytes.fromhex("11223344")


def test_the_frame_id_and_the_cycle_counter_are_big_endian():
    """PROFINET 全链路大端 —— 两个 2 字节字段都要按大端读。"""
    frame = rt.build_rt_frame(frame_id=0xABCD, data=b"", cycle_counter=0x1234)
    assert frame[:2] == bytes.fromhex("abcd")
    assert frame[-4:-2] == bytes.fromhex("1234")


def test_the_data_status_default_is_0x35():
    """缺省 DataStatus = 0x35 —— 与 Scapy `PNIORealTimeCyclicPDU` 的缺省一致。"""
    frame = rt.build_rt_frame(frame_id=0x0100, data=b"")
    assert frame[-2] == 0x35
    assert frame[-1] == 0x00


def test_the_ioxs_byte_sits_at_the_head_of_the_cyclic_data():
    """IOxS 属于循环数据区（在最前面），不是 RTCPDU 的头字段（F2 实测结论）。"""
    frame = rt.build_rt_frame(frame_id=0x0100, data=b"\xaa\xbb", ioxs=0x35)
    assert frame[2] == 0x35
    assert frame[3:5] == bytes.fromhex("aabb")


def test_the_ioxs_byte_follows_the_iec_bit_table():
    """IOxS 的位序按 IEC 61158-6-10：bit0=dataState、bit1-2=instance、
    bit3-6=reserved、bit7=extension —— Scapy 的位序是反的，不能拿它对拍。"""
    ioxs = rt.build_ioxs(data_state=1, instance=2, extension=True)
    assert ioxs == 0x85  # bit0=1 | instance=2 → bit2=1 | bit7=1
    assert ioxs & rt.IOXS_DATA_STATE_BIT == 0x01
    assert (ioxs & rt.IOXS_INSTANCE_MASK) >> rt.IOXS_INSTANCE_SHIFT == 2
    assert ioxs & rt.IOXS_EXTENSION_BIT == 0x80


def test_the_frame_id_class_follows_the_profinet_ranges():
    assert rt.frame_id_class(0x0100) == "RT_CLASS_3"
    assert rt.frame_id_class(0x8000) == "RT_CLASS_1"
    assert rt.frame_id_class(0xC000) == "RT_CLASS_UDP"
    assert rt.frame_id_class(0xFF80) == "FRAGMENTATION"


def test_the_frame_id_class_covers_the_named_frame_ids():
    """DCP / 报警 / PTCP 的 FrameID 是散点，必须逐个认。"""
    assert rt.frame_id_class(rt.DCP_IDENTIFY_REQUEST) == "DCP"
    assert rt.frame_id_class(rt.DCP_IDENTIFY_RESPONSE) == "DCP"
    assert rt.frame_id_class(rt.DCP_GET_SET) == "DCP"
    assert rt.frame_id_class(rt.DCP_HELLO_REQUEST) == "DCP"
    assert rt.frame_id_class(rt.ALARM_HIGH) == "ALARM"
    assert rt.frame_id_class(rt.ALARM_LOW) == "ALARM"
    assert rt.frame_id_class(rt.PTCP_ANNOUNCE) == "PTCP"
    assert rt.frame_id_class(rt.PTCP_SYNC) == "PTCP"
    assert rt.frame_id_class(0x0000) == "OTHER"


def test_the_frame_id_class_range_edges_are_exact():
    """区间的开闭要钉死 —— 差一位就把 RT_CLASS_3 的帧说成别的类。"""
    assert rt.frame_id_class(0x00FF) == "OTHER"
    assert rt.frame_id_class(0x0FFF) == "RT_CLASS_3"
    assert rt.frame_id_class(0x1000) == "OTHER"
    assert rt.frame_id_class(0xBFFF) == "RT_CLASS_1"
    assert rt.frame_id_class(0xC000) == "RT_CLASS_UDP"
    assert rt.frame_id_class(0xFBFF) == "RT_CLASS_UDP"
    assert rt.frame_id_class(0xFF8F) == "FRAGMENTATION"
    assert rt.frame_id_class(0xFF90) == "OTHER"


def test_parse_rt_frame_reads_back_every_field():
    """解析结果逐字段对着字节切片核 —— 不做「解出来相等」式的断言。"""
    frame = rt.build_rt_frame(
        frame_id=0x0100,
        data=b"\x11\x22\x33\x44",
        cycle_counter=0x0102,
        data_status=0x35,
        transfer_status=0x00,
        ioxs=0x01,
    )
    parsed = rt.parse_rt_frame(frame)
    assert parsed["frame_id"] == struct.unpack(">H", frame[0:2])[0]
    assert parsed["ioxs"] == frame[2]
    assert parsed["data"] == frame[3:-4]
    assert parsed["cycle_counter"] == struct.unpack(">H", frame[-4:-2])[0]
    assert parsed["data_status"] == frame[-2]
    assert parsed["transfer_status"] == frame[-1]


def test_parse_rt_frame_rejects_a_truncated_frame():
    """最短的 RT 帧是 2 + 1 + 4 = 7 字节 —— 少一个字节都要报错。"""
    with pytest.raises(ValueError):
        rt.parse_rt_frame(bytes.fromhex("010000000000"))
    with pytest.raises(ValueError):
        rt.parse_rt_frame(b"")


def test_build_rt_frame_rejects_out_of_range_values():
    """越界必须报错 —— 静默截断会造出「看着合法」的帧。"""
    with pytest.raises(ValueError):
        rt.build_rt_frame(frame_id=0x10000, data=b"")
    with pytest.raises(ValueError):
        rt.build_rt_frame(frame_id=0x0100, data=b"", cycle_counter=0x10000)
    with pytest.raises(ValueError):
        rt.build_rt_frame(frame_id=0x0100, data=b"", data_status=0x100)
    with pytest.raises(ValueError):
        rt.build_rt_frame(frame_id=0x0100, data=b"", transfer_status=0x100)
    with pytest.raises(ValueError):
        rt.build_rt_frame(frame_id=0x0100, data=b"", ioxs=0x100)


def test_build_rt_frame_rejects_a_non_bytes_payload():
    """数据本体必须是字节串 —— 类型错抛 TypeError（与本仓其它层一致）。"""
    with pytest.raises(TypeError):
        rt.build_rt_frame(frame_id=0x0100, data="1234")


@pytest.mark.parametrize("frame_id", [0x0100, 0x8000])
def test_the_rt_frame_is_byte_identical_to_scapys_cyclic_pdu(frame_id):
    """F1 核实：**去掉 IOxS 字节后的 RTCPDU** 与 Scapy 逐字节一致。

    Scapy 的 `PNIORealTimeCyclicPDU` 没有 IOxS 字段（IOxS 属于循环数据区，
    见 F2），故对拍范围是 `RTCPDU_SLICE`（= 去掉 IOxS 字节后的那段），
    不是整帧 —— IOxS 那 1 字节 Scapy 的位序是反的，对不了。

    RTC3（0x0100）与 RTC1（0x8000）两种 frameID 都要对拍 —— RT 头在帧尾，
    与 frameID 的类别无关。
    """
    pnio = pytest.importorskip("scapy.contrib.pnio")
    frame = rt.build_rt_frame(
        frame_id=frame_id, data=b"\x11\x22\x33\x44", cycle_counter=0x1234
    )
    scapy_pdu = pnio.PNIORealTimeCyclicPDU(
        data=[pnio.PNIORealTimeCyclicDefaultRawData(data=b"\x11\x22\x33\x44")],
        padding=b"",
        cycleCounter=0x1234,
        dataStatus=0x35,
        transferStatus=0,
    )
    assert bytes(scapy_pdu) == frame[RTCPDU_SLICE]


def test_there_is_no_rt_class_2_frame_id():
    """**没有 RT_CLASS_2 这个 FrameID 类别** —— 别再编一个别名出来。

    Scapy 的 `i2s_frameid`（`pnio.py:40-58`）里 0x4000–0x7FFF 无归属（tshark
    把 0x1000–0x7FFF 标成 reserved ID）；`pnio_rpc.py` 里的 `RT_CLASS_2` 是
    **IOCR 的属性码 2**，不是 FrameID —— 与本模块无关。
    """
    assert not hasattr(rt, "RT_CLASS_2")
    assert rt.frame_id_class(0x4000) == "OTHER"
    assert rt.frame_id_class(0x7FFF) == "OTHER"


def test_build_ioxs_rejects_out_of_range_field_values():
    """IOxS 的三个字段各有取值域 —— 越界要报 ValueError。"""
    with pytest.raises(ValueError):
        rt.build_ioxs(data_state=2)
    with pytest.raises(ValueError):
        rt.build_ioxs(instance=4)
    with pytest.raises(ValueError):
        rt.build_ioxs(reserved=16)


def test_build_ioxs_rejects_a_non_boolean_extension():
    """`extension` 是布尔标志 —— 传整数/字符串都不许（否则 2 会被当真值接受）。"""
    with pytest.raises(TypeError):
        rt.build_ioxs(extension=2)
    with pytest.raises(TypeError):
        rt.build_ioxs(extension="yes")
    assert rt.build_ioxs(extension=True) == 0x81  # bit0=1（缺省 good）| bit7=1


def test_the_field_type_checks_reject_non_integers():
    """类型错是 TypeError（不是 ValueError）—— 与本仓其它层一致。"""
    with pytest.raises(TypeError):
        rt.build_ioxs(data_state="1")
    with pytest.raises(TypeError):
        rt.build_ioxs(instance=1.0)
    with pytest.raises(TypeError):
        rt.build_rt_frame(frame_id="0100", data=b"")
    with pytest.raises(TypeError):
        rt.build_rt_frame(frame_id=0x0100, data=b"", cycle_counter=1.0)
    with pytest.raises(TypeError):
        rt.build_rt_frame(frame_id=0x0100, data=b"", data_status="35")


def test_a_bool_is_not_an_acceptable_field_value():
    """`bool` 是 `int` 的子类，但不是合法的协议字段值 —— 拒掉。"""
    with pytest.raises(TypeError):
        rt.build_ioxs(data_state=True)
    with pytest.raises(TypeError):
        rt.build_rt_frame(frame_id=0x0100, data=b"", cycle_counter=True)


def test_parse_rt_frame_accepts_the_seven_byte_minimum():
    """最短的可用 RT 帧是 7 字节（frameID(2) + IOxS(1) + RT 头(4)）—— 恰好可解析。"""
    frame = bytes.fromhex("0100" "01" "1234" "35" "00")
    assert len(frame) == 7
    parsed = rt.parse_rt_frame(frame)
    assert parsed["frame_id"] == 0x0100
    assert parsed["ioxs"] == 0x01
    assert parsed["data"] == b""
    assert parsed["cycle_counter"] == 0x1234
    assert parsed["data_status"] == 0x35
    assert parsed["transfer_status"] == 0x00


def test_the_default_ioxs_byte_means_a_bad_data_state():
    """缺省 `ioxs=0` → bit0=0 → DataState=**bad**（IEC 位表）。

    要发 good 的数据，必须显式 `build_ioxs(data_state=1)` —— 缺省值不是 good。
    """
    frame = rt.build_rt_frame(frame_id=0x0100, data=b"\xaa")
    assert frame[2] == 0x00
    assert frame[2] & rt.IOXS_DATA_STATE_BIT == 0x00  # bit0=0 → bad
    good = rt.build_ioxs(data_state=1)
    assert good == 0x01
    good_frame = rt.build_rt_frame(frame_id=0x0100, data=b"\xaa", ioxs=good)
    assert good_frame[2] & rt.IOXS_DATA_STATE_BIT == 0x01
