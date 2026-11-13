"""PROFINET IO 的 RT 层字节层 —— 黄金字节逐字节钉死。

实测依据见 `icsgen/protocols/pnio/rt.py` 的模块 docstring（F1 / F2 的核实结论）。
"""

import struct

import pytest

from icsgen.protocols.pnio import rt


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


def test_the_rt_frame_is_byte_identical_to_scapys_cyclic_pdu():
    """F1 核实：Scapy 的 `PNIORealTimeCyclicPDU` 与本模块逐字节一致。

    Scapy 的 data 区不含 IOxS 字段（本模块多一个 IOxS 字节），故对拍的是
    「去掉 IOxS 字节后的 RTCPDU」。
    """
    pnio = pytest.importorskip("scapy.contrib.pnio")
    frame = rt.build_rt_frame(
        frame_id=0x0100, data=b"\x11\x22\x33\x44", cycle_counter=0x1234
    )
    scapy_pdu = pnio.PNIORealTimeCyclicPDU(
        data=[pnio.PNIORealTimeCyclicDefaultRawData(data=b"\x11\x22\x33\x44")],
        padding=b"",
        cycleCounter=0x1234,
        dataStatus=0x35,
        transferStatus=0,
    )
    assert bytes(scapy_pdu) == frame[3:]
