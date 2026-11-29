"""C37.118 单元测试合集：framing / catalog / adapter / inspect。"""

from __future__ import annotations

from __future__ import annotations
from collections import Counter
import json
import socket
from pathlib import Path
import pytest
import inspect
import struct
from scapy.all import TCP, UDP, rdpcap
from icsgen.protocols.c37118 import framing, layouts
from icsgen.protocols.c37118 import server
from icsgen.live import endpoint as live_endpoint
from icsgen.live.endpoints import c37118 as c37118_endpoint
from icsgen.live.topology import Topology
from icsgen.transport.spec import TransportSpec
from icsgen.codec.mutation import load_whitelist
from icsgen.protocols.c37118.adapter import CATALOG_PATH, FLAG_PARAMS, FRAME_KNOBS, _param_tables, load_c37118_adapter, DATA_EXCEPTION_STATUS, DATA_EXCEPTION_SYNC, RESERVED_COMMAND_CODE, C37118Adapter
from icsgen.protocols.registry import get_catalog, get_adapter
from typing import Any
from icsgen.protocols.base import BuildContext, ProtocolFrame, FrameField, FrameView
from icsgen.protocols.c37118.layouts import build_data_flags, CFGDATFW_ANALOG_FLOAT, CFGDATFW_FREQ_FLOAT, CFGDATFW_NOTATION, CFGDATFW_PHASOR_FLOAT, LAYOUTS, get_layout, parse_data_flags
from icsgen.spec.model import Operation, Variant
from icsgen.codec.fields import Layout
from icsgen.protocols.c37118.inspect import CFGDATFW_BITS, COMMAND_NAMES, CMD_EXTENDED_FRAME, DATA_STATUS_NAMES, FLAG_BOOL_NAMES, FLAG_CODE_NAMES, FLAG_LABELS, FRTYPE_NAMES, FNOM_FALSE, FNOM_TRUE, PMU_TQ_NAMES, T_UNLOCK_NAMES, TIME_QUALITY_NAMES, TRIGGER_REASON_NAMES, VERSION_NAMES, _body_fields, _bool_name, _cfgdatfw_fields, _command_name, _fixed_body_len, _flag_fields, _fnom_fields, _format, _header_fields, _label, _names_text, _named_code, _peek_timebase, _tail_label, _utc, inspect_frame


# ================= 源：tests/test_c37118_framing.py =================

ROOT = Path(__file__).resolve().parents[1]

DATASETS = ROOT / "datasets" / "pcap-samples" / "C37.118"

#: 参与真帧对拍的抓包：官方四份 + `C37118/` 子目录五份
CAPTURE_GLOBS = ("*.pcap", "C37118/*.pcap")

#: 语料里以 0xAA 开头、且 :func:`parse_frame` 能读下去的帧数下限（实测 14 087）
MIN_CORPUS_FRAMES = 14000

#: 语料里 CRC 判坏的帧数（实测 947，全部是「一个 TCP 段拼两帧」那种）
MULTI_FRAME_SEGMENT_FRAMES = 947

def _pcaps() -> list[Path]:
    hits = sorted({p for pattern in CAPTURE_GLOBS for p in DATASETS.glob(pattern)})
    assert len(hits) == 9, f"C37.118 语料应有 9 份，实得 {len(hits)}"
    return hits

def _payloads() -> list[bytes]:
    """九份语料里所有以 0xAA 起的 L4 载荷（一帧一段的假设由调用方检验）。"""
    found: list[bytes] = []
    for pcap in _pcaps():
        for packet in rdpcap(str(pcap)):
            for layer in (packet.getlayer(UDP), packet.getlayer(TCP)):
                if layer is None:
                    continue
                data = bytes(layer.payload)
                if data[:1] == bytes([framing.SYNC]):
                    found.append(data)
                    break
    return found

def _parsable(payloads: list[bytes] | None = None) -> list[dict]:
    """能被 :func:`parse_frame` 读下去的帧，附带原始字节。"""
    rows = []
    for data in payloads if payloads is not None else _payloads():
        try:
            parsed = framing.parse_frame(data)
        except ValueError:
            continue
        parsed["_raw"] = data
        rows.append(parsed)
    return rows

def test_crc_constants_are_ccitt_false():
    """多项式 / 初值钉死：换成反射或换初值，下面那条标准检查值立刻红。"""
    assert framing.CRC_POLY == 0x1021
    assert framing.CRC_INIT == 0xFFFF

def test_crc16_matches_the_ccitt_false_check_value():
    """``crc16(b"123456789") == 0x29B1`` 是 CRC-16/CCITT-FALSE 的公开检查值。

    这一条比任何单帧都硬：它同时钉住多项式、初值、不反射、无输出取反。
    """
    assert framing.crc16(b"123456789") == 0x29B1

def test_crc16_of_empty_input_is_the_init_value():
    assert framing.crc16(b"") == framing.CRC_INIT

@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"\x00", 0xE1F0),
        (b"A", 0xB915),
        (b"\xaa\x01\x00\x12", 0x035E),
    ],
)
def test_crc16_vectors(data: bytes, expected: int):
    assert framing.crc16(data) == expected

def test_every_corpus_frame_passes_crc_over_the_declared_range():
    """语料逐帧：``crc16(前 frsize-2 字节)`` == **声明帧长末尾**那两字节。

    ⚠️ 这里不能用 `checksum`（物理段尾）：真机 TCP 一段两帧时它落在下一帧里。
    实测 947 帧属于这一类，其余 13 140 帧两种取法重合。
    """
    rows = _parsable()
    assert len(rows) >= MIN_CORPUS_FRAMES
    bad = [
        (row["frsize"], row["frame_length"], hex(row["checksum_by_declared"]), hex(row["crc_expected"]))
        for row in rows
        if row["checksum_by_declared"] != row["crc_expected"]
    ]
    assert bad == [], f"语料里有帧按声明范围算 CRC 仍不符：{bad[:5]}"

def test_the_only_crc_failures_in_the_corpus_are_multi_frame_segments():
    """「CRC 判坏」与「一段多帧」在语料里是同一批帧，一条不多一条不少。

    这条钉的是 :func:`parse_frame` 的口径边界：`checksum` 取物理段尾，只在
    一帧一段时等于帧自己的 CRC。真机拼帧的段（947 帧）会被判坏，而
    `trailing > 0` 早就把它们标出来了 —— 判坏的不是帧，是取法。
    """
    rows = _parsable()
    physical_bad = {id(row) for row in rows if row["checksum"] != row["crc_expected"]}
    trailing = {id(row) for row in rows if row["trailing"] != 0}
    assert physical_bad == trailing
    assert len(physical_bad) == MULTI_FRAME_SEGMENT_FRAMES

def test_multi_frame_segments_are_two_or_three_frames_per_segment():
    """拼帧段的形状：声明 48 / 段长 96 或 144，声明 456 / 段长 1460 或 912。

    只断言「段长是声明的整数倍余下一帧」这一族形态，钉住 :data:`trailing`
    的真实分布（实测来自 `2PMUsInSync_TCP` 与 `4in1PMU_TCP`）。
    """
    pairs = Counter((row["frsize"], row["frame_length"]) for row in _parsable() if row["trailing"])
    assert set(pairs) == {(48, 96), (48, 144), (456, 1460), (456, 912)}
    assert pairs[(48, 96)] == 609
    assert pairs[(456, 1460)] == 334

def test_build_frame_lays_out_the_public_header():
    frame = framing.build_frame(
        framing.FT_DATA,
        b"\x00\x00",
        idcode=0x1234,
        soc=0x11223344,
        timeqal=0x21,
        fracsec=0x07A120,
    )
    assert frame[0] == framing.SYNC
    assert frame[1] == (framing.FT_DATA << 4) | framing.DEFAULT_VERSION
    assert frame[2:4] == b"\x00\x12"  # 14 头 + 2 体 + 2 CRC
    assert frame[4:6] == b"\x12\x34"  # idcode 大端
    assert frame[6:10] == b"\x11\x22\x33\x44"  # SOC 大端
    assert frame[10] == 0x21  # TIMEQAL
    assert frame[11:14] == b"\x07\xa1\x20"  # fracsec 3 字节大端
    assert frame[14:16] == b"\x00\x00"  # 体
    assert frame[-2:] == framing.crc16(frame[:-2]).to_bytes(2, "big")

def test_frsize_counts_the_whole_frame_including_crc():
    """`frsize` = 整帧字节数（含 CRC）。实测语料每一帧都满足、tshark 念的也是它。"""
    for body_len in (2, 10, 34, 378):
        frame = framing.build_frame(framing.FT_CONFIG_2, bytes(body_len))
        assert int.from_bytes(frame[2:4], "big") == len(frame)
        assert framing.parse_frame(frame)["frsize"] == len(frame)

def test_frame_type_goes_into_the_high_nibble_and_version_into_the_low_one():
    for frtype in range(16):
        frame = framing.build_frame(frtype, b"\x00\x00", version=framing.VERSION_2011)
        parsed = framing.parse_frame(frame)
        assert parsed["frtype"] == frtype
        assert parsed["version"] == framing.VERSION_2011
        assert frame[1] == (frtype << 4) | framing.VERSION_2011

def test_defaults_come_from_the_corpus_not_from_the_spec_text():
    """四个缺省值各自都有实测来由，改动必须连带改注释（见 framing.py 的注释块）。"""
    assert framing.DEFAULT_IDCODE == 241  # 1PMU_TCP 那份语料全用它
    assert framing.DEFAULT_TIMEQAL == 0x00  # 官方四份逐帧 0x00；闰秒位全语料从未置位
    assert framing.DEFAULT_VERSION == framing.VERSION_2005 == 1  # 实测 1 与 2 读数全同
    assert framing.DEFAULT_TIMEBASE == 0xFFFFFF  # 规范里的「未规定」，只当近似分母

def test_build_frame_refuses_values_that_do_not_fit_their_field():
    """六个入参各自的越界都抛 ValueError，而不是悄悄截断。"""
    with pytest.raises(ValueError, match="帧型"):
        framing.build_frame(16, b"\x00\x00")
    with pytest.raises(ValueError, match="帧型"):
        framing.build_frame(-1, b"\x00\x00")
    with pytest.raises(ValueError, match="版本号"):
        framing.build_frame(framing.FT_DATA, b"\x00\x00", version=16)
    with pytest.raises(ValueError, match="数据流标识"):
        framing.build_frame(framing.FT_DATA, b"\x00\x00", idcode=0x10000)
    with pytest.raises(ValueError, match="SOC"):
        framing.build_frame(framing.FT_DATA, b"\x00\x00", soc=0x1_0000_0000)
    with pytest.raises(ValueError, match="TIMEQAL"):
        framing.build_frame(framing.FT_DATA, b"\x00\x00", timeqal=0x100)
    with pytest.raises(ValueError, match="分数秒"):
        framing.build_frame(framing.FT_DATA, b"\x00\x00", fracsec=0x100_0000)

def test_build_frame_refuses_a_frame_too_long_for_frsize():
    """体大到 frsize 装不下时报错，不产出「声明值回绕」的畸形帧。"""
    huge = bytes(0xFFFF - framing.BODY_OFFSET - framing.CRC_LEN + 1)
    with pytest.raises(ValueError, match="frsize"):
        framing.build_frame(framing.FT_DATA, huge)

def test_build_frame_is_byte_identical_for_identical_arguments():
    """同一组参数两次产帧必须逐字节相同（数据集可复现的前提）。"""
    kwargs = dict(idcode=60, soc=987654321, timeqal=0x0F, fracsec=123456)
    first = framing.build_frame(framing.FT_DATA, b"\x11\x22", **kwargs)
    assert first == framing.build_frame(framing.FT_DATA, b"\x11\x22", **kwargs)

def test_parse_round_trips_every_header_field():
    frame = framing.build_frame(
        framing.FT_CONFIG_2,
        b"\xde\xad\xbe\xef",
        idcode=0x00F1,
        soc=1217606479,
        timeqal=0x21,
        fracsec=500000,
        version=framing.VERSION_2011,
    )
    parsed = framing.parse_frame(frame)
    assert parsed == {
        "sync": 0xAA32,  # 0xAA | (CONFIG-2 << 4) | 版本 2
        "frtype": framing.FT_CONFIG_2,
        "frtype_deep": True,
        "version": framing.VERSION_2011,
        "frsize": 20,
        "frame_length": 20,
        "trailing": 0,
        "idcode": 0x00F1,
        "soc": 1217606479,
        "timeqal": 0x21,
        "lsdir": 0,
        "lsocc": 1,
        "lspend": 0,
        "timequalindic": 1,
        "fracsec": 500000,
        "body": b"\xde\xad\xbe\xef",
        "body_length": 4,
        "checksum": int.from_bytes(frame[-2:], "big"),
        "checksum_by_declared": int.from_bytes(frame[-2:], "big"),
        "crc_expected": int.from_bytes(frame[-2:], "big"),
    }

def test_parse_rejects_a_short_or_foreign_frame():
    with pytest.raises(ValueError, match="公共头过短"):
        framing.parse_frame(b"\xaa\x01\x00\x12\x00")
    with pytest.raises(ValueError, match="同步字"):
        framing.parse_frame(b"\x00\x01\x00\x12\x00\x00" + bytes(12))

def test_parse_rejects_frsize_larger_than_the_bytes_present():
    """声明大于可读 → tshark 给 Malformed Packet 且不导 checksum，本仓抛错。"""
    frame = framing.build_frame(framing.FT_DATA, b"\x00\x00")
    lying = frame[:2] + (len(frame) + 1).to_bytes(2, "big") + frame[4:]
    with pytest.raises(ValueError, match="frsize 撒谎"):
        framing.parse_frame(lying)

def test_parse_rejects_frsize_below_the_minimum_frame_length():
    """声明 16 的帧外部设备根本看不见 —— 语料里真有 2 帧这样，本仓一律拒收。"""
    frame = framing.build_frame(framing.FT_HEADER, b"\x00\x00")
    short = frame[:2] + b"\x00\x10" + frame[4:]
    with pytest.raises(ValueError, match=f"不足 {framing.MIN_FRAME_LEN} 字节"):
        framing.parse_frame(short)
    assert framing.MIN_FRAME_LEN == 18

def test_corpus_holds_frames_the_parser_refuses_and_says_why():
    """语料 14 092 个 0xAA 载荷里有 5 个读不下去：3 个被 TCP 分段截断、2 个声明 16。

    不是解析器的缺陷，是那两种字节流里**没有完整的帧**（tshark 靠 TCP
    reassembly 才读得出来，本仓的接口是单段）。钉住数字，防止以后有人
    为了让统计好看去放宽校验。
    """
    payloads = _payloads()
    assert len(payloads) == 14092
    refused = []
    for data in payloads:
        try:
            framing.parse_frame(data)
        except ValueError as exc:
            refused.append(str(exc))
    assert len(refused) == 5
    assert sum("2324" in message for message in refused) == 3  # 4in1PMU 的分段 CONFIG
    assert sum("不足 18 字节" in message for message in refused) == 2

def test_lying_frsize_keeps_the_body_short_and_reports_the_trailing_bytes():
    """声明小于实际：`body_length` 按声明算、`trailing` 给出多出来的字节数。

    ✅ 与 tshark 同口径：它在这种帧上照旧逐字段解，只是 CRC 判坏
    （`Bad checksum [should be 0x….]`，should-be 按声明范围数）。
    """
    frame = framing.build_frame(framing.FT_DATA, bytes(34))
    declared = 18
    lying = frame[:2] + declared.to_bytes(2, "big") + frame[4:]
    parsed = framing.parse_frame(lying)
    assert parsed["frsize"] == declared
    assert parsed["trailing"] == len(frame) - declared
    assert parsed["body_length"] == declared - framing.BODY_OFFSET - framing.CRC_LEN
    assert parsed["body"] == frame[framing.BODY_OFFSET : declared - framing.CRC_LEN]
    assert len(parsed["body"]) == parsed["body_length"]
    # 存储值取物理段尾、期望值按声明数 —— 两把尺子各管一头
    assert parsed["checksum"] == int.from_bytes(frame[-2:], "big")
    assert parsed["crc_expected"] == framing.crc16(lying[: declared - framing.CRC_LEN])
    assert parsed["checksum_by_declared"] == int.from_bytes(lying[declared - 2 : declared], "big")
    assert parsed["checksum"] != parsed["crc_expected"]

def test_declared_checksum_position_equals_physical_end_when_one_frame_per_segment():
    """本仓自己产的帧恒一帧一段，两种取法必须相等（否则上面那条口径就白钉了）。"""
    for frtype in framing.DEEP_TYPES:
        frame = framing.build_frame(frtype, bytes(6), idcode=1, fracsec=1)
        parsed = framing.parse_frame(frame)
        assert parsed["trailing"] == 0
        assert parsed["checksum"] == parsed["checksum_by_declared"] == parsed["crc_expected"]

def test_deep_types_is_exactly_the_five_dissectable_frame_types():
    """实测：0..4 逐字段导出，5（CONFIG-3）只导 15 个字段、6/7/0xF 直接给
    `invalid packet type`。名字表来自 `tshark -G values`，值表来自逐帧喂包。
    """
    assert framing.DEEP_TYPES == frozenset({0, 1, 2, 3, 4})
    assert framing.FT_CONFIG_3 not in framing.DEEP_TYPES
    assert framing.FT_RESERVED_6 not in framing.DEEP_TYPES
    assert framing.FT_USER_8 not in framing.DEEP_TYPES
    assert framing.FT_USER_15 not in framing.DEEP_TYPES

def test_frtype_deep_flag_tracks_the_set():
    for frtype in range(16):
        parsed = framing.parse_frame(framing.build_frame(frtype, b"\x00\x00"))
        assert parsed["frtype_deep"] is (frtype in framing.DEEP_TYPES), frtype

def test_frame_type_name_constants_are_the_dissectable_ones():
    assert (framing.FT_DATA, framing.FT_HEADER, framing.FT_CONFIG_1) == (0, 1, 2)
    assert (framing.FT_CONFIG_2, framing.FT_COMMAND) == (3, 4)

def test_corpus_frame_types_stay_inside_the_deep_set():
    """九份语料只用 DATA / CONFIG-2 / Command 三种帧型，一个都不在 DEEP 之外。"""
    kinds = Counter(row["frtype"] for row in _parsable())
    assert set(kinds) <= set(framing.DEEP_TYPES)
    assert kinds[framing.FT_DATA] > kinds[framing.FT_COMMAND] > kinds[framing.FT_CONFIG_2]

def test_time_quality_masks_come_from_tsharks_field_ids():
    """bit7 不解（tshark 没有对应字段），bit6 方向、bit5 已发生、bit4 待定、bits3-0 质量码。"""
    assert framing.TQ_LS_DIR_MASK == 0x40
    assert framing.TQ_LS_OCC_MASK == 0x20
    assert framing.TQ_LS_PEND_MASK == 0x10
    assert framing.TQ_CODE_MASK == 0x0F
    assert framing.TQ_NORMAL == 0x00
    assert framing.TQ_CLOCK_FAILURE == 0x0F

def test_build_time_quality_places_each_bit_group():
    assert framing.build_time_quality() == 0x00
    assert framing.build_time_quality(leap_second_direction=1) == 0x40
    assert framing.build_time_quality(leap_second_occurred=1) == 0x20
    assert framing.build_time_quality(leap_second_pending=1) == 0x10
    assert framing.build_time_quality(time_quality_code=0xB) == 0x0B
    assert (
        framing.build_time_quality(
            leap_second_direction=1,
            leap_second_occurred=1,
            leap_second_pending=1,
            time_quality_code=0xF,
        )
        == 0x7F
    )

def test_build_time_quality_truncates_instead_of_raising():
    """位参数各自 & 掩码：越界值退化成最低位，不会写坏别的位（帧头没有校验和之外的保护）。"""
    assert framing.build_time_quality(leap_second_direction=2) == 0x00
    assert framing.build_time_quality(leap_second_occurred=3) == 0x20
    assert framing.build_time_quality(time_quality_code=0x1FF) == 0x0F

@pytest.mark.parametrize("byte", range(256))
def test_parse_and_build_time_quality_are_inverse_on_every_byte(byte: int):
    """0..0xFF 每个字节走一遍拆/拼，与 tshark 的位口径完全互逆。"""
    parts = framing.parse_time_quality(byte)
    assert framing.build_time_quality(
        leap_second_direction=parts["lsdir"],
        leap_second_occurred=parts["lsocc"],
        leap_second_pending=parts["lspend"],
        time_quality_code=parts["timequalindic"],
    ) == byte & 0x7F
    assert parts["timequalindic"] == byte & framing.TQ_CODE_MASK

def test_parse_frame_exposes_the_bit_fields_next_to_the_raw_byte():
    parsed = framing.parse_frame(framing.build_frame(framing.FT_DATA, b"\x00\x00", timeqal=0x7F))
    assert parsed["timeqal"] == 0x7F
    assert (parsed["lsdir"], parsed["lsocc"], parsed["lspend"], parsed["timequalindic"]) == (1, 1, 1, 0xF)

def test_corpus_timeqal_is_only_ever_two_values():
    """✅ 实测：语料 14 087 帧的 TIMEQAL 只有 0x00 与 0x0F，四个闰秒位从未置位。

    这条是 `DEFAULT_TIMEQAL = 0x00` 的依据，也是 catalog 里「本仓曾钉过
    0x20、那是说法不实」的凭证。
    """
    values = Counter(row["timeqal"] for row in _parsable())
    assert set(values) == {0x00, 0x0F}
    assert sum(values.values()) >= MIN_CORPUS_FRAMES
    for row in _parsable():
        assert row["lsdir"] == row["lsocc"] == row["lspend"] == 0

def test_corpus_idcodes_are_the_three_pmu_numbers():
    """✅ 实测三档：241（1PMU_TCP）、60（1PMU_UDP / 4in1PMU_TCP）、1（子目录五份）。

    缺省取 241 与 `soc` 缺省同属一份语料 —— 两个缺省不该来自两台设备。
    """
    assert set(Counter(row["idcode"] for row in _parsable())) == {241, 60, 1}

def test_corpus_fracsec_stays_inside_three_bytes():
    for row in _parsable():
        assert 0 <= row["fracsec"] <= 0xFFFFFF
        assert 0 <= row["soc"] <= 0xFFFFFFFF

def test_fracsec_ms_uses_the_config_timebase():
    """`fracsec_ms = fracsec × 1000 / timebase`（实测 tshark 在 CONFIG-2 上念 500 毫秒）。"""
    assert framing.fracsec_ms(500000, 1000000) == 500.0
    assert framing.fracsec_ms(0, 1000000) == 0.0
    assert framing.fracsec_ms(1000000, 1000000) == 1000.0
    assert framing.fracsec_ms(0xFFFFFF, 0xFFFFFF) == 1000.0

def test_fracsec_ms_with_the_default_denominator_is_only_an_approximation():
    """DATA 帧里没有 TIMEBASE，借不到就按 0xFFFFFF 折 —— 预览页会明说这个分母。"""
    assert framing.fracsec_ms(500000) == pytest.approx(500000 * 1000 / 0xFFFFFF)
    assert framing.fracsec_ms(500000) != 500.0

@pytest.mark.parametrize("timebase", [0, -1])
def test_fracsec_ms_defends_against_a_zero_denominator(timebase: int):
    assert framing.fracsec_ms(500000, timebase) == 0.0

def test_build_time_label_is_eight_bytes_and_layout_locked():
    label = framing.build_time_label(0x11223344, 0x21, 0x07A120)
    assert label == b"\x11\x22\x33\x44\x21\x07\xa1\x20"
    assert len(label) == framing.TIME_LEN == 8

def test_offsets_add_up_to_the_frame_layout():
    assert framing.HEADER_LEN == 6
    assert framing.TIME_LEN == 8
    assert framing.BODY_OFFSET == framing.HEADER_LEN + framing.TIME_LEN == 14
    assert framing.CRC_LEN == 2
    assert framing.LENGTH_OFFSET == 2
    assert framing.IDCODE_OFFSET == 4
    assert framing.TIMEQAL_OFFSET == 10


# ================= 源：tests/test_c37118_catalog.py =================

PREFIX = "c37118."

#: 四个发布帧操作（帧型号就是 func_code）
PUBLISH_OPS = (
    "data_frame",
    "header_frame",
    "config_frame_1",
    "config_frame_2",
)

#: 七个命令操作（体里那 16 位命令字才是 func_code）
COMMAND_OPS = (
    "data_transmission_off",
    "data_transmission_on",
    "get_header_frame",
    "get_config_frame_1",
    "get_config_frame_2",
    "get_config_frame_3",
    "extended_frame",
)

#: 命令字 -> 操作短名（tshark 值表 `Command: … (0x000N)`，逐字实测）
COMMAND_CODES = {
    "data_transmission_off": 1,
    "data_transmission_on": 2,
    "get_header_frame": 3,
    "get_config_frame_1": 4,
    "get_config_frame_2": 5,
    "get_config_frame_3": 6,
    "extended_frame": 8,
}

#: 五个帧级旋钮（公共头 + 时间标签），所有操作共用同一份区间与缺省
FRAME_LEVEL = {
    "idcode": (0, 65535, 241),
    "soc": (0, 4294967295, 1217606479),
    "fracsec": (0, 16777215, 500000),
    "timeqal": (0, 255, 0),
    "version": (1, 2, 1),
}

@pytest.fixture(scope="module")
def catalog():
    return get_catalog("c37118")

@pytest.fixture(scope="module")
def adapter():
    return load_c37118_adapter()

def _entry(catalog, short):
    return catalog.operations[PREFIX + short]

def _spec(entry, name):
    return entry.params[name]

def test_protocol_name_and_transports(catalog):
    assert catalog.protocol == "c37118"
    # 帧字节在两种载体上完全同构，区别只是端口（tshark 认 TCP 4712 / UDP 4713）
    assert catalog.transports == ("tcp", "udp")

def test_eleven_operations_with_prefixed_names(catalog):
    assert len(catalog.operations) == 11
    assert set(catalog.operations) == {PREFIX + s for s in PUBLISH_OPS + COMMAND_OPS}

def test_every_summary_names_its_frame_type_or_command(catalog):
    """summary 是 Web 列表页唯一能看见的一行字，必须说清「哪种帧 / 哪条命令」。"""
    for short in PUBLISH_OPS:
        assert _entry(catalog, short).summary.startswith(
            ("DATA 帧", "HEADER 帧", "CONFIG-1 帧", "CONFIG-2 帧")
        ), short
    for short in COMMAND_OPS:
        assert _entry(catalog, short).summary.startswith(f"命令 0x{COMMAND_CODES[short]:04d}"), short

def test_layout_names_are_the_five_declared_shapes(catalog):
    assert {_entry(catalog, s).layout for s in PUBLISH_OPS} == {
        "data",
        "header",
        "config_1",
        "config_2",
    }
    assert all(_entry(catalog, s).layout == "command" for s in COMMAND_OPS)
    assert set(layouts.LAYOUTS) == {"data", "header", "config_1", "config_2", "command"}

@pytest.mark.parametrize(
    ("short", "frtype"),
    [
        ("data_frame", framing.FT_DATA),
        ("header_frame", framing.FT_HEADER),
        ("config_frame_1", framing.FT_CONFIG_1),
        ("config_frame_2", framing.FT_CONFIG_2),
    ],
)
def test_publish_operations_put_the_frame_type_in_func_code(catalog, short, frtype):
    """发布帧的 func_code 就是 `sync` 第二字节的高四位，宽度 1。"""
    entry = _entry(catalog, short)
    assert entry.func_code == frtype
    assert entry.code_width == 1

@pytest.mark.parametrize(("short", "code"), sorted(COMMAND_CODES.items(), key=lambda kv: kv[1]))
def test_command_operations_put_the_command_word_in_func_code(catalog, short, code):
    """命令操作的 func_code 是体里那 16 位命令字，宽度 2、帧型恒 4。

    ⚠️ 0x0007 不在表里 —— 它是保留码，是 illegal_fc 变体的落点而不是某个命令。
    """
    entry = _entry(catalog, short)
    assert entry.func_code == code
    assert entry.code_width == 2
    assert entry.layout == "command"

def test_no_command_operation_uses_the_reserved_code(catalog):
    reserved = framing.FT_DATA  # 仅作对照：保留码是 0x0007，不属于任何操作
    assert reserved != 7
    assert 7 not in {_entry(catalog, s).func_code for s in COMMAND_OPS}

def test_commands_are_tcp_only(catalog):
    """七条命令只走 TCP 4712 —— 实际部署里控制面要可靠投递，UDP 上没有命令帧。

    ⚠️ 内核 catalog 把 `transports` 原样存成 YAML 的列表（✅ 实测
    `['tcp']` 而不是 `("tcp",)`），所以这里比 `list`；帧型操作不给限制，
    取值是 `None`（「两种载体都能跑」而不是「没有载体」）。
    """
    for short in COMMAND_OPS:
        assert _entry(catalog, short).transports == ["tcp"], short
    for short in PUBLISH_OPS:
        assert _entry(catalog, short).transports is None, short

def test_variant_sets_by_family(catalog):
    # `variants` 同样是列表（与 `transports` 一个口径），这里按声明顺序逐字比
    assert _entry(catalog, "data_frame").variants == ["normal", "boundary", "exception"]
    for short in ("header_frame", "config_frame_1", "config_frame_2"):
        assert _entry(catalog, short).variants == ["normal", "boundary"], short
    for short in COMMAND_OPS:
        assert _entry(catalog, short).variants == ["normal", "illegal_fc"], short

def test_twenty_three_variant_entries_and_thirty_two_coverage_rows(catalog):
    assert sum(len(e.variants) for e in catalog.operations.values()) == 23
    assert catalog.coverage_count() == 32

def test_commands_get_no_boundary_variant(catalog):
    """命令帧除了 `extended_bytes`（形状参数）以外没有可顶的标量。

    给一个「与 normal 逐字节相同」的 boundary 只会让覆盖条目虚高 —— 这条
    是 catalog.yaml 文件头「变体口径」小节的落地。
    """
    for short in COMMAND_OPS:
        assert "boundary" not in _entry(catalog, short).variants, short

@pytest.mark.parametrize("short", PUBLISH_OPS + COMMAND_OPS)
def test_every_operation_declares_the_same_five_frame_knobs(catalog, short):
    entry = _entry(catalog, short)
    assert set(entry.params) >= set(FRAME_LEVEL), short
    for name, (low, high, default) in FRAME_LEVEL.items():
        spec = _spec(entry, name)
        assert (spec["minimum"], spec["maximum"], spec["default"]) == (low, high, default), (short, name)

def test_frame_knobs_match_the_adapters_header_list(adapter):
    """`FRAME_KNOBS` 就是 catalog 里那五个旋钮，不多不少。"""
    assert set(FRAME_KNOBS) == set(FRAME_LEVEL)
    entry = _entry(adapter.catalog, "data_frame")
    for name, (_low, _high, default) in FRAME_LEVEL.items():
        assert _spec(entry, name)["default"] == default
    # 帧头旋钮的值直接进 `build_frame` 的同名形参（否则适配器得写六个分支）
    signature = inspect.signature(framing.build_frame).parameters
    assert set(FRAME_KNOBS) <= set(signature)

def test_frame_defaults_agree_with_framing_constants():
    """目录里的缺省与 `framing` 的常量必须同值，否则预览与字节会说法不一。"""
    assert FRAME_LEVEL["idcode"][2] == framing.DEFAULT_IDCODE
    assert FRAME_LEVEL["timeqal"][2] == framing.DEFAULT_TIMEQAL
    assert FRAME_LEVEL["version"][2] == framing.DEFAULT_VERSION

def test_timeqal_default_is_locked_to_the_corpus_not_to_the_leap_second_bit():
    """✅ 实测：14 087 帧语料里 TIMEQAL 只有 0x00 / 0x0F，闰秒位从未置位。

    本仓曾把缺省钉成 0x20（闰秒已发生），那是无出处断言；这一条防止它漂回去。
    """
    assert FRAME_LEVEL["timeqal"][2] == 0x00
    assert framing.build_time_quality() == 0x00

def test_shape_params_are_the_five_declared_names():
    assert layouts.SHAPE_PARAMS == frozenset(
        {"cfgdatfw", "num_phasors", "num_analog", "num_digital", "extended_bytes"}
    )

@pytest.mark.parametrize(
    ("short", "content_param"),
    [
        ("data_frame", "phasor_real"),
        # CONFIG 自描述那份帧里没有测量值，它能顶的内容值是转换因子
        ("config_frame_1", "conversion_factor"),
        ("config_frame_2", "conversion_factor"),
    ],
)
def test_shape_params_carry_bounds_but_stay_out_of_the_boundary(catalog, short, content_param):
    """三个计数与格式位有区间（能被用户显式改），但 boundary 不顶它们。"""
    entry = _entry(catalog, short)
    # `_param_tables` 是 adapter 模块级函数（不是适配器方法）：它是 layouts 与
    # boundary 编排共用的那张表，挂在这层才能被两边同时 import
    defaults, maxima = _param_tables(entry)
    assert set(maxima) & set(layouts.SHAPE_PARAMS) == set()
    # 形状参数仍然在参数表里（只是不进上界），否则用户就没法显式改帧规模
    assert {"cfgdatfw", "num_phasors", "num_analog", "num_digital"} <= set(entry.params)
    assert content_param in maxima  # 内容值照顶
    assert content_param in defaults

def test_command_boundaries_only_top_the_frame_knobs(catalog):
    """命令帧的上界表里只剩五个帧级旋钮 —— `extended_bytes` 是形状参数。

    这正是 catalog 文件头「命令操作不给 boundary」那条口径的字节层依据：
    就算给了，可顶的也只有 idcode / soc / 时标，命令字本身不在参数表里。
    """
    for short in COMMAND_OPS:
        _defaults, maxima = _param_tables(_entry(catalog, short))
        assert set(maxima) == set(FRAME_LEVEL), short

def test_counter_bounds_are_display_size_not_protocol_size(catalog):
    """16 / 8 / 4 是「还能一眼看完」的规模，不是协议上限（规范允许 65535）。"""
    entry = _entry(catalog, "data_frame")
    assert (_spec(entry, "num_phasors")["maximum"], _spec(entry, "num_analog")["maximum"]) == (16, 8)
    assert _spec(entry, "num_digital")["maximum"] == 4
    assert _spec(entry, "num_phasors")["minimum"] == 1
    assert _spec(entry, "num_analog")["minimum"] == _spec(entry, "num_digital")["minimum"] == 0

def test_cfgdatfw_is_four_format_bits(catalog):
    entry = _entry(catalog, "data_frame")
    assert _spec(entry, "cfgdatfw")["maximum"] == 15
    assert _spec(entry, "cfgdatfw")["default"] == layouts.CFGDATFW_PHASOR_FLOAT == 2
    assert (
        layouts.CFGDATFW_NOTATION
        | layouts.CFGDATFW_PHASOR_FLOAT
        | layouts.CFGDATFW_ANALOG_FLOAT
        | layouts.CFGDATFW_FREQ_FLOAT
        == 15
    )

def test_extended_bytes_default_is_zero_except_on_extended_frame(catalog):
    """`extended_bytes` 只有 `extended_frame` 一个操作把它从 0 顶到 4。

    0x0008 是唯一带 CMDWORDN 尾缀的命令（实测帧长 18→22，tshark 念
    `Extended frame data: 00000000`）；别的命令多写四字节只会被归进
    `synphasor.data`，所以目录里那一处覆盖是**有意的例外**。
    """
    for short in COMMAND_OPS:
        spec = _spec(_entry(catalog, short), "extended_bytes")
        expected = 4 if short == "extended_frame" else 0
        assert spec["default"] == expected, short
        assert (spec["minimum"], spec["maximum"]) == (0, 16)

def test_data_number_params_share_the_int16_window(catalog):
    """五个内容值共用 ±32768..32767：16 位格式下是 raw 整数，32 位下转浮点位模式。"""
    entry = _entry(catalog, "data_frame")
    for name in (
        "phasor_real",
        "phasor_imag",
        "analog_value",
        "frequency_deviation",
        "frequency_change_rate",
    ):
        spec = _spec(entry, name)
        assert (spec["minimum"], spec["maximum"]) == (layouts.NUMBER_MIN, layouts.NUMBER_MAX), name
    assert _spec(entry, "digital_word")["maximum"] == 65535

def test_flags_has_nine_bit_params_and_no_whole_word_param(catalog):
    """开九个位参数而不开 `flags`：避免「整字与位」两种说法互相打脸。"""
    entry = _entry(catalog, "data_frame")
    assert "flags" not in entry.params
    assert set(FLAG_PARAMS) <= set(entry.params)
    assert {"status", "sync", "sorting", "trigger", "cfgchange", "data_modified",
            "pmu_tq", "t_unlock", "trigger_reason"} == set(FLAG_PARAMS)

@pytest.mark.parametrize(
    ("name", "high", "default"),
    [
        ("status", 3, 0),
        ("sync", 1, 0),
        ("sorting", 1, 0),
        ("trigger", 1, 0),
        ("cfgchange", 1, 0),
        ("data_modified", 1, 0),
        ("pmu_tq", 7, 0),
        ("t_unlock", 3, 0),
        ("trigger_reason", 15, 0),
    ],
)
def test_flag_param_bounds_are_the_real_bit_widths(catalog, name, high, default):
    """上界即该位的真实值域（`pmu_tq` 三位、`t_unlock` 两位、`status` 两位…）。"""
    spec = _spec(_entry(catalog, "data_frame"), name)
    assert (spec["minimum"], spec["maximum"], spec["default"]) == (0, high, default)

def test_flag_masks_partition_the_word():
    """九个 `(名字, 起始位, 掩码)` 互不重叠、并起来正好是整字。

    ⚠️ 位 7 之外没有空洞：`pmu_tq` 占 8..6（三位）、`t_unlock` 占 5..4，所以
    掩码是 0x01C0 / 0x0030 而不是相邻的整字节 —— 三元组的顺序也是
    「名字 / 偏移 / 掩码」，偏移用来移位、掩码用来取值，两者必须自洽。
    """
    rows = list(layouts.DATA_FLAG_BITS)
    assert len(rows) == 9
    union = 0
    for name, offset, mask in rows:
        assert name in FLAG_PARAMS, name
        assert union & mask == 0, hex(mask)
        union |= mask
        assert mask >> offset == (1 << mask.bit_length() - offset) - 1, (name, hex(mask))
    assert union == 0xFFFF
    assert [r[0] for r in rows] == list(FLAG_PARAMS)
    assert layouts.FLAG_STATUS_MASK == 0xC000
    assert layouts.FLAG_SYNC_MASK == 0x2000

def test_data_status_codes_cover_the_four_named_states():
    assert (
        layouts.DATA_STATUS_GOOD,
        layouts.DATA_STATUS_ERROR,
        layouts.DATA_STATUS_TEST_MODE,
        layouts.DATA_STATUS_PMU_ERROR,
    ) == (0x0, 0x1, 0x2, 0x3)

def test_config_one_and_config_two_share_the_whole_param_table(catalog):
    """✅ 实测两个帧型走同一个解包路径（差一个 `synphasor.fracsec_ms`）→ YAML 锚点。"""
    assert _entry(catalog, "config_frame_1").params == _entry(catalog, "config_frame_2").params

def test_timebase_and_station_name_windows(catalog):
    entry = _entry(catalog, "config_frame_2")
    assert _spec(entry, "timebase")["default"] == 1000000
    assert _spec(entry, "timebase")["maximum"] == 0xFFFFFF
    name = _spec(entry, "station_name")
    assert name["type"] == "string"
    assert name["maxLength"] == layouts.NAME_LEN == 16
    assert name["default"] == "Qoder PMU"

def test_station_name_is_the_only_string_param_in_the_catalog(catalog):
    kinds = {
        spec["type"]
        for entry in catalog.operations.values()
        for spec in entry.params.values()
    }
    assert kinds == {"integer", "string"}

def test_fnom_and_cfgcnt_bounds_have_tshark_evidence(catalog):
    """`fnom` 0..1（✅ 实测 tshark 只读 bit0：0x0003→True、0x0100→False）；
    `cfgcnt` 0..60（规范：1..60 是「多少秒后恢复默认配置」）。
    """
    entry = _entry(catalog, "config_frame_2")
    assert (_spec(entry, "fnom")["minimum"], _spec(entry, "fnom")["maximum"]) == (0, 1)
    assert (_spec(entry, "cfgcnt")["minimum"], _spec(entry, "cfgcnt")["maximum"]) == (0, 60)
    assert _spec(entry, "fom")["minimum"] == 1

def test_conversion_factor_default_is_the_corpus_value(catalog):
    """1220 = 1.22e-3，`1PMU_UDP` 那份语料的三个相量因子逐字就是 0x000004c4。"""
    entry = _entry(catalog, "config_frame_2")
    assert _spec(entry, "conversion_factor")["default"] == 1220 == layouts.DEFAULT_FACTOR
    assert _spec(entry, "conversion_factor")["maximum"] == 0xFFFFFFFF
    assert _spec(entry, "digital_mask")["default"] == 0

@pytest.mark.parametrize("layout_name", sorted(layouts.PARAM_DEFAULTS))
def test_param_defaults_key_set_equals_the_factory_parameters(layout_name):
    """`PARAM_DEFAULTS` 的键必须与工厂形参一一对应，否则缺省会静默丢掉。"""
    factory = layouts._FACTORIES[layout_name]
    accepted = set(inspect.signature(factory).parameters)
    declared = set(layouts.PARAM_DEFAULTS[layout_name])
    assert declared == accepted, (layout_name, accepted ^ declared)

@pytest.mark.parametrize("layout_name", sorted(layouts.PARAM_DEFAULTS))
def test_every_default_produces_a_layout_without_touching_build(layout_name):
    layout = layouts.shape_layout(layout_name)
    assert layout.request
    assert layout.request == layout.response  # 单向流：请求与应答同一张表

def test_param_defaults_use_only_catalog_names():
    """工厂形参的名字必须都是 catalog 里出现过的参数名（否则用户无法显式改）。"""
    catalog = get_catalog("c37118")
    declared = {name for entry in catalog.operations.values() for name in entry.params}
    for layout_name, table in layouts.PARAM_DEFAULTS.items():
        assert set(table) <= declared, (layout_name, set(table) - declared)

def test_catalog_path_points_at_the_file_next_to_the_adapter():
    assert CATALOG_PATH.name == "catalog.yaml"
    assert CATALOG_PATH.is_file()
    assert CATALOG_PATH == ROOT / "icsgen" / "protocols" / "c37118" / "catalog.yaml"

def test_mutation_yaml_declares_the_four_concepts_without_a_python_helper():
    """四个概念全部静态声明 —— 本目录**没有** `mutation.py`（与 dnp3 同）。"""
    directory = CATALOG_PATH.parent
    assert not (directory / "mutation.py").exists()
    whitelist = load_whitelist(directory / "mutation.yaml")
    assert whitelist.protocol == "c37118"
    assert {"length", "code", "address", "crc"} <= set(whitelist.fields)
    assert whitelist.anchors["frame"] == 0

def test_mutation_offsets_match_the_public_header_layout():
    """长度在 2、命令字在 14、idcode 在 4、CRC 在 -2 —— 全部对着 framing 的偏移。"""
    whitelist = load_whitelist(CATALOG_PATH.parent / "mutation.yaml")
    length = whitelist.fields["length"]
    code = whitelist.fields["code"]
    address = whitelist.fields["address"]
    crc = whitelist.fields["crc"]
    assert {"length", "code", "address", "crc"} <= set(whitelist.fields)
    assert (length.offset, length.width, length.endian) == (framing.LENGTH_OFFSET, 2, "big")
    # 下界 18 = MIN_FRAME_LEN：顶到 17 以下 tshark 就完全不导这一帧了
    assert length.min_value == framing.MIN_FRAME_LEN
    assert (code.offset, code.width) == (framing.BODY_OFFSET, 2)
    assert code.min_value == 1
    assert (address.offset, address.width) == (framing.IDCODE_OFFSET, 2)
    assert (crc.offset, crc.width) == (-framing.CRC_LEN, 2)

def test_mutation_guards_keep_data_header_and_config_out_of_the_code_slot():
    """命令字只在帧型 4 上存在：守卫要求 `sync` 第二字节高四位是 4。"""
    whitelist = load_whitelist(CATALOG_PATH.parent / "mutation.yaml")
    data_frame = framing.build_frame(framing.FT_DATA, bytes(34))
    command = framing.build_frame(framing.FT_COMMAND, b"\x00\x05")
    assert whitelist.locate("code", command) is not None
    assert whitelist.locate("code", data_frame) is None
    assert whitelist.locate("length", data_frame) is not None
    assert whitelist.locate("crc", data_frame) is not None


# ================= 源：tests/test_c37118_adapter.py =================

#: 体开始的偏移（公共头 6 + 时间标签 8）
BODY = framing.BODY_OFFSET

#: 缺省时间标签的线上字节：SOC=1217606479 / TIMEQAL=0 / fracsec=500000
DEFAULT_LABEL = bytes.fromhex("4893334f0007a120")

#: ✅ 实测语料 `C37.118_1PMU_UDP.pcap` 那份 CONFIG-2 的体尾三字节对
#: （fnom=1 / cfgcnt=1 / fom=50），与本仓 normal 的体尾逐字节相同
CORPUS_CONFIG_TAIL = bytes.fromhex("000100010032")

#: 七个命令操作的短名 → catalog 的 func_code（就是帧体里那 16 位命令字）
COMMANDS: dict[str, int] = {
    "data_transmission_off": 1,
    "data_transmission_on": 2,
    "get_header_frame": 3,
    "get_config_frame_1": 4,
    "get_config_frame_2": 5,
    "get_config_frame_3": 6,
    "extended_frame": 8,
}

#: (短操作名, 变体, 额外参数, 期望帧字节)。前 23 条是 catalog 里全部
#: op × variant，后 25 条是按参数改形的例子。
_GOLDEN_ROWS: tuple[tuple[str, str, dict[str, Any], str], ...] = (
    # ---- 全部 op × variant ----
    ("data_frame", "normal", {},
     "aa01003200f14893334f0007a12000004120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffffe829"),
    ("data_frame", "boundary", {},
     "aa020032ffffffffffffffffffffffff46fffe0046fffe0046fffe0046ff" +
     "fe0046fffe0046fffe007fff7fff7fffffff3744"),
    ("data_frame", "exception", {},
     "aa01003200f14893334f0007a120e0004120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffffa894"),
    ("header_frame", "normal", {}, "aa11001600f14893334f0007a1200000000100045b73"),
    ("header_frame", "boundary", {}, "aa120016ffffffffffffffffffffffffffffffff7c74"),
    ("config_frame_1", "normal", {},
     "aa21018a00f14893334f0007a120000f42400001516f64657220504d5520" +
     "20202020202000f100020003000100015048302020202020202020202020" +
     "202050483120202020202020202020202020504832202020202020202020" +
     "20202020414e302020202020202020202020202044473020202020202020" +
     "202020202020444731202020202020202020202020204447322020202020" +
     "202020202020202044473320202020202020202020202020444734202020" +
     "202020202020202020204447352020202020202020202020202044473620" +
     "202020202020202020202020444737202020202020202020202020204447" +
     "382020202020202020202020202044473920202020202020202020202020" +
     "444731302020202020202020202020204447313120202020202020202020" +
     "202044473132202020202020202020202020444731332020202020202020" +
     "202020204447313420202020202020202020202044473135202020202020" +
     "202020202020000004c4000004c4000004c4000004c40000000000010001" +
     "00323a3a"),
    ("config_frame_1", "boundary", {},
     "aa22018affffffffffffffffffff00ffffff0001516f64657220504d5520" +
     "202020202020ffff00020003000100015048302020202020202020202020" +
     "202050483120202020202020202020202020504832202020202020202020" +
     "20202020414e302020202020202020202020202044473020202020202020" +
     "202020202020444731202020202020202020202020204447322020202020" +
     "202020202020202044473320202020202020202020202020444734202020" +
     "202020202020202020204447352020202020202020202020202044473620" +
     "202020202020202020202020444737202020202020202020202020204447" +
     "382020202020202020202020202044473920202020202020202020202020" +
     "444731302020202020202020202020204447313120202020202020202020" +
     "202044473132202020202020202020202020444731332020202020202020" +
     "202020204447313420202020202020202020202044473135202020202020" +
     "202020202020ffffffffffffffffffffffffffffffffffffffff0001003c" +
     "ffff1785"),
    ("config_frame_2", "normal", {},
     "aa31018a00f14893334f0007a120000f42400001516f64657220504d5520" +
     "20202020202000f100020003000100015048302020202020202020202020" +
     "202050483120202020202020202020202020504832202020202020202020" +
     "20202020414e302020202020202020202020202044473020202020202020" +
     "202020202020444731202020202020202020202020204447322020202020" +
     "202020202020202044473320202020202020202020202020444734202020" +
     "202020202020202020204447352020202020202020202020202044473620" +
     "202020202020202020202020444737202020202020202020202020204447" +
     "382020202020202020202020202044473920202020202020202020202020" +
     "444731302020202020202020202020204447313120202020202020202020" +
     "202044473132202020202020202020202020444731332020202020202020" +
     "202020204447313420202020202020202020202044473135202020202020" +
     "202020202020000004c4000004c4000004c4000004c40000000000010001" +
     "00327162"),
    ("config_frame_2", "boundary", {},
     "aa32018affffffffffffffffffff00ffffff0001516f64657220504d5520" +
     "202020202020ffff00020003000100015048302020202020202020202020" +
     "202050483120202020202020202020202020504832202020202020202020" +
     "20202020414e302020202020202020202020202044473020202020202020" +
     "202020202020444731202020202020202020202020204447322020202020" +
     "202020202020202044473320202020202020202020202020444734202020" +
     "202020202020202020204447352020202020202020202020202044473620" +
     "202020202020202020202020444737202020202020202020202020204447" +
     "382020202020202020202020202044473920202020202020202020202020" +
     "444731302020202020202020202020204447313120202020202020202020" +
     "202044473132202020202020202020202020444731332020202020202020" +
     "202020204447313420202020202020202020202044473135202020202020" +
     "202020202020ffffffffffffffffffffffffffffffffffffffff0001003c" +
     "ffff5cdd"),
    ("data_transmission_off", "normal", {}, "aa41001200f14893334f0007a1200001ca71"),
    ("data_transmission_off", "illegal_fc", {}, "aa41001200f14893334f0007a1200007aab7"),
    ("data_transmission_on", "normal", {}, "aa41001200f14893334f0007a1200002fa12"),
    ("data_transmission_on", "illegal_fc", {}, "aa41001200f14893334f0007a1200007aab7"),
    ("get_header_frame", "normal", {}, "aa41001200f14893334f0007a1200003ea33"),
    ("get_header_frame", "illegal_fc", {}, "aa41001200f14893334f0007a1200007aab7"),
    ("get_config_frame_1", "normal", {}, "aa41001200f14893334f0007a12000049ad4"),
    ("get_config_frame_1", "illegal_fc", {}, "aa41001200f14893334f0007a1200007aab7"),
    ("get_config_frame_2", "normal", {}, "aa41001200f14893334f0007a12000058af5"),
    ("get_config_frame_2", "illegal_fc", {}, "aa41001200f14893334f0007a1200007aab7"),
    ("get_config_frame_3", "normal", {}, "aa41001200f14893334f0007a1200006ba96"),
    ("get_config_frame_3", "illegal_fc", {}, "aa41001200f14893334f0007a1200007aab7"),
    ("extended_frame", "normal", {}, "aa41001600f14893334f0007a120000800000000dfc3"),
    ("extended_frame", "illegal_fc", {}, "aa41001600f14893334f0007a120000700000000ba3a"),
    # ---- 形状参数改形（同一段测量值，四种格式位四种长度）----
    ("data_frame", "normal",
     {"num_phasors": 1, "num_analog": 0, "num_digital": 0, "cfgdatfw": 0},
     "aa01001a00f14893334f0007a1200000000a0005000a00005478"),
    ("data_frame", "normal", {"cfgdatfw": 1},
     "aa01002600f14893334f0007a1200000000a0005000a0005000a0005000a" +
     "000003e8ffff6be4"),
    ("data_frame", "normal", {"cfgdatfw": 9},
     "aa01002a00f14893334f0007a1200000000a0005000a0005000a00054120" +
     "00000000000003e8ffffbcd6"),
    ("data_frame", "normal", {"cfgdatfw": 15},
     "aa01003800f14893334f0007a12000004120000040a000004120000040a0" +
     "00004120000040a000004120000000000000447a0000ffff95ab"),
    ("config_frame_2", "normal",
     {"num_phasors": 1, "num_analog": 0, "num_digital": 0, "cfgdatfw": 0},
     "aa31004a00f14893334f0007a120000f42400001516f64657220504d5520" +
     "20202020202000f100000001000000005048302020202020202020202020" +
     "2020000004c4000100010032e8ce"),
    # ---- 内容值与 FLAGS 的九个位 ----
    ("data_frame", "normal", {"phasor_real": 10, "phasor_imag": 5},
     "aa01003200f14893334f0007a12000004120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffffe829"),
    ("data_frame", "normal", {"phasor_real": -32768, "phasor_imag": -5},
     "aa01003200f14893334f0007a1200000c7000000c0a00000c7000000c0a0" +
     "0000c7000000c0a00000000a000003e8ffffb389"),
    ("data_frame", "normal",
     {"frequency_deviation": -25, "analog_value": -20000, "digital_word": 3},
     "aa01003200f14893334f0007a12000004120000040a000004120000040a0" +
     "00004120000040a00000ffe70000b1e0000316fb"),
    ("data_frame", "normal", {"status": 1},
     "aa01003200f14893334f0007a12040004120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffffb5ec"),
    ("data_frame", "normal", {"status": 2},
     "aa01003200f14893334f0007a12080004120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffff53a3"),
    ("data_frame", "normal", {"status": 3},
     "aa01003200f14893334f0007a120c0004120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffff0e66"),
    ("data_frame", "normal", {"sync": 1},
     "aa01003200f14893334f0007a12020004120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffff4edb"),
    ("data_frame", "normal", {"sorting": 1},
     "aa01003200f14893334f0007a12010004120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffffbb50"),
    ("data_frame", "normal", {"trigger": 1},
     "aa01003200f14893334f0007a12008004120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffff4985"),
    ("data_frame", "normal", {"cfgchange": 1},
     "aa01003200f14893334f0007a12004004120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffffb8ff"),
    ("data_frame", "normal", {"data_modified": 1},
     "aa01003200f14893334f0007a12002004120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffffc042"),
    ("data_frame", "normal", {"pmu_tq": 5},
     "aa01003200f14893334f0007a12001404120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffff170d"),
    ("data_frame", "normal", {"t_unlock": 2},
     "aa01003200f14893334f0007a12000204120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffff51b9"),
    ("data_frame", "normal", {"trigger_reason": 3},
     "aa01003200f14893334f0007a12000034120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffff6e6c"),
    # ---- 帧级旋钮与其余帧型的参数 ----
    ("data_frame", "normal",
     {"idcode": 60, "soc": 0, "fracsec": 0, "timeqal": 15, "version": 1},
     "aa010032003c000000000f00000000004120000040a000004120000040a0" +
     "00004120000040a00000000a000003e8ffffd568"),
    ("header_frame", "normal", {"status": 3, "frame_size": 60, "command": 5},
     "aa11001600f14893334f0007a1200003003c00052274"),
    ("header_frame", "normal", {"status": 32767, "frame_size": 65535, "command": 65535},
     "aa11001600f14893334f0007a1207fffffffffff6f38"),
    ("data_transmission_on", "normal", {"fracsec": 123456, "soc": 987654321},
     "aa41001200f13ade68b10001e24000025986"),
    ("extended_frame", "normal", {"extended_bytes": 0},
     "aa41001200f14893334f0007a12000085b58"),
    ("extended_frame", "normal", {"extended_bytes": 8},
     "aa41001a00f14893334f0007a12000080000000000000000ab87"),
)

#: 前 23 条 = catalog 的全部 op × variant，其余是按参数改形的补充例
BASE_ROW_COUNT = 23

@pytest.fixture(scope='module')
def adapter_c37118_adapter() -> C37118Adapter:
    return load_c37118_adapter()

def _ctx(transport: str = "udp", **overrides: Any) -> BuildContext:
    kwargs: dict[str, Any] = {
        "transaction_id": 1,
        "unit_id": 241,
        "transport": transport,
        "seed": 1,
    }
    kwargs.update(overrides)
    return BuildContext(**kwargs)

CTX = _ctx()

TCP_CTX = _ctx("tcp")

def _build(adapter_c37118_adapter: C37118Adapter, short: str, variant: str='normal', params: dict[str, Any] | None=None, ctx: BuildContext | None=None) -> ProtocolFrame:
    operation = Operation(op=PREFIX + short, params=dict(params or {}), variant=Variant(variant))
    return adapter_c37118_adapter.build(operation, ctx or CTX)

def _frame(adapter_c37118_adapter: C37118Adapter, short: str, variant: str='normal', params: dict[str, Any] | None=None, ctx: BuildContext | None=None) -> bytes:
    return _build(adapter_c37118_adapter, short, variant, params, ctx).payload

def _payload_of(short: str, variant: str, params: dict[str, Any]) -> bytes:
    """按标签取黄金表里的期望字节（测试内部自查用）。"""
    for row_short, row_variant, row_params, expected in _GOLDEN_ROWS:
        if (row_short, row_variant, row_params) == (short, variant, params):
            return bytes.fromhex(expected)
    raise KeyError((short, variant, params))

def _golden(short: str) -> dict[tuple[str, dict[str, Any]], bytes]:
    """某个操作的全部黄金例，键是 (变体, 参数)。"""
    return {
        (variant, tuple(sorted(params.items()))): bytes.fromhex(expected)
        for row_short, variant, params, expected in _GOLDEN_ROWS
        if row_short == short
    }

def _differences(left: bytes, right: bytes) -> list[tuple[int, int]]:
    """等长两段字节的差异区间（半开区间）。

    适配器层最容易出的错是「改一个参数顺手动了别的字节」，光比长度与
    目标字段发现不了，所以这里把差异区间整个列出来当断言对象。
    """
    assert len(left) == len(right), (len(left), len(right))
    ranges: list[tuple[int, int]] = []
    for index, (a, b) in enumerate(zip(left, right)):
        if a == b:
            continue
        if ranges and ranges[-1][1] == index:
            ranges[-1] = (ranges[-1][0], index + 1)
        else:
            ranges.append((index, index + 1))
    return ranges

def _crc_range(frame: bytes) -> tuple[int, int]:
    return (len(frame) - framing.CRC_LEN, len(frame))

def _only_differs_within(left: bytes, right: bytes, slots: tuple[tuple[int, int], ...]) -> None:
    """两段等长字节的差异必须全部落在 `slots` 里。

    ⚠️ 不能直接比 `_differences(...)` 等于某个固定表： FLAGS 只翻转低位时，
    真正不同的字节只有那一个（`(15, 16)` 而不是 `(14, 16)`），得按「包在
    圈定的区段里」说才能同时容住这种情况。
    """
    for start, end in _differences(left, right):
        assert any(lo <= start and end <= hi for lo, hi in slots), (start, end)

def _declared_length(frame: bytes) -> int:
    """帧里 `frsize` 那两个字节（偏移 2、宽度 2、大端）。"""
    start = framing.LENGTH_OFFSET
    return int.from_bytes(frame[start : start + 2], "big")

@pytest.mark.parametrize(('short', 'variant', 'params', 'expected'), _GOLDEN_ROWS)
def test_golden_bytes(adapter_c37118_adapter, short, variant, params, expected):
    assert _frame(adapter_c37118_adapter, short, variant, params).hex() == expected

def test_the_golden_table_has_forty_eight_unique_rows():
    assert len(_GOLDEN_ROWS) == 48
    labels = [(s, v, tuple(sorted(p.items()))) for s, v, p, _hex in _GOLDEN_ROWS]
    assert len(set(labels)) == len(labels)

def test_the_first_rows_cover_every_operation_and_variant(adapter_c37118_adapter):
    """前 23 条必须正好是 catalog 的 op × variant 全积，一条不多一条不少。"""
    declared = {(short, variant) for entry in adapter_c37118_adapter.catalog.operations.values() for short in (entry.name[len(PREFIX):],) for variant in entry.variants}
    assert declared == {(s, v) for s, v, p, _hex in _GOLDEN_ROWS[:BASE_ROW_COUNT] if not p}

@pytest.mark.parametrize(("short", "variant", "params", "expected"), _GOLDEN_ROWS)
def test_every_golden_frame_is_self_consistent(short, variant, params, expected):
    """每帧都能被自己的解析器读回：frsize 等于长度、CRC 对得上、帧型可深解。"""
    frame = bytes.fromhex(expected)
    parsed = framing.parse_frame(frame)
    assert parsed["frsize"] == len(frame) == parsed["frame_length"]
    assert parsed["trailing"] == 0
    assert parsed["checksum"] == parsed["crc_expected"] == parsed["checksum_by_declared"]
    assert parsed["frtype"] in framing.DEEP_TYPES

def test_every_frame_without_knob_params_shares_the_same_time_label():
    """`soc` / `timeqal` / `fracsec` 的缺省在 48 帧里只有一份取值。

    ✅ 实测 SOC=1217606479 就是 `1PMU_TCP` 那份语料当日的整秒，tshark 念
    「2008-08-01 16:01:19」；钉成常量而不是取当前时间，同一场景两次生成
    才可能逐字节相同。
    """
    labels = {
        bytes.fromhex(frame)[framing.HEADER_LEN : BODY]
        for _short, variant, params, frame in _GOLDEN_ROWS
        if variant == "normal" and not set(params) & set(FRAME_KNOBS)
    }
    assert labels == {DEFAULT_LABEL}

def test_frsize_is_the_payload_length_including_the_crc(adapter_c37118_adapter):
    for short, variant, params, _expected in _GOLDEN_ROWS:
        frame = _frame(adapter_c37118_adapter, short, variant, params)
        assert _declared_length(frame) == len(frame)

@pytest.mark.parametrize(('short', 'frtype'), [('data_frame', framing.FT_DATA), ('header_frame', framing.FT_HEADER), ('config_frame_1', framing.FT_CONFIG_1), ('config_frame_2', framing.FT_CONFIG_2), ('get_config_frame_2', framing.FT_COMMAND)])
def test_the_frame_type_nibble_comes_from_the_layout_not_the_func_code(adapter_c37118_adapter, short, frtype):
    """⚠️ 命令操作的 func_code 是 16 位命令字，帧型恒为 4 —— 两者不是一个数域。"""
    frame = _frame(adapter_c37118_adapter, short)
    assert frame[1] >> 4 == frtype
    assert _build(adapter_c37118_adapter, short).metadata['frtype'] == frtype

def test_boundary_variant_bumps_the_version_to_two(adapter_c37118_adapter):
    """`version` 的上界是 2，于是边界帧的第二字节低四位是 2、正常帧是 1。"""
    for short in ('data_frame', 'header_frame', 'config_frame_1', 'config_frame_2'):
        normal = _frame(adapter_c37118_adapter, short, 'normal')
        boundary = _frame(adapter_c37118_adapter, short, 'boundary')
        assert normal[1] & 15 == framing.VERSION_2005 == 1
        assert boundary[1] & 15 == framing.VERSION_2011 == 2

def test_data_normal_lays_out_the_five_blocks_in_the_measured_order(adapter_c37118_adapter):
    """FLAGS | 相量块 | FREQ | DFREQ | 模拟块 | 数字块（✅ 实测顺序，非规范目录序）。

    缺省格式位 0x0002 = 相量 32 位浮点 + 其余 16 位整数，所以三个相量各占
    8 字节（实部 10.0 = 0x41200000、虚部 5.0 = 0x40a00000），频率偏差与
    模拟量各 2 字节。
    """
    frame = _frame(adapter_c37118_adapter, 'data_frame')
    body = frame[BODY:-framing.CRC_LEN]
    assert body[:2] == b'\x00\x00'
    assert body[2:26] == bytes.fromhex('4120000040a00000') * 3
    assert body[26:28] == b'\x00\n'
    assert body[28:30] == b'\x00\x00'
    assert body[30:32] == b'\x03\xe8'
    assert body[32:34] == b'\xff\xff'
    assert struct.unpack('>f', bytes.fromhex('41200000'))[0] == 10.0
    assert struct.unpack('>f', bytes.fromhex('40a00000'))[0] == 5.0

def test_explicit_content_params_equal_the_catalog_defaults(adapter_c37118_adapter):
    """显式写 `phasor_real: 10, phasor_imag: 5` 与不写逐字节相同（缺省就是它俩）。"""
    assert _payload_of('data_frame', 'normal', {}) == _frame(adapter_c37118_adapter, 'data_frame', 'normal', {'phasor_real': 10, 'phasor_imag': 5})

def test_float_path_packages_the_engineering_number_not_its_raw_word(adapter_c37118_adapter):
    """32 位格式下工程数被 `struct.pack(">f")` 转成位模式：-32768 → 0xC7000000。"""
    frame = _frame(adapter_c37118_adapter, 'data_frame', 'normal', {'phasor_real': -32768, 'phasor_imag': -5})
    assert frame[BODY + 2:BODY + 10] == bytes.fromhex('c7000000c0a00000')
    assert struct.unpack('>f', frame[BODY + 2:BODY + 6])[0] == -32768.0

def test_int16_slot_keeps_the_two_complement_form(adapter_c37118_adapter):
    """16 位格式下同一批工程数直接按有符号 short 上线（-2 → 0xFFFE）。"""
    frame = _frame(adapter_c37118_adapter, 'data_frame', 'normal', {'cfgdatfw': 0, 'num_phasors': 1, 'num_analog': 0, 'num_digital': 0, 'phasor_real': -2, 'phasor_imag': -3})
    assert frame[BODY + 2:BODY + 6] == bytes.fromhex('fffefffd')
    assert frame[BODY + 6:BODY + 8] == b'\x00\n'

def test_negative_content_values_reach_the_frame(adapter_c37118_adapter):
    """三个负值一次给全：FREQ=-25(0xFFE7)、模拟量=-20000(0xB1E0)、数字=3。"""
    frame = _frame(adapter_c37118_adapter, 'data_frame', 'normal', {'frequency_deviation': -25, 'analog_value': -20000, 'digital_word': 3})
    assert frame[BODY + 26:BODY + 34] == bytes.fromhex('ffe70000b1e00003')

@pytest.mark.parametrize(('cfgdatfw', 'length'), [(0, 38), (1, 38), (2, 50), (3, 50), (9, 42), (15, 56)])
def test_cfgdatfw_sets_element_widths(adapter_c37118_adapter, cfgdatfw, length):
    """格式位只改**宽度**：极坐标与直角坐标都是每相量两个数（✅ 实测 bit0 不变宽）。

    缺省形状 3 相量 / 1 模拟量 / 1 数字状态字下：相量 16 位 → 38 字节，
    32 位 → 50 字节；频率与模拟量各自再加 2 字节（32 位时）→ 42 / 56。
    """
    frame = _frame(adapter_c37118_adapter, 'data_frame', 'normal', {'cfgdatfw': cfgdatfw})
    assert len(frame) == length == _declared_length(frame)

def test_polar_and_rectangular_share_identical_bytes(adapter_c37118_adapter):
    """bit0（notation）单独翻转不动一个字节 —— 换的只是 tshark 的显示口径。"""
    for floats, polar in ((0, 1), (2, 3), (8, 9), (10, 11)):
        assert _frame(adapter_c37118_adapter, 'data_frame', 'normal', {'cfgdatfw': floats}) == _frame(adapter_c37118_adapter, 'data_frame', 'normal', {'cfgdatfw': polar})

@pytest.mark.parametrize(('short', 'variant', 'params', 'expected'), [row for row in _GOLDEN_ROWS if row[0] == 'data_frame' and len(row[2]) == 1 and (next(iter(row[2])) in FLAG_PARAMS)])
def test_flag_params_are_one_bit_each_and_only_move_the_flags_word(adapter_c37118_adapter, short, variant, params, expected):
    """九个个位参数各自只改 FLAGS 那两个字节（外加必然跟着变的 CRC）。

    参数名、位表里的起始位、帧里的字三者必须同时对得上 —— 这一条同时钉住
    「不开 `flags` 整字参数」与「位表只有一份」（`layouts.DATA_FLAG_BITS`）。
    """
    (name, value), = params.items()
    offset, _mask = next(((offset, mask) for row_name, offset, mask in layouts.DATA_FLAG_BITS if row_name == name))
    frame = _frame(adapter_c37118_adapter, short, variant, params)
    word = int.from_bytes(frame[BODY:BODY + 2], 'big')
    assert word == value << offset
    assert build_data_flags(**{name: value}) == word
    normal = _payload_of('data_frame', 'normal', {})
    assert frame[BODY:BODY + 2] != normal[BODY:BODY + 2]
    _only_differs_within(frame, normal, ((BODY, BODY + 2), _crc_range(frame)))

def test_data_exception_presses_exactly_the_two_distrust_bits(adapter_c37118_adapter):
    """exception = status 3 + sync 1 → 0xE000，其余位与内容值一律不动。

    ✅ 实测这两位是 C37.118 唯一的「数据不可信」通道：tshark 给
    `Data Error flag set` 与 `PMU not sync flag set`，两者都是 Note/Response
    级（severity 4194304）而不是 Warning。
    """
    normal = _payload_of('data_frame', 'normal', {})
    frame = _frame(adapter_c37118_adapter, 'data_frame', 'exception')
    word = int.from_bytes(frame[BODY:BODY + 2], 'big')
    assert word == 57344
    assert word == build_data_flags(status=DATA_EXCEPTION_STATUS, sync=DATA_EXCEPTION_SYNC)
    _only_differs_within(frame, normal, ((BODY, BODY + 2), _crc_range(frame)))

def test_data_exception_metadata_carries_the_status_as_the_exception_code(adapter_c37118_adapter):
    """metadata 的 `exception_code` 就是 status 的 3（适配器自己传的）。"""
    meta = _build(adapter_c37118_adapter, 'data_frame', 'exception').metadata
    assert meta['flags'] == 57344
    assert meta['is_exception'] is True
    assert meta['exception_code'] == DATA_EXCEPTION_STATUS == 3

def test_data_boundary_tops_every_scalar_but_keeps_the_shape(adapter_c37118_adapter):
    """边界帧：五个旋钮与八个内容值全顶格，三个计数与格式位一律不动。

    ⚠️ 后者是本目录最重要的一条纪律：DATA 的规模由同会话那份 CONFIG 决定，
    顶了形状会让 tshark **整帧不深解且不报任何 expert**。
    """
    frame = _frame(adapter_c37118_adapter, 'data_frame', 'boundary')
    normal = _payload_of('data_frame', 'normal', {})
    assert len(frame) == len(normal) == 50
    assert _declared_length(frame) == 50
    assert frame[framing.IDCODE_OFFSET:6] == b'\xff\xff'
    assert frame[6:10] == b'\xff\xff\xff\xff'
    assert frame[framing.TIMEQAL_OFFSET] == 255
    assert frame[framing.TIMEQAL_OFFSET + 1:BODY] == b'\xff\xff\xff'
    assert int.from_bytes(frame[BODY:BODY + 2], 'big') == 65535
    assert frame[BODY + 2:BODY + 26] == bytes.fromhex('46fffe00') * 6
    assert frame[BODY + 26:BODY + 34] == bytes.fromhex('7fff7fff7fffffff')

def test_boundary_phasor_word_is_the_float_of_the_topped_engineering_number():
    """0x46FFFE00 == `struct.pack(">f", 32767.0)`：顶的是工程数，不是位模式。"""
    assert struct.pack(">f", float(layouts.NUMBER_MAX)) == bytes.fromhex("46fffe00")
    assert struct.pack(">f", 32767.0).hex() == "46fffe00"

def test_boundary_data_frame_looks_like_an_exception_but_is_not_one(adapter_c37118_adapter):
    """⚠️ 口径差留痕：边界 DATA 同时带着 status=3 与 sync=1。

    于是 tshark 会给它那两条 Note/Response，而 metadata 的 `is_exception`
    是 False —— 边界不是异常，那两位只是各自的合法上界。真要「只有正常位的
    边界帧」，得把对应的位参数显式写进场景（参数优先于边界）。
    """
    meta = _build(adapter_c37118_adapter, 'data_frame', 'boundary').metadata
    frame = _frame(adapter_c37118_adapter, 'data_frame', 'boundary')
    word = int.from_bytes(frame[BODY:BODY + 2], 'big')
    assert word & layouts.FLAG_STATUS_MASK and word & layouts.FLAG_SYNC_MASK
    assert meta['is_exception'] is False
    assert 'exception_code' not in meta

def test_boundary_overrides_the_users_explicit_params(adapter_c37118_adapter):
    """⚠️ 边界盖过用户参数（与直觉相反）：给 `sync: 0` 仍产出逐字节相同的边界帧。

    ✅ 实测：`_plan` 先并 `maxima` 再交给 `plan_variant`，而内核
    `variants._apply_boundary` 也无条件把 `maxima` 里的名字顶到上界 ——
    两个环节都是边界优先生效。要「只有正常位的帧」只能用 normal 变体自己
    写参数。这一条钉住真实优先级，免得有人把注释里的错说法改回去。
    """
    plain = _frame(adapter_c37118_adapter, 'data_frame', 'boundary')
    with_param = _frame(adapter_c37118_adapter, 'data_frame', 'boundary', {'sync': 0, 'status': 0})
    assert with_param == plain
    assert int.from_bytes(with_param[BODY:BODY + 2], 'big') == 65535

@pytest.mark.parametrize(('params', 'slot', 'expected'), [({'status': 3, 'frame_size': 60, 'command': 5}, (0, 2), '0003'), ({'status': 3, 'frame_size': 60, 'command': 5}, (2, 4), '003c'), ({'status': 3, 'frame_size': 60, 'command': 5}, (4, 6), '0005'), ({'status': 32767, 'frame_size': 65535, 'command': 65535}, (0, 6), '7fffffffffff')])
def test_header_frame_carries_three_uint16_words(adapter_c37118_adapter, params, slot, expected):
    """HEADER 体 = STS + SIZE + CMD 各 16 位，帧长恒 22。

    ⚠️ 这里的 `status` 是一个整字，与 DATA 那个只占两位的 `status` 参数同名
    不同宽（catalog 里前者上界 65535、后者 3）；⚠️ tshark 4.4 对这三个字
    一个都不深解（整段落进 `synphasor.data`），本仓照规范产、预览自己解。
    """
    frame = _frame(adapter_c37118_adapter, 'header_frame', 'normal', params)
    assert len(frame) == 22
    lo, hi = slot
    assert frame[BODY + lo:BODY + hi].hex() == expected

def test_header_boundary_tops_the_three_words_and_the_knobs(adapter_c37118_adapter):
    frame = _frame(adapter_c37118_adapter, 'header_frame', 'boundary')
    assert frame[BODY:BODY + 6] == b'\xff' * 6
    assert len(frame) == 22

#: CONFIG 缺省形状（3 相量 / 1 模拟量 / 1 数字状态字）下各块的**帧偏移**。
#: 帧头 14 + TIMEBASE(4) + NUMPMU(2) + STA(16) + 数据源(2) + CFGRIDFW(2)
#: + 三个计数(6) + 名字三块(48+16+256) + 因子与掩码(12+4+4) + 体尾(6) + CRC(2)。
CONFIG_SLOTS: dict[str, tuple[int, int]] = {
    "timebase": (14, 18),
    "num_pmu": (18, 20),
    "station_name": (20, 36),
    "data_source": (36, 38),
    "cfgdatfw": (38, 40),
    "counts": (40, 46),
    "phasor_names": (46, 94),
    "analog_names": (94, 110),
    "digital_names": (110, 366),
    "factors": (366, 378),
    "analog_factors": (378, 382),
    "digital_masks": (382, 386),
    "tail": (386, 392),
}

def test_config_default_body_is_laid_out_block_by_block(adapter_c37118_adapter):
    """缺省 CONFIG-2 的十三个块偏移逐个钉住（394 字节，与 tshark 念的一致）。"""
    frame = _payload_of('config_frame_2', 'normal', {})
    lo, hi = CONFIG_SLOTS['timebase']
    assert frame[lo:hi] == bytes.fromhex('000f4240')
    lo, hi = CONFIG_SLOTS['num_pmu']
    assert frame[lo:hi] == b'\x00\x01'
    lo, hi = CONFIG_SLOTS['station_name']
    assert frame[lo:hi] == b'Qoder PMU'.ljust(16, b' ')
    lo, hi = CONFIG_SLOTS['data_source']
    assert frame[lo:hi] == b'\x00\xf1'
    lo, hi = CONFIG_SLOTS['cfgdatfw']
    assert frame[lo:hi] == b'\x00\x02'
    lo, hi = CONFIG_SLOTS['counts']
    assert frame[lo:hi] == bytes.fromhex('000300010001')
    lo, hi = CONFIG_SLOTS['phasor_names']
    assert frame[lo:hi] == ''.join((f'PH{i}'.ljust(16) for i in range(3))).encode()
    lo, hi = CONFIG_SLOTS['analog_names']
    assert frame[lo:hi] == b'AN0'.ljust(16, b' ')
    lo, hi = CONFIG_SLOTS['factors']
    assert frame[lo:hi] == bytes.fromhex('000004c4') * 3
    lo, hi = CONFIG_SLOTS['analog_factors']
    assert frame[lo:hi] == bytes.fromhex('000004c4')
    lo, hi = CONFIG_SLOTS['digital_masks']
    assert frame[lo:hi] == b'\x00' * 4

def test_config_digital_block_is_sixteen_names_per_status_word(adapter_c37118_adapter):
    """一个数字状态字带 16 个通道名（DG0..DG15，共 256 字节），没有组名块。"""
    frame = _payload_of('config_frame_2', 'normal', {})
    lo, hi = CONFIG_SLOTS['digital_names']
    block = frame[lo:hi]
    assert len(block) == 16 * layouts.NAME_LEN
    assert block[:layouts.NAME_LEN] == b'DG0'.ljust(16, b' ')
    assert block[-layouts.NAME_LEN:] == b'DG15'.ljust(16, b' ')

def test_config_factors_precede_the_digital_masks(adapter_c37118_adapter):
    """⚠️ 实测顺序：掩码在**所有转换因子之后**，放前面 tshark 会把掩码念成因子。"""
    frame = _payload_of('config_frame_2', 'normal', {})
    assert frame[CONFIG_SLOTS['factors'][0]:CONFIG_SLOTS['digital_masks'][1]] == bytes.fromhex('000004c4') * 4 + b'\x00\x00\x00\x00'

def test_config_tail_is_the_corpus_three_words(adapter_c37118_adapter):
    """体尾 FNOM/CFGCNT/NOMDATA 各 16 位，与本仓语料 `1PMU_UDP` 逐字节相同。

    ⚠️ 规范正文里前两个各 1 字节，照抄会让整帧少 2 字节、tshark 从
    CFGDATFW 往后的读数全串位。本仓按 tshark 4.4 与真帧的口径读。
    """
    for short in ('config_frame_1', 'config_frame_2'):
        frame = _frame(adapter_c37118_adapter, short)
        assert frame[-8:-2] == CORPUS_CONFIG_TAIL
        lo, hi = CONFIG_SLOTS['tail']
        assert frame[lo:hi] == CORPUS_CONFIG_TAIL

def test_config_one_and_two_have_identical_bodies(adapter_c37118_adapter):
    """两份配置帧只差帧型号那半个字节（✅ 实测 tshark 走同一个解包路径，
    CONFIG-2 只多导一个 `synphasor.fracsec_ms`）。"""
    one = _payload_of('config_frame_1', 'normal', {})
    two = _payload_of('config_frame_2', 'normal', {})
    assert one[2:-2] == two[2:-2]
    assert _differences(one, two) == [(1, 2), _crc_range(two)]

def test_config_boundary_keeps_the_shape_and_tops_the_content(adapter_c37118_adapter):
    """边界帧：三个计数与格式位一分不动，数据源标识 / 因子 / 掩码全顶格。"""
    frame = _frame(adapter_c37118_adapter, 'config_frame_2', 'boundary')
    lo, hi = CONFIG_SLOTS['cfgdatfw']
    assert frame[lo:hi] == b'\x00\x02'
    lo, hi = CONFIG_SLOTS['counts']
    assert frame[lo:hi] == bytes.fromhex('000300010001')
    lo, hi = CONFIG_SLOTS['data_source']
    assert frame[lo:hi] == b'\xff\xff'
    lo, hi = CONFIG_SLOTS['factors']
    assert frame[lo:hi] == b'\xff\xff\xff\xff' * 3
    assert frame[CONFIG_SLOTS['timebase'][0]:CONFIG_SLOTS['timebase'][1]] == b'\x00\xff\xff\xff'

def test_config_boundary_cannot_move_fnom(adapter_c37118_adapter):
    """⚠️ `fnom` 的上界就是 1、缺省也是 1，于是边界顶不动它。

    体尾因此是 `0001 003C FFFF`（fnom 仍在缺省、cfgcnt 顶到 60、fom 顶到
    65535），不是“边界漏了一个字段”。
    """
    frame = _frame(adapter_c37118_adapter, 'config_frame_2', 'boundary')
    assert frame[-8:-2] == bytes.fromhex('0001003cffff')

def test_station_name_is_padded_then_truncated_and_touches_nothing_else(adapter_c37118_adapter):
    """站名只改那 16 字节（+ CRC）：短的补空格、长的截断。

    ⚠️ 两层各管一头：超 16 字符在 `load_scenario` 就被 `maxLength` 拒（
    `test_c37118_catalog.py` 钉了），只有**直接调适配器**能走到截断。
    """
    normal = _payload_of('config_frame_2', 'normal', {})
    padded = _frame(adapter_c37118_adapter, 'config_frame_2', 'normal', {'station_name': 'Qoder PMU B'})
    long_name = _frame(adapter_c37118_adapter, 'config_frame_2', 'normal', {'station_name': '0123456789ABCDEFGHIJKLMNOPQRST'})
    lo, hi = CONFIG_SLOTS['station_name']
    assert padded[lo:hi] == b'Qoder PMU B'.ljust(16, b' ')
    assert long_name[lo:hi] == b'0123456789ABCDEF'
    for frame in (padded, long_name):
        _only_differs_within(frame, normal, ((lo, hi), _crc_range(frame)))

def test_config_shape_params_resize_every_block(adapter_c37118_adapter):
    """1 相量 / 0 模拟量 / 0 数字状态字 + 全 16 位格式 → 394 字节塌到 74。"""
    frame = _frame(adapter_c37118_adapter, 'config_frame_2', 'normal', {'num_phasors': 1, 'num_analog': 0, 'num_digital': 0, 'cfgdatfw': 0})
    assert len(frame) == 74 == _declared_length(frame)
    assert frame[40:46] == bytes.fromhex('000100000000')
    assert frame[46:62] == b'PH0'.ljust(16, b' ')
    assert frame[62:66] == bytes.fromhex('000004c4')
    assert frame[-8:-2] == CORPUS_CONFIG_TAIL

def test_two_phasors_add_one_name_and_one_factor(adapter_c37118_adapter):
    """相量个数 +1 → 帧长 +20（一个 16 字节名字 + 一个 4 字节因子）。"""
    three = _payload_of('config_frame_2', 'normal', {})
    two = _frame(adapter_c37118_adapter, 'config_frame_1', 'normal', {'num_phasors': 2})
    assert len(three) - len(two) == 20
    assert two[40:46] == bytes.fromhex('000200010001')
    assert b'PH2' not in two[46:94]
    assert two[46:78] == ''.join((f'PH{i}'.ljust(16) for i in range(2))).encode()

@pytest.mark.parametrize(('short', 'code'), sorted(COMMANDS.items(), key=lambda kv: kv[1]))
def test_command_frames_carry_their_word_in_the_body(adapter_c37118_adapter, short, code):
    frame = _frame(adapter_c37118_adapter, short)
    assert len(frame) == (22 if short == 'extended_frame' else 18)
    assert frame[BODY:BODY + 2] == code.to_bytes(2, 'big')
    assert frame[1] >> 4 == framing.FT_COMMAND
    meta = _build(adapter_c37118_adapter, short).metadata
    assert meta['command'] == meta['func_code'] == code

def test_the_reserved_code_is_a_real_frame_not_a_missing_one(adapter_c37118_adapter):
    """⚠️ illegal_fc 写的是保留码 0x0007，而不是「没有命令字」。

    ✅ 实测 tshark 念 `Command: reserved codes (0x0007)` 且不报 expert —— 它
    没有「未知命令」这个概念，保留码就是它的非法码位。
    """
    assert RESERVED_COMMAND_CODE == 7
    for short in COMMANDS:
        frame = _frame(adapter_c37118_adapter, short, 'illegal_fc')
        assert frame[BODY:BODY + 2] == bytes.fromhex('0007')

def test_every_short_command_degrades_to_the_same_frame(adapter_c37118_adapter):
    """六条 18 字节的命令在 illegal_fc 下逐字节相同 —— 出错帧里认不出用户本来要哪条。"""
    frames = {_frame(adapter_c37118_adapter, short, 'illegal_fc') for short in COMMANDS if short != 'extended_frame'}
    assert len(frames) == 1
    assert frames == {_payload_of('data_transmission_off', 'illegal_fc', {})}

def test_illegal_fc_metadata_keeps_the_command_the_user_asked_for(adapter_c37118_adapter):
    """帧里躺的是保留码，metadata 记的是用户要的那条命令 —— 两者本就该不同。"""
    for short, code in COMMANDS.items():
        meta = _build(adapter_c37118_adapter, short, 'illegal_fc').metadata
        assert meta['command'] == RESERVED_COMMAND_CODE, short
        assert meta['illegal_function_code'] == code, short
        assert meta['func_code'] == code, short
        assert meta['is_exception'] is True, short

@pytest.mark.parametrize(('extended_bytes', 'length'), [(0, 18), (4, 22), (8, 26), (16, 34)])
def test_extended_bytes_only_appends_zero_bytes(adapter_c37118_adapter, extended_bytes, length):
    """尾缀只改自它那一段，填的永远是零字节（没开自定义位域的参数）。"""
    frame = _frame(adapter_c37118_adapter, 'extended_frame', 'normal', {'extended_bytes': extended_bytes})
    assert len(frame) == length == _declared_length(frame)
    assert frame[BODY + 2:-framing.CRC_LEN] == b'\x00' * extended_bytes
    assert frame[-framing.CRC_LEN:] != b'\x00' * framing.CRC_LEN

def test_only_the_extended_command_ships_a_suffix_by_default(adapter_c37118_adapter):
    """⚠️ 别的命令默认 `extended_bytes: 0`：多出的四字节 tshark 只会归进
    `synphasor.data`，所以目录里那个 4 是 `extended_frame` 的专属覆盖。"""
    assert len(_frame(adapter_c37118_adapter, 'get_config_frame_2')) == 18
    padded = _frame(adapter_c37118_adapter, 'get_config_frame_2', 'normal', {'extended_bytes': 4})
    assert len(padded) == 22
    assert padded[BODY + 2:BODY + 6] == b'\x00\x00\x00\x00'

def test_publish_frames_have_no_command_word_and_commands_no_flags(adapter_c37118_adapter):
    """metadata 不写帧里没有的东西：`flags` 只在 DATA，`command` 只在命令帧。"""
    assert 'flags' in _build(adapter_c37118_adapter, 'data_frame').metadata
    for short in ('header_frame', 'config_frame_1', 'config_frame_2'):
        assert 'flags' not in _build(adapter_c37118_adapter, short).metadata, short
        assert 'command' not in _build(adapter_c37118_adapter, short).metadata, short
    for short in COMMANDS:
        assert 'flags' not in _build(adapter_c37118_adapter, short).metadata, short

def test_knob_params_land_in_the_public_header_and_label(adapter_c37118_adapter):
    """五个旋钮不进布局、直接给 :func:`framing.build_frame`，所以它们只动前 14 字节。"""
    params = {'idcode': 60, 'soc': 0, 'fracsec': 0, 'timeqal': 15, 'version': 1}
    frame = _frame(adapter_c37118_adapter, 'data_frame', 'normal', params)
    normal = _payload_of('data_frame', 'normal', {})
    assert frame[framing.IDCODE_OFFSET:6] == b'\x00<'
    assert frame[6:10] == b'\x00' * 4
    assert frame[framing.TIMEQAL_OFFSET] == 15
    assert frame[framing.TIMEQAL_OFFSET + 1:BODY] == b'\x00\x00\x00'
    assert frame[1] & 15 == 1
    assert frame[BODY:-framing.CRC_LEN] == normal[BODY:-framing.CRC_LEN]
    assert frame[-framing.CRC_LEN:] != normal[-framing.CRC_LEN:]

def test_soc_and_fracsec_params_reach_the_measured_offsets(adapter_c37118_adapter):
    """SOC=987654321 → 0x3ADE68B1，fracsec=123456 → 0x01E240（大端，实测同语料）。"""
    frame = _frame(adapter_c37118_adapter, 'data_transmission_on', 'normal', {'fracsec': 123456, 'soc': 987654321})
    assert frame[6:10] == bytes.fromhex('3ade68b1')
    assert frame[framing.TIMEQAL_OFFSET + 1:BODY] == bytes.fromhex('01e240')

@pytest.mark.parametrize("layout_name", sorted(layouts.LAYOUTS))
def test_frame_knobs_are_not_layout_fields(layout_name):
    """五个旋钮一个都不在布局字段里 —— 这正是适配器必须自己留着它们的理由。"""
    field_names = {field.name for field in layouts.shape_layout(layout_name).request}
    assert field_names & set(FRAME_KNOBS) == set()

def test_the_context_never_enters_the_bytes(adapter_c37118_adapter):
    """⚠️ 帧里没有事务号：`transaction_id` / `unit_id` / `seed` / `transport`
    四个全换成别的值，payload 仍逐字节相同。可复现性是这条给的。"""
    baseline = _frame(adapter_c37118_adapter, 'data_frame')
    for ctx in (TCP_CTX, _ctx(transaction_id=999), _ctx(unit_id=1), _ctx(seed=7), _ctx('tcp', transaction_id=4242, unit_id=3, seed=99)):
        assert _frame(adapter_c37118_adapter, 'data_frame', ctx=ctx) == baseline

def test_transport_is_recorded_in_metadata_only(adapter_c37118_adapter):
    for ctx, name in ((CTX, 'udp'), (TCP_CTX, 'tcp')):
        meta = _build(adapter_c37118_adapter, 'get_config_frame_2', ctx=ctx).metadata
        assert meta['transport'] == name

def test_building_twice_is_byte_identical(adapter_c37118_adapter):
    for short, variant, params, _expected in _GOLDEN_ROWS:
        assert _frame(adapter_c37118_adapter, short, variant, params) == _frame(adapter_c37118_adapter, short, variant, params)

def test_build_response_is_always_none(adapter_c37118_adapter):
    """C37.118 没有请求—应答配对，命令的「应答」是另一帧型的帧 = 另一个操作。"""
    for short, entry in adapter_c37118_adapter.catalog.operations.items():
        for variant in entry.variants:
            assert adapter_c37118_adapter.build_response(Operation(op=PREFIX + short, params={}, variant=Variant(variant)), CTX) is None, (short, variant)

def test_metadata_always_describes_the_frame_shell(adapter_c37118_adapter):
    expected = {'func_code', 'code_width', 'frtype', 'frsize', 'transport', 'is_exception', 'op', *FRAME_KNOBS}
    for short, variant, params, expected_hex in _GOLDEN_ROWS:
        meta = _build(adapter_c37118_adapter, short, variant, params).metadata
        assert expected <= set(meta), short
        assert meta['frsize'] == len(bytes.fromhex(expected_hex)), short
        assert meta['op'] == PREFIX + short, short

@pytest.mark.parametrize('short', sorted(COMMANDS))
def test_code_width_distinguishes_the_two_func_code_identities(adapter_c37118_adapter, short):
    """命令操作的 func_code 是 16 位命令字（宽 2），帧型操作的是帧型号（宽 1）。"""
    entry = adapter_c37118_adapter.catalog.operations[PREFIX + short]
    meta = _build(adapter_c37118_adapter, short).metadata
    assert (meta['func_code'], meta['code_width']) == (entry.func_code, 2)
    for frame_short, frame_type in (('data_frame', framing.FT_DATA), ('config_frame_2', framing.FT_CONFIG_2)):
        frame_meta = _build(adapter_c37118_adapter, frame_short).metadata
        assert frame_meta['func_code'] == frame_type
        assert frame_meta['code_width'] == 1

def test_registered_adapter_shares_the_catalog():
    registered = get_adapter("c37118")
    assert isinstance(registered, C37118Adapter)
    assert registered.operations.keys() == get_catalog("c37118").operations.keys()

def test_operation_specs_mirror_the_catalog_entries(adapter_c37118_adapter):
    """`OperationSpec` 是 catalog 条目的只读视图，字段逐个对得上。

    ⚠️ 但 catalog 实例不止一个：`load_c37118_adapter()` 每次重新读 YAML，
    而 `get_catalog("c37118")` 是 registry 缓存的那一份 —— 两个实例内容相等
    但不是同一个对象（✅ 实测 `is` 不成立、`==` 成立）。适配器内部必须只用
    自己那份，否则同一进程里会出现两套参数区间。
    """
    registry_catalog = get_catalog('c37118')
    for name, spec in adapter_c37118_adapter.operations.items():
        entry = adapter_c37118_adapter.catalog.operations[name]
        assert spec.layout == entry.layout, name
        assert spec.variants == tuple(entry.variants), name
        assert spec.summary == entry.summary, name
        assert spec.params_schema is entry.params, name
        assert isinstance(spec.variants, tuple), name
        assert spec.params_schema == registry_catalog.operations[name].params, name
    assert adapter_c37118_adapter.catalog is not registry_catalog


# ================= 源：tests/test_c37118_inspect.py =================

CRC_LEN = framing.CRC_LEN

DIR = "request"  # direction 对本协议无意义

#: 黄金表里的 DATA normal 帧（50 字节）
DATA_NORMAL = bytes.fromhex(
    "aa01003200f14893334f0007a12000004120000040a000004120000040a0"
    "00004120000040a00000000a000003e8ffffe829"
)

#: 黄金表里的 HEADER normal 帧（22 字节）
HEADER_NORMAL = bytes.fromhex("aa11001600f14893334f0007a1200000000100045b73")

#: 黄金表里的 CONFIG_1 normal 帧的前 60 字节（帧太长，只取公共头 + 时间标签 + 几字节体）
CONFIG1_FULL = bytes.fromhex(
    "aa21018a00f14893334f0007a120000f42400001516f64657220504d5520"
    "20202020202000f100020003000100015048302020202020202020202020"
    "202050483120202020202020202020202020504832202020202020202020"
    "20202020414e302020202020202020202020202044473020202020202020"
    "202020202020444731202020202020202020202020204447322020202020"
    "202020202020202044473320202020202020202020202020444734202020"
    "202020202020202020204447352020202020202020202020202044473620"
    "202020202020202020202020444737202020202020202020202020204447"
    "382020202020202020202020202044473920202020202020202020202020"
    "444731302020202020202020202020204447313120202020202020202020"
    "202044473132202020202020202020202020444731332020202020202020"
    "202020204447313420202020202020202020202044473135202020202020"
    "202020202020000004c4000004c4000004c4000004c40000000000010001"
    "00323a3a"
)

#: 黄金表里的 COMMAND normal（data_transmission_off）
CMD_NORMAL = bytes.fromhex("aa41001200f14893334f0007a1200001ca71")

#: 黄金表里的 extended_frame normal（含 4 字节扩展体）
CMD_EXTENDED = bytes.fromhex("aa41001600f14893334f0007a120000800000000dfc3")

#: exception DATA 帧（status=3, sync=1 → FLAGS 高字节 E0 00）
DATA_EXCEPTION = bytes.fromhex(
    "aa01003200f14893334f0007a120e0004120000040a000004120000040a0"
    "00004120000040a00000000a000003e8ffffa894"
)

def _view(adapter, short: str, variant: str = "normal", params: dict[str, Any] | None = None):
    """适配器造一帧再预览，返回 FrameView。"""
    name = f"c37118.{short}"
    operation = Operation(op=name, params=dict(params or {}), variant=Variant(variant))
    ctx = BuildContext(transaction_id=1, unit_id=241, transport="udp", seed=1)
    frame = adapter.build(operation, ctx)
    return adapter.inspect(name, frame.payload, ctx, DIR)

def _names(view: FrameView) -> list[str]:
    return [f.name for f in view.fields]

def _value(view: FrameView, name: str) -> str:
    for field in view.fields:
        if field.name == name:
            return field.value
    raise AssertionError(f"预览里没有 {name!r}：{_names(view)}")

def _inspect(layout_name: str, payload: bytes) -> FrameView:
    """直接用 inspect_frame（不经适配器）。"""
    return inspect_frame(get_layout(layout_name), payload, DIR, layout_name)

class TestValueTables:
    """逐表钉 tshark -G values / -V 的显示名。"""

    def test_frtype_names(self):
        assert FRTYPE_NAMES == {
            0: "Data Frame",
            1: "Header Frame",
            2: "Configuration Frame 1",
            3: "Configuration Frame 2",
            4: "Command Frame",
            5: "Configuration Frame 3",
        }

    def test_version_names(self):
        assert VERSION_NAMES == {
            1: "Defined in IEEE Std C37.118-2005",
            2: "Added in IEEE Std C37.118.2-2011",
        }

    def test_time_quality_names(self):
        assert TIME_QUALITY_NAMES[0x0] == "Normal operation, clock locked"
        assert TIME_QUALITY_NAMES[0xB] == "Clock unlocked, time within 10 s"
        assert TIME_QUALITY_NAMES[0xF] == "Clock failure, time not reliable"
        assert len(TIME_QUALITY_NAMES) == 13  # 0..0xB + 0xF

    def test_command_names_discrete(self):
        assert COMMAND_NAMES[0x0000] == "reserved codes"
        assert COMMAND_NAMES[0x0008] == "extended frame"
        assert len(COMMAND_NAMES) == 9  # 0x0000..0x0008

    def test_data_status_names(self):
        assert DATA_STATUS_NAMES == {
            0x0: "Good measurement data, no errors",
            0x1: "PMU error, no information about data",
            0x2: "PMU in test mode or absent data tags have been inserted (do not use values)",
            0x3: "PMU error (do not use values)",
        }

    def test_pmu_tq_names(self):
        assert PMU_TQ_NAMES[0x0] == "Not used (indicates code from previous version of profile)"
        assert PMU_TQ_NAMES[0x7] == "Estimated maximum time error > 10 ms or time error unknown"

    def test_t_unlock_names(self):
        assert T_UNLOCK_NAMES == {
            0x0: "Locked or unlocked less than 10 s",
            0x1: "Unlocked for 10-100 s",
            0x2: "Unlocked for 100-1000 s",
            0x3: "Unlocked for over 1000 s",
        }

    def test_trigger_reason_names(self):
        assert TRIGGER_REASON_NAMES[0x0] == "Manual"
        assert TRIGGER_REASON_NAMES[0xF] == "User defined"
        # 0x8..0xF 全部同名
        for c in range(0x8, 0x10):
            assert TRIGGER_REASON_NAMES[c] == "User defined"

    def test_flag_bool_names_keys(self):
        """FLAG_BOOL_NAMES 的五项键必须与 FLAG_CODE_NAMES 四项互斥、并集=九位。"""
        bool_keys = set(FLAG_BOOL_NAMES)
        code_keys = set(FLAG_CODE_NAMES)
        assert bool_keys.isdisjoint(code_keys)
        assert bool_keys | code_keys == set(FLAG_LABELS)

    def test_cfmdatfw_bits_masks(self):
        """CFGDATFW_BITS 的四位掩码与 layouts 的常量逐字对应。"""
        masks = {mask for _key, _label, mask, _t, _f in CFGDATFW_BITS}
        assert masks == {
            CFGDATFW_FREQ_FLOAT,
            CFGDATFW_ANALOG_FLOAT,
            CFGDATFW_PHASOR_FLOAT,
            CFGDATFW_NOTATION,
        }

class TestSummary:
    def test_data_frame_summary(self, adapter):
        view = _view(adapter, "data_frame")
        assert view.summary.startswith("C37.118 Data Frame")
        assert "数据流" in view.summary

    def test_header_frame_summary(self, adapter):
        view = _view(adapter, "header_frame")
        assert "Header Frame" in view.summary

    def test_config_frame_1_summary(self, adapter):
        view = _view(adapter, "config_frame_1")
        assert "Configuration Frame 1" in view.summary

    def test_config_frame_2_summary(self, adapter):
        view = _view(adapter, "config_frame_2")
        assert "Configuration Frame 2" in view.summary

    def test_command_frame_summary(self, adapter):
        view = _view(adapter, "data_transmission_off")
        assert "Command Frame" in view.summary

    def test_non_deep_type_appends_note(self):
        """帧型 5（CONFIG_3）tshark 不深解 → 摘要追加提示。"""
        frame = framing.build_frame(framing.FT_CONFIG_3, b"\x00\x01")
        view = _inspect("config_1", frame)
        assert "tshark 不深解" in view.summary

    def test_parse_failure_summary_only(self):
        """同步字不对 → fields 为空。"""
        frame = b"\xbb\x01" + b"\x00" * 20
        view = _inspect("data", frame)
        assert view.summary.startswith("解析失败：")
        assert view.fields == ()
        assert view.is_exception is False

class TestHeaderFields:
    def test_field_order(self, adapter):
        view = _view(adapter, "data_frame")
        names = _names(view)
        # 前四行：同步字、帧型、版本、帧长
        assert names[:4] == ["同步字", "帧型", "版本", "帧长(frsize)"]
        # 之后：数据流标识、UTC 秒(SOC)、闰秒方向、闰秒已发生、闰秒待定、时间质量码、分数秒(raw)
        assert "数据流标识" in names
        assert "UTC 秒(SOC)" in names
        assert "时间质量码" in names
        assert "分数秒(raw)" in names

    def test_sync_word_format(self, adapter):
        view = _view(adapter, "data_frame")
        assert _value(view, "同步字") == "0xAA01"

    def test_frtype_named(self, adapter):
        view = _view(adapter, "header_frame")
        assert _value(view, "帧型") == "1 (Header Frame)"

    def test_version_named(self, adapter):
        view = _view(adapter, "data_frame")
        # version=1 → "Defined in IEEE Std C37.118-2005"
        assert _value(view, "版本") == "1 (Defined in IEEE Std C37.118-2005)"

    def test_version_unknown_stays_numeric(self):
        """version=0 在 tshark 没有名字，按数值展示。"""
        frame = framing.build_frame(framing.FT_DATA, b"\x00\x01", version=0)
        view = _inspect("data", frame)
        assert _value(view, "版本") == "0"

    def test_frsize_shown(self, adapter):
        view = _view(adapter, "data_frame")
        assert _value(view, "帧长(frsize)") == "50 字节"

    def test_trailing_bytes_line_appears(self):
        """frsize 谎报短 → trailing > 0 → 多一行。"""
        frame = bytearray(DATA_NORMAL)
        # 把 frsize 改为 30（实际 50 字节 → trailing=20）
        frame[2:4] = (30).to_bytes(2, "big")
        view = _inspect("data", bytes(frame))
        assert "帧体多余字节" in _names(view)
        assert "frsize 撒谎" in _value(view, "帧体多余字节")

    def test_soc_utc_format(self, adapter):
        view = _view(adapter, "data_frame")
        soc_val = _value(view, "UTC 秒(SOC)")
        # 1217606479 → "2008-08-01 16:01:19 UTC"
        assert "2008-08-01 16:01:19 UTC" in soc_val
        assert soc_val.startswith("1217606479")

    def test_time_quality_named(self, adapter):
        view = _view(adapter, "data_frame")
        # timeqal=0 → timequalindic=0 → "Normal operation, clock locked"
        assert _value(view, "时间质量码") == "0 (Normal operation, clock locked)"

    def test_fracsec_ms_only_on_data_and_config2(self, adapter):
        """分数秒(ms) 只在 DATA 与 CONFIG_2 展示。"""
        # DATA 有 ms
        data_view = _view(adapter, "data_frame")
        assert "分数秒" in _names(data_view)
        # HEADER 没有 ms
        hdr_view = _view(adapter, "header_frame")
        assert "分数秒" not in _names(hdr_view)
        # CONFIG_1 没有 ms
        cfg1_view = _view(adapter, "config_frame_1")
        assert "分数秒" not in _names(cfg1_view)
        # CONFIG_2 有 ms
        cfg2_view = _view(adapter, "config_frame_2")
        assert "分数秒" in _names(cfg2_view)
        # COMMAND 没有 ms
        cmd_view = _view(adapter, "data_transmission_off")
        assert "分数秒" not in _names(cmd_view)

    def test_data_fracsec_ms_explicit_approximation(self, adapter):
        """DATA 帧没有 TIMEBASE → 按 DEFAULT_TIMEBASE 近似并明说。"""
        view = _view(adapter, "data_frame")
        ms_val = _value(view, "分数秒")
        assert "TIMEBASE 不在本帧内" in ms_val
        assert f"0x{framing.DEFAULT_TIMEBASE:X}" in ms_val

    def test_config2_fracsec_ms_exact(self, adapter):
        """CONFIG_2 从体内 TIMEBASE 取分母，精确值。"""
        view = _view(adapter, "config_frame_2")
        ms_val = _value(view, "分数秒")
        # CONFIG_2 有 timebase 在体内，不应有"不在本帧内"
        assert "TIMEBASE 不在本帧内" not in ms_val

    def test_leap_second_fields(self, adapter):
        view = _view(adapter, "data_frame")
        # timeqal=0 → lsdir=0 → "Delete", lsocc=0, lspend=0
        assert "Delete" in _value(view, "闰秒方向")
        assert _value(view, "闰秒已发生") == "0"
        assert _value(view, "闰秒待定") == "0"

class TestPeekTimebase:
    def test_config1_extracts_timebase(self):
        body = (1000000).to_bytes(4, "big") + b"\x00" * 20
        assert _peek_timebase(framing.FT_CONFIG_1, body) == 1000000

    def test_config2_extracts_timebase(self):
        body = (500000).to_bytes(4, "big") + b"\x00" * 20
        assert _peek_timebase(framing.FT_CONFIG_2, body) == 500000

    def test_data_returns_none(self):
        body = b"\x00\x00" + b"\x00" * 30
        assert _peek_timebase(framing.FT_DATA, body) is None

    def test_header_returns_none(self):
        body = b"\x00\x01\x00\x02\x00\x03"
        assert _peek_timebase(framing.FT_HEADER, body) is None

    def test_command_returns_none(self):
        body = b"\x00\x01"
        assert _peek_timebase(framing.FT_COMMAND, body) is None

    def test_zero_timebase_returns_none(self):
        body = (0).to_bytes(4, "big") + b"\x00" * 10
        assert _peek_timebase(framing.FT_CONFIG_2, body) is None

    def test_short_body_returns_none(self):
        body = b"\x00\x01"  # 不足 4 字节
        assert _peek_timebase(framing.FT_CONFIG_1, body) is None

class TestDataBody:
    def test_flags_shown_raw_and_expanded(self, adapter):
        view = _view(adapter, "data_frame")
        assert _value(view, "FLAGS") == "0x0000"
        # 全零 FLAGS → 九位展开
        assert _value(view, "数据错误码") == "0 (Good measurement data, no errors)"
        assert "时标同步" in _names(view)
        assert "数据排序" in _names(view)
        assert "触发标志" in _names(view)

    def test_phasor_values_decoded(self, adapter):
        view = _view(adapter, "data_frame")
        pv = _value(view, "相量数值")
        # 默认 cfgdatfw=0x2 → phasor_type=uint32 → 6 个 uint32
        # 0x41200000=10.0 IEEE754→1092616192, 0x40A00000=5.0→1084227584
        assert "1092616192" in pv
        assert "1084227584" in pv

    def test_frequency_present(self, adapter):
        view = _view(adapter, "data_frame")
        assert "频率偏差" in _names(view)
        assert "频率变化率" in _names(view)

    def test_analog_present(self, adapter):
        view = _view(adapter, "data_frame")
        assert "模拟量数值" in _names(view)

    def test_digital_present(self, adapter):
        view = _view(adapter, "data_frame")
        assert "数字状态字" in _names(view)

class TestHeaderBody:
    def test_status_frame_size_command(self, adapter):
        view = _view(adapter, "header_frame")
        assert "状态字" in _names(view)
        assert "帧长" in _names(view)
        assert "命令字" in _names(view)

class TestConfigBody:
    def test_timebase_in_body(self, adapter):
        view = _view(adapter, "config_frame_2")
        # CONFIG 的 timebase 在体内，展示为"分数秒分辨率"
        assert "分数秒分辨率" in _names(view)

    def test_station_name_text(self, adapter):
        view = _view(adapter, "config_frame_1")
        stn = _value(view, "站名")
        # 缺省站名 "Qoder PMU"（16 字节空格填充）
        assert '"Qoder PMU       "' in stn

    def test_phasor_names_as_text(self, adapter):
        view = _view(adapter, "config_frame_1")
        pn = _value(view, "相量名")
        # 3 个 16 字节格
        assert "PH0" in pn
        assert "PH1" in pn
        assert "PH2" in pn

    def test_analog_names_as_text(self, adapter):
        view = _view(adapter, "config_frame_1")
        an = _value(view, "模拟量名")
        assert "AN0" in an

    def test_digital_names_as_text(self, adapter):
        view = _view(adapter, "config_frame_1")
        dn = _value(view, "数字通道名")
        assert "DG0" in dn
        assert "DG15" in dn

    def test_cfgdatfw_expanded(self, adapter):
        view = _view(adapter, "config_frame_1")
        # cfgdatfw=0xF1 → 展开
        assert "数据格式字" in _names(view)
        # 四位格式位
        assert "FREQ/DFREQ 格式" in _names(view)
        assert "模拟量格式" in _names(view)
        assert "相量格式" in _names(view)
        assert "相量表示法" in _names(view)

    def test_fnom_named(self, adapter):
        view = _view(adapter, "config_frame_2")
        # fnom=1 → bit0=1 → "50Hz"
        fn = _value(view, "额定频率")
        assert FNOM_TRUE in fn

    def test_cfgcnt_and_fom(self, adapter):
        view = _view(adapter, "config_frame_2")
        assert "配置改变计数" in _names(view)
        assert "传输率" in _names(view)

class TestCommandBody:
    def test_command_named(self, adapter):
        view = _view(adapter, "data_transmission_on")
        # command=2 → "send HDR frame" 是 3，command=2 是 "data transmission on"
        assert _value(view, "命令字") == "2 (data transmission on)"

    def test_extended_frame_command(self, adapter):
        view = _view(adapter, "extended_frame")
        assert _value(view, "命令字") == "8 (extended frame)"

    def test_extended_body_label(self, adapter):
        """extended frame (0x0008) 的尾缀显示为"扩展体(CMDWORD)"。"""
        view = _view(adapter, "extended_frame")
        # 黄金帧有 4 字节体：command(2) + extended_data(2)
        # 缺省 command layout 只吃 command(2)，remaining 2 bytes 是 tail
        assert "扩展体(CMDWORD)" in _names(view)

    def test_non_extended_tail_label(self, adapter):
        """其他命令没有尾缀（体=2 被布局吃完）。"""
        view = _view(adapter, "data_transmission_off")
        # command layout 的 request 解出 2 字节(command) → 没有多余字节
        assert "体(多余字节)" not in _names(view)

class TestFlagFields:
    def test_all_nine_bits_present(self):
        """全零 FLAGS → 9 行展开。"""
        fields = _flag_fields(0x0000)
        assert len(fields) == 9
        labels = [f.name for f in fields]
        assert set(labels) == set(FLAG_LABELS.values())

    def test_status_code_uses_named_code(self):
        fields = _flag_fields(build_data_flags(status=1))
        status_field = next(f for f in fields if f.name == "数据错误码")
        assert status_field.value == "1 (PMU error, no information about data)"

    def test_sync_bit_true_side(self):
        """sync=1 → "Synchronization lost"（真值名）。"""
        fields = _flag_fields(build_data_flags(sync=1))
        sync_field = next(f for f in fields if f.name == "时标同步")
        assert "Synchronization lost" in sync_field.value

    def test_sync_bit_false_side(self):
        """sync=0 → "Clock is synchronized"（假值名）。"""
        fields = _flag_fields(build_data_flags(sync=0))
        sync_field = next(f for f in fields if f.name == "时标同步")
        assert "Clock is synchronized" in sync_field.value

    def test_bool_name_ordering(self):
        """⚠️ bit=0 取第二个名字（假值名），bit≠0 取第一个（真值名）。"""
        names = ("Synchronization lost", "Clock is synchronized")
        assert _bool_name(names, 0) == "0 (Clock is synchronized)"
        assert _bool_name(names, 1) == "1 (Synchronization lost)"

    def test_trigger_reason_user_defined(self):
        """trigger_reason=0xA → "User defined"。"""
        fields = _flag_fields(build_data_flags(trigger_reason=0xA))
        tr = next(f for f in fields if f.name == "触发原因")
        assert "User defined" in tr.value

    def test_pmu_tq_and_t_unlock(self):
        flags = build_data_flags(pmu_tq=3, t_unlock=2)
        fields = _flag_fields(flags)
        tq = next(f for f in fields if f.name == "PMU 时间质量")
        assert "10 µs" in tq.value
        tu = next(f for f in fields if f.name == "失锁时长档")
        assert "100-1000 s" in tu.value

class TestCfgdatfwFields:
    def test_all_four_bits(self):
        fields = _cfgdatfw_fields(0xF1)
        assert len(fields) == 4
        labels = [f.name for f in fields]
        assert "FREQ/DFREQ 格式" in labels
        assert "相量格式" in labels

    def test_freq_float_set(self):
        """cfgdatfw 含 CFGDATFW_FREQ_FLOAT → bit=1 → 32-bit IEEE floating point。"""
        word = CFGDATFW_FREQ_FLOAT
        fields = _cfgdatfw_fields(word)
        dfreq = next(f for f in fields if f.name == "FREQ/DFREQ 格式")
        assert "32-bit IEEE floating point" in dfreq.value

    def test_notation_rectangular(self):
        """notation=0 → rectangular。"""
        fields = _cfgdatfw_fields(0)
        notation = next(f for f in fields if f.name == "相量表示法")
        assert "rectangular" in notation.value

    def test_notation_polar(self):
        """notation bit set → polar。"""
        fields = _cfgdatfw_fields(CFGDATFW_NOTATION)
        notation = next(f for f in fields if f.name == "相量表示法")
        assert "polar" in notation.value

class TestFnomFields:
    def test_bit0_set_50hz(self):
        fields = _fnom_fields(1)
        assert FNOM_TRUE in fields[0].value

    def test_bit0_clear_60hz(self):
        fields = _fnom_fields(0)
        assert FNOM_FALSE in fields[0].value

    def test_high_bits_ignored(self):
        """tshark 只看 bit0，高位不影响结果。"""
        fields = _fnom_fields(0xFFFE)  # bit0=0 → 60Hz
        assert FNOM_FALSE in fields[0].value
        assert "65534" in fields[0].value  # 数值原样展示

class TestCommandName:
    @pytest.mark.parametrize(
        ("code", "expected_label"),
        [
            (0x0000, "reserved codes"),
            (0x0001, "data transmission off"),
            (0x0002, "data transmission on"),
            (0x0003, "send HDR frame"),
            (0x0004, "send CFG-1 frame"),
            (0x0005, "send CFG-2 frame"),
            (0x0006, "send CFG-3 frame"),
            (0x0007, "reserved codes"),
            (0x0008, "extended frame"),
        ],
    )
    def test_discrete_table(self, code, expected_label):
        result = _command_name(code)
        assert expected_label in result
        assert str(code) in result

    def test_user_designation_range(self):
        """0x100..0xFFF → user designation。"""
        assert "user designation" in _command_name(0x100)
        assert "user designation" in _command_name(0xFFF)
        assert "user designation" in _command_name(0x500)

    def test_reserved_above_fff(self):
        """0x1000+ → reserved codes。"""
        assert "reserved codes" in _command_name(0x1000)
        assert "reserved codes" in _command_name(0xFFFF)

    def test_reserved_9_to_ff(self):
        """0x9..0xFF → reserved codes。"""
        assert "reserved codes" in _command_name(0x9)
        assert "reserved codes" in _command_name(0xFF)

    def test_format(self):
        result = _command_name(0x0003)
        assert result == "3 (send HDR frame)"

class TestFixedBodyLen:
    def test_data_layout(self):
        layout = get_layout("data")
        # 缺省: FLAGS(2) + phasor(3×2×4=24) + freq(2) + dfreq(2) + analog(1×2=2) + digital(1×2=2) = 34
        expected = _fixed_body_len(layout)
        assert expected == 34

    def test_header_layout(self):
        layout = get_layout("header")
        # STS(2) + SIZE(2) + CMD(2) = 6
        assert _fixed_body_len(layout) == 6

    def test_command_layout(self):
        layout = get_layout("command")
        # command(2) = 2
        assert _fixed_body_len(layout) == 2

    def test_config_returns_none(self):
        """CONFIG 有 count_from → 自描述 → None。"""
        layout = get_layout("config_1")
        assert _fixed_body_len(layout) is None
        layout2 = get_layout("config_2")
        assert _fixed_body_len(layout2) is None

class TestTailLabel:
    def test_extended_frame(self):
        label = _tail_label(framing.FT_COMMAND, {"command": CMD_EXTENDED_FRAME})
        assert label == "扩展体(CMDWORD)"

    def test_other_command(self):
        label = _tail_label(framing.FT_COMMAND, {"command": 0x0001})
        assert label == "体(多余字节)"

    def test_non_command_frame(self):
        label = _tail_label(framing.FT_DATA, {"command": CMD_EXTENDED_FRAME})
        assert label == "体(多余字节)"

class TestFormatting:
    def test_names_text_empty(self):
        assert _names_text(b"") == "（空）"

    def test_names_text_single_cell(self):
        raw = b"PH0             "  # 16 字节
        assert _names_text(raw) == '"PH0             "'

    def test_names_text_multiple_cells(self):
        raw = b"PH0             PH1             "
        result = _names_text(raw)
        assert '"PH0             "' in result
        assert '"PH1             "' in result
        assert ", " in result

    def test_format_bytes(self):
        assert _format(b"\x01\x02\x03") == "01 02 03"

    def test_format_list(self):
        assert _format([10, 20, 30]) == "10, 20, 30"

    def test_format_int(self):
        assert _format(42) == "42"

    def test_label_known(self):
        assert _label("timebase") == "分数秒分辨率"
        assert _label("flags") == "FLAGS"

    def test_label_unknown_falls_through(self):
        assert _label("unknown_xyz") == "unknown_xyz"

    def test_utc_format(self):
        result = _utc(1217606479)
        assert result == "2008-08-01 16:01:19 UTC"

    def test_named_code_in_table(self):
        assert _named_code({1: "One"}, 1) == "1 (One)"

    def test_named_code_not_in_table(self):
        assert _named_code({1: "One"}, 9) == "9"

class TestDegradation:
    def test_wrong_sync_byte(self):
        frame = b"\xbb\x51\x00\x12\x00\xf1" + b"\x00" * 10
        view = _inspect("data", frame)
        assert view.summary.startswith("解析失败：同步字不是 0xAA")

    def test_too_short_header(self):
        frame = b"\xaa\x01"
        view = _inspect("data", frame)
        assert view.summary.startswith("解析失败：")
        assert "公共头过短" in view.summary

    def test_frsize_exceeds_actual(self):
        """frsize > 实际长度 → ValueError → 解析失败。"""
        frame = bytearray(20)
        frame[0] = 0xAA
        frame[1] = 0x01  # DATA v1
        frame[2:4] = (100).to_bytes(2, "big")  # 声明 100 但实际只有 20
        view = _inspect("data", bytes(frame))
        assert view.summary.startswith("解析失败：frsize 撒谎")

    def test_frsize_below_minimum(self):
        """frsize < MIN_FRAME_LEN → 解析失败。"""
        frame = bytearray(16)
        frame[0] = 0xAA
        frame[1] = 0x01
        frame[2:4] = (10).to_bytes(2, "big")  # 声明 10 < MIN(16)
        view = _inspect("data", bytes(frame))
        assert "解析失败" in view.summary
        assert "不足" in view.summary

    def test_non_deep_type_shows_raw_body(self):
        """帧型 6（非 DEEP_TYPES 成员）→ 体只给原始字节。"""
        frame = framing.build_frame(6, b"\xde\xad\xbe\xef")
        view = _inspect("data", frame)
        assert "tshark 不深解" in view.summary
        assert "体(原始)" in _names(view)
        assert "de ad be ef" in _value(view, "体(原始)")

    def test_body_shorter_than_layout(self):
        """体短于布局期望 → DecodeError → 体(原始) + 失败注记。"""
        # DATA 布局需要 34 字节体，给 10 字节
        frame = bytearray(16 + 10 + 2)
        frame[0] = 0xAA
        frame[1] = 0x01  # DATA v1
        frame[2:4] = (28).to_bytes(2, "big")  # frsize=28 → body_len=10
        frame[4:6] = (241).to_bytes(2, "big")
        # soc/timeqal/fracsec 填零
        # body 10 bytes
        frame[14:24] = b"\x00" * 10
        # CRC 随意
        frame[24:26] = b"\x00\x00"
        view = _inspect("data", bytes(frame))
        assert "解析失败" in view.summary
        assert "体(原始)" in _names(view)

    def test_body_with_just_two_bytes_still_parses(self):
        """体只有 2 字节（满足 MIN_FRAME_LEN）但 HEADER 布局需要 6 → 降级为原始字节。"""
        frame = bytearray(20)
        frame[0] = 0xAA
        frame[1] = 0x11  # HEADER v1
        frame[2:4] = (20).to_bytes(2, "big")  # frsize=20 → body_len=2
        frame[4:6] = (241).to_bytes(2, "big")
        frame[6:14] = b"\x00" * 8
        frame[14:16] = b"\xAB\xCD"  # 2-byte body
        frame[16:18] = b"\x00\x00"  # CRC
        frame[18:20] = b"\x00\x00"
        frame[2:4] = (len(frame)).to_bytes(2, "big")
        crc = framing.crc16(bytes(frame[:len(frame)-2]))
        frame[len(frame)-2:] = crc.to_bytes(2, "big")
        view = _inspect("header", bytes(frame))
        # 不会“解析失败”因为帧结构合法，只是体短于布局需要
        assert not view.summary.startswith("解析失败")

class TestException:
    def test_status_nonzero_is_exception(self, adapter):
        view = _view(adapter, "data_frame", "exception")
        assert view.is_exception is True

    def test_exception_code_matches_status(self, adapter):
        """exception 变体压 status=3 → exception_code=3。"""
        view = _view(adapter, "data_frame", "exception")
        assert view.exception_code == 3

    def test_sync_nonzero_is_exception(self):
        """sync=1 也算异常。"""
        flags = build_data_flags(sync=1, status=0)
        # 手工拼一帧 DATA，FLAGS 在体最前 2 字节
        body = flags.to_bytes(2, "big") + b"\x00" * 32  # 凑够 34 字节
        frame = framing.build_frame(framing.FT_DATA, body)
        view = _inspect("data", frame)
        assert view.is_exception is True
        # sync=1 but status=0 → exception_code=None (status or None)
        assert view.exception_code is None

    def test_normal_data_not_exception(self, adapter):
        view = _view(adapter, "data_frame", "normal")
        assert view.is_exception is False
        assert view.exception_code is None

    def test_command_not_exception(self, adapter):
        """命令帧的 illegal_fc 不用 DATA 的异常判定。"""
        view = _view(adapter, "data_transmission_off", "illegal_fc")
        # COMMAND 帧不走 status/sync 判定
        assert view.is_exception is False

    def test_status_and_sync_both_nonzero(self):
        """status≠0 优先给出 exception_code。"""
        flags = build_data_flags(status=2, sync=1)
        body = flags.to_bytes(2, "big") + b"\x00" * 32
        frame = framing.build_frame(framing.FT_DATA, body)
        view = _inspect("data", frame)
        assert view.is_exception is True
        assert view.exception_code == 2  # status or None → 2

class TestChecksum:
    def test_good_checksum(self, adapter):
        view = _view(adapter, "data_frame")
        cv = _value(view, "校验和")
        assert "相符" in cv

    def test_bad_checksum(self):
        """篡改一字节 → CRC 不符。"""
        frame = bytearray(DATA_NORMAL)
        frame[14] ^= 0xFF
        view = _inspect("data", bytes(frame))
        cv = _value(view, "校验和")
        assert "不符" in cv
        assert "期望" in cv

class TestAllOperationsPreview:
    def test_every_op_variant_previews_without_failure(self, adapter):
        """11 个操作 × 全部变体 → 不能"解析失败"。"""
        for name, entry in adapter.catalog.operations.items():
            for variant in entry.variants:
                operation = Operation(op=name, variant=Variant(variant))
                ctx = BuildContext(transaction_id=1, unit_id=241, transport="udp", seed=1)
                frame = adapter.build(operation, ctx)
                view = adapter.inspect(name, frame.payload, ctx, DIR)
                assert not view.summary.startswith("解析失败"), (name, variant)
                # 至少给出头字段
                assert "同步字" in _names(view), (name, variant)

    def test_direction_irrelevant(self, adapter):
        """⚠️ C37.118 是单向流，direction 不影响输出。"""
        name = "c37118.data_frame"
        operation = Operation(op=name, variant=Variant("normal"))
        ctx = BuildContext(transaction_id=1, unit_id=241, transport="udp", seed=1)
        frame = adapter.build(operation, ctx)
        v1 = adapter.inspect(name, frame.payload, ctx, "request")
        v2 = adapter.inspect(name, frame.payload, ctx, "response")
        assert v1.summary == v2.summary
        assert v1.fields == v2.fields

class TestBodyFieldsShallow:
    def test_not_deep_nonempty_body(self):
        layout = get_layout("data")
        body = b"\xde\xad"
        fields, err = _body_fields(layout, framing.FT_CONFIG_3, body, deep=False)
        assert err is None
        assert len(fields) == 1
        assert fields[0].name == "体(原始)"
        assert "de ad" in fields[0].value

    def test_not_deep_empty_body(self):
        layout = get_layout("data")
        fields, err = _body_fields(layout, framing.FT_CONFIG_3, b"", deep=False)
        assert fields == []
        assert err is None

class TestChecksumCoverage:
    def test_crc_uses_declared_length(self):
        """frsize 谎报短时，CRC 覆盖按声明范围。"""
        # 把 DATA 的 frsize 改小 → trailing > 0
        frame = bytearray(DATA_NORMAL)
        declared = 40
        frame[2:4] = declared.to_bytes(2, "big")
        view = _inspect("data", bytes(frame))
        # 校验和按声明 40 算，存储值取物理段尾 → 不符
        cv = _value(view, "校验和")
        assert "不符" in cv


# ================= 源：自研 C37.118 PMU（live 服务端） =================

#: 装置侧的裁决核心 :meth:`PmuDevice.answer` 是纯函数式的：一帧命令进、若干帧
#: 发布的字节出。开流状态与自检故障挂在 :class:`PdcLink` 上（一条 TCP 连接 = 一个
#: PDC 订阅），配置表与时钟挂在 :class:`PmuState` 上（设备全局），所以要看「上一条
#: 命令的效果」就得复用同一个 link。


def _svc_op(name: str, variant: Variant = Variant.NORMAL, **params: Any) -> Operation:
    return Operation(op=f"c37118.{name}", variant=variant, params=params)


def _svc_build(op: Operation) -> bytes:
    return get_adapter("c37118").build(op, BuildContext(transport="tcp", seed=1)).payload


def _cmd(name: str, **params: Any) -> bytes:
    """本仓 codec 造的一帧命令（客户端要发出去的就是它）。"""
    return _svc_build(_svc_op(name, **params))


def _raw_command(word: int, *, idcode: int = 241, body: bytes | None = None) -> bytes:
    """不经 catalog 直接拼一帧命令（测未实装的命令字与怪 idcode）。"""
    return framing.build_frame(
        framing.FT_COMMAND, body if body is not None else int(word).to_bytes(2, "big"), idcode=idcode
    )


def _pmu(**overrides: Any) -> server.PmuDevice:
    return server.PmuDevice(server.PmuState.factory_reset(get_adapter("c37118"), **overrides))


def _ask(device: server.PmuDevice, raw: bytes, link: server.PdcLink) -> list[bytes]:
    return device.answer(raw, link)[1]


def _ask_one(device: server.PmuDevice, raw: bytes, link: server.PdcLink) -> bytes:
    frames = _ask(device, raw, link)
    assert len(frames) == 1, [bytes(raw).hex() for raw in frames]
    return frames[0]


def _facts(frame: bytes) -> dict[str, Any]:
    info = dict(framing.parse_frame(frame))
    info["body"] = bytes(info["body"])
    return info


def _flags(frame: bytes) -> dict[str, int]:
    return parse_data_flags(int.from_bytes(_facts(frame)["body"][:2], "big"))


def _recv_pmu(sock: socket.socket, want: int, timeout: float = 3.0) -> list[bytes]:
    """收满 ``want`` 帧；等不满就把已收到的那些交回去（沉默档要的就是这个）。"""
    buffer = bytearray()
    frames: list[bytes] = []
    sock.settimeout(timeout)
    while len(frames) < want:
        try:
            chunk = sock.recv(65535)
        except (TimeoutError, OSError):
            break
        if not chunk:
            break
        buffer += chunk
        try:
            frames += framing.take_frames(buffer)
        except ValueError:
            buffer.clear()
    return frames


def _started_server(**overrides: Any) -> server.C37118PmuServer:
    device = server.C37118PmuServer(host="127.0.0.1", port=0, **overrides)
    return device.start()


# ---- TCP 分帧 ----


def test_take_frames_cuts_a_segment_holding_two_frames():
    """一个段里两帧：按 frsize 切开，一条也不能剩。"""
    buffer = bytearray(_raw_command(server.CMD_DATA_ON) + _raw_command(server.CMD_GET_HEADER))
    frames = framing.take_frames(buffer)
    assert [len(raw) for raw in frames] == [18, 18]
    assert buffer == b""


def test_take_frames_keeps_a_split_frame_in_the_buffer():
    """被段边界切断的帧不是错，只是没收完：剩下的字节得留着等下一批。"""
    raw = _cmd("get_config_frame_2")
    buffer = bytearray(raw[:10])
    assert framing.take_frames(buffer) == []
    assert len(buffer) == 10
    buffer += raw[10:]
    assert framing.take_frames(buffer) == [raw]
    assert buffer == b""


def test_take_frames_reports_a_lying_length_field():
    """frsize 小于最小帧就是撒谎：不猜帧边界，交给调用方清缓冲重找。"""
    buffer = bytearray(_raw_command(server.CMD_DATA_ON))
    buffer[2:4] = (6).to_bytes(2, "big")
    with pytest.raises(ValueError, match="frsize 撒谎"):
        framing.take_frames(buffer)


def test_take_frames_reports_a_foreign_sync_word():
    buffer = bytearray(framing.build_frame(framing.FT_COMMAND, b"\x00\x02"))
    buffer[0] = 0x00
    with pytest.raises(ValueError, match="同步字"):
        framing.take_frames(buffer)


def test_take_frames_on_a_short_head_is_not_an_error():
    """连公共头都没收齐：留着，不抛。"""
    buffer = bytearray(b"\xaa\x41")
    assert framing.take_frames(buffer) == []
    assert bytes(buffer) == b"\xaa\x41"


# ---- 出厂表来自 catalog ----


def test_the_factory_table_comes_from_the_catalog_defaults():
    """设备的出厂值与合成预期同源：地址、形状、发布节奏都读自那三张表。"""
    state = server.PmuState.factory_reset(get_adapter("c37118"))
    assert state.address == 241
    assert state.shape() == {
        "num_phasors": 3, "cfgdatfw": 2, "num_analog": 1, "num_digital": 1,
    }
    assert state.config["fom"] == 50 and state.config["timebase"] == 1_000_000
    assert state.soc == server.DEFAULT_SOC and state.fracsec == 0


def test_the_content_tables_do_not_carry_shape_or_time_knobs():
    """测量表与 HEADER 表只留内容：形状归配置表、时标归设备时钟。

    catalog 的 DATA 缺省表里既带着 ``num_phasors`` 也带着 ``soc``，直接拿来造帧会
    把设备自己的配置表与时钟盖掉 —— 那两条正是这个断言在守的东西。
    """
    state = server.PmuState.factory_reset(get_adapter("c37118"))
    for table in (state.measurements, state.header):
        assert set(table).isdisjoint(set(layouts.SHAPE_PARAMS) | set(FRAME_KNOBS))


def test_overrides_reach_the_devices_own_tables():
    state = server.PmuState.factory_reset(
        get_adapter("c37118"), address=60, config={"station_name": "OTHER"}
    )
    assert state.address == 60
    assert state.config["station_name"] == "OTHER"


# ---- 时钟 ----


def test_each_published_frame_advances_the_clock_by_one_transmission_interval():
    """步长 = timebase / FOM = 20 ms：装置每发一帧推一拍，不看请求。"""
    state = server.PmuState.factory_reset(get_adapter("c37118"))
    stamps = [state.tick()["fracsec"] for _ in range(3)]
    assert stamps == [20_000, 40_000, 60_000]
    assert state.published == 3


def test_the_clock_rolls_over_into_the_next_utc_second():
    state = server.PmuState(soc=1_000, fracsec=990_000, config={"fom": 50, "timebase": 1_000_000})
    stamp = state.tick()
    assert stamp == {"idcode": state.address, "soc": 1_001, "fracsec": 10_000}


def test_the_device_time_stamps_the_published_frame_itself():
    """场景顶到 ``fracsec`` 也落不进链路上那一帧：时标只认设备时钟。"""
    device = _pmu()
    link = device.link()
    first = _facts(_ask_one(device, _cmd("data_transmission_on"), link))
    second = _facts(_ask_one(device, _cmd("data_transmission_on"), link))
    assert int(second["fracsec"]) - int(first["fracsec"]) == 20_000


# ---- 受理判定 ----


@pytest.mark.parametrize(
    ("name", "word", "publish", "served"),
    [
        ("data_transmission_off", 1, None, True),
        ("data_transmission_on", 2, "data", True),
        ("get_header_frame", 3, "header", True),
        ("get_config_frame_1", 4, "config_1", True),
        ("get_config_frame_2", 5, "config_2", True),
        ("get_config_frame_3", 6, None, False),
        ("extended_frame", 8, None, False),
    ],
)
def test_the_command_table_matches_the_words_tshark_reads(name, word, publish, served):
    """七个命令字的受理表，逐字对照 ``synphasor.command`` 念出来的那些名字。"""
    device = _pmu()
    decision, info = server.parse_command(_cmd(name), device.state)
    assert server.command_word(info) == word
    assert decision.served is served
    assert decision.publish == publish
    assert decision.reason


def test_a_frame_that_is_not_a_command_is_ignored():
    device = _pmu()
    raw = framing.build_frame(framing.FT_DATA, b"\x00\x00" * 20, idcode=241)
    decision, _info = server.parse_command(raw, device.state)
    assert decision.served is False
    assert "帧型" in decision.reason
    assert _ask(device, raw, device.link()) == []


def test_a_frame_to_another_stream_source_is_ignored():
    """idcode 不是本装置也不是广播：这条命令不是对我说的。"""
    device = _pmu()
    decision, _info = server.parse_command(_raw_command(server.CMD_DATA_ON, idcode=60), device.state)
    assert decision.served is False
    assert "既不是本装置" in decision.reason


def test_the_broadcast_stream_source_is_accepted():
    """65535 = 「广播到本链路上所有 PMU」；边界变体顶到上界恰好落在这一档。"""
    device = _pmu()
    link = device.link()
    decision, _info = server.parse_command(
        _raw_command(server.CMD_GET_HEADER, idcode=server.BROADCAST_IDCODE), device.state
    )
    assert decision.served is True
    assert len(_ask(device, _raw_command(server.CMD_GET_HEADER, idcode=65535), link)) == 1


def test_an_undefined_command_word_stays_silent():
    """保留码与用户自定义区间都没有定义动作 → 不回话，也不改状态。"""
    device = _pmu()
    link = device.link()
    for word in (0x0000, 0x0007, 0x0100, 0x1000, 0xFFFF):
        decision, _info = server.parse_command(_raw_command(word), device.state)
        assert decision.served is False, hex(word)
        assert _ask(device, _raw_command(word), link) == []
    assert (link.transmitting, link.faulted) == (False, False)


def test_a_truncated_command_body_is_refused_not_raised():
    """读不出命令字就不能受理：一条也不能凭猜回话。"""
    with pytest.raises(ValueError, match="读不出"):
        server.command_word({"body": b"\x02"})
    device = _pmu()
    decision, _info = server.parse_command(
        framing.build_frame(framing.FT_COMMAND, b"\x02"), device.state
    )
    assert decision.served is False
    assert "不是合法的一帧" in decision.reason


def test_noise_that_is_not_a_frame_at_all_is_dropped():
    device = _pmu()
    decision, info = server.parse_command(b"\xaa\x41\x00", device.state)
    assert decision.served is False and info == {}
    assert "不是合法的一帧" in decision.reason


@pytest.mark.parametrize(
    ("word", "label"),
    [
        (1, "data transmission off"),
        (5, "send CFG-2 frame"),
        (6, "send CFG-3 frame"),
        (8, "extended frame"),
        (0x0007, "reserved codes"),
        (0x0123, "user designation"),
        (0x2000, "reserved codes"),
    ],
)
def test_command_labels_follow_what_tshark_reads_out(word: int, label: str):
    """命令字的说法逐字对齐 ``-G values`` 里 ``synphasor.command`` 那几张表。"""
    assert server.command_label(word) == label


# ---- 状态效果 ----


def test_the_extended_command_appends_its_four_byte_suffix():
    """CMD 8 是唯一带 CMDWORDN 尾缀的命令：帧长因此从 18 变 22 字节。"""
    raw = _cmd("extended_frame")
    info = _facts(raw)
    assert int(info["frsize"]) == len(raw) == 22
    assert len(info["body"]) == 6


def test_config_three_latches_a_self_test_fault_on_that_link_only():
    """本装置没有 CONFIG-3：不回话，但这一路 PDC 之后的 DATA 自报不可信。"""
    device = _pmu()
    unlucky = device.link()
    other = device.link()
    assert _ask(device, _cmd("get_config_frame_3"), unlucky) == []
    assert unlucky.faulted is True and other.faulted is False
    flags = _flags(_ask_one(device, _cmd("data_transmission_on"), unlucky))
    assert (flags["status"], flags["sync"]) == (server.FAULT_STATUS, server.FAULT_SYNC)
    clean = _flags(_ask_one(device, _cmd("data_transmission_on"), other))
    assert (clean["status"], clean["sync"]) == (0, 0)


def test_a_faulty_data_frame_also_loses_time_quality():
    """自报不可信的帧不能再声称时钟锁定：TIMEQAL 换成 0x0F。"""
    device = _pmu()
    link = device.link()
    device.answer(_cmd("get_config_frame_3"), link)
    info = _facts(_ask_one(device, _cmd("data_transmission_on"), link))
    assert int(info["timeqal"]) & framing.TQ_CODE_MASK == framing.TQ_CLOCK_FAILURE
    assert int(info["timequalindic"]) != framing.TQ_NORMAL


def test_stopping_the_stream_clears_the_latched_fault():
    """CMD 1 是「停流」，真装置把它当作一次重新整备：故障一并清掉。"""
    device = _pmu()
    link = device.link()
    device.answer(_cmd("get_config_frame_3"), link)
    assert link.faulted is True
    assert _ask(device, _cmd("data_transmission_off"), link) == []
    assert (link.faulted, link.transmitting) == (False, False)
    assert _flags(_ask_one(device, _cmd("data_transmission_on"), link))["status"] == 0


def test_the_header_frame_points_back_at_the_command_that_asked_for_it():
    """HEADER 的体是 STS / SIZE / CMD 三个 16 位字，CMD 填的就是把它要来的那条命令号。"""
    device = _pmu()
    frame = _ask_one(device, _cmd("get_header_frame"), device.link())
    assert _facts(frame)["body"][4:6] == server.CMD_GET_HEADER.to_bytes(2, "big")


def test_the_published_data_frame_follows_the_devices_own_config_table():
    """DATA 不自描述规模：形状只能来自配置表，改表就得改帧长。"""
    device = _pmu()
    link = device.link()
    before = len(_ask_one(device, _cmd("data_transmission_on"), link))
    device.state.config["num_phasors"] = 1
    after = _ask_one(device, _cmd("data_transmission_on"), link)
    info = _facts(after)
    assert int(info["frsize"]) == len(after) < before
    assert int(info["checksum"]) == int(info["crc_expected"])


@pytest.mark.parametrize(
    ("name", "frtype", "length"),
    [
        ("data_transmission_on", framing.FT_DATA, 50),
        ("get_header_frame", framing.FT_HEADER, 22),
        ("get_config_frame_1", framing.FT_CONFIG_1, 394),
        ("get_config_frame_2", framing.FT_CONFIG_2, 394),
    ],
)
def test_published_frames_are_self_consistent(name: str, frtype: int, length: int):
    """四种发布帧的帧型与长度对得上，CRC 覆盖自己写出来的那个 frsize。"""
    device = _pmu()
    info = _facts(_ask_one(device, _cmd(name), device.link()))
    assert int(info["frtype"]) == frtype
    assert int(info["frsize"]) == length
    assert int(info["checksum"]) == int(info["crc_expected"])


def test_the_device_never_invents_frames_for_a_refused_command():
    """没受理的命令一个字节都不发：这套协议里「不实行」的形态就是沉默。"""
    device = _pmu()
    link = device.link()
    decision, frames = device.answer(_cmd("get_config_frame_3"), link)
    assert decision.served is False and frames == []
    assert device.state.published == 0


# ---- 真监听 ----


def test_the_device_answers_a_real_tcp_connection():
    device = _started_server()
    try:
        with socket.create_connection(("127.0.0.1", device.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(_cmd("get_config_frame_2"))
            info = _facts(_recv_pmu(sock, 1)[0])
            assert int(info["frtype"]) == framing.FT_CONFIG_2
            assert int(info["idcode"]) == device.state.address
            sock.sendall(_cmd("data_transmission_on"))
            assert int(_facts(_recv_pmu(sock, 1)[0])["frtype"]) == framing.FT_DATA
    finally:
        device.stop()


def test_the_tcp_stream_is_cut_at_the_length_field_not_at_the_segment():
    device = _started_server()
    try:
        with socket.create_connection(("127.0.0.1", device.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(_cmd("get_header_frame") + _cmd("get_config_frame_1"))
            header, config = _recv_pmu(sock, 2)
        assert int(_facts(header)["frtype"]) == framing.FT_HEADER
        assert int(_facts(config)["frtype"]) == framing.FT_CONFIG_1
    finally:
        device.stop()


def test_a_half_frame_stays_buffered_until_the_rest_arrives():
    device = _started_server()
    try:
        raw = _cmd("get_config_frame_2")
        with socket.create_connection(("127.0.0.1", device.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(raw[:7])
            sock.sendall(raw[7:])
            assert int(_facts(_recv_pmu(sock, 1)[0])["frtype"]) == framing.FT_CONFIG_2
    finally:
        device.stop()


def test_a_lying_frame_does_not_take_the_listener_down():
    """frsize 撒谎就丢掉重找：下一帧真命令还得照样受理。"""
    device = _started_server()
    try:
        bad = bytearray(_raw_command(server.CMD_GET_HEADER))
        bad[2:4] = (6).to_bytes(2, "big")
        with socket.create_connection(("127.0.0.1", device.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(bytes(bad))
            sock.sendall(_cmd("get_config_frame_1"))
            assert int(_facts(_recv_pmu(sock, 1)[0])["frtype"]) == framing.FT_CONFIG_1
    finally:
        device.stop()


def test_each_connection_keeps_its_own_subscription():
    """一条连接 = 一个 PDC：另一台数据中心看不到这一台锁存的故障。"""
    device = _started_server()
    try:
        with socket.create_connection(("127.0.0.1", device.port), timeout=3.0) as first, \
                socket.create_connection(("127.0.0.1", device.port), timeout=3.0) as second:
            first.settimeout(3.0)
            second.settimeout(3.0)
            first.sendall(_cmd("get_config_frame_3"))
            assert not _recv_pmu(first, 1, timeout=0.6)
            second.sendall(_cmd("data_transmission_on"))
            assert _flags(_recv_pmu(second, 1)[0])["status"] == 0
            first.sendall(_cmd("data_transmission_on"))
            assert _flags(_recv_pmu(first, 1)[0])["status"] == server.FAULT_STATUS
    finally:
        device.stop()


def test_a_silent_client_hanging_up_does_not_take_the_listener_down():
    device = _started_server()
    try:
        rude = socket.create_connection(("127.0.0.1", device.port), timeout=3.0)
        rude.close()
        with socket.create_connection(("127.0.0.1", device.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(_cmd("get_header_frame"))
            assert _recv_pmu(sock, 1)
    finally:
        device.stop()


def test_describe_reports_the_devices_own_table():
    device = _started_server()
    try:
        facts = device.describe()
        assert facts["backend"] == "icsgen 自研"
        assert facts["transports"] == ["tcp"]
        assert facts["tcp_port"] == device.port > 0
        assert facts["commands"] == sorted(server._COMMANDS)
        assert facts["silent_commands"] == [server.CMD_GET_CONFIG_3, server.CMD_EXTENDED]
        assert facts["address"] == 241 and facts["fom"] == 50
        assert facts["peer_links"] == []
    finally:
        device.stop()


def test_describe_lists_the_links_that_are_currently_open():
    device = _started_server()
    try:
        with socket.create_connection(("127.0.0.1", device.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(_cmd("get_config_frame_3"))
            _recv_pmu(sock, 1, timeout=0.6)
            assert device.describe()["peer_links"][0]["faulted"] is True
        assert device.describe()["published_frames"] >= 0
    finally:
        device.stop()


def test_describe_before_start_reports_the_requested_port():
    device = server.C37118PmuServer(host="127.0.0.1", port=14712)
    assert device.port == 14712
    assert device.describe()["peer_links"] == []


def test_stopping_an_unstarted_device_is_harmless():
    server.C37118PmuServer(host="127.0.0.1", port=0).stop()


def test_the_link_table_is_cleared_when_the_device_stops():
    device = _started_server()
    sock = socket.create_connection(("127.0.0.1", device.port), timeout=3.0)
    sock.sendall(_cmd("get_header_frame"))
    _recv_pmu(sock, 1)
    assert len(device.describe()["peer_links"]) == 1
    device.stop()
    sock.close()
    assert device.describe()["peer_links"] == []


# ================= 源：C37.118 live 端点 =================

#: 端点这一层的选路、前置、帧事实、偏差说法全是纯函数，指向环回就能校；只有「整会
#: 话」那一组才现起一台真 PMU 走真套接字（不建命名空间）。


def _live_ctx(
    slot: str = "",
    dport: int = server.DEFAULT_PORT,
    transport: str = "tcp",
    with_adapter: bool = True,
) -> live_endpoint.LiveContext:
    topo = Topology(
        netns="icsgen-test",
        host_iface="ifinstest",
        device_iface="dc37118test",
        src_ip="127.0.0.1",
        dst_ip="127.0.0.1",
        mac_src="02:00:00:00:00:01",
        mac_dst="02:00:00:00:00:02",
    )
    spec = TransportSpec(kind=transport, dport=dport, src_ip="127.0.0.1", dst_ip="127.0.0.1")
    return live_endpoint.LiveContext(
        topology=topo,
        spec=spec,
        build=BuildContext(transport=transport, seed=1),
        adapter=get_adapter("c37118") if with_adapter else None,
        slot=slot,
    )


def _live_op(name: str, variant: Variant = Variant.NORMAL, **params: Any) -> Operation:
    return Operation(op=f"c37118.{name}", variant=variant, params=params)


def _wire(name: str, variant: Variant = Variant.NORMAL, **params: Any) -> bytes:
    """客户端要压上线的那一帧命令（端点自己走的造帧路径，不是另拼一份）。"""
    return c37118_endpoint._frame_for(_live_ctx(), _live_op(name, variant, **params))


def _device_frame(name: str, variant: Variant = Variant.NORMAL) -> bytes:
    """装置真发出来的那一帧：走纯函数裁决核心，不开套接字。"""
    provoking = {
        "data_frame": "data_transmission_on",
        "header_frame": "get_header_frame",
        "config_frame_1": "get_config_frame_1",
        "config_frame_2": "get_config_frame_2",
    }[name]
    device = _pmu()
    link = device.link()
    if variant is Variant.EXCEPTION:
        # 故障锁存的真实来源：先要一份 CONFIG-2，再问一份本装置没有的 CONFIG-3
        _ask(device, _cmd("get_config_frame_2"), link)
        _ask(device, _cmd("get_config_frame_3"), link)
    frames = _ask(device, _cmd(provoking), link)
    assert frames, (name, variant)
    return frames[0]


# ---- 选路与契约 ----


def test_the_endpoint_claims_tcp_and_nothing_else():
    endpoint = c37118_endpoint.C37118Endpoint()
    assert (endpoint.protocol, tuple(endpoint.transports)) == ("c37118", ("tcp",))
    assert endpoint.supports("tcp") is True
    for transport in ("udp", "serial", "l2"):
        assert endpoint.supports(transport) is False, transport


def test_the_endpoint_is_registered_under_its_protocol_name():
    assert isinstance(live_endpoint.get_endpoint("c37118"), c37118_endpoint.C37118Endpoint)
    assert live_endpoint.require_endpoint("c37118", "tcp").protocol == "c37118"


def test_udp_is_refused_with_an_actionable_sentence():
    """UDP 4713 上只有发布方向、没有请求方：宁可报错给出可执行提示，也不静默回退。"""
    with pytest.raises(live_endpoint.LiveUnavailableError, match="不覆盖传输") as caught:
        live_endpoint.require_endpoint("c37118", "udp")
    assert "--mode synthetic" in str(caught.value)


def test_the_capture_filter_narrows_by_address_and_port_only():
    """过滤器只按五元组收窄：帧内容筛会把真 ACK、窗口更新挡在窗口外。"""
    endpoint = c37118_endpoint.C37118Endpoint()
    ctx = _live_ctx()
    text = endpoint.bpf(_live_op("get_header_frame"), ctx.topology, ctx.spec)
    assert text == f"tcp and port {server.DEFAULT_PORT} and host 127.0.0.1 and host 127.0.0.1"
    assert "aa" not in text
    assert endpoint.bpf(None, ctx.topology, ctx.spec) == text


def test_the_slot_comes_from_the_endpoint_through_the_contract_helper():
    """`session_slot` 是 runner 实际调的那一层，不是模块函数本身。"""
    endpoint = c37118_endpoint.C37118Endpoint()
    spec = _live_ctx().spec
    assert live_endpoint.endpoint_slot(endpoint, _live_op("data_frame"), spec) == "stream"
    assert live_endpoint.endpoint_slot(endpoint, _live_op("get_header_frame"), spec) == ""


@pytest.mark.parametrize(
    ("name", "variant", "slot"),
    [
        ("get_header_frame", "normal", ""),
        ("get_header_frame", "boundary", ""),
        ("get_config_frame_1", "normal", ""),
        ("get_config_frame_2", "normal", ""),
        ("data_transmission_off", "normal", ""),
        ("data_transmission_on", "normal", "stream"),
        ("data_frame", "normal", "stream"),
        ("data_frame", "boundary", "stream"),
        ("data_frame", "exception", "fault"),
        ("header_frame", "normal", "stream"),
        ("config_frame_1", "normal", "stream"),
        ("config_frame_2", "normal", "stream"),
        ("get_config_frame_3", "normal", "nosupport"),
        ("extended_frame", "boundary", "nosupport"),
        ("get_header_frame", "illegal_fc", "reserved"),
        ("data_transmission_on", "illegal_fc", "reserved"),
        ("get_config_frame_3", "illegal_fc", "reserved"),
        ("extended_frame", "illegal_fc", "reserved"),
        ("data_frame", "illegal_fc", "stream"),
    ],
)
def test_every_operation_lands_on_the_connection_its_shape_needs(
    name: str, variant: str, slot: str
):
    """同一命令字在不同会话状态下给出不同帧，槽位就是为这一件事存在的。"""
    got = c37118_endpoint._slot_for(_live_op(name, Variant(variant)))
    assert got == slot, name
    assert got in c37118_endpoint._PRELUDES, got


def test_a_reserved_command_word_is_reserved_whichever_command_it_replaces():
    """保留码 0x0007 在任何命令上都是「没定义动作」，与它原本替的是哪条无关。"""
    for name in ("data_transmission_off", "get_config_frame_1", "get_config_frame_3", "extended_frame"):
        got = c37118_endpoint._slot_for(_live_op(name, Variant.ILLEGAL_FC))
        assert got == c37118_endpoint.SLOT_RESERVED, name


def test_the_device_side_illegal_variant_keeps_the_config_bearing_connection():
    """设备侧那四条换不出新形态（线上仍是逼问命令 + 装置帧），留在 stream 只为
    「带 DATA 的那一段 pcap 自带 CONFIG」这一条 —— tshark 对没有 CONFIG 的 DATA
    是整帧不深解且一条 expert 都不报。"""
    for name in ("data_frame", "header_frame", "config_frame_1", "config_frame_2"):
        got = c37118_endpoint._slot_for(_live_op(name, Variant.ILLEGAL_FC))
        assert got == c37118_endpoint.SLOT_STREAM, name


def test_the_prelude_is_matched_by_prefix_so_numbered_reuse_keeps_it():
    """不连续复用的槽位会被改名字（stream2、r2），前置得跟着原来那套。"""
    assert c37118_endpoint._prelude_for("stream2") == c37118_endpoint._prelude_for("stream")
    assert c37118_endpoint._prelude_for("fault3") == c37118_endpoint._prelude_for("fault")
    assert c37118_endpoint._prelude_for("r2") == c37118_endpoint._prelude_for("")
    assert c37118_endpoint._prelude_for("reserved2") == ()


def test_the_stream_prelude_is_the_config_that_makes_data_decodable():
    names = [name for name, _extra in c37118_endpoint._prelude_for("stream")]
    assert names == ["c37118.get_config_frame_2"]


def test_the_fault_prelude_is_a_real_config_plus_a_command_this_device_lacks():
    """异常形态只能由真命令铺出来：本装置没有 CONFIG-3，CMD 6 因此锁存自检故障。"""
    names = [name for name, _extra in c37118_endpoint._prelude_for("fault")]
    assert names == ["c37118.get_config_frame_2", "c37118.get_config_frame_3"]


def test_the_three_empty_preludes_are_still_three_connections():
    """前置都是空，但故障锁存与保留码不该跟别的会话共用一条连接。"""
    slots = (c37118_endpoint.SLOT_IDLE, c37118_endpoint.SLOT_UNSUPPORTED, c37118_endpoint.SLOT_RESERVED)
    assert len(set(slots)) == 3
    for slot in slots:
        assert c37118_endpoint._prelude_for(slot) == (), slot


# ---- 逼问帧与推流判定 ----


def test_the_four_device_side_frames_have_a_provoker_each():
    """catalog 把这四条做成装置发出的字节：live 里得换成真发得出去的那一问。"""
    assert set(c37118_endpoint._PROVOKERS) == {
        "c37118.data_frame",
        "c37118.header_frame",
        "c37118.config_frame_1",
        "c37118.config_frame_2",
    }
    assert c37118_endpoint._DEVICE_OPS == frozenset(c37118_endpoint._PROVOKERS)
    catalog = get_catalog("c37118").operations
    for name, (sent, extra, reason) in c37118_endpoint._PROVOKERS.items():
        assert name in catalog and sent in catalog, name
        assert extra == {} and reason, name
        assert c37118_endpoint._pushing(_wire(sent.removeprefix("c37118."))) is True, name


def test_a_provoker_reason_says_where_the_device_frame_was_recorded():
    for name, (_sent, _extra, reason) in c37118_endpoint._PROVOKERS.items():
        assert "other" in reason, name


def test_the_pushing_table_is_exactly_the_commands_that_publish_a_frame():
    assert c37118_endpoint._PUSHING == frozenset(
        {
            server.CMD_DATA_ON,
            server.CMD_GET_HEADER,
            server.CMD_GET_CONFIG_1,
            server.CMD_GET_CONFIG_2,
        }
    )
    for name in ("data_transmission_off", "get_config_frame_3", "extended_frame"):
        assert c37118_endpoint._pushing(_wire(name)) is False, name


def test_a_reserved_command_word_publishes_nothing():
    """保留码不发帧：这一问的窗口就该只有请求，等短窗就够。"""
    assert c37118_endpoint._pushing(_wire("get_header_frame", Variant.ILLEGAL_FC)) is False
    assert c37118_endpoint._frame_facts(_wire("get_header_frame", Variant.ILLEGAL_FC))["command"] == (
        RESERVED_COMMAND_CODE
    )


def test_the_provoker_shape_has_nothing_to_report_because_it_sends_the_default_command():
    for name, (sent, extra, _reason) in c37118_endpoint._PROVOKERS.items():
        shape = c37118_endpoint._provoking_shape(_live_ctx(), sent, extra)
        assert shape == {"sent_op": sent, "params": {}}, name


def test_a_shape_change_is_measured_against_the_catalog_default():
    """``from`` 取 catalog 缺省，不是顶完之后的值。"""
    shape = c37118_endpoint._provoking_shape(_live_ctx(), "c37118.get_header_frame", {"idcode": 1234})
    assert shape["params"]["idcode"] == {"from": 241, "to": 1234}


def test_a_byte_field_is_written_as_hex_instead_of_breaking_the_manifest():
    """metadata 会原样进 manifest.json：字节域照抄会让整份数据集落不了盘。"""
    shape = c37118_endpoint._provoking_shape(
        _live_ctx(), "c37118.get_header_frame", {"station_name": b"Qoder"}
    )
    assert shape["params"]["station_name"]["to"] == "0x516f646572"
    json.dumps(shape, ensure_ascii=False)
    assert c37118_endpoint._jsonable(b"\x01\x02") == "0x0102"
    assert c37118_endpoint._jsonable(7) == 7


# ---- 帧事实 ----


def test_the_command_frame_facts_name_the_command_word():
    facts = c37118_endpoint._frame_facts(_wire("get_config_frame_2"))
    assert facts["frtype"] == framing.FT_COMMAND
    assert facts["frame"] == c37118_endpoint._FRAME_NAMES[framing.FT_COMMAND]
    assert facts["frsize"] == 18 and facts["idcode"] == 241
    assert facts["command"] == server.CMD_GET_CONFIG_2
    assert facts["command_name"] == "send CFG-2 frame"
    assert facts["clock_locked"] is True and facts["crc_ok"] is True
    assert "status" not in facts, "只有 DATA 才带那两位「不可信」"


def test_the_data_frame_facts_carry_the_two_untrustworthy_bits():
    facts = c37118_endpoint._frame_facts(_device_frame("data_frame"))
    assert facts["frame"] == "Data Frame" and facts["frsize"] == 50
    assert (facts["status"], facts["sync"], facts["cfgchange"]) == (0, 0, 0)
    assert facts["crc_ok"] is True
    assert "command" not in facts, "装置发的帧里没有命令字，只有数据中心发的才有"


def test_a_faulted_device_writes_its_own_untrustworthiness_into_the_frame():
    """异常不靠字节掩盖：它是装置自检锁存后自报的，跟 tshark 那两条 Note 同源。"""
    facts = c37118_endpoint._frame_facts(_device_frame("data_frame", Variant.EXCEPTION))
    assert facts["status"] == server.FAULT_STATUS
    assert facts["sync"] == server.FAULT_SYNC
    assert facts["timeqal"] == server.FAULT_TIMEQAL
    assert facts["clock_locked"] is False


def test_the_data_flags_are_read_with_the_same_mask_the_inspector_uses():
    """同一个摄码不能写两份：端点读出的那三位得与 layouts 一致。"""
    raw = _device_frame("data_frame", Variant.EXCEPTION)
    body = framing.parse_frame(raw)["body"]
    assert c37118_endpoint._frame_facts(raw)["status"] == parse_data_flags(
        int.from_bytes(bytes(body)[:2], "big")
    )["status"]


@pytest.mark.parametrize(
    ("name", "frtype", "label", "size"),
    [
        ("header_frame", framing.FT_HEADER, "Header Frame", 22),
        ("config_frame_1", framing.FT_CONFIG_1, "Configuration Frame 1", 394),
        ("config_frame_2", framing.FT_CONFIG_2, "Configuration Frame 2", 394),
    ],
)
def test_the_frame_names_and_sizes_are_the_ones_tshark_prints(
    name: str, frtype: int, label: str, size: int
):
    facts = c37118_endpoint._frame_facts(_device_frame(name))
    assert facts["frtype"] == frtype and facts["frame"] == label
    assert facts["frsize"] == size
    assert c37118_endpoint._FRAME_NAMES[frtype] == label


def test_the_frame_type_table_covers_every_type_the_codec_can_emit():
    types = {
        framing.FT_DATA,
        framing.FT_HEADER,
        framing.FT_CONFIG_1,
        framing.FT_CONFIG_2,
        framing.FT_COMMAND,
        framing.FT_CONFIG_3,
    }
    assert set(c37118_endpoint._FRAME_NAMES) == types


def test_an_unknown_frame_type_is_named_by_number_instead_of_raising():
    raw = bytearray(_cmd("get_header_frame"))
    raw[1] = (6 << 4) | (raw[1] & 0x0F)
    facts = c37118_endpoint._frame_facts(bytes(raw))
    assert facts["frtype"] == 6 and facts["frame"] == "未知帧型(6)"


def test_a_broken_crc_is_recorded_rather_than_thrown_away():
    raw = bytearray(_device_frame("data_frame"))
    raw[20] ^= 0xFF
    facts = c37118_endpoint._frame_facts(bytes(raw))
    assert facts["crc_ok"] is False
    assert facts["frtype"] == framing.FT_DATA, "帧还是那一帧，只是校验不上了"


def test_the_facts_survive_bytes_they_cannot_parse():
    """畸形成分是数据集的一部分，解释器不能因为读到一帧怪东西就把整次生成抹掉。"""
    facts = c37118_endpoint._frame_facts(b"nonsense")
    assert "同步字" in facts["unparsed"] and facts["head"] == b"nonsense".hex()


def test_a_frame_shorter_than_a_header_is_still_named():
    facts = c37118_endpoint._frame_facts(b"\xaa\x00")
    assert "公共头过短" in facts["unparsed"] and facts["head"] == "aa00"


# ---- 偏差说法 ----


def test_the_byte_diff_names_offsets_and_lengths():
    assert c37118_endpoint._byte_diff(b"\x01\x02", b"\x01\x02") == "逐位一致"
    assert c37118_endpoint._byte_diff(b"\x01\x02", b"\x01\x07") == "1 0x02→0x07"
    assert c37118_endpoint._byte_diff(b"\x01\x02", b"\x01") == "长度不同：2 → 1"
    long_diff = c37118_endpoint._byte_diff(bytes(20), b"\xff" * 20)
    assert len(long_diff.split("、")) == 8 and long_diff.endswith("…")


def test_a_config_expected_against_a_command_observed_is_explained_as_a_provoker():
    want = c37118_endpoint._frame_facts(_device_frame("config_frame_2"))
    got = c37118_endpoint._frame_facts(_cmd("get_header_frame"))
    text = c37118_endpoint._deviation(want, got, "x")
    assert "预期是装置发出的Configuration Frame 2" in text
    assert "CMDWORD=0x0003" in text and "other" in text


def test_a_frame_type_difference_is_named_before_anything_else():
    want = c37118_endpoint._frame_facts(_device_frame("data_frame"))
    got = c37118_endpoint._frame_facts(_device_frame("config_frame_2"))
    assert c37118_endpoint._deviation(want, got, "") == "帧型不同：预期 Data Frame，线上 Configuration Frame 2"


def test_two_command_frames_are_told_apart_by_the_command_word():
    want = c37118_endpoint._frame_facts(_cmd("get_header_frame"))
    got = c37118_endpoint._frame_facts(_cmd("get_config_frame_1"))
    text = c37118_endpoint._deviation(want, got, "")
    assert text.startswith("命令字不同") and "0x0003" in text and "0x0004" in text


def test_a_reserved_word_is_called_reserved_in_the_deviation():
    """这条就是 abnormal/illegal_fc 在线上唯一的痕迹：命令字念「reserved codes」。"""
    want = c37118_endpoint._frame_facts(_cmd("get_header_frame"))
    got = c37118_endpoint._frame_facts(_wire("get_header_frame", Variant.ILLEGAL_FC))
    text = c37118_endpoint._deviation(want, got, "")
    assert "reserved codes" in text and f"0x{RESERVED_COMMAND_CODE:04X}" in text


def test_the_last_branch_blames_the_devices_own_clock():
    """同帧型同命令字（这里两边都没有命令字）：差的只是装置自己走过的那一拍。"""
    device = _pmu()
    link = device.link()
    first = _ask_one(device, _cmd("get_header_frame"), link)
    second = _ask_one(device, _cmd("get_header_frame"), link)
    want, got = c37118_endpoint._frame_facts(first), c37118_endpoint._frame_facts(second)
    assert want["fracsec"] != got["fracsec"]
    diff = c37118_endpoint._byte_diff(first, second)
    text = c37118_endpoint._deviation(want, got, diff)
    assert text.startswith("帧型与命令字一致而其余字节不同")
    assert "时标由装置自己的时钟走" in text and diff in text


def test_an_unparsable_side_is_called_out_before_any_field_table():
    want = c37118_endpoint._frame_facts(b"nonsense")
    got = c37118_endpoint._frame_facts(_cmd("get_header_frame"))
    assert "不是本仓认得的一帧" in c37118_endpoint._deviation(want, got, "")
    assert "不是本仓认得的一帧" in c37118_endpoint._deviation(got, want, "")


# ---- explain ----


def test_explain_reports_both_sides_facts_and_the_two_match_flags():
    endpoint = c37118_endpoint.C37118Endpoint()
    facts = endpoint.explain("response", _device_frame("config_frame_2"), _cmd("get_header_frame"))
    assert facts["response_frame_matches"] is False
    assert facts["response_command_matches"] is False
    assert facts["response_observed"]["command"] == server.CMD_GET_HEADER
    assert "装置发出的" in facts["response_deviation"]
    json.dumps(facts, ensure_ascii=False)


def test_explain_names_the_command_word_when_only_that_differs():
    facts = c37118_endpoint.C37118Endpoint().explain(
        "response", _cmd("get_header_frame"), _cmd("get_config_frame_1")
    )
    assert facts["response_frame_matches"] is True
    assert facts["response_command_matches"] is False
    assert facts["response_deviation"].startswith("命令字不同")


def test_explain_without_an_expected_frame_leaves_a_note():
    facts = c37118_endpoint.C37118Endpoint().explain("request", None, _cmd("get_header_frame"))
    assert "没有这一侧的预期字节" in facts["request_deviation"]


def test_explain_says_nothing_when_nothing_was_observed():
    assert c37118_endpoint.C37118Endpoint().explain("response", _cmd("get_header_frame"), None) == {}


def test_identical_bytes_are_not_explained_at_all():
    """同字就不必解释：这一条是契约层保证的，不是端点自己判的。"""
    endpoint = c37118_endpoint.C37118Endpoint()
    raw = _cmd("get_header_frame")
    assert live_endpoint.endpoint_explain(endpoint, "response", raw, raw) == {}
    assert live_endpoint.endpoint_explain(endpoint, "response", raw, None) == {}
    assert live_endpoint.endpoint_explain(endpoint, "response", None, raw)["response_deviation"]


def test_the_deviation_facts_are_json_serialisable():
    endpoint = c37118_endpoint.C37118Endpoint()
    facts = endpoint.explain("response", _device_frame("data_frame"), _cmd("data_transmission_on"))
    json.dumps(facts, ensure_ascii=False)
    assert facts["response_deviation"]


# ---- 客户端走位（假套接字）----


class _FakeSock:
    """只记写了什么、按脚本回字节：这一侧要校的是端点怎么走这一问一答。

    脚本用完后直接报 :class:`TimeoutError` —— 本协议里「装置不回话」本来就是这样
    被察觉的，沉默档测的正是这条路。
    """

    def __init__(self, replies: list[bytes] | None = None) -> None:
        self.written: list[bytes] = []
        self.timeouts: list[float] = []
        self._replies = list(replies or [])

    def sendall(self, data: bytes) -> None:
        self.written.append(bytes(data))

    def settimeout(self, timeout: float) -> None:
        self.timeouts.append(timeout)

    def recv(self, _size: int) -> bytes:
        if not self._replies:
            raise TimeoutError()
        return self._replies.pop(0)

    def shutdown(self, _how: int) -> None:
        pass

    def close(self) -> None:
        pass


def _fake_client(
    slot: str = "", dport: int = server.DEFAULT_PORT
) -> tuple[c37118_endpoint._PmuClient, _FakeSock]:
    """一个已经「连上」的数据中心客户端：不真开套接字，只看它怎么走这一问一答。"""
    client = c37118_endpoint._PmuClient(_live_ctx(slot=slot, dport=dport))
    sock = _FakeSock()
    client._sock = sock
    return client, sock


def test_exchanging_before_connecting_says_the_session_is_not_up_yet():
    client = c37118_endpoint._PmuClient(_live_ctx())
    with pytest.raises(live_endpoint.LiveUnavailableError, match="还没建立"):
        client.exchange(_live_op("get_header_frame"), client.ctx)


def test_reading_and_writing_before_connecting_say_the_same():
    client = c37118_endpoint._PmuClient(_live_ctx())
    with pytest.raises(live_endpoint.LiveUnavailableError, match="还没建立"):
        client._read_frame(0.1)
    with pytest.raises(live_endpoint.LiveUnavailableError, match="还没建立"):
        client._send(b"\xaa")


def test_driving_before_open_says_the_same():
    with pytest.raises(live_endpoint.LiveUnavailableError, match="还没建立"):
        c37118_endpoint.C37118Endpoint().drive(_live_op("get_header_frame"), _live_ctx())


def test_building_a_frame_without_an_adapter_is_refused():
    """这一档靠本仓 codec 造命令字节：拿不到适配器就得说清楚，不能默默造一帧假的。"""
    with pytest.raises(live_endpoint.LiveUnavailableError, match="适配器"):
        c37118_endpoint._frame_for(_live_ctx(with_adapter=False), _live_op("get_header_frame"))


def test_the_stream_prelude_is_sent_before_the_window_and_read_back():
    """前置帧真发真收，但它的字节归会话前导而不属于任何一条产物。"""
    client, sock = _fake_client(slot="stream")
    client._sock._replies = [_device_frame("config_frame_2")]
    client.establish("stream")
    assert len(sock.written) == 1
    assert c37118_endpoint._frame_facts(sock.written[0])["command"] == server.CMD_GET_CONFIG_2
    assert client._buffer == b"" and client._pending == []


def test_the_fault_prelude_walks_two_commands_and_only_waits_on_the_first():
    """CMD 6 不推帧：前置里只有 CFG-2 那一问需要真等回话。"""
    client, sock = _fake_client(slot="fault")
    client._sock._replies = [_device_frame("config_frame_2")]
    client.establish("fault")
    words = [c37118_endpoint._frame_facts(raw)["command"] for raw in sock.written]
    assert words == [server.CMD_GET_CONFIG_2, server.CMD_GET_CONFIG_3]
    assert sock.timeouts == [c37118_endpoint.RESPONSE_TIMEOUT]


def test_an_idle_slot_sends_nothing_at_all():
    client, sock = _fake_client()
    client.establish("")
    assert sock.written == [] and sock.timeouts == []


def test_a_command_that_should_not_be_answered_only_waits_the_short_window():
    """明知它不该答，不能每次都干等 1.5 秒。"""
    client, sock = _fake_client()
    result = client.exchange(_live_op("get_config_frame_3"), client.ctx)
    assert sock.timeouts == [c37118_endpoint.SILENCE_CONFIRM]
    assert result.metadata["server_silent"] is True
    assert result.request, "沉默不能把请求本身也抹掉"
    assert "device_frames" not in result.metadata


def test_the_client_puts_our_own_bytes_on_the_wire():
    """会话里的请求就是本仓 codec 那一份字节 —— 抓包窗口看到的必须同字。"""
    client, sock = _fake_client()
    client._sock._replies = [_device_frame("header_frame")]
    operation = _live_op("get_header_frame")
    result = client.exchange(operation, client.ctx)
    assert result.request == get_adapter("c37118").build(operation, client.ctx.build).payload
    assert sock.written == [result.request]
    facts = result.metadata
    assert facts["live_level"] == "codec" and facts["transport"] == "tcp"
    assert facts["sent_frame"]["command"] == server.CMD_GET_HEADER


def test_the_device_frame_is_collected_in_the_same_window():
    """一问一推：推那一帧记成装置帧，request 故意留空让流水线去比线上那份。"""
    client, _sock = _fake_client()
    pushed = _device_frame("data_frame")
    client._sock._replies = [pushed]
    result = client.exchange(_live_op("data_frame"), client.ctx)
    assert result.request is None and result.note
    facts = result.metadata
    assert facts["published_frames"] == 1
    assert facts["device_frames"][0]["frtype"] == framing.FT_DATA
    assert facts["device_frame"] == "Data Frame"
    assert facts["live_shape"]["sent_op"] == "c37118.data_transmission_on"
    assert facts["live_shape"]["reason"] == result.note
    json.loads(json.dumps(facts, ensure_ascii=False))


def test_a_second_published_frame_is_drained_so_the_next_operation_starts_clean():
    """装置多推一帧时不能把晚到的字节留在抓包窗口里，否则下一条会读到它。"""
    client, _sock = _fake_client()
    client._sock._replies = [_device_frame("data_frame"), _device_frame("header_frame")]
    result = client.exchange(_live_op("data_frame"), client.ctx)
    assert result.metadata["published_frames"] == 2
    assert result.metadata["device_frames"][1]["frtype"] == framing.FT_HEADER
    assert client._pending == [] and client._buffer == b""


def test_the_frame_reader_stops_at_the_declared_length():
    """一问两答可能进同一个段：第二帧得留在待取队列里，不能丢。"""
    first, second = _device_frame("header_frame"), _device_frame("data_frame")
    client, _sock = _fake_client()
    client._sock._replies = [first + second]
    assert client._read_frame(1.0) == first
    assert client._pending == [second]
    assert client._read_frame(1.0) == second
    assert client._pending == []


def test_a_pending_frame_is_taken_before_the_socket_is_touched():
    client, sock = _fake_client()
    pending = _device_frame("header_frame")
    client._pending.append(pending)
    assert client._read_frame(1.0) == pending
    assert client._pending == [] and sock.timeouts == []


def test_a_lying_length_field_clears_the_buffer_and_says_nothing():
    raw = bytearray(_device_frame("header_frame"))
    raw[framing.LENGTH_OFFSET : framing.LENGTH_OFFSET + 2] = (framing.MIN_FRAME_LEN - 1).to_bytes(2, "big")
    client, _sock = _fake_client()
    client._sock._replies = [bytes(raw)]
    assert client._read_frame(1.0) is None
    assert not client._buffer and not client._pending


def test_a_foreign_sync_word_is_dropped_rather_than_resynced():
    raw = bytearray(_device_frame("header_frame"))
    raw[0] = 0x00
    client, _sock = _fake_client()
    client._sock._replies = [bytes(raw)]
    assert client._read_frame(1.0) is None
    assert not client._buffer


def test_an_oversized_length_field_waits_for_the_rest_of_the_frame():
    """声明得比已收的长只是还没收完：留着等下一批字节，不能当坏帧丢。"""
    raw = _device_frame("config_frame_2")
    head = bytearray(raw[:10])
    head[framing.LENGTH_OFFSET : framing.LENGTH_OFFSET + 2] = len(raw).to_bytes(2, "big")
    client, _sock = _fake_client()
    client._sock._replies = [bytes(head), raw[10:]]
    assert client._read_frame(1.0) == raw
    assert not client._buffer and not client._pending


def test_a_hung_up_connection_reads_as_silence():
    client, _sock = _fake_client()
    client._sock._replies = [b""]
    assert client._read_frame(1.0) is None


def test_a_failed_write_names_the_frame_that_could_not_go_out():
    client, sock = _fake_client()

    def refuse(_data: bytes) -> None:
        raise OSError("管道断了")

    sock.sendall = refuse
    with pytest.raises(live_endpoint.LiveUnavailableError, match="发不出去"):
        client.exchange(_live_op("get_header_frame"), client.ctx)


def test_the_client_close_is_idempotent():
    client, sock = _fake_client()
    client._pending.append(_device_frame("header_frame"))
    client._buffer += b"\xaa"
    client.close()
    client.close()
    assert client._sock is None and client._pending == [] and client._buffer == b""
    assert sock.written == []


def test_endpoint_close_without_open_is_harmless():
    c37118_endpoint.C37118Endpoint().close()


def test_a_dead_port_names_the_address_that_was_tried():
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    dead = probe.getsockname()[1]
    probe.close()
    client = c37118_endpoint._PmuClient(_live_ctx(dport=dead))
    with pytest.raises(live_endpoint.LiveUnavailableError, match=f"连不上 127.0.0.1:{dead}"):
        client.connect()
    assert client._sock is None


# ---- 设备侧与整会话 ----


def _free_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def _device_config(transport: str = "tcp", port: int = 0) -> live_endpoint.DeviceConfig:
    return live_endpoint.DeviceConfig(
        protocol="c37118",
        transport=transport,
        listen_ip="127.0.0.1",
        peer_ip="127.0.0.1",
        port=port,
    )


def test_the_live_server_listens_on_tcp_only():
    """UDP 那一边不该有人接（否则窗口里会多出本仓没发的帧）。"""
    port = _free_port()
    device = c37118_endpoint.C37118Endpoint().make_server(_device_config(port=port))
    device.start()
    try:
        facts = device.describe()
        assert facts["backend"] == "icsgen 自研"
        assert facts["transports"] == ["tcp"] and facts["tcp_port"] == port
        assert facts["commands"] == sorted(server._COMMANDS)
        assert facts["shape"]["num_phasors"] == 3
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(_wire("get_header_frame"))
            got = _recv_pmu(sock, 1)
        assert c37118_endpoint._frame_facts(got[0])["frame"] == "Header Frame"
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.settimeout(0.4)
        probe.sendto(_wire("get_config_frame_2"), ("127.0.0.1", port))
        with pytest.raises((TimeoutError, ConnectionRefusedError)):
            probe.recvfrom(64)
        probe.close()
    finally:
        device.stop()


def test_a_zero_port_in_the_config_falls_back_to_the_well_known_one():
    """4712 是 C37.118 的 TCP  Well-Known Port：这里只校回退，不真绑特权口。"""
    device = c37118_endpoint.C37118LiveServer(_device_config())
    assert device.describe()["tcp_port"] == server.DEFAULT_PORT == 4712


def test_a_scene_on_the_publish_carrier_still_listens_on_tcp():
    """就算场景写了 UDP，装置也不在那里听命令：UDP 4713 上只有发布方向。"""
    device = c37118_endpoint.C37118LiveServer(_device_config(transport="udp", port=_free_port()))
    device.start()
    try:
        assert device.describe()["transports"] == ["tcp"]
    finally:
        device.stop()


@pytest.mark.parametrize(
    ("slot", "name", "variant", "answered"),
    [
        ("", "get_header_frame", "normal", True),
        ("stream", "data_frame", "normal", True),
        ("fault", "data_frame", "exception", True),
        ("nosupport", "get_config_frame_3", "normal", False),
        ("reserved", "get_header_frame", "illegal_fc", False),
    ],
)
def test_a_whole_live_session_round_trips_over_a_real_socket(
    slot: str, name: str, variant: str, answered: bool
):
    """open → drive → close 走一遗真套接字：不建命名空间也能跑完整条客户端路。"""
    device = _started_server()
    ctx = _live_ctx(slot=slot, dport=device.port)
    endpoint = c37118_endpoint.C37118Endpoint()
    try:
        endpoint.open(ctx)
        result = endpoint.drive(_live_op(name, Variant(variant)), ctx)
        published = device.describe()["published_frames"]
    finally:
        endpoint.close()
        device.stop()
    facts = result.metadata
    assert facts["live_level"] == "codec" and facts["transport"] == "tcp"
    assert facts["server_silent"] is not answered
    assert facts.get("published_frames", 0) == (1 if answered else 0)
    assert bool(facts.get("device_frames")) is answered
    assert published >= 1 if answered else published == 0
    # 设备侧那四条的线上字节是命令帧，因此本仓这一侧不设 request
    assert (result.request is None) is (f"c37118.{name}" in c37118_endpoint._PROVOKERS)
    assert json.loads(json.dumps(facts, ensure_ascii=False))["live_level"] == "codec"


def test_the_fault_slot_publishes_a_frame_that_reports_itself_untrustworthy():
    """这就是 abnormal/exception 那一档在线上的形态：装置自报不可信，不是请求里的字节。"""
    device = _started_server()
    ctx = _live_ctx(slot="fault", dport=device.port)
    endpoint = c37118_endpoint.C37118Endpoint()
    try:
        endpoint.open(ctx)
        facts = endpoint.drive(_live_op("data_frame", Variant.EXCEPTION), ctx).metadata
        links = device.describe()["peer_links"]
    finally:
        endpoint.close()
        device.stop()
    frame = facts["device_frames"][0]
    assert frame["status"] == server.FAULT_STATUS and frame["sync"] == server.FAULT_SYNC
    assert frame["clock_locked"] is False
    assert links and links[0]["faulted"] is True


def test_a_fault_on_one_connection_does_not_spread_to_another():
    """订阅按连接记：同一台装置上另开一条连接，那一帧 DATA 仍是可信的。"""
    device = _started_server()
    faulted = c37118_endpoint.C37118Endpoint()
    clean = c37118_endpoint.C37118Endpoint()
    fctx = _live_ctx(slot="fault", dport=device.port)
    cctx = _live_ctx(slot="stream", dport=device.port)
    try:
        faulted.open(fctx)
        broken = faulted.drive(_live_op("data_frame", Variant.EXCEPTION), fctx).metadata
        clean.open(cctx)
        good = clean.drive(_live_op("data_frame"), cctx).metadata
    finally:
        faulted.close()
        clean.close()
        device.stop()
    assert broken["device_frames"][0]["status"] == server.FAULT_STATUS
    assert good["device_frames"][0]["status"] == 0
    assert good["device_frames"][0]["clock_locked"] is True


def test_the_reserved_slot_sends_a_reserved_word_and_hears_nothing():
    device = _started_server()
    ctx = _live_ctx(slot="reserved", dport=device.port)
    endpoint = c37118_endpoint.C37118Endpoint()
    try:
        endpoint.open(ctx)
        result = endpoint.drive(_live_op("get_header_frame", Variant.ILLEGAL_FC), ctx)
        facts = device.describe()
    finally:
        endpoint.close()
        device.stop()
    assert result.metadata["sent_frame"]["command"] == RESERVED_COMMAND_CODE
    assert result.metadata["sent_frame"]["command_name"] == "reserved codes"
    assert result.metadata["server_silent"] is True
    assert result.request, "沉默档的产物里请求仍在"
    assert facts["published_frames"] == 0 and facts["peer_links"][0]["faulted"] is False


def test_the_boundary_top_values_never_reach_the_devices_own_table():
    """偏差 3：boundary 把 FLAGS 顶到上界只发生在合成预期里，装置只认自己的表。"""
    device = _started_server()
    ctx = _live_ctx(slot="stream", dport=device.port)
    endpoint = c37118_endpoint.C37118Endpoint()
    try:
        endpoint.open(ctx)
        facts = endpoint.drive(_live_op("data_frame", Variant.BOUNDARY), ctx).metadata
    finally:
        endpoint.close()
        device.stop()
    frame = facts["device_frames"][0]
    assert (frame["status"], frame["sync"], frame["cfgchange"]) == (0, 0, 0)
    assert frame["frame"] == "Data Frame"


def test_the_device_clock_advances_between_two_publications():
    """偏差 2：时标由装置自己推拍，同一问第次拿到的分数秒与上一次不同。"""
    device = _started_server()
    ctx = _live_ctx(slot="stream", dport=device.port)
    endpoint = c37118_endpoint.C37118Endpoint()
    try:
        endpoint.open(ctx)
        first = endpoint.drive(_live_op("data_frame"), ctx).metadata["device_frames"][0]
        second = endpoint.drive(_live_op("data_frame"), ctx).metadata["device_frames"][0]
    finally:
        endpoint.close()
        device.stop()
    assert first["fracsec"] != second["fracsec"]
    assert first["soc"] == second["soc"]
    assert first["idcode"] == second["idcode"] == 241


def test_the_request_bytes_the_client_sends_are_the_ones_the_catalog_builds():
    """会话里那条命令的字节与 adapter.build 一字不差：本协议没有事务号会漂。"""
    device = _started_server()
    ctx = _live_ctx(dport=device.port)
    endpoint = c37118_endpoint.C37118Endpoint()
    operation = _live_op("get_config_frame_1")
    try:
        endpoint.open(ctx)
        result = endpoint.drive(operation, ctx)
    finally:
        endpoint.close()
        device.stop()
    assert result.request == get_adapter("c37118").build(operation, ctx.build).payload
    assert c37118_endpoint._frame_facts(result.request)["command"] == server.CMD_GET_CONFIG_1
