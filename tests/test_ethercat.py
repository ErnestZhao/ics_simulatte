"""EtherCAT 单元测试合集：framing / catalog / adapter / inspect。"""

from __future__ import annotations

from __future__ import annotations
from pathlib import Path
import pytest
import struct
from scapy.all import Ether, rdpcap
from icsgen.protocols.ethercat import framing, layouts
from icsgen.codec.mutation import load_whitelist
from icsgen.protocols.ethercat.adapter import CATALOG_PATH, load_ethercat_adapter, EXCEPTION_WKC, ILLEGAL_COMMAND, MALFORMED_LENGTH_SLACK, EthercatAdapter, _data_bytes
from icsgen.protocols.registry import get_catalog
from icsgen.protocols.base import BuildContext
from icsgen.spec.model import Operation, Variant
from icsgen.protocols.ethercat.inspect import inspect_frame
from icsgen.protocols.ethercat.layouts import get_layout


# ================= 源：tests/test_ethercat_framing.py =================

ROOT = Path(__file__).resolve().parents[1]

CAPTURE = ROOT / "datasets" / "pcap-samples" / "emrek" / "EtherCat" / "ethercat.pcap"

#: 语料里第一个数据报（BRD 单数据报）的**声明段**黄金字节（含 2 字节帧头）
_BRD_GOLDEN = bytes.fromhex("0e100702000030010200000000000000")

#: 语料里以 0x88A4 出现、且 parse_frame 能读下去的帧数（实测 986）
CORPUS_FRAMES = 986

@pytest.mark.parametrize("cmd", list(range(0x00, 0x0F)))
def test_command_names_cover_known_codes(cmd):
    assert framing.command_name(cmd) == framing.COMMAND_NAMES[cmd]

def test_known_command_count_is_fifteen():
    assert len(framing.COMMAND_NAMES) == 15
    assert len(framing.COMMAND_DESCRIPTIONS) == 15

@pytest.mark.parametrize("cmd", [0x0F, 0x10, 0xFF])
def test_unknown_command_renders_placeholder(cmd):
    assert framing.command_name(cmd) == f"<UNKNOWN: {cmd}>"

def test_nop_is_known_and_zero():
    assert framing.command_name(0) == "NOP"
    assert framing.COMMAND_DESCRIPTIONS[framing.CMD_NOP] == "No operation"

def test_lrw_is_logical_readwrite():
    assert framing.CMD_LRW == 0x0C
    assert framing.command_name(0x0C) == "LRW"
    assert "ReadWrite" in framing.COMMAND_DESCRIPTIONS[0x0C]

@pytest.mark.parametrize("cmd", [framing.CMD_LRD, framing.CMD_LWR, framing.CMD_LRW])
def test_logical_commands_flagged(cmd):
    assert framing.is_logical(cmd) is True

@pytest.mark.parametrize("cmd", [framing.CMD_APRD, framing.CMD_FPRD, framing.CMD_BRD, framing.CMD_FRMW, framing.CMD_NOP])
def test_non_logical_commands(cmd):
    assert framing.is_logical(cmd) is False

def test_logical_command_set_exact():
    assert framing.LOGICAL_COMMANDS == frozenset({0x0A, 0x0B, 0x0C})

def test_encode_adp_ado_little_endian():
    assert framing.encode_adp_ado(0x0203, 0x0001) == bytes.fromhex("03020100")

def test_encode_logical_little_endian():
    assert framing.encode_logical(0x00010203) == bytes.fromhex("03020100")

def test_same_four_bytes_two_readings():
    """同一 4 字节 `03020100`：cmd=4 念 adp/ado，cmd=12 念 logical_address。"""
    addr = bytes.fromhex("03020100")
    # 用 parse_datagram 的字段拆开验证两种语义都自洽
    dg_fprd = framing.parse_datagram(
        framing.build_datagram(0x04, 0, addr, b"")
    )
    dg_lrw = framing.parse_datagram(
        framing.build_datagram(0x0C, 0, addr, b"")
    )
    assert (dg_fprd["adp"], dg_fprd["ado"]) == (0x0203, 0x0001)
    assert dg_lrw["logical_address"] == 0x00010203
    assert dg_lrw["logical"] is True and dg_fprd["logical"] is False

def test_encode_address_dispatches_by_cmd():
    phys = framing.encode_address(0x04, adp=1, ado=2, logical_address=0xDEAD)
    logic = framing.encode_address(0x0C, adp=1, ado=2, logical_address=0x00010203)
    assert phys == framing.encode_adp_ado(1, 2)      # 逻辑参数被忽略
    assert logic == framing.encode_logical(0x00010203)  # adp/ado 被忽略

def test_address_masks_to_widths():
    assert len(framing.encode_adp_ado(0x1FFFF, 0x2FFFF)) == 4
    assert framing.encode_adp_ado(0x1FFFF, 0x0) == framing.encode_adp_ado(0xFFFF, 0x0)

def test_length_word_plain():
    assert framing.length_word(4) == 4

def test_length_word_roundtrip_bit():
    assert framing.length_word(4, roundtrip=True) == 4 | framing.CIRCULATING_MASK

def test_length_word_more_bit():
    assert framing.length_word(4, more=True) == 4 | framing.MORE_MASK

def test_length_word_truncates_to_11_bits():
    assert framing.length_word(0x07FF + 5) == (0x07FF + 5) & framing.LENGTH_MASK

def test_length_word_masks_reversed():
    word = framing.length_word(10, roundtrip=True, more=True)
    bits = framing.parse_length_word(word)
    assert bits["length"] == 10
    assert bits["circulating"] == 1
    assert bits["more"] == 1
    assert bits["reserved"] == 0

def test_more_bit_semantics_documented():
    """more=1 = 后面还有数据报；more=0 = 本帧最后一个。"""
    assert framing.parse_length_word(framing.length_word(0, more=1))["more"] == 1
    assert framing.parse_length_word(framing.length_word(0, more=0))["more"] == 0

def test_frame_header_word_type_is_one():
    word = framing.frame_header_word(14)
    assert (word >> 12) & 0xF == framing.FRAME_TYPE
    assert word & framing.LENGTH_MASK == 14

def test_frame_header_word_matches_golden():
    """真帧首 2 字节 0e 10 = 0x100e：小端读出，低 11 位 = 14，type = 1。"""
    import struct
    (word,) = struct.unpack("<H", _BRD_GOLDEN[:2])
    assert word == framing.frame_header_word(14)

def test_build_datagram_shape():
    dg = framing.build_datagram(0x04, 0x20, framing.encode_adp_ado(1, 2), b"\xaa\xbb")
    # 固定头 10 + data 2 + WKC 2
    assert len(dg) == framing.DATAGRAM_HEADER_LEN + 2 + framing.WKC_LEN
    parsed = framing.parse_datagram(dg)
    assert parsed["cmd"] == 0x04
    assert parsed["index"] == 0x20
    assert parsed["data"] == b"\xaa\xbb"
    assert parsed["length"] == 2

def test_build_datagram_rejects_bad_address_len():
    with pytest.raises(ValueError):
        framing.build_datagram(0x04, 0, b"\x00\x01", b"")

def test_datagram_wkc_and_irq_roundtrip():
    dg = framing.build_datagram(0x04, 0, b"\x00" * 4, b"\x11", irq=0x1234, wkc=0x0007)
    parsed = framing.parse_datagram(dg)
    assert parsed["irq"] == 0x1234
    assert parsed["wkc"] == 0x0007

def test_declared_length_larger_than_data_is_malformed():
    """Length 谎报大于可读字节 → parse_datagram 抛 ValueError（=tshark Malformed）。"""
    dg = framing.build_datagram(0x04, 0, b"\x00" * 4, b"\xaa", declared_length=8)
    with pytest.raises(ValueError):
        framing.parse_datagram(dg)

def test_build_frame_single_datagram():
    dg = framing.build_datagram(0x07, 0x02, framing.encode_adp_ado(0, 304), b"\x00\x00")
    frame = framing.build_frame([dg])
    parsed = framing.parse_frame(frame)
    assert parsed["datagram_count"] == 1
    assert parsed["type"] == framing.FRAME_TYPE

def test_build_frame_multi_datagram_chained():
    """多数据报：前几个置 more=1，最后一个 more=0，parse_frame 全读出来。"""
    d1 = framing.build_datagram(0x01, 1, b"\x00" * 4, b"\xaa", more=True)
    d2 = framing.build_datagram(0x02, 2, b"\x00" * 4, b"\xbb", more=True)
    d3 = framing.build_datagram(0x0A, 3, b"\x00" * 4, b"\xcc", more=False)
    frame = framing.build_frame([d1, d2, d3])
    parsed = framing.parse_frame(frame)
    assert parsed["datagram_count"] == 3
    assert [d["cmd"] for d in parsed["datagrams"]] == [0x01, 0x02, 0x0A]

def test_empty_section_frame():
    frame = framing.build_frame([])
    assert frame == bytes.fromhex("0010")  # 长度 0、type 1、LE
    parsed = framing.parse_frame(frame)
    assert parsed["datagram_count"] == 0

def test_frame_rejects_oversize_section():
    big = framing.build_datagram(0x01, 0, b"\x00" * 4, b"\x00" * 2040)
    with pytest.raises(ValueError):
        framing.build_frame([big, big])

def test_parse_frame_rejects_bad_type():
    # 高 nibble 改成 2（不是 EtherCAT command）
    bad = bytes.fromhex("0e20") + _BRD_GOLDEN[2:]
    with pytest.raises(ValueError):
        framing.parse_frame(bad)

def test_parse_frame_truncated_header():
    with pytest.raises(ValueError):
        framing.parse_frame(b"\x0e")

@pytest.fixture(scope="module")
def corpus_frames():
    pkts = rdpcap(str(CAPTURE))
    out = []
    for pkt in pkts:
        if not pkt.haslayer(Ether) or pkt[Ether].type != 0x88A4:
            continue
        out.append(bytes(pkt[Ether].payload))
    return out

def test_corpus_present(corpus_frames):
    assert len(corpus_frames) == CORPUS_FRAMES

def test_every_corpus_frame_parses(corpus_frames):
    for raw in corpus_frames:
        parsed = framing.parse_frame(raw)
        assert parsed["type"] == framing.FRAME_TYPE

def test_golden_brd_first_frame(corpus_frames):
    """语料第一帧（BRD 单数据报）的声明段与黄金字节逐字节一致。"""
    parsed = framing.parse_frame(corpus_frames[0])
    declared = corpus_frames[0][: framing.FRAME_HEADER_LEN + parsed["datagram_section_length"]]
    assert declared == _BRD_GOLDEN

def test_brd_golden_fields():
    parsed = framing.parse_frame(_BRD_GOLDEN)
    dg = parsed["datagrams"][0]
    assert dg["cmd"] == framing.CMD_BRD
    assert dg["index"] == 0x02
    assert dg["adp"] == 0x0000
    assert dg["ado"] == 0x0130
    assert dg["length"] == 2

def test_roundtrip_reproduces_declared_section(corpus_frames):
    """把每帧重新 build 一遍：声明的数据报区逐字节复刻（末尾以太网填充不保留）。"""
    exact = 0
    for raw in corpus_frames:
        fr = framing.parse_frame(raw)
        dgs = [
            framing.build_datagram(
                dg["cmd"], dg["index"], dg["address"], dg["data"],
                irq=dg["irq"], wkc=dg["wkc"],
                roundtrip=bool(dg["circulating"]), more=bool(dg["more"]),
            )
            for dg in fr["datagrams"]
        ]
        rebuilt = framing.build_frame(dgs, reserved=fr["frame_reserved"])
        declared = raw[: framing.FRAME_HEADER_LEN + fr["datagram_section_length"]]
        if rebuilt == declared:
            exact += 1
    assert exact == CORPUS_FRAMES

def test_corpus_command_diversity(corpus_frames):
    """语料至少覆盖 APRD/FPWR/BRD/BWR/LRD/LWR 这些真实命令。"""
    cmds = set()
    for raw in corpus_frames:
        for dg in framing.parse_frame(raw)["datagrams"]:
            cmds.add(dg["cmd"])
    assert {0x01, 0x05, 0x07, 0x08, 0x0A, 0x0B} <= cmds


# ================= 源：tests/test_ethercat_catalog.py =================

catalog = get_catalog("ethercat")

#: 操作名 → 期望命令码（= func_code）
OP_CMD = {
    "ethercat.nop": 0x00,
    "ethercat.aprd": 0x01,
    "ethercat.apwr": 0x02,
    "ethercat.aprw": 0x03,
    "ethercat.fprd": 0x04,
    "ethercat.fpwr": 0x05,
    "ethercat.fprw": 0x06,
    "ethercat.brd": 0x07,
    "ethercat.bwr": 0x08,
    "ethercat.brw": 0x09,
    "ethercat.lrd": 0x0A,
    "ethercat.lwr": 0x0B,
    "ethercat.lrw": 0x0C,
    "ethercat.armw": 0x0D,
    "ethercat.frmw": 0x0E,
}

#: 声明了 malformed 变体的三条最常见数据访问命令
MALFORMED_OPS = {"ethercat.fprd", "ethercat.fpwr", "ethercat.lrw"}

def test_protocol_name_and_transports():
    assert catalog.protocol == "ethercat"
    assert catalog.transports == ("l2",)

def test_exactly_fifteen_operations():
    assert len(catalog.operations) == 15
    assert set(catalog.operations) == set(OP_CMD)

@pytest.mark.parametrize("op,cmd", sorted(OP_CMD.items()))
def test_func_code_is_command_code(op, cmd):
    entry = catalog.get(op)
    assert int(entry.func_code) == cmd
    assert entry.code_width == 1
    # 命令码能在 framing 表里找到
    assert cmd in framing.COMMAND_NAMES

@pytest.mark.parametrize("op", sorted(OP_CMD))
def test_every_op_uses_datagram_layout(op):
    assert catalog.get(op).layout == "datagram"

@pytest.mark.parametrize("op", sorted(OP_CMD))
def test_every_layout_registered(op):
    assert catalog.get(op).layout in layouts.layout_names()

def test_nop_only_normal():
    assert catalog.get("ethercat.nop").variants == ["normal"]

@pytest.mark.parametrize("op", sorted(MALFORMED_OPS))
def test_malformed_ops_have_five_variants(op):
    assert catalog.get(op).variants == ["normal", "boundary", "exception", "illegal_fc", "malformed"]

@pytest.mark.parametrize("op", sorted(set(OP_CMD) - MALFORMED_OPS - {"ethercat.nop"}))
def test_standard_ops_have_four_variants(op):
    assert catalog.get(op).variants == ["normal", "boundary", "exception", "illegal_fc"]

def test_coverage_count_is_sixty():
    # nop 1 + fprd/fpwr/lrw 3×5 + 其余 11×4 = 1 + 15 + 44 = 60
    assert catalog.coverage_count() == 60

def test_coverage_meets_registered_threshold():
    from icsgen.protocols.registry import get_protocol
    info = get_protocol("ethercat")
    assert catalog.coverage_count() >= info.coverage_threshold

@pytest.mark.parametrize("op", sorted(OP_CMD))
def test_params_complete(op):
    entry = catalog.get(op)
    for key in ("index", "adp", "ado", "logical_address", "irq", "wkc", "data", "roundtrip", "more"):
        assert key in entry.params, (op, key)

def test_data_is_string_param():
    spec = catalog.get("ethercat.fprd").params["data"]
    assert spec["type"] == "string"

def test_roundtrip_is_bounded_integer():
    spec = catalog.get("ethercat.fprd").params["roundtrip"]
    assert spec["type"] == "integer"
    assert spec["minimum"] == 0 and spec["maximum"] == 1

def test_integer_knobs_have_maximum_for_boundary():
    """boundary 变体靠带 maximum 的整型旋钮顶格 —— 这些必须声明。"""
    params = catalog.get("ethercat.fprd").params
    for key in ("index", "adp", "ado", "logical_address", "irq", "wkc"):
        assert params[key]["type"] == "integer"
        assert "maximum" in params[key]

def test_logical_and_physical_params_both_present():
    """地址语义随 cmd 分派，两套参数每个操作都列全（用不到的不上线）。"""
    for op in ("ethercat.fprd", "ethercat.lrw"):
        params = catalog.get(op).params
        assert "adp" in params and "ado" in params and "logical_address" in params

def test_summaries_mention_command_mnemonic():
    for op, cmd in OP_CMD.items():
        if cmd == 0x00:
            continue
        assert framing.command_name(cmd) in catalog.get(op).summary

def test_adapter_operations_mirror_catalog():
    ad = load_ethercat_adapter()
    assert set(ad.operations) == set(catalog.operations)

def test_whitelist_loads_and_has_three_concepts():
    wl = load_whitelist(CATALOG_PATH.parent / "mutation.yaml")
    sample = framing.build_frame([
        framing.build_datagram(0x04, 0x20, framing.encode_adp_ado(1, 2), b"\xaa\xbb\xcc\xdd")
    ])
    for concept in ("code", "address", "length"):
        assert wl.locate(concept, sample) is not None, concept
    # EtherCAT 数据报无自带 CRC
    assert wl.locate("crc", sample) is None


# ================= 源：tests/test_ethercat_adapter.py =================

adapter = load_ethercat_adapter()

CTX = BuildContext(transport="l2")

def build(op_name: str, variant: Variant, params: dict | None = None) -> bytes:
    return adapter.build(Operation(op=op_name, variant=variant, params=params or {}), CTX).payload

def meta(op_name: str, variant: Variant, params: dict | None = None) -> dict:
    return adapter.build(Operation(op=op_name, variant=variant, params=params or {}), CTX).metadata

GOLDEN_NORMAL = [
    ("ethercat.fprd", {"adp": 1, "ado": 2, "data": "aabb"}, "0e1004200100020002000000aabb0100"),
    ("ethercat.lrw", {"logical_address": 0x10000, "data": "dead"}, "0e100c200000010002000000dead0100"),
    ("ethercat.nop", {"data": ""}, "0c10002000003001000000000100"),
]

@pytest.mark.parametrize("op,params,hexstr", GOLDEN_NORMAL)
def test_golden_normal_bytes(op, params, hexstr):
    assert build(op, Variant.NORMAL, params) == bytes.fromhex(hexstr)

def test_normal_frame_parses_clean():
    frame = build("ethercat.fprd", Variant.NORMAL, {"adp": 1, "ado": 2, "data": "aabbccdd"})
    parsed = framing.parse_frame(frame)
    assert parsed["datagram_count"] == 1
    assert parsed["type"] == framing.FRAME_TYPE
    dg = parsed["datagrams"][0]
    assert dg["cmd"] == framing.CMD_FPRD
    assert dg["data"] == bytes.fromhex("aabbccdd")

def test_default_wkc_is_one_in_normal():
    dg = framing.parse_frame(build("ethercat.brd", Variant.NORMAL))["datagrams"][0]
    assert dg["wkc"] == 1

def test_physical_address_encoding():
    dg = framing.parse_frame(build("ethercat.fprd", Variant.NORMAL, {"adp": 0x0203, "ado": 0x0001}))["datagrams"][0]
    assert (dg["adp"], dg["ado"]) == (0x0203, 0x0001)

def test_logical_address_encoding():
    dg = framing.parse_frame(build("ethercat.lrw", Variant.NORMAL, {"logical_address": 0x00010203}))["datagrams"][0]
    assert dg["logical_address"] == 0x00010203

@pytest.mark.parametrize("op", ["ethercat.lrd", "ethercat.lwr", "ethercat.lrw"])
def test_logical_ops_flag_logical_in_metadata(op):
    assert meta(op, Variant.NORMAL)["logical"] is True

@pytest.mark.parametrize("op", ["ethercat.aprd", "ethercat.fprd", "ethercat.brd", "ethercat.frmw"])
def test_physical_ops_flag_adp_ado_in_metadata(op):
    md = meta(op, Variant.NORMAL)
    assert md["logical"] is False
    assert "adp" in md and "ado" in md

def test_boundary_tops_scalar_knobs():
    frame = build("ethercat.lrw", Variant.BOUNDARY, {"logical_address": 0x10000, "data": "dead"})
    assert frame == bytes.fromhex("0e100cffffffffff0200ffffdeadffff")
    dg = framing.parse_frame(frame)["datagrams"][0]
    assert dg["index"] == 0xFF
    assert dg["logical_address"] == 0xFFFFFFFF
    assert dg["irq"] == 0xFFFF
    assert dg["wkc"] == 0xFFFF

def test_boundary_does_not_top_data_length():
    """data 是变长直传参数，boundary 不顶它 —— 声明长度仍等于实际字节。"""
    frame = build("ethercat.fprd", Variant.BOUNDARY, {"data": "aabb"})
    dg = framing.parse_frame(frame)["datagrams"][0]
    assert dg["length"] == len(bytes.fromhex("aabb"))

def test_exception_zeroes_wkc():
    frame = build("ethercat.fprd", Variant.EXCEPTION, {"data": "aabb"})
    dg = framing.parse_frame(frame)["datagrams"][0]
    assert dg["wkc"] == EXCEPTION_WKC == 0
    assert meta("ethercat.fprd", Variant.EXCEPTION)["is_exception"] is True

def test_exception_frame_still_parses():
    """WKC=0 是语义故障、不是结构故障 —— parse_frame 照读。"""
    framing.parse_frame(build("ethercat.lrw", Variant.EXCEPTION))

def test_illegal_fc_uses_unknown_command():
    frame = build("ethercat.aprd", Variant.ILLEGAL_FC, {"data": "1122"})
    dg = framing.parse_frame(frame)["datagrams"][0]
    assert dg["cmd"] == ILLEGAL_COMMAND == 0x0F
    assert dg["name"] == "<UNKNOWN: 15>"

def test_illegal_fc_metadata_records_illegal_function_code():
    md = meta("ethercat.aprd", Variant.ILLEGAL_FC)
    assert md["func_code"] == ILLEGAL_COMMAND
    assert md["command_name"] == "<UNKNOWN: 15>"
    # 内核 plan_variant 对 ILLEGAL_FC 记 exception_code=0x01
    assert md["exception_code"] == 0x01

def test_illegal_fc_every_standard_op():
    for op in ("ethercat.aprd", "ethercat.fprd", "ethercat.brd", "ethercat.lrw", "ethercat.frmw"):
        dg = framing.parse_frame(build(op, Variant.ILLEGAL_FC))["datagrams"][0]
        assert dg["cmd"] == ILLEGAL_COMMAND, op

def test_malformed_overdeclares_length():
    data = bytes.fromhex("aabb")
    frame = build("ethercat.fprd", Variant.MALFORMED, {"data": "aabb"})
    (word,) = struct.unpack_from("<H", frame, 8)
    declared = word & framing.LENGTH_MASK
    assert declared == len(data) + MALFORMED_LENGTH_SLACK

def test_malformed_frame_rejected_by_parser():
    """Length 谎报大于可读字节 —— 与 tshark 的 [Malformed Packet: ECAT] 同口径。"""
    with pytest.raises(ValueError):
        framing.parse_frame(build("ethercat.fprd", Variant.MALFORMED, {"data": "aabb"}))

@pytest.mark.parametrize("op", ["ethercat.fprd", "ethercat.fpwr", "ethercat.lrw"])
def test_malformed_only_on_declared_ops(op):
    # catalog 只在 fprd/fpwr/lrw 上声明 malformed；构造产物都是可拒绝的畸形帧
    with pytest.raises(ValueError):
        framing.parse_frame(build(op, Variant.MALFORMED))

def test_build_response_always_none():
    for op in adapter.catalog.operations:
        assert adapter.build_response(Operation(op=op, variant=Variant.NORMAL), CTX) is None

def test_frame_is_header_plus_single_datagram():
    frame = build("ethercat.fprd", Variant.NORMAL, {"data": "aabbcc"})
    assert len(frame) == framing.FRAME_HEADER_LEN + framing.DATAGRAM_HEADER_LEN + 3 + framing.WKC_LEN

def test_adapter_name():
    assert adapter.name == "ethercat"
    assert isinstance(adapter, EthercatAdapter)

def test_metadata_shape():
    md = meta("ethercat.fprd", Variant.NORMAL)
    for key in ("func_code", "code_width", "command_name", "logical", "index", "irq", "transport"):
        assert key in md
    assert md["code_width"] == 1
    assert md["transport"] == "l2"

def test_data_bytes_hex():
    assert _data_bytes("aabbcc") == bytes.fromhex("aabbcc")
    assert _data_bytes("AA BB") == bytes.fromhex("aabb")

def test_data_bytes_empty_and_none():
    assert _data_bytes("") == b""
    assert _data_bytes(None) == b""

def test_data_bytes_passthrough_bytes():
    assert _data_bytes(b"\x01\x02") == b"\x01\x02"

def test_data_bytes_bad_hex_falls_back_to_utf8():
    """坏十六进制串不让一条生成崩 —— 降级成 UTF-8 字节。"""
    assert _data_bytes("notHex!!") == b"notHex!!"

def test_odd_length_hex_string_degrades():
    # 奇数长度十六进制是坏值 → UTF-8 直取
    assert _data_bytes("abc") == b"abc"


# ================= 源：tests/test_ethercat_inspect.py =================

LAYOUT = get_layout("datagram")

def view_for(op: str, variant: Variant, params: dict | None = None):
    frame = adapter.build(Operation(op=op, variant=variant, params=params or {}), CTX).payload
    return inspect_frame(LAYOUT, frame, "request", "datagram")

def field_map(view) -> dict[str, str]:
    return {f.name: f.value for f in view.fields}

def test_frame_level_fields():
    fm = field_map(view_for("ethercat.fprd", Variant.NORMAL, {"data": "aabb"}))
    assert fm["帧类型"] == "1（EtherCAT command）"
    assert fm["数据报数"] == "1"
    assert fm["数据报区长度"] == "14"

def test_summary_names_command():
    v = view_for("ethercat.brd", Variant.NORMAL)
    assert "BRD" in v.summary

def test_physical_datagram_fields():
    fm = field_map(view_for("ethercat.fprd", Variant.NORMAL, {"adp": 1, "ado": 2, "data": "aabb"}))
    assert fm["命令"].startswith("0x04 FPRD")
    assert "Configured address Physical Read" in fm["命令"]
    assert fm["索引"] == "0x20"
    assert fm["从地址(ADP)"] == "0x0001"
    assert fm["偏移地址(ADO)"] == "0x0002"
    assert fm["数据长度"] == "2"
    assert fm["数据"] == "aabb"

def test_logical_datagram_uses_logical_address():
    fm = field_map(view_for("ethercat.lrw", Variant.NORMAL, {"logical_address": 0x10000, "data": "dead"}))
    assert fm["逻辑地址"] == "0x00010000"
    # 逻辑命令不出现 ADP/ADO
    assert "从地址(ADP)" not in fm
    assert "偏移地址(ADO)" not in fm

def test_data_shown_as_plain_hex():
    fm = field_map(view_for("ethercat.fprd", Variant.NORMAL, {"data": "11223344"}))
    assert fm["数据"] == "11223344"

def test_empty_data_shows_empty_hex():
    fm = field_map(view_for("ethercat.nop", Variant.NORMAL, {"data": ""}))
    assert fm["数据"] == ""

def test_flag_fields_present():
    fm = field_map(view_for("ethercat.lrw", Variant.NORMAL))
    for key in ("绕行(roundtrip)", "后续(more)", "中断(IRQ)", "工作计数(WKC)"):
        assert key in fm

def test_roundtrip_flag_reflects_bit():
    fm = field_map(view_for("ethercat.lrw", Variant.NORMAL, {"roundtrip": 1}))
    assert fm["绕行(roundtrip)"] == "1"

def test_wkc_shown():
    fm = field_map(view_for("ethercat.fprd", Variant.NORMAL))
    assert fm["工作计数(WKC)"] == "1"

@pytest.mark.parametrize("op", [
    "ethercat.aprd", "ethercat.apwr", "ethercat.fprd", "ethercat.fpwr",
    "ethercat.brd", "ethercat.bwr", "ethercat.lrd", "ethercat.lrw",
    "ethercat.armw", "ethercat.frmw",
])
def test_every_command_names_and_describes(op):
    fm = field_map(view_for(op, Variant.NORMAL))
    cmd = int(adapter.catalog.get(op).func_code)
    assert fm["命令"].startswith(f"0x{cmd:02x} {framing.command_name(cmd)}")
    assert framing.COMMAND_DESCRIPTIONS[cmd] in fm["命令"]

@pytest.mark.parametrize("op", ["ethercat.lrd", "ethercat.lwr", "ethercat.lrw"])
def test_logical_ops_show_logical_address(op):
    assert "逻辑地址" in field_map(view_for(op, Variant.NORMAL))

@pytest.mark.parametrize("op", ["ethercat.aprd", "ethercat.fprd", "ethercat.brd", "ethercat.frmw"])
def test_physical_ops_show_adp_ado(op):
    fm = field_map(view_for(op, Variant.NORMAL))
    assert "从地址(ADP)" in fm and "偏移地址(ADO)" in fm

def test_illegal_fc_marks_exception():
    v = view_for("ethercat.aprd", Variant.ILLEGAL_FC)
    assert v.is_exception is True
    assert v.exception_code == 0x0F
    assert "<UNKNOWN: 15>" in v.summary

def test_exception_variant_not_flagged_by_inspect():
    """inspect 只看字节结构：WKC=0 是语义故障，预览不据此报 exception。"""
    v = view_for("ethercat.fprd", Variant.EXCEPTION)
    assert v.is_exception is False
    fm = field_map(v)
    assert fm["工作计数(WKC)"] == "0"

def test_malformed_yields_parse_failure():
    v = view_for("ethercat.fprd", Variant.MALFORMED, {"data": "aabb"})
    assert v.summary.startswith("解析失败")
    assert not v.fields

def test_too_short_payload():
    v = inspect_frame(LAYOUT, b"\x0e", "request", "datagram")
    assert v.summary.startswith("解析失败")

def test_bad_type_frame():
    bad = bytes.fromhex("0e20") + bytes.fromhex("0702000030010200000000000000")[0:]
    # type nibble 改成 2 → parse_frame 抛 → 预览「解析失败」
    v = inspect_frame(LAYOUT, bad[:16], "request", "datagram")
    assert v.summary.startswith("解析失败")

def test_multi_datagram_prefixed():
    d1 = framing.build_datagram(0x01, 1, framing.encode_adp_ado(1, 0), b"\xaa", more=True)
    d2 = framing.build_datagram(0x07, 2, framing.encode_adp_ado(0, 304), b"\xbb", more=False)
    frame = framing.build_frame([d1, d2])
    v = inspect_frame(LAYOUT, frame, "request", "datagram")
    names = [f.name for f in v.fields]
    assert any(n.startswith("#1 ") for n in names)
    assert any(n.startswith("#2 ") for n in names)
    assert v.summary.count("数据报") >= 1
    fm = field_map(v)
    assert fm["数据报数"] == "2"

def test_single_datagram_no_prefix():
    frame = framing.build_frame([framing.build_datagram(0x04, 0x20, framing.encode_adp_ado(1, 2), b"")])
    names = [f.name for f in inspect_frame(LAYOUT, frame, "request", "datagram").fields]
    assert "命令" in names
    assert not any(n.startswith("#") for n in names)

def test_adapter_inspect_matches_direct():
    frame = adapter.build(Operation(op="ethercat.fprd", variant=Variant.NORMAL, params={"data": "aabb"}), CTX).payload
    via_adapter = adapter.inspect("ethercat.fprd", frame, CTX, "request")
    direct = inspect_frame(LAYOUT, frame, "request", "datagram")
    assert [f.name for f in via_adapter.fields] == [f.name for f in direct.fields]


# ================= 自研从站（icsgen/protocols/ethercat/server.py）=================

from icsgen.protocols.ethercat import server  # noqa: E402


def factory() -> server.SlaveState:
    return server.SlaveState.factory()


def datagram(
    cmd: int,
    *,
    index: int = 0x20,
    adp: int = 0,
    ado: int = 0,
    logical: int = 0,
    data: bytes = b"",
    wkc: int = 1,
    irq: int = 0,
    more: bool = False,
    roundtrip: bool = False,
    declared: int | None = None,
) -> bytes:
    """一个自洽数据报（地址字段按命令语义自动选物理 / 逻辑）。"""
    return framing.build_datagram(
        cmd,
        index,
        framing.encode_address(cmd, adp=adp, ado=ado, logical_address=logical),
        data,
        irq=irq,
        wkc=wkc,
        roundtrip=roundtrip,
        more=more,
        declared_length=declared,
    )


def one_frame(cmd: int, **kwargs: object) -> bytes:
    return framing.build_frame([datagram(cmd, **kwargs)])  # type: ignore[arg-type]


def judged(cmd: int, state: server.SlaveState | None = None, **kwargs: object) -> server.Effect:
    """把线上字节交给判决器 —— 测试走的必须是与二层循环同一入口。"""
    fields = framing.parse_datagram(datagram(cmd, **kwargs))  # type: ignore[arg-type]
    return server.decide(fields, state if state is not None else factory())


# ---- 出厂状态 ----


def test_factory_reads_the_esc_id_registers():
    state = factory()
    assert state.read(server.TARGET_PHYSICAL, server.REG_TYPE, 4) == bytes.fromhex("04021200")
    assert state.read(server.TARGET_PHYSICAL, server.REG_FMMUCNT, 1) == b"\x02"
    assert state.read(server.TARGET_PHYSICAL, server.REG_SMCNT, 1) == b"\x03"


def test_factory_station_address_matches_the_well_known_demo_value():
    state = factory()
    assert state.station_address == server.DEFAULT_STATION_ADDRESS == 0x03E9
    assert state.read(server.TARGET_PHYSICAL, server.REG_PHYSADDR, 2) == bytes.fromhex("e903")


def test_factory_al_status_is_op_and_the_register_mirror_agrees():
    state = factory()
    assert state.al_state == server.AL_OP
    assert state.al_status_word == 0x0008
    assert state.read(server.TARGET_PHYSICAL, server.REG_ALSTATUS, 2) == bytes.fromhex("0800")
    assert state.process_data_active() is True


def test_dl_status_reports_port_zero_link_and_the_operation_bit():
    state = factory()
    word = struct.unpack("<H", state.read(server.TARGET_PHYSICAL, server.REG_DLSTATUS1, 2))[0]
    # bit4 = port0 物理链路 up，bit2 = ESC 处于 operation
    assert word & 0x10 and word & 0x04


def test_dl_status_loses_the_operation_bit_once_al_leaves_op():
    state = factory()
    state.request_al_state(server.AL_SAFEOP)
    word = struct.unpack("<H", state.read(server.TARGET_PHYSICAL, server.REG_DLSTATUS1, 2))[0]
    assert not word & 0x04
    assert word & 0x10  # 链路位与 AL 无关，照旧


def test_the_process_image_pattern_is_not_all_zero():
    # 全零的话「从站真读了存储器」与「从站什么都没动」在线上同形
    pattern = server.process_image_pattern(16)
    assert pattern != bytes(16)
    assert len(set(pattern)) == 16


# ---- AL 状态机 ----


def test_al_transition_op_to_safeop_is_accepted():
    state = factory()
    state.request_al_state(server.AL_SAFEOP)
    assert state.al_state == server.AL_SAFEOP
    assert state.al_error is False
    assert state.al_status_code == server.AL_NO_ERROR


@pytest.mark.parametrize("requested", [server.AL_PREOP, server.AL_BOOT])
def test_al_transition_from_op_to_a_state_not_in_the_table_is_refused(requested):
    state = factory()
    state.request_al_state(requested)
    assert state.al_state == server.AL_OP  # 迁移失败，状态原地不动
    assert state.al_error is True
    assert state.al_status_code == server.AL_INVALID_STATE_CHANGE
    assert state.al_status_word & server.AL_ERROR_BIT


def test_al_control_naming_an_unknown_state_reports_0x0012():
    state = factory()
    state.request_al_state(0x05)
    assert state.al_error is True
    assert state.al_status_code == server.AL_UNKNOWN_AL_CONTROL


def test_al_control_asking_the_current_state_is_not_an_error():
    state = factory()
    state.request_al_state(server.AL_OP)
    assert state.al_error is False
    assert state.al_state == server.AL_OP


def test_err_ack_bit_clears_the_latched_error_before_the_transition_is_judged():
    state = factory()
    state.request_al_state(server.AL_PREOP)  # OP→PREOP 非法，锁住错误
    assert state.al_error is True
    state.request_al_state(server.AL_ERR_ACK | server.AL_SAFEOP)
    assert state.al_error is False
    assert state.al_state == server.AL_SAFEOP
    assert state.al_status_code == server.AL_NO_ERROR


def test_al_status_register_cannot_be_overwritten_by_the_master():
    # 那两位是设备写的：主站往 0x0130 写什么都留不住
    state = factory()
    state.write(server.TARGET_PHYSICAL, server.REG_ALSTATUS, bytes.fromhex("bbaa"))
    assert state.read(server.TARGET_PHYSICAL, server.REG_ALSTATUS, 2) == bytes.fromhex("0800")


# ---- 判决：寻址 ----


def test_fprd_on_the_own_station_address_reads_the_register_and_adds_one():
    effect = judged(
        framing.CMD_FPRD, adp=server.DEFAULT_STATION_ADDRESS, ado=server.REG_ALSTATUS, data=b"\xaa\xbb"
    )
    assert effect.serves is True
    assert effect.wkc_delta == 1
    assert effect.data_out == bytes.fromhex("0800")
    assert effect.adp_out is None  # 非自增命令不改 ADP


def test_fprd_for_another_station_address_is_forwarded_untouched():
    effect = judged(framing.CMD_FPRD, adp=server.UNASSIGNED_STATION_ADDRESS, ado=0x130, data=b"\xaa\xbb")
    assert effect.serves is False
    assert effect.wkc_delta == 0
    assert effect.data_out is None
    assert "站地址" in effect.reason


@pytest.mark.parametrize("cmd", [framing.CMD_FPRD, framing.CMD_FPWR, framing.CMD_FPRW, framing.CMD_FRMW])
def test_configured_addressing_never_touches_adp(cmd):
    assert judged(cmd, adp=1).adp_out is None


def test_aprd_with_adp_zero_is_executed_by_this_station():
    effect = judged(framing.CMD_APRD, ado=server.REG_ALSTATUS, data=b"\x11\x22\x33\x44")
    assert effect.serves is True
    assert effect.data_out == bytes.fromhex("08000000")


def test_aprd_decrements_adp_even_when_it_does_not_execute():
    effect = judged(framing.CMD_APRD, adp=1, ado=server.REG_ALSTATUS, data=b"\x11\x22")
    assert effect.serves is False
    assert effect.adp_out == 0x0000
    assert "第 2 个从站" in effect.reason


def test_aprd_adp_zero_wraps_to_ffff_after_the_step():
    effect = judged(framing.CMD_APRD, ado=server.REG_ALSTATUS, data=b"\x11\x22")
    assert effect.serves is True
    assert effect.adp_out == 0xFFFF


@pytest.mark.parametrize(
    "cmd", [framing.CMD_APRD, framing.CMD_APWR, framing.CMD_APRW, framing.CMD_ARMW]
)
def test_every_auto_increment_command_steps_adp_down(cmd):
    assert judged(cmd, adp=7).adp_out == 6


@pytest.mark.parametrize("cmd", [framing.CMD_BRD, framing.CMD_BWR, framing.CMD_BRW])
def test_broadcast_commands_answer_regardless_of_adp(cmd):
    effect = judged(cmd, adp=0xFFFF, ado=server.REG_ALSTATUS, data=b"\x08\x00")
    assert effect.serves is True


def test_nop_neither_reads_nor_counts():
    effect = judged(framing.CMD_NOP, data=b"\x11\x22")
    assert effect.serves is False
    assert effect.reason.startswith("NOP")


def test_an_unimplemented_command_code_is_forwarded_untouched():
    effect = judged(0x0F, adp=server.DEFAULT_STATION_ADDRESS, data=b"\x11\x22")
    assert effect.serves is False
    assert effect.action == ""
    assert "0x0F" in effect.reason


# ---- 判决：逻辑寻址 ----


@pytest.mark.parametrize("cmd", [framing.CMD_LWR, framing.CMD_LRW])
def test_mapped_logical_range_is_written_into_the_image(cmd):
    effect = judged(cmd, logical=0x00010000, data=b"\xde\xad\xbe\xef")
    assert effect.serves is True
    assert effect.write_target == server.TARGET_IMAGE
    assert effect.write_offset == 0x0000


def test_logical_range_outside_every_fmmu_is_not_served():
    effect = judged(framing.CMD_LRD, logical=server.UNMAPPED_LOGICAL_ADDRESS, data=b"\x00\x00\x00\x00")
    assert effect.serves is False
    assert "FMMU" in effect.reason


def test_logical_range_straddling_the_end_of_a_mapping_is_not_served():
    # 0x0001FFFF 起 4 字节：本条只到 0x0001FFFF，越界即不由它服务
    effect = judged(framing.CMD_LRD, logical=0x0001FFFF, data=b"\x00\x00\x00\x00")
    assert effect.serves is False


def test_second_fmmu_maps_to_the_upper_half_of_the_image():
    effect = judged(framing.CMD_LWR, logical=0x00020000, data=b"\x00\x00")
    assert effect.write_offset == 0x10000


@pytest.mark.parametrize("al_state", [server.AL_INIT, server.AL_PREOP, server.AL_BOOT])
def test_logical_commands_stop_serving_until_process_data_flows(al_state):
    state = server.SlaveState.factory(al_state=al_state)
    effect = judged(framing.CMD_LRW, state=state, logical=0x00010000, data=b"\x11\x22")
    assert effect.serves is False
    assert server.state_name(al_state) in effect.reason


def test_safeop_is_enough_for_process_data():
    state = server.SlaveState.factory(al_state=server.AL_SAFEOP)
    assert judged(framing.CMD_LRD, state=state, logical=0x00010000, data=b"\x11\x22").serves is True


# ---- 判决：动作与工作量计数 ----


@pytest.mark.parametrize(
    "cmd,delta",
    [
        (framing.CMD_FPRD, 1),
        (framing.CMD_FPWR, 1),
        (framing.CMD_FPRW, 2),
        (framing.CMD_BRD, 1),
        (framing.CMD_BWR, 1),
        (framing.CMD_BRW, 2),
        (framing.CMD_LRD, 1),
        (framing.CMD_LWR, 1),
        (framing.CMD_LRW, 2),
    ],
)
def test_the_working_counter_delta_follows_the_command_family(cmd, delta):
    state = factory()
    effect = judged(
        cmd, state=state, adp=server.DEFAULT_STATION_ADDRESS, logical=0x00010000, data=b"\xaa\xbb"
    )
    assert effect.serves is True
    assert effect.wkc_delta == delta


def test_the_working_counter_wraps_at_sixteen_bits():
    effect = judged(
        framing.CMD_BRD, ado=server.REG_ALSTATUS, data=b"\x00\x00", wkc=0xFFFF
    )
    assert effect.wkc_out == 0x0000


def test_a_readwrite_pair_returns_the_old_value_and_keeps_the_new_one():
    # 读回旧值、写入新值：这个先后不能颠倒
    state = factory()
    effect = judged(
        framing.CMD_FPRW,
        state=state,
        adp=server.DEFAULT_STATION_ADDRESS,
        ado=server.REG_DC_RECV0,
        data=bytes.fromhex("0102030405060708"),
    )
    assert effect.data_out == bytes(8)
    assert effect.write_value == bytes.fromhex("0102030405060708")
    assert effect.write_offset == server.REG_DC_RECV0


def test_writes_the_value_written_by_the_master_is_what_the_next_read_returns():
    state = factory()
    frame = one_frame(
        framing.CMD_FPWR,
        adp=server.DEFAULT_STATION_ADDRESS,
        ado=server.REG_DC_RECV0,
        data=bytes.fromhex("0102030405060708"),
    )
    server.service(state, frame)
    back = server.service(
        state,
        one_frame(
            framing.CMD_FPRD,
            adp=server.DEFAULT_STATION_ADDRESS,
            ado=server.REG_DC_RECV0,
            data=bytes(8),
        ),
    )[0]
    assert framing.parse_frame(back)["datagrams"][0]["data"] == bytes.fromhex("0102030405060708")


@pytest.mark.parametrize(
    "cmd,ado,data,expected",
    [
        (framing.CMD_APRD, server.REG_ALSTATUS, b"\x00\x00\x00\x00", b"\x08\x00\x00\x00"),
        (framing.CMD_BRD, server.REG_TYPE, b"\x00\x00\x00\x00", b"\x04\x02\x12\x00"),
    ],
)
def test_reads_replaced_the_masters_placeholder_with_the_devices_own_bytes(cmd, ado, data, expected):
    effect = judged(cmd, ado=ado, data=data)
    assert effect.data_out == expected


def test_a_register_outside_the_address_space_is_not_served():
    effect = judged(
        framing.CMD_FPRD, adp=server.DEFAULT_STATION_ADDRESS, ado=0xFFFF, data=b"\x11\x22\x33\x44"
    )
    assert effect.serves is False
    assert "64 KiB" in effect.reason


# ---- 判决：比较型命令 ----


def test_frmw_adds_the_count_only_when_the_value_matches():
    effect = judged(
        framing.CMD_FRMW,
        adp=server.DEFAULT_STATION_ADDRESS,
        ado=server.REG_ALSTATUS,
        data=bytes.fromhex("0800"),
    )
    assert effect.serves is True
    assert effect.wkc_delta == 1


def test_frmw_with_a_mismatched_value_neither_counts_nor_writes():
    effect = judged(
        framing.CMD_FRMW,
        adp=server.DEFAULT_STATION_ADDRESS,
        ado=server.REG_ALSTATUS,
        data=bytes.fromhex("1234"),
    )
    assert effect.serves is False
    assert effect.write_value == b""
    assert "不相符" in effect.reason


def test_armw_matching_value_writes_and_counts():
    effect = judged(framing.CMD_ARMW, ado=server.REG_ALSTATUS, data=bytes.fromhex("0800"))
    assert effect.serves is True
    assert effect.adp_out == 0xFFFF


def test_a_mismatched_compare_command_leaves_the_memory_alone():
    state = factory()
    server.service(
        state,
        one_frame(
            framing.CMD_FRMW,
            adp=server.DEFAULT_STATION_ADDRESS,
            ado=server.REG_ALSTATUS,
            data=bytes.fromhex("bbaa"),
        ),
    )
    assert state.al_state == server.AL_OP
    assert state.read(server.TARGET_PHYSICAL, server.REG_ALSTATUS, 2) == bytes.fromhex("0800")


# ---- 改写：service ----


def test_a_frame_that_is_not_an_ethercat_command_frame_is_not_forwarded():
    state = factory()
    bogus = bytes.fromhex("0e20") + bytes(12)  # type nibble = 2
    assert server.service(state, bogus) == (None, [])
    assert state.rejected == 1
    assert state.forwarded == 0


def test_a_lying_datagram_length_is_forwarded_verbatim_and_counted_separately():
    state = factory()
    frame = one_frame(framing.CMD_FPRD, ado=0x130, data=b"\xaa\xbb", declared=8)
    reply, effects = server.service(state, frame)
    assert reply == frame
    assert effects == []
    assert state.unparseable == 1
    assert state.forwarded == 1
    assert state.rejected == 0


def test_service_rewrites_adp_wkc_and_data_in_place():
    state = factory()
    frame = one_frame(
        framing.CMD_APRD, ado=server.REG_ALSTATUS, data=b"\x11\x22\x33\x44", wkc=1
    )
    reply, _effects = server.service(state, frame)
    datagram_view = framing.parse_frame(reply)["datagrams"][0]
    assert datagram_view["adp"] == 0xFFFF
    assert datagram_view["wkc"] == 2
    assert datagram_view["data"] == bytes.fromhex("08000000")


def test_an_untouched_frame_comes_back_byte_for_byte_identical():
    state = factory()
    frame = one_frame(framing.CMD_FPRD, adp=server.UNASSIGNED_STATION_ADDRESS, data=b"\xaa\xbb")
    reply, effects = server.service(state, frame)
    assert reply == frame
    assert effects[0].serves is False
    assert state.served == 0
    assert state.ignored == 1
    assert state.forwarded == 1


def test_the_adp_step_is_bookkeeping_even_when_the_station_is_not_the_target():
    state = factory()
    server.service(state, one_frame(framing.CMD_APRD, adp=1, data=b"\xaa\xbb"))
    assert state.adp_stepped == 1
    assert state.served == 0


def test_writing_the_station_address_register_retargets_the_device():
    # 真 ESC 的 0x0010 是可写的：写过之后本机就按新地址被寻址
    state = factory()
    server.service(
        state,
        one_frame(
            framing.CMD_FPWR,
            adp=server.DEFAULT_STATION_ADDRESS,
            ado=server.REG_PHYSADDR,
            data=bytes.fromhex("223e"),
        ),
    )
    assert state.station_address == 0x3E22
    missed = server.service(
        state,
        one_frame(
            framing.CMD_FPRD, adp=server.DEFAULT_STATION_ADDRESS, ado=0x130, data=b"\xaa\xbb"
        ),
    )
    assert missed[1][0].serves is False
    hit = server.service(
        state, one_frame(framing.CMD_FPRD, adp=0x3E22, ado=0x130, data=b"\xaa\xbb")
    )
    assert hit[1][0].serves is True


def test_a_multi_datagram_frame_is_served_datagram_by_datagram():
    state = factory()
    frame = framing.build_frame(
        [
            datagram(framing.CMD_FPRD, adp=server.DEFAULT_STATION_ADDRESS, ado=0x130, data=b"\xaa\xbb", more=True),
            datagram(framing.CMD_BRD, ado=0x130, data=b"\xcc\xdd\xee\xff"),
        ]
    )
    reply, effects = server.service(state, frame)
    assert [item.serves for item in effects] == [True, True]
    assert state.served == 2
    views = framing.parse_frame(reply)["datagrams"]
    assert views[0]["data"] == bytes.fromhex("0800")
    assert views[0]["wkc"] == 2
    assert views[1]["data"] == bytes.fromhex("08000000")
    assert views[1]["wkc"] == 2


def test_the_logical_commands_never_touch_the_physical_registers():
    state = factory()
    server.service(
        state,
        one_frame(framing.CMD_LWR, logical=0x00010000, data=bytes.fromhex("0800")),
    )
    assert state.read(server.TARGET_PHYSICAL, server.REG_ALSTATUS, 2) == bytes.fromhex("0800")
    assert state.image[0:2] == bytes.fromhex("0800")


# ---- 设备外壳 ----


def test_the_device_view_reports_counters_and_al_state():
    device = server.EthercatDevice()
    device.handle_frame(one_frame(framing.CMD_BRD, ado=0x130, data=b"\x00\x00"))
    info = device.view()
    assert info["al_state"] == "OP"
    assert info["station_address"] == "0x03E9"
    assert info["frames_forwarded"] == 1
    assert info["datagrams_served"] == 1
    assert info["datagrams_adp_stepped"] == 0
    assert len(info["fmmu"]) == 2
    assert info["last_effects"][0]["command"] == "BRD"


def test_the_device_view_carries_adp_next_only_for_auto_increment():
    device = server.EthercatDevice()
    device.handle_frame(one_frame(framing.CMD_APRD, ado=0x130, data=b"\xaa\xbb"))
    assert device.view()["last_effects"][0]["adp_next"] == "0xFFFF"
    device.handle_frame(one_frame(framing.CMD_BRD, ado=0x130, data=b"\xaa\xbb"))
    assert "adp_next" not in device.view()["last_effects"][-1]


def test_the_effect_ledger_keeps_only_the_last_few_decisions():
    device = server.EthercatDevice()
    for index in range(server.LAST_EFFECTS + 5):
        device.handle_frame(one_frame(framing.CMD_BRD, index=index, ado=0x130, data=b"\x00\x00"))
    assert len(device.view()["last_effects"]) == server.LAST_EFFECTS


def test_state_names_cover_the_table_and_unknown_numbers_read_as_hex():
    assert server.state_name(server.AL_SAFEOP) == "SAFEOP"
    assert server.state_name(0x0F) == "0x0F"


def test_an_fmmu_only_covers_a_range_it_holds_whole():
    fmmu = server.DEFAULT_FMMUS[0]
    assert fmmu.covers(0x00010000, 4) is True
    assert fmmu.covers(0x00010000, 0x10000) is True
    assert fmmu.covers(0x0000FFFF, 4) is False
    assert fmmu.covers(0x0001FFFE, 4) is False
    assert fmmu.map(0x00010010) == 0x0010


def test_the_fmmu_line_is_readable_in_the_device_view():
    assert str(server.DEFAULT_FMMUS[0]) == "0x00010000..0x0001FFFF→映像+0x0000"


# ================= live 对端（icsgen/live/endpoints/ethercat.py）=================

import json  # noqa: E402
from typing import Any  # noqa: E402

from icsgen.live import endpoint as live_endpoint  # noqa: E402
from icsgen.live.endpoints import ethercat as ethercat_endpoint  # noqa: E402
from icsgen.live.errors import ServerStartError  # noqa: E402
from icsgen.live.topology import Topology  # noqa: E402
from icsgen.protocols.registry import get_adapter  # noqa: E402
from icsgen.transport.spec import TransportSpec  # noqa: E402

#: 端点这层的触发表、帧事实、差分、explain 全是纯函数，一个假通道就能校完；
#: 只有「从站循环真起不起来」那几条需要把设备外壳换成假的。


def _live_ctx(
    transport: str = "l2",
    with_adapter: bool = True,
    ether_type: int | None = None,
) -> live_endpoint.LiveContext:
    topo = Topology(
        netns="icsgen-test",
        host_iface="ifinstest",
        device_iface="dcat.test",
        src_ip="192.168.1.10",
        dst_ip="192.168.1.20",
        mac_src="02:00:00:00:00:01",
        mac_dst="02:00:00:00:00:02",
        kind=transport,
    )
    spec = TransportSpec(
        kind=transport,
        dport=0 if transport == "l2" else 502,
        ether_type=server.ETHERCAT_ETHERTYPE if ether_type is None else ether_type,
    )
    return live_endpoint.LiveContext(
        topology=topo,
        spec=spec,
        build=BuildContext(transport=transport, seed=1),
        adapter=get_adapter("ethercat") if with_adapter else None,
    )


def _live_op(name: str, variant: Variant = Variant.NORMAL, **params: Any) -> Operation:
    return Operation(op=f"ethercat.{name}", variant=variant, params=params)


def _wire(name: str, variant: Variant = Variant.NORMAL, **params: Any) -> bytes:
    """端点自己要压上线的那一帧：走它自己的造帧路径，不是另拼一份。"""
    frame, _trigger = ethercat_endpoint._request_frame(
        _live_ctx(), _live_op(name, variant, **params)
    )
    return frame


def _served(frame: bytes, state: server.SlaveState | None = None) -> bytes:
    """真从站就地改写后的那一帧（不开套接字，只跑判决核心）。"""
    reply, _effects = server.service(state if state is not None else factory(), frame)
    assert reply is not None
    return reply


# ---- 选路与契约 ----


def test_the_endpoint_claims_layer_two_and_nothing_else(monkeypatch):
    monkeypatch.setattr(ethercat_endpoint, "l2_supported", lambda: True)
    endpoint = ethercat_endpoint.EthercatEndpoint()
    assert (endpoint.protocol, tuple(endpoint.transports)) == ("ethercat", ("l2",))
    assert endpoint.supports("l2") is True
    for transport in ("tcp", "udp", "serial"):
        assert endpoint.supports(transport) is False, transport


def test_supporting_layer_two_follows_the_raw_socket_capability(monkeypatch):
    """capability 没了就该在选路这一步说不，而不是到 drive 里莫名超时。"""
    monkeypatch.setattr(ethercat_endpoint, "l2_supported", lambda: False)
    assert ethercat_endpoint.EthercatEndpoint().supports("l2") is False


def test_the_endpoint_is_registered_under_its_protocol_name(monkeypatch):
    monkeypatch.setattr(ethercat_endpoint, "l2_supported", lambda: True)
    got = live_endpoint.get_endpoint("ethercat")
    assert isinstance(got, ethercat_endpoint.EthercatEndpoint)
    assert live_endpoint.require_endpoint("ethercat", "l2").protocol == "ethercat"


def test_losing_the_raw_socket_capability_is_refused_with_an_actionable_sentence(monkeypatch):
    """EtherCAT 不经 IP，没有任何可退的传输：报错必须给出可执行提示。"""
    monkeypatch.setattr(ethercat_endpoint, "l2_supported", lambda: False)
    with pytest.raises(live_endpoint.LiveUnavailableError, match="不覆盖传输") as caught:
        live_endpoint.require_endpoint("ethercat", "l2")
    assert "--mode synthetic" in str(caught.value)


def test_the_capture_filter_is_the_ethertype_alone():
    """二层没有 IP 与端口可筛，帧内容筛会把从站折回的那一份挡在窗口外。"""
    endpoint = ethercat_endpoint.EthercatEndpoint()
    ctx = _live_ctx()
    text = endpoint.bpf(_live_op("fprd"), ctx.topology, ctx.spec)
    assert text == f"ether proto 0x{server.ETHERCAT_ETHERTYPE:04x}"
    assert endpoint.bpf(None, ctx.topology, ctx.spec) == text
    assert "ip" not in text and "port" not in text


def test_the_filter_follows_the_scene_when_another_ethertype_is_declared():
    ctx = _live_ctx(ether_type=0x8892)
    assert ethercat_endpoint.EthercatEndpoint().bpf(None, ctx.topology, ctx.spec) == (
        "ether proto 0x8892"
    )


def test_one_connection_serves_the_whole_session():
    """EtherCAT 没有连接概念：所有操作都落同一条二层通道，槽位恒为空。"""
    endpoint = ethercat_endpoint.EthercatEndpoint()
    ctx = _live_ctx()
    for name in ("fprd", "brd", "lrd", "nop"):
        assert live_endpoint.endpoint_slot(endpoint, _live_op(name), ctx.spec) == "", name


# ---- 异常触发表 ----


def test_the_trigger_table_covers_every_command_the_catalog_can_ask_in_exception():
    catalog = get_catalog("ethercat").operations
    refusables = {name for name in catalog if "exception" in catalog[name].variants}
    assert set(ethercat_endpoint._TRIGGERS) | set(ethercat_endpoint._NO_LEVER) == refusables | {
        "ethercat.nop"
    }
    assert not set(ethercat_endpoint._TRIGGERS) & set(ethercat_endpoint._NO_LEVER)
    for name in refusables:
        assert name in catalog, name
    # NOP 在表里是个防漏项：catalog 本来就没给它开 exception 变体
    assert "exception" not in catalog["ethercat.nop"].variants


@pytest.mark.parametrize(
    "name", ["fprd", "fpwr", "fprw", "frmw", "aprd", "apwr", "aprw", "armw", "lrd", "lwr", "lrw"]
)
def test_every_triggered_command_keeps_the_wkc_where_the_master_put_it(name):
    """顶完参数后这一帧真加不回工作量计数 —— 表的正确性以设备自己的判决为准。"""
    ctx = _live_ctx()
    target, trigger = ethercat_endpoint._exception_trigger(
        _live_op(name, Variant.EXCEPTION), ctx
    )
    assert trigger and trigger["params"], name
    frame, _ = ethercat_endpoint._request_frame(ctx, target)
    diff = ethercat_endpoint._service_diff(frame, _served(frame))
    assert [step["serves"] for step in diff["datagram_diff"]] == [False], name
    assert diff["datagram_diff"][0]["wkc"] == "0x0000→0x0000", name


@pytest.mark.parametrize("name", ["fprd", "fpwr", "fprw", "frmw"])
def test_a_physical_datagram_is_pushed_onto_an_address_this_line_has_no_slave_for(name):
    target, trigger = ethercat_endpoint._exception_trigger(
        _live_op(name, Variant.EXCEPTION), _live_ctx()
    )
    assert trigger["params"] == {
        "adp": {"from": 0, "to": ethercat_endpoint.UNASSIGNED_STATION_ADDRESS}
    }
    assert target.params["adp"] == 0x0F0F
    assert "站地址顶成" in trigger["reason"]


@pytest.mark.parametrize("name", ["aprd", "apwr", "aprw", "armw"])
def test_an_auto_increment_datagram_is_pushed_past_the_first_slave(name):
    target, trigger = ethercat_endpoint._exception_trigger(
        _live_op(name, Variant.EXCEPTION), _live_ctx()
    )
    assert trigger["params"] == {"adp": {"from": 0, "to": 1}}
    assert target.params["adp"] == ethercat_endpoint.DOWNSTREAM_POSITION
    assert "第 2 个从站" in trigger["reason"]


@pytest.mark.parametrize("name", ["lrd", "lwr", "lrw"])
def test_a_logical_datagram_is_pushed_outside_every_fmmu(name):
    target, trigger = ethercat_endpoint._exception_trigger(
        _live_op(name, Variant.EXCEPTION), _live_ctx()
    )
    assert trigger["params"] == {
        "logical_address": {
            "from": 0x00010000,
            "to": ethercat_endpoint.UNMAPPED_LOGICAL_ADDRESS,
        }
    }
    assert "没有 FMMU 映射" in trigger["reason"]


@pytest.mark.parametrize("name", ["fprd", "fpwr", "fprw", "frmw", "lrd", "lwr", "lrw"])
def test_a_pushed_non_broadcast_frame_comes_back_byte_for_byte(name):
    """站地址与逻辑区间都不对的那一帧，本机一个字都不动（自增型另有其项，见下）。"""
    frame = _wire(name, Variant.EXCEPTION)
    assert ethercat_endpoint._service_diff(frame, _served(frame))["frame_unchanged"] is True


@pytest.mark.parametrize("name", ["aprd", "apwr", "aprw", "armw"])
def test_a_pushed_auto_increment_frame_is_still_stepped_on_through(name):
    """自增寻址过站必减一 ADP，与这一帧归不归本机服务无关。"""
    frame = _wire(name, Variant.EXCEPTION)
    diff = ethercat_endpoint._service_diff(frame, _served(frame))
    assert diff["frame_unchanged"] is False
    assert diff["device_touched"] is True
    assert diff["datagram_diff"][0]["adp"] == "0x0001→0x0000"
    assert diff["datagram_diff"][0]["serves"] is False


def test_the_trigger_is_written_on_the_wire_not_just_reported():
    facts = ethercat_endpoint._frame_facts(_wire("fprd", Variant.EXCEPTION))
    assert facts["adp"] == f"0x{ethercat_endpoint.UNASSIGNED_STATION_ADDRESS:04X}"
    assert facts["wkc"] == ["0x0000"], "异常档的 WKC 归零本来就是适配器做的另一半"


def test_the_trigger_only_replaces_the_lever_it_needs():
    """其余参数照场景走：顶 adp 不能顺手把 ado 也抹回缺省值。"""
    ctx = _live_ctx()
    target, _trigger = ethercat_endpoint._exception_trigger(
        _live_op("fprd", Variant.EXCEPTION, ado=0x0134, data="aabb"), ctx
    )
    assert target.params["ado"] == 0x0134 and target.params["data"] == "aabb"
    facts = ethercat_endpoint._frame_facts(ethercat_endpoint._request_frame(ctx, target)[0])
    assert facts["ado"] == "0x0134" and facts["data"] == "aabb"


@pytest.mark.parametrize(
    "variant", [Variant.NORMAL, Variant.BOUNDARY, Variant.ILLEGAL_FC, Variant.MALFORMED]
)
def test_only_the_exception_variant_ever_moves_a_parameter(variant):
    operation = _live_op("fprd", variant)
    target, trigger = ethercat_endpoint._exception_trigger(operation, _live_ctx())
    assert trigger is None and target is operation


@pytest.mark.parametrize("name", ["brd", "bwr", "brw"])
def test_broadcast_commands_refuse_to_fake_an_exception(name):
    target, trigger = ethercat_endpoint._exception_trigger(
        _live_op(name, Variant.EXCEPTION), _live_ctx()
    )
    assert trigger == {"params": {}, "reason": ethercat_endpoint._NO_LEVER[f"ethercat.{name}"]}
    frame = _wire(name, Variant.EXCEPTION)
    assert ethercat_endpoint._request_frame(_live_ctx(), _live_op(name, Variant.EXCEPTION)) == (
        frame,
        trigger,
    )


def test_the_defensive_nop_entry_says_why_it_cannot_be_pushed():
    """catalog 不给 NOP 开 exception，这一项走不到；走到了也不能硬顶。"""
    _target, trigger = ethercat_endpoint._exception_trigger(
        _live_op("nop", Variant.EXCEPTION), _live_ctx()
    )
    assert trigger["params"] == {}
    assert "同形" in trigger["reason"]


def test_a_no_lever_frame_still_gets_served_by_the_device():
    """不假造异常的代价就是这一条线上与正常同形：设备照答，差分照记。"""
    frame = _wire("brd", Variant.EXCEPTION)
    reply = _served(frame)
    diff = ethercat_endpoint._service_diff(frame, reply)
    assert diff["frame_unchanged"] is False
    assert diff["datagram_diff"][0]["serves"] is True


def test_the_trigger_reason_says_who_zeroes_the_wkc():
    for op_name in ethercat_endpoint._TRIGGERS:
        _target, trigger = ethercat_endpoint._exception_trigger(
            Operation(op=op_name, variant=Variant.EXCEPTION, params={}), _live_ctx()
        )
        assert "WKC 不动由从站自己判" in trigger["reason"], op_name


def test_without_the_adapter_the_trigger_refuses_to_guess_defaults():
    """缺省值只该有一处真相：拿不到适配器就承认顶不动，不自己抄一份 catalog。"""
    target, trigger = ethercat_endpoint._exception_trigger(
        _live_op("fprd", Variant.EXCEPTION), _live_ctx(with_adapter=False)
    )
    assert trigger == {
        "params": {},
        "reason": "这个命令没有可顶成「无从站干活」的参数，应答形态以设备实际给出的为准",
    }


def test_a_value_already_at_the_pushed_edge_is_reported_honestly():
    _target, trigger = ethercat_endpoint._exception_trigger(
        _live_op("fprd", Variant.EXCEPTION, adp=0x0F0F), _live_ctx()
    )
    assert trigger["params"]["adp"] == {"from": 0x0F0F, "to": 0x0F0F}


def test_building_a_frame_without_an_adapter_is_refused():
    """这一档靠本仓 codec 造数据报字节：拿不到适配器就说清楚，不能默默造一帧假的。"""
    with pytest.raises(live_endpoint.LiveUnavailableError, match="适配器"):
        ethercat_endpoint._request_frame(
            _live_ctx(with_adapter=False), _live_op("fprd")
        )


# ---- 帧事实与差分 ----


def test_a_physical_frame_facts_name_the_station_address_and_offset():
    facts = ethercat_endpoint._frame_facts(_wire("fprd", ado=0x0134))
    assert facts["commands"] == ["FPRD"] and facts["datagrams"] == 1
    assert facts["adp"] == "0x0000" and facts["ado"] == "0x0134"
    assert facts["wkc"] == ["0x0001"] and facts["data"] == "11223344"
    assert facts["bytes"] == 18
    assert "logical_address" not in facts


def test_a_logical_frame_facts_names_the_range_instead_of_adp_and_ado():
    facts = ethercat_endpoint._frame_facts(_wire("lrw", logical_address=0x00020010))
    assert facts["logical_address"] == "0x00020010"
    assert "adp" not in facts and "ado" not in facts


def test_an_empty_data_stage_is_not_reported_as_a_field():
    assert "data" not in ethercat_endpoint._frame_facts(_wire("nop", data=""))


def test_the_datagram_view_is_the_same_one_the_inspector_uses():
    """帧事实不能自己拼一套口径：直接对 framing.parse_frame 的逐字结果。"""
    frame = _wire("aprd", index=0x21, adp=0x03E9, ado=0x0130, data="aabb")
    item = framing.parse_frame(frame)["datagrams"][0]
    entry = ethercat_endpoint._datagrams(frame)[0]
    assert entry["command"] == item["name"] == "APRD"
    assert entry["index"] == item["index"] == 0x21
    assert entry["length"] == item["length"] and entry["wkc"] == item["wkc"]
    assert entry["data"] == bytes(item["data"]).hex() == "aabb"
    assert entry["adp"] == item["adp"] and entry["ado"] == item["ado"]


def test_an_unformattable_frame_becomes_a_note_instead_of_an_exception():
    facts = ethercat_endpoint._frame_facts(b"")
    assert facts["bytes"] == 0 and facts["head"] == ""
    assert facts["unparsed"] == "帧头不足 2 字节"
    assert "datagrams" not in facts


def test_a_short_garbage_frame_keeps_only_what_was_readable():
    facts = ethercat_endpoint._frame_facts(b"\x00\x01\x02")
    assert facts["bytes"] == 3 and facts["head"] == "000102"
    assert facts["unparsed"]


def test_a_long_garbage_frame_keeps_a_readable_prefix_for_the_ledger():
    raw = bytes(range(40))
    facts = ethercat_endpoint._frame_facts(raw)
    assert facts["head"] == raw[:16].hex()
    assert "EtherCAT" in facts["unparsed"]
    json.dumps(facts, ensure_ascii=False)


def test_a_multi_datagram_frame_is_facted_one_by_one():
    frame = framing.build_frame(
        [
            datagram(framing.CMD_FPRD, adp=server.DEFAULT_STATION_ADDRESS, ado=0x130, data=b"\xaa\xbb", more=True),
            datagram(framing.CMD_LRD, logical=0x00010000, data=b"\x01\x02"),
        ]
    )
    facts = ethercat_endpoint._frame_facts(frame)
    assert facts["datagrams"] == 2
    assert facts["commands"] == ["FPRD", "LRD"]
    assert facts["wkc"] == ["0x0001", "0x0001"], "WKC 逐条念，不能只报第一条"
    assert facts["data"] == "aabb", "摘要里的数据段只取第一条"


def test_an_unchanged_frame_is_reported_as_untouched():
    frame = _wire("fprd")
    assert ethercat_endpoint._service_diff(frame, frame) == {
        "frame_unchanged": True,
        "datagram_diff": [
            {"command": "FPRD", "index": 32, "wkc": "0x0001→0x0001", "serves": False}
        ],
        "device_touched": False,
    }


def test_a_wkc_step_up_is_the_online_proof_the_slave_read_its_own_memory():
    frame = _wire("brd", ado=0x0130, data=b"\x00\x00\x00\x00".hex())
    diff = ethercat_endpoint._service_diff(frame, _served(frame))
    step = diff["datagram_diff"][0]
    assert step["wkc"] == "0x0001→0x0002" and step["serves"] is True
    assert step["data"] == "00000000→08000000"
    assert diff["device_touched"] is True


def test_a_compare_failure_leaves_the_frame_alone_and_says_so():
    """比较型命令不相符时一分不加、数据段也不换：差分得能把这件事说空。"""
    frame = _wire("frmw", adp=server.DEFAULT_STATION_ADDRESS, ado=0x0130, data="aabb")
    diff = ethercat_endpoint._service_diff(frame, _served(frame))
    step = diff["datagram_diff"][0]
    assert step["serves"] is False and step["wkc"] == "0x0001→0x0001"
    assert "data" not in step and diff["frame_unchanged"] is True
    assert diff["device_touched"] is False


def test_a_data_change_without_a_wkc_change_still_counts_as_touched():
    """只盯 WKC 会漏：只比帧的两份同长不同值的字节也必须报成动过手。"""
    want = one_frame(framing.CMD_FPRD, adp=server.DEFAULT_STATION_ADDRESS, ado=0x0130, data=b"\x11\x22\x33\x44")
    got = one_frame(framing.CMD_FPRD, adp=server.DEFAULT_STATION_ADDRESS, ado=0x0130, data=b"\xaa\xbb\x00\x00")
    diff = ethercat_endpoint._service_diff(want, got)
    step = diff["datagram_diff"][0]
    assert step["serves"] is False
    assert step["data"] == "11223344→aabb0000"
    assert diff["device_touched"] is True


def test_the_empty_side_of_a_data_change_is_written_as_a_word():
    """metadata 会原样进 manifest.json：空侧得可读，不能留个双引号包着的空串。"""
    want = one_frame(framing.CMD_FPRD, ado=0x0130, data=b"\x08\x00")
    got = one_frame(framing.CMD_FPRD, ado=0x0130, data=b"")
    diff = ethercat_endpoint._service_diff(want, got)
    assert diff["datagram_diff"][0]["data"] == "0800→空"
    json.dumps(diff, ensure_ascii=False)


def test_a_frame_the_slave_did_not_forward_is_only_a_boolean():
    frame = _wire("fprd")
    assert ethercat_endpoint._service_diff(frame, b"") == {
        "frame_unchanged": False,
        "device_touched": True,
    }


def test_a_datagram_count_mismatch_never_indexes_out_of_range():
    one = _wire("fprd")
    two = framing.build_frame(
        [datagram(framing.CMD_FPRD, ado=0x130, data=b"\xaa\xbb", more=True), datagram(framing.CMD_BRD, ado=0x130, data=b"\xcc\xdd")]
    )
    diff = ethercat_endpoint._service_diff(one, two)
    assert "datagram_diff" not in diff and diff["device_touched"] is True


# ---- 客户端走位（假二层通道）----


class _FakeL2:
    """假二层通道：只记发出去的帧、按脚本折回。

    这一侧要校的是端点怎么走一来一回：真 AF_PACKET 在单测里开不了（也没有可开的
    veth），而通道本身就是唯一的外部依赖。
    """

    def __init__(self, replies: list[bytes] | None = None, **_ignored: Any) -> None:
        #: ``**_ignored`` 是为了让这个类能直接替掉 :class:`L2Channel`：端点用关键字
        #: 参数构造它，那些参数在单测里无关紧要
        self.sent: list[bytes] = []
        self.waits: list[float] = []
        self.closes = 0
        self.drains = 0
        self._replies = list(replies or [])

    def open(self) -> "_FakeL2":
        return self

    def drain(self, quiet: float = 0.05) -> int:
        self.drains += 1
        return 0

    def send(self, payload: bytes, *, dst_mac: str | None = None) -> bytes:
        self.sent.append(bytes(payload))
        return bytes(payload)

    def recv_payload(self, timeout: float) -> bytes | None:
        self.waits.append(timeout)
        return self._replies.pop(0) if self._replies else None

    def close(self) -> None:
        self.closes += 1


def _fake_client(*replies: bytes) -> tuple[ethercat_endpoint._MasterClient, _FakeL2]:
    """一个已经「接上线」的主站：不真开套接字，只看它怎么走这一来一回。"""
    client = ethercat_endpoint._MasterClient(_live_ctx())
    channel = _FakeL2(list(replies))
    client._chan = channel
    return client, channel


def test_exchanging_before_connecting_says_the_channel_is_not_open():
    client = ethercat_endpoint._MasterClient(_live_ctx())
    with pytest.raises(live_endpoint.LiveUnavailableError, match="还没 open"):
        client.exchange(_live_op("fprd"), client.ctx)


def test_connecting_builds_the_channel_from_the_scene_addresses(monkeypatch):
    seen: dict[str, Any] = {}

    class _Recording(_FakeL2):
        def __init__(self, **kwargs: Any) -> None:
            seen.update(kwargs)
            super().__init__()

    monkeypatch.setattr(ethercat_endpoint, "L2Channel", _Recording)
    client = ethercat_endpoint._MasterClient(_live_ctx())
    client.connect()
    assert seen == {
        "iface": "ifinstest",
        "ether_type": server.ETHERCAT_ETHERTYPE,
        "local_mac": "02:00:00:00:00:01",
        "peer_mac": "02:00:00:00:00:02",
        "vlan_id": None,
    }
    assert client._chan.drains == 1, "上一段晚到的帧不属于这一段"


def test_a_channel_that_cannot_be_opened_names_the_interface(monkeypatch):
    class _Refusing(_FakeL2):
        def open(self):
            raise live_endpoint.LiveUnavailableError("没有 CAP_NET_RAW")

    monkeypatch.setattr(ethercat_endpoint, "L2Channel", _Refusing)
    with pytest.raises(live_endpoint.LiveUnavailableError, match="ifinstest") as caught:
        ethercat_endpoint._MasterClient(_live_ctx()).connect()
    assert "CAP_NET_RAW" in str(caught.value), "缘故得原样带出去，不能只说“开不起来”"


def test_the_request_frame_is_our_own_bytes_on_the_wire():
    """发出去的就是本仓 codec 那一份字节 —— 抓包窗口看到的必须同字。"""
    operation = _live_op("fprd", ado=0x0130)
    want = get_adapter("ethercat").build(operation, BuildContext(transport="l2", seed=1)).payload
    client, channel = _fake_client(_served(want))
    result = client.exchange(operation, client.ctx)
    assert result.request == want == channel.sent[0]
    facts = result.metadata
    assert facts["live_level"] == "l2" and facts["transport"] == "l2"
    assert facts["server_silent"] is False
    assert facts["request_frame"]["commands"] == ["FPRD"]
    json.dumps(facts, ensure_ascii=False)


def test_the_folded_back_frame_is_diffed_against_what_we_sent():
    frame = _wire("brd", ado=0x0130, data="00000000")
    client, channel = _fake_client(_served(frame))
    result = client.exchange(_live_op("brd", ado=0x0130, data="00000000"), client.ctx)
    assert channel.sent == [frame]
    facts = result.metadata
    assert facts["reply_frame"]["wkc"] == ["0x0002"]
    assert facts["request_frame"]["wkc"] == ["0x0001"]
    assert facts["device_touched"] is True and facts["frame_unchanged"] is False
    assert result.note == "", "折回来了就不该有注释"


def test_a_frame_the_slave_won_touch_comes_back_unchanged():
    frame = _wire("nop")
    client, channel = _fake_client(frame)
    result = client.exchange(_live_op("nop"), client.ctx)
    assert result.metadata["frame_unchanged"] is True
    assert result.metadata["device_touched"] is False


def test_a_frame_the_slave_never_forwarded_is_recorded_as_silence():
    """二层没有连接可依据也没有 RST：折回来与不折回来是两件事，分开记。"""
    client, channel = _fake_client()
    result = client.exchange(_live_op("fprd"), client.ctx)
    assert channel.waits == [ethercat_endpoint.RESPONSE_TIMEOUT]
    assert result.metadata["server_silent"] is True
    assert "没把这一帧折回" in result.note
    assert result.request, "沉默不能把请求本身也抹掉"
    assert "reply_frame" not in result.metadata


def test_the_exception_trigger_is_recorded_in_the_metadata():
    frame = _wire("fprd", Variant.EXCEPTION)
    client, _channel = _fake_client(frame)
    result = client.exchange(_live_op("fprd", Variant.EXCEPTION), client.ctx)
    trigger = result.metadata["exception_trigger"]
    assert trigger["params"]["adp"]["to"] == ethercat_endpoint.UNASSIGNED_STATION_ADDRESS
    assert result.metadata["frame_unchanged"] is True


def test_closing_the_channel_is_idempotent():
    client, channel = _fake_client()
    client.close()
    client.close()
    assert channel.closes == 1 and client._chan is None


# ---- 端点与解释 ----


def _endpoint_on_a_fake_channel(
    monkeypatch, *replies: bytes
) -> tuple[ethercat_endpoint.EthercatEndpoint, live_endpoint.LiveContext, _FakeL2]:
    """把端点接到一个假通道上：open() 走真路径，只有线路是假的。"""
    created: list[_FakeL2] = []

    class _Recording(_FakeL2):
        def __init__(self, **kwargs: Any) -> None:
            super().__init__(list(replies))
            self.kwargs = kwargs
            created.append(self)

    monkeypatch.setattr(ethercat_endpoint, "L2Channel", _Recording)
    endpoint = ethercat_endpoint.EthercatEndpoint()
    ctx = _live_ctx()
    endpoint.open(ctx)
    assert len(created) == 1, "一条会话只应开一条通道"
    return endpoint, ctx, created[0]


def test_driving_before_open_says_the_channel_is_not_up():
    with pytest.raises(live_endpoint.LiveUnavailableError, match="还没建立"):
        ethercat_endpoint.EthercatEndpoint().drive(_live_op("fprd"), _live_ctx())


def test_open_builds_the_channel_from_the_scene_and_drives_on_it(monkeypatch):
    frame = _wire("brd", ado=0x0130, data="00000000")
    endpoint, ctx, channel = _endpoint_on_a_fake_channel(monkeypatch, _served(frame))
    assert channel.kwargs["iface"] == "ifinstest"
    assert channel.kwargs["local_mac"] == "02:00:00:00:00:01", "主站绑场景的 mac_src"
    assert channel.kwargs["peer_mac"] == "02:00:00:00:00:02"
    result = endpoint.drive(_live_op("brd", ado=0x0130, data="00000000"), ctx)
    assert channel.sent == [frame] == [result.request]
    assert result.metadata["device_touched"] is True
    endpoint.close()
    assert endpoint._client is None and channel.closes == 1


def test_the_whole_session_shares_one_channel_and_closes_it_once(monkeypatch):
    frame = _wire("fprd")
    endpoint, ctx, channel = _endpoint_on_a_fake_channel(monkeypatch, *[_served(frame)] * 3)
    for _ in range(3):
        endpoint.drive(_live_op("fprd"), ctx)
    assert len(channel.sent) == 3 and channel.closes == 0
    endpoint.close()
    endpoint.close()
    assert channel.closes == 1, "收尾路径上会重复调 close，通道只能关一次"


def test_driving_an_ip_transport_over_an_l2_channel_is_refused(monkeypatch):
    """EtherCAT 只有二层这一条路：配错了场景就报错，不能拿 l2 通道硬发。"""
    endpoint, _ctx, _channel = _endpoint_on_a_fake_channel(monkeypatch)
    with pytest.raises(live_endpoint.LiveUnavailableError, match="却要驱动") as caught:
        endpoint.drive(_live_op("fprd"), _live_ctx("udp"))
    assert "udp" in str(caught.value)


def test_explain_says_nothing_when_nothing_was_observed():
    endpoint = ethercat_endpoint.EthercatEndpoint()
    assert endpoint.explain("request", _wire("fprd"), None) == {}


def test_explain_without_expected_bytes_leaves_a_note():
    facts = ethercat_endpoint.EthercatEndpoint().explain("request", None, _wire("fprd"))
    assert "本仓的预期字节可比" in facts["request_expected_missing"]
    json.dumps(facts, ensure_ascii=False)


def test_explain_reports_the_observed_frame_and_whether_the_commands_line_up():
    facts = ethercat_endpoint.EthercatEndpoint().explain(
        "request", _wire("fprd"), _wire("brd", ado=0x0130, data="00000000")
    )
    assert facts["request_observed"]["commands"] == ["BRD"]
    assert facts["request_frame_matches"] is False
    assert facts["request_deviation"].startswith("命令序列不同")


def test_explain_of_an_unparsable_side_only_offers_a_whole_frame_comparison():
    facts = ethercat_endpoint.EthercatEndpoint().explain("request", _wire("fprd"), b"\x00\x01")
    assert facts["request_deviation"] == "有一侧不是本仓认得的 EtherCAT 帧，只能整帧比"


def test_the_contract_only_asks_for_an_explanation_when_bytes_actually_differ():
    endpoint = ethercat_endpoint.EthercatEndpoint()
    raw = _wire("brd", ado=0x0130, data="00000000")
    served = _served(raw)
    assert served != raw, "这一条要拿一台真动过手的从站才能测"
    assert live_endpoint.endpoint_explain(endpoint, "request", raw, raw) == {}
    assert live_endpoint.endpoint_explain(endpoint, "request", raw, None) == {}
    assert live_endpoint.endpoint_explain(endpoint, "request", raw, served)


def test_the_deviation_sentence_locates_the_datagram_count_first():
    one = _wire("fprd")
    two = framing.build_frame(
        [
            datagram(framing.CMD_FPRD, ado=0x130, data=b"\xaa\xbb", more=True),
            datagram(framing.CMD_BRD, ado=0x130, data=b"\xcc\xdd"),
        ]
    )
    want = ethercat_endpoint._frame_facts(one)
    got = ethercat_endpoint._frame_facts(two)
    assert ethercat_endpoint._deviation(want, got).startswith("数据报条数不同：预期 1 条，线上 2 条")


def test_the_deviation_sentence_points_at_the_field_that_moved():
    want = ethercat_endpoint._frame_facts(_wire("fprd", adp=0x03E9))
    got = ethercat_endpoint._frame_facts(_wire("fprd", adp=0x03EA))
    sentence = ethercat_endpoint._deviation(want, got)
    assert "adp: 预期 0x03E9 → 实际 0x03EA" in sentence
    assert "抓包路径与发送路径不同侧" in sentence


def test_the_deviation_is_silent_when_the_two_facts_agree():
    facts = ethercat_endpoint._frame_facts(_wire("fprd"))
    assert ethercat_endpoint._deviation(facts, facts) == ""


# ---- 设备外壳：只校「起不起来」，真二层循环归 live 验收 ----


class _FakeSlaveLoop:
    """假的常驻从站外壳：只记下 :meth:`start_l2` 收到了什么参数。"""

    def __init__(self) -> None:
        self.started: dict[str, Any] | None = None
        self.stops = 0
        self.info: dict[str, Any] = {"backend": "icsgen 自研", "transports": ["l2"]}

    def start_l2(self, **kwargs: Any) -> None:
        self.started = kwargs

    def stop(self) -> None:
        self.stops += 1

    def describe(self) -> dict[str, Any]:
        return dict(self.info)


def _device_config(**options: Any) -> live_endpoint.DeviceConfig:
    return live_endpoint.DeviceConfig(
        protocol="ethercat",
        transport="l2",
        listen_ip="",
        peer_ip="",
        options={"device_iface": "dcat.test", "mac_dst": "02:00:00:00:00:02", **options},
    )


def test_the_endpoint_makes_a_layer_two_slave_server():
    assert isinstance(
        ethercat_endpoint.EthercatEndpoint().make_server(_device_config()),
        ethercat_endpoint.EthercatLiveServer,
    )


@pytest.mark.parametrize("missing", ["device_iface", "mac_dst"])
def test_the_live_server_needs_an_interface_and_a_device_mac(missing):
    """二层从站没有 IP 与端口可退：这两个字段缺一个就起不了。"""
    server_obj = ethercat_endpoint.EthercatLiveServer(_device_config(**{missing: ""}))
    with pytest.raises(ServerStartError, match="接口名与设备 MAC"):
        server_obj.start()


def test_the_live_server_refuses_to_start_without_the_raw_socket_capability(monkeypatch):
    monkeypatch.setattr(ethercat_endpoint, "l2_supported", lambda: False)
    with pytest.raises(ServerStartError, match="CAP_NET_RAW") as caught:
        ethercat_endpoint.EthercatLiveServer(_device_config()).start()
    assert "没有任何可退的传输" in str(caught.value)


def test_the_live_server_hands_the_scene_l2_parameters_to_the_slave_loop(monkeypatch):
    loops: list[_FakeSlaveLoop] = []

    def _spawn() -> _FakeSlaveLoop:
        loop = _FakeSlaveLoop()
        loops.append(loop)
        return loop

    monkeypatch.setattr(ethercat_endpoint, "l2_supported", lambda: True)
    monkeypatch.setattr(ethercat_endpoint.server, "EthercatDeviceServer", _spawn)
    device = ethercat_endpoint.EthercatLiveServer(
        _device_config(peer_mac="02:00:00:00:00:01", ether_type=0x88A4, vlan_id=123)
    )
    device.start()
    assert loops[0].started == {
        "iface": "dcat.test",
        "local_mac": "02:00:00:00:00:02",
        "peer_mac": "02:00:00:00:00:01",
        "ether_type": 0x88A4,
        "vlan_id": 123,
    }
    device.stop()
    assert loops[0].stops == 1


def test_a_scene_that_declares_no_ethertype_still_gets_the_ethercat_one(monkeypatch):
    loops: list[_FakeSlaveLoop] = []
    monkeypatch.setattr(ethercat_endpoint, "l2_supported", lambda: True)
    monkeypatch.setattr(
        ethercat_endpoint.server,
        "EthercatDeviceServer",
        lambda: loops.append(_FakeSlaveLoop()) or loops[-1],
    )
    ethercat_endpoint.EthercatLiveServer(_device_config()).start()
    assert loops[0].started["ether_type"] == server.ETHERCAT_ETHERTYPE
    assert loops[0].started["vlan_id"] is None, "不打标签就是 None，不是 0"


def test_describe_falls_back_to_the_configured_interface_before_the_loop_starts():
    """ready 行要在从站循环起来之前就能报出本机用哪个接口与 MAC。"""
    info = ethercat_endpoint.EthercatLiveServer(_device_config()).describe()
    assert info["backend"] == "icsgen 自研" and info["transports"] == ["l2"]
    assert info["iface"] == "dcat.test" and info["mac"] == "02:00:00:00:00:02"
    assert info["station_address"] == "0x03E9" and info["al_state"] == "OP"
    json.dumps(info, ensure_ascii=False)


def test_describe_keeps_the_loop_own_report_once_it_started():
    device = ethercat_endpoint.EthercatLiveServer(_device_config())
    device._device = _FakeSlaveLoop()
    device._device.info.update(iface="真接口", mac="真 MAC")
    info = device.describe()
    assert info["iface"] == "真接口" and info["mac"] == "真 MAC"


def test_stopping_a_server_that_never_started_is_quiet():
    device = ethercat_endpoint.EthercatLiveServer(_device_config())
    device.stop()
    device.stop()
