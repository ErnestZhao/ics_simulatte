"""IEC 60870-5-104 单元测试合集：framing / catalog / adapter / inspect / 自研从站 / live 端点。

真语料口径：``datasets/pcap-samples/`` 下 23 份 IEC104 抓包共 1538 帧
（I=1131 / S=234 / U=173），全部能过 :func:`framing.take_frames` +
:func:`framing.parse_frame`，且 ``build_frame(parse_frame(fr)) == fr`` 逐字节
全等 —— 本仓的切帧/拼帧口径与真设备一致这件事由这里钉住。
"""

from __future__ import annotations

import glob
import json
import socket
import struct
from pathlib import Path

import pytest
from scapy.all import TCP, rdpcap

from icsgen.codec.fields import FIELD_SIZES
from icsgen.protocols.base import BuildContext
from icsgen.protocols.iec104 import framing, server
from icsgen.protocols.iec104.adapter import IEC104_EXCEPTION_CODE, load_iec104_adapter
from icsgen.protocols.iec104.inspect import inspect_frame
from icsgen.protocols.iec104.layouts import (
    APCI_FRAMES,
    COMMON_ADDRESS,
    LAYOUTS,
    RESPONSE_TYPEIDS,
    get_layout,
)
from icsgen.protocols.registry import get_catalog, get_whitelist
from icsgen.spec.model import Operation, Variant
from icsgen.live import endpoint as live_endpoint
from icsgen.live.endpoints import iec104 as iec104_endpoint
from icsgen.live.topology import Topology
from icsgen.transport.spec import TransportSpec

ROOT = Path(__file__).resolve().parents[1]
DATASETS = ROOT / "datasets" / "pcap-samples"

#: 真样本清单（全部三处来源，都不大）
CAPTURE_GLOBS = (
    "IEC60870-5-104/*.pcap",
    "emrek/IEC60870-104/*.pcap",
    "wireshark-tests/iec104_coverage.pcap",
)

#: 真样本帧数下限 —— 少于此说明样本没找到或切帧口径变了
MIN_REAL_FRAMES = 1200


@pytest.fixture(scope="module")
def adapter():
    return load_iec104_adapter()


@pytest.fixture(scope="module")
def ctx():
    return BuildContext()


@pytest.fixture(scope="module")
def catalog():
    return get_catalog("iec104")


def _capture_files() -> list[Path]:
    paths = [Path(m) for pattern in CAPTURE_GLOBS for m in glob.glob(str(DATASETS / pattern))]
    return sorted(paths)


def _real_frames() -> list[bytes]:
    """真样本 TCP 载荷切出来的全部 APDU（粘包段也按声明长度切）。"""
    frames: list[bytes] = []
    for path in _capture_files():
        for pkt in rdpcap(str(path)):
            if TCP not in pkt:
                continue
            payload = bytes(pkt[TCP].payload)
            if not payload:
                continue
            buffer = bytearray(payload)
            try:
                frames.extend(framing.take_frames(buffer))
            except ValueError:
                continue  # 段头不在帧边界上（TCP 重组的活），跳过
    return frames


# ================= 源：tests/test_iec104_framing.py =================


def test_seq_field_is_the_value_shifted_left_by_one():
    """序号字段是 15 位左移 1 位：N(R)=2 在线上是 ``04 00``（真语料实测）。"""
    assert framing.seq_field(2) == b"\x04\x00"
    assert framing.parse_seq(b"\x04\x00") == 2
    assert framing.seq_field(0) == b"\x00\x00"
    for value in (1, 100, 32767):
        assert framing.parse_seq(framing.seq_field(value)) == value


def test_seq_field_wraps_at_15_bits():
    """序号是 15 位：32768 绕回 0 —— 多出的位进了 bit0 会被读成 U 帧。"""
    assert framing.parse_seq(framing.seq_field(0x8000)) == 0


def test_i_frame_layout():
    """I 帧：68 | len(=4+ASDU) | N(S)(2) | N(R)(2) | ASDU。"""
    frame = framing.i_frame(1, 2, b"\x64\x01")
    assert frame == bytes.fromhex("6806" "0200" "0400" "6401")
    parsed = framing.parse_frame(frame)
    assert parsed["type"] == framing.TYPE_I
    assert parsed["ns"] == 1 and parsed["nr"] == 2
    assert parsed["asdu"] == b"\x64\x01"
    assert parsed["trailing"] == 0


def test_s_frame_layout():
    """S 帧：68 04 01 00 + N(R)，不带 ASDU，也不需要应答。"""
    assert framing.s_frame(2) == bytes.fromhex("6804" "0100" "0400")
    parsed = framing.parse_frame(framing.s_frame(2))
    assert parsed["type"] == framing.TYPE_S
    assert parsed["nr"] == 2 and parsed["ns"] is None
    assert parsed["asdu"] == b""


def test_u_frame_layout():
    """U 帧：68 04 + 功能位 + 00 00 00。"""
    assert framing.u_frame(framing.U_STARTDT_ACT) == bytes.fromhex("680407000000")
    parsed = framing.parse_frame(framing.u_frame(framing.U_TESTFR_CON))
    assert parsed["type"] == framing.TYPE_U
    assert parsed["function"] == framing.U_TESTFR_CON


def test_u_and_s_frames_declaring_4_are_not_flagged_as_lying():
    """⚠️ 合法的 U / S 帧声明 4 —— 那是**声明值**的下界，不是整帧下界。

    钉住一个真 bug：曾把 ``MIN_APDU_LEN``（整帧 6 字节）当成 ``len`` 字段的
    下界，于是每一帧合法的 STARTDT 都被读成「长度字段在撒谎」。声明值下界
    是 :data:`framing.MIN_DECLARED` = 4（控制域定长），整帧才是 6。
    """
    for frame in (framing.u_frame(framing.U_STARTDT_ACT), framing.s_frame(0)):
        assert frame[1] == framing.MIN_DECLARED
        assert len(frame) == framing.MIN_APDU_LEN
        parsed = framing.parse_frame(frame)  # 不抛就是结论
        assert parsed["apdu_len"] == 4 and parsed["trailing"] == 0


def test_parse_frame_rejects_a_length_below_the_control_field():
    with pytest.raises(ValueError, match="长度字段撒谎"):
        framing.parse_frame(bytes.fromhex("6802" "0000"))


def test_parse_frame_rejects_a_length_beyond_the_bytes_at_hand():
    frame = framing.i_frame(0, 0, b"\x64\x01")
    broken = bytes([frame[0], frame[1] + 4]) + frame[2:]
    with pytest.raises(ValueError, match="实际只有"):
        framing.parse_frame(broken)


def test_parse_frame_rejects_a_bad_start_byte():
    with pytest.raises(ValueError, match="启动字符"):
        framing.parse_frame(bytes.fromhex("670407000000"))


def test_parse_frame_reports_trailing_bytes():
    """声明小于实际 → ``trailing`` 是差值；畸形变体与粘包都是这个形态。"""
    request = framing.i_frame(0, 0, b"\x64\x01\x06\x00\x01\x00\x00\x00\x00\x14")
    shrunk = framing.corrupt_length(request)
    parsed = framing.parse_frame(shrunk)  # 缩长度不是解析错误，是「多出来的字节」
    assert parsed["trailing"] == 4
    assert parsed["apdu_len"] == request[1] - 4


def test_corrupt_length_clamps_at_the_declared_minimum():
    """减到不足 4 会被钳回 4：tshark 对更小的声明换另一种形态报（模块 docstring）。"""
    assert framing.corrupt_length(framing.u_frame(framing.U_STARTDT_ACT)) == framing.u_frame(
        framing.U_STARTDT_ACT
    )


def test_take_frames_splits_coalesced_frames():
    first = framing.u_frame(framing.U_STARTDT_ACT)
    second = framing.i_frame(0, 0, b"\x64\x01")
    buffer = bytearray(first + second)
    assert framing.take_frames(buffer) == [first, second]
    assert buffer == bytearray()


def test_take_frames_waits_for_a_half_frame():
    frame = framing.i_frame(0, 0, b"\x64\x01")
    buffer = bytearray(frame[:5])
    assert framing.take_frames(buffer) == []
    assert bytes(buffer) == frame[:5]  # 半包留着等下一批


def test_take_frames_rejects_a_bad_start_and_a_lying_length():
    with pytest.raises(ValueError, match="启动字符"):
        framing.take_frames(bytearray(b"\x67\x04\x07\x00\x00\x00"))
    with pytest.raises(ValueError, match="长度字段撒谎"):
        framing.take_frames(bytearray(b"\x68\x02\x00\x00"))


def test_build_frame_round_trips_through_parse():
    for kind, kwargs in (
        (framing.TYPE_I, {"ns": 3, "nr": 4, "asdu": b"\x64\x01"}),
        (framing.TYPE_S, {"nr": 3}),
        (framing.TYPE_U, {"function": framing.U_STOPDT_ACT}),
    ):
        frame = framing.build_frame(kind, **kwargs)
        assert framing.parse_frame(frame)["type"] == kind
    with pytest.raises(ValueError, match="未知的 APDU 格式"):
        framing.build_frame(2)


def test_real_captures_parse_and_rebuild_byte_for_byte():
    """真语料 1538 帧：全部解析，且 ``build_frame(parse_frame(f)) == f``。

    这一条钉住的是「本仓的 APCI 切帧/拼帧口径与真设备一致」：序号左移、
    声明长度、三种格式都反解得回去，没有一处是「我们能造但读不回」的。
    """
    frames = _real_frames()
    assert len(frames) >= MIN_REAL_FRAMES, f"只切到 {len(frames)} 帧，样本没找到？"
    kinds = set()
    short_asdu = 0
    type_ids = set()
    for frame in frames:
        parsed = framing.parse_frame(frame)
        kind = int(parsed["type"])
        kinds.add(kind)
        rebuilt = framing.build_frame(
            kind,
            ns=int(parsed["ns"] or 0),
            nr=int(parsed["nr"] or 0),
            asdu=bytes(parsed["asdu"] or b""),
            function=int(parsed["function"] or 0),
        )
        assert rebuilt == frame, frame.hex()
        asdu = bytes(parsed["asdu"] or b"")
        if asdu:
            type_ids.add(asdu[0])
            if len(asdu) < server.ASDU_HEADER_LEN:
                short_asdu += 1
    assert kinds == {framing.TYPE_I, framing.TYPE_S, framing.TYPE_U}
    assert short_asdu == 1  # 1538 帧里只有一条 ASDU 装不下九字节头（实测）
    # 本仓受理的十三类与四个监视方向类型在真语料里都出现过
    assert server.SERVED_TYPE_IDS <= type_ids
    assert {1, 3, 13, 15} <= type_ids


# ================= 源：tests/test_iec104_catalog.py =================


def test_every_catalog_layout_resolves(catalog):
    """catalog 的每条布局都要能解析回 :data:`layouts.LAYOUTS`，且一一对应。"""
    assert catalog.count() == 22
    names = {entry.layout for entry in catalog.operations.values()}
    assert names == set(LAYOUTS)
    for name in names:
        assert get_layout(name) is LAYOUTS[name]


def test_coverage_count_matches_the_variants(catalog):
    """覆盖条目 = Σ 变体数：4 条 APCI（3×2+1×1）+ 总查询 2 + 其余 17×3。"""
    assert catalog.coverage_count() == 60
    assert sum(len(entry.variants) for entry in catalog.operations.values()) == 60


def test_param_maxima_are_the_tshark_bit_capacities(catalog):
    """参数上界一律是 tshark 位表容量，不是日历/语义合法域（boundary 的意义）。

    ``ioa`` 是 UINT24、``qcc`` 的 RQT 是低 6 位、CP56Time2a 各分量取各自
    的位掩码 —— 边界帧因此是一个「所有位置 1」的帧，日历上不存在是设计。
    """
    ioa_ops = [
        entry for entry in catalog.operations.values() if "ioa" in entry.params
    ]
    assert len(ioa_ops) == 13
    for entry in ioa_ops:
        assert entry.params["ioa"]["maximum"] == 0xFFFFFF
    assert catalog.get("iec104.counter_interrogation").params["qcc"]["maximum"] == 63
    clock = catalog.get("iec104.clock_sync").params
    assert clock["millisecond"]["maximum"] == 65535
    assert clock["minute"]["maximum"] == 63
    assert clock["hour"]["maximum"] == 31
    assert clock["day"]["maximum"] == 31
    assert clock["month"]["maximum"] == 15
    assert clock["year"]["maximum"] == 127


def test_illegal_fc_is_only_offered_on_the_three_u_frame_ops(catalog):
    """``illegal_fc`` 只给 U 帧操作：I 帧的「非法服务码」落在 typeId 上，
    改它会连带改变 ASDU 体的解法，坏出来的帧说不清是哪一类。"""
    offered = {
        entry.name
        for entry in catalog.operations.values()
        if "illegal_fc" in entry.variants
    }
    assert offered == {
        "iec104.start_delivery",
        "iec104.stop_delivery",
        "iec104.test_frame",
    }
    for entry in catalog.operations.values():
        if "illegal_fc" in entry.variants:
            assert APCI_FRAMES[entry.layout].illegal_ctrl is not None


def test_no_catalog_entry_declares_malformed(catalog):
    """畸形（APDU 长度撒谎）由适配器自己拼，不占覆盖条目 —— 与 DNP3 同口径。"""
    for entry in catalog.operations.values():
        assert "malformed" not in entry.variants


def test_i_frame_func_codes_are_exactly_the_served_type_ids(catalog):
    """I 帧操作的 typeId 都在从站受理表里；U/S 帧的 func_code 是控制字节。"""
    served = set()
    for entry in catalog.operations.values():
        if APCI_FRAMES.get(entry.layout) is None:
            assert entry.func_code in server.SERVED_TYPE_IDS, entry.name
            served.add(entry.func_code)
    assert served == set(server.SERVED_TYPE_IDS)
    assert catalog.get("iec104.start_delivery").func_code == framing.U_STARTDT_ACT
    assert catalog.get("iec104.stop_delivery").func_code == framing.U_STOPDT_ACT
    assert catalog.get("iec104.test_frame").func_code == framing.U_TESTFR_ACT
    assert catalog.get("iec104.sequence_ack").func_code == 1


def test_request_body_len_matches_the_layout_width(catalog):
    """``server.REQUEST_BODY_LEN[t]`` == 该布局请求侧宽度 − ASDU 头（8 字节）。

    受理判定按「体长精确相等」拒帧（多一字节 tshark 报 Invalid Apdulen、
    少一字节报 ERR Short Asdu），所以这张表必须与布局宽度和一字不差。
    """
    assert set(server.REQUEST_BODY_LEN) == set(server.SERVED_TYPE_IDS)

    def width(fields) -> int:
        return sum(
            field.count if field.type == "bytes" and field.count else FIELD_SIZES[field.type]
            for field in fields
        )

    for entry in catalog.operations.values():
        if APCI_FRAMES.get(entry.layout) is not None:
            continue
        body_len = width(get_layout(entry.layout).request) - (server.ASDU_HEADER_LEN - 1)
        assert server.REQUEST_BODY_LEN[entry.func_code] == body_len, entry.name


def test_request_causes_cover_exactly_the_served_types():
    assert set(server.REQUEST_CAUSES) == set(server.SERVED_TYPE_IDS)
    assert server.REQUEST_CAUSES[server.TYPE_READ] == frozenset({5})  # 读是 Req
    assert server.REQUEST_CAUSES[server.TYPE_INTERROGATION] == frozenset({6})  # 其余 Act


def test_response_typeids_are_the_monitor_direction(catalog):
    """只有四条读命令的应答换 typeId（读什么类型就答什么类型）。"""
    assert RESPONSE_TYPEIDS == {
        "read_binary": 1,
        "read_double": 3,
        "read_measurement": 13,
        "read_counter": 15,
    }
    for entry in catalog.operations.values():
        if entry.layout not in RESPONSE_TYPEIDS and APCI_FRAMES.get(entry.layout) is None:
            assert entry.func_code in server.SERVED_TYPE_IDS


# ================= 源：tests/test_iec104_adapter.py =================


@pytest.mark.parametrize(
    ("op_name", "request_hex", "response_hex"),
    [
        (
            "iec104.start_delivery",
            "680407000000",
            "68040b000000",
        ),
        ("iec104.sequence_ack", "680401000000", None),
        (
            "iec104.general_interrogation",
            "680e0000000064010600010000000014",
            "680e0000020064010700010000000014",
        ),
        (
            "iec104.read_measurement",
            "680d00000000660105000100c83200",
            "6812000002000d0105000100c832000000884100",
        ),
    ],
)
def test_golden_frames(adapter, ctx, op_name, request_hex, response_hex):
    """四条代表性帧的字节钉死：U act→con、S 无应答、Act→ActCon、读→换类型。"""
    op = Operation(op=op_name)
    assert adapter.build(op, ctx).payload.hex() == request_hex
    response = adapter.build_response(op, ctx)
    assert (response.payload.hex() if response else None) == response_hex


def test_every_operation_and_variant_builds_a_parseable_frame(adapter, ctx, catalog):
    """catalog 的全部 60 条覆盖条目都能构建，且构建出来的帧自己解得回去。"""
    frames = 0
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            request = adapter.build(op, ctx)
            parsed = framing.parse_frame(request.payload)
            assert parsed["trailing"] == 0, f"{entry.name}/{variant}"
            frames += 1
            response = adapter.build_response(op, ctx)
            if response is not None:
                assert framing.parse_frame(response.payload)["trailing"] == 0
                frames += 1
    # 60 请求 + 56 应答（S 帧与 3 条 illegal_fc 的 U 帧没有应答）
    assert frames == 116


def test_no_response_for_s_malformed_and_illegal_u_frames(adapter, ctx):
    """三类帧没有应答：S 帧（自己就是确认）、畸形帧（解不出）、非法功能位。"""
    assert adapter.build_response(Operation(op="iec104.sequence_ack"), ctx) is None
    malformed = Operation(op="iec104.read_measurement", variant=Variant.MALFORMED)
    assert adapter.build(malformed, ctx).payload  # 请求照样造得出来
    assert adapter.build_response(malformed, ctx) is None
    for op_name in ("iec104.start_delivery", "iec104.stop_delivery", "iec104.test_frame"):
        illegal = Operation(op=op_name, variant=Variant.ILLEGAL_FC)
        assert adapter.build_response(illegal, ctx) is None


def test_illegal_fc_swaps_only_the_u_function_bits(adapter, ctx):
    """非法功能位组合 = 合法 act 字节多置一位，其余五字节不动。"""
    expectations = {
        "iec104.start_delivery": framing.U_UNDEFINED_STARTDT,
        "iec104.stop_delivery": framing.U_UNDEFINED_STOPDT,
        "iec104.test_frame": framing.U_UNDEFINED_TESTFR,
    }
    for op_name, illegal_ctrl in expectations.items():
        normal = adapter.build(Operation(op=op_name), ctx).payload
        broken = adapter.build(Operation(op=op_name, variant=Variant.ILLEGAL_FC), ctx).payload
        assert broken[2] == illegal_ctrl
        assert broken[:2] == normal[:2] and broken[3:] == normal[3:]


def test_exception_requests_are_byte_identical_to_normal(adapter, ctx, catalog):
    """异常变体不改请求字节 —— 拒绝是设备的事，请求本身完全正常。"""
    for entry in catalog.operations.values():
        if "exception" not in entry.variants:
            continue
        normal = adapter.build(Operation(op=entry.name), ctx).payload
        exception = adapter.build(Operation(op=entry.name, variant=Variant.EXCEPTION), ctx).payload
        assert exception == normal, entry.name


def test_exception_response_only_changes_the_cause(adapter, ctx, catalog):
    """否定确认 = mirroring：回显整条 ASDU，只把 COT 换成 0x6F（47|P/N）。

    ⚠️ 读命令除外：它的**正向**应答换了 typeId（1/3/13/15），而否定确认按
    规范回显请求那条（typeId 仍是 102、体只有九字节头）—— 两种答法是规范
    本来就分开的，不是不一致。
    """
    for entry in catalog.operations.values():
        if "exception" not in entry.variants:
            continue
        op = Operation(op=entry.name, variant=Variant.EXCEPTION)
        response = adapter.build_response(op, ctx)
        assert response is not None, entry.name
        parsed = framing.parse_frame(response.payload)
        asdu = bytes(parsed["asdu"])
        assert asdu[2] == IEC104_EXCEPTION_CODE == 0x6F, entry.name
        assert asdu[0] == entry.func_code, f"{entry.name} 的否定确认没回显 typeId"
        if entry.func_code == server.TYPE_READ:
            # 读命令的请求只有九字节头，否定确认也就只有九字节
            assert len(asdu) == server.ASDU_HEADER_LEN, entry.name


def test_normal_response_swaps_cause_and_answers_with_the_read_type(adapter, ctx):
    """正向应答：Act(6)→ActCon(7)；读命令按被读数据的类型回答。"""
    response = adapter.build_response(Operation(op="iec104.general_interrogation"), ctx)
    asdu = bytes(framing.parse_frame(response.payload)["asdu"])
    assert asdu[0] == 100 and asdu[2] == 7
    for op_name, type_id in (
        ("iec104.read_binary_input", 1),
        ("iec104.read_double_input", 3),
        ("iec104.read_measurement", 13),
        ("iec104.read_counter", 15),
    ):
        asdu = bytes(
            framing.parse_frame(adapter.build_response(Operation(op=op_name), ctx).payload)["asdu"]
        )
        assert asdu[0] == type_id and asdu[2] == 5, op_name  # Req(5) 回答读


def test_response_sequence_numbers_follow_the_request(adapter):
    """应答的 N(S) 沿用请求、N(R) = 请求 N(S) + 1（那一项语义站得住）。"""
    ctx = BuildContext(transaction_id=7)
    op = Operation(op="iec104.general_interrogation")
    request = framing.parse_frame(adapter.build(op, ctx).payload)
    response = framing.parse_frame(adapter.build_response(op, ctx).payload)
    assert request["ns"] == 7
    assert response["ns"] == 7 and response["nr"] == 8


def test_float_params_are_ieee754_little_endian(adapter, ctx):
    """浮点参数按 IEEE 754 单精度小端落进 4 字节 ``bytes`` 字段。"""
    payload = adapter.build(Operation(op="iec104.setpoint_float"), ctx).payload
    asdu = bytes(framing.parse_frame(payload)["asdu"])
    assert asdu[9:13] == struct.pack("<f", 123.0)
    payload = adapter.build(Operation(op="iec104.parameter_float"), ctx).payload
    asdu = bytes(framing.parse_frame(payload)["asdu"])
    assert asdu[9:13] == struct.pack("<f", 42.5)


def test_boundary_pushes_params_to_their_maxima(adapter, ctx):
    """边界变体把整数与浮点参数都顶到 catalog 声明的上界。"""
    asdu = bytes(
        framing.parse_frame(
            adapter.build(
                Operation(op="iec104.read_measurement", variant=Variant.BOUNDARY), ctx
            ).payload
        )["asdu"]
    )
    assert asdu[6:9] == b"\xff\xff\xff"  # ioa = UINT24 全 1
    asdu = bytes(
        framing.parse_frame(
            adapter.build(
                Operation(op="iec104.setpoint_float", variant=Variant.BOUNDARY), ctx
            ).payload
        )["asdu"]
    )
    assert asdu[9:13] == struct.pack("<f", 1000.0)  # 浮点也顶到量程上界
    asdu = bytes(
        framing.parse_frame(
            adapter.build(
                Operation(op="iec104.counter_interrogation", variant=Variant.BOUNDARY), ctx
            ).payload
        )["asdu"]
    )
    assert asdu[9] == 63  # RQT 低 6 位全 1，FRZ 留在 0


def test_metadata_carries_the_frame_facts(adapter, ctx):
    op = Operation(op="iec104.read_measurement")
    request = adapter.build(op, ctx)
    assert request.metadata["frame_type"] == "I"
    assert request.metadata["func_code"] == 102
    assert request.metadata["type_id"] == 102
    assert request.metadata["ns"] == 0 and request.metadata["nr"] == 0
    assert request.metadata["is_exception"] is False
    response = adapter.build_response(Operation(op="iec104.read_measurement", variant=Variant.EXCEPTION), ctx)
    assert response.metadata["is_exception"] is True
    assert response.metadata["exception_code"] == 0x6F
    u_frame = adapter.build(Operation(op="iec104.start_delivery"), ctx)
    assert u_frame.metadata["frame_type"] == "U"
    assert u_frame.metadata["func_code"] == framing.U_STARTDT_ACT


def test_the_adapter_is_registered(adapter):
    from icsgen.protocols.registry import get_adapter

    assert get_adapter("iec104").name == "iec104"
    assert adapter.name == "iec104"


# ================= 源：tests/test_iec104_inspect.py =================


def test_every_operation_and_variant_previews_cleanly(adapter, ctx, catalog):
    """全部 116 帧（60 请求 + 56 应答）预览都不带「失败」二字。

    其中 4 条是读命令的异常应答：否定确认回显的是请求那条 ASDU（九字节头），
    预览必须按请求布局去解 —— 拿应答布局会报「数据不足」（本测试就是那条
    修复的回归钉子）。
    """
    frames = 0
    for entry in catalog.operations.values():
        layout = get_layout(entry.layout)
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            for direction, frame in (
                ("request", adapter.build(op, ctx)),
                ("response", adapter.build_response(op, ctx)),
            ):
                if frame is None:
                    continue
                view = inspect_frame(layout, frame.payload, ctx, direction)
                assert "失败" not in view.summary, f"{entry.name}/{variant}/{direction}: {view.summary}"
                frames += 1
    assert frames == 116


def test_exception_responses_are_flagged_with_the_negative_cause(adapter, ctx):
    op = Operation(op="iec104.single_command_execute", variant=Variant.EXCEPTION)
    layout = get_layout("single_command_execute")
    response = adapter.build_response(op, ctx)
    view = inspect_frame(layout, response.payload, ctx, "response")
    assert view.is_exception is True
    assert view.exception_code == 0x6F
    assert "否定确认" in view.summary


def test_u_frame_previews_name_the_function_bits(adapter, ctx):
    layout = get_layout("start_delivery")
    view = inspect_frame(layout, adapter.build(Operation(op="iec104.start_delivery"), ctx).payload, ctx, "request")
    assert "STARTDT act" in view.summary
    illegal = adapter.build(Operation(op="iec104.start_delivery", variant=Variant.ILLEGAL_FC), ctx)
    view = inspect_frame(layout, illegal.payload, ctx, "request")
    assert "非法功能位组合" in view.summary


def test_malformed_preview_shows_the_lying_length(adapter, ctx):
    """畸形帧预览不炸：APDU 长度一行给出「声明（实到）」两个数。"""
    layout = get_layout("read_measurement")
    frame = adapter.build(Operation(op="iec104.read_measurement", variant=Variant.MALFORMED), ctx)
    view = inspect_frame(layout, frame.payload, ctx, "request")
    length_field = next(f for f in view.fields if f.name == "APDU 长度")
    assert "实到" in length_field.value


def test_garbage_degrades_to_a_failure_summary(adapter, ctx):
    view = inspect_frame(get_layout("read_measurement"), b"not a frame", ctx, "request")
    assert view.summary.startswith("解析失败")


# ================= 源：自研 IEC104 从站（live 服务端） =================


def _ask(station, type_id, cause, ioa=0, body=b"", ca=None, vsq=0x01):
    """发一帧 I 帧，把应答拆成 (typeId, cause, ioa, body)；不应答给 None。"""
    frame = server.build_request(
        type_id, cause, ioa, body, common_address=station.address if ca is None else ca, vsq=vsq
    )
    reply = station.handle_frame(frame)
    if reply is None:
        return None
    answered = server.parse_asdu(bytes(framing.parse_frame(reply)["asdu"]))
    return (answered.type_id, answered.cause, answered.ioa, answered.body)


def test_the_four_gates_each_return_their_unknown_code():
    """四道关卡按规范次序：类型 0x6C → 原因 0x6D → 公共地址 0x6E → IOA 0x6F。"""
    station = server.Iec104SlaveServer(host="127.0.0.1", port=0)
    assert _ask(station, 200, 6, 4500, b"\x01")[1] == 0x6C  # 类型不在受理表
    assert _ask(station, 45, 3, 4500, b"\x01")[1] == 0x6D  # Spont 不是命令的原因
    assert _ask(station, 45, 6 | 0x40, 4500, b"\x01")[1] == 0x6D  # 请求自己带 P/N
    assert _ask(station, 45, 6, 4500, b"\x01", ca=777)[1] == 0x6E  # 地址不是本从站
    assert _ask(station, 45, 6, 4500, b"\x01\x02")[1] == 0x6F  # 体长与该类型不符
    assert _ask(station, 45, 6, 4500, b"\x01", vsq=0x02)[1] == 0x6F  # 多对象
    assert _ask(station, 45, 6, 4500, b"\x01", vsq=0x81)[1] == 0x6F  # SQ=1


def test_refusals_mirror_the_request_asdu():
    """否定确认回显收到的那条 ASDU：typeId、IOA、体字节原样带回。"""
    station = server.Iec104SlaveServer(host="127.0.0.1", port=0)
    type_id, cause, ioa, body = _ask(station, 46, 6, 4600, b"\x06", ca=777)
    assert (type_id, cause, ioa, body) == (46, 0x6E, 4600, b"\x06")


def test_reads_answer_with_the_type_of_the_table_the_ioa_hits():
    """读命令命中哪张表就用哪一类 typeId 回答，取值是布局缺省那一份。"""
    station = server.Iec104SlaveServer(host="127.0.0.1", port=0)
    assert _ask(station, 102, 5, 10010) == (1, 5, 10010, b"\x00")
    assert _ask(station, 102, 5, 10100) == (3, 5, 10100, b"\x01")
    assert _ask(station, 102, 5, 13000) == (13, 5, 13000, struct.pack("<f", 17.0) + b"\x00")
    assert _ask(station, 102, 5, 15000) == (15, 5, 15000, (1000).to_bytes(4, "little") + b"\x00")
    # 地址不在任何一张输入表：回显这条请求 + 0x6F
    assert _ask(station, 102, 5, 999000) == (102, 0x6F, 999000, b"")


def test_qoi_and_rqt_ranges():
    """QOI 1..16 与 20 受理；RQT 0..5 受理，其余一律 0x6F。"""
    station = server.Iec104SlaveServer(host="127.0.0.1", port=0)
    for qoi in (1, 4, 16, 20):
        assert _ask(station, 100, 6, 0, bytes([qoi]))[1] == 7
    for qoi in (0, 17, 19, 21):
        assert _ask(station, 100, 6, 0, bytes([qoi]))[1] == 0x6F
    for rqt in (0, 5):
        assert _ask(station, 101, 6, 0, bytes([rqt]))[1] == 7
    for rqt in (6, 63):
        assert _ask(station, 101, 6, 0, bytes([rqt]))[1] == 0x6F


def test_reset_process_rejects_the_reserved_rpi_zero():
    station = server.Iec104SlaveServer(host="127.0.0.1", port=0)
    assert _ask(station, 105, 6, 0, b"\x00")[1] == 0x6F
    assert _ask(station, 105, 6, 0, b"\x01")[1] == 7


def test_select_records_and_execute_writes():
    """选择位置 1 的命令只记账；去掉选择位才真写进点表。"""
    station = server.Iec104SlaveServer(host="127.0.0.1", port=0)
    assert _ask(station, 45, 6, 4500, b"\x80")[1] == 7  # 选择·分
    assert station.data.selections[4500] == 0x80
    assert station.data.single_command[4500] == 0x01  # 出厂值没动
    assert _ask(station, 45, 6, 4500, b"\x00")[1] == 7  # 直接执行·分
    assert station.data.single_command[4500] == 0


def test_clock_sync_is_stored_and_reset_process_clears_it():
    station = server.Iec104SlaveServer(host="127.0.0.1", port=0)
    cp56 = bytes.fromhex("080017130d086d")
    assert _ask(station, 103, 6, 0, cp56)[1] == 7
    assert station.data.time_sync == cp56
    _ask(station, 45, 6, 4500, b"\x80")
    assert _ask(station, 105, 6, 0, b"\x01")[1] == 7  # 复位
    assert station.data.time_sync == b""
    assert station.data.selections == {}
    assert station.data.single_command[4500] == 0x01


def test_the_test_bit_is_echoed_in_the_confirmation():
    """请求带测试位时确认原样带回（规范 7.4.1.6）。"""
    station = server.Iec104SlaveServer(host="127.0.0.1", port=0)
    assert _ask(station, 100, 6 | 0x80, 0, b"\x14")[1] == 7 | 0x80


def test_u_frames_answer_act_with_con_and_stay_silent_otherwise():
    station = server.Iec104SlaveServer(host="127.0.0.1", port=0)
    for act, con in (
        (framing.U_STARTDT_ACT, framing.U_STARTDT_CON),
        (framing.U_STOPDT_ACT, framing.U_STOPDT_CON),
        (framing.U_TESTFR_ACT, framing.U_TESTFR_CON),
    ):
        assert station.handle_frame(framing.u_frame(act)) == framing.u_frame(con)
    for silent in (
        framing.U_UNDEFINED_STARTDT,
        framing.U_UNDEFINED_STOPDT,
        framing.U_UNDEFINED_TESTFR,
        framing.U_STARTDT_CON,  # con 方向不该再被确认
    ):
        assert station.handle_frame(framing.u_frame(silent)) is None


def test_s_frames_and_short_asdus_get_no_reply():
    station = server.Iec104SlaveServer(host="127.0.0.1", port=0)
    assert station.handle_frame(framing.s_frame(3)) is None
    assert station.handle_frame(framing.i_frame(0, 0, b"\x01\x02")) is None


def test_a_malformed_frame_gets_no_reply():
    """长度撒谎的帧切出来装不下 ASDU 头 → 静默（与合成侧同口径）。"""
    station = server.Iec104SlaveServer(host="127.0.0.1", port=0)
    request = server.build_request(102, 5, 13000)
    assert station.handle_frame(framing.corrupt_length(request)) is None


def test_the_station_answers_on_a_real_socket():
    """真 TCP 回环：粘包一次发两帧，收回来两条应答。"""
    station = server.Iec104SlaveServer(host="127.0.0.1", port=0).start()
    try:
        with socket.create_connection(("127.0.0.1", station.port), timeout=3.0) as sock:
            first = server.build_request(100, 6, 0, b"\x14")
            second = framing.u_frame(framing.U_STARTDT_ACT)
            sock.sendall(first + second)
            buffer = bytearray()
            replies: list[bytes] = []
            while len(replies) < 2:  # 两条应答 16 + 6 字节，可能分几批到
                chunk = sock.recv(4096)
                assert chunk, "连接被对端关闭，应答没收齐"
                buffer += chunk
                replies.extend(framing.take_frames(buffer))
            assert len(replies) == 2
            answered = server.parse_asdu(bytes(framing.parse_frame(replies[0])["asdu"]))
            assert (answered.type_id, answered.cause) == (100, 7)
            assert replies[1] == framing.u_frame(framing.U_STARTDT_CON)
    finally:
        station.stop()


# ================= 源：IEC104 live 端点（离线部分） =================


def _loopback_ctx(adapter) -> live_endpoint.LiveContext:
    topology = Topology(
        netns="",
        host_iface="",
        device_iface="",
        src_ip="127.0.0.1",
        dst_ip="127.0.0.1",
        mac_src="02:00:00:00:00:01",
        mac_dst="02:00:00:00:00:02",
    )
    return live_endpoint.LiveContext(
        topology=topology,
        spec=TransportSpec(kind="tcp", dport=2404, src_ip="127.0.0.1", dst_ip="127.0.0.1"),
        build=BuildContext(),
        adapter=adapter,
    )


def test_the_endpoint_is_registered():
    assert "iec104" in live_endpoint.live_protocols()
    endpoint = live_endpoint.get_endpoint("iec104")
    assert isinstance(endpoint, iec104_endpoint.Iec104Endpoint)
    assert endpoint.protocol == "iec104"
    assert endpoint.transports == ("tcp",)


def test_supports_only_tcp():
    endpoint = iec104_endpoint.Iec104Endpoint()
    assert endpoint.supports("tcp") is True
    assert endpoint.supports("udp") is False
    assert endpoint.supports("l2") is False


def test_drive_before_open_raises():
    endpoint = iec104_endpoint.Iec104Endpoint()
    with pytest.raises(live_endpoint.LiveUnavailableError, match="先 open"):
        endpoint.drive(Operation(op="iec104.general_interrogation"), None)


def test_open_against_a_dead_port_raises(adapter):
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    dead = probe.getsockname()[1]
    probe.close()
    endpoint = iec104_endpoint.Iec104Endpoint()
    with pytest.raises(live_endpoint.LiveUnavailableError, match="连不上"):
        endpoint.open(_loopback_ctx(adapter))


def test_every_exception_trigger_buys_a_6f_from_the_station(adapter, ctx):
    """触发表的 17 条：顶过的参数发出去，从站真回 0x6F 的否定确认。"""
    assert len(iec104_endpoint._TRIGGERS) == 17
    station = server.Iec104SlaveServer(host="127.0.0.1", port=0)
    for op_name, (push, gist) in sorted(iec104_endpoint._TRIGGERS.items()):
        assert gist, op_name
        request = adapter.build(Operation(op=op_name, params=dict(push)), ctx).payload
        reply = station.handle_frame(request)
        assert reply is not None, op_name
        answered = server.parse_asdu(bytes(framing.parse_frame(reply)["asdu"]))
        assert answered.cause == 0x6F, op_name
        if "ioa" in push:
            assert answered.ioa == iec104_endpoint.OUT_OF_TABLE_IOA, op_name


def test_clock_sync_has_no_trigger_because_the_station_does_not_validate_it(adapter):
    """时钟同步顶不出否定确认（受控站不校验 CP56Time2a 合法域）→ 不假造异常。"""
    assert "iec104.clock_sync" not in iec104_endpoint._TRIGGERS
    op = Operation(op="iec104.clock_sync", variant=Variant.EXCEPTION)
    moved, trigger = iec104_endpoint._exception_trigger(op, _loopback_ctx(adapter))
    assert moved is op  # 参数一个没动
    assert trigger is not None and "顶不出否定确认" in trigger["reason"]  # 只留说明


def test_normal_operations_get_no_trigger(adapter):
    op = Operation(op="iec104.read_measurement")
    moved, trigger = iec104_endpoint._exception_trigger(op, _loopback_ctx(adapter))
    assert moved is op and trigger is None


def test_frame_facts_are_json_serializable(adapter, ctx, catalog):
    """``_frame_facts`` 的取值要原样进 manifest.json：全部可序列化。"""
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            for frame in (adapter.build(op, ctx), adapter.build_response(op, ctx)):
                if frame is not None:
                    json.dumps(iec104_endpoint._frame_facts(frame.payload))
    assert iec104_endpoint._frame_facts(b"garbage") == {"unparsed": b"garbage".hex()}


def test_explain_calls_a_byte_identical_frame_identical(adapter, ctx):
    endpoint = iec104_endpoint.Iec104Endpoint()
    frame = adapter.build_response(Operation(op="iec104.general_interrogation"), ctx).payload
    facts = endpoint.explain("response", frame, frame)
    assert facts["response_apci_matches"] is True
    assert facts["response_app_matches"] is True
    assert facts["response_deviation"] == "帧一字不差"


def test_explain_names_the_cause_deviation_in_words(adapter, ctx):
    """预期 ActCon、线上 0x6F → 报「传送原因不同」并带受控站拒绝的缘故。

    用命令而不是读命令：读命令的正向应答换 typeId（13）而否定确认回显 102，
    差异先撞在「类型标识」那一层；命令两侧同 typeId，差异才轮到传送原因。
    """
    endpoint = iec104_endpoint.Iec104Endpoint()
    op = Operation(op="iec104.single_command_execute")
    want = adapter.build_response(op, ctx).payload
    got = adapter.build_response(Operation(op="iec104.single_command_execute", variant=Variant.EXCEPTION), ctx).payload
    facts = endpoint.explain("response", want, got)
    assert facts["response_app_matches"] is False
    assert "传送原因不同" in facts["response_deviation"]
    assert "受控站拒绝" in facts["response_deviation"]


def test_explain_names_the_ioa_deviation_as_a_mirror_fact(adapter, ctx):
    endpoint = iec104_endpoint.Iec104Endpoint()
    want = adapter.build_response(Operation(op="iec104.single_command_execute"), ctx).payload
    pushed = adapter.build_response(
        Operation(op="iec104.single_command_execute", params={"ioa": 999000}), ctx
    ).payload
    deviation = endpoint.explain("response", want, pushed)["response_deviation"]
    assert "信息对象地址不同" in deviation and "999000" in deviation


def test_explain_for_u_frames_and_missing_expectations(adapter, ctx):
    endpoint = iec104_endpoint.Iec104Endpoint()
    act = adapter.build(Operation(op="iec104.start_delivery"), ctx).payload
    assert endpoint.explain("request", act, act)["request_deviation"] == "U 帧一字不差"
    other = adapter.build(Operation(op="iec104.stop_delivery"), ctx).payload
    assert "功能位组合不同" in endpoint.explain("request", act, other)["request_deviation"]
    assert endpoint.explain("response", None, b"whatever")[
        "response_deviation"
    ].startswith("本仓没有这一侧的预期字节")
    assert endpoint.explain("response", act, None) == {}


def test_make_server_binds_the_catalog_common_address_not_the_unit_id():
    """公共地址恒 1：104 没有 Modbus 那种 unit_id 口径，跟它走会全链路 0x6E。"""
    endpoint = iec104_endpoint.Iec104Endpoint()
    config = live_endpoint.DeviceConfig(
        protocol="iec104", transport="tcp", listen_ip="127.0.0.1", peer_ip="127.0.0.1", unit_id=7
    )
    device = endpoint.make_server(config)
    description = device.describe()
    assert description["backend"] == "icsgen 自研"
    assert description["common_address"] == COMMON_ADDRESS == 1
