"""IEC 60870-5-104 端到端：变异白名单、数据集、CLI 与 tshark 交叉校验。

层次比 DNP3 薄（APCI(6) ⊃ ASDU，没有校验和），交叉校验的口径随之是两重：

| 校验 | 依据 | 落在哪个测试 |
|---|---|---|
| 帧自洽（0x68 / 声明长度 / I-S-U 格式） | 自己的 `framing.parse_frame` | 本文件的 CI 断言 |
| 线上语义（typeId / COT / IOA / utype） | tshark 的 `iec60870_104`+`iec60870_asdu` | 本文件的 tshark 断言 |

⚠️ **tshark 交叉校验在 CI 上是跳过的**（CI 机器没有 tshark），由不依赖
tshark 的等价断言兜底。

⚠️ **畸形帧（声明长度改小）仍被 tshark 认成 IEC 104**：它报
``Malformed Packet (Exception occurred)`` 或 ``ERR Short Asdu`` 并置
expert 通道（实测，形态见 `framing.py` 模块 docstring 的第二种）—— 这与
DNP3 改大长度「dissector 不上交」的形态相反，两边的断言不能互抄。
"""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from scapy.all import IP, TCP, Raw, wrpcap
from typer.testing import CliRunner

from icsgen.cli import app
from icsgen.codec.fields import FIELD_SIZES
from icsgen.generator import MODE_SYNTHETIC, build_dataset
from icsgen.mutate.engine import mutate_frames
from icsgen.protocols.base import BuildContext
from icsgen.protocols.iec104 import framing, server
from icsgen.protocols.iec104.adapter import load_iec104_adapter
from icsgen.protocols.iec104.layouts import APCI_FRAMES, get_layout
from icsgen.protocols.registry import get_catalog, get_protocol, get_whitelist
from icsgen.spec.loader import load_scenario
from icsgen.spec.model import Operation, Variant

ROOT = Path(__file__).resolve().parents[1]
SCENARIO_PATH = ROOT / "scenarios" / "iec104_tcp_demo.yaml"

#: IEC 104 的 TCP 缺省端口 —— tshark 的 dissector 挂在它上面（无 heuristic），
#: 端口写错时整段字节只被当成 TCP 载荷，一个 iec60870_104.* 字段都导不出
IEC104_PORT = 2404

#: 内核的四条字段类规则（`icsgen/mutate/rules.py`）；IEC 104 没有 CRC，
#: crc_corrupt 在白名单里拿不到偏移，一条变异都不产出
KERNEL_CONCEPT_RULES = [
    "func_code_corrupt",
    "length_field_corrupt",
    "address_corrupt",
    "crc_corrupt",
]

#: U 帧控制字节 → tshark 的 ``iec60870_104.utype`` 值（``tshark -G values`` 实测）
U_TYPE_VALUES = {
    framing.U_STARTDT_ACT: 0x01,
    framing.U_STARTDT_CON: 0x02,
    framing.U_STOPDT_ACT: 0x04,
    framing.U_STOPDT_CON: 0x08,
    framing.U_TESTFR_ACT: 0x10,
    framing.U_TESTFR_CON: 0x20,
    framing.U_UNDEFINED_STARTDT: 0x03,
    framing.U_UNDEFINED_STOPDT: 0x05,
    framing.U_UNDEFINED_TESTFR: 0x11,
}


@pytest.fixture(scope="module")
def adapter():
    return load_iec104_adapter()


@pytest.fixture(scope="module")
def ctx():
    return BuildContext()


@pytest.fixture(scope="module")
def catalog():
    return get_catalog("iec104")


def _float_params(entry) -> frozenset[str]:
    """catalog 里声明为 ``number`` 的参数 —— 布局中它们是 4 字节 ``bytes``。"""
    return frozenset(
        name
        for name, spec in entry.params.items()
        if isinstance(spec, dict) and spec.get("type") == "number"
    )


def _effective_params(entry, variant: Variant) -> dict:
    """请求侧实际用到的参数：catalog 缺省值 + 边界变体把所有参数顶到上界。"""
    values = {
        name: spec["default"]
        for name, spec in entry.params.items()
        if isinstance(spec, dict) and "default" in spec
    }
    if variant is Variant.BOUNDARY:
        for name, spec in entry.params.items():
            if isinstance(spec, dict) and "maximum" in spec:
                values[name] = spec["maximum"]
    return values


def _field_spans(fields) -> dict[str, tuple[int, int]]:
    """布局字段 → (相对偏移, 字节宽度)，与内核宽度表一致。"""
    spans: dict[str, tuple[int, int]] = {}
    offset = 0
    for field in fields:
        width = field.count if field.type == "bytes" and field.count else FIELD_SIZES[field.type]
        spans[field.name] = (offset, width)
        offset += width
    return spans


def _endian_of(fields, name: str) -> str:
    return next(field.endian for field in fields if field.name == name)


def _write_pcap(path: Path, payloads: list[bytes]) -> None:
    """把裸帧封成 IP/TCP 写 pcap —— 每包一个源端口，免得被并进同一条流。"""
    packets = []
    seq = 1000
    for index, payload in enumerate(payloads):
        packets.append(
            IP(src="10.0.0.1", dst="10.0.0.2")
            / TCP(sport=42000 + index, dport=IEC104_PORT, seq=seq, flags="PA")
            / Raw(load=payload)
        )
        seq += len(payload)
    wrpcap(str(path), packets)


def _collect(adapter, ctx, catalog, variants: tuple[str, ...]):
    """op × 变体 → [(标签, 帧, parse_frame 结果)]，请求在前应答在后。"""
    collected: list[tuple[str, bytes, dict]] = []
    for entry in catalog.operations.values():
        for variant in entry.variants:
            if variant not in variants:
                continue
            op = Operation(op=entry.name, variant=Variant(variant))
            request = adapter.build(op, ctx).payload
            collected.append((f"{entry.name}/{variant}/req", request, framing.parse_frame(request)))
            response = adapter.build_response(op, ctx)
            if response is not None:
                collected.append(
                    (
                        f"{entry.name}/{variant}/res",
                        response.payload,
                        framing.parse_frame(response.payload),
                    )
                )
    return collected


def _tshark_fields(tshark: str, pcap: Path, fields: list[str], display: str | None) -> list[list[str]]:
    command = [tshark, "-r", str(pcap), "-T", "fields"]
    for field in fields:
        command += ["-e", field]
    if display:
        command += ["-Y", display]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    return [line.split("\t") for line in result.stdout.splitlines() if line.strip()]


# ---- 变异白名单 ----


def test_the_iec104_whitelist_is_registered():
    whitelist = get_whitelist("iec104")
    assert whitelist is not None
    assert whitelist.protocol == "iec104"
    assert whitelist.anchors == {"frame": 0}


def test_the_iec104_whitelist_locates_its_fields(adapter, ctx):
    """偏移的来历（`mutation.yaml`）：APCI 头恒 6 字节，故::

        length → 1（APDU 长度，big）      code    → 6（typeId）
        address → 10（公共地址 2 字节小端） crc     → 无（104 没有校验和）
    """
    whitelist = get_whitelist("iec104")
    for op_name in ("iec104.read_measurement", "iec104.single_command_execute"):
        for frame in (
            adapter.build(Operation(op=op_name), ctx).payload,
            adapter.build_response(Operation(op=op_name), ctx).payload,
        ):
            assert whitelist.locate("length", frame) == (1, 1, "big")
            assert whitelist.locate("code", frame) == (6, 1, "big")
            assert whitelist.locate("address", frame) == (10, 2, "little")
            assert whitelist.locate("crc", frame) is None


def test_the_whitelist_guard_keeps_u_and_s_frames_out_of_code_and_address(adapter, ctx):
    """⚠️ U / S 帧只有 6 字节，没有 typeId 与公共地址 —— 位级守卫
    （ctrl1 bit0 == 0，即「这是 I 帧」）把它们挡在 code / address 之外，
    否则内核会把 U 帧的 ctrl4 当成 typeId 来改。"""
    whitelist = get_whitelist("iec104")
    for op_name in ("iec104.start_delivery", "iec104.sequence_ack"):
        frame = adapter.build(Operation(op=op_name), ctx).payload
        assert whitelist.locate("length", frame) == (1, 1, "big")  # 长度谁都有
        assert whitelist.locate("code", frame) is None
        assert whitelist.locate("address", frame) is None


def test_the_whitelist_guard_rejects_foreign_payloads(adapter, ctx):
    """守卫是起始字节 0x68 —— IEC 104 的端口可以被改写，不能靠端口判身份。"""
    whitelist = get_whitelist("iec104")
    modbus = bytes([0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x08])
    for concept in ("length", "code", "address"):
        assert whitelist.locate(concept, modbus) is None


def test_the_kernel_rules_hit_the_iec104_fields(adapter, ctx):
    """内核那三条适用规则在 IEC 104 上改的正是 104 的字段，一处不多。"""
    whitelist = get_whitelist("iec104")
    request = adapter.build(Operation(op="iec104.read_measurement"), ctx).payload
    response = adapter.build_response(Operation(op="iec104.read_measurement"), ctx).payload

    expectations = {
        "func_code_corrupt": (6, 7),
        "length_field_corrupt": (1, 2),
        "address_corrupt": (10, 12),
    }
    for rule, (lo, hi) in expectations.items():
        for frame in (request, response):
            mutated = mutate_frames([frame], [rule], 42, whitelist)
            assert len(mutated) == 1, rule
            candidate = mutated[0].frames[0]
            assert len(candidate) == len(frame), rule
            assert candidate[lo:hi] != frame[lo:hi], f"{rule} 没改到 {lo}:{hi}"
            assert candidate[:lo] == frame[:lo], f"{rule} 动了 {lo} 之前的字节"
            assert candidate[hi:] == frame[hi:], f"{rule} 动了 {hi} 之后的字节"


def test_crc_corrupt_has_nothing_to_hit(adapter, ctx):
    """IEC 104 没有校验和：``crc`` 概念是 null，规则一条变异都不产出。"""
    whitelist = get_whitelist("iec104")
    request = adapter.build(Operation(op="iec104.read_measurement"), ctx).payload
    assert mutate_frames([request], ["crc_corrupt"], 42, whitelist) == []


def test_a_mutated_code_or_address_turns_into_a_refusal(adapter, ctx):
    """变异不改帧的形（没有校验和可坏），改的是语义：从站按守卫拒成未知码。

    这一条同时是白名单偏移的正证：``code`` 顶出受理表 → 0x6C（未知类型），
    ``address`` 顶出公共地址 → 0x6E —— 若是偏移写错改到了别的字节，从站
    的答案就对不上这两个码。
    """
    whitelist = get_whitelist("iec104")
    station = server.Iec104SlaveServer(host="127.0.0.1", port=0)
    request = adapter.build(Operation(op="iec104.single_command_execute"), ctx).payload

    for rule, cause in (("func_code_corrupt", 0x6C), ("address_corrupt", 0x6E)):
        candidate = mutate_frames([request], [rule], 42, whitelist)[0].frames[0]
        assert framing.parse_frame(candidate)  # 帧形没坏
        reply = station.handle_frame(candidate)
        if reply is None:  # 撞上了不受理的合法形状（例如多对象），同样算拒
            continue
        answered = server.parse_asdu(bytes(framing.parse_frame(reply)["asdu"]))
        assert answered.cause == cause, f"{rule} 的变异没有撞到 {cause:#04x} 那道关"


# ---- CI 等价断言（不依赖 tshark） ----


def test_every_catalog_operation_and_variant_builds_a_self_consistent_frame(adapter, ctx, catalog):
    """catalog 的每一条覆盖条目都要能构建出自洽的请求与应答。

    自洽的判据：0x68 开头；整帧长 = 声明长度 + 2；格式是 I/S/U 之一；
    U 帧的功能位是已定义的六个组合（或 illegal_fc 的三个载体）；I 帧的
    ASDU 不少于九字节头；应答的 N(R) = 请求的 N(S) + 1。
    """
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            request = adapter.build(op, ctx).payload
            parsed = framing.parse_frame(request)
            assert request[0] == framing.START, entry.name
            assert len(request) == parsed["apdu_len"] + 2, entry.name
            assert parsed["trailing"] == 0, entry.name
            if parsed["type"] == framing.TYPE_I:
                assert len(bytes(parsed["asdu"])) >= server.ASDU_HEADER_LEN, entry.name
            elif parsed["type"] == framing.TYPE_U:
                assert parsed["function"] in U_TYPE_VALUES, entry.name

            response = adapter.build_response(op, ctx)
            if response is None:
                assert entry.layout == "sequence_ack" or variant == "illegal_fc", entry.name
                continue
            answered = framing.parse_frame(response.payload)
            assert answered["trailing"] == 0, entry.name
            if parsed["type"] == framing.TYPE_I:
                assert answered["nr"] == (parsed["ns"] + 1) & framing.SEQ_MASK, entry.name


def test_the_frames_carry_the_catalog_parameters(adapter, ctx, catalog):
    """帧里的字节必须真的是 catalog 声明的那些参数 —— 逐参数按偏移回读。

    请求侧查全部参数；应答侧同名参数**回显请求**（真设备的 mirroring 口径，
    见 `adapter._echo_response`），故边界变体的应答同样顶着上界。异常应答
    用请求侧的字段表（否定确认回显请求那条 ASDU），同名字段一样是回显。
    """
    for entry in catalog.operations.values():
        floats = _float_params(entry)
        layout = get_layout(entry.layout)
        request_spans = _field_spans(layout.request)
        response_spans = _field_spans(layout.response)
        for variant in entry.variants:
            kind = Variant(variant)
            op = Operation(op=entry.name, variant=kind)
            params = _effective_params(entry, kind)

            asdu = bytes(framing.parse_frame(adapter.build(op, ctx).payload)["asdu"])
            body = asdu[1:]  # 布局描述的是 typeId 之后的字节
            for name, value in params.items():
                offset, width = request_spans[name]
                written = body[offset : offset + width]
                if name in floats:
                    assert written == struct.pack("<f", float(value)), (
                        f"{entry.name}/{variant} 的 {name}：帧里是 {written.hex()}，"
                        f"不是 {value} 的 IEEE 754"
                    )
                else:
                    assert int.from_bytes(written, _endian_of(layout.request, name)) == int(value), (
                        f"{entry.name}/{variant} 的 {name}：帧里是 {written.hex()}，"
                        f"catalog 要的是 {value}"
                    )

            response = adapter.build_response(op, ctx)
            if response is None:
                continue
            response_fields = layout.request if kind is Variant.EXCEPTION else layout.response
            answered = bytes(framing.parse_frame(response.payload)["asdu"])[1:]
            for name, value in params.items():
                if name not in response_spans or name not in request_spans:
                    continue
                offset, width = response_spans[name]
                written = answered[offset : offset + width]
                if name in floats:
                    assert written == struct.pack("<f", float(value)), (
                        f"{entry.name}/{variant} 应答的 {name} 没回显：{written.hex()}"
                    )
                else:
                    assert int.from_bytes(written, _endian_of(response_fields, name)) == int(value), (
                        f"{entry.name}/{variant} 应答的 {name} 没回显：{written.hex()}"
                    )


def test_the_malformed_variant_corrupts_only_the_length_byte(adapter, ctx, catalog):
    """畸形变体只改 ``len`` 那一个字节，且改小后仍不低于声明值下界 4。

    ⚠️ U / S 帧的声明长度恒为 4、减无可减：它们的「畸形」被钳回原帧，
    与正常帧一字不差 —— 这是 `framing.corrupt_length` 的下界钳制，不是漏改。
    """
    for entry in catalog.operations.values():
        op = Operation(op=entry.name, variant=Variant.MALFORMED)
        normal = adapter.build(Operation(op=entry.name), ctx).payload
        broken = adapter.build(op, ctx).payload
        assert len(broken) == len(normal), entry.name
        assert broken[0] == framing.START and broken[2:] == normal[2:], entry.name
        if entry.layout in APCI_FRAMES:
            assert broken == normal, f"{entry.name} 的 U/S 帧不该有可减的长度"
        else:
            assert framing.MIN_DECLARED <= broken[1] < normal[1], entry.name


# ---- tshark 交叉校验（CI 上跳过） ----

TSHARK_FIELDS = [
    "frame.number",
    "_ws.col.Protocol",
    "iec60870_asdu.typeid",
    "iec60870_asdu.causetx",
    "iec60870_asdu.ioa",
    "iec60870_104.utype",
]


@pytest.mark.skipif(
    shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过"
)
def test_the_legit_frames_are_dissected_without_a_single_warning(tmp_path, adapter, ctx, catalog):
    """正常 + 边界的全部请求与应答 → 一帧一行、零 expert 告警、逐字段对拍。

    零告警覆盖了 IEC 104 最容易静默出错的两处：声明长度与 ASDU 体长
    （tshark 对它们走 expert 通道）。逐字段比 typeId / causetx / ioa / utype
    —— 自己的解析器与 Wireshark 的 dissector 对同一批字节必须给同一个答案。
    """
    tshark = shutil.which("tshark")
    collected = _collect(adapter, ctx, catalog, ("normal", "boundary"))
    assert len(collected) == 77  # 25 条 legit 覆盖条目，S 帧没有应答
    pcap = tmp_path / "iec104_legit.pcap"
    _write_pcap(pcap, [payload for _, payload, _ in collected])

    assert _tshark_fields(tshark, pcap, ["frame.number"], "_ws.expert") == [], "有 expert 告警"
    rows = _tshark_fields(tshark, pcap, TSHARK_FIELDS, "iec60870_104")
    assert len(rows) == len(collected), f"解出 {len(rows)} 行，期望 {len(collected)} 行"

    for (label, _, parsed), row in zip(collected, rows, strict=True):
        values = dict(zip(TSHARK_FIELDS, row, strict=True))
        assert "IEC 60870-5" in values["_ws.col.Protocol"], label
        kind = int(parsed["type"])
        if kind == framing.TYPE_I:
            asdu = bytes(parsed["asdu"])
            assert int(values["iec60870_asdu.typeid"]) == asdu[0], label
            assert int(values["iec60870_asdu.causetx"]) == asdu[2], label
            assert int(values["iec60870_asdu.ioa"]) == int.from_bytes(asdu[6:9], "little"), label
        elif kind == framing.TYPE_U:
            assert int(values["iec60870_104.utype"], 16) == U_TYPE_VALUES[int(parsed["function"])], label
        else:  # S 帧没有 ASDU 也没有 utype
            assert values["iec60870_asdu.typeid"] == "", label
            assert values["iec60870_104.utype"] == "", label


@pytest.mark.skipif(
    shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过"
)
def test_the_exception_responses_are_recognised_as_negative_confirmations(
    tmp_path, adapter, ctx, catalog
):
    """异常应答必须被 tshark 读成否定确认 —— Info 列出现 ``UkIOA_NEGA``，
    且 typeId 是**回显的请求那一个**（读命令的否定确认带着 102，不是 1）。"""
    tshark = shutil.which("tshark")
    labels: list[str] = []
    payloads: list[bytes] = []
    for entry in catalog.operations.values():
        if "exception" not in entry.variants:
            continue
        op = Operation(op=entry.name, variant=Variant.EXCEPTION)
        payloads.append(adapter.build(op, ctx).payload)
        labels.append(f"{entry.name}/req")
        response = adapter.build_response(op, ctx)
        payloads.append(response.payload)
        labels.append(f"{entry.name}/res")

    pcap = tmp_path / "iec104_exception.pcap"
    _write_pcap(pcap, payloads)
    rows = _tshark_fields(
        tshark, pcap, ["_ws.col.Info", "iec60870_asdu.typeid", "_ws.expert.message"], "iec60870_104"
    )
    assert len(rows) == len(payloads)
    for label, (info, type_id, expert) in zip(labels, rows, strict=True):
        entry = catalog.get(label.rsplit("/", 1)[0])
        assert expert == "", f"{label} 带 expert 告警：{expert}"
        assert int(type_id) == entry.func_code, label  # 两侧都是请求那个 typeId
        if label.endswith("/req"):
            assert "NEGA" not in info, label
        else:
            assert "UkIOA_NEGA" in info, f"{label} 的 Info 是 {info!r}"


@pytest.mark.skipif(
    shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过"
)
def test_the_malformed_frames_are_flagged_through_the_expert_channel(
    tmp_path, adapter, ctx, catalog
):
    """畸形帧（声明长度改小）仍被认成 IEC 104，但每一帧都带 expert 消息。

    与 DNP3「改大 → dissector 不上交」相反：本仓选改小，留下的语义是
    「这是一帧 IEC 104、只是长度对不上」—— tshark 报 Malformed Packet
    或 ERR Short Asdu，两种形态都算被工具认出来。
    """
    tshark = shutil.which("tshark")
    # 只有 I 帧有可减的长度（U/S 帧声明恒 4，畸形被钳回原帧，不算畸形）
    payloads = [
        adapter.build(Operation(op=entry.name, variant=Variant.MALFORMED), ctx).payload
        for entry in catalog.operations.values()
        if entry.layout not in APCI_FRAMES
    ]
    assert len(payloads) == catalog.count() - len(APCI_FRAMES)
    pcap = tmp_path / "iec104_malformed.pcap"
    _write_pcap(pcap, payloads)
    rows = _tshark_fields(
        tshark, pcap, ["frame.number", "_ws.col.Protocol", "_ws.expert.message"], None
    )
    assert len(rows) == len(payloads)
    for number, protocol, message in rows:
        assert "IEC 60870-5" in protocol, f"frame {number} 没进 dissector"
        assert message, f"frame {number} 没有 expert 消息（畸形没被认出来）"


@pytest.mark.skipif(
    shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过"
)
def test_the_illegal_u_frames_are_dissected_but_never_answered(tmp_path, adapter, ctx):
    """非法功能位组合照解不判畸形（格式对、语义错）—— 那正是这个变体要的。"""
    tshark = shutil.which("tshark")
    payloads = [
        adapter.build(Operation(op=name, variant=Variant.ILLEGAL_FC), ctx).payload
        for name in ("iec104.start_delivery", "iec104.stop_delivery", "iec104.test_frame")
    ]
    pcap = tmp_path / "iec104_illegal.pcap"
    _write_pcap(pcap, payloads)
    assert _tshark_fields(tshark, pcap, ["frame.number"], "_ws.expert") == []
    rows = _tshark_fields(tshark, pcap, ["iec60870_104.utype"], "iec60870_104")
    assert [int(row[0], 16) for row in rows] == [0x03, 0x05, 0x11]


# ---- 场景与数据集 ----


def test_the_demo_scenario_loads(catalog):
    scenario = load_scenario(SCENARIO_PATH, catalog)
    assert scenario.name == "iec104_tcp_demo"
    assert scenario.transport["kind"] == "tcp"
    assert scenario.transport["dport"] == IEC104_PORT
    assert len(scenario.operations) == 60
    variants = {operation.variant for operation in scenario.operations}
    assert {Variant.NORMAL, Variant.BOUNDARY, Variant.EXCEPTION, Variant.ILLEGAL_FC} <= variants


def test_the_demo_scenario_matches_the_catalog_coverage(catalog):
    """场景的 60 条 = catalog 的全部覆盖条目，一条不多一条不少。"""
    scenario = load_scenario(SCENARIO_PATH, catalog)
    wanted = {
        (entry.name, Variant(variant))
        for entry in catalog.operations.values()
        for variant in entry.variants
    }
    actual = [(operation.op, operation.variant) for operation in scenario.operations]
    assert set(actual) == wanted
    assert len(actual) == len(set(actual)) == catalog.coverage_count()
    silent = [operation.op for operation in scenario.operations if not operation.expect_response]
    assert sorted(silent) == [
        "iec104.sequence_ack",
        "iec104.start_delivery",
        "iec104.stop_delivery",
        "iec104.test_frame",
    ]
    # 三条 illegal_fc 与那条 S 帧不该有应答；其余 56 条都要等
    assert all(
        operation.variant is Variant.ILLEGAL_FC or operation.op == "iec104.sequence_ack"
        for operation in scenario.operations
        if not operation.expect_response
    )


def test_the_dataset_manifest_lists_the_iec104_protocol(tmp_path, catalog):
    scenario = load_scenario(SCENARIO_PATH, catalog)
    root = tmp_path / "ds"
    build_dataset(scenario, load_iec104_adapter(), root, name=scenario.name, mode=MODE_SYNTHETIC)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["protocols"] == ["iec104"]
    assert manifest["counts"]["legit"] == 39
    assert manifest["counts"]["abnormal"] == 21


def test_every_dataset_frame_parses_back(tmp_path, catalog):
    """数据集里落盘的每一帧（60 请求 + 56 应答）都能被自己的 framing 解回去。"""
    scenario = load_scenario(SCENARIO_PATH, catalog)
    root = tmp_path / "ds"
    build_dataset(scenario, load_iec104_adapter(), root, name=scenario.name, mode=MODE_SYNTHETIC)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert len(manifest["artifacts"]) == 60
    assert all(entry["protocol"] == "iec104" for entry in manifest["artifacts"])
    frame_files = sorted(
        path
        for path in root.rglob("*.bin")
        if path.parent.name == "frames"  # write_raw 还写一份同名 .hex 文本
    )
    assert len(frame_files) == 116  # 60 请求 + 56 应答（S 帧与 3 条非法 U 帧无应答）
    for path in frame_files:
        framing.parse_frame(path.read_bytes())


# ---- CLI ----


def test_cli_generates_and_mutates_an_iec104_dataset(tmp_path):
    """CLI 的 generate / mutate 对 IEC 104 同样跑得通 —— 白名单按协议取。"""
    runner = CliRunner()
    out = tmp_path / "ds"
    result = runner.invoke(
        app,
        [
            "generate",
            str(SCENARIO_PATH),
            "-o",
            str(out),
            "--protocol",
            "iec104",
            "--mode",
            MODE_SYNTHETIC,
        ],
    )
    assert result.exit_code == 0, result.output
    assert (out / "manifest.json").exists()

    fuzz = tmp_path / "fuzz"
    result = runner.invoke(
        app, ["mutate", str(out), "-o", str(fuzz), "--rules", "all", "--seed", "42"]
    )
    assert result.exit_code == 0, result.output
    manifest = json.loads((fuzz / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["counts"]["mutated"] > 0
    assert all(entry["protocol"] == "iec104" for entry in manifest["artifacts"])


def test_cli_catalog_reports_the_iec104_counts():
    runner = CliRunner()
    result = runner.invoke(app, ["catalog", "--protocol", "iec104"])
    assert result.exit_code == 0, result.output
    assert "22" in result.stdout
    assert "60" in result.stdout


# ---- 覆盖度 ----


def test_the_iec104_coverage_meets_the_ci_threshold():
    """覆盖条目数不得低于 CI 门槛（registry 里给 IEC 104 定的 50）。"""
    info = get_protocol("iec104")
    catalog = get_catalog("iec104")
    assert info.coverage_threshold == 50
    assert catalog.count() == 22
    assert catalog.coverage_count() == 60
    assert catalog.coverage_count() >= info.coverage_threshold
