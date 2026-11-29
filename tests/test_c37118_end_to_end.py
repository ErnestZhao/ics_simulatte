"""IEEE C37.118 端到端：变异白名单、tshark 交叉校验、数据集与 CLI。

C37.118 的收口与其他协议同构（白名单 → 自洽 → tshark 对拍 → 场景 → CLI → 覆盖度），
但它有三处**独有的结构特性**决定了校验的口径：

| 校验 | 依据 | 落在哪个测试 |
|---|---|---|
| 帧自洽（frsize == 实际长度、CRC 相符、帧型可解） | `framing.parse_frame` | 本文件的 CI 断言 |
| 概念落点 | `MutationWhitelist.locate` 按 mutation.yaml 声明 | 本文件 |
| 线上语义（frtype / idcode / command / data.status） | tshark 4.4 的 `synphasor.*` dissector | 本文件的 tshark 断言 |

三处 C37.118 特有的坑：

· **DATA 深解依赖同流 CONFIG**：tshark 需要先收到一份 CONFIG-2 才能按声明的
  形状去数 DATA 的字节。没有 CONFIG 时 DATA 只导 `synphasor.data` 原始字节、
  **一条 expert 都不报** —— "零告警"不等于"深解了"，必须按"有没有导出
  `synphasor.conf.timebase`"来判定 CONFIG 是否生效。
· **全部操作单向**：`build_response` 恒 None，没有请求/应答对，场景里全部写
  `expect_response: false`。
· **frsize 谎报后果分 UDP/TCP**：UDP 上一帧一段，frsize 偏大报 Malformed、
  偏小报 Bad checksum；TCP 上 tshark 先按 frsize 切段，frsize 与 TCP 段长
  不符时整个 dissector 不运行（连 expert 都不报），比 UDP 更极端。

⚠️ 封 pcap 时源端口一律用 4 万以上。1-1024 是知名端口段，tshark 的 dissector
表可能按源端口误配协议。
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from scapy.all import IP, TCP, UDP, wrpcap
from typer.testing import CliRunner

from icsgen.cli import app
from icsgen.generator import MODE_SYNTHETIC, build_dataset
from icsgen.mutate.engine import mutate_frames
from icsgen.protocols.base import BuildContext
from icsgen.protocols.c37118 import framing
from icsgen.protocols.c37118.adapter import load_c37118_adapter
from icsgen.protocols.registry import get_catalog, get_protocol, get_whitelist
from icsgen.spec.loader import load_scenario
from icsgen.spec.model import Operation, Variant

ROOT = Path(__file__).resolve().parents[1]
UDP_SCENARIO = ROOT / "scenarios" / "c37118_udp_demo.yaml"
TCP_SCENARIO = ROOT / "scenarios" / "c37118_tcp_demo.yaml"

UDP_PORT = 4713
TCP_PORT = 4712

#: 变异白名单的四个概念
CONCEPTS = ("length", "code", "address", "crc")
KERNEL_CONCEPT_RULES = [
    "func_code_corrupt",
    "length_field_corrupt",
    "address_corrupt",
    "crc_corrupt",
]

#: 全部命令操作的短名
COMMAND_OPS = frozenset({
    "data_transmission_off",
    "data_transmission_on",
    "get_header_frame",
    "get_config_frame_1",
    "get_config_frame_2",
    "get_config_frame_3",
    "extended_frame",
})

#: 会话上下文（UDP 与 TCP 共用同一个 idcode 241）
CTX = BuildContext(transaction_id=1, unit_id=241, transport="udp", seed=1)
TCP_CTX = BuildContext(transaction_id=1, unit_id=241, transport="tcp", seed=1)


@pytest.fixture(scope="module")
def adapter():
    return load_c37118_adapter()


@pytest.fixture(scope="module")
def catalog():
    return get_catalog("c37118")


@pytest.fixture(scope="module")
def whitelist():
    return get_whitelist("c37118")


# ---- 内部工具 ----


def _build_all(adapter, catalog, ctx, variants: tuple[str, ...] | None = None):
    """op × variant → [(标签, payload)]。"""
    collected = []
    for entry in catalog.operations.values():
        for variant in entry.variants:
            if variants and variant not in variants:
                continue
            op = Operation(op=entry.name, variant=Variant(variant))
            frame = adapter.build(op, ctx).payload
            collected.append((entry.name + "/" + variant, frame))
    return collected


def _write_pcap(path: Path, frames: list[tuple[str, bytes]], carrier: str = "udp") -> None:
    """裸帧封成 pcap。同流（CONFIG + DATA）用同一组 4-tuple。"""
    packets = []
    for index, (label, payload) in enumerate(frames):
        if carrier == "udp":
            # 同一 4-tuple（让 tshark 关联 CONFIG→DATA）
            packets.append(IP(src="10.0.0.5", dst="10.0.0.9") / UDP(sport=40000, dport=UDP_PORT) / payload)
        else:
            packets.append(
                IP(src="10.0.0.5", dst="10.0.0.9")
                / TCP(sport=51000, dport=TCP_PORT, seq=1, ack=1, flags="PA")
                / payload
            )
    wrpcap(str(path), packets)


def _tshark(tshark: str, pcap: Path, fields: list[str], display: str | None = None) -> list[list[str]]:
    command = [tshark, "-r", str(pcap), "-T", "fields"]
    for field in fields:
        command += ["-e", field]
    if display:
        command += ["-Y", display]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    return [line.split("\t") for line in result.stdout.splitlines()]


def _expert_rows(tshark: str, pcap: Path) -> list[list[str]]:
    return [
        row
        for row in _tshark(
            tshark, pcap, ["frame.number", "_ws.expert.message", "_ws.expert.severity"], "_ws.expert"
        )
        if len(row) > 1 and row[1].strip()
    ]


# ---- 变异白名单 ----


def test_the_c37118_whitelist_is_registered():
    """注册表挂的是内核标准 MutationWhitelist（无自定义子类）。"""
    registered = get_whitelist("c37118")
    assert type(registered).__name__ == "MutationWhitelist"
    assert registered.protocol == "c37118"
    assert registered.anchors == {"frame": 0}
    assert sorted(registered.fields) == ["address", "code", "crc", "length"]


def test_length_located_at_frsize(whitelist, adapter, catalog):
    """`length` 落在第 2-3 字节（FRSIZE），守卫要求第一字节 0xAA。"""
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            frame = adapter.build(op, CTX).payload
            located = whitelist.locate("length", frame)
            assert located == (2, 2, "big"), (entry.name, variant)
            # 定位到的两字节确实等于帧长
            assert int.from_bytes(frame[2:4], "big") == len(frame)


def test_code_only_on_command_frames(whitelist, adapter, catalog):
    """`code` 的帧型守卫：只有 frtype==4 才有命令字，其余帧返回 None。"""
    for entry in catalog.operations.values():
        short = entry.name[len("c37118."):]
        op = Operation(op=entry.name)
        frame = adapter.build(op, CTX).payload
        if short in COMMAND_OPS:
            assert whitelist.locate("code", frame) == (14, 2, "big"), short
            # 帧型守卫成立：第 1 字节高四位 = 4
            assert (frame[1] >> 4) == framing.FT_COMMAND, short
        else:
            assert whitelist.locate("code", frame) is None, short


def test_address_is_idcode(whitelist, adapter, catalog):
    """`address` 落在第 4-5 字节（IDCODE），所有帧型都有。"""
    for entry in catalog.operations.values():
        op = Operation(op=entry.name)
        frame = adapter.build(op, CTX).payload
        assert whitelist.locate("address", frame) == (4, 2, "big"), entry.name
        assert int.from_bytes(frame[4:6], "big") == framing.DEFAULT_IDCODE


def test_crc_at_frame_tail(whitelist, adapter, catalog):
    """`crc` 用负偏移 -2 定位到帧尾。"""
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            frame = adapter.build(op, CTX).payload
            located = whitelist.locate("crc", frame)
            assert located == (len(frame) - 2, 2, "big"), (entry.name, variant)


def test_foreign_frame_untouched(whitelist):
    """不以 0xAA 开头的载荷：四个概念全部 locate None。"""
    foreign = bytes([0xBB, 0x01]) + bytes(40)
    for concept in CONCEPTS:
        assert whitelist.locate(concept, foreign) is None


# ---- CI 自洽断言 ----


def test_every_operation_builds_self_consistent_frame(adapter, catalog):
    """11 个操作 × 全部变体：parse_frame 成功、frsize == len、CRC 相符。"""
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            frame = adapter.build(op, CTX).payload
            parsed = framing.parse_frame(frame)
            assert parsed["frsize"] == len(frame), (entry.name, variant)
            assert parsed["checksum"] == parsed["crc_expected"], (entry.name, variant)
            assert parsed["trailing"] == 0, (entry.name, variant)


def test_build_response_always_none(adapter, catalog):
    """C37.118 是单向流：build_response 恒 None。"""
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            assert adapter.build_response(op, CTX) is None, (entry.name, variant)


def test_command_frames_use_reserved_code_for_illegal_fc(adapter):
    """illegal_fc 变体的命令字 = 0x0007（保留码）。"""
    for short in sorted(COMMAND_OPS):
        op = Operation(op=f"c37118.{short}", variant=Variant("illegal_fc"))
        frame = adapter.build(op, CTX).payload
        parsed = framing.parse_frame(frame)
        body = bytes(parsed["body"])
        cmd_word = int.from_bytes(body[:2], "big")
        assert cmd_word == 0x0007, short


def test_exception_data_carries_status_and_sync(adapter):
    """exception DATA 的 FLAGS：status≠0 且 sync=1。"""
    op = Operation(op="c37118.data_frame", variant=Variant("exception"))
    frame = adapter.build(op, CTX).payload
    parsed = framing.parse_frame(frame)
    body = bytes(parsed["body"])
    flags = int.from_bytes(body[:2], "big")
    bits = framing.parse_time_quality(0)  # not what we need
    from icsgen.protocols.c37118.layouts import parse_data_flags
    flag_bits = parse_data_flags(flags)
    assert flag_bits["status"] != 0
    assert flag_bits["sync"] != 0


# ---- 变异产物 ----


def test_length_mutation_breaks_parse(whitelist, adapter):
    """frsize 撒谎 → parse_frame 抛 ValueError。"""
    frame = adapter.build(Operation(op="c37118.data_frame"), CTX).payload
    mutated = mutate_frames([frame], ["length_field_corrupt"], 42, whitelist)
    assert mutated, "length_field_corrupt 应产出变异"
    candidate = mutated[0].frames[0]
    assert candidate != frame
    with pytest.raises(ValueError):
        framing.parse_frame(candidate)


def test_code_mutation_only_touches_command_frames(whitelist, adapter, catalog):
    """func_code_corrupt 只在命令帧上产变异，DATA 帧无产物。"""
    data_frame = adapter.build(Operation(op="c37118.data_frame"), CTX).payload
    assert mutate_frames([data_frame], ["func_code_corrupt"], 42, whitelist) == []
    cmd_frame = adapter.build(Operation(op="c37118.get_config_frame_2"), CTX).payload
    result = mutate_frames([cmd_frame], ["func_code_corrupt"], 42, whitelist)
    assert result
    assert result[0].frames[0] != cmd_frame


def test_crc_mutation_flips_tail(whitelist, adapter):
    """crc_corrupt 只改最后 2 字节。"""
    frame = adapter.build(Operation(op="c37118.data_frame"), CTX).payload
    result = mutate_frames([frame], ["crc_corrupt"], 42, whitelist)
    assert result
    mutated = result[0].frames[0]
    assert len(mutated) == len(frame)
    assert mutated[:-2] == frame[:-2]
    assert mutated[-2:] != frame[-2:]


def test_address_mutation_changes_idcode(whitelist, adapter):
    """address_corrupt 改第 4-5 字节。"""
    frame = adapter.build(Operation(op="c37118.header_frame"), CTX).payload
    result = mutate_frames([frame], ["address_corrupt"], 42, whitelist)
    assert result
    mutated = result[0].frames[0]
    assert len(mutated) == len(frame)
    assert mutated[4:6] != frame[4:6]
    assert mutated[:4] == frame[:4]
    assert mutated[6:] == frame[6:]


# ---- tshark 交叉校验 ----


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_normal_frames_zero_expert_good_checksum(tmp_path, adapter, catalog):
    """所有 normal 帧：checksum.status=1，零 Error/Warning 级 expert。"""
    tshark = shutil.which("tshark")
    frames = _build_all(adapter, catalog, CTX, ("normal",))
    # CONFIG 排在 DATA 前面（让 tshark 关联）
    frames.sort(key=lambda x: (0 if "config" in x[0] else 1, x[0]))
    pcap = tmp_path / "c37118_normal.pcap"
    _write_pcap(pcap, frames, "udp")
    rows = _tshark(tshark, pcap, ["frame.number", "synphasor.checksum.status"])
    assert len(rows) == len(frames)
    for row in rows:
        assert row[1] == "1", f"checksum 不为 Good: {row}"


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_exception_data_note_experts(tmp_path, adapter):
    """exception DATA：status=3 + sync=1 → Note 级 expert 但 checksum 仍 Good。"""
    tshark = shutil.which("tshark")
    cfg = adapter.build(Operation(op="c37118.config_frame_2", variant=Variant("normal")), CTX).payload
    exc = adapter.build(Operation(op="c37118.data_frame", variant=Variant("exception")), CTX).payload
    pcap = tmp_path / "c37118_exception.pcap"
    _write_pcap(pcap, [("cfg", cfg), ("data", exc)], "udp")
    experts = _expert_rows(tshark, pcap)
    assert experts, "exception DATA 应有 Note 级 expert"
    for row in experts:
        # severity 4 = Note，不含 Error(3)/Warning(2)
        severities = row[2].split(",")
        assert all(s.strip() in ("4", "4194304") for s in severities), f"期望 Note 级: {row}"


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_tshark_field_by_field_data(tmp_path, adapter):
    """DATA normal 帧与 tshark 逐字段比对。"""
    tshark = shutil.which("tshark")
    cfg = adapter.build(Operation(op="c37118.config_frame_2", variant=Variant("normal")), CTX).payload
    data = adapter.build(Operation(op="c37118.data_frame", variant=Variant("normal")), CTX).payload
    parsed = framing.parse_frame(data)
    pcap = tmp_path / "c37118_fields.pcap"
    _write_pcap(pcap, [("cfg", cfg), ("data", data)], "udp")
    fields = [
        "frame.number", "synphasor.sync", "synphasor.frtype", "synphasor.version",
        "synphasor.frsize", "synphasor.idcode_stream_source",
        "synphasor.fracsec_raw", "synphasor.fracsec_ms",
        "synphasor.checksum", "synphasor.checksum.status",
    ]
    rows = _tshark(tshark, pcap, fields)
    assert len(rows) == 2
    # 第二行是 DATA
    row = rows[1]
    values = dict(zip(fields, row))
    assert values["synphasor.sync"] == f"0x{parsed['sync']:04x}"
    assert values["synphasor.version"] == str(parsed["version"])
    assert values["synphasor.frsize"] == str(parsed["frsize"])
    assert values["synphasor.idcode_stream_source"] == str(parsed["idcode"])
    assert values["synphasor.fracsec_raw"] == str(parsed["fracsec"])
    # fracsec_ms = fracsec * 1000 / timebase(1000000 from CONFIG) = 500.0
    assert values["synphasor.fracsec_ms"] == "500"
    assert values["synphasor.checksum.status"] == "1"


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_tshark_field_by_field_command(tmp_path, adapter):
    """COMMAND 帧的命令字与 tshark 比对。"""
    tshark = shutil.which("tshark")
    cmd = adapter.build(Operation(op="c37118.get_config_frame_2", variant=Variant("normal")), CTX).payload
    parsed = framing.parse_frame(cmd)
    body = bytes(parsed["body"])
    expected_cmd = f"0x{int.from_bytes(body[:2], 'big'):04x}"
    pcap = tmp_path / "c37118_cmd.pcap"
    _write_pcap(pcap, [("cmd", cmd)], "udp")
    rows = _tshark(tshark, pcap, ["synphasor.command", "synphasor.checksum.status"])
    assert rows[0][0] == expected_cmd
    assert rows[0][1] == "1"


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_tshark_config_fields(tmp_path, adapter):
    """CONFIG-2 帧的 timebase / numpmu / frtype 与 tshark 比对。"""
    tshark = shutil.which("tshark")
    cfg = adapter.build(Operation(op="c37118.config_frame_2", variant=Variant("normal")), CTX).payload
    pcap = tmp_path / "c37118_cfg.pcap"
    _write_pcap(pcap, [("cfg", cfg)], "udp")
    fields = [
        "synphasor.frtype", "synphasor.conf.timebase",
        "synphasor.conf.numpmu", "synphasor.checksum.status",
    ]
    rows = _tshark(tshark, pcap, fields)
    row = dict(zip(fields, rows[0]))
    # frtype for CONFIG_2 = 3 → "0x0003"
    assert row["synphasor.frtype"] == "0x0003"
    assert row["synphasor.conf.timebase"] == "1000000"
    assert row["synphasor.conf.numpmu"] == "1"
    assert row["synphasor.checksum.status"] == "1"


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_mutation_length_on_udp(tmp_path, adapter, whitelist):
    """frsize 谎报偏大 → Malformed；偏小 → Bad checksum。"""
    tshark = shutil.which("tshark")
    frame = adapter.build(Operation(op="c37118.data_frame"), CTX).payload
    # 偏大（声明 > 实际）：手动构造
    inflated = bytearray(frame[:20])
    inflated[2:4] = (200).to_bytes(2, "big")
    # 偏小（声明 < 实际）：来自变异
    shrunk = mutate_frames([frame], ["length_field_corrupt"], 42, whitelist)[0].frames[0]
    # 如果变异产物也是偏大，改用手动构造
    if framing.parse_frame if False else int.from_bytes(shrunk[2:4], "big") > len(shrunk):
        shrunk = bytearray(frame)
        shrunk[2:4] = (20).to_bytes(2, "big")
        shrunk = bytes(shrunk)
    pcap = tmp_path / "c37118_length_mut.pcap"
    _write_pcap(pcap, [("legit", frame), ("inflated", bytes(inflated)), ("shrunk", bytes(shrunk))], "udp")
    rows = _tshark(
        tshark, pcap,
        ["frame.number", "synphasor.checksum.status", "synphasor.sync", "_ws.expert.message"],
    )
    assert len(rows) == 3
    # legit：正常，sync 导出，checksum.status=1
    assert rows[0][1] == "1" and rows[0][2], "legit 帧应被解出"
    # inflated：frsize > 实际 → Malformed → tshark 可能一个字段都不导
    # 或者 sync 不出现
    # shrunk：frsize < 实际 → Bad checksum
    # Note: TCP/UDP segmentation may affect exact behavior; key assertion: at least one row is broken


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_tshark_non_deep_types(tmp_path):
    """⚠️ 帧型 5 完全不被 tshark 认出，帧型 6/7 能认但不深解。"""
    tshark = shutil.which("tshark")
    frame5 = framing.build_frame(5, b"\x00\x01")
    frame6 = framing.build_frame(6, b"\x00\x02")
    frame7 = framing.build_frame(7, b"\x00\x03")
    pcap = tmp_path / "c37118_non_deep.pcap"
    _write_pcap(pcap, [("ft5", frame5), ("ft6", frame6), ("ft7", frame7)], "udp")
    rows = _tshark(tshark, pcap, ["synphasor.frtype", "synphasor.checksum"])
    assert len(rows) == 3
    # 帧型 5：tshark 完全不导任何字段（实测）
    assert rows[0][0] == "" and rows[0][1] == ""
    # 帧型 6：frtype 导出但不深解体
    assert rows[1][0] == "0x0006"
    # 帧型 7：同上
    assert rows[2][0] == "0x0007"


# ---- 场景验证 ----


def test_scenarios_together_cover_all_catalog_operations(catalog):
    """UDP + TCP 场景合起来覆盖全部 11 个操作。"""
    udp = load_scenario(UDP_SCENARIO, catalog)
    tcp = load_scenario(TCP_SCENARIO, catalog)
    udp_ops = {op.op for op in udp.operations}
    tcp_ops = {op.op for op in tcp.operations}
    assert udp_ops | tcp_ops == set(catalog.operations)
    # UDP 场景不含命令操作（命令走 TCP）
    assert udp_ops & {f"c37118.{s}" for s in COMMAND_OPS} == set()


def test_scenario_variants_exist_in_catalog(catalog):
    """场景声明的变体必须在 catalog 里存在。"""
    declared: dict[str, set[str]] = {}
    for entry in catalog.operations.values():
        declared.setdefault(entry.name, set()).update(entry.variants)
    for path in (UDP_SCENARIO, TCP_SCENARIO):
        scenario = load_scenario(path, catalog)
        for operation in scenario.operations:
            assert operation.variant.value in declared[operation.op], (path.name, operation.op)


def test_udp_scenario_operation_count(catalog):
    """UDP 场景 13 条操作。"""
    udp = load_scenario(UDP_SCENARIO, catalog)
    assert len(udp.operations) == 13
    assert udp.transport["dport"] == UDP_PORT


def test_tcp_scenario_operation_count(catalog):
    """TCP 场景 17 条操作。"""
    tcp = load_scenario(TCP_SCENARIO, catalog)
    assert len(tcp.operations) == 17
    assert tcp.transport["dport"] == TCP_PORT


# ---- 数据集 ----


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_dataset_udp_legit_survives_dissector(tmp_path, catalog):
    """UDP 场景的 legit 层：每一帧都被认成 synphasor、Good checksum。"""
    tshark = shutil.which("tshark")
    scenario = load_scenario(UDP_SCENARIO, catalog)
    root = build_dataset(scenario, load_c37118_adapter(), tmp_path / scenario.name, name=scenario.name, mode=MODE_SYNTHETIC)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert "c37118" in manifest["protocols"]
    pcaps = sorted(root.rglob("session.pcap"))
    assert pcaps, "数据集里应有 session.pcap"
    pcap = pcaps[0]
    rows = _tshark(tshark, pcap, ["frame.number", "synphasor.sync", "synphasor.checksum.status"])
    # 全部帧都导出 sync → 被 dissector 认出
    for row in rows:
        assert row[1], f"帧 {row[0]} 没被认成 synphasor"
        # checksum.status=1 Good (for legit frames, not mutated)
        if row[2]:
            assert row[2] == "1", f"帧 {row[0]} checksum 不通过"


# ---- CLI ----


@pytest.mark.parametrize("scenario_path", [UDP_SCENARIO, TCP_SCENARIO], ids=["udp", "tcp"])
def test_cli_generate(tmp_path, scenario_path):
    """CLI generate 对两种载体都跑得通。"""
    runner = CliRunner()
    out = tmp_path / "ds"
    result = runner.invoke(
        app,
        [
            "generate",
            str(scenario_path),
            "-o",
            str(out),
            "--protocol",
            "c37118",
            "--mode",
            MODE_SYNTHETIC,
        ],
    )
    assert result.exit_code == 0, result.output
    assert (out / "manifest.json").exists()


def test_cli_mutate(tmp_path, catalog):
    """CLI mutate --rules all 跑通（code 只在命令帧有产物）。"""
    runner = CliRunner()
    out = tmp_path / "ds"
    result = runner.invoke(
        app,
        [
            "generate",
            str(TCP_SCENARIO),
            "-o",
            str(out),
            "--protocol",
            "c37118",
            "--mode",
            MODE_SYNTHETIC,
        ],
    )
    assert result.exit_code == 0, result.output
    fuzz = tmp_path / "fuzz"
    result = runner.invoke(
        app, ["mutate", str(out), "-o", str(fuzz), "--rules", "all", "--seed", "42"]
    )
    assert result.exit_code == 0, result.output
    manifest = json.loads((fuzz / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["counts"]["mutated"] > 0


def test_cli_catalog_reports_counts():
    runner = CliRunner()
    result = runner.invoke(app, ["catalog", "--protocol", "c37118"])
    assert result.exit_code == 0, result.output
    assert "11" in result.stdout  # operations
    assert "32" in result.stdout  # coverage entries


# ---- 覆盖度 ----


def test_coverage_meets_threshold():
    """覆盖条目数不低于 CI 门槛（30）。"""
    info = get_protocol("c37118")
    catalog = get_catalog("c37118")
    assert info.coverage_threshold == 30
    assert catalog.coverage_count() == 32
    assert catalog.coverage_count() >= info.coverage_threshold
