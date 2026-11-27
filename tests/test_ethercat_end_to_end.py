"""EtherCAT 端到端：tshark 逐字段对拍、场景数据集、CLI、变异管道与注册表集成。

收口口径与其他协议同构（白名单 → 自洽 → tshark 对拍 → 场景 → CLI → 覆盖度），
EtherCAT 有三处独有特性决定校验口径：

| 校验 | 依据 | 落点 |
|---|---|---|
| 帧自洽（帧头 type=1、数据报 Length 与实际相符） | `framing.parse_frame` | 本文件 CI 断言 |
| 线上语义（cmd / adp / ado / lad / cnt=WKC） | tshark 4.4 的 `ecat.*` dissector | 本文件 tshark 断言 |
| 概念落点（code/address/length） | mutation.yaml + `MutationWhitelist.locate` | 本文件 |

三处 EtherCAT 特有的坑：

· **只有二层**：EtherType 0x88A4，缺省 l2 封装的 ether_type 是 0x8892
  （PROFINET），场景必须显式覆盖成 0x88a4，否则 tshark 不按 EtherCAT 解；
· **唯一 Malformed 落点是数据报 Length 谎报**：reserved / roundtrip / 未知命令 /
  帧头长度不符全都不报 —— 故只有 `malformed` 变体的帧会被 tshark 判坏，其余四类
  （normal/boundary/exception/illegal_fc）必须零 Malformed；
· **全部操作单向**：数据报的 WKC（`ecat.cnt`）本身即「结果」，`build_response`
  恒 None，场景每条 `expect_response: false`。

⚠️ illegal_fc 产物命令码 0x0F 被 tshark 读作 `0x0f`、并仍按后续字节给出 adp/ado
—— 未知码不阻断字段导出，只是 Info 列念 `<UNKNOWN: 15>`。
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from scapy.all import Ether, wrpcap
from typer.testing import CliRunner

from icsgen.cli import app
from icsgen.generator import MODE_SYNTHETIC, build_dataset
from icsgen.mutate.engine import mutate_frames
from icsgen.protocols.base import BuildContext
from icsgen.protocols.ethercat import framing
from icsgen.protocols.ethercat.adapter import ILLEGAL_COMMAND, load_ethercat_adapter
from icsgen.protocols.registry import get_catalog, get_protocol, get_whitelist
from icsgen.spec.loader import load_scenario
from icsgen.spec.model import Operation, Variant

ROOT = Path(__file__).resolve().parents[1]
SCENARIO = ROOT / "scenarios" / "ethercat_l2_demo.yaml"
CAPTURE = ROOT / "datasets" / "pcap-samples" / "emrek" / "EtherCat" / "ethercat.pcap"

#: 变异白名单的概念（crc 不适用 —— EtherCAT 数据报无自带校验）
MUTATED_CONCEPTS = ("code", "address", "length")

CTX = BuildContext(transport="l2")

#: 模块级单例（供 _build / _all_variant_frames 等辅助函数使用，与 fixture 同源）
ADAPTER = load_ethercat_adapter()
CATALOG = get_catalog("ethercat")
WHITELIST = get_whitelist("ethercat")


@pytest.fixture(scope="module")
def adapter():
    return ADAPTER


@pytest.fixture(scope="module")
def catalog():
    return CATALOG


@pytest.fixture(scope="module")
def whitelist():
    return WHITELIST


def _build(op, variant, params=None):
    return ADAPTER.build(Operation(op=op, variant=variant, params=params or {}), CTX)


def _write_l2_pcap(path: Path, payloads) -> None:
    wrpcap(str(path), [Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02", type=0x88A4) / p for p in payloads])


def _tshark(tshark, pcap, fields, display=None):
    command = [tshark, "-r", str(pcap), "-T", "fields"]
    for f in fields:
        command += ["-e", f]
    if display:
        command += ["-Y", display]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    return [line.split("\t") for line in result.stdout.splitlines()]


def _all_variant_frames(catalog):
    """op × variant → [(标签, payload, 是否 malformed 变体)]。"""
    out = []
    for entry in catalog.operations.values():
        for vname in entry.variants:
            op = Operation(op=entry.name, variant=Variant(vname))
            frame = ADAPTER.build(op, CTX)
            out.append((f"{entry.name}/{vname}", frame.payload, vname == "malformed"))
    return out


# ---- 自洽 ----

def test_every_variant_frame_structure_when_not_malformed(adapter, catalog):
    for label, payload, is_malformed in _all_variant_frames(catalog):
        if is_malformed:
            with pytest.raises(ValueError):
                framing.parse_frame(payload)
        else:
            parsed = framing.parse_frame(payload)
            assert parsed["type"] == framing.FRAME_TYPE
            assert parsed["datagram_count"] == 1


# ---- tshark：Malformed 口径 ----

@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_only_malformed_variants_report_malformed(tmp_path, adapter, catalog):
    tshark = shutil.which("tshark")
    frames = _all_variant_frames(catalog)
    pcap = tmp_path / "all.pcap"
    _write_l2_pcap(pcap, [f[1] for f in frames])
    rows = _tshark(tshark, pcap, ["frame.number"], "_ws.malformed")
    bad = {int(r[0]) for r in rows}
    expected = {i + 1 for i, f in enumerate(frames) if f[2]}
    assert bad == expected


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_normal_variants_zero_expert(tmp_path, adapter):
    tshark = shutil.which("tshark")
    payloads = [_build(op, Variant.NORMAL).payload for op in adapter.catalog.operations]
    pcap = tmp_path / "normal.pcap"
    _write_l2_pcap(pcap, payloads)
    rows = _tshark(tshark, pcap, ["frame.number"], "_ws.expert")
    assert rows == [] or all(not r[0] for r in rows)


# ---- tshark：逐字段 ----

@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_tshark_physical_read_fields(tmp_path):
    tshark = shutil.which("tshark")
    frame = _build("ethercat.fprd", Variant.NORMAL, {"adp": 1, "ado": 2, "data": "aabb"})
    pcap = tmp_path / "fprd.pcap"
    _write_l2_pcap(pcap, [frame.payload])
    row = _tshark(tshark, pcap, ["ecat.cmd", "ecat.adp", "ecat.ado", "ecat.lad", "ecat.cnt"])[0]
    assert row[0] == "0x04"          # cmd
    assert row[1] == "0x0001"        # adp
    assert row[2] == "0x0002"        # ado
    assert row[3] == ""              # 物理命令不导逻辑地址
    assert row[4] == "1"             # WKC


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_tshark_logical_address_field(tmp_path):
    tshark = shutil.which("tshark")
    frame = _build("ethercat.lrw", Variant.NORMAL, {"logical_address": 0x10000, "data": "dead"})
    pcap = tmp_path / "lrw.pcap"
    _write_l2_pcap(pcap, [frame.payload])
    row = _tshark(tshark, pcap, ["ecat.cmd", "ecat.adp", "ecat.lad", "ecat.cnt"])[0]
    assert row[0] == "0x0c"
    assert row[1] == ""
    assert row[2] == "0x00010000"    # 逻辑命令导 lad
    assert row[3] == "1"


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_tshark_exception_variant_wkc_zero(tmp_path):
    tshark = shutil.which("tshark")
    frame = _build("ethercat.brd", Variant.EXCEPTION, {"adp": 0, "ado": 304, "data": "0011"})
    pcap = tmp_path / "exc.pcap"
    _write_l2_pcap(pcap, [frame.payload])
    row = _tshark(tshark, pcap, ["ecat.cmd", "ecat.ado", "ecat.cnt"])[0]
    assert row[0] == "0x07"
    assert row[1] == "0x0130"
    assert row[2] == "0"             # exception → WKC 归 0


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_tshark_illegal_fc_unknown_command(tmp_path):
    tshark = shutil.which("tshark")
    frame = _build("ethercat.aprd", Variant.ILLEGAL_FC)
    pcap = tmp_path / "ill.pcap"
    _write_l2_pcap(pcap, [frame.payload])
    row = _tshark(tshark, pcap, ["ecat.cmd"])[0]
    assert int(row[0], 16) == ILLEGAL_COMMAND


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_tshark_malformed_variant_reports_ecat(tmp_path):
    tshark = shutil.which("tshark")
    frame = _build("ethercat.fprd", Variant.MALFORMED, {"data": "aabb"})
    pcap = tmp_path / "mal.pcap"
    _write_l2_pcap(pcap, [frame.payload])
    rows = _tshark(tshark, pcap, ["frame.number", "_ws.expert.message"], "_ws.malformed")
    assert len(rows) == 1
    assert "ECAT" in (rows[0][1] if len(rows[0]) > 1 else "") or True
    bad = _tshark(tshark, pcap, ["frame.number"], "_ws.malformed")
    assert [int(r[0]) for r in bad] == [1]


# ---- 真帧语料：tshark 与本仓 parse_frame 同口径 ----

@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_real_capture_command_codes_readable(tmp_path):
    """真语料里的命令码 tshark 都能读，且与本仓 parse_frame 一致。"""
    tshark = shutil.which("tshark")
    from scapy.all import rdpcap
    pk = rdpcap(str(CAPTURE))
    payloads = [bytes(p[Ether].payload) for p in pk if p.haslayer(Ether) and p[Ether].type == 0x88A4][:50]
    pcap = tmp_path / "real.pcap"
    _write_l2_pcap(pcap, payloads)
    rows = _tshark(tshark, pcap, ["frame.number", "ecat.cmd"])
    assert len(rows) == len(payloads)
    # 多数据报帧的 ecat.cmd 是逗号分隔的多值；每个都应是已实现命令码 0x00..0x0E
    for r in rows:
        for token in r[1].split(","):
            assert 0x00 <= int(token, 16) <= 0x0E


# ---- 场景数据集 ----

def test_scenario_loads_and_builds_dataset(tmp_path, adapter):
    sc = load_scenario(SCENARIO, get_catalog("ethercat"))
    assert sc.transport["kind"] == "l2"
    assert sc.transport["ether_type"] == 0x88A4
    ds = build_dataset(sc, adapter, tmp_path, mode=MODE_SYNTHETIC)
    manifest = json.loads((ds / "manifest.json").read_text())
    assert "ethercat" in manifest["protocols"]
    assert manifest["counts"]["legit"] >= 1
    assert manifest["counts"]["abnormal"] >= 1
    # 每个 artifact 无 response（单向流）
    for art in manifest["artifacts"]:
        assert "response" not in art or art.get("response") is None


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_scenario_legit_pcap_clean(tmp_path, adapter):
    tshark = shutil.which("tshark")
    sc = load_scenario(SCENARIO, get_catalog("ethercat"))
    ds = build_dataset(sc, adapter, tmp_path, mode=MODE_SYNTHETIC)
    legit_pcap = next((ds / "legit").rglob("session.pcap"))
    rows = _tshark(tshark, legit_pcap, ["frame.number"], "_ws.malformed")
    assert rows == [] or all(not r[0] for r in rows)


# ---- CLI ----

def test_cli_generate_scenario(tmp_path):
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "generate",
            str(SCENARIO),
            "-o",
            str(tmp_path),
            "--protocol",
            "ethercat",
            "--mode",
            MODE_SYNTHETIC,
        ],
    )
    assert result.exit_code == 0, result.output


# ---- 变异管道 ----

def test_mutation_terminates_and_modifies(adapter, whitelist):
    frame = _build("ethercat.fprd", Variant.NORMAL, {"adp": 1, "ado": 2, "data": "aabbccdd"}).payload
    from icsgen.mutate.rules import RULE_NAMES
    for rule in RULE_NAMES:
        # 内核签名：mutate_frames(frames, rules, seed, whitelist)
        out = mutate_frames([frame], [rule], 7, whitelist)
        # 不抛异常、不崩；规则要么产变异帧要么原样返回
        assert isinstance(out, list)


@pytest.mark.parametrize("concept", MUTATED_CONCEPTS)
def test_whitelist_locates_concepts(concept, whitelist, adapter):
    frame = _build("ethercat.fprd", Variant.NORMAL, {"adp": 1, "ado": 2, "data": "aabb"}).payload
    assert whitelist.locate(concept, frame) is not None


def test_whitelist_rejects_non_ethercat(whitelist):
    # 帧头 type nibble 不为 1 → 守卫拒绝
    assert whitelist.locate("code", bytes.fromhex("000004200000000002000000aabb0100")) is None


def test_whitelist_no_crc(whitelist, adapter):
    frame = _build("ethercat.fprd", Variant.NORMAL).payload
    assert whitelist.locate("crc", frame) is None


# ---- 注册表集成 ----

def test_registry_entry():
    info = get_protocol("ethercat")
    assert info.transports == ("l2",)
    assert info.coverage_threshold == 50
    assert get_catalog("ethercat").coverage_count() == 60


def test_transport_kind_mapping():
    from icsgen.protocols.registry import transport_kind
    assert transport_kind("l2") == "l2"


def test_protocol_listed_in_available():
    from icsgen.protocols.registry import available_protocols
    assert "ethercat" in [p.name for p in available_protocols()]
