"""ENIP 端到端：变异白名单、数据集、CLI 与 CI 断言。

这一份测试是 P2 的收口：把「白名单 → 生成 → 变异 → CLI → Web 可见 →
覆盖度」串成一条链，每一环都有断言。
"""

import json
from pathlib import Path

import pytest
from scapy.contrib.enipTCP import ENIPTCP
from typer.testing import CliRunner

from icsgen.cli import app
from icsgen.generator import MODE_SYNTHETIC, build_dataset
from icsgen.mutate.engine import mutate_frames
from icsgen.protocols.enip import framing
from icsgen.protocols.enip.adapter import load_enip_adapter
from icsgen.protocols.registry import get_catalog, get_protocol, get_whitelist
from icsgen.spec.loader import load_scenario
from icsgen.web.service import list_protocols

ROOT = Path(__file__).resolve().parents[1]
SCENARIO_PATH = ROOT / "scenarios" / "enip_demo.yaml"

#: CIP 消息在整帧里的偏移：封装头 24 + SendRRData 数据块头 12
CIP_OFFSET = 36

#: 一帧 Get_Attribute_Single 请求：24 字节封装头 + 12 字节数据块头 + 12 字节 CIP
REQUEST = bytes.fromhex(
    "6f0018000100000000000000000000000000000000000000"
    "00000000ffff0100b2000c00"
    "0e0520022500010031000700"
)

#: 同一操作的成功应答：CIP 响应是「服务码 | 0x80 | 保留 | 通用状态 | 扩展状态大小 | 数据」
RESPONSE = bytes.fromhex(
    "6f0012000100000000000000000000000000000000000000"
    "00000000ffff0100b2000600"
    "8e0000000100"
)

#: RegisterSession 帧：封装层帧，里面没有 CIP 消息
REGISTER = bytes.fromhex(
    "65000400000000000000000044332211000000000000000001000000"
)

#: ENIP 封装层的全部命令码
ENIP_COMMANDS = {
    framing.COMMAND_LIST_SERVICES,
    framing.COMMAND_LIST_IDENTITY,
    framing.COMMAND_LIST_INTERFACES,
    framing.COMMAND_REGISTER_SESSION,
    framing.COMMAND_UNREGISTER_SESSION,
    framing.COMMAND_SEND_RR_DATA,
    framing.COMMAND_SEND_UNIT_DATA,
}


@pytest.fixture(scope="module")
def scenario():
    catalog = get_catalog("enip")
    return load_scenario(SCENARIO_PATH, catalog)


@pytest.fixture(scope="module")
def dataset(tmp_path_factory, scenario):
    """生成一次数据集，供多条用例共用。"""
    root = tmp_path_factory.mktemp("enip")
    adapter = load_enip_adapter()
    return build_dataset(scenario, adapter, root / "ds", name=scenario.name, mode=MODE_SYNTHETIC)


def _artifact_frame(root: Path, manifest: dict, op: str) -> bytes:
    """取产物里某个操作的第一帧请求。"""
    for entry in manifest["artifacts"]:
        if entry["op"] != op:
            continue
        frames = root / entry["tier"] / f"{entry['protocol']}_{entry['transport']}" / "frames"
        return (frames / f"{entry['id']}.bin").read_bytes()
    raise AssertionError(f"产物里没有操作 {op!r}")


# ---- 变异白名单 ----


def test_enip_declares_a_mutation_whitelist():
    """ENIP 声明自己的变异字段白名单 —— 变异层按协议取，不写死偏移。"""
    whitelist = get_whitelist("enip")
    assert whitelist is not None
    assert whitelist.protocol == "enip"
    assert whitelist.anchors == {"frame": 0, "cip": 36}


def test_whitelist_locates_the_fields_of_a_send_rr_data_frame():
    """SendRRData 帧里：CIP 服务码在 36，实例号在 42，封装长度在 2。"""
    whitelist = get_whitelist("enip")
    assert whitelist.locate("length", REQUEST) == (2, 2, "little")
    assert whitelist.locate("code", REQUEST) == (CIP_OFFSET, 1, "little")
    assert whitelist.locate("address", REQUEST) == (CIP_OFFSET + 6, 2, "little")
    # ENIP 没有校验字段
    assert whitelist.locate("crc", REQUEST) is None


def test_whitelist_guards_cip_fields_to_send_rr_data_frames():
    """封装层帧里没有 CIP 消息 —— 守卫把 code / address 挡掉（裁定 R15）。"""
    whitelist = get_whitelist("enip")
    assert whitelist.locate("code", REGISTER) is None
    assert whitelist.locate("address", REGISTER) is None
    # 封装头的长度字段在所有帧里都存在
    assert whitelist.locate("length", REGISTER) == (2, 2, "little")


def test_length_field_mutation_touches_only_the_length_field():
    whitelist = get_whitelist("enip")
    mutated = mutate_frames([REQUEST, RESPONSE], ["length_field_corrupt"], 42, whitelist)
    assert len(mutated) == 1
    frame = mutated[0].frames[0]
    assert frame[2:4] != REQUEST[2:4]
    assert frame[:2] == REQUEST[:2]
    assert frame[4:] == REQUEST[4:]
    # 响应帧保持设备对合法请求的正常应答
    assert mutated[0].frames[1] == RESPONSE


def test_func_code_mutation_touches_the_cip_service_byte():
    whitelist = get_whitelist("enip")
    mutated = mutate_frames([REQUEST, RESPONSE], ["func_code_corrupt"], 42, whitelist)
    assert len(mutated) == 1
    frame = mutated[0].frames[0]
    assert frame[CIP_OFFSET] != REQUEST[CIP_OFFSET]
    assert frame[:CIP_OFFSET] == REQUEST[:CIP_OFFSET]
    assert frame[CIP_OFFSET + 1 :] == REQUEST[CIP_OFFSET + 1 :]
    assert mutated[0].frames[1] == RESPONSE


def test_address_mutation_touches_the_instance_id():
    whitelist = get_whitelist("enip")
    mutated = mutate_frames([REQUEST, RESPONSE], ["address_corrupt"], 42, whitelist)
    assert len(mutated) == 1
    frame = mutated[0].frames[0]
    assert frame[CIP_OFFSET + 6 : CIP_OFFSET + 8] != REQUEST[CIP_OFFSET + 6 : CIP_OFFSET + 8]
    assert frame[: CIP_OFFSET + 6] == REQUEST[: CIP_OFFSET + 6]
    assert frame[CIP_OFFSET + 8 :] == REQUEST[CIP_OFFSET + 8 :]
    assert mutated[0].frames[1] == RESPONSE


def test_crc_rule_does_not_apply_to_enip():
    """ENIP 没有校验字段 —— crc 规则不适用，而不是去破坏一个不存在的字节。"""
    whitelist = get_whitelist("enip")
    assert mutate_frames([REQUEST], ["crc_corrupt"], 42, whitelist) == []


def test_field_mutations_do_not_apply_to_encapsulation_frames():
    """封装层帧里没有 CIP 消息 —— 字段类规则不适用。"""
    whitelist = get_whitelist("enip")
    assert mutate_frames([REGISTER], ["func_code_corrupt"], 42, whitelist) == []
    assert mutate_frames([REGISTER], ["address_corrupt"], 42, whitelist) == []
    # 长度字段在封装层帧里存在，仍可变异
    assert len(mutate_frames([REGISTER], ["length_field_corrupt"], 42, whitelist)) == 1


# ---- 数据集 ----


def test_dataset_manifest_lists_the_enip_protocol(dataset):
    manifest = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["protocols"] == ["enip"]
    assert manifest["counts"]["legit"] >= 2
    assert manifest["counts"]["abnormal"] >= 1


def test_dataset_frames_land_on_disk(dataset):
    manifest = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest["artifacts"]:
        frames = dataset / entry["tier"] / f"{entry['protocol']}_{entry['transport']}" / "frames"
        request = frames / f"{entry['id']}.bin"
        assert request.exists(), f"缺少帧文件 {request}"
        assert request.stat().st_size == entry["len"]


def test_generated_frames_are_parsed_by_scapy(dataset):
    """自研字节必须能被 Scapy 的 ENIPTCP 解析（规格 §4.2 / §10 指标 7）。"""
    manifest = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest["artifacts"]:
        frames = dataset / entry["tier"] / f"{entry['protocol']}_{entry['transport']}" / "frames"
        raw = (frames / f"{entry['id']}.bin").read_bytes()
        parsed = ENIPTCP(raw)
        assert parsed.commandId in ENIP_COMMANDS
        assert parsed.length == len(raw) - framing.HEADER_LEN


def test_whitelist_offsets_match_the_generated_frames(dataset):
    """白名单声明的偏移必须与生成器产出的字节对得上 —— 偏移错了变异就改错字节。"""
    manifest = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
    raw = _artifact_frame(dataset, manifest, "enip.get_attribute_single")
    whitelist = get_whitelist("enip")
    offset, width, endian = whitelist.locate("code", raw)
    assert offset == CIP_OFFSET
    assert raw[offset : offset + width] == b"\x0e"
    offset, width, endian = whitelist.locate("address", raw)
    assert offset == CIP_OFFSET + 6
    assert raw[offset : offset + width] == b"\x01\x00"


def test_boundary_variant_tops_the_instance_id_in_the_dataset(dataset):
    """边界变体把实例号顶到 16 位上界（裁定 R12）。"""
    manifest = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
    instances = set()
    for entry in manifest["artifacts"]:
        if entry["op"] != "enip.get_attribute_single" or entry["variant"] != "boundary":
            continue
        frames = dataset / entry["tier"] / f"{entry['protocol']}_{entry['transport']}" / "frames"
        raw = (frames / f"{entry['id']}.bin").read_bytes()
        instances.add(raw[CIP_OFFSET + 6 : CIP_OFFSET + 8])
    assert instances == {b"\xff\xff"}


# ---- CLI ----


def test_cli_generates_and_mutates_an_enip_dataset(tmp_path):
    """CLI 的 generate / mutate 对 ENIP 同样跑得通 —— 白名单按协议取。"""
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
            "enip",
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
    assert all(entry["protocol"] == "enip" for entry in manifest["artifacts"])


def test_cli_catalog_reports_the_enip_counts():
    runner = CliRunner()
    result = runner.invoke(app, ["catalog", "--protocol", "enip"])
    assert result.exit_code == 0, result.output
    assert "48" in result.stdout
    assert "112" in result.stdout


# ---- Web 零改动 ----


def test_web_lists_enip_with_the_catalog_counts():
    """Web 层的协议列表从注册表来 —— 新增协议不用改 Web 代码。"""
    items = {item["name"]: item for item in list_protocols()}
    assert items["enip"]["operation_count"] == 48
    assert items["enip"]["coverage_count"] == 112
    assert items["enip"]["transports"] == ["tcp"]


def test_web_sources_contain_no_enip_specific_code():
    """Web 层不为具体协议写分支 —— 源码里出现 "enip" 就说明有人改了 Web。"""
    offenders = [
        path.name
        for path in sorted((ROOT / "icsgen" / "web").glob("*.py"))
        if "enip" in path.read_text(encoding="utf-8")
    ]
    assert offenders == []


# ---- CI 断言 ----


def test_enip_coverage_meets_the_ci_threshold():
    """覆盖条目数不得低于 CI 门槛（规格 §15 的 P2 指标）。"""
    info = get_protocol("enip")
    catalog = get_catalog("enip")
    assert info.coverage_threshold == 110
    assert catalog.coverage_count() >= info.coverage_threshold
    assert catalog.count() == 48
