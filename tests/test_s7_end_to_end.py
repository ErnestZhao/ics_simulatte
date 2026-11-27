"""S7 端到端：变异白名单、数据集、CLI 与 tshark 交叉校验。

这一份是 P3 的收口：白名单 → 生成 → 变异 → CLI → 覆盖度 → tshark 逐字段
对拍，每一环都有断言。

⚠️ **tshark 交叉校验在 CI 上是跳过的** —— CI 机器上没有 tshark（裁定 D）。
本机跑得到，故本机的断言是真跑过的；CI 上它是 `skip`。CI 上另有一条
**不依赖 tshark 的等价断言**兜底 —— 自己解自己的字节，并逐字段对上
catalog 的参数（`test_the_frames_parse_back_to_the_catalog_parameters`）。
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from scapy.all import IP, TCP, Raw, wrpcap
from typer.testing import CliRunner

from icsgen.cli import app
from icsgen.generator import MODE_SYNTHETIC, build_dataset
from icsgen.mutate.engine import mutate_frames
from icsgen.protocols.base import BuildContext
from icsgen.protocols.registry import get_catalog, get_protocol, get_whitelist
from icsgen.protocols.s7 import s7
from icsgen.protocols.s7.adapter import load_s7_adapter
from icsgen.protocols.s7.item import parse_item
from icsgen.spec.loader import load_scenario
from icsgen.spec.model import Operation, Variant

ROOT = Path(__file__).resolve().parents[1]
SCENARIO_PATH = ROOT / "scenarios" / "s7_demo.yaml"

#: tshark 的 s7comm 解析器挂在 **TCP 102** 上 —— 目的端口不是 102，
#: 它一帧都不解（看着像「tshark 坏了」，实则是端口不对）。
S7_PORT = 102

#: S7 头里的协议标识 —— 恒为 0x32（snap7 每处构造都写死它）。
PROTOCOL_ID = 0x32

#: 线上地址**按元素序号计**（不乘 8）的传输尺寸 —— item.py 的规则。
ELEMENT_INDEX_SIZES = frozenset({0x1C, 0x1D, 0x1E, 0x1F})

#: **带 DB 号**的区域 —— 只有 DB 区（0x84）与实例 DB（0x85）带 DB 号，
#: 其余区域一律清零。
DB_AREAS = frozenset({0x84, 0x85})

#: 参数块是「请求项列表」的功能码 —— 只有读/写变量两个。
VARIABLE_SPEC_FUNCTIONS = frozenset({0x04, 0x05})


@pytest.fixture(scope="module")
def adapter():
    return load_s7_adapter()


@pytest.fixture(scope="module")
def ctx():
    return BuildContext()


@pytest.fixture(scope="module")
def catalog():
    return get_catalog("s7")


def _effective_params(entry, variant: Variant) -> dict:
    """一次操作实际用到的参数 —— catalog 缺省值 + 边界变体顶上界。

    口径照适配器的 `_param_values`（`icsgen/protocols/s7/adapter.py`）：
    边界变体把**所有**带 maximum 的参数顶到上界。
    """
    values = {
        name: spec["default"]
        for name, spec in entry.params.items()
        if isinstance(spec, dict) and "default" in spec
    }
    if variant is Variant.BOUNDARY:
        for name, spec in entry.params.items():
            if isinstance(spec, dict) and "maximum" in spec:
                values[name] = int(spec["maximum"])
    return values


def _expected_address(address: int, transport_size: int) -> int:
    """线上地址 —— 字节类尺寸 ×8，定时器/计数器那一档取元素序号。"""
    if transport_size in ELEMENT_INDEX_SIZES:
        return address
    return address * 8


def _expected_db(area: int, db: int) -> int:
    """线上 DB 号 —— 非 DB 区一律清零（snap7 客户端也是这么做的）。"""
    return db if area in DB_AREAS else 0


def _as_int(text: str) -> int:
    """tshark 的字段值有的是十进制、有的是 `0x` 十六进制 —— 一并吃下。

    多项请求里 tshark 给的是逗号分隔的列表（每个请求项一个值）—— 取第一项。
    """
    first = text.split(",")[0]
    return int(first, 16) if first.startswith("0x") else int(first)


def _write_pcap(path: Path, payloads: list[bytes]) -> None:
    """把裸帧封成 IP/TCP 写 pcap —— **只封包，不解析**。

    每个包用**不同的源端口**且 seq 递增：源端口相同 tshark 会把后一个包
    当成同一条 TCP 流的续段（序号相同还会被判成重传而丢弃）。
    """
    packets = []
    seq = 1000
    for index, payload in enumerate(payloads):
        packets.append(
            IP(src="10.0.0.1", dst="10.0.0.2")
            / TCP(sport=40000 + index, dport=S7_PORT, seq=seq, flags="PA")
            / Raw(load=payload)
        )
        seq += len(payload)
    wrpcap(str(path), packets)


# ---- 变异白名单 ----


def test_the_s7_whitelist_is_registered():
    """S7 声明自己的变异字段白名单 —— 变异层按协议取，不写死偏移。"""
    whitelist = get_whitelist("s7")
    assert whitelist is not None
    assert whitelist.protocol == "s7"
    assert whitelist.anchors == {"frame": 0}


def test_the_s7_whitelist_locates_its_fields():
    """白名单按协议声明字段位置 —— `func` 在参数块第 0 字节、
    `address` 在项的末 3 字节。

    偏移的来历（每一处都对得上 `icsgen/protocols/s7/` 里的字节布局）：
      · 请求参数块从整帧第 17 字节起（TPKT 4 + COTP 3 + S7 头 10）；
      · 请求项恒 12 字节，第 19 字节起 —— `count`(2) 在 23-24、
        `db`(2) 在 25-26、`area`(1) 在 27、`address`(3) 在 28-30；
      · 应答头 12 字节（多错误类/错误码），故应答参数块从第 19 字节起，
        应答数据块（返回码所在）从第 21 字节起。
    """
    whitelist = get_whitelist("s7")
    request = load_s7_adapter().build(Operation(op="s7.read_var"), BuildContext()).payload
    response = load_s7_adapter().build_response(
        Operation(op="s7.read_var"), BuildContext()
    ).payload

    # 请求侧
    assert whitelist.locate("func", request) == (17, 1, "big")
    assert whitelist.locate("db", request) == (25, 2, "big")
    assert whitelist.locate("area", request) == (27, 1, "big")
    assert whitelist.locate("address", request) == (28, 3, "big")
    # 应答侧
    assert whitelist.locate("func_response", response) == (19, 1, "big")
    assert whitelist.locate("return_code", response) == (21, 1, "big")
    # 长度字段（数据块长度）双向同偏移
    assert whitelist.locate("length", request) == (15, 2, "big")
    assert whitelist.locate("length", response) == (15, 2, "big")


def test_the_s7_whitelist_separates_requests_from_responses():
    """方向守卫 —— 请求侧的概念在应答帧里不存在，反之亦然。

    S7 的偏移**随方向漂移**（应答头比请求头多 2 字节），所以请求侧与
    应答侧的概念必须分开声明，不能靠「同偏移 + 掩码守卫」那一招。
    """
    whitelist = get_whitelist("s7")
    request = load_s7_adapter().build(Operation(op="s7.read_var"), BuildContext()).payload
    response = load_s7_adapter().build_response(
        Operation(op="s7.read_var"), BuildContext()
    ).payload

    assert whitelist.locate("func", response) is None
    assert whitelist.locate("db", response) is None
    assert whitelist.locate("area", response) is None
    assert whitelist.locate("address", response) is None
    assert whitelist.locate("func_response", request) is None
    assert whitelist.locate("return_code", request) is None


def test_the_kernel_rules_hit_the_s7_fields():
    """内核那四条字段类规则在 S7 上改的正是 S7 的字段。

    内核只认四个概念名（length / code / address / crc），S7 的白名单把
    它们**别名**到 S7 的字段上：code → 请求的功能码、address → 请求项的
    3 字节地址、crc → 应答的返回码（0xFF 成功）。
    """
    whitelist = get_whitelist("s7")
    request = load_s7_adapter().build(Operation(op="s7.read_var"), BuildContext()).payload
    response = load_s7_adapter().build_response(
        Operation(op="s7.read_var"), BuildContext()
    ).payload

    mutated = mutate_frames([request, response], ["func_code_corrupt"], 42, whitelist)
    assert len(mutated) == 1
    assert mutated[0].frames[0][17] != request[17]
    assert mutated[0].frames[0][:17] == request[:17]
    assert mutated[0].frames[0][18:] == request[18:]

    mutated = mutate_frames([request, response], ["address_corrupt"], 42, whitelist)
    assert len(mutated) == 1
    assert mutated[0].frames[0][28:31] != request[28:31]
    assert mutated[0].frames[0][:28] == request[:28]

    mutated = mutate_frames([request, response], ["length_field_corrupt"], 42, whitelist)
    assert len(mutated) == 1
    assert mutated[0].frames[0][15:17] != request[15:17]

    # 返回码只在应答里 —— 篡改它的是应答帧的第 21 字节
    mutated = mutate_frames([response], ["crc_corrupt"], 42, whitelist)
    assert len(mutated) == 1
    assert mutated[0].frames[0][21] != response[21]
    # 请求帧里没有返回码 —— 规则不适用，而不是去破坏一个碰巧在那儿的字节
    assert mutate_frames([request], ["crc_corrupt"], 42, whitelist) == []


# ---- CI 断言（不依赖 tshark） ----


def test_the_frames_parse_back_to_the_catalog_parameters(adapter, ctx, catalog):
    """自己解自己的字节 —— 逐字段对上 catalog 的参数。

    这是 tshark 交叉校验的**等价断言**：CI 上没有 tshark，这条断言必须
    自己把 S7 的字节钉住 —— 头字段、参数块长度、数据块长度、请求项的
    区域码/DB 号/地址都要与 catalog 声明的参数一致。
    """
    for entry in catalog.operations.values():
        for variant in entry.variants:
            params = _effective_params(entry, Variant(variant))
            op = Operation(op=entry.name, variant=Variant(variant))
            frame = adapter.build(op, ctx).payload

            # TPKT 的长度字段覆盖整帧
            assert int.from_bytes(frame[2:4], "big") == len(frame), entry.name
            header = s7.parse_header(frame[7:])
            assert header["protid"] == PROTOCOL_ID, entry.name
            # Job 层（功能码一个字节）rosctr 是 0x01；USERDATA 层（功能码是
            # 组号<<8|子功能号，两个字节）rosctr 是 0x07。
            assert header["rosctr"] == (0x07 if entry.func_code > 0xFF else 0x01), entry.name
            # 头长 + 参数块 + 数据块 = 整帧（减去 TPKT 与 COTP 的 7 字节）
            assert (
                7 + header["header_len"] + header["parlg"] + header["datlg"] == len(frame)
            ), entry.name

            if entry.func_code not in VARIABLE_SPEC_FUNCTIONS:
                continue
            # 请求参数块 = 功能码(1) + 项数(1) + 项(12×n)
            item_count = int(params.get("item_count", 1))
            assert header["parlg"] == 2 + 12 * item_count, entry.name
            assert frame[17] == entry.func_code, entry.name
            assert frame[18] == item_count, entry.name

            first = parse_item(frame[19:31])
            assert first["spec_type"] == 0x12, entry.name
            assert first["spec_len"] == 0x0A, entry.name
            assert first["syntax_id"] == 0x10, entry.name
            assert first["transport_size"] == int(params["transport_size"]), entry.name
            assert first["count"] == int(params["count"]), entry.name
            assert first["area"] == int(params["area"]), entry.name
            assert first["db"] == _expected_db(
                int(params["area"]), int(params["db"])
            ), entry.name
            assert first["address"] == _expected_address(
                int(params["address"]), int(params["transport_size"])
            ), entry.name


def test_the_read_var_item_is_pinned_byte_for_byte(adapter, ctx):
    """一个具体的请求项 —— 逐字段钉死，别让人偷偷改换算规则。"""
    frame = adapter.build(
        Operation(op="s7.read_var", params={"address": 4, "db": 7, "count": 2}),
        ctx,
    ).payload
    first = parse_item(frame[19:31])
    assert first["area"] == 0x84
    assert first["db"] == 7
    assert first["count"] == 2
    # 字节地址 4 → 线上地址 4×8 = 32
    assert first["address"] == 32


def test_every_catalog_operation_and_variant_builds_a_frame(adapter, ctx, catalog):
    """catalog 的每一条覆盖条目都要能构建出帧（规格 §8 指标 8）。"""
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            request = adapter.build(op, ctx).payload
            assert request, f"{entry.name}/{variant} 没有产出请求帧"
            response = adapter.build_response(op, ctx)
            assert response is not None, f"{entry.name}/{variant} 没有产出应答帧"
            assert response.payload, f"{entry.name}/{variant} 的应答帧是空的"
            # 应答的头长 + 参数块 + 数据块也要自洽
            header = s7.parse_header(response.payload[7:])
            assert (
                7
                + header["header_len"]
                + header["parlg"]
                + header["datlg"]
                == len(response.payload)
            ), f"{entry.name}/{variant}"


# ---- tshark 交叉校验 ----

TSHARK_FIELDS = [
    "frame.number",
    "s7comm.header.protid",
    "s7comm.header.rosctr",
    "s7comm.header.parlg",
    "s7comm.header.datlg",
    "s7comm.header.errcls",
    "s7comm.header.errcod",
    "s7comm.param.func",
    "s7comm.param.itemcount",
    "s7comm.param.item.transp_size",
    "s7comm.param.item.length",
    "s7comm.param.item.db",
    "s7comm.param.item.area",
    "s7comm.param.item.address",
    "s7comm.data.returncode",
    "_ws.expert",
]


@pytest.mark.skipif(
    shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过（裁定 D）"
)
def test_generated_frames_are_parsed_by_the_s7comm_dissector(tmp_path, adapter, ctx):
    """自研字节必须能被 tshark 的 s7comm 解析器逐字段解对，且**零 expert 告警**。

    这是 P3 的两重交叉校验之一（裁定 B）。tshark 挂在 TCP 102 上，目的端口
    不对它一帧都不解；tshark 只在 rosctr=0x03 时解应答的参数块与数据块，
    异常应答（0x02）只有头 —— 错误类/错误码要读头里那两个字节。
    """
    tshark = shutil.which("tshark")
    assert tshark is not None

    payloads: list[bytes] = []
    labels: list[tuple[str, str]] = []
    catalog = get_catalog("s7")
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            request = adapter.build(op, ctx).payload
            response = adapter.build_response(op, ctx)
            payloads.append(request)
            labels.append((entry.name, variant))
            if response is not None:
                payloads.append(response.payload)
                labels.append((entry.name, variant + "/response"))

    pcap = tmp_path / "s7.pcap"
    _write_pcap(pcap, payloads)

    command = [tshark, "-r", str(pcap), "-Y", "s7comm", "-T", "fields"]
    for field in TSHARK_FIELDS:
        command += ["-e", field]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr

    rows = [line.split("\t") for line in result.stdout.splitlines() if line]
    # 每帧一行 —— tshark 少解一帧就是漏了一个字段
    assert len(rows) == len(payloads), f"解出 {len(rows)} 行，期望 {len(payloads)} 行"

    for row, payload, label in zip(rows, payloads, labels, strict=True):
        values = dict(zip(TSHARK_FIELDS, row, strict=True))
        # 零 expert 告警 —— 任何一帧被判 Malformed / Expert Info 都不行
        assert values["_ws.expert"] == "", f"{label} 有 expert 告警：{values['_ws.expert']}"
        header = s7.parse_header(payload[7:])
        assert _as_int(values["s7comm.header.protid"]) == PROTOCOL_ID, label
        assert int(values["s7comm.header.rosctr"]) == header["rosctr"], label
        assert int(values["s7comm.header.parlg"]) == header["parlg"], label
        assert int(values["s7comm.header.datlg"]) == header["datlg"], label


@pytest.mark.skipif(
    shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过（裁定 D）"
)
def test_the_dissector_reads_the_item_fields_of_the_read_requests(
    tmp_path, adapter, ctx
):
    """tshark 解出来的请求项字段必须与 catalog 的参数一致。

    逐字段对：区域码、DB 号、传输尺寸、元素个数、地址 —— 这几个字段正是
    白名单声明位置的那几个，交叉校验顺带把白名单的偏移也验了。
    """
    tshark = shutil.which("tshark")
    assert tshark is not None

    catalog = get_catalog("s7")
    entry = catalog.get("s7.read_var")
    params = _effective_params(entry, Variant.NORMAL)
    frame = adapter.build(Operation(op="s7.read_var"), ctx).payload

    pcap = tmp_path / "read.pcap"
    _write_pcap(pcap, [frame])
    command = [tshark, "-r", str(pcap), "-Y", "s7comm", "-T", "fields"]
    for field in TSHARK_FIELDS:
        command += ["-e", field]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    rows = [line.split("\t") for line in result.stdout.splitlines() if line]
    assert len(rows) == 1
    values = dict(zip(TSHARK_FIELDS, rows[0], strict=True))

    assert _as_int(values["s7comm.param.func"]) == entry.func_code
    assert values["s7comm.param.itemcount"] == "1"
    assert _as_int(values["s7comm.param.item.transp_size"]) == int(params["transport_size"])
    assert _as_int(values["s7comm.param.item.length"]) == int(params["count"])
    assert _as_int(values["s7comm.param.item.area"]) == int(params["area"])
    assert _as_int(values["s7comm.param.item.db"]) == _expected_db(
        int(params["area"]), int(params["db"])
    )
    assert _as_int(values["s7comm.param.item.address"]) == _expected_address(
        int(params["address"]), int(params["transport_size"])
    )


# ---- 场景与数据集 ----


def test_the_demo_scenario_loads(catalog):
    scenario = load_scenario(SCENARIO_PATH, catalog)
    assert scenario.name == "s7_demo"
    assert len(scenario.operations) >= 4
    variants = {operation.variant for operation in scenario.operations}
    assert {Variant.NORMAL, Variant.BOUNDARY, Variant.EXCEPTION} <= variants


def test_the_dataset_manifest_lists_the_s7_protocol(tmp_path, catalog):
    scenario = load_scenario(SCENARIO_PATH, catalog)
    root = tmp_path / "ds"
    build_dataset(scenario, load_s7_adapter(), root, name=scenario.name, mode=MODE_SYNTHETIC)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["protocols"] == ["s7"]
    assert manifest["counts"]["legit"] >= 4
    assert manifest["counts"]["abnormal"] >= 1


# ---- CLI ----


def test_cli_generates_and_mutates_an_s7_dataset(tmp_path):
    """CLI 的 generate / mutate 对 S7 同样跑得通 —— 白名单按协议取。"""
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
            "s7",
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
    assert all(entry["protocol"] == "s7" for entry in manifest["artifacts"])


def test_cli_catalog_reports_the_s7_counts():
    runner = CliRunner()
    result = runner.invoke(app, ["catalog", "--protocol", "s7"])
    assert result.exit_code == 0, result.output
    assert "24" in result.stdout
    assert "68" in result.stdout


# ---- 覆盖度 ----


def test_the_s7_coverage_meets_the_ci_threshold():
    """覆盖条目数不得低于 CI 门槛（规格 §15 的 P3 指标）。"""
    info = get_protocol("s7")
    catalog = get_catalog("s7")
    assert info.coverage_threshold == 60
    assert catalog.count() == 24
    assert catalog.coverage_count() == 68
    assert catalog.coverage_count() >= info.coverage_threshold
