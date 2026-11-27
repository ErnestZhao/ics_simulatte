"""PROFINET IO 端到端：变异白名单、数据集、CLI 与分层交叉校验。

这一份是 P4 的收口：白名单 → 生成 → 变异 → CLI → 覆盖度 → tshark 分层对拍，
每一环都有断言。

⚠️ **PROFINET 跑在两种传输上**（裁定 P4-10）：RT / DCP / PTCP / 报警 / 分片
走**二层**（EtherType 0x8892），RPC / CM 与参数服务器层走 **UDP 34964**。生成器
一个场景只有一种 transport，故演示场景按传输**拆成两份**
（`pnio_l2_demo.yaml` 与 `pnio_udp_demo.yaml`）—— 交叉校验也**按传输分两个
pcap** 喂 tshark：混在一个文件里 tshark 会因链路层封装不一致把 UDP 帧误判成
裸数据（`0xc0a8`），既不解 DCE/RPC 也谈不上交叉校验。

⚠️ **tshark 交叉校验在 CI 上是跳过的** —— CI 机器上没有 tshark。本机跑得到，
故本机的断言是真跑过的；CI 上它是 `skip`。CI 上另有一条**不依赖 tshark 的等价
断言**兜底 —— `test_every_catalog_operation_and_variant_builds_a_frame`：自己
把自己的字节建出来并逐层自洽。

分层断言的分工（规格 §5.1）：

| 层 | 断言方式 | 落在哪个文件 |
|---|---|---|
| RT | 与 Scapy `PNIORealTimeCyclicPDU` 逐字节 + tshark 零告警 | test_pnio_rt.py / 本文件 |
| DCP | tshark 字段级 + Scapy 能解 | test_pnio_dcp.py |
| RPC | 与 Scapy `pnio_rpc` 块逐字节 + tshark 零告警 | test_pnio_rpc.py / 本文件 |
| PTCP / 报警 / 分片 | **P5 Task 4 升级为 tshark 字段级交叉**（`test_pnio_parser_consistency`）；字节层仍靠 tshark 零告警 | test_pnio_parser_consistency.py / 本文件 |
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from scapy.all import Ether, IP, UDP, Raw, wrpcap
from typer.testing import CliRunner

from icsgen.cli import app
from icsgen.generator import MODE_SYNTHETIC, build_dataset
from icsgen.mutate.engine import mutate_frames
from icsgen.protocols.base import BuildContext
from icsgen.protocols.pnio.adapter import load_pnio_adapter
from icsgen.protocols.pnio.layouts import LAYER_RPC, get_layout
from icsgen.protocols.registry import get_adapter, get_catalog, get_protocol, get_whitelist
from icsgen.spec.loader import load_scenario
from icsgen.spec.model import Operation, Variant

ROOT = Path(__file__).resolve().parents[1]
L2_SCENARIO_PATH = ROOT / "scenarios" / "pnio_l2_demo.yaml"
UDP_SCENARIO_PATH = ROOT / "scenarios" / "pnio_udp_demo.yaml"

#: 二层 PROFINET 帧的 EtherType（RT / DCP / PTCP 都是它）
PNIO_ETHER_TYPE = 0x8892
#: RPC / CM 与参数服务器层的 UDP 端口
RPC_PORT = 34964
#: 二层演示 MAC
MAC_CTRL = "02:00:00:00:00:01"
MAC_DEV = "02:00:00:00:00:02"
IP_CTRL = "192.168.1.30"
IP_DEV = "192.168.1.40"


@pytest.fixture(scope="module")
def adapter():
    return load_pnio_adapter()


@pytest.fixture(scope="module")
def ctx():
    return BuildContext()


@pytest.fixture(scope="module")
def catalog():
    return get_catalog("pnio")


def _layer(entry) -> str:
    """操作所属的字节层（rt / dcp / rpc）—— 取自 layouts 的唯一事实源。"""
    return get_layout(entry.layout).layer


def _build_pair(adapter, entry, variant: str):
    """一次操作 (op, variant) 的 (请求帧, 应答帧或 None)。"""
    op = Operation(op=entry.name, variant=Variant(variant))
    request = adapter.build(op, BuildContext()).payload
    response = adapter.build_response(op, BuildContext())
    return request, (response.payload if response is not None else None)


# ---- 变异白名单 ----


def test_the_pnio_whitelist_is_registered():
    """PROFINET 声明自己的变异字段白名单 —— 走协议专属加载器（裁定 P4-12）。"""
    whitelist = get_whitelist("pnio")
    assert whitelist is not None
    assert whitelist.protocol == "pnio"
    assert whitelist.anchors == {"frame": 0}


def test_the_pnio_whitelist_locates_its_fields(adapter):
    """白名单按各层声明字段位置 —— 载荷相对偏移（不含 Ether / IP / UDP）。

    偏移的来历（每一处都对得上 `icsgen/protocols/pnio/` 的字节布局）：
      · 二层帧（RT / DCP）载荷第 0-1 字节 = frameID；DCP 服务 ID 在偏移 2；
      · RPC 桩第 0 字节 = rpc_vers(4)、opnum 在 68、fragment_length 在 74；
        读写块从偏移 100 起，slot@128、subslot@130、index@134。
    """
    whitelist = get_whitelist("pnio")
    rt = adapter.build(Operation(op="pnio.rt3_cyclic_read"), BuildContext()).payload
    dcp = adapter.build(Operation(op="pnio.dcp_get_request"), BuildContext()).payload
    conn = adapter.build(Operation(op="pnio.cm_connect"), BuildContext()).payload
    read = adapter.build(Operation(op="pnio.cm_read"), BuildContext()).payload
    write = adapter.build(Operation(op="pnio.cm_write"), BuildContext()).payload

    # frameID —— 二层帧第 0-1 字节；别名到内核的 code
    assert whitelist.locate("frame_id", rt) == (0, 2, "big")
    assert whitelist.locate("code", rt) == (0, 2, "big")
    # DCP 服务 ID —— frameID 之后第 2 字节（守卫 frameID 高位 = 0xFE）
    assert whitelist.locate("dcp_service", dcp) == (2, 1, "big")
    # RPC 桩：opnum@68、fragment_length@74（守卫 rpc_vers==4）
    assert whitelist.locate("opnum", conn) == (68, 2, "big")
    assert whitelist.locate("length", conn) == (74, 2, "big")
    # 读写块的 index@134（守卫 rpc_vers==4 且首块 block_type∈{0x0008,0x0009}）
    assert whitelist.locate("index", read) == (134, 2, "big")
    assert whitelist.locate("address", read) == (134, 2, "big")
    assert whitelist.locate("slot", write) == (128, 2, "big")
    assert whitelist.locate("subslot", write) == (130, 2, "big")


def test_the_pnio_whitelist_guards_separate_the_layers(adapter):
    """守卫把字段钉在正确的层 —— 越层的定位一律返回 None。"""
    whitelist = get_whitelist("pnio")
    rt = adapter.build(Operation(op="pnio.rt3_cyclic_read"), BuildContext()).payload
    conn = adapter.build(Operation(op="pnio.cm_connect"), BuildContext()).payload

    # 二层帧不是 RPC（第 0 字节不是 rpc_vers=4）→ RPC 概念在 RT 帧里不成立
    assert whitelist.locate("length", rt) is None
    assert whitelist.locate("opnum", rt) is None
    # Connect 的首块是 AR 块（block_type 0x0101），不是读写块 → index 不成立
    assert whitelist.locate("index", conn) is None
    assert whitelist.locate("slot", conn) is None
    # PROFINET 载荷没有校验字段（CRC 在以太网 FCS）→ crc 概念不存在
    assert whitelist.locate("crc", rt) is None
    assert whitelist.locate("crc", conn) is None


def test_the_kernel_rules_hit_the_pnio_fields(adapter):
    """内核那几条字段类规则在 PROFINET 上改的正是对应字节，越层则不适用。"""
    whitelist = get_whitelist("pnio")
    rt = adapter.build(Operation(op="pnio.rt3_cyclic_read"), BuildContext()).payload
    conn = adapter.build(Operation(op="pnio.cm_connect"), BuildContext()).payload
    read = adapter.build(Operation(op="pnio.cm_read"), BuildContext()).payload

    # code → frame_id：改二层帧的第 0 字节，其后原样保留
    mutated = mutate_frames([rt], ["func_code_corrupt"], 42, whitelist)
    assert len(mutated) == 1
    assert mutated[0].frames[0][0:2] != rt[0:2]
    assert mutated[0].frames[0][2:] == rt[2:]

    # address → index：改读写请求的第 134-135 字节
    mutated = mutate_frames([read], ["address_corrupt"], 42, whitelist)
    assert len(mutated) == 1
    assert mutated[0].frames[0][134:136] != read[134:136]
    assert mutated[0].frames[0][:134] == read[:134]

    # length → rpc_fragment_length：改 RPC 桩的第 74-75 字节
    mutated = mutate_frames([read], ["length_field_corrupt"], 42, whitelist)
    assert len(mutated) == 1
    assert mutated[0].frames[0][74:76] != read[74:76]

    # Connect 首块不是读写块 → address_corrupt 不适用，而不是去破坏别的字节
    assert mutate_frames([conn], ["address_corrupt"], 42, whitelist) == []
    # 二层帧没有 RPC 长度字段 → length_field_corrupt 不适用
    assert mutate_frames([rt], ["length_field_corrupt"], 42, whitelist) == []
    # PROFINET 没有 crc 概念 → crc_corrupt 在所有层都不适用
    assert mutate_frames([rt, read, conn], ["crc_corrupt"], 42, whitelist) == []


def test_the_declarative_pnio_concepts_are_locked_out_of_kernel_rules(adapter):
    """P5 Task 7（尾巴 #7 决策）：`opnum` / `dcp_service` / `slot` / `subslot`
    是**声明性概念** —— 定位 / 守卫 / 断言齐全，但内核四条字段规则不消费它们。

    决策：P5 **不改内核** —— `icsgen/codec/mutation.CONCEPTS` 仍是硬编码的
    四元组，加概念会牵动 Modbus / ENIP / S7 三方并重跑全部 golden（Global
    Constraints：内核能力缺口只记报告、不顺手改）。本测试把这条边界**钉死**：
      · 结构：内核概念恒 4 个，pnio 只别名其中 3 个（code / length / address，
        crc 无对应）；四个声明性概念既不是内核概念、也不在别名目标里；
      · 行为：四条概念类规则跑遍多种 seed，也从不改动这四个概念所在字节
        （opnum@68-69 / slot@128-129 / subslot@130-131 / dcp_service@2）。
    未来若要真消费它们，必须显式改内核并更新本测试 —— 强制重新审视。
    """
    from icsgen.codec.mutation import CONCEPTS as KERNEL_CONCEPTS
    from icsgen.protocols.pnio.mutation import CONCEPTS as PNIO_CONCEPTS
    from icsgen.protocols.pnio.mutation import KERNEL_ALIASES

    # 结构性边界
    assert set(KERNEL_CONCEPTS) == {"length", "code", "address", "crc"}
    assert set(KERNEL_ALIASES) == {"length", "code", "address"}  # crc 无对应
    declarative = set(PNIO_CONCEPTS) - set(KERNEL_ALIASES.values())
    assert declarative == {"opnum", "dcp_service", "slot", "subslot"}
    for name in declarative:
        assert name not in KERNEL_CONCEPTS

    # 行为性边界：四条概念类规则从不碰声明性概念所在的字节
    whitelist = get_whitelist("pnio")
    read = adapter.build(Operation(op="pnio.cm_read"), BuildContext()).payload
    dcp = adapter.build(Operation(op="pnio.dcp_get_request"), BuildContext()).payload
    concept_rules = [
        "func_code_corrupt",
        "length_field_corrupt",
        "address_corrupt",
        "crc_corrupt",
    ]
    frames_and_spans = [
        (read, [(68, 70), (128, 130), (130, 132)]),  # opnum / slot / subslot
        (dcp, [(2, 3)]),  # dcp_service
    ]
    for rule in concept_rules:
        for seed in range(30):
            for frame, spans in frames_and_spans:
                results = mutate_frames([frame], [rule], seed, whitelist)
                if not results:
                    continue
                mutated = results[0].frames[0]
                assert len(mutated) == len(frame)
                for lo, hi in spans:
                    assert mutated[lo:hi] == frame[lo:hi], (
                        f"{rule}/seed{seed} 改动了声明性概念字节 {lo}:{hi} —— "
                        "「声明性、无规则消费」的边界被破坏（内核是否被改了？）"
                    )


# ---- CI 等价断言（不依赖 tshark） ----


def test_every_catalog_operation_and_variant_builds_a_frame(adapter, catalog):
    """catalog 的每一条覆盖条目都要能构建出帧，且逐层自洽（规格 §7 指标 5）。"""
    for entry in catalog.operations.values():
        layer = _layer(entry)
        for variant in entry.variants:
            request, response = _build_pair(adapter, entry, variant)
            assert request, f"{entry.name}/{variant} 没有产出请求帧"
            if layer == LAYER_RPC:
                # 只有 RPC / CM 层有设备侧应答
                assert response, f"{entry.name}/{variant} 的应答帧是空的"
                # DCE/RPC v4 桩：第 0 字节 rpc_vers=4，fragment_length 覆盖 stub
                assert response[0] == 0x04, entry.name
                frag_len = int.from_bytes(response[74:76], "big")
                assert frag_len == len(response) - 80, entry.name
            else:
                # RT / DCP 请求无对应应答（DCP 的响应是独立操作）
                assert response is None, f"{entry.name}/{variant} 不该有应答帧"


def test_rpc_requests_pair_with_matching_responses(adapter, catalog):
    """RPC 请求与应答的 opnum 一致 —— 交叉校验里 tshark 靠它配对。"""
    for entry in catalog.operations.values():
        if _layer(entry) != LAYER_RPC:
            continue
        for variant in entry.variants:
            request, response = _build_pair(adapter, entry, variant)
            req_opnum = int.from_bytes(request[68:70], "big")
            resp_opnum = int.from_bytes(response[68:70], "big")
            assert req_opnum == resp_opnum, f"{entry.name}/{variant}"


# ---- 分层交叉校验（tshark，CI 上跳过） ----


def _collect_transactions(adapter, catalog):
    """全部 op × 变体 → 事务列表 [(is_l2, 请求帧, 应答帧或 None)]。

    按传输分组交给不同的 pcap：l2 走 Ether(0x8892)，rpc/udp 走 IP/UDP 34964。
    """
    transactions: list[tuple[bool, bytes, bytes | None]] = []
    for entry in catalog.operations.values():
        is_l2 = "l2" in entry.transports
        for variant in entry.variants:
            request, response = _build_pair(adapter, entry, variant)
            transactions.append((is_l2, request, response))
    return transactions


def _write_l2_pcap(path: Path, transactions: list[tuple[bool, bytes, bytes | None]]) -> None:
    """二层帧封成 Ether(0x8892) —— PROFINET RT / DCP / PTCP 直接跑在以太网上。"""
    packets = [
        Ether(src=MAC_CTRL, dst=MAC_DEV, type=PNIO_ETHER_TYPE) / Raw(load=payload)
        for _, payload, _ in transactions
    ]
    wrpcap(str(path), packets)


def _write_udp_pcap(path: Path, transactions: list[tuple[bool, bytes, bytes | None]]) -> None:
    """RPC 帧封成 IP/UDP 34964：请求紧跟应答、同一事务共用端口对，事务间换 sport。

    tshark 的 DCE/RPC 靠启发式认 UDP 34964 上的 PN-IO；每个事务独占一个
    sport，请求与响应方向相反 —— 这样 tshark 才把它们配成一对调用。
    """
    packets = []
    for offset, (_, request, response) in enumerate(transactions):
        sport = 40000 + offset
        packets.append(
            Ether(src=MAC_CTRL, dst=MAC_DEV)
            / IP(src=IP_CTRL, dst=IP_DEV)
            / UDP(sport=sport, dport=RPC_PORT)
            / Raw(load=request)
        )
        if response is not None:
            packets.append(
                Ether(src=MAC_DEV, dst=MAC_CTRL)
                / IP(src=IP_DEV, dst=IP_CTRL)
                / UDP(sport=RPC_PORT, dport=sport)
                / Raw(load=response)
            )
    wrpcap(str(path), packets)


def _expert_rows(tshark: str, pcap: Path, decode_as: list[str]) -> list[str]:
    command = [tshark, "-r", str(pcap)]
    for argument in decode_as:
        command += ["-d", argument]
    command += ["-Y", "_ws.expert", "-T", "fields", "-e", "frame.number", "-e", "_ws.expert.message"]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    return [line for line in result.stdout.splitlines() if line]


@pytest.mark.skipif(
    shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过（裁定 P4）"
)
def test_the_l2_frames_give_tshark_zero_expert(tmp_path, adapter, catalog):
    """全部二层帧（RT / DCP / PTCP / 报警 / 分片）喂 tshark → 零 expert 告警。

    PTCP / 报警 / 分片只有 tshark 单重校验（Scapy 无对应类）—— 达零告警即
    证其线上布局与 tshark 的 pn_ptcp / pn_io(alarm) / pn_rt.frag 解析器自洽。
    """
    tshark = shutil.which("tshark")
    assert tshark is not None
    l2 = [tx for tx in _collect_transactions(adapter, catalog) if tx[0]]
    assert l2, "没有收集到二层帧"
    pcap = tmp_path / "pnio_l2.pcap"
    _write_l2_pcap(pcap, l2)
    rows = _expert_rows(tshark, pcap, [])
    assert rows == [], f"二层帧有 expert 告警：{rows}"


@pytest.mark.skipif(
    shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过（裁定 P4）"
)
def test_the_rpc_frames_give_tshark_zero_expert(tmp_path, adapter, catalog):
    """全部 RPC / CM 帧喂 tshark → 零 expert 告警。

    UDP 34964 上没有静态绑定的 dissector，tshark 靠 DCE/RPC 启发式自动认出
    PN-IO（Protocol 列解成 PNIO-CM）—— 故不加 `-d`，直接验自动分发路径。
    ⚠️ `rt_class_udp`（循环数据走 UDP）不属 DCE/RPC，tshark 仍当普通 UDP
    载荷 —— 与 RPC 一样不产生 expert，但只有这一重校验（如实登记）。
    """
    tshark = shutil.which("tshark")
    assert tshark is not None
    udp = [tx for tx in _collect_transactions(adapter, catalog) if not tx[0]]
    assert udp, "没有收集到 RPC 帧"
    pcap = tmp_path / "pnio_udp.pcap"
    _write_udp_pcap(pcap, udp)
    rows = _expert_rows(tshark, pcap, [])
    assert rows == [], f"RPC 帧有 expert 告警：{rows}"


# ---- 场景与数据集 ----


def test_the_l2_demo_scenario_loads(catalog):
    scenario = load_scenario(L2_SCENARIO_PATH, catalog)
    assert scenario.name == "pnio_l2_demo"
    assert scenario.transport["kind"] == "l2"
    assert len(scenario.operations) >= 4
    variants = {operation.variant for operation in scenario.operations}
    assert {Variant.NORMAL, Variant.BOUNDARY, Variant.EXCEPTION} <= variants


def test_the_udp_demo_scenario_loads(catalog):
    scenario = load_scenario(UDP_SCENARIO_PATH, catalog)
    assert scenario.name == "pnio_udp_demo"
    assert scenario.transport["kind"] == "udp"
    assert scenario.transport["dport"] == RPC_PORT
    assert len(scenario.operations) >= 4
    variants = {operation.variant for operation in scenario.operations}
    assert {Variant.NORMAL, Variant.BOUNDARY, Variant.EXCEPTION} <= variants


@pytest.mark.parametrize(
    "scenario_path",
    [L2_SCENARIO_PATH, UDP_SCENARIO_PATH],
    ids=["l2", "udp"],
)
def test_the_dataset_manifest_lists_the_pnio_protocol(scenario_path, catalog):
    scenario = load_scenario(scenario_path, catalog)
    root = scenario_path.parent / "_tmp_ds"
    build_dataset(scenario, load_pnio_adapter(), root, name=scenario.name, mode=MODE_SYNTHETIC)
    try:
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["protocols"] == ["pnio"]
        assert manifest["counts"]["legit"] >= 1
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ---- CLI ----


def test_cli_generates_and_mutates_a_pnio_dataset(tmp_path):
    """CLI 的 generate / mutate 对 PROFINET 两种传输都跑得通。"""
    runner = CliRunner()
    for scenario_path in (L2_SCENARIO_PATH, UDP_SCENARIO_PATH):
        out = tmp_path / f"ds_{scenario_path.stem}"
        result = runner.invoke(
            app,
            [
                "generate",
                str(scenario_path),
                "-o",
                str(out),
                "--protocol",
                "pnio",
                "--mode",
                MODE_SYNTHETIC,
            ],
        )
        assert result.exit_code == 0, result.output
        assert (out / "manifest.json").exists()

        fuzz = tmp_path / f"fuzz_{scenario_path.stem}"
        result = runner.invoke(
            app, ["mutate", str(out), "-o", str(fuzz), "--rules", "all", "--seed", "42"]
        )
        assert result.exit_code == 0, result.output
        manifest = json.loads((fuzz / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["counts"]["mutated"] > 0
        assert all(entry["protocol"] == "pnio" for entry in manifest["artifacts"])


def test_cli_catalog_reports_the_pnio_counts():
    runner = CliRunner()
    result = runner.invoke(app, ["catalog", "--protocol", "pnio"])
    assert result.exit_code == 0, result.output
    assert "30" in result.stdout
    assert "84" in result.stdout


# ---- 覆盖度 ----


def test_the_pnio_coverage_meets_the_ci_threshold():
    """覆盖条目数不得低于 CI 门槛（规格 §7 的 P4 指标）。"""
    info = get_protocol("pnio")
    catalog = get_catalog("pnio")
    assert info.coverage_threshold == 60
    assert catalog.count() == 30
    assert catalog.coverage_count() == 84
    assert catalog.coverage_count() >= info.coverage_threshold
