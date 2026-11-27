"""HART-IP 端到端：变异白名单、数据集、CLI 与 tshark 交叉校验。

HART-IP 的收口与其他协议同构（白名单 → 生成 → 变异 → 自洽 → tshark 对拍 →
CLI → 覆盖度），但它有两处结构上的特殊，交叉校验的口径得跟着改：

| 校验 | 依据 | 落在哪个测试 |
|---|---|---|
| 帧自洽（`msg_length` 含头、XOR 校验和、分隔符位域） | 自己的 `framing.parse_frame` | 本文件的 CI 断言 |
| 概念落点随前导 / 地址宽度 / 扩展字节漂移 | `HartipWhitelist.locate` 按帧解析 | 本文件 |
| 线上语义（8 字节头、会话层体、透明段与 `pt.rsp.*`） | tshark 4.4 的 `hart_ip.*` dissector | 本文件的 tshark 断言 |

三处 HART-IP 特有的坑（外加两处与 dissector 的口径差），本文件逐个钉住：

· **`msg_length` 数的是整帧含头**，与 FINS 包装层的「整条报文 − 8」差一个
  常数。撒谎时两侧的 tshark 表现**完全相反**：UDP 上一帧报 Error 级
  `Malformed Packet` 但字段照解；TCP 上 `tcp_dissect_pdus` 按声明值等数据，
  于是那一帧**一个字段都不解、也不报任何 expert** —— 「零告警」这条判据在
  TCP 上会漏掉最坏的一类 fault，判据必须落在「有没有 `hart_ip` 字段」上。
· **tshark 既不校验 XOR 校验和，也没有 HART 命令名表** —— 坏校验和、未知
  命令号、坏设备地址在它那里全是零告警。这三类 fault 只有本仓的解析器判
  得出来，故「合法帧零 expert」不能反过来当质量证书用。
· **文本字段分两种口径** —— 命令 12 的 message 与命令 13 的 tag / descriptor
  被 tshark **解扰**后显示（本仓写的是原字节 `ICS GENERATOR TEST      `，它念
  成 `RTMSHD]ES$URPUQOT"ATQUMTHB@ HB@ `），而命令 20 的长 tag、命令 16 / 19 的
  总成号一律按原字节或十六进制显示。同一个 `pt.rsp.tag` 字段名在命令 13 与
  命令 20 下走的是两条路，见下面的取值表。

⚠️ 封 pcap 时源端口一律用 4 万以上，且 TCP 每帧自成一个会话（源端口递增）。
1-1024 是知名端口段，tshark 会按源端口优先选中别的 dissector；而 TCP 上同一
四元组里的多帧会进同一条流重组 —— 一帧撒谎的长度就能把后面所有帧一起吞掉。
"""

from __future__ import annotations

import glob
import json
import shutil
import subprocess
from collections import Counter
from functools import reduce
from pathlib import Path

import pytest
from scapy.all import IP, TCP, UDP, rdpcap, wrpcap
from typer.testing import CliRunner

from icsgen.cli import app
from icsgen.codec.mutation import FieldLocation, Guard
from icsgen.generator import MODE_SYNTHETIC, build_dataset
from icsgen.mutate.engine import mutate_frames
from icsgen.protocols.base import BuildContext
from icsgen.protocols.hartip import framing
from icsgen.protocols.hartip.adapter import UNSOLICITED_OPERATIONS, load_hartip_adapter
from icsgen.protocols.hartip.mutation import DYNAMIC_CONCEPTS, HartipWhitelist, load_hartip_whitelist
from icsgen.protocols.registry import get_catalog, get_protocol, get_whitelist
from icsgen.spec.loader import load_scenario
from icsgen.spec.model import Operation, Variant

ROOT = Path(__file__).resolve().parents[1]
DATASETS = ROOT / "datasets" / "pcap-samples"
UDP_SCENARIO = ROOT / "scenarios" / "hartip_udp_demo.yaml"
TCP_SCENARIO = ROOT / "scenarios" / "hartip_tcp_demo.yaml"

#: 语料：一次真会话 + Wireshark 自己的 dissector 覆盖样本（与其他 hartip 测试同源）
CAPTURE_GLOBS = ("hart/**/*.pcap", "wireshark-tests/hartip_coverage.pcap")

#: HART-IP 的标准端口，TCP 与 UDP 同一个号
HARTIP_PORT = 5094

#: 内核的四个字段类规则与四个概念
KERNEL_CONCEPT_RULES = [
    "func_code_corrupt",
    "length_field_corrupt",
    "address_corrupt",
    "crc_corrupt",
]
CONCEPTS = ("length", "code", "address", "crc")

#: 没有应答的操作（发布与两类错误报文）
UNSOLICITED_SHORTS = frozenset(name[len("hartip.") :] for name in UNSOLICITED_OPERATIONS)

#: tshark 的 expert 严重级是位掩码：`_ws.expert.severity` 的原值
SEVERITY_CHAT = "2097152"  # 0x200000
SEVERITY_NOTE = "4194304"  # 0x400000
SEVERITY_WARNING = "6291456"  # 0x600000
SEVERITY_ERROR = "8388608"  # 0x800000

#: 空体的保活 / 关会话：tshark 唯一会报的 Note 级告警
NO_DATA = "No data"

#: 建链 / 断链的 TCP 握手报文是 Chat 级 expert，与 HART-IP 无关
TCP_HANDSHAKE = ("Connection establish", "Connection finish")

TX = 0x1234
#: 会话层三个操作的异常应答：降级成 Error 报文后各自回哪个错误码（实测）
SESSION_EXCEPTION_CODE = {
    "hartip.session_initiate": framing.ERROR_PRIMARY_UNAVAILABLE,
    "hartip.keep_alive": framing.ERROR_SESSION_CLOSED,
    "hartip.session_close": framing.ERROR_SERVICE_UNAVAILABLE,
}
#: 会话上下文。`unit_id` 0x07 是轮询地址，也就是 `pt.short_addr` 的读数
CTX_UDP = BuildContext(transaction_id=TX, unit_id=0x07, transport="udp", seed=1)
CTX_TCP = BuildContext(transaction_id=TX, unit_id=0x07, transport="tcp", seed=1)

#: 逐字段对拍用的字段表（顺序即列顺序）
LEGIT_FIELDS = [
    "frame.number",
    "_ws.col.Protocol",
    "hart_ip.version",
    "hart_ip.message_type",
    "hart_ip.message_id",
    "hart_ip.status",
    "hart_ip.transaction_id",
    "hart_ip.msg_length",
    "hart_ip.session_init.master_type",
    "hart_ip.session_init.inactivity_close_timer",
    "hart_ip.error.error_code",
    "hart_ip.data.none",
    "hart_ip.pt.preambles",
    "hart_ip.pt.delimiter",
    "hart_ip.pt.delimiter.frame_type",
    "hart_ip.pt.delimiter.physical_layer_type",
    "hart_ip.pt.delimiter.number_of_expansion_bytes",
    "hart_ip.pt.delimiter.address_type",
    "hart_ip.pt.expansion_bytes",
    "hart_ip.pt.short_addr",
    "hart_ip.pt.long_address",
    "hart_ip.pt.command",
    "hart_ip.pt.length",
    "hart_ip.pt.response_code",
    "hart_ip.pt.device_status",
    "hart_ip.pt.checksum",
]


@pytest.fixture(scope="module")
def adapter():
    return load_hartip_adapter()


@pytest.fixture(scope="module")
def catalog():
    return get_catalog("hartip")


@pytest.fixture(scope="module")
def whitelist():
    return load_hartip_whitelist()


# ---- 内部工具 ----


def _ctx(carrier: str) -> BuildContext:
    return CTX_UDP if carrier == "udp" else CTX_TCP


def _frames(adapter, catalog, variants: tuple[str, ...], carrier: str):
    """op × 变体 → [(标签, 载荷, parse_frame 结果)]，请求在前应答在后。"""
    ctx = _ctx(carrier)
    collected = []
    for entry in catalog.operations.values():
        for variant in entry.variants:
            if variant not in variants:
                continue
            op = Operation(op=entry.name, variant=Variant(variant))
            request = adapter.build(op, ctx).payload
            collected.append(
                (f"{carrier}/{entry.name}/{variant}/req", request, framing.parse_frame(request))
            )
            response = adapter.build_response(op, ctx)
            if response is None:
                continue
            collected.append(
                (
                    f"{carrier}/{entry.name}/{variant}/res",
                    response.payload,
                    framing.parse_frame(response.payload),
                )
            )
    return collected


def _write_pcap(path: Path, payloads: list[bytes], carrier: str) -> None:
    """裸载荷封成 IP/UDP 或 IP/TCP。TCP 每帧换个源端口，各自成一条流。"""
    packets = []
    for index, payload in enumerate(payloads):
        if carrier == "udp":
            packets.append(
                IP(src="10.0.0.5", dst="10.0.0.9") / UDP(sport=40000 + index, dport=HARTIP_PORT) / payload
            )
        else:
            packets.append(
                IP(src="10.0.0.5", dst="10.0.0.9")
                / TCP(sport=41000 + index, dport=HARTIP_PORT, seq=1, ack=1, flags="PA")
                / payload
            )
    wrpcap(str(path), packets)


def _tshark_fields(tshark: str, pcap: Path, fields: list[str], display: str | None = None) -> list[list[str]]:
    command = [tshark, "-r", str(pcap), "-T", "fields"]
    for field in fields:
        command += ["-e", field]
    if display:
        command += ["-Y", display]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    return [line.split("\t") for line in result.stdout.splitlines()]


def _expert_rows(tshark: str, pcap: Path) -> list[list[str]]:
    """[(帧号, 报文, 严重级, tcp.len)]，只留有 expert 的帧。"""
    return [
        row
        for row in _tshark_fields(
            tshark, pcap, ["frame.number", "_ws.expert.message", "_ws.expert.severity", "tcp.len"], "_ws.expert"
        )
        if len(row) > 1 and row[1].strip()
    ]


def _session_pcap(root: Path, tier: str) -> Path:
    """数据集里某一层的 pcap。传输子目录名是 `hartip_udp` / `hartip_tcp`。"""
    hits = sorted(p for p in root.rglob("session.pcap") if p.parts[-3] == tier)
    assert len(hits) == 1, (tier, [str(p) for p in hits])
    return hits[0]


def _corpus_payloads() -> list[tuple[Path, bytes]]:
    """语料里 5094 端口上的非空应用层载荷，带上来源文件。

    ⚠️ 端口过滤按「任一端是 5094」算：设备的应答是从 5094 **发出**的，只查
    目的端口会漏掉全部应答。
    """
    paths = sorted(
        {
            Path(match)
            for pattern in CAPTURE_GLOBS
            for match in glob.glob(str(DATASETS / pattern), recursive=True)
        }
    )
    found: list[tuple[Path, bytes]] = []
    for path in paths:
        for packet in rdpcap(str(path)):
            if IP not in packet:
                continue
            for layer in (UDP, TCP):
                if layer not in packet:
                    continue
                port = packet[layer]
                if HARTIP_PORT not in (port.sport, port.dport):
                    continue
                blob = bytes(port.payload)
                if blob:
                    found.append((path, blob))
    return found


@pytest.fixture(scope="module")
def corpus() -> list[tuple[Path, bytes]]:
    return _corpus_payloads()


#: 语料两份文件各自的口径（非空载荷数 / 本仓收下数 / 拒收数）
CORPUS_COUNTS = {
    "hart/hart_ip.pcap": (26, 25, 1),
    "wireshark-tests/hartip_coverage.pcap": (164, 151, 13),
}


# ---- 变异白名单 ----


def test_the_hartip_whitelist_is_registered():
    """注册表挂的是协议自带的 `HartipWhitelist`，不是内核那个只会查偏移的。

    命令号、设备地址、校验和都在透明段里，位置随前导个数、地址宽度（1 或
    5 字节）与扩展字节数一起漂移，固定偏移 + 字节守卫装不下这种分岔；子类
    只多一个 `locate` 覆写，内核零改动。
    """
    registered = get_whitelist("hartip")
    assert isinstance(registered, HartipWhitelist)
    assert registered.protocol == "hartip"
    assert registered.anchors == {"frame": 0}
    # `fields` 里只有 length 一个：另外三个一旦写进 YAML 就会盖掉按帧解析
    assert list(registered.fields) == ["length"]
    assert registered.fields["length"] == FieldLocation(
        offset=6,
        width=2,
        endian="big",
        anchor="frame",
        min_value=1,
        guards=(Guard(offset=0, data=b"\x01"), Guard(offset=2, data=b"\x00", mask=b"\xfc")),
    )
    assert registered.min_value("length") == 1
    assert DYNAMIC_CONCEPTS == ("code", "address", "crc")


def test_the_length_concept_is_the_only_fixed_one(whitelist, adapter, catalog):
    """`length` 恒在第 6-7 字节，且每一帧的声明值都诚实等于整帧长度。

    HART-IP 的 TCP 载体不套包装层，一个 TCP 段就是一条报文 —— 故两种载体的
    偏移与 UDP 完全相同（FINS 那两个载体会差 16 字节，这里不会）。
    """
    ctx = _ctx("udp")
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            payloads = [adapter.build(op, ctx).payload]
            response = adapter.build_response(op, ctx)
            if response is not None:
                payloads.append(response.payload)
            for payload in payloads:
                assert whitelist.locate("length", payload) == (6, 2, "big"), (entry.name, variant)
                assert int.from_bytes(payload[6:8], "big") == len(payload), entry.name


def test_the_three_segment_concepts_follow_the_knobs(whitelist, adapter, catalog):
    """`code` / `address` / `crc` 的落点是解析器给的三个偏移，随帧形态漂移。

    前导每个 0xFF 把后面整体推一格；唯一地址比轮询地址多 4 字节；扩展字节
    再按个数推。`address` 取的是地址的**末字节**（宽度 1）—— 内核的候选集
    是 `range(min_value, 1 << (8 * width))`，宽度 5 就是 2^40 个候选。
    """
    ctx = _ctx("udp")
    checked = 0
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            sides = [adapter.build(op, ctx).payload]
            response = adapter.build_response(op, ctx)
            if response is not None:
                sides.append(response.payload)
            for payload in sides:
                parsed = framing.parse_frame(payload)
                if not parsed["has_transparent"]:
                    continue
                width = (
                    framing.UNIQUE_ADDRESS_LEN
                    if parsed["address_type"] == framing.ADDRESS_UNIQUE
                    else framing.POLLING_ADDRESS_LEN
                )
                assert whitelist.locate("code", payload) == (int(parsed["command_offset"]), 1, "big")
                assert whitelist.locate("address", payload) == (
                    int(parsed["address_offset"]) + width - 1,
                    1,
                    "big",
                )
                assert whitelist.locate("crc", payload) == (int(parsed["checksum_offset"]), 1, "big")
                # 定位到的字节确实是命令号 / 地址末字节 / 校验和
                offset, _, _ = whitelist.locate("code", payload)
                assert payload[offset] == int(parsed["command"])
                offset, _, _ = whitelist.locate("crc", payload)
                assert payload[offset] == int(parsed["checksum"])
                checked += 3
    # 62 个 (操作, 变体) 对共 116 帧产出，其中 20 帧是会话层（无透明段）
    assert checked == 288, checked  # 96 帧带透明段 × 三个概念


@pytest.mark.parametrize(
    "short,variant,params,expected",
    [
        ("read_primary_variable", "normal", {}, (14, 13, 16)),
        ("read_primary_variable", "normal", {"preambles": 5}, (19, 18, 21)),
        ("read_classifications", "normal", {"expansion_count": 2}, (16, 13, 18)),
        ("read_classifications", "normal", {"address_type": 0}, (10, 9, 12)),
        ("burst_publish", "normal", {}, (10, 9, 38)),
    ],
    ids=["基线", "5 个前导", "2 个扩展字节", "轮询地址", "发布帧"],
)
def test_the_knobs_move_all_three_offsets_together(whitelist, adapter, short, variant, params, expected):
    """三个旋钮一起推三个落点，实测值逐个对上（本仓的帧与 tshark 的树同源）。

    ⚠️ 这些数字不是算出来的而是量出来的：加前导把整段往后推、换轮询地址把
    地址段从 5 字节缩到 1 字节（`code` / `crc` 因此比基线早 4 字节）、扩展
    字节只推 `code` 与 `crc` 而不推 `address`（地址在它前面）。
    """
    op = Operation(op=f"hartip.{short}", params=dict(params), variant=Variant(variant))
    payload = adapter.build(op, CTX_UDP).payload
    parsed = framing.parse_frame(payload)
    code, address, crc = expected
    assert whitelist.locate("code", payload) == (code, 1, "big")
    assert whitelist.locate("address", payload) == (address, 1, "big")
    assert whitelist.locate("crc", payload) == (crc, 1, "big")
    assert (int(parsed["command_offset"]), int(parsed["checksum_offset"])) == (code, crc)
    assert payload[code] == int(parsed["command"])


def test_session_layer_frames_reach_only_the_length_concept(whitelist, adapter, catalog):
    """建会话 / 保活 / 关会话 / 两类错误报文里没有透明段，三个概念不适用。

    返回 None 而不是「指到 host_type 上去」：`mutate_frames` 对不适用的规则
    直接跳过，产出的变异条目数会少一个，而不是混进一帧语义不明的垃圾。

    ⚠️ 会话层的 **异常变体** 整帧降级成 Error 报文（message_type 3），它同样
    没有透明段 —— 只是 `length` 守卫查的是 message_id（第 2 字节），错误报文
    里那个字节仍是原来的标识号，故 `length` 对它依旧可达。
    """
    shorts = ("session_initiate", "keep_alive", "session_close", "session_initiate_error", "pass_through_error")
    for short in shorts:
        entry = catalog.operations[f"hartip.{short}"]
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            for side, frame in (("req", adapter.build(op, CTX_UDP)), ("res", adapter.build_response(op, CTX_UDP))):
                if frame is None:
                    continue
                payload = frame.payload
                assert not framing.parse_frame(payload)["has_transparent"], (short, variant, side)
                assert whitelist.locate("length", payload) == (6, 2, "big"), (short, variant, side)
                for concept in DYNAMIC_CONCEPTS:
                    assert whitelist.locate(concept, payload) is None, (short, variant, side, concept)
                for rule in ("func_code_corrupt", "address_corrupt", "crc_corrupt"):
                    assert mutate_frames([payload], [rule], 42, whitelist) == [], (short, rule)
    # 发布帧是**带**透明段的：它不属于这一组，见上一条测试
    burst = adapter.build(Operation(op="hartip.burst_publish"), CTX_UDP).payload
    assert whitelist.locate("crc", burst) == (38, 1, "big")


@pytest.mark.parametrize(
    "foreign",
    [
        pytest.param(b"\x00\x01\x00\x00\x00\x06\x11\x03\x00\x00\x00\x02", id="Modbus 载荷"),
        pytest.param(bytes([0x00, 0x01, 0x03, 0x00, 0x00, 0x08]), id="版本号不是 1"),
        pytest.param(bytes([0x01, 0x00, 0x04, 0x00, 0x00, 0x08, 0x00, 0x00]), id="message_id 是 4"),
        pytest.param(bytes([0x01, 0x00, 0x44, 0x00, 0x00, 0x08, 0x00, 0x00]), id="message_id 是 68"),
        pytest.param(bytes(12), id="全零"),
        pytest.param(b"\x01\x00\x03", id="短帧"),
    ],
)
def test_a_foreign_frame_is_not_touched(whitelist, foreign: bytes):
    """外来帧与「看着像」的帧一律不改：两条守卫 + 按帧解析挡住的是误伤。

    守卫① 首字节 0x01（版本）在别的协议里太常见，单靠它不够；守卫② 要求
    message_id 的高六位全为 0（`mask=0xfc`），把 0..3 之外的字节巧合排掉。

    ⚠️ 两条守卫都只比字节值、**不看帧长**：那条 3 字节的短帧照样拿到
    `length` 的落点 (6, 2)，但引擎发现偏移 + 宽度越界，于是一条变异都不
    产 —— 「指得出位置」与「改得动」是两回事，后者才是数据集看到的。
    """
    for concept in ("code", "address", "crc"):
        assert whitelist.locate(concept, foreign) is None, (concept, foreign.hex())
    assert mutate_frames([foreign], KERNEL_CONCEPT_RULES, 42, whitelist) == []
    if foreign[0] == 0x01 and foreign[2] & 0xFC == 0:
        assert whitelist.locate("length", foreign) == (6, 2, "big"), foreign.hex()
    else:
        assert whitelist.locate("length", foreign) is None, foreign.hex()


def test_the_kernel_rules_only_touch_the_located_span(whitelist, adapter):
    """内核那四条规则改的正是白名单定位到的字节，一处不多、一处不少。

    固定 seed 42 的具体取值也钉在这里：原帧
    `010003001234001182264e0000d2010039`（17 字节，命令 1 读主变量）上
    `length` 0x0011→0x9cd1、`code` 0x01→0xee、`address` 0xd2→0x05、
    `crc` 0x39→0xc6。换 seed 前先重新量一遍，别把这条改成「只要产物非空」。
    """
    frame = adapter.build(Operation(op="hartip.read_primary_variable"), CTX_UDP).payload
    assert frame.hex() == "010003001234001182264e0000d2010039"
    spans = {
        "length_field_corrupt": (6, 8, "9cd1"),
        "func_code_corrupt": (14, 15, "ee"),
        "address_corrupt": (13, 14, "05"),
        "crc_corrupt": (16, 17, "c6"),
    }
    assert set(spans) == set(KERNEL_CONCEPT_RULES)
    for rule, (lo, hi, expect) in spans.items():
        mutated = mutate_frames([frame], [rule], 42, whitelist)
        assert len(mutated) == 1, rule
        candidate = mutated[0].frames[0]
        assert len(candidate) == len(frame), rule
        assert candidate[lo:hi].hex() == expect, rule
        changed = [i for i, (a, b) in enumerate(zip(frame, candidate, strict=True)) if a != b]
        assert changed == list(range(lo, hi)), f"{rule} 动了不该动的字节：{changed}"


def test_only_the_structural_rules_change_the_frame_length(whitelist, adapter):
    """字段类变异一字节都不多不少，只有结构类改帧长 —— 与别的协议同一条纪律。

    HART-IP 的 `msg_length` 是真的在线上被用来切帧的（不像 FINS/UDP 没有长度
    字段），故 `length_field_corrupt` 在两种载体上都有产物；而 `truncate` 造出
    的是「段被截断」这一形态：17 字节截到 11 字节，头完整、透明段残缺。
    """
    frame = adapter.build(Operation(op="hartip.read_primary_variable"), CTX_UDP).payload
    for rule in ("bit_flip", "byte_flip", "byte_set", "value_extreme", *KERNEL_CONCEPT_RULES):
        for result in mutate_frames([frame, frame], [rule], 42, whitelist):
            assert [len(f) for f in result.frames] == [len(frame)] * len(result.frames), rule
    replayed = mutate_frames([frame, frame], ["duplicate_replay"], 42, whitelist)[0].frames
    assert [len(f) for f in replayed] == [17, 17, 17]
    assert replayed[2] == replayed[0] == frame
    assert len(mutate_frames([frame, frame], ["truncate"], 42, whitelist)[0].frames[0]) == 11
    assert len(mutate_frames([frame, frame], ["extend_garbage"], 42, whitelist)[0].frames[0]) == 30


def test_only_the_length_mutation_is_rejected_by_our_parser(whitelist, adapter):
    """四种概念变异里只有 `length` 让自研解析器抛错，另三种改的是语义。

    `code` 的产物是「命令 238」（结构完好、校验和被顺带改坏了），`address`
    是「同一台网关上的另一台设备」，`crc` 是「单 bit 级传输错误」—— 三帧都
    仍自洽，正是数据集里最像真故障的那一类。
    """
    frame = adapter.build(Operation(op="hartip.read_primary_variable"), CTX_UDP).payload
    original = framing.parse_frame(frame)
    assert original["checksum_ok"] is True and int(original["command"]) == 1

    length_case = mutate_frames([frame], ["length_field_corrupt"], 42, whitelist)[0].frames[0]
    with pytest.raises(ValueError, match="msg_length 撒谎：声明 40145 字节，实际只有 17 字节"):
        framing.parse_frame(length_case)

    code_case = mutate_frames([frame], ["func_code_corrupt"], 42, whitelist)[0].frames[0]
    moved = framing.parse_frame(code_case)
    assert int(moved["command"]) == 238 and int(moved["word_count"]) == int(original["word_count"])
    assert moved["checksum_ok"] is False, "改命令号必然连带破坏 XOR 校验和"

    address_case = mutate_frames([frame], ["address_corrupt"], 42, whitelist)[0].frames[0]
    retargeted = framing.parse_frame(address_case)
    assert int(retargeted["address"]) != int(original["address"])
    assert int(retargeted["command"]) == int(original["command"]), "address 变异不该动到命令号"

    crc_case = mutate_frames([frame], ["crc_corrupt"], 42, whitelist)[0].frames[0]
    assert framing.parse_frame(crc_case)["checksum_ok"] is False


# ---- CI 等价断言（不依赖 tshark）----


def test_every_catalog_operation_pair_is_self_consistent(adapter, catalog):
    """catalog 的每一条覆盖条目都要在两种载体上产出结构诚实的帧。

    自洽的判据每一处都是 HART-IP 的硬条件：`msg_length` == 整帧字节数
    （**含**那 8 字节头）；版本恒 1；状态字节恒 0；事务号截在 2 字节；
    声明值不多不少（`trailing` == 0）；透明段的 XOR 校验和对得上。

    ⚠️ 62 个 (操作, 变体) 对只产出 116 帧而不是 124：三个无应答操作共 8 条
    （burst_publish 两个变体、两类错误报文各三个变体）只有去路没有来路。
    """
    built = 0
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            for carrier in ("udp", "tcp"):
                frames = [adapter.build(op, _ctx(carrier))]
                frames.append(adapter.build_response(op, _ctx(carrier)))
                for frame in filter(None, frames):
                    payload = frame.payload
                    parsed = framing.parse_frame(payload)
                    built += 1
                    assert parsed["version"] == framing.VERSION, entry.name
                    assert parsed["status"] == 0, entry.name
                    assert parsed["msg_length"] == len(payload), (entry.name, variant)
                    assert parsed["trailing"] == 0, entry.name
                    assert int(parsed["transaction_id"]) == TX, entry.name
                    if parsed["has_transparent"]:
                        assert parsed["checksum_ok"] is True, (entry.name, variant)
                        delimiter = int(parsed["delimiter"])
                        rebuilt = framing.build_delimiter(
                            int(parsed["frame_type"]),
                            physical_layer=int(parsed["physical_layer"]),
                            expansion_count=len(parsed["expansion_bytes"]),
                            address_type=int(parsed["address_type"]),
                        )
                        assert rebuilt == delimiter, (entry.name, variant, hex(delimiter))
    assert built == 2 * 116, built


def test_the_message_type_carries_the_direction_and_the_layer(adapter, catalog):
    """消息类型说的是「哪一层 + 哪个方向」，异常走的是另一条通道。

    会话层：0 请求 / 1 应答 / 3 Error（历史编码 15）。透明段：0 请求 /
    1 应答 / 2 发布。⚠️ 异常变体在两层里的长相完全不同 —— 透明段只把
    应答里的 `response_code` 换成非 0（帧类型照旧），会话层却把整帧降级
    成 Error 报文（消息类型 3、体只剩 1 字节错误码）。
    """
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            request = framing.parse_frame(adapter.build(op, CTX_UDP).payload)
            response_frame = adapter.build_response(op, CTX_UDP)
            if entry.name in UNSOLICITED_OPERATIONS:
                assert response_frame is None, entry.name
                # 发布用消息类型 2，两类错误报文用 3（历史编码 15）
                expected = (
                    framing.TYPE_PUBLISH
                    if entry.name == "hartip.burst_publish"
                    else framing.TYPE_ERROR_LEGACY
                    if variant == "exception"
                    else framing.TYPE_ERROR
                )
                assert int(request["message_type"]) == expected, (entry.name, variant)
                continue
            response = framing.parse_frame(response_frame.payload)
            assert int(request["message_type"]) == framing.TYPE_REQUEST, entry.name
            assert int(response["message_id"]) == int(request["message_id"]), entry.name
            assert int(response["transaction_id"]) == int(request["transaction_id"]), entry.name
            if entry.name in ("hartip.session_initiate", "hartip.keep_alive", "hartip.session_close"):
                if variant == "exception":
                    assert int(response["message_type"]) == framing.TYPE_ERROR, entry.name
                    assert int(response["error_code"]) == SESSION_EXCEPTION_CODE[entry.name], (
                        entry.name,
                        response["error_code"],
                    )
                else:
                    assert int(response["message_type"]) == framing.TYPE_RESPONSE, entry.name
                    assert response["error_code"] is None, entry.name
                continue
            assert int(response["message_type"]) == framing.TYPE_RESPONSE, (entry.name, variant)
            data = bytes(response["data"])
            code = data[0] if response["has_transparent"] else None
            if variant == "exception":
                assert code not in (None, 0), (entry.name, variant)
            else:
                assert code == 0, (entry.name, variant)


def test_the_scenarios_together_cover_every_operation(catalog):
    """两个场景合起来覆盖 catalog 的全部 23 个操作，且各自不越界。

    UDP 场景 43 条 = 18 个操作（会话层 + 读类命令 + 发布），TCP 场景 16 条 =
    7 个操作（建会话 / 保活 / 关会话 / 写类命令 / 两类错误报文）。两种载体
    跑同一个端口 5094，且 HART-IP 在 TCP 上**不套包装层** —— 一个段一条报文。
    """
    udp = load_scenario(UDP_SCENARIO, catalog)
    tcp = load_scenario(TCP_SCENARIO, catalog)
    udp_ops = {op.op for op in udp.operations}
    tcp_ops = {op.op for op in tcp.operations}
    assert udp_ops | tcp_ops == set(catalog.operations)
    assert len(udp.operations) == 43 and len(udp_ops) == 18
    assert len(tcp.operations) == 16 and len(tcp_ops) == 7
    assert udp_ops & tcp_ops == {"hartip.session_initiate", "hartip.session_close"}
    assert udp.transport["dport"] == tcp.transport["dport"] == HARTIP_PORT
    assert udp.transport["kind"] == "udp" and tcp.transport["kind"] == "tcp"


def test_the_scenario_variants_exist_in_the_catalog(catalog):
    """场景不许声明 catalog 没给这个操作定义的变体（否则 loader 会直接拒）。"""
    declared: dict[str, set[str]] = {}
    for entry in catalog.operations.values():
        declared.setdefault(entry.name, set()).update(entry.variants)
    for path in (UDP_SCENARIO, TCP_SCENARIO):
        scenario = load_scenario(path, catalog)
        for operation in scenario.operations:
            assert operation.variant.value in declared[operation.op], (path.name, operation.op)


# ---- tshark 交叉校验（CI 上跳过）----


def _check_head_and_segment(values: dict[str, str], payload: bytes, label: str) -> None:
    """把一帧的本仓解析结果逐字节对到 tshark 的列读数上。"""
    parsed = framing.parse_frame(payload)
    assert values["_ws.col.Protocol"] == "HART_IP", label
    assert values["hart_ip.version"] == "1", label
    assert values["hart_ip.message_type"] == str(int(parsed["message_type"])), label
    assert values["hart_ip.message_id"] == str(int(parsed["message_id"])), label
    assert values["hart_ip.status"] == "0", label
    assert values["hart_ip.transaction_id"] == str(TX), label
    assert values["hart_ip.msg_length"] == str(len(payload)) == str(int(parsed["msg_length"])), label

    if parsed["is_error"]:
        assert values["hart_ip.error.error_code"] == str(int(parsed["error_code"])), label
        for name in ("pt.delimiter", "pt.command", "pt.length", "pt.checksum", "session_init.master_type"):
            assert values[f"hart_ip.{name}"] == "", (label, name)
        return
    if int(parsed["message_id"]) == framing.ID_SESSION_INITIATE:
        assert values["hart_ip.session_init.master_type"] == str(int(parsed["host_type"])), label
        assert values["hart_ip.session_init.inactivity_close_timer"] == str(
            int(parsed["inactivity_close_timer"])
        ), label
        return
    if not parsed["has_transparent"]:
        # 保活 / 关会话：空体在 tshark 里就是 `data.none = 1` 那一条 Note
        assert values["hart_ip.data.none"] == "1", label
        assert int(parsed["msg_length"]) == framing.HEADER_LEN, label
        return

    assert values["hart_ip.pt.delimiter"] == f"0x{int(parsed['delimiter']):02x}", label
    assert values["hart_ip.pt.delimiter.frame_type"] == str(int(parsed["frame_type"])), label
    assert values["hart_ip.pt.delimiter.physical_layer_type"] == str(int(parsed["physical_layer"])), label
    assert values["hart_ip.pt.delimiter.number_of_expansion_bytes"] == str(
        len(parsed["expansion_bytes"])
    ), label
    assert values["hart_ip.pt.delimiter.address_type"] == str(int(parsed["address_type"])), label
    assert values["hart_ip.pt.preambles"] == bytes(parsed["preambles"]).hex(), label
    assert values["hart_ip.pt.expansion_bytes"] == bytes(parsed["expansion_bytes"]).hex(), label
    address = int(parsed["address"])
    if int(parsed["address_type"]) == framing.ADDRESS_UNIQUE:
        assert values["hart_ip.pt.long_address"] == format(address, "010x"), label
        assert values["hart_ip.pt.short_addr"] == "", label
    else:
        # ⚠️ tshark 念的是 `字节 & 0x1F`（高三位是标志位），本仓给的是原始字节
        assert values["hart_ip.pt.short_addr"] == str(address & 0x1F), label
        assert values["hart_ip.pt.long_address"] == "", label
    assert values["hart_ip.pt.command"] == str(int(parsed["command"])), label
    assert values["hart_ip.pt.length"] == str(int(parsed["word_count"])), label
    assert values["hart_ip.pt.checksum"] == f"0x{int(parsed['checksum']):02x}", label
    data = bytes(parsed["data"])
    if parsed["is_response"]:
        assert values["hart_ip.pt.response_code"] == str(data[0]), label
        assert values["hart_ip.pt.device_status"] == f"0x{data[1]:02x}", label
    else:
        assert values["hart_ip.pt.response_code"] == "", label
        assert values["hart_ip.pt.device_status"] == "", label


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
@pytest.mark.parametrize(
    "carrier,variants,expected",
    [
        ("udp", ("normal", "boundary"), 74),
        ("tcp", ("normal", "boundary"), 74),
        ("udp", ("exception",), 42),
        ("tcp", ("exception",), 42),
    ],
    ids=["udp-legit", "tcp-legit", "udp-exception", "tcp-exception"],
)
def test_the_frames_are_dissected_field_by_field(tmp_path, adapter, catalog, carrier, variants, expected):
    """正常 / 边界 / 异常帧逐字段对拍 tshark，且没有任何 Warning 以上的告警。

    异常那一档在 HART-IP 里也是完全合法的报文（应答带个非 0 响应码，或干脆
    是 Error 报文），tshark 视之为正常应答 —— 所以「零告警」不能用来区分
    正常与异常，只能靠 `pt.response_code` / `error.error_code` 这两个数字。

    ⚠️ 唯一允许的告警是 Note 级的 `No data`：空体的保活与关会话。tshark 把
    它记成 expert info，但它既不是错误也不是异常 —— 协议允许空体，dissector
    只是没东西可念。合法集里恰好 4 行（保活 / 关会话各一问一答，normal 变体）。
    """
    tshark = shutil.which("tshark")
    collected = _frames(adapter, catalog, variants, carrier)
    assert len(collected) == expected, len(collected)
    pcap = tmp_path / f"hartip_{carrier}_{variants[0]}.pcap"
    _write_pcap(pcap, [payload for _, payload, _ in collected], carrier)

    rows = _tshark_fields(tshark, pcap, LEGIT_FIELDS)
    assert len(rows) == len(collected), f"解出 {len(rows)} 行，期望 {len(collected)} 行"
    for (label, payload, _), row in zip(collected, rows, strict=True):
        _check_head_and_segment(dict(zip(LEGIT_FIELDS, row, strict=True)), payload, label)

    notes = 0
    for number, message, severity, _ in _expert_rows(tshark, pcap):
        assert message == NO_DATA and severity == SEVERITY_NOTE, (label, message, severity)
        assert rows[int(number) - 1][7] == "8", f"第 {number} 帧不是空体会话报文"
        notes += 1
    assert notes == (4 if variants[0] == "normal" else 2), notes


#: (标签, 操作, 变体, 侧) → 期望字段值（字段名略去 `hart_ip.` 前缀）。
#: 值全部取自本机 tshark 4.4 的实测输出，逐条对过 `-T fields`。
VALUE_EXPECTATIONS: list[tuple[str, str, str, str, dict[str, str]]] = [
    (
        "建会话/req", "session_initiate", "normal", "req",
        {"session_init.master_type": "1", "session_init.inactivity_close_timer": "30000"},
    ),
    (
        # 应答里网关回的是自己的计时器，不是回显请求里那个
        "建会话/res", "session_initiate", "normal", "res",
        {"session_init.inactivity_close_timer": "60000", "message_type": "1"},
    ),
    (
        "建会话/boundary", "session_initiate", "boundary", "req",
        {"session_init.inactivity_close_timer": "600000"},
    ),
    (
        # 命令 0 的设备类型响应：tshark 有完整子字段表，连扰码后的厂商号都念
        "读设备类型/res", "read_device_type", "normal", "res",
        {
            "pt.command": "0",
            "pt.length": "24",
            "pt.rsp.expanded_device_type": "0x264e",
            "pt.rsp.manufacturer_Id": "38",
            "pt.rsp.private_label": "38",
            "pt.rsp.device_profile": "132",
            "pt.rsp.device_rev": "1",
            "pt.rsp.hart_univ_rev": "7",
            "pt.rsp.software_rev": "14",
            "pt.rsp.req_min_preambles": "5",
            "pt.rsp.rsp_min_preambles": "5",
            "pt.rsp.device_variables": "2",
            "pt.rsp.configure_change": "2",
            "pt.rsp.expansion_code": "254",
            "pt.rsp.flags": "0x00",
            "pt.rsp.hardrev_and_physical_signal": "0x0c",
            "pt.rsp.ext_device_status": "0xd0",
            "pt.rsp.device_id": "0000d2",
        },
    ),
    (
        "读主变量/res", "read_primary_variable", "normal", "res",
        {"pt.rsp.pv": "50", "pt.rsp.pv_units": "3", "pt.response_code": "0"},
    ),
    (
        "读主变量/boundary", "read_primary_variable", "boundary", "res",
        {"pt.rsp.pv": "255", "pt.rsp.pv_units": "255"},
    ),
    (
        # 异常走响应码：帧结构一字未改，tshark 也不报 expert
        "读主变量/exception", "read_primary_variable", "exception", "res",
        {"pt.response_code": "10", "pt.rsp.pv": "50", "message_type": "1"},
    ),
    (
        "读回路电流/res", "read_loop_current", "normal", "res",
        {"pt.rsp.pv_loop_current": "4", "pt.rsp.pv_percent_range": "50"},
    ),
    (
        "读动态变量/res", "read_dynamic_variables", "normal", "res",
        {
            "pt.rsp.pv": "50", "pt.rsp.pv_units": "3",
            "pt.rsp.sv": "50", "pt.rsp.sv_units": "3",
            "pt.rsp.tv": "10", "pt.rsp.tv_units": "31",
            "pt.rsp.qv": "10", "pt.rsp.qv_units": "31",
            "pt.rsp.pv_loop_current": "4",
        },
    ),
    (
        "读动态变量/exception", "read_dynamic_variables", "exception", "res",
        {"pt.response_code": "2", "pt.rsp.pv": "50"},
    ),
    (
        "读分类/res", "read_classifications", "normal", "res",
        {
            "pt.rsp.primary_variable_classification": "0x0a",
            "pt.rsp.secondary_variable_classification": "0x0a",
            "pt.rsp.tertiary_variable_classification": "0x0a",
            "pt.rsp.quaternary_variable_classification": "0x0a",
        },
    ),
    (
        "读分类/boundary", "read_classifications", "boundary", "res",
        {"pt.rsp.primary_variable_classification": "0xff"},
    ),
    (
        # 四个槽位的子字段名不同名：slot0 用 classification，slot1..3 用 classify
        "读变量统计/res", "read_device_variable_statistics", "normal", "res",
        {
            "pt.length": "39",
            "pt.rsp.slot0_device_var": "0",
            "pt.rsp.slot0_device_var_classification": "10",
            "pt.rsp.slot0_device_var_value": "50",
            "pt.rsp.slot0_units": "3",
            "pt.rsp.slot0_data_timestamp": "00010000",
            "pt.rsp.slot1_device_var": "1",
            "pt.rsp.slot1_device_var_classify": "10",
            "pt.rsp.slot2_device_var_value": "10",
            "pt.rsp.slot2_units": "31",
            "pt.rsp.slot3_device_var": "3",
            "pt.rsp.slot3_units": "31",
            "pt.rsp.ext_device_status": "0xd0",
        },
    ),
    (
        # 请求侧写入的两个字节也被同一个表解出来（名字仍叫 rsp.*）
        "写轮询地址/req", "write_poll_address", "normal", "req",
        {"pt.command": "6", "pt.length": "2", "pt.rsp.poll_address": "1", "pt.rsp.loop_current_mode": "0x04"},
    ),
    (
        "写轮询地址/boundary", "write_poll_address", "boundary", "req",
        {"pt.rsp.poll_address": "15", "pt.rsp.loop_current_mode": "0x07"},
    ),
    (
        "写轮询地址/exception", "write_poll_address", "exception", "res",
        {"pt.response_code": "3", "pt.rsp.poll_address": "1"},
    ),
    (
        # 命令 7 的体只有一字节：tshark 没有子字段表，只给 pt.payload
        "设突发模式/req", "set_burst_mode", "normal", "req", {"pt.command": "7", "pt.payload": "04"},
    ),
    (
        "读变送器校准/boundary", "read_transducer_calibration", "boundary", "res",
        {
            "pt.rsp.lower_transducer_limit": "255",
            "pt.rsp.upper_transducer_limit": "255",
            "pt.rsp.minimum_span": "255",
            "pt.rsp.transducer_limit_min_span_units": "0xff",
            "pt.rsp.transducer_serial_number": "000014",
        },
    ),
    (
        # 发布帧：设备单向广播，BACK 帧 + 轮询地址，体却按响应解
        "发布/req", "burst_publish", "normal", "req",
        {
            "message_type": "2",
            "pt.command": "3",
            "pt.length": "26",
            "pt.delimiter": "0x01",
            "pt.delimiter.frame_type": "1",
            "pt.short_addr": "1",
            "pt.response_code": "0",
            "pt.rsp.pv": "50",
        },
    ),
    (
        # 命令 48 的设备状态：标准化状态四个字节的位解扰成四个名字
        "读设备状态/exception", "read_device_status", "exception", "res",
        {
            "pt.command": "48",
            "pt.response_code": "1",
            "pt.rsp.device_sp_status": "100407000000",
            "pt.rsp.ext_device_status": "0x02",
            "pt.rsp.standardized_status_0": "0x00",
            "pt.rsp.analog_channel_saturated": "0",
            "pt.rsp.device_op_mode": "0",
        },
    ),
    (
        "错误报文/req", "session_initiate_error", "normal", "req",
        {"message_type": "3", "message_id": "0", "error.error_code": "1"},
    ),
    (
        "错误报文/exception", "session_initiate_error", "exception", "req",
        {"message_type": "15", "error.error_code": "1"},
    ),
    (
        "透传错误/req", "pass_through_error", "normal", "req",
        {"message_type": "3", "message_id": "3", "error.error_code": "1"},
    ),
    (
        "关会话/exception", "session_close", "exception", "res",
        {"message_type": "3", "error.error_code": "2"},
    ),
    (
        "保活/exception", "keep_alive", "exception", "res",
        {"message_type": "3", "error.error_code": "0"},
    ),
]


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_the_dissected_command_payloads_read_as_pinned_values(tmp_path, adapter):
    """逐命令的 `pt.rsp.*` 读数全表：tshark 念什么，本仓就该产出什么。

    这一张表是 hartip 实现的验收单：命令号、字数、每个解扰后的子字段名与
    取值都来自 tshark 4.4 的实测输出。字段名写错时 `_tshark_fields` 会直接
    非零退出（tshark 对不认识的 `-e` 报错），不会默默比空串。
    """
    tshark = shutil.which("tshark")
    cases, payloads = [], []
    for label, short, variant, side, expected in VALUE_EXPECTATIONS:
        op = Operation(op=f"hartip.{short}", variant=Variant(variant))
        frame = adapter.build(op, CTX_UDP) if side == "req" else adapter.build_response(op, CTX_UDP)
        cases.append((label, expected))
        payloads.append(frame.payload)
    pcap = tmp_path / "hartip_values.pcap"
    _write_pcap(pcap, payloads, "udp")

    fields = ["frame.number"] + sorted({f"hart_ip.{name}" for _, expected in cases for name in expected})
    rows = _tshark_fields(tshark, pcap, fields)
    assert len(rows) == len(cases)
    for (label, expected), row in zip(cases, rows, strict=True):
        values = dict(zip(fields, row, strict=True))
        for name, want in expected.items():
            assert values[f"hart_ip.{name}"] == want, (label, name, values[f"hart_ip.{name}"])
    # 这一批全是合法形态（异常变体也不例外）：除了空体的 Note，零告警
    for _, message, severity, _ in _expert_rows(tshark, pcap):
        assert (message, severity) == (NO_DATA, SEVERITY_NOTE), message


#: 文本字段的两条口径：本仓写的原字节 → tshark 念的串
SCRAMBLED_FIELDS = (
    # (操作, 变体, 侧, 字段, 本仓原字节里的文本, tshark 念出的串)
    ("read_message", "normal", "res", "pt.rsp.message", "ICS GENERATOR TEST      ", 'RTMSHD]ES$URPUQOT"ATQUMTHB@ HB@ '),
    ("read_dynamic_device_variables", "normal", "res", "pt.rsp.tag", "wihartgw", "]6%(XWI4"),
    ("read_dynamic_device_variables", "normal", "res", "pt.rsp.descriptor", "GENERATOR ", "Y7]GQT9ET$ETS5H "),
)

#: 不走扰码的那几种文本：念出的就是原文，或者原文的十六进制
UNSCRAMBLED_FIELDS = (
    ("read_long_device_tag", "normal", "res", "pt.rsp.tag", "wihartgw", "wihartgw"),
    ("read_final_assembly_number", "normal", "res", "pt.rsp.final_assembly_number", "001", "303031"),
    ("write_final_assembly_number", "normal", "req", "pt.rsp.final_assembly_number", "001", "303031"),
)


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_the_text_fields_split_into_two_descrambling_conventions(tmp_path, adapter):
    """⚠️ 同一个 `pt.rsp.tag` 字段名在命令 13 与命令 20 下走两条路。

    HART 的 6-bit 扰码（0x20 起步）只被 tshark 用在命令 12 的 message 与命令
    13 的 tag / descriptor 上：本仓按线上形态写普通 ASCII 字节，它无条件多做
    一次解扰，念出来的是**另一个人读串**，两边必然不相等。命令 20 的长位号
    与命令 16 / 19 的总成号那一种它不碰扰码，念原文（后者还念成十六进制）。
    这不是谁对谁错 —— 线上形态只有一种，显示层选了不同的路子，故本仓的字节
    必须按线上形态来，读回时由 :mod:`inspect` 自己交代解扰与否。
    """
    tshark = shutil.which("tshark")
    picked = [*SCRAMBLED_FIELDS, *UNSCRAMBLED_FIELDS]
    payloads = []
    for short, variant, side, _field, _plain, _shown in picked:
        op = Operation(op=f"hartip.{short}", variant=Variant(variant))
        frame = adapter.build(op, CTX_UDP) if side == "req" else adapter.build_response(op, CTX_UDP)
        payloads.append(frame.payload)
    pcap = tmp_path / "hartip_text.pcap"
    _write_pcap(pcap, payloads, "udp")

    fields = ["frame.number"] + sorted({f"hart_ip.{row[3]}" for row in picked})
    rows = _tshark_fields(tshark, pcap, fields)
    for index, (short, variant, side, field, plain, shown) in enumerate(picked):
        value = dict(zip(fields, rows[index], strict=True))[f"hart_ip.{field}"]
        assert value == shown, (short, field, value)
        # 本仓的字节永远按线上形态落在帧里，扰码与否都不改变这一点
        assert plain.encode("latin-1") in payloads[index], (short, field)
    # 扰码组：念出的串与线上文本不一致（tshark 多解了一次扰）；
    # 未扰码组：念原文，或念原文的十六进制
    for short, _variant, _side, field, plain, shown in SCRAMBLED_FIELDS:
        assert shown != plain, (short, field)
    for short, _variant, _side, field, plain, shown in UNSCRAMBLED_FIELDS:
        assert shown in (plain, plain.encode("latin-1").hex()), (short, field)


#: 旋钮帧的 delimiter 位字段（前 4 行依次是：基线 / 5 个前导 / 2 个扩展 / 轮询地址 / 三旋钮叠加）
DELIMITER_CASES = (
    ("read_primary_variable", {}, "0x82", "2", "0", "0", "1", "", ""),
    ("read_primary_variable", {"preambles": 5}, "0x82", "2", "0", "0", "1", "ffffffffff", ""),
    ("read_classifications", {"expansion_count": 2}, "0xc2", "2", "0", "2", "1", "", "0000"),
    ("read_classifications", {"address_type": 0}, "0x02", "2", "0", "0", "0", "", ""),
    ("read_device_type", {"preambles": 3, "expansion_count": 1, "address_type": 0}, "0x22", "2", "0", "1", "0", "ffffff", "00"),
)


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_the_delimiter_bit_split_follows_the_knobs(tmp_path, adapter):
    """分隔符那一个字节被 tshark 拆成四个子字段，位序与本仓一致。

    bits2-0 帧类型、bit3 物理层、bits6-5 扩展字节数、bit7 地址类型 ——
    扩展位这一处是实测钉下来的（0xc2 被念成 `number_of_expansion_bytes = 2`，
    0x22 念成 1）。轮询地址那一种给 `pt.short_addr`，唯一地址给
    `pt.long_address`，两者互斥；前导与扩展字节各自也有自己的字段。
    """
    tshark = shutil.which("tshark")
    payloads = []
    for short, params, *_rest in DELIMITER_CASES:
        op = Operation(op=f"hartip.{short}", params=dict(params), variant=Variant("normal"))
        payloads.append(adapter.build(op, CTX_UDP).payload)
    pcap = tmp_path / "hartip_delimiter.pcap"
    _write_pcap(pcap, payloads, "udp")
    fields = [
        "frame.number",
        "hart_ip.pt.delimiter",
        "hart_ip.pt.delimiter.frame_type",
        "hart_ip.pt.delimiter.physical_layer_type",
        "hart_ip.pt.delimiter.number_of_expansion_bytes",
        "hart_ip.pt.delimiter.address_type",
        "hart_ip.pt.preambles",
        "hart_ip.pt.expansion_bytes",
        "hart_ip.pt.short_addr",
        "hart_ip.pt.long_address",
    ]
    rows = _tshark_fields(tshark, pcap, fields)
    for (_, params, delimiter, frame_type, physical, expansion, address_type, pre, exp), row in zip(
        DELIMITER_CASES, rows, strict=True
    ):
        number, got_delim, got_ft, got_pl, got_exp_n, got_at, got_pre, got_exp, short_addr, long_addr = row
        assert (got_delim, got_ft, got_pl, got_exp_n, got_at) == (
            delimiter,
            frame_type,
            physical,
            expansion,
            address_type,
        ), (params, row)
        assert got_pre == pre and got_exp == exp, (params, row)
        if address_type == "1":
            assert long_addr == "264e0000d2" and short_addr == "", (params, row)
        else:
            assert short_addr == "7" and long_addr == "", (params, row)
    # 带前导 / 扩展字节 / 轮询地址的帧 tshark 全部照解，零告警
    assert _expert_rows(tshark, pcap) == []


# ---- 与 dissector 的口径差 ----


def _patch_segment(frame: bytearray, offset: int, replacement: bytes) -> bytearray:
    """改透明段中间的字节，同时把末尾的 XOR 校验和补回自洽。

    校验和 = XOR(前导 … 最后一个数据字节)，所以任意区间的改动都能用「旧字节
    异或 ^ 新字节异或」直接平移到校验和上。下面三类 fault 由此各只留一个变量，
    不会跟坏校验和纠缠在一起。
    """
    old = bytes(frame[offset : offset + len(replacement)])
    frame[offset : offset + len(replacement)] = replacement
    frame[-1] ^= reduce(lambda acc, byte: acc ^ byte, old, 0) ^ reduce(
        lambda acc, byte: acc ^ byte, replacement, 0
    )
    return frame


#: 命令 1 的正常应答（24 字节，唯一地址 264e0000d2，校验和 0x33）
SEGMENT_FAULT_BASE = "010103001234001886264e0000d201070000034248000033"

#: 语料里唯一一条坏校验和（与 :mod:`test_hartip_inspect` 同源）
REAL_BAD_CHECKSUM = "01010300002f0010ff060501020040cc"

#: 语料里带着体的关会话 / 保活 —— tshark 那 3 条 Warning 就是这三帧
REAL_UNEXPECTED_BODIES = {"010102000003000a0001", "010202000004000942", "010101000037000900"}

#: 本仓拒收的每一帧按原因类目前缀计数（实测：1 + 13）
CORPUS_REJECTIONS = {
    "hart/hart_ip.pcap": {"HART-IP 头过短": 1},
    "wireshark-tests/hartip_coverage.pcap": {
        "透明段不完整": 4,
        "透明段只有前导": 1,
        "word_count 撒谎": 4,
        "Pass Through 的体为空": 1,
        "msg_length 撒谎": 3,
    },
}

#: ValueError 文案的六个类目（每条只能命中一个）
REJECTION_CATEGORIES = tuple(
    reason for reasons in CORPUS_REJECTIONS.values() for reason in reasons
)


def _rejection_category(reason: str) -> str:
    """把 :func:`parse_frame` 的 ValueError 文案归到类目上。"""
    hits = [category for category in set(REJECTION_CATEGORIES) if reason.startswith(category)]
    assert len(hits) == 1, reason
    return hits[0]


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_the_three_segment_faults_are_invisible_to_the_dissector(tmp_path, adapter):
    """⚠️ 坏校验和、未知命令号 238、全 0xFF 设备地址：tshark 全部照解、零告警。

    这不是 dissector 的 bug，是它的能力边界：HART 命令号到名字的表不在它的
    安装里，XOR 校验和它根本不算，地址字段只当作一个整数念。三类 fault 只有
    本仓的解析器判得出来（``checksum_ok`` / catalog / 地址位域），所以「合法帧
    零 expert」不能反过来当质量证书 —— 反之这一组断言钉的是：本仓一旦收紧，
    tshark 那边不会跟着响。
    """
    tshark = shutil.which("tshark")
    base = adapter.build_response(
        Operation(op="hartip.read_primary_variable", variant=Variant("normal")), CTX_UDP
    ).payload
    assert base.hex() == SEGMENT_FAULT_BASE, base.hex()
    info = framing.parse_frame(base)
    assert info["checksum_ok"] is True
    cases = {
        # (标签, 帧, tshark 应念的 pt.command, tshark 应念的 long_address, 本仓 checksum_ok)
        "baseline": (base, "1", "264e0000d2", True),
        "bad_checksum": (
            bytes(bytearray(base[:-1]) + bytes([base[-1] ^ 0xFF])),
            "1",
            "264e0000d2",
            False,
        ),
        "unknown_command": (
            bytes(_patch_segment(bytearray(base), int(str(info["command_offset"])), bytes([238]))),
            "238",
            "264e0000d2",
            True,
        ),
        "bad_address": (
            bytes(_patch_segment(bytearray(base), int(str(info["address_offset"])), b"\xff" * 5)),
            "1",
            "ffffffffff",
            True,
        ),
    }
    pcap = tmp_path / "hartip_segment_faults.pcap"
    _write_pcap(pcap, [payload for payload, *_rest in cases.values()], "udp")
    fields = [
        "frame.number",
        "_ws.col.Protocol",
        "hart_ip.pt.command",
        "hart_ip.pt.length",
        "hart_ip.pt.long_address",
        "hart_ip.pt.checksum",
    ]
    rows = _tshark_fields(tshark, pcap, fields)
    for (label, (payload, command, address, checksum_ok)), row in zip(cases.items(), rows, strict=True):
        parsed = framing.parse_frame(payload)
        assert parsed["checksum_ok"] is checksum_ok, label
        assert (row[1], row[2], row[4]) == ("HART_IP", command, address), (label, row)
    # 本仓对同一批字段的判读：命令号原样报 238，地址原样报 5 个 0xFF
    assert framing.parse_frame(cases["unknown_command"][0])["command"] == 238
    assert framing.parse_frame(cases["bad_address"][0])["address"] == 0xFFFFFFFFFF
    # tshark 那边：四帧一条 expert 都不报，连 Note 都没有
    assert _expert_rows(tshark, pcap) == []


#: 带透明段的正常应答（24 字节）与把 msg_length 改成 34 的同帧
LYING_LENGTH_BASE = 24
LYING_LENGTH_DECLARED = 34


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_a_lying_length_is_reported_on_udp_but_blinds_the_dissector_on_tcp(tmp_path, adapter):
    """⚠️ 同一帧长度撒谎，两种载体上 tshark 的表现完全相反。

    UDP 上一包就是一帧，dissector 拿着不够的字节继续解：字段照念（``msg_length``
    念成声明值 34，数据尾巴念到字节用尽后 ``pt.checksum`` 直接空着），并补一条
    Error 级 ``Malformed Packet (Exception occurred)``。

    TCP 上走的是 ``tcp_dissect_pdus``：按声明值等数据，等不到就把这一帧**整帧
    不解** —— 协议列停在 TCP、一个 ``hart_ip.*`` 字段都没有，而且**零 expert**。
    所以 TCP 数据集上「没有告警」完全不能当判据，必须落在「有没有 ``hart_ip``
    字段」上 —— 下面两条断言各自钉一边。
    """
    tshark = shutil.which("tshark")
    legit = adapter.build_response(
        Operation(op="hartip.read_primary_variable", variant=Variant("normal")), CTX_UDP
    ).payload
    liar = bytearray(legit)
    liar[framing.LENGTH_OFFSET : framing.LENGTH_OFFSET + 2] = LYING_LENGTH_DECLARED.to_bytes(2, "big")
    liar = bytes(liar)
    assert len(legit) == LYING_LENGTH_BASE
    with pytest.raises(ValueError, match=f"声明 {LYING_LENGTH_DECLARED} 字节，实际只有 {LYING_LENGTH_BASE} 字节"):
        framing.parse_frame(liar)

    fields = [
        "frame.number",
        "_ws.col.Protocol",
        "hart_ip.msg_length",
        "hart_ip.pt.command",
        "hart_ip.pt.length",
        "hart_ip.pt.checksum",
    ]
    udp_pcap = tmp_path / "hartip_liar_udp.pcap"
    _write_pcap(udp_pcap, [legit, liar], "udp")
    udp_rows = _tshark_fields(tshark, udp_pcap, fields)
    assert udp_rows[0][1] == "HART_IP" and udp_rows[0][5] == "0x33", udp_rows[0]
    # 撒谎帧：字段照解，但数据只剩 17 字节，尾部凑不出一个完整的段
    _, liar_protocol, liar_length, liar_command, liar_words, liar_checksum = udp_rows[1]
    assert (liar_protocol, liar_length, liar_command, liar_words) == ("HART_IP", "34", "1", "7")
    assert liar_checksum == "", udp_rows[1]
    udp_experts = _expert_rows(tshark, udp_pcap)
    assert [row[1:] for row in udp_experts] == [["Malformed Packet (Exception occurred)", SEVERITY_ERROR, ""]], (
        udp_experts
    )

    tcp_pcap = tmp_path / "hartip_liar_tcp.pcap"
    _write_pcap(tcp_pcap, [legit, liar], "tcp")
    tcp_rows = _tshark_fields(tshark, tcp_pcap, fields)
    # 合法那一帧照旧全解
    assert tcp_rows[0][1] == "HART_IP" and tcp_rows[0][2] == "24", tcp_rows[0]
    # 撒谎那一帧：一个 hart_ip 字段都没有
    assert tcp_rows[1][1] == "TCP", tcp_rows[1]
    assert tcp_rows[1][2:] == ["", "", "", ""], tcp_rows[1]
    # 而且没有任何 Malformed 告警 —— TCP 上这类最坏的 fault 是静默的
    assert [row[1] for row in _expert_rows(tshark, tcp_pcap) if row[1].startswith("Malformed")] == []


# ---- 真语料 ----


def _corpus_by_file(corpus: list[tuple[Path, bytes]]) -> dict[str, list[bytes]]:
    """按来源文件分组，键是相对 ``datasets/pcap-samples`` 的路径。"""
    grouped: dict[str, list[bytes]] = {}
    for path, blob in corpus:
        grouped.setdefault(path.relative_to(DATASETS).as_posix(), []).append(blob)
    return grouped


def test_the_corpus_rejections_are_classified_as_pinned(corpus):
    """语料在本仓手里的拆分：收到多少、拒收多少、拒收的原因分哪几类。

    总数 190 = 26 + 164，与 :mod:`test_hartip_inspect` 里的口径完全一致（那里
    的 190 / 176 / 14 就是这里两个文件的和）。拒收的 14 帧全部来自 Wireshark
    自带的 dissector 覆盖样本 —— 那是一份故意把长度、字数、段完整性往坏了写
    的测试集，本仓拒收它止于证明收紧的那一侧有人在踩。
    """
    grouped = _corpus_by_file(corpus)
    assert sorted(grouped) == sorted(CORPUS_COUNTS), sorted(grouped)
    total = accepted = rejected = 0
    for rel, payloads in grouped.items():
        blobs, reasons = [], Counter()
        for blob in payloads:
            try:
                framing.parse_frame(blob)
            except ValueError as exc:
                reasons[_rejection_category(str(exc))] += 1
            else:
                blobs.append(blob)
        assert (len(payloads), len(blobs), len(payloads) - len(blobs)) == CORPUS_COUNTS[rel], rel
        assert dict(reasons) == CORPUS_REJECTIONS[rel], rel
        total += len(payloads)
        accepted += len(blobs)
        rejected += len(payloads) - len(blobs)
    assert (total, accepted, rejected) == (190, 176, 14)


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_the_structural_rejections_are_silent_for_the_dissector(tmp_path, corpus):
    """⚠️ 本仓拒收的 14 帧里，10 帧 tshark 零告警照解，3 帧长度撒谎的才有动静。

    两边收紧的位置不同：本仓要求结构自洽（分隔符之后凑不够固定字节、
    ``word_count`` 吹的个数比实际多、Pass Through 根本没有体）就拒收；
    tshark 把有多少念多少，不多不少一句不说。真语料把这条口径差现拉现测：

      · 结构类的 10 帧：协议列仍是 HART-IP、expert 全空；
      · 长度撒谎的 3 帧（封到 UDP 上）：2 帧报 Error 级 Malformed，
        1 帧声明值（22136）大到 dissector 直接不认 —— 协议列停在 UDP。
    """
    tshark = shutil.which("tshark")
    payloads = _corpus_by_file(corpus)["wireshark-tests/hartip_coverage.pcap"]
    pcap = tmp_path / "hartip_coverage_udp.pcap"
    _write_pcap(pcap, payloads, "udp")
    rows = _tshark_fields(
        tshark, pcap, ["frame.number", "_ws.col.Protocol", "hart_ip.msg_length", "hart_ip.pt.command"]
    )
    expert_by_frame = {row[0]: (row[1], row[2]) for row in _expert_rows(tshark, pcap)}

    silent: list[str] = []
    malformed: list[tuple[str, str]] = []
    blind: list[str] = []
    for payload, row in zip(payloads, rows, strict=True):
        try:
            framing.parse_frame(payload)
        except ValueError as exc:
            reason = str(exc)
        else:
            continue
        number = row[0]
        message, _severity = expert_by_frame.get(number, ("", ""))
        if reason.startswith("msg_length 撒谎"):
            if row[1] == "HART_IP":
                assert message == "Malformed Packet (Exception occurred)", (number, row, message)
                malformed.append((number, reason))
            else:
                assert message == "", (number, row, message)
                blind.append(number)
        else:
            assert row[1] == "HART_IP" and not message, (number, row, message)
            silent.append(_rejection_category(reason))
    assert Counter(silent) == {
        "透明段不完整": 4,
        "透明段只有前导": 1,
        "word_count 撒谎": 4,
        "Pass Through 的体为空": 1,
    }, silent
    assert len(malformed) == 2 and len(blind) == 1, (malformed, blind)


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
@pytest.mark.parametrize(
    "rel,note_frames,unexpected,bad_checksum",
    [
        ("hart/hart_ip.pcap", 4, frozenset(), frozenset()),
        ("wireshark-tests/hartip_coverage.pcap", 5, frozenset(REAL_UNEXPECTED_BODIES), {REAL_BAD_CHECKSUM}),
    ],
    ids=["session", "coverage"],
)
def test_the_corpus_flags_and_the_dissector_point_at_the_same_frames(
    tmp_path, corpus, rel, note_frames, unexpected, bad_checksum
):
    """本仓的三个标志位逐个对到 tshark 的 expert 上，差在哪里全部指名。

    同一批包封成 UDP（一包一帧）后逐帧比：

      · ``unexpected_body`` ↔ Warning 级 ``Unexpected message body``：两边同一批
        （会话样本里一个都没有，覆盖样本里就是那 3 帧）；
      · 空体（``msg_length == 8``）↔ Note 级 ``No data``：会话样本 4 帧完全同一批；
        覆盖样本里有两处差 —— 本仓多算的一帧是历史编码 15 的关会话（tshark
        在那个分支里不补这条 Note），tshark 多算的一帧把两帧拼在一个包里（它
        顺着尾巴解完了第二帧，本仓只读第一帧、多余的 8 字节记在 ``trailing``）；
      · ``checksum_ok is False``：会话样本 0 帧，覆盖样本恰好是那条留名的坏校验
        和，tshark 对它零告警（它不算 XOR）。
    """
    tshark = shutil.which("tshark")
    payloads = _corpus_by_file(corpus)[rel]
    pcap = tmp_path / f"corpus_{Path(rel).name}"
    _write_pcap(pcap, payloads, "udp")

    ours_unexpected: set[str] = set()
    ours_empty: set[int] = set()
    ours_bad_checksum: set[str] = set()
    for index, payload in enumerate(payloads, start=1):
        try:
            info = framing.parse_frame(payload)
        except ValueError:
            continue
        if info["unexpected_body"]:
            ours_unexpected.add(payload.hex())
        if info["checksum_ok"] is False:
            ours_bad_checksum.add(payload.hex())
        if info["msg_length"] == framing.HEADER_LEN:
            ours_empty.add(index)
    assert ours_unexpected == unexpected, rel
    assert ours_bad_checksum == bad_checksum, rel
    assert len(ours_empty) == note_frames, rel

    rows = _expert_rows(tshark, pcap)
    theirs_unexpected = {
        payloads[int(row[0]) - 1].hex() for row in rows if row[1] == "Unexpected message body"
    }
    theirs_notes = {int(row[0]) for row in rows if row[1] == NO_DATA}
    # 解扰与否、校验和与否都不影响「同一批帧」这条对应关系
    assert theirs_unexpected == unexpected, rel
    if rel.endswith("hart_ip.pcap"):
        assert ours_empty == theirs_notes, (ours_empty, theirs_notes)
    else:
        assert ours_empty ^ theirs_notes == {14, 164}, (ours_empty, theirs_notes)
        # 14：历史编码 15 的空体关会话；164：拼接包里的第二个 PDU
        legacy = framing.parse_frame(payloads[13])
        assert (legacy["message_type"], legacy["msg_length"]) == (framing.TYPE_ERROR_LEGACY, 8)
        glued = framing.parse_frame(payloads[163])
        assert glued["trailing"] == 8 and glued["msg_length"] == 46, glued


# ---- 数据集 ----


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
@pytest.mark.parametrize(
    "path,tier,kinds,hartip_rows",
    [
        (UDP_SCENARIO, "legit", {"legit": 31, "abnormal": 12}, 60),
        (UDP_SCENARIO, "abnormal", {"legit": 31, "abnormal": 12}, 24),
        (TCP_SCENARIO, "legit", {"legit": 11, "abnormal": 5}, 18),
        (TCP_SCENARIO, "abnormal", {"legit": 11, "abnormal": 5}, 8),
    ],
    ids=["udp-legit", "udp-abnormal", "tcp-legit", "tcp-abnormal"],
)
def test_the_dataset_pcaps_survive_the_dissector(tmp_path, catalog, path, tier, kinds, hartip_rows):
    """整份数据集交给 tshark：带载荷的帧 100% 被认成 HART_IP，告警只剩两种。

    四条判据：

      · **帧数恒等式** —— manifest 里这一层的
        ``sum(1 + (带不带 resp_len))`` 必须等于 pcap 里的 HART_IP 行数。这条
        不依赖本仓任何代码，纯粹由工具在线上重数一遍；
      · **每一帧都被解出** —— 判据落在「协议列是不是 HART_IP」而不是
        「有没有 expert」上：TCP 上撒谎长度的帧是零告警的（见上面的对拍）；
      · **TCP 上 ``msg_length == tcp.len``** —— 一包一帧，声明值就是实际段长；
      · **expert 只容两种** —— 空体保活 / 关会话的 Note 级 ``No data``（只落在
        ``msg_length == 8`` 那几帧），以及 TCP 握手 / 挥手的 Chat 级条目（那些
        帧本身没有 HART-IP 载荷）。除此之外零 Malformed、零 Warning。
    """
    tshark = shutil.which("tshark")
    scenario = load_scenario(path, catalog)
    root = build_dataset(scenario, load_hartip_adapter(), tmp_path / scenario.name, name=scenario.name, mode=MODE_SYNTHETIC)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["protocols"] == ["hartip"]
    assert manifest["counts"] == kinds
    assert all(entry["protocol"] == "hartip" for entry in manifest["artifacts"])
    carrier = scenario.transport["kind"]

    entries = [entry for entry in manifest["artifacts"] if entry["tier"] == tier]
    expected = sum(1 + ("resp_len" in entry) for entry in entries)
    pcap = _session_pcap(root, tier)
    rows = _tshark_fields(
        tshark,
        pcap,
        ["frame.number", "_ws.col.Protocol", "hart_ip.msg_length", "tcp.len", "udp.length"],
    )
    assert expected == hartip_rows == Counter(row[1] for row in rows)["HART_IP"], (expected, len(rows))
    for row in rows:
        number, protocol, msg_length, tcp_len, udp_len = row
        if carrier == "tcp":
            if int(tcp_len or 0) == 0:
                assert protocol == "TCP", row  # 握手 / 挥手，与 HART-IP 无关
                continue
            assert protocol == "HART_IP", f"第 {number} 帧没被解成 HART-IP：{row}"
            assert int(msg_length) == int(tcp_len), row
        else:
            assert protocol == "HART_IP", f"第 {number} 帧没被解成 HART-IP：{row}"
            assert int(msg_length) == int(udp_len) - 8, row
    for number, message, severity, _tcp_len in _expert_rows(tshark, pcap):
        protocol, msg_length = next(
            (row[1], row[2]) for row in rows if row[0] == number
        )
        if protocol != "HART_IP":
            assert carrier == "tcp", (number, message)
            continue
        assert (message, severity) == (NO_DATA, SEVERITY_NOTE), (number, message, severity)
        assert msg_length == str(framing.HEADER_LEN), (number, msg_length)


def test_the_unsolicited_frames_have_no_answer_in_the_manifest(tmp_path, catalog):
    """``expect_response: false`` 真的少一帧：发布与两类错误报文是单向的。

    UDP 场景里只有 ``burst_publish``（两个变体，都在 legit 层），TCP 场景里
    是两个错误操作在 legit（4 条）与 abnormal（2 条）两层各出现一次。帧数
    恒等式跟着就对了：UDP 31 条对应 60 帧，TCP 11 条对应 18 帧。

    ⚠️ manifest 的口径：没有应答时 ``resp_len`` / ``resp_sha256`` /
    ``pcap_resp_index`` 三个键是**整体不出现**，不是出现并等于 null。
    """
    collected = {}
    for scenario_path in (UDP_SCENARIO, TCP_SCENARIO):
        scenario = load_scenario(scenario_path, catalog)
        root = build_dataset(scenario, load_hartip_adapter(), tmp_path / scenario.name, name=scenario.name, mode=MODE_SYNTHETIC)
        entries = json.loads((root / "manifest.json").read_text(encoding="utf-8"))["artifacts"]
        quiet = [entry for entry in entries if entry["op"] in UNSOLICITED_OPERATIONS]
        assert all("resp_len" not in entry and "pcap_resp_index" not in entry for entry in quiet), quiet
        answered = [entry for entry in entries if entry["op"] not in UNSOLICITED_OPERATIONS]
        assert all(entry["pcap_resp_index"] is not None for entry in answered)
        collected[scenario.transport["kind"]] = (
            len(quiet),
            sum(1 + ("resp_len" in entry) for entry in entries),
        )
    assert collected == {"udp": (2, 84), "tcp": (6, 26)}, collected


# ---- CLI ----


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
@pytest.mark.parametrize(
    "scenario_path,mutated,rows,hartip_rows,malformed,length_mismatch",
    [
        (UDP_SCENARIO, 491, 962, 900, 152, None),
        (TCP_SCENARIO, 156, 277, 110, 0, 1),
    ],
    ids=["udp", "tcp"],
)
def test_cli_generates_and_mutates_a_hartip_dataset(
    tmp_path, scenario_path, mutated, rows, hartip_rows, malformed, length_mismatch
):
    """⚠️ CLI 跑通的同一批变异，在两种载体上的 tshark 表现完全不同。

    ``--rules all`` 里四类概念都能产物（与 FINS 不同，HART-IP 的校验和是真的）。
    seed 42 下 UDP 数据集 491 条产物、962 行里 900 行被解成 HART_IP，剩下 62 行
    连协议都认不出来；tshark 一共报 152 行含 Malformed。TCP 数据集 156 条产物、
    277 行里只有 110 行是 HART_IP，**Malformed 一条都没有** —— 因为撒谎的那批帧
    在 ``tcp_dissect_pdus`` 那里直接被吞了，静默地坐在 167 行 TCP 里。判 TCP 质
    量只能数「多少行被解出来了」：110 比 16 条产物×帧数恒等式低一大截。
    """
    runner = CliRunner()
    tshark = shutil.which("tshark")
    out = tmp_path / "ds"
    result = runner.invoke(
        app,
        [
            "generate",
            str(scenario_path),
            "-o",
            str(out),
            "--protocol",
            "hartip",
            "--mode",
            MODE_SYNTHETIC,
        ],
    )
    assert result.exit_code == 0, result.output
    assert (out / "manifest.json").exists()

    fuzz = tmp_path / "fuzz"
    result = runner.invoke(app, ["mutate", str(out), "-o", str(fuzz), "--rules", "all", "--seed", "42"])
    assert result.exit_code == 0, result.output
    manifest = json.loads((fuzz / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["counts"] == {"mutated": mutated}
    assert manifest["protocols"] == ["hartip"]
    assert all(entry["tier"] == "mutated" for entry in manifest["artifacts"])
    assert all(entry["mutation"] for entry in manifest["artifacts"])

    pcap = _session_pcap(fuzz, "mutated")
    table = _tshark_fields(
        tshark,
        pcap,
        ["frame.number", "_ws.col.Protocol", "hart_ip.msg_length", "tcp.len"],
    )
    assert len(table) == rows
    assert Counter(row[1] for row in table)["HART_IP"] == hartip_rows
    experts = _expert_rows(tshark, pcap)
    assert sum("Malformed" in message for _n, message, _s, _l in experts) == malformed
    if length_mismatch is not None:
        bad = [row for row in table if row[1] == "HART_IP" and int(row[2] or 0) != int(row[3] or 0)]
        assert len(bad) == length_mismatch, bad


def test_cli_catalog_reports_the_hartip_counts():
    runner = CliRunner()
    result = runner.invoke(app, ["catalog", "--protocol", "hartip"])
    assert result.exit_code == 0, result.output
    assert "23" in result.stdout
    assert "124" in result.stdout


# ---- 覆盖度 ----


def test_the_hartip_coverage_meets_the_ci_threshold():
    """覆盖条目数不得低于 CI 门槛（registry 里给 HART-IP 定的 110）。

    ``coverage_count()`` 数的是「操作 × 变体 × 载体」：23 个操作一共 62 个变体
    组合（16 个三变体 + 7 个两变体），每一个都能走 UDP 与 TCP 两种载体，
    于是 62 × 2 = 124。
    """
    info = get_protocol("hartip")
    catalog = get_catalog("hartip")
    assert info.coverage_threshold == 110
    assert catalog.count() == 23
    assert catalog.coverage_count() == 124
    assert catalog.coverage_count() >= info.coverage_threshold


