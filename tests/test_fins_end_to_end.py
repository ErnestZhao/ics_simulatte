"""Omron FINS 端到端：变异白名单、数据集、CLI 与 tshark 交叉校验。

FINS 的收口与其他协议同构（白名单 → 生成 → 变异 → 自洽 → tshark 对拍 → CLI →
覆盖度），但它的**结构判据长得跟别人不一样**，交叉校验的口径要跟着变：

| 校验 | 依据 | 落在哪个测试 |
|---|---|---|
| 帧自洽（包装层长度、方向位、结束码） | 自己的 `framing.parse_frame` | 本文件的 CI 断言 |
| 概念落点随载体漂移 | `FinsWhitelist.locate` 按帧解析 | 本文件 |
| 线上语义（服务码、区域码、机种串、包装层节点号） | tshark 4.4 的 `omron.*` dissector | 本文件的 tshark 断言 |

两处 FINS 特有的坑（外加一处与 dissector 的口径差），本文件的后半段逐个钉住：

· **FINS/UDP 的裸消息里没有任何长度字段** —— 12 字节头 + 命令数据，边界全靠
  UDP 报文。所以 `length` 这个概念在 UDP 上**根本不存在**（`mutation.yaml` 里
  声明的 offset 6 被 `"FINS"` 守卫挡住），能改坏结构的只有「让消息长度落出
  该服务的合法长度表」这一类（`truncate` / `extend_garbage`）。
· **包装层的 length 撒谎时 tshark 一个字段都不解** —— 它按包装层长度取 PDU，
  取不满就等着重组、多出来的部分又对不上内容，于是**既不报 expert 也不出
  字段**。这意味着「合法帧零 expert」这条判据在 TCP 上会**漏掉**最要紧的那
  类 fault：必须另外比「有多少帧被解出来了」。
· **包装层命令 6 的尾巴是两边唯一解不一样的地方** —— tshark 给命令 0 / 1 解出
  节点号，给 6 什么都不解；本仓按 Omron 手册把断链确认建成「原样回显 client /
  server」。帧是合法的（零 expert），只是那 8 字节在 Wireshark 树上没有名字。

⚠️ 封 pcap 时源端口一律用 4 万以上。1-1024 是知名端口段，tshark 的 dissector
表会按**源端口**优先选中 chargen / qotd / X11 之类，帧看着就「没被解出来」——
这个坑在写本文件时踩到过一次（源端口 6000 段的帧全被当成 X11）。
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
from icsgen.protocols.fins import framing
from icsgen.protocols.fins.adapter import load_fins_adapter
from icsgen.protocols.fins.mutation import FinsWhitelist, load_fins_whitelist
from icsgen.protocols.registry import get_catalog, get_protocol, get_whitelist
from icsgen.spec.loader import load_scenario
from icsgen.spec.model import Operation, Variant

ROOT = Path(__file__).resolve().parents[1]
UDP_SCENARIO = ROOT / "scenarios" / "fins_udp_demo.yaml"
TCP_SCENARIO = ROOT / "scenarios" / "fins_tcp_demo.yaml"

#: FINS 的标准端口，两种载体同一个号
FINS_PORT = 9600

#: 内核的四个字段类规则与四个概念
KERNEL_CONCEPT_RULES = [
    "func_code_corrupt",
    "length_field_corrupt",
    "address_corrupt",
    "crc_corrupt",
]
CONCEPTS = ("length", "code", "address", "crc")

#: 只有 TCP 才有的三个纯包装层操作（没有消息层）
CONTROL_OPS = frozenset({"fins.tcp_connect", "fins.tcp_release", "fins.tcp_error_notify"})

#: 建链 / 断链的 TCP 握手报文在 tshark 里是 Chat 级 expert，与 FINS 无关
TCP_HANDSHAKE = ("Connection establish", "Connection finish")

#: tshark 只给命令 0 与 1 解出包装层尾巴（client / client + server）。
#: 命令 6（断链确认）在我们的建模里也带这两个域，tshark 却停在 Error Code 就不
#: 动了 —— 这处口径差在下面的逐字段对拍里明面上钉住，不抹平。
TCP_TAIL_COMMANDS = frozenset({0x00000000, 0x00000001})

#: 会话上下文。事务号的低字节就是 SID，故刻意取 0x1234 → 0x34
TX = 0x1234
UDP_CTX = BuildContext(transaction_id=TX, transport="udp")
TCP_CTX = BuildContext(transaction_id=TX, transport="tcp")


@pytest.fixture(scope="module")
def adapter():
    return load_fins_adapter()


@pytest.fixture(scope="module")
def catalog():
    return get_catalog("fins")


@pytest.fixture(scope="module")
def whitelist():
    return load_fins_whitelist()


# ---- 内部工具 ----


def _frames(adapter, catalog, ctx, variants: tuple[str, ...], carrier: str):
    """op × 变体 → [(标签, 载荷, parse_frame 结果)]，请求在前应答在后。

    UDP 载体上跳过纯包装层操作：那种组合本仓只在「忽略载体的控制帧」测试里
    造过，真机上不存在，tshark 也不认（见 `test_a_wrapper_frame_on_udp_is_invisible`）。
    """
    collected = []
    for entry in catalog.operations.values():
        control = entry.name in CONTROL_OPS
        if control and carrier == "udp":
            continue
        for variant in entry.variants:
            if variant not in variants:
                continue
            op = Operation(op=entry.name, variant=Variant(variant))
            request = adapter.build(op, ctx).payload
            collected.append((f"{carrier}/{entry.name}/{variant}/req", request, framing.parse_frame(request)))
            response = adapter.build_response(op, ctx)
            assert response is not None, entry.name
            collected.append(
                (
                    f"{carrier}/{entry.name}/{variant}/res",
                    response.payload,
                    framing.parse_frame(response.payload),
                )
            )
    return collected


def _write_pcap(path: Path, frames: list[tuple[str, bytes]], carrier: str) -> None:
    """裸帧封成 IP/UDP 或 IP/TCP。每帧一条自己的会话，避免重组串台。"""
    packets = []
    for index, (_, payload) in enumerate(frames):
        if carrier == "udp":
            packets.append(IP(src="10.0.0.5", dst="10.0.0.9") / UDP(sport=40000 + index, dport=FINS_PORT) / payload)
        else:
            packets.append(
                IP(src="10.0.0.5", dst="10.0.0.9")
                / TCP(sport=41000 + index, dport=FINS_PORT, seq=1, ack=1, flags="PA")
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
    return [
        row
        for row in _tshark_fields(
            tshark, pcap, ["frame.number", "tcp.len", "_ws.expert.message"], "_ws.expert"
        )
        if len(row) > 2 and row[2].strip()
    ]


def _session_pcap(root: Path, tier: str) -> Path:
    """数据集里某一层的 pcap。传输子目录名是 `fins_udp` / `fins_tcp`（协议名 + 载体），
    不是裸的 `udp` / `tcp` —— 多协议混跑时靠它区分，故这里按后缀匹配。
    """
    hits = sorted(p for p in root.rglob("session.pcap") if p.parts[-3] == tier)
    assert len(hits) == 1, (tier, [str(p) for p in hits])
    return hits[0]


#: 逐字段对拍用的字段表（顺序即列顺序）
LEGIT_FIELDS = [
    "frame.number", "_ws.col.Protocol", "omron.icf", "omron.icf.dtb", "omron.gct",
    "omron.dna", "omron.da1", "omron.da2", "omron.sna", "omron.sa1", "omron.sa2",
    "omron.sid", "omron.command", "omron.response.code", "omron.command.data",
    "omron.tcp.command", "omron.tcp.length", "omron.tcp.error_code",
    "omron.tcp.client_node_address", "omron.tcp.server_node_address",
]


# ---- 变异白名单 ----


def test_the_fins_whitelist_is_registered():
    """注册表挂的是协议自带的 `FinsWhitelist`，不是内核那个只会查偏移的。

    `code` / `address` 的落点随载体漂移 16 字节（包装层的大小），固定偏移的
    YAML 语法装不下；子类只多一个 `locate` 覆写，内核零改动。
    """
    registered = get_whitelist("fins")
    assert isinstance(registered, FinsWhitelist)
    assert registered.protocol == "fins"
    assert registered.anchors == {"frame": 0}
    # YAML 里只有两条声明：length 有落点，crc 显式写 null（不是漏配）
    assert sorted(registered.fields) == ["crc", "length"]
    assert registered.fields["crc"] is None
    assert registered.min_value("length") == 1


def test_the_length_concept_is_the_wrapper_and_nothing_else(whitelist, adapter, catalog):
    """`length` 只存在于包装层：UDP 裸消息返回 None，TCP 上恒在 6-7（大端）。

    ⚠️ 裸消息里没有长度字段可改（模块 docstring 第一条），把 offset 6 当成
    「命令数据第 4 字节」来改只会造出一帧语义不明的垃圾。守卫
    （第 0-3 字节必须是 `"FINS"`）就是挡这个的：同一条声明在两种载体上
    自动只命中包装层那一种。
    """
    for entry in catalog.operations.values():
        bare = adapter.build(Operation(op=entry.name), UDP_CTX).payload
        if entry.name not in CONTROL_OPS:
            assert whitelist.locate("length", bare) is None, entry.name
        wrapped = adapter.build(Operation(op=entry.name), TCP_CTX).payload
        assert whitelist.locate("length", wrapped) == (6, 2, "big"), entry.name
        # 定位到的两字节是长度字段低位，值必须真的等于「整帧 − 8」
        assert int.from_bytes(wrapped[6:8], "big") == (len(wrapped) - framing.TCP_BASE_LEN) & 0xFFFF
    # 纯包装层的帧也走同一条声明：它的 magic 在第 0 字节，守卫过得去
    control = adapter.build(Operation(op="fins.tcp_connect"), UDP_CTX).payload
    assert whitelist.locate("length", control) == (6, 2, "big")


def test_the_code_and_address_offsets_follow_the_carrier(whitelist, adapter, catalog):
    """`code` 在服务码低字节、`address` 在目的节点号 —— 各自往后挪 16 字节。

    裸消息：12 字节头，服务码 10-11、DA1 第 4 字节。
    包装层：消息从第 16 字节起 → 26-27 与第 20 字节。

    ⚠️ `code` 取**低字节**（宽度 1）是刻意的：内核写的是偏移上的前 width 个
    字节，声明成 10 + 2 会改掉服务族号（0x0101 读出 → 0xFF01 谁都不认），
    声明成 11 + 1 才落在「同一族里用错服务」（0x0101 → 0x0102）这种真机上
    最常见的误用上。
    """
    checked = 0
    for entry in catalog.operations.values():
        if entry.name in CONTROL_OPS:
            continue
        for ctx, carrier in ((UDP_CTX, "udp"), (TCP_CTX, "tcp")):
            base = 16 if carrier == "tcp" else 0
            frame = adapter.build(Operation(op=entry.name), ctx).payload
            code = whitelist.locate("code", frame)
            address = whitelist.locate("address", frame)
            assert code == (base + 11, 1, "big"), (entry.name, carrier)
            assert address == (base + 4, 1, "big"), (entry.name, carrier)
            service = int(entry.func_code)
            assert frame[base + 10] == service >> 8, entry.name
            assert frame[base + 11] == service & 0xFF, entry.name
            assert frame[base + 4] == framing.parse_frame(frame)["da1"], (entry.name, carrier)
            checked += 2
    assert checked == 104, checked  # 26 个非控制操作 × 两种载体 × 两个概念


def test_pure_wrapper_frames_reach_only_the_length_concept(whitelist, adapter):
    """建链 / 断链 / 错误通知里 `code` 与 `address` 不适用，不是指到别处。

    它们只有包装层，帧里既没有 2 字节服务码也没有三段地址。少了这一条，
    `locate` 会把包装层的 command 域尾部当成服务码来改。
    """
    for name in sorted(CONTROL_OPS):
        for ctx in (UDP_CTX, TCP_CTX):
            frame = adapter.build(Operation(op=name), ctx).payload
            assert framing.parse_frame(frame)["command"] is None, name
            assert whitelist.locate("code", frame) is None, name
            assert whitelist.locate("address", frame) is None, name
            assert whitelist.locate("length", frame) == (6, 2, "big"), name


def test_the_crc_concept_is_declared_absent(whitelist, adapter, catalog):
    """⚠️ FINS 的消息层与包装层都没有校验字段 —— `crc_corrupt` 对本协议不适用。

    「声明过的缺失」与「漏配」在 YAML 里是两回事：`crc: null` 让 `locate`
    返回 None，内核规则跳过；写成任何偏移都会改到一个语义不明的字节上，
    产出一堆「变异成功」却不知道坏了什么的帧。
    """
    for entry in catalog.operations.values():
        for ctx in (UDP_CTX, TCP_CTX):
            frame = adapter.build(Operation(op=entry.name), ctx).payload
            assert whitelist.locate("crc", frame) is None, entry.name
    one = adapter.build(Operation(op="fins.read_memory"), UDP_CTX).payload
    assert mutate_frames([one], ["crc_corrupt"], 42, whitelist) == []


@pytest.mark.parametrize(
    "foreign",
    [
        pytest.param(b"MODBUS" + bytes(12), id="别的协议的载荷"),
        pytest.param(b"FINX" + bytes(24), id="magic 差一个字节"),
        pytest.param(bytes([0x80, 0x01, 0x02]) + bytes(16), id="RSV 非 0"),
        pytest.param(bytes([0x80, 0x00, 0x03]) + bytes(16), id="GCT 不是 2"),
        pytest.param(b"\x80\x00\x02\x00\x00\x00\x00\x00\x00\x00\x01", id="凑不满 12 字节头"),
    ],
)
def test_a_foreign_frame_is_not_touched(whitelist, foreign: bytes):
    """外来帧与「看着像」的帧一律不改：守卫 + RSV/GCT 前提挡住的是误伤。

    裸消息没有任何自描述字段，只要长度够就能「解析成功」—— 所以变异这一侧
    额外要求 RSV==0x00 且 GCT==0x02（真帧无一例外）。解析器本身保持宽松，
    保守只放在白名单这边。最后那条连 12 字节头都凑不满，`parse_frame` 直接
    抛错，白名单于是什么都指不出来 —— 注意「刚好 12 字节」的裸头部帧**是**
    一帧合法 FINS（`code` 就落在第 11 字节），它不属于误伤，故不列在这里。
    """
    framing_ok = True
    try:
        framing.parse_frame(foreign)
    except ValueError:
        framing_ok = False
    for concept in CONCEPTS:
        located = whitelist.locate(concept, foreign)
        if concept == "length":
            assert located is None or foreign[:4] == framing.TCP_MAGIC, concept
        else:
            assert located is None, (concept, foreign.hex(), framing_ok)
    assert mutate_frames([foreign], KERNEL_CONCEPT_RULES, 42, whitelist) == []


def test_the_kernel_rules_only_touch_the_located_span(whitelist, adapter):
    """内核那四条规则在 FINS 上改的正是白名单定位到的字节，一处不多。

    TCP 帧上三个概念各有落点（6-7 / 27 / 20），UDP 帧上 `length` 一条产物
    都没有。末段的等式是 `crc_corrupt` 的口径：加它前后产物完全相同 ——
    引擎对不适用的规则直接跳过，而不是产出一条与原帧相同的「变异」。
    """
    wrapped = adapter.build(Operation(op="fins.read_memory"), TCP_CTX).payload
    spans = {
        "length_field_corrupt": (6, 8),
        "func_code_corrupt": (27, 28),
        "address_corrupt": (20, 21),
    }
    assert set(spans) | {"crc_corrupt"} == set(KERNEL_CONCEPT_RULES)
    for rule, (lo, hi) in spans.items():
        mutated = mutate_frames([wrapped], [rule], 42, whitelist)
        assert len(mutated) == 1, rule
        candidate = mutated[0].frames[0]
        assert len(candidate) == len(wrapped), rule
        assert candidate[lo:hi] != wrapped[lo:hi], f"{rule} 没改到 {lo}:{hi}"
        assert candidate[:lo] == wrapped[:lo], f"{rule} 动了 {lo} 之前的字节"
        assert candidate[hi:] == wrapped[hi:], f"{rule} 动了 {hi} 之后的字节"
    # 等式只在「规则顺序一致」时成立：引擎按传入顺序逐条产变异
    without_crc = [rule for rule in KERNEL_CONCEPT_RULES if rule != "crc_corrupt"]
    assert mutate_frames([wrapped], KERNEL_CONCEPT_RULES, 42, whitelist) == mutate_frames(
        [wrapped], without_crc, 42, whitelist
    )

    bare = adapter.build(Operation(op="fins.read_memory"), UDP_CTX).payload
    assert mutate_frames([bare], ["length_field_corrupt"], 42, whitelist) == []
    for rule in ("func_code_corrupt", "address_corrupt"):
        mutated = mutate_frames([bare], [rule], 42, whitelist)[0].frames[0]
        assert len(mutated) == len(bare)
        changed = [i for i, (a, b) in enumerate(zip(bare, mutated, strict=True)) if a != b]
        assert changed == [11 if rule == "func_code_corrupt" else 4], rule


def test_only_the_structural_rules_change_the_frame_length(whitelist, adapter):
    """⚠️ 字段类变异一字节都不多不少，只有结构类改帧长 —— 这是 FINS 的前提。

    FINS/UDP 的长度全靠 UDP 报文边界，故 `truncate` / `extend_garbage` 造出的
    就是「命令数据长度落出该服务的合法表」这一类 fault（下面 tshark 那一段
    能看到它报 Unexpected Length）；而变异引擎**不改帧长**，所以线上那些
    「长度字段撒谎」的形态在 UDP 上根本不需要造 —— 它没有长度字段可撒。
    """
    bare = adapter.build(Operation(op="fins.read_memory"), UDP_CTX).payload
    wrapped = adapter.build(Operation(op="fins.read_memory"), TCP_CTX).payload
    fixed = [
        "bit_flip", "byte_flip", "byte_set", "duplicate_replay", "value_extreme",
        "func_code_corrupt", "address_corrupt", "length_field_corrupt",
    ]
    for rule in fixed:
        for frame in (bare, wrapped):
            for result in mutate_frames([frame, frame], [rule], 42, whitelist):
                assert [len(f) for f in result.frames] == [len(frame)] * len(result.frames), rule
    # ⚠️ `duplicate_replay` 是这一组里唯一动**帧数**的：它把首帧原样追加到
    # 末尾（重放攻击的形态），单帧输入没有可重放的上下文会返回 None。
    replayed = mutate_frames([bare, bare], ["duplicate_replay"], 42, whitelist)[0].frames
    assert [len(f) for f in replayed] == [len(bare)] * 3
    assert replayed[2] == replayed[0] == bare
    shortened = mutate_frames([bare, bare], ["truncate"], 42, whitelist)[0].frames[0]
    assert len(shortened) < len(bare)
    longer = mutate_frames([bare, bare], ["extend_garbage"], 42, whitelist)[0].frames[0]
    assert len(longer) > len(bare)


def test_the_wrapper_length_mutation_breaks_the_frame_for_our_parser(whitelist, adapter):
    """三种概念变异里只有 `length` 让自研解析器抛错，另两种改的是语义。

    与 BACnet 同一条口径，值得单独钉：`code` / `address` 的产物**仍然自洽**
    （帧结构完好，只是服务码换成别的族内服务、目的节点换成别人），这类
    「设备会拒绝但工具看不出问题」的帧是数据集里最像真故障的一部分。
    """
    wrapped = adapter.build(Operation(op="fins.read_memory"), TCP_CTX).payload
    original = framing.parse_frame(wrapped)

    length_case = mutate_frames([wrapped], ["length_field_corrupt"], 42, whitelist)[0].frames[0]
    with pytest.raises(ValueError, match="包装层长度字段与报文不符"):
        framing.parse_frame(length_case)

    code_case = mutate_frames([wrapped], ["func_code_corrupt"], 42, whitelist)[0].frames[0]
    changed = framing.parse_frame(code_case)
    assert changed["command"] != original["command"]
    assert int(changed["command"]) >> 8 == int(original["command"]) >> 8, "低字节变异不该换服务族"

    address_case = mutate_frames([wrapped], ["address_corrupt"], 42, whitelist)[0].frames[0]
    moved = framing.parse_frame(address_case)
    assert moved["da1"] != original["da1"]
    assert moved["command"] == original["command"], "address 变异不该动到服务码"


# ---- CI 等价断言（不依赖 tshark）----


def test_every_catalog_operation_and_variant_builds_a_frame(adapter, catalog):
    """catalog 的每一条覆盖条目都要能在两种载体上构建出自洽的请求与应答。

    自洽的判据每一处都是 FINS 的硬条件：包装层长度 == 整帧 − 8；请求 ICF 的
    DTB 位为 0、应答为 1；应答以 2 字节结束码打头；服务码等于 catalog 声明的
    `func_code`。

    ⚠️ 三个纯包装层操作走的是另一条分支：它们**根本没有消息层**（`command`
    与 `icf` 都是 None，`data` 是空的），所以 `func_code` 在那里是包装层命令号
    （0 / 6 / 3），方向也不能靠 DTB 判 —— 建链的请求是命令 0、应答是命令 1，
    而断链与错误通知确实沿用同一个命令号。确认帧的**包装层错误码**由变体
    决定：normal 恒为 0（成功），exception 则带一个非 0 码（tshark 念作
    `omron.tcp.error_code`）；只有错误通知的请求自带非 0 错误码 —— 它说的就
    是这件事。
    """
    for entry in catalog.operations.values():
        control = entry.name in CONTROL_OPS
        for ctx in (UDP_CTX, TCP_CTX):
            wrapped_expected = control or ctx.transport == "tcp"
            for variant in entry.variants:
                op = Operation(op=entry.name, variant=Variant(variant))
                request = adapter.build(op, ctx).payload
                parsed = framing.parse_frame(request)
                assert parsed["wrapped"] is wrapped_expected, (entry.name, ctx.transport)
                if parsed["wrapped"]:
                    assert parsed["tcp_length"] == len(request) - framing.TCP_BASE_LEN, entry.name
                if control:
                    assert parsed["command"] is None and parsed["icf"] is None, entry.name
                    assert int(parsed["tcp_command"]) == int(entry.func_code), entry.name
                    notify = entry.name == "fins.tcp_error_notify"
                    assert (int(parsed["tcp_error"]) != 0) is notify, entry.name
                else:
                    assert parsed["is_response"] is False, entry.name
                    assert parsed["icf"] & framing.ICF_DTB == 0, entry.name
                    assert parsed["command"] == int(entry.func_code), entry.name

                response = adapter.build_response(op, ctx)
                assert response is not None, entry.name
                answered = framing.parse_frame(response.payload)
                if control:
                    assert answered["command"] is None, entry.name
                    expect_reply = 1 if entry.name == "fins.tcp_connect" else int(entry.func_code)
                    assert int(answered["tcp_command"]) == expect_reply, entry.name
                    confirm_error = int(answered["tcp_error"])
                    if variant == "normal":
                        assert confirm_error == 0, entry.name
                    else:
                        assert confirm_error != 0, (entry.name, variant)
                    assert answered["tcp_length"] == len(response.payload) - framing.TCP_BASE_LEN
                else:
                    assert answered["is_response"] is True, entry.name
                    assert answered["icf"] & framing.ICF_DTB == framing.ICF_DTB, entry.name
                    assert len(bytes(answered["data"])) >= 2, entry.name
                    if answered["wrapped"]:
                        assert answered["tcp_length"] == len(response.payload) - framing.TCP_BASE_LEN


def test_the_response_mirrors_the_request_addresses(adapter, catalog):
    """应答把请求的目的地址与源地址对调，SID 原样回显 —— 会话配对的唯一依据。

    真机上客户端靠 SID 把应答对回请求；包装层的 client / server 节点号在
    一问一答之间也必须一致（建链应答除外，那时客户端还没有节点号）。
    """
    for entry in catalog.operations.values():
        if entry.name in CONTROL_OPS:
            continue
        for ctx in (UDP_CTX, TCP_CTX):
            op = Operation(op=entry.name)
            request = framing.parse_frame(adapter.build(op, ctx).payload)
            answer = framing.parse_frame(adapter.build_response(op, ctx).payload)
            assert answer["sid"] == request["sid"], entry.name
            for side in ("dna", "da1", "da2"):
                other = side.replace("d", "s", 1)
                assert answer[other] == request[side], (entry.name, side)
            for side in ("sna", "sa1", "sa2"):
                other = side.replace("s", "d", 1)
                assert answer[side] == request[other], (entry.name, side)
            if answer["wrapped"] and request["client"] is not None:
                assert answer["client"] == request["client"], entry.name


def test_the_scenarios_together_cover_every_operation(catalog):
    """两个场景合起来覆盖 catalog 的全部操作，且各自不越界。

    UDP 场景 73 条 = 26 个裸消息操作的全部变体（26 正常 + 21 边界 + 26 异常）；
    TCP 场景 22 条 = 11 个操作，其中 3 个是只有包装层的建链 / 断链 / 错误通知。
    """
    udp = load_scenario(UDP_SCENARIO, catalog)
    tcp = load_scenario(TCP_SCENARIO, catalog)
    udp_ops = {op.op for op in udp.operations}
    tcp_ops = {op.op for op in tcp.operations}
    assert udp_ops | tcp_ops == set(catalog.operations)
    assert udp_ops & CONTROL_OPS == set(), "纯包装层操作不该出现在 UDP 场景里"
    assert tcp_ops & CONTROL_OPS == CONTROL_OPS
    assert len(udp.operations) == 73 and len(tcp.operations) == 22
    assert udp.transport["dport"] == tcp.transport["dport"] == FINS_PORT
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


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
@pytest.mark.parametrize(
    "carrier,ctx,variants,expected",
    [
        ("udp", UDP_CTX, ("normal", "boundary"), 94),
        ("tcp", TCP_CTX, ("normal", "boundary"), 100),
        ("tcp", TCP_CTX, ("exception",), 58),
    ],
    ids=["udp-legit", "tcp-legit", "tcp-exception"],
)
def test_the_frames_are_dissected_field_by_field(tmp_path, adapter, catalog, carrier, ctx, variants, expected):
    """正常 / 边界 / 异常帧逐字段对拍 tshark，且**异常帧也零 expert**。

    异常变体在 FINS 里是完全合法的报文（结束码非 0 而已），tshark 视之为
    正常应答 —— 所以「零告警」不能用来区分正常与异常，只能靠
    `omron.response.code` 这个数字。异常那一档只有 TCP 收满 29 对
    （UDP 那一档 26 对，差的就是三个只有包装层的操作）。
    """
    tshark = shutil.which("tshark")
    collected = _frames(adapter, catalog, ctx, variants, carrier)
    assert len(collected) == expected, len(collected)
    pcap = tmp_path / f"fins_{carrier}_{variants[0]}.pcap"
    _write_pcap(pcap, [(label, payload) for label, payload, _ in collected], carrier)

    assert _expert_rows(tshark, pcap) == [], "有 expert 告警（长度不符 / 结构越界）"
    rows = _tshark_fields(tshark, pcap, LEGIT_FIELDS)
    assert len(rows) == len(collected), f"解出 {len(rows)} 行，期望 {len(collected)} 行"

    for (label, payload, parsed), row in zip(collected, rows, strict=True):
        values = dict(zip(LEGIT_FIELDS, row, strict=True))
        assert values["_ws.col.Protocol"] == "OMRON", label
        if parsed["command"] is None:
            # 纯包装层：消息层那十三个字段必须一个都不出现（否则就是把
            # "FINS" 当 ICF 念了），能看到的只有 tcp.* 那一段。
            for name in (
                "icf", "icf.dtb", "gct", "dna", "da1", "da2", "sna", "sa1", "sa2",
                "sid", "command", "response.code", "command.data",
            ):
                assert values[f"omron.{name}"] == "", (label, name)
            assert values["omron.tcp.command"] == f"0x{int(parsed['tcp_command']):08x}", label
            assert int(values["omron.tcp.length"]) == int(parsed["tcp_length"]), label
            assert values["omron.tcp.error_code"] == f"0x{int(parsed['tcp_error']):08x}", label
            command = int(parsed["tcp_command"])
            for field, key in (("client_node_address", "client"), ("server_node_address", "server")):
                value = parsed[key]
                if command in TCP_TAIL_COMMANDS:
                    # 命令 0 只带 client，尾巴里根本没有 server 这一项
                    expected_value = "" if value is None else str(int(value))
                    assert values[f"omron.tcp.{field}"] == expected_value, (label, field)
                else:
                    # ⚠️ 本仓与 dissector 的唯一一处口径差：命令 6 确实带了 8 字节
                    # 节点号（断链确认原样回显连上时的 client / server），而 tshark 没有
                    # 给这种命令定义字段 —— 它不念也不报 expert，就是把这 8 字节留在树
                    # 上。帧结构按 Omron 手册来，不按 Wireshark 实现了几个字段来。
                    assert values[f"omron.tcp.{field}"] == "", (label, field, command)
            continue
        assert values["omron.icf"] == f"0x{int(parsed['icf']):02x}", label
        assert values["omron.icf.dtb"] == ("0x01" if parsed["is_response"] else "0x00"), label
        for name in ("gct", "dna", "da1", "da2", "sna", "sa1", "sa2", "sid"):
            assert values[f"omron.{name}"] == f"0x{int(parsed[name]):02x}", (label, name)
        assert values["omron.command"] == f"0x{int(parsed['command']):04x}", label
        data = bytes(parsed["data"])
        if parsed["is_response"]:
            end_code = int.from_bytes(data[:2], "big")
            assert values["omron.response.code"] == f"0x{end_code:04x}", label
        else:
            assert values["omron.response.code"] == "", label
        if parsed["wrapped"]:
            assert values["omron.tcp.command"] == f"0x{int(parsed['tcp_command']):08x}", label
            assert int(values["omron.tcp.length"]) == int(parsed["tcp_length"]), label
            assert values["omron.tcp.error_code"] == f"0x{int(parsed['tcp_error']):08x}", label
            for field, key in (("client_node_address", "client"), ("server_node_address", "server")):
                value = parsed[key]
                expected_value = "" if value is None else str(int(value))
                assert values[f"omron.tcp.{field}"] == expected_value, (label, field)
        else:
            assert values["omron.tcp.command"] == "", label


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_a_wrapper_frame_on_udp_is_invisible(tmp_path, adapter):
    """⚠️ 只有包装层的帧走 UDP/9600 时 tshark 一字节都不解 —— 本仓不产这种组合。

    UDP 上的 dissector 直接按裸消息头解，`"FINS"` 那四个字节成了 ICF/RSV/GCT/DNA，
    解不出服务码也不报 expert。这既解释了上面的 `_frames` 为何在 UDP 档跳过
    控制操作，也解释了 `fins_tcp_demo.yaml` 把三个控制操作放在 TCP 的理由。
    """
    tshark = shutil.which("tshark")
    frames = [
        ("udp/" + name, adapter.build(Operation(op=name), UDP_CTX).payload)
        for name in sorted(CONTROL_OPS)
    ]
    pcap = tmp_path / "fins_control_on_udp.pcap"
    _write_pcap(pcap, frames, "udp")
    rows = _tshark_fields(tshark, pcap, ["frame.number", "omron.command", "omron.tcp.command"])
    assert len(rows) == 3
    for row in rows:
        assert row[1] == "" and row[2] == "", row
    # 同一条操作放到 TCP 上就全都解得出来
    tcp_frames = [
        ("tcp/" + name, adapter.build(Operation(op=name), TCP_CTX).payload)
        for name in sorted(CONTROL_OPS)
    ]
    tcp_pcap = tmp_path / "fins_control_on_tcp.pcap"
    _write_pcap(tcp_pcap, tcp_frames, "tcp")
    tcp_rows = _tshark_fields(tshark, tcp_pcap, ["omron.tcp.command", "omron.tcp.length"])
    assert all(row[0] and row[1] for row in tcp_rows), tcp_rows


#: (标签, 操作, 变体, 侧, 载体) → 期望字段值。值全部取自本机 tshark 4.4 的实测输出。
VALUE_EXPECTATIONS: list[tuple[str, str, str, str, str, dict[str, str]]] = [
    (
        "read/req", "fins.read_memory", "normal", "req", "udp",
        {
            "omron.memory.area.read": "0x82",
            "omron.memory.address": "0x0000",
            "omron.memory.address.bits": "0x00",
            "omron.memory.numitems": "4",
        },
    ),
    (
        "read/res", "fins.read_memory", "normal", "res", "udp",
        {"omron.response.code": "0x0000", "omron.response.data": "cccccccccccccccc"},
    ),
    (
        "read/boundary", "fins.read_memory", "boundary", "req", "udp",
        {
            "omron.memory.area.read": "0xff",
            "omron.memory.address": "0xffff",
            "omron.memory.address.bits": "0x0f",
            "omron.memory.numitems": "32",
        },
    ),
    (
        # 写入的数据是 2×词数 字节，tshark 把整段命令数据原样显示
        "write/req", "fins.write_memory", "normal", "req", "udp",
        {"omron.command.data": "cccccccc", "omron.memory.numitems": "2"},
    ),
    (
        # 机种 / 版本是定长 20 字节的空格填充串，Area Data 七个字段一次解出
        "controller/res", "fins.controller_data_read", "normal", "res", "udp",
        {
            "omron.controller.model": "CS1G-CPU44H         ",
            "omron.controller.version": "1.23                ",
            "omron.area_data.dm_size": "0",
            "omron.area_data.dm_words": "12288",
            "omron.area_data.iom_size": "8",
            "omron.area_data.timer_size": "4",
            "omron.area_data.num_steps": "30000",
            "omron.area_data.program_area_size": "4000",
        },
    ),
    (
        "message/res", "fins.message_read", "normal", "res", "udp",
        {"omron.read_message": "HOMING CYCLE OK                 "},
    ),
    (
        # 强制记录每条 6 字节，16 条 → 区域码解出 16 个
        "forced/boundary", "fins.forced_set", "boundary", "req", "udp",
        {"omron.memory.area.read": ",".join(["0x82"] * 16)},
    ),
    (
        "cycle/res", "fins.cycle_time_read", "normal", "res", "udp",
        {"omron.avg_cycle_time": "0x00003a98"},
    ),
    (
        "status/res", "fins.status_read", "normal", "res", "udp",
        {"omron.mode_code": "0x04", "omron.fatal_error_data": "0x0000,0x0000"},
    ),
    (
        "access/res", "fins.access_right_get", "normal", "res", "udp",
        {"omron.unit_address": "0x00", "omron.network_address": "0", "omron.node_number": "12"},
    ),
    (
        # 文件名 12 字节定长、空格填充；8 个名字 → 逗号分隔的 8 段
        "file/boundary", "fins.file_delete", "boundary", "req", "udp",
        {"omron.disk_data.no_files": "8", "omron.file_data.filename": ",".join(["REPORT.BIN  "] * 8)},
    ),
    ("name/req", "fins.name_set", "normal", "req", "udp", {"omron.name_data": "CPU01   "}),
    (
        "run/boundary", "fins.run", "boundary", "req", "udp", {"omron.mode_code": "0xff"},
    ),
    (
        "datalink/boundary", "fins.data_link_table_read", "boundary", "req", "udp",
        {"omron.read_length": "16"},
    ),
    (
        "conn/boundary", "fins.connection_data_read", "boundary", "req", "udp",
        {"omron.unit_address": "0x7e", "omron.unit_nums": "32"},
    ),
    (
        # 程序区写入的边界形态：数据尾缀按 2×步数 膨胀到 128 字节
        "program/boundary", "fins.program_write", "boundary", "req", "udp",
        {"omron.command.data": "cc" * 64},
    ),
    (
        # TCP 上同一条服务的节点号来自真实会话（0xFB / 0xC8），包装层长度算的是整帧减 8
        "read/tcp", "fins.read_memory", "normal", "req", "tcp",
        {
            "omron.da1": "0xc8", "omron.sa1": "0xfb",
            "omron.tcp.command": "0x00000002", "omron.tcp.length": "26",
        },
    ),
    (
        # 建链请求的 client 节点号是 0（还没有号），应答才带上 251 / 200
        "connect/tcp", "fins.tcp_connect", "normal", "req", "tcp",
        {"omron.tcp.command": "0x00000000", "omron.tcp.client_node_address": "0"},
    ),
    (
        "connect-reply/tcp", "fins.tcp_connect", "normal", "res", "tcp",
        {
            "omron.tcp.command": "0x00000001", "omron.tcp.length": "16",
            "omron.tcp.client_node_address": "251", "omron.tcp.server_node_address": "200",
        },
    ),
    (
        "error-notify/tcp", "fins.tcp_error_notify", "normal", "req", "tcp",
        {"omron.tcp.command": "0x00000003", "omron.tcp.error_code": "0x00000002"},
    ),
]


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_the_dissector_reads_the_numbers_and_strings_we_encoded(tmp_path, adapter):
    """数字与字符串必须被 tshark 解成**同一个值** —— 零告警不等于值对。

    ⚠️ 这一段盯的是 FINS 特有的两处「编得出去、看着也对」的坑：

      · **定长字符串的空格填充**：机种串 20 字节、信息文本 32 字节、设备名
        8 字节、文件名 12 字节。填充写成 NUL 时 tshark 会在这里断掉字符串
        （`omron.controller.model` 少几位），而帧结构一条告警都没有；
      · **Area Data 的七个字段顺序**（dm_size / dm_words / iom / timer /
        memory_card / num_steps / program_area_size）：写乱序一样是 12 字节，
        只有逐个比数字才发现 `dm_words` 变成了 30000。
    """
    tshark = shutil.which("tshark")
    fields = ["frame.number"] + sorted(
        {name for *_, expectations in VALUE_EXPECTATIONS for name in expectations}
    )
    for carrier in ("udp", "tcp"):
        ctx = UDP_CTX if carrier == "udp" else TCP_CTX
        group: list[tuple[str, bytes]] = []
        for case_label, name, variant, side, case_carrier, _ in VALUE_EXPECTATIONS:
            if case_carrier != carrier:
                continue
            operation = Operation(op=name, variant=Variant(variant))
            built = adapter.build(operation, ctx) if side == "req" else adapter.build_response(operation, ctx)
            group.append((case_label, built.payload))
        assert group, carrier
        pcap = tmp_path / f"fins_values_{carrier}.pcap"
        _write_pcap(pcap, group, carrier)
        rows = _tshark_fields(tshark, pcap, fields)
        assert len(rows) == len(group), (carrier, len(rows), len(group))
        expectations_by_label = {
            case_label: expectations for case_label, *_, expectations in VALUE_EXPECTATIONS
        }
        for (label, _), row in zip(group, rows, strict=True):
            values = dict(zip(fields, row, strict=True))
            for field, expected in expectations_by_label[label].items():
                assert values[field] == expected, (
                    f"{label}：tshark 把 {field} 读成 {values[field]!r}，我们写的是 {expected!r}"
                )


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_a_lying_wrapper_length_blinds_the_dissector(tmp_path, adapter, whitelist):
    """⚠️ 包装层长度撒谎 → tshark **一个字段都不解，也不报 expert**。

    这是「零 expert 告警」这条判据在 FINS/TCP 上的漏洞：合法帧与坏长度帧在
    `-Y _ws.expert` 下都是空的，唯一分得开它们的是「有没有 omron 字段」。
    内核的 `length_field_corrupt` 产物正是这种帧 —— 所以变异数据集里这一类
    帧在工具眼里是「读不懂」而不是「读懂了且报错」，用它做检测样本时要心里
    有数。（UDP 载体上没有长度字段，故只有 TCP 有这一档。）
    """
    tshark = shutil.which("tshark")
    wrapped = adapter.build(Operation(op="fins.read_memory"), TCP_CTX).payload
    mutated = mutate_frames([wrapped], ["length_field_corrupt"], 42, whitelist)[0].frames[0]
    assert mutated[:4] == framing.TCP_MAGIC and mutated != wrapped
    pcap = tmp_path / "fins_wrapper_lie.pcap"
    _write_pcap(pcap, [("legit", wrapped), ("lie", mutated)], "tcp")
    rows = _tshark_fields(
        tshark, pcap,
        ["frame.number", "omron.command", "omron.tcp.command", "omron.tcp.length", "omron.icf"],
    )
    assert len(rows) == 2
    assert rows[0][1] == "0x0101" and rows[0][2] == "0x00000002", rows[0]
    assert set(rows[1][1:]) == {""}, f"坏长度帧竟然被解出来了：{rows[1]}"
    assert _expert_rows(tshark, pcap) == [], "这一版 tshark 对两种帧都不报 expert"


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
@pytest.mark.parametrize("carrier", ["udp", "tcp"], ids=["udp", "tcp"])
def test_an_unknown_service_code_is_reported(tmp_path, adapter, whitelist, carrier):
    """服务码低字节改成族内未分配值 → `Unknown Command-Code` + `omron.command.unknown`。

    与 `illegal_function` 这一类 fault 的对应关系是**概率性**的：低字节有相当
    一部分取值是已定义服务（0x0101 读出 → 0x0102 写入），tshark 不会报。
    这里固定 seed 42 拿到的正是未分配的 `0x01ee`，故可以直接断言；换 seed 前
    要先确认落点，别把这条测试改成「只要产物非空就算过」。
    """
    tshark = shutil.which("tshark")
    ctx = UDP_CTX if carrier == "udp" else TCP_CTX
    frame = adapter.build(Operation(op="fins.read_memory"), ctx).payload
    mutated = mutate_frames([frame], ["func_code_corrupt"], 42, whitelist)[0].frames[0]
    assert framing.parse_frame(mutated)["command"] == 0x01EE
    pcap = tmp_path / f"fins_unknown_code_{carrier}.pcap"
    _write_pcap(pcap, [("mutated", mutated)], carrier)
    rows = _tshark_fields(
        tshark, pcap, ["frame.number", "_ws.expert.message", "omron.command", "omron.command.unknown"]
    )
    assert len(rows) == 1
    _, message, command, unknown = rows[0]
    assert message == "Unknown Command-Code", rows[0]
    assert command == "0x01ee" and unknown == "1", rows[0]


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_structural_faults_show_up_as_unexpected_length(tmp_path, adapter, whitelist):
    """⚠️ UDP 上的结构 fault 有两种长相：报 Unexpected Length，或者干脆不解。

    FINS/UDP 没有长度字段，tshark 只能拿「这个服务的命令数据该有多长」来判：

      · **变长**（`extend_garbage`）：长度够解头部，尾部多出 13 字节 →
        `Unexpected Length` + `omron.bad_length`，字段照解；
      · **截短**（`truncate`）：整帧只剩 11 字节，连 12 字节头都不够 →
        dissector 直接不收，一个字段都没有，也不报 expert。

    第二条正是本文件开头说的漏洞的另一半：零 expert 既不能证明帧好，也不能
    证明帧坏，判据必须落在「解出了多少字段」上。
    """
    tshark = shutil.which("tshark")
    frame = adapter.build(Operation(op="fins.read_memory"), UDP_CTX).payload
    longer = mutate_frames([frame], ["extend_garbage"], 42, whitelist)[0].frames[0]
    shorter = mutate_frames([frame], ["truncate"], 42, whitelist)[0].frames[0]
    assert len(longer) > len(frame) > len(shorter)
    with pytest.raises(ValueError):
        framing.parse_frame(shorter)  # 头部都不够，自研解析器也拒收

    pcap = tmp_path / "fins_structural.pcap"
    _write_pcap(pcap, [("legit", frame), ("extend", longer), ("truncate", shorter)], "udp")
    rows = _tshark_fields(
        tshark, pcap,
        ["frame.number", "_ws.expert.message", "omron.command", "omron.bad_length", "omron.memory.numitems"],
    )
    assert len(rows) == 3
    assert rows[0][1:] == ["", "0x0101", "", "4"], rows[0]
    assert rows[1][1] == "Unexpected Length" and rows[1][3] == "1", rows[1]
    assert rows[1][2] == "0x0101", "变长之后服务码仍该解得出来"
    assert set(rows[2][1:]) == {""}, f"截短的帧不该被解出：{rows[2]}"


# ---- 数据集 ----


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
@pytest.mark.parametrize(
    "path,tier,kinds",
    [
        (UDP_SCENARIO, "legit", {"legit": 47, "abnormal": 26}),
        (UDP_SCENARIO, "abnormal", {"legit": 47, "abnormal": 26}),
        (TCP_SCENARIO, "legit", {"legit": 15, "abnormal": 7}),
        (TCP_SCENARIO, "abnormal", {"legit": 15, "abnormal": 7}),
    ],
    ids=["udp-legit", "udp-abnormal", "tcp-legit", "tcp-abnormal"],
)
def test_the_dataset_pcaps_survive_the_dissector(tmp_path, catalog, path, tier, kinds):
    """整份数据集交给 tshark：每一帧都被认成 OMRON，FINS 自己一条告警都不报。

    三条判据缺一不可：

      · **FINS 帧的 expert 必须为空** —— TCP 握手 / 挥手是 Chat 级 expert，
        与 FINS 无关，故先按「这一帧带不带载荷」把它们排除掉，而不是把
        整条判据放宽成「expert 少就行」；
      · **带载荷的帧 100% 被解出**（UDP 看 `omron.icf`，TCP 看
        `omron.tcp.command`），这是上面「坏长度帧零告警」的对症判据；
      · **TCP 上包装层长度与实际段长自洽**：`omron.tcp.length == tcp.len − 8`。
        这条不依赖本仓任何代码，纯由工具在线上重算一遍。
    """
    tshark = shutil.which("tshark")
    scenario = load_scenario(path, catalog)
    root = build_dataset(scenario, load_fins_adapter(), tmp_path / scenario.name, name=scenario.name, mode=MODE_SYNTHETIC)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["protocols"] == ["fins"]
    assert manifest["counts"] == kinds
    assert all(entry["protocol"] == "fins" for entry in manifest["artifacts"])

    pcap = _session_pcap(root, tier)
    carrier = "tcp" if scenario.transport["kind"] == "tcp" else "udp"
    rows = _tshark_fields(
        tshark, pcap,
        ["frame.number", "tcp.len", "omron.icf", "omron.tcp.command", "omron.tcp.length"],
        None,
    )
    experts = _expert_rows(tshark, pcap)
    for row in rows:
        number, tcp_len, icf, tcp_command, tcp_length = row
        payload_frames = carrier == "tcp" and int(tcp_len or 0) > 0
        if payload_frames or carrier == "udp":
            assert icf or tcp_command, f"第 {number} 帧没被解成 OMRON：{row}"
        if carrier == "tcp":
            assert (bool(tcp_command)) is payload_frames, f"第 {number} 帧的包装层缺失：{row}"
            if tcp_command:
                assert int(tcp_length) == int(tcp_len) - 8, (number, tcp_length, tcp_len)
    for number, tcp_len, message in experts:
        assert message.startswith(TCP_HANDSHAKE), message
        assert carrier == "tcp" and int(tcp_len or 0) == 0, f"第 {number} 帧有 FINS 侧告警：{message}"


def test_the_tcp_dataset_omits_the_answer_to_an_error_notification(tmp_path, catalog):
    """`expect_response: false` 真的少一帧：错误通知是服务器单向发出的。

    包装层命令 3 没有应答形态（`framing` 的尾巴形状表里它连节点号都不带），
    场景里两条 tcp_error_notify 各只产一帧，于是合法层 15 条覆盖条目对应
    29 帧而不是 30 帧。这一条盯的是「场景声明」与「实际帧数」对得上。

    ⚠️ manifest 的口径：没有应答时 `resp_len` / `resp_sha256` / `pcap_resp_index`
    三个键是**整体不出现**，不是出现并等于 null —— 跟其他协议一致，故这里用
    `not in` 而不是 `is None`。
    """
    scenario = load_scenario(TCP_SCENARIO, catalog)
    root = build_dataset(scenario, load_fins_adapter(), tmp_path / "ds", name=scenario.name, mode=MODE_SYNTHETIC)
    artifacts = json.loads((root / "manifest.json").read_text(encoding="utf-8"))["artifacts"]
    notify = [entry for entry in artifacts if entry["op"] == "fins.tcp_error_notify"]
    assert len(notify) == 2, notify
    assert all("resp_len" not in entry and "pcap_resp_index" not in entry for entry in notify), notify
    answered = [entry for entry in artifacts if entry["op"] != "fins.tcp_error_notify"]
    assert all(entry["pcap_resp_index"] is not None for entry in answered)
    # 一帧请求 + （除错误通知外）一帧应答
    assert sum(1 + ("resp_len" in entry) for entry in artifacts) == 29 + 13


# ---- CLI ----


@pytest.mark.parametrize("scenario_path", [UDP_SCENARIO, TCP_SCENARIO], ids=["udp", "tcp"])
def test_cli_generates_and_mutates_a_fins_dataset(tmp_path, scenario_path):
    """CLI 的 generate / mutate 对两种载体都跑得通。

    ⚠️ `--rules all` 里 `crc_corrupt` 一条产物都没有（协议没有校验字段），
    UDP 数据集里 `length_field_corrupt` 同样为空 —— 不适用 ≠ 失败，这一层
    看到的正是这件事。
    """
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
            "fins",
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
    assert all(entry["protocol"] == "fins" for entry in manifest["artifacts"])


def test_cli_catalog_reports_the_fins_counts():
    runner = CliRunner()
    result = runner.invoke(app, ["catalog", "--protocol", "fins"])
    assert result.exit_code == 0, result.output
    assert "29" in result.stdout
    assert "152" in result.stdout


# ---- 覆盖度 ----


def test_the_fins_coverage_meets_the_ci_threshold():
    """覆盖条目数不得低于 CI 门槛（registry 里给 FINS 定的 130）。

    `coverage_count()` 数的是「操作 × 变体 × 载体」的组合，故 79 个变体组合
    里能在两种载体上跑的算两次、只有包装层的三个操作在 UDP 上不算 —— 158
    减掉那 6 个组合正好 152。
    """
    info = get_protocol("fins")
    catalog = get_catalog("fins")
    assert info.coverage_threshold == 130
    assert catalog.count() == 29
    assert catalog.coverage_count() == 152
    assert catalog.coverage_count() >= info.coverage_threshold
