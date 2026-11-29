"""DNP3 端到端：变异白名单、数据集、CLI 与 tshark 交叉校验。

这一份是 DNP3 的收口：白名单 → 生成 → 变异 → 自洽 → tshark 逐字段对拍 →
CLI → 覆盖度，每一环都有断言。

DNP3 与 Modbus 的层次不同（链路层含两处 CRC + 传输层分块 + 应用层），
交叉校验的口径也随之分三重：

| 校验 | 依据 | 落在哪个测试 |
|---|---|---|
| 帧自洽（长度/CRC/块边界） | 自己的 `framing.parse_frame` | 本文件的 CI 断言 |
| 参数落位 | catalog 声明的参数与布局偏移 | 本文件 |
| 线上语义（对象、取值类型、IIN） | tshark 的 dnp3 dissector | 本文件的 tshark 断言 |

⚠️ **tshark 交叉校验在 CI 上是跳过的** —— CI 机器上没有 tshark。本机跑得到，
故本机的断言是真跑过的；CI 上它是 `skip`，由 `test_the_frames_carry_the_catalog_parameters`
这条不依赖 tshark 的等价断言兜底。

⚠️ 零 expert 告警这一条**顺带验了 CRC**：Wireshark 对 DNP3 的 CRC 不符
（`Data Chunk Checksum incorrect`）与长度不符都走 expert 通道，故「告警为空」
不等价于「字节对得上」时才会漏 —— 它确实漏不了 CRC。但**漏得了取值类型**：
g30v1 是 32 位整数，把 17.0 的 IEEE 754 字节喂给它，tshark 一声不响地报出
1099431936。故语义那一段必须逐个字段比数字，不能只比告警。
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
from icsgen.protocols.dnp3 import framing
from icsgen.protocols.dnp3.adapter import DNP3_EXCEPTION_CODE, load_dnp3_adapter
from icsgen.protocols.dnp3.layouts import get_layout
from icsgen.protocols.registry import get_catalog, get_protocol, get_whitelist
from icsgen.spec.loader import load_scenario
from icsgen.spec.model import Operation, Variant

ROOT = Path(__file__).resolve().parents[1]
SCENARIO_PATH = ROOT / "scenarios" / "dnp3_demo.yaml"

#: DNP3 的 TCP 缺省端口 —— tshark 的 dissector 就挂在它上面，
#: 目的端口写错时它一帧都不解（看着像「tshark 坏了」，实则是端口不对）。
DNP3_PORT = 20000

#: 内核的四条字段类规则（`icsgen/mutate/rules.py`）
KERNEL_CONCEPT_RULES = [
    "func_code_corrupt",
    "length_field_corrupt",
    "address_corrupt",
    "crc_corrupt",
]


@pytest.fixture(scope="module")
def adapter():
    return load_dnp3_adapter()


@pytest.fixture(scope="module")
def ctx():
    return BuildContext()


@pytest.fixture(scope="module")
def catalog():
    return get_catalog("dnp3")


def _float_params(entry) -> frozenset[str]:
    """catalog 里声明为 `number` 的参数 —— 布局中它们是 4 字节 `bytes`。

    内核的字段宽度表没有 float32，浮点全靠适配器按这一标记换算，
    故校验取值类型时必须按同一口径区分浮点与整数。
    """
    return frozenset(
        name
        for name, spec in entry.params.items()
        if isinstance(spec, dict) and spec.get("type") == "number"
    )


def _effective_params(entry, variant: Variant) -> dict:
    """请求侧实际用到的参数 —— catalog 缺省值 + 边界变体顶上界。

    口径照适配器（`icsgen/protocols/dnp3/adapter.py` 的 `_values`）：
    整数由内核按 `maxima` 顶，浮点由适配器自己顶到 `maximum`。
    """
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
    """布局字段 → 字段名到 (相对偏移, 字节宽度) —— 与内核的宽度表一致。

    DNP3 的布局里没有变长数组与位域（对象一律是「1 指标 + 单取值」的
    短形式），故按声明顺序累加宽度就是偏移。
    """
    spans: dict[str, tuple[int, int]] = {}
    offset = 0
    for field in fields:
        width = field.count if field.type == "bytes" and field.count else FIELD_SIZES[field.type]
        spans[field.name] = (offset, width)
        offset += width
    return spans


def _endian_of(fields, name: str) -> str:
    """某字段的端序 —— 偏移表只管宽度，端序得回布局里查。"""
    return next(field.endian for field in fields if field.name == name)


def _declared_head(fields) -> tuple[int, int] | None:
    """字段序列里第一对 group/variation 的缺省值 —— 即该侧声明的对象头。

    类轮询那侧不带 `group`（字段叫 `class_group`，见 `layouts.py` 的
    `_READ_CLASS`），故对它返回 None —— 由调用方自己算。
    """
    names = [field.name for field in fields]
    if "group" not in names:
        return None
    index = names.index("group")
    return int(fields[index].default), int(fields[index + 1].default)


def _expected_request_head(entry, variant: Variant) -> tuple[int, int] | None:
    """请求侧的对象头 —— 类轮询的变体号是参数（等级号 + 1），别的都是布局缺省值。"""
    layout = get_layout(entry.layout)
    names = [field.name for field in layout.request]
    if "class_group" in names:
        variation = int(_effective_params(entry, variant)["class_variation"])
        return int(layout.request[names.index("class_group")].default), variation
    return _declared_head(layout.request)


def _write_pcap(path: Path, payloads: list[bytes]) -> None:
    """把裸帧封成 IP/TCP 写 pcap —— **只封包，不解析**。

    每个包用**不同的源端口**且 seq 递增：源端口相同 tshark 会把后一个包
    当成同一条 TCP 流的续段（DNP3 在 TCP 上按长度字段分帧，粘连的段会被
    并进同一帧，交叉校验的「一帧一行」就不成立了）。
    """
    packets = []
    seq = 1000
    for index, payload in enumerate(payloads):
        packets.append(
            IP(src="10.0.0.1", dst="10.0.0.2")
            / TCP(sport=42000 + index, dport=DNP3_PORT, seq=seq, flags="PA")
            / Raw(load=payload)
        )
        seq += len(payload)
    wrpcap(str(path), packets)


def _collect(adapter, ctx, catalog, variants: tuple[str, ...]):
    """op × 变体 → [(标签, 帧, parse_frame 结果)]，请求在前应答在后。

    catalog 的变体只有 normal / boundary / exception 三种，畸形形态由
    适配器自己拼（见 `test_the_malformed_frames_are_not_dissected_at_all`），
    进不了这里 —— 它对自己的解析器都是非法输入。
    """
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


def _expert_rows(tshark: str, pcap: Path) -> list[list[str]]:
    return _tshark_fields(
        tshark,
        pcap,
        ["frame.number", "_ws.col.Protocol", "_ws.expert.message"],
        "_ws.expert",
    )


# ---- 变异白名单 ----


def test_the_dnp3_whitelist_is_registered():
    """DNP3 声明自己的变异字段白名单 —— 变异层按协议取，不写死偏移。"""
    whitelist = get_whitelist("dnp3")
    assert whitelist is not None
    assert whitelist.protocol == "dnp3"
    assert whitelist.anchors == {"frame": 0}


def test_the_dnp3_whitelist_locates_its_fields(adapter, ctx):
    """白名单把四个内核概念映射到 DNP3 链路的固定偏移。

    偏移的来历（`icsgen/protocols/dnp3/mutation.yaml`）：链路头恒 10 字节
    （`05 64 | len | ctrl | dst(2) | src(2) | 链路CRC(2)`），其后是
    块头 / 应用控制 / 功能码，故::

        length → 2（链路长度字段，big）    code    → 12（应用功能码）
        address → 4（目的链路地址，little） crc     → 8 （链路 CRC，little）

    本仓的操作全是单块帧（布局单边 ≤ 15 字节），功能码才恒在第 12 字节；
    请求与应答的链路头同长，故两侧同偏移 —— 这一点与 S7 相反（S7 的偏移
    随方向漂移，必须分开声明概念）。
    """
    whitelist = get_whitelist("dnp3")
    request = adapter.build(Operation(op="dnp3.read_binary_input"), ctx).payload
    response = adapter.build_response(Operation(op="dnp3.read_binary_input"), ctx).payload

    for frame in (request, response):
        assert whitelist.locate("length", frame) == (2, 1, "big")
        assert whitelist.locate("code", frame) == (12, 1, "big")
        assert whitelist.locate("address", frame) == (4, 2, "little")
        assert whitelist.locate("crc", frame) == (8, 2, "little")


def test_the_dnp3_whitelist_guard_rejects_foreign_payloads(adapter, ctx):
    """⚠️ 守卫是起始两字节 `05 64` —— DNP3 的 TCP 端口可以被改写，不能靠端口判身份。

    没有守卫时，变异规则会把 Modbus / S7 的帧也当成 DNP3 来改（改完还
    「成功」，只是改错了字节）。近似的 `05 65` 同样要拒收：守卫比的是
    两字节整值，不是「第一个字节对得上」。
    """
    whitelist = get_whitelist("dnp3")
    request = adapter.build(Operation(op="dnp3.read_binary_input"), ctx).payload
    modbus = bytes([0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x08])
    near_miss = bytes([0x05, 0x65]) + request[2:]

    for foreign in (modbus, near_miss):
        for concept in ("length", "code", "address", "crc"):
            assert whitelist.locate(concept, foreign) is None, f"{concept} 竟在 {foreign!r} 上成立"


def test_the_kernel_rules_hit_the_dnp3_fields(adapter, ctx):
    """内核那四条字段类规则在 DNP3 上改的正是 DNP3 的字段，一处不多。"""
    whitelist = get_whitelist("dnp3")
    request = adapter.build(Operation(op="dnp3.read_binary_input"), ctx).payload
    response = adapter.build_response(Operation(op="dnp3.read_binary_input"), ctx).payload

    expectations = {
        "func_code_corrupt": (12, 13),
        "length_field_corrupt": (2, 3),
        "address_corrupt": (4, 6),
        "crc_corrupt": (8, 10),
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


def test_every_kernel_mutation_breaks_the_frame_for_our_parser(adapter, ctx):
    """变异必须真的造出故障 —— 而且造出的正是该字段对应的那一种。

    这一条同时是白名单偏移的反证：若 `code` 的偏移写错（比如指到了
    保留位），改完的帧仍可能过 `parse_frame`，规则就成了「静默无效」。

    ⚠️ 三条规则报的是「链路层 CRC」不是意外：长度、目的地址与链路 CRC 本身
    全在链路 CRC 的覆盖范围内，而变异引擎**不重算 CRC** —— 故障先在 CRC
    这一关撞上。长度那个形态要怎么单独暴露，见下一条。
    """
    whitelist = get_whitelist("dnp3")
    request = adapter.build(Operation(op="dnp3.read_binary_input"), ctx).payload
    expectations = {
        # 功能码在块内（CRC 覆盖块头到数据）→ 块 CRC 对不上
        "func_code_corrupt": "传输块 0 CRC 校验失败",
        "length_field_corrupt": "链路层 CRC 校验失败",
        "address_corrupt": "链路层 CRC 校验失败",
        "crc_corrupt": "链路层 CRC 校验失败",
    }
    assert set(expectations) == set(KERNEL_CONCEPT_RULES)
    for rule, message in expectations.items():
        mutated = mutate_frames([request], [rule], 42, whitelist)
        assert mutated, rule
        with pytest.raises(ValueError, match=message):
            framing.parse_frame(mutated[0].frames[0])


def test_the_length_fault_needs_a_recomputed_crc_to_show_up(adapter, ctx):
    """⚠️ 「长度与内容不符」这个形态只在**重算链路 CRC** 后才存在。

    变异引擎改长度但不重算 CRC，于是我们的解析器（以及 tshark）先报链路
    CRC 错 —— 长度故障被伪装成了校验和故障。适配器的 malformed 变体因此
    自己重算了 CRC（`adapter._corrupt_length`），把一个纯长度 fault 留下来；
    tshark 那边也是同理，不重算就根本不上交 dissector。
    """
    whitelist = get_whitelist("dnp3")
    request = adapter.build(Operation(op="dnp3.read_binary_input"), ctx).payload
    mutated = mutate_frames([request], ["length_field_corrupt"], 42, whitelist)[0].frames[0]
    assert mutated[2] != request[2]
    with pytest.raises(ValueError, match="链路层 CRC 校验失败"):
        framing.parse_frame(mutated)

    repaired = bytearray(mutated)
    repaired[8:10] = framing.crc16(bytes(repaired[0:8])).to_bytes(2, "little")
    with pytest.raises(ValueError, match="长度字段与帧内容不符"):
        framing.parse_frame(bytes(repaired))


# ---- CI 等价断言（不依赖 tshark） ----


def test_every_catalog_operation_and_variant_builds_a_frame(adapter, ctx, catalog):
    """catalog 的每一条覆盖条目都要能构建出自洽的请求与应答。

    自洽的判据（每一处都是 DNP3 分帧的硬条件）：

      · 起始两字节 `05 64`，单块（本仓布局单边 ≤ 15 应用字节）；
      · 整帧长 = 长度字段 + 7（`framing._wrap_transport` 的逆算）；
      · 链路 CRC 与块 CRC 都过（`parse_frame` 会校验，不过就抛错）；
      · 请求 DIR=1/PRM=1、应答 DIR=0/PRM=0，地址互换；
      · 传输序号与应用序号一致（本仓约定，见 `framing` 的模块 docstring）。
    """
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            request = adapter.build(op, ctx).payload
            assert request[:2] == framing.START_BYTES, entry.name
            parsed = framing.parse_frame(request)
            assert parsed["chunks"] == 1, entry.name
            assert len(request) == parsed["length"] + 7, entry.name
            assert parsed["prm"] is True and parsed["dir"] is True, entry.name
            assert parsed["function_code"] == entry.func_code, entry.name

            response = adapter.build_response(op, ctx)
            assert response is not None, entry.name
            answered = framing.parse_frame(response.payload)
            assert answered["chunks"] == 1, entry.name
            assert len(response.payload) == answered["length"] + 7, entry.name
            assert answered["prm"] is False and answered["dir"] is False, entry.name
            assert answered["dst"] == parsed["src"] and answered["src"] == parsed["dst"], entry.name
            for frame in (parsed, answered):
                assert frame["transport_seq"] == frame["app_seq"], entry.name


def test_the_frames_carry_the_catalog_parameters(adapter, ctx, catalog):
    """帧里的字节必须真的是 catalog 声明的那些参数 —— 逐参数按偏移回读。

    这是 tshark 交叉校验的**等价断言**（CI 上没有 tshark）。请求侧查全部
    参数；应答侧只查浮点取值：适配器构造应答时走的是布局缺省值，**只回显
    场景显式点到的参数**，边界变体也只把浮点顶到量程上界（整数留在缺省值）
    —— 那是设计而非缺陷，故不在这里断言整数的边界。
    """
    for entry in catalog.operations.values():
        floats = _float_params(entry)
        layout = get_layout(entry.layout)
        request_spans = _field_spans(layout.request)
        response_spans = _field_spans(layout.response)
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            params = _effective_params(entry, Variant(variant))

            objects = bytes(framing.parse_frame(adapter.build(op, ctx).payload)["user_data"])
            for name, value in params.items():
                if name not in request_spans:
                    continue
                offset, width = request_spans[name]
                written = objects[offset : offset + width]
                if name in floats:
                    assert written == struct.pack("<f", float(value)), (
                        f"{entry.name}/{variant} 的 {name}：帧里是 {written.hex()}，不是 {value} 的 IEEE 754"
                    )
                else:
                    assert int.from_bytes(written, _endian_of(layout.request, name)) == int(value), (
                        f"{entry.name}/{variant} 的 {name}：帧里是 {written.hex()}，catalog 要的是 {value}"
                    )

            response = adapter.build_response(op, ctx)
            if variant == Variant.EXCEPTION.value:
                continue  # 异常应答只有 IIN，本来就没有对象
            body = bytes(framing.parse_frame(response.payload)["user_data"])
            for name in sorted(floats):
                if name not in response_spans:
                    continue
                offset, width = response_spans[name]
                if variant == Variant.BOUNDARY.value:
                    expected = struct.pack("<f", float(params[name]))
                else:
                    # 布局里浮点字段的缺省值本来就是字节形式（内核没有 float32）
                    default = _default_of(layout.response, name)
                    expected = (
                        default if isinstance(default, bytes) else struct.pack("<f", float(default))
                    )
                assert body[offset : offset + width] == expected, (
                    f"{entry.name}/{variant} 应答里的 {name}：帧里是 {body[offset : offset + width].hex()}，"
                    f"期望 {expected.hex()}"
                )


def _default_of(fields, name: str):
    """某字段的布局缺省值 —— 应答侧没被场景点到的参数就取它。"""
    return next(field.default for field in fields if field.name == name)


def test_the_object_heads_are_what_the_layout_declares(adapter, ctx, catalog):
    """对象头（组号/变体号）按布局落地，且应答侧不被请求侧带跑。

    两侧布局里的 group/variation/qfi 是**同名**字段（那是两个不同的对象），
    而内核的取值字典按字段名索引 —— 一旦把两侧合并成一份，轮询请求的对象
    头就会被应答的 g1v1 改写（`layouts.py` 的 `_READ_CLASS` 为此给类轮询那侧
    加了 `class_` 前缀，适配器也把请求/应答取值分成两份）。

    方向反过来也一样：应答的对象排在 IIN 两字节之后，偏移 2 不是 0。
    """
    for entry in catalog.operations.values():
        layout = get_layout(entry.layout)
        response_head = _declared_head(layout.response)
        for variant in entry.variants:
            kind = Variant(variant)
            expected = _expected_request_head(entry, kind)
            objects = bytes(
                framing.parse_frame(
                    adapter.build(Operation(op=entry.name, variant=kind), ctx).payload
                )["user_data"]
            )
            if expected is None:
                # 重启与确认没有对象（功能码就是全部应用数据）
                assert objects == b"", f"{entry.name}/{variant} 的请求多出了对象"
            else:
                assert objects[:2] == bytes(expected), f"{entry.name}/{variant} 的请求对象头"

            body = bytes(
                framing.parse_frame(
                    adapter.build_response(Operation(op=entry.name, variant=kind), ctx).payload
                )["user_data"]
            )
            if kind is Variant.EXCEPTION:
                # 异常应答只回 IIN（错误位置位）—— 那不是错帧，tshark 也这么读
                assert body == bytes([0x00, DNP3_EXCEPTION_CODE]), entry.name
            elif response_head is None:
                assert len(body) == 2, f"{entry.name}/{variant} 的应答多出了对象"
            else:
                assert body[2:4] == bytes(response_head), f"{entry.name}/{variant} 的应答对象头"


# ---- tshark 交叉校验（CI 上跳过） ----

TSHARK_FIELDS = [
    "frame.number",
    "_ws.col.Protocol",
    "dnp3.len",
    "dnp3.dst",
    "dnp3.src",
    "dnp3.tr.ctl",
    "dnp3.al.ctl",
    "dnp3.al.func",
    "dnp3.al.obj",
]


@pytest.mark.skipif(
    shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过"
)
def test_the_legit_frames_are_dissected_without_a_single_warning(tmp_path, adapter, ctx, catalog):
    """正常 + 边界的全部请求与应答 → 一帧一行、零 expert 告警。

    零告警覆盖了 DNP3 最容易静默出错的三处：链路 CRC、块 CRC 与长度字段
    （tshark 对它们都走 expert 通道）。同时逐字段对拍 `parse_frame` 与
    tshark 的读法 —— 自己的解析器与 Wireshark 的 dissector 对同一批字节
    必须给出同一个答案。
    """
    tshark = shutil.which("tshark")
    collected = _collect(adapter, ctx, catalog, ("normal", "boundary"))
    assert collected
    pcap = tmp_path / "dnp3_legit.pcap"
    _write_pcap(pcap, [payload for _, payload, _ in collected])

    assert _expert_rows(tshark, pcap) == [], "有 expert 告警（CRC / 长度 / 对象畸形）"
    rows = _tshark_fields(tshark, pcap, TSHARK_FIELDS, "dnp3")
    assert len(rows) == len(collected), f"解出 {len(rows)} 行，期望 {len(collected)} 行"

    for (label, _, parsed), row in zip(collected, rows, strict=True):
        values = dict(zip(TSHARK_FIELDS, row, strict=True))
        assert values["_ws.col.Protocol"] == "DNP 3.0", label
        assert int(values["dnp3.len"]) == parsed["length"], label
        assert int(values["dnp3.dst"]) == parsed["dst"], label
        assert int(values["dnp3.src"]) == parsed["src"], label
        assert int(values["dnp3.tr.ctl"], 16) == parsed["transport_ctrl"], label
        assert int(values["dnp3.al.ctl"], 16) == parsed["app_ctrl"], label
        assert int(values["dnp3.al.func"]) == parsed["function_code"], label
        # 方向也要 tshark 自己判得出来：应答的功能码≥ 0x81，且标签对得上
        assert (parsed["function_code"] >= 0x81) is label.endswith("/res"), label
        # 对象头：有对象的帧必须被解出 g<<8|v，无对象的帧（重启/确认）必须为空
        # （应答的对象排在 IIN 两字节之后）
        objects = bytes(parsed["user_data"])
        declared = objects[2:4] if label.endswith("/res") else objects[0:2]
        if declared:
            assert int(values["dnp3.al.obj"], 16) == int.from_bytes(declared, "big"), label
        else:
            assert values["dnp3.al.obj"] == "", label


@pytest.mark.skipif(
    shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过"
)
def test_the_dissector_reads_the_numbers_we_encoded(tmp_path, adapter, ctx):
    """⚠️ 取值必须被 tshark 解成**同一个数字** —— 零告警不等于数字对。

    这一条是 g30v1 事故的回归钉子：那批帧的 CRC、长度、对象头全对、
    expert 一条没有，tshark 却把 17.0 读成 1099431936（它按 g30v1 的
    32 位整数解释那 4 个字节）。浮点只有 g30v5 / g43v5 认得，整数走
    g40v1 / g22v1 —— 变体号与类型错配时唯一能发现它的就是数字本身。
    """
    tshark = shutil.which("tshark")
    #: 操作 → (值字段缩写, 期望显示值)；请求侧只有写设定点带值
    expectations = {
        "dnp3.read_analog_input": ("dnp3.al.ana.float", "17"),
        "dnp3.read_analog_output": ("dnp3.al.anaout.int", "17"),
        "dnp3.write_analog_output": ("dnp3.al.anaout.float", "17"),
        "dnp3.read_counter": ("dnp3.al.cnt", "1000"),
        "dnp3.read_binary_input": ("dnp3.al.bit", "False"),
    }
    fields = [
        "frame.number",
        "dnp3.al.func",
        *list(dict.fromkeys(field_name for field_name, _ in expectations.values())),
    ]
    labels: list[str] = []
    payloads: list[bytes] = []
    for name in expectations:
        op = Operation(op=name)
        payloads.append(adapter.build(op, ctx).payload)
        labels.append(f"{name}/req")
        payloads.append(adapter.build_response(op, ctx).payload)
        labels.append(f"{name}/res")

    pcap = tmp_path / "dnp3_values.pcap"
    _write_pcap(pcap, payloads)
    rows = _tshark_fields(tshark, pcap, fields, "dnp3")
    assert len(rows) == len(payloads)
    for label, row in zip(labels, rows, strict=True):
        values = dict(zip(fields, row, strict=True))
        name, _, direction = label.rpartition("/")
        field_name, expected = expectations[name]
        if direction == "req" and name != "dnp3.write_analog_output":
            # 读请求没有取值，只有起止指标 —— tshark 不该从里面解出一个数
            assert values[field_name] == "", f"{label} 解出了取值 {values[field_name]}"
            continue
        assert values[field_name] == expected, (
            f"{label}：tshark 把取值读成 {values[field_name]!r}，我们写的是 {expected!r}"
        )

    # 写设定点的控制码走 g43v5 的 Control Status（不是品质字节）
    status_rows = _tshark_fields(
        tshark, pcap, ["dnp3.al.func", "dnp3.al.ctrlstatus"], "dnp3.al.func==2"
    )
    assert status_rows and all(row[1] == "0" for row in status_rows), status_rows


@pytest.mark.skipif(
    shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过"
)
def test_the_exception_responses_are_recognised_as_exceptions(tmp_path, adapter, ctx, catalog):
    """异常应答必须被 tshark 认成异常 —— 而且只有应答被认成异常。

    ⚠️ 位选择在这条上现形：IEEE 1815 的 DEVICE_ERROR 是 IIN2 bit6（0x40），
    但 tshark 只解 bit0..bit5，用 0x40 做异常位时异常帧在 tshark 里是一条
    全「Not set」的空指示。本仓取 bit1（0x02，请求对象未知），于是每条
    异常应答都带一条 `IIN Abnormality` 告警。
    """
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

    pcap = tmp_path / "dnp3_exception.pcap"
    _write_pcap(pcap, payloads)
    rows = _tshark_fields(
        tshark, pcap, ["frame.number", "dnp3.al.func", "dnp3.al.iin", "_ws.expert.message"], "dnp3"
    )
    assert len(rows) == len(payloads)
    for label, row in zip(labels, rows, strict=True):
        _, _, direction = label.rpartition("/")
        iin = int(row[2], 16) if row[2] else 0
        if direction == "req":
            # DNP3 的异常是应答侧的事：请求与正常请求一模一样，无告警
            assert row[3] == "", f"{label} 带 expert 告警：{row[3]}"
            continue
        assert iin & DNP3_EXCEPTION_CODE, f"{label} 的 IIN 没置错误位"
        assert row[3] == "IIN Abnormality", f"{label} 的告警是 {row[3]!r}"


@pytest.mark.skipif(
    shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过"
)
def test_the_malformed_frames_are_not_dissected_at_all(tmp_path, adapter, ctx, catalog):
    """畸形帧（长度撒谎）在 tshark 眼里根本不是 DNP3 —— 一个 `dnp3.*` 字段都没有。

    ⚠️ 这是本仓选「把长度改**大**」的理由：改大到超过 TCP 载荷时 tshark 的
    预分帧直接不上交 dissector（协议列只剩 TCP、连 expert 都不给），是一个
    纯长度 fault；改**小**则仍被认成 DNP3，但报的是「块 CRC 错」—— 长度
    把块 CRC 切掉了，于是长度故障被伪装成校验和故障，形态反而混了。
    """
    tshark = shutil.which("tshark")
    # 畸形形态不在 catalog 的 variants 里（它是适配器额外提供的形状），
    # 但每条操作都构得出来
    payloads = [
        adapter.build(Operation(op=entry.name, variant=Variant.MALFORMED), ctx).payload
        for entry in catalog.operations.values()
    ]
    assert len(payloads) == catalog.count()
    pcap = tmp_path / "dnp3_malformed.pcap"
    _write_pcap(pcap, payloads)

    rows = _tshark_fields(tshark, pcap, ["frame.number", "_ws.col.Protocol", "dnp3.al.func"], None)
    assert len(rows) == len(payloads)
    assert all(row[1] == "TCP" and row[2] == "" for row in rows), rows
    assert _tshark_fields(tshark, pcap, ["frame.number"], "dnp3") == []


# ---- 场景与数据集 ----


def test_the_demo_scenario_loads(catalog):
    scenario = load_scenario(SCENARIO_PATH, catalog)
    assert scenario.name == "dnp3_demo"
    assert scenario.transport["kind"] == "tcp"
    assert scenario.transport["dport"] == DNP3_PORT
    assert len(scenario.operations) >= 15
    variants = {operation.variant for operation in scenario.operations}
    assert {Variant.NORMAL, Variant.BOUNDARY, Variant.EXCEPTION} <= variants


def test_the_dataset_manifest_lists_the_dnp3_protocol(tmp_path, catalog):
    scenario = load_scenario(SCENARIO_PATH, catalog)
    root = tmp_path / "ds"
    build_dataset(scenario, load_dnp3_adapter(), root, name=scenario.name, mode=MODE_SYNTHETIC)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["protocols"] == ["dnp3"]
    assert manifest["counts"]["legit"] >= 15
    assert manifest["counts"]["abnormal"] >= 1


# ---- CLI ----


def test_cli_generates_and_mutates_a_dnp3_dataset(tmp_path):
    """CLI 的 generate / mutate 对 DNP3 同样跑得通 —— 白名单按协议取。"""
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
            "dnp3",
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
    assert all(entry["protocol"] == "dnp3" for entry in manifest["artifacts"])


def test_cli_catalog_reports_the_dnp3_counts():
    runner = CliRunner()
    result = runner.invoke(app, ["catalog", "--protocol", "dnp3"])
    assert result.exit_code == 0, result.output
    assert "16" in result.stdout
    assert "45" in result.stdout


# ---- 覆盖度 ----


def test_the_dnp3_coverage_meets_the_ci_threshold():
    """覆盖条目数不得低于 CI 门槛（registry 里给 DNP3 定的 40）。"""
    info = get_protocol("dnp3")
    catalog = get_catalog("dnp3")
    assert info.coverage_threshold == 40
    assert catalog.count() == 16
    assert catalog.coverage_count() == 45
    assert catalog.coverage_count() >= info.coverage_threshold
