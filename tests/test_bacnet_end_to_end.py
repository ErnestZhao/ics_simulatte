"""BACnet/IP 端到端：变异白名单、数据集、CLI 与 tshark 交叉校验。

这一份是 BACnet 的收口：白名单 → 生成 → 变异 → 自洽 → tshark 逐字段对拍 →
CLI → 覆盖度，每一环都有断言。

BACnet 与 DNP3 的层次不同（BVLC / NPDU / APDU 三层 + tagged value 参数区），
交叉校验的口径也随之分三重：

| 校验 | 依据 | 落在哪个测试 |
|---|---|---|
| 帧自洽（BVLC 长度、NPDU 形态、APDU 类型） | 自己的 `framing.parse_frame` | 本文件的 CI 断言 |
| 参数落位 | catalog 声明的参数与布局偏移 | 本文件 |
| 线上语义（服务名、对象、取值、错误对） | tshark 的 bvlc / bacnet / bacapp dissector | 本文件的 tshark 断言 |

⚠️ **tshark 交叉校验在 CI 上是跳过的** —— CI 机器上没有 tshark。本机跑得到，
故本机的断言是真跑过的；CI 上它们是 `skip`，由
`test_the_request_parameters_land_where_the_layout_declares` 这条不依赖
tshark 的等价断言兜底。

⚠️ 零 expert 告警这一条**在 BACnet 上比在 DNP3 上弱**，故下面每一段都另外
逐字段比了数字：BACnet/IP 的三层没有任何校验字段，tshark 能报的只有
「长度与内容不符」与「结构越界」两类。端序写反的 REAL、对象类型号写错的
标识符、属性号与应答值类型错配 —— 这三处都能编出一条零告警的帧。
"""

from __future__ import annotations

import json
import re
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any

import pytest
from scapy.all import Ether, IP, UDP, Raw, wrpcap
from typer.testing import CliRunner

from icsgen.cli import app
from icsgen.codec.fields import FIELD_SIZES
from icsgen.generator import MODE_SYNTHETIC, build_dataset
from icsgen.mutate.engine import mutate_frames
from icsgen.protocols.base import BuildContext
from icsgen.protocols.bacnet import framing
from icsgen.protocols.bacnet.adapter import load_bacnet_adapter
from icsgen.protocols.bacnet.layouts import (
    APDU_CONFIRMED_REQUEST,
    APDU_NONE,
    RESPONSE_COMPLEX_ACK,
    RESPONSE_NONE,
    RESPONSE_SIMPLE_ACK,
    get_layout,
    get_shape,
)
from icsgen.protocols.bacnet.mutation import BacnetWhitelist
from icsgen.protocols.registry import get_catalog, get_protocol, get_whitelist
from icsgen.spec.loader import load_scenario
from icsgen.spec.model import Operation, Variant

ROOT = Path(__file__).resolve().parents[1]
SCENARIO_PATH = ROOT / "scenarios" / "bacnet_demo.yaml"

#: BACnet/IP 的 UDP 缺省端口（BACNPI）—— tshark 的 dissector 就挂在它上面，
#: 目的端口写错时它一帧都不解（看着像「tshark 坏了」，实则是端口不对）。
BACNET_PORT = 47808

#: 内核的四条字段类规则（`icsgen/mutate/rules.py`）
KERNEL_CONCEPT_RULES = [
    "func_code_corrupt",
    "length_field_corrupt",
    "address_corrupt",
    "crc_corrupt",
]

#: 内核认得的四个字段概念
CONCEPTS = ("length", "code", "address", "crc")

#: 会话上下文的事务号 —— Invoke ID 只取其**低 8 位**（0x2A = 42），高位是
#: 故意留的：写 0x2A 就验不出「掩码确实生效」
INVOKE_ID = 0x2A
TRANSACTION_ID = 0x100 | INVOKE_ID


@pytest.fixture(scope="module")
def adapter():
    return load_bacnet_adapter()


@pytest.fixture(scope="module")
def ctx():
    return BuildContext(transaction_id=TRANSACTION_ID, transport="udp")


@pytest.fixture(scope="module")
def catalog():
    return get_catalog("bacnet")


# ---- 内部工具 ----


def _defaults_and_maxima(entry) -> tuple[dict[str, Any], dict[str, int], set[str]]:
    """catalog 条目里的缺省值、上界与浮点参数名单（口径同适配器 `_values`）。"""
    defaults: dict[str, Any] = {}
    maxima: dict[str, int] = {}
    floats: set[str] = set()
    for name, spec in entry.params.items():
        if not isinstance(spec, dict):
            continue
        if "default" in spec:
            defaults[name] = spec["default"]
        if "maximum" in spec:
            maxima[name] = int(spec["maximum"])
        if spec.get("type") == "number":
            floats.add(name)
    return defaults, maxima, floats


def _field_spans(fields) -> dict[str, tuple[int, int, str]]:
    """布局字段 → 字段名到 (相对偏移, 字节宽度, 端序)。

    BACnet 的服务参数一律定长（长度 ≤ 4 的非扩展标签 + 定长值），故按声明
    顺序累加宽度就是偏移；`bytes` 字段自带 `count`，其余走内核的宽度表。
    """
    spans: dict[str, tuple[int, int, str]] = {}
    offset = 0
    for field in fields:
        width = field.count if field.type == "bytes" and field.count else FIELD_SIZES[field.type]
        spans[field.name] = (offset, width, field.endian)
        offset += width
    return spans


def _expected_request_bytes(entry, variant: Variant) -> dict[str, bytes]:
    """请求服务参数区里每个取值字段应有的字节 —— 独立于适配器算一遍。

    三条规则各自都有依据（见 `layouts.py` 与 `adapter.py` 的同名说明）：

      · 标量整数：边界变体顶到 catalog 的 `maximum`，正常变体用 `default`；
      · 浮点：由 `framing.real_bytes` 按 **最高位字节在前** 编码（与 DNP3 相反），
        边界变体同样顶到 `maximum`；
      · 对象标识符：边界只顶**实例号**，类型号留在缺省值 —— 类型顶到 1023
        会得到一个 tshark 认不出名目的对象类型（`catalog.yaml` 的说明）。
    """
    defaults, maxima, floats = _defaults_and_maxima(entry)
    spans = _field_spans(get_layout(entry.layout).request)
    shape = get_shape(entry.layout)
    oid_fields = {field_name for _, _, field_name in shape.oids}

    expected: dict[str, bytes] = {}
    for name in entry.params:
        if name in oid_fields or name not in spans:
            continue
        if variant is Variant.BOUNDARY and name in maxima:
            value: Any = maxima[name]
        else:
            value = defaults.get(name)
        if value is None:
            continue
        _, width, endian = spans[name]
        expected[name] = (
            framing.real_bytes(float(value))
            if name in floats
            else int(value).to_bytes(width, endian)
        )

    for type_param, instance_param, field_name in shape.oids:
        if field_name not in spans:
            continue
        object_type = int(defaults.get(type_param, 0))
        instance = int(defaults.get(instance_param, 0))
        if variant is Variant.BOUNDARY:
            ceiling = maxima.get(instance_param, framing.MAX_OBJECT_INSTANCE)
            instance = min(ceiling, framing.MAX_OBJECT_INSTANCE)
        width = spans[field_name][1]
        expected[field_name] = framing.object_identifier(object_type, instance).to_bytes(width, "big")
    return expected


def _params_region(payload: bytes) -> bytes:
    """服务参数区（链路管理报文是 BVLC 之后的管理载荷）。"""
    parsed = framing.parse_frame(payload)
    if parsed["has_npdu"]:
        return bytes(parsed["params"])
    return bytes(parsed["management_data"])


def _frame(adapter, ctx, op_name: str, side: str, variant: Variant = Variant.NORMAL) -> bytes:
    """按 `req` / `res` 取一条帧，`side` 前缀 `exc-` 表示异常变体。"""
    if side.startswith("exc-"):
        side = side.removeprefix("exc-")
        variant = Variant.EXCEPTION
    op = Operation(op=op_name, variant=variant)
    if side == "req":
        return adapter.build(op, ctx).payload
    response = adapter.build_response(op, ctx)
    assert response is not None, f"{op_name}/{variant.value} 没有应答"
    return response.payload


def _answer_service(shape, variant: Variant) -> int:
    """应答侧的服务号 / 功能码 —— 口径照适配器 `build_response`。

    缺省沿用请求侧的服务码；`response_service` 让应答换个号（who-Is 回
    I-Am、Register-Foreign 回 BVLC-Result、Read-BDT 回 Read-BDT-Ack）；
    异常变体的链路管理报文**整个换成 `reject_service`**（Read-BDT 的 Ack
    载荷是表项、没有结果码字段可写非 0，故拒绝形式是另一类管理报文）。
    """
    if variant is Variant.EXCEPTION and shape.reject_service is not None:
        return shape.reject_service
    return shape.response_service if shape.response_service is not None else shape.service


def _service_byte_of(op_name: str, side: str) -> int:
    """该帧里代表「这是哪个服务」的字节应有的值（形态表口径）。

    链路管理报文没有 APDU，那个字节是 **BVLC 功能码**；应答侧的服务号取自
    `_answer_service`。
    """
    shape = get_shape(get_catalog("bacnet").get(op_name).layout)
    if side.endswith("req"):
        return shape.service
    return _answer_service(shape, Variant.EXCEPTION if side.startswith("exc-") else Variant.NORMAL)


def _write_pcap(path: Path, payloads: list[bytes]) -> None:
    """把裸帧封成 Ether / IP / UDP 写 pcap —— **只封包，不解析**。

    每个包用**不同的源端口**：BACnet/IP 一帧一个 UDP 数据报，源端口相同
    时 tshark 会把它们归成同一个会话，排查时看不出谁是谁。
    """
    packets = [
        Ether()
        / IP(src="192.168.1.50", dst="192.168.1.60")
        / UDP(sport=40000 + index, dport=BACNET_PORT)
        / Raw(load=payload)
        for index, payload in enumerate(payloads)
    ]
    wrpcap(str(path), packets)


def _collect(adapter, ctx, catalog, variants: tuple[str, ...]):
    """op × 变体 → [(标签, 帧, parse_frame 结果)]，请求在前应答在后。

    catalog 的变体只有 normal / boundary / exception 三种；畸形形态由适配器
    自己坏 BVLC 长度，对它调 `parse_frame` 会抛错，故不在这里收（见
    `test_the_malformed_variant_lies_only_about_the_bvlc_length`）。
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


def _verbose_fault_counts(tshark: str, pcap: Path, needle: str) -> dict[int, int]:
    """按帧统计 `-V` 全文里出现 `needle` 的次数 —— 每帧一段，`Frame N: ` 起头。

    ⚠️ 为什么不能 `-T fields -e bvlc.length`：Wireshark 4.4 对携带 NPDU 的帧
    把那个 hf 的值写成 **BVLC 头长度 4**，探过：25 字节载荷的帧也回 4，只有
    链路管理报文的帧回真实声明值。声明值本身只在 `-V` 的格式串里 ——
    `BVLC-Length: 4 of 25 bytes (invalid length - expected 17 bytes)`。
    所以「长度字段撒谎」这个形态只能按文本判。
    """
    result = subprocess.run(
        [tshark, "-r", str(pcap), "-V"], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    counts: dict[int, int] = {}
    current = 0
    for line in result.stdout.splitlines():
        match = re.match(r"^Frame (\d+): ", line)
        if match:
            current = int(match.group(1))
            counts.setdefault(current, 0)
            continue
        if needle in line:
            counts[current] = counts.get(current, 0) + 1
    return counts


# ---- 变异白名单 ----


def test_the_bacnet_whitelist_is_registered():
    """BACnet 注册的是**协议自带的**白名单子类，不是内核那个只会查偏移的。

    `code` / `address` 的落点随帧形态漂移（见 `mutation.py` 的模块文档），
    固定偏移的 YAML 语法装不下，故注册表挂的是 `load_bacnet_whitelist`。
    子类只多一个 `locate` 覆写 —— 内核零改动。
    """
    whitelist = get_whitelist("bacnet")
    assert isinstance(whitelist, BacnetWhitelist)
    assert whitelist.protocol == "bacnet"
    assert whitelist.anchors == {"frame": 0}
    # YAML 里只声明了两条：length 有落点，crc 显式写 null（不是漏配）
    assert sorted(whitelist.fields) == ["crc", "length"]
    assert whitelist.fields["crc"] is None
    assert whitelist.min_value("length") == 1


def test_the_length_concept_is_the_bvlc_length(adapter, ctx, catalog):
    """`length` 恒在第 2-3 字节（大端）—— BVLC 是 BACnet/IP 唯一的分帧依据。

    守卫是第 0 字节必须 0x81：UDP 端口可以被改写，不能靠端口判身份，
    否则变异规则会把别的协议的 UDP 载荷也当 BACnet 改。近似的 0x82 同样
    要拒收（守卫比的是整字节值，不是「第一个字节对得上」）。
    """
    whitelist = get_whitelist("bacnet")
    for entry in catalog.operations.values():
        request = adapter.build(Operation(op=entry.name), ctx).payload
        assert whitelist.locate("length", request) == (2, 2, "big"), entry.name
    near_miss = bytes([0x82]) + _frame(adapter, ctx, "bacnet.read_property", "req")[1:]
    for concept in CONCEPTS:
        assert whitelist.locate(concept, near_miss) is None, concept


def test_the_crc_concept_is_declared_absent(adapter, ctx):
    """⚠️ BACnet/IP 的三层没有任何校验字段 —— `crc_corrupt` 对本协议不适用。

    「不适用」与「漏配」的区别在 YAML 里：`crc: null` 是**声明过的缺失**，
    `locate` 返回 None，内核规则跳过而不是改一个不存在的字节。写成某个偏移
    会把 APDU 头的字节当校验和改，产出一堆语义不明却「变异成功」的帧。
    """
    whitelist = get_whitelist("bacnet")
    request = _frame(adapter, ctx, "bacnet.read_property", "req")
    assert whitelist.locate("crc", request) is None
    assert mutate_frames([request], ["crc_corrupt"], 42, whitelist) == []


@pytest.mark.parametrize(
    "op_name,side,offset,reason",
    [
        ("bacnet.read_property", "req", 9, "确认请求多一个最大 APDU 尺寸字节"),
        ("bacnet.read_property", "res", 8, "复杂应答：类型 + Invoke ID + 服务码"),
        ("bacnet.write_property_real", "res", 8, "简单应答同位置"),
        ("bacnet.read_property", "exc-res", 8, "错误应答也是第三个字节"),
        ("bacnet.who_is", "req", 7, "非确认请求没有 Invoke ID"),
        ("bacnet.who_is", "res", 7, "who-Is 的回话是 I-Am，同为非确认请求"),
        ("bacnet.distribute_broadcast_to_network", "req", 11, "路由 NPDU 多 4 字节"),
        ("bacnet.forwarded_npdu", "req", 17, "再多 6 字节原始广播地址"),
        ("bacnet.register_foreign_node", "req", 1, "链路管理报文：功能码就是服务选择"),
        ("bacnet.read_broadcast_distribution_table", "res", 1, "Read-BDT-Ack 同理"),
        ("bacnet.bvlc_result", "req", 1, "BVLC-Result 同理"),
    ],
    ids=[
        "confirmed-req",
        "complex-ack",
        "simple-ack",
        "error-ack",
        "unconfirmed-req",
        "iam-answer",
        "routed",
        "forwarded",
        "management-req",
        "management-ack",
        "bvlc-result",
    ],
)
def test_the_code_offset_follows_the_frame_shape(adapter, ctx, op_name, side, offset, reason):
    """`code` 的落点逐形态核对 —— 这张表就是 `mutation.py` 的分岔清单。

    内核的「一个概念一个偏移」写不出这种条件分派；`locate` 里用的又是
    `framing.parse_frame`，与预览、自洽测试同一个解析器，不另立口径。
    定位到的那一字节必须真的等于形态表声明的服务码 / 功能码，否则偏移
    差一也照样能「变异成功」。
    """
    whitelist = get_whitelist("bacnet")
    frame = _frame(adapter, ctx, op_name, side)
    assert whitelist.locate("code", frame) == (offset, 1, "big"), reason
    assert frame[offset] == _service_byte_of(op_name, side), reason


def test_the_service_code_concept_needs_a_service_code_to_exist(adapter, ctx):
    """没有服务码的 APDU（Reject / Segment-ACK）里 `code` 不适用，不是指到别处。

    本仓不产这两种形态，但 `mutation.py` 的分派表对它们留了洞 —— 用
    `framing` 直接 craft 出来验一下：`_SERVICE_OFFSET` 查不到就是 None。
    """
    whitelist = get_whitelist("bacnet")
    reject = framing.build_frame(framing.build_reject(INVOKE_ID, 0x05))
    segment_ack = framing.build_frame(bytes([framing.APDU_SEGMENT_ACK, INVOKE_ID, 0x00]))
    for frame in (reject, segment_ack):
        assert framing.parse_frame(frame)["apdu_type"] in (
            framing.APDU_REJECT,
            framing.APDU_SEGMENT_ACK,
        )
        assert whitelist.locate("code", frame) is None, frame.hex()
        assert whitelist.locate("length", frame) == (2, 2, "big")


def test_the_address_concept_lands_on_the_low_bytes_of_the_instance(adapter, ctx):
    """`address` 落在参数区第一个 tagged value 的**低 1..2 字节**。

    两处都是被约束出来的，不是随手写的（`mutation.py` 的两个 ⚠️）：

      · tagged value 的宽度随取值变（实例号 1 到 4 字节都可能），故按标签
        里的 LVT 现算，而不是焊在偏移表上；
      · 只改低 2 字节：`_set_field` 的候选集是 `range(min_value, 1 << (8*width))`，
        宽度 4 就是 42 亿个候选。而 4 字节标识符的高 10 位是对象类型 ——
        改低 2 字节正好只动实例号，语义上要的正是「读一个不存在的实例」。

    期望偏移按载荷手算：`body = BVLC(4) + NPDU(2 / 6 / 10) + APDU 头`。
    """
    whitelist = get_whitelist("bacnet")
    expectations = {
        # 确认请求：body 从 10 起，标签 0x0C（[0] 4 字节）→ 值 11..14 的低 2 字节
        ("bacnet.read_property", "req"): (13, 2),
        ("bacnet.read_property", "res"): (12, 2),
        ("bacnet.read_property_multiple", "req"): (13, 2),
        # 非确认请求：body 从 8 起，[0] 3 字节的区间下界 → 9..11 的低 2 字节
        ("bacnet.who_is", "req"): (10, 2),
        # I-Am 用的是应用标签 12（4 字节对象标识符）
        ("bacnet.i_am", "req"): (11, 2),
        # DCC 的第一个 tagged value 是 [0] 1 字节的 duration —— 语义是
        # 「参数区第一个值」，这里就不是对象引用了（模块文档已这么声明）
        ("bacnet.device_communication_control", "req"): (11, 1),
        # 路由与转发形式：body 整体后移
        ("bacnet.distribute_broadcast_to_network", "req"): (14, 2),
        ("bacnet.forwarded_npdu", "req"): (20, 2),
    }
    for (op_name, side), (offset, width) in expectations.items():
        frame = _frame(adapter, ctx, op_name, side)
        assert whitelist.locate("address", frame) == (offset, width, "big"), (op_name, side)

    # 简单应答没有参数、链路管理报文没有对象引用 → 概念不适用
    for op_name in ("bacnet.write_property_real", "bacnet.device_communication_control"):
        assert whitelist.locate("address", _frame(adapter, ctx, op_name, "res")) is None, op_name
    for op_name in ("bacnet.register_foreign_node", "bacnet.bvlc_result"):
        assert whitelist.locate("address", _frame(adapter, ctx, op_name, "req")) is None, op_name


def test_the_kernel_rules_only_touch_the_located_span(adapter, ctx):
    """内核那四条规则在 BACnet 上改的正是白名单定位到的字节，一处不多。

    ⚠️ 末段的等式是 `crc_corrupt` 的口径：加它前后产物**完全相同** ——
    引擎对不适用的规则是直接跳过，而不是产出一条与原帧相同的「变异」。
    """
    whitelist = get_whitelist("bacnet")
    request = _frame(adapter, ctx, "bacnet.read_property", "req")
    spans = {
        "func_code_corrupt": (9, 10),
        "length_field_corrupt": (2, 4),
        "address_corrupt": (13, 15),
    }
    assert set(spans) | {"crc_corrupt"} == set(KERNEL_CONCEPT_RULES)
    for rule, (lo, hi) in spans.items():
        mutated = mutate_frames([request], [rule], 42, whitelist)
        assert len(mutated) == 1, rule
        candidate = mutated[0].frames[0]
        assert len(candidate) == len(request), rule
        assert candidate[lo:hi] != request[lo:hi], f"{rule} 没改到 {lo}:{hi}"
        assert candidate[:lo] == request[:lo], f"{rule} 动了 {lo} 之前的字节"
        assert candidate[hi:] == request[hi:], f"{rule} 动了 {hi} 之后的字节"
    without_crc = mutate_frames([request], list(spans), 42, whitelist)
    assert mutate_frames([request], KERNEL_CONCEPT_RULES, 42, whitelist) == without_crc


def test_only_the_length_mutation_breaks_the_frame_for_our_parser(adapter, ctx):
    """⚠️ 只有 `length` 类变异让自研解析器抛错，`code` / `address` 改的是语义。

    这与 DNP3 正相反：DNP3 的三处变异都会先撞上链路 CRC（变异引擎不重算
    CRC），纯长度 fault 反而要重算 CRC 才现形。BACnet/IP 没有校验字段，
    而变异引擎**不改帧长**，于是：

      · `length_field_corrupt`：声明长度与实际载荷不符 → `parse_frame` 抛错；
      · `func_code_corrupt`：帧仍自洽，只是服务码变成别人 —— 设备侧的
        「不支持该服务」，不是分帧失败；
      · `address_corrupt`：帧仍自洽，实例号变了而**对象类型保留**（低 2
        字节的落点正好只动 22 位实例号段）。

    三种都写进断言，免得后来人误以为「变异产物必须过解析器」是共同要求。
    """
    whitelist = get_whitelist("bacnet")
    request = _frame(adapter, ctx, "bacnet.read_property", "req")
    original = framing.parse_frame(request)
    original_oid = int.from_bytes(_params_region(request)[2:6], "big")
    object_type, original_instance = framing.split_object_identifier(original_oid)

    length_case = mutate_frames([request], ["length_field_corrupt"], 42, whitelist)[0].frames[0]
    with pytest.raises(ValueError, match="BVLC 长度字段与帧内容不符"):
        framing.parse_frame(length_case)

    code_case = mutate_frames([request], ["func_code_corrupt"], 42, whitelist)[0].frames[0]
    changed = framing.parse_frame(code_case)
    assert changed["service"] != original["service"]
    assert changed["bvlc_length"] == len(code_case)

    address_case = mutate_frames([request], ["address_corrupt"], 42, whitelist)[0].frames[0]
    mutated_type, mutated_instance = framing.split_object_identifier(
        int.from_bytes(_params_region(address_case)[2:6], "big")
    )
    assert mutated_instance != original_instance, "address 变异没改到实例号"
    assert mutated_type == object_type, "低 2 字节的落点应当保留对象类型"


# ---- CI 等价断言（不依赖 tshark） ----


def test_every_catalog_operation_and_variant_builds_a_frame(adapter, ctx, catalog):
    """catalog 的每一条覆盖条目都要能构建出自洽的请求与应答。

    自洽的判据（每一处都是 BACnet/IP 的硬条件）：

      · 起始字节 0x81，BVLC 长度字段 == 载荷长度（`parse_frame` 会校验）；
      · `shape.apdu == none` 的操作没有 NPDU，其余必带版本 1 的 NPDU；
      · catalog 的 `func_code`：APDU 类操作是 **APDU 服务码**，链路管理类
        是 **BVLC 功能码**（`catalog.yaml` 顶部声明了这个双语义）；
      · 请求与应答共用一个 Invoke ID（会话配对靠它），非确认服务除外；
      · 应答的服务号 = 形态表的 `response_service`（who-Is 回的是 I-Am）。
    """
    for entry in catalog.operations.values():
        shape = get_shape(entry.layout)
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            request = adapter.build(op, ctx).payload
            parsed = framing.parse_frame(request)
            assert request[0] == framing.BVLC_VERSION, entry.name
            assert parsed["bvlc_length"] == len(request), entry.name
            assert parsed["has_npdu"] is (shape.apdu != APDU_NONE), entry.name
            if parsed["has_npdu"]:
                assert parsed["npdu_version"] == framing.NPDU_VERSION, entry.name
                assert parsed["service"] == entry.func_code, entry.name
            else:
                assert parsed["bvlc_function"] == entry.func_code, entry.name

            response = adapter.build_response(op, ctx)
            if shape.response == RESPONSE_NONE:
                assert response is None, entry.name
                continue
            assert response is not None, entry.name
            answered = framing.parse_frame(response.payload)
            assert answered["bvlc_length"] == len(response.payload), entry.name
            answer_service = _answer_service(shape, Variant(variant))
            if answered["has_npdu"]:
                assert answered["service"] == answer_service, entry.name
                if answered["apdu_type"] != framing.APDU_UNCONFIRMED:
                    assert answered["invoke_id"] == parsed["invoke_id"], entry.name
            else:
                assert answered["bvlc_function"] == answer_service, entry.name


def test_only_confirmed_requests_ask_for_a_reply(adapter, ctx, catalog):
    """NPDU 的 Expecting-Reply 位只对确认请求置 1，应答侧一律 0。

    规范里那位就是在说「我要等一条带同一 Invoke ID 的应答」—— 非确认服务
    没有 Invoke ID，置了位等于许下一个无法兑现的等待；应答自己更不该请人
    回它。tshark 侧的对应字段是 `bacnet.control_expect`。
    """
    for entry in catalog.operations.values():
        shape = get_shape(entry.layout)
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            parsed = framing.parse_frame(adapter.build(op, ctx).payload)
            if not parsed["has_npdu"]:
                continue
            assert parsed["expecting_reply"] is (shape.apdu == APDU_CONFIRMED_REQUEST), entry.name
            response = adapter.build_response(op, ctx)
            if response is None or not parsed["has_npdu"]:
                continue
            answered = framing.parse_frame(response.payload)
            if answered["has_npdu"]:
                assert answered["expecting_reply"] is False, entry.name


def test_the_malformed_variant_lies_only_about_the_bvlc_length(adapter, ctx, catalog):
    """畸形帧的 UDP 载荷一个字节没动，只有第 2-3 字节的声明长了 8。

    这一条是 tshark 那一段的前提：fault 的**唯一来源**是长度字段，故 16 条
    畸形帧在 `-V` 里报的都是同一句 `invalid length`（长度改小会得到另一个
    形态 —— 帧被截，dissector 报的是越界而不是长度谎）。封顶到 0xFFFF：
    长度字段只有 2 字节，回绕会把「长度撒谎」变成「帧变短了」。
    """
    for entry in catalog.operations.values():
        payload = adapter.build(Operation(op=entry.name, variant=Variant.MALFORMED), ctx).payload
        honest = adapter.build(Operation(op=entry.name, variant=Variant.NORMAL), ctx).payload
        declared = struct.unpack(">H", payload[2:4])[0]
        assert payload[:2] == honest[:2] and payload[4:] == honest[4:], entry.name
        assert declared == min(len(honest) + 8, 0xFFFF), entry.name
        assert declared > len(payload), entry.name
        with pytest.raises(ValueError, match="BVLC 长度字段与帧内容不符"):
            framing.parse_frame(payload)


def test_the_request_parameters_land_where_the_layout_declares(adapter, ctx, catalog):
    """帧里的字节必须真的是 catalog 声明的那些参数 —— 逐参数按偏移回读。

    这是 tshark 交叉校验的**等价断言**（CI 上没有 tshark）。只查请求侧：
    应答侧的取值语义（回显什么、简单应答为什么没有参数）在
    `tests/test_bacnet_adapter.py` 里已按黄金字节逐条钉死，这里再抄一遍
    只会得到同一个事实的两个副本。
    """
    checked = 0
    for entry in catalog.operations.values():
        for variant in ("normal", "boundary"):
            if variant not in entry.variants:
                continue
            kind = Variant(variant)
            op = Operation(op=entry.name, variant=kind)
            region = _params_region(adapter.build(op, ctx).payload)
            spans = _field_spans(get_layout(entry.layout).request)
            for name, expected in _expected_request_bytes(entry, kind).items():
                offset, width, _ = spans[name]
                written = region[offset : offset + width]
                checked += 1
                assert written == expected, (
                    f"{entry.name}/{variant} 的 {name}：帧里是 {written.hex()}，期望 {expected.hex()}"
                )
    assert checked > 40, checked  # 每个带参数的条目都真的查到了东西


def test_the_complex_ack_repeats_the_requested_object_and_property(adapter, ctx, catalog):
    """⚠️ 复杂应答回显的请求参数必须与请求**同一个值**（按字段名比，不按位置）。

    RPM 的请求把属性号放在 `prop_tag_N` + `property_N`（0x19 标签），应答放在
    `result_tag_N` + `property_N`（0x29 标签）—— 同一个语义、不同的字节位置，
    所以只能按字段名比字节。这一条盯的是修掉真缺陷 #2 时用的口径：
    「请求问属性 255、应答答属性 85」那种错工具看不出来，人一眼看出不对。
    """
    for entry in catalog.operations.values():
        shape = get_shape(entry.layout)
        if shape.response != RESPONSE_COMPLEX_ACK:
            continue
        layout = get_layout(entry.layout)
        shared = sorted({f.name for f in layout.request} & {f.name for f in layout.response})
        assert shared, entry.name
        for variant in ("normal", "boundary"):
            kind = Variant(variant)
            op = Operation(op=entry.name, variant=kind)
            request = _params_region(adapter.build(op, ctx).payload)
            response = _params_region(adapter.build_response(op, ctx).payload)
            request_spans = _field_spans(layout.request)
            response_spans = _field_spans(layout.response)
            for name in _expected_request_bytes(entry, kind):
                if name not in shared:
                    continue  # 请求独有的参数（如写值）不该出现在应答里
                lo, width, _ = request_spans[name]
                ro, rwidth, _ = response_spans[name]
                assert width == rwidth, f"{entry.name} 的 {name} 两侧宽度不等"
                assert request[lo : lo + width] == response[ro : ro + width], (
                    f"{entry.name}/{variant} 的 {name}：应答回显的不是请求里那个值"
                )


def test_the_simple_ack_carries_no_service_parameters(adapter, ctx, catalog):
    """写、通信控制、重新初始化的**正常**应答是简单应答 —— 参数区必须是空的。

    异常变体的应答是 Error PDU，它带的是错误对而不是服务参数，故不在这里
    查（`test_the_exception_responses_are_read_as_error_pdus` 管那一侧）。
    空参数区同时也是 `address` 概念对简单应答不适用的原因。
    """
    for entry in catalog.operations.values():
        shape = get_shape(entry.layout)
        if shape.response != RESPONSE_SIMPLE_ACK:
            continue
        for variant in ("normal", "boundary"):
            response = adapter.build_response(Operation(op=entry.name, variant=Variant(variant)), ctx)
            assert response is not None, entry.name
            assert _params_region(response.payload) == b"", (
                f"{entry.name}/{variant} 的简单应答多出了参数"
            )


def test_the_routed_forms_carry_the_global_broadcast_npdu(adapter, ctx, catalog):
    """分发与转发两种形式的 NPDU 都是 DNET=0xFFFF / DLEN=0 / Hop=0xFF。

    真帧的 Forwarded-NPDU 与 Distribute-Broadcast 就是这个形式（`framing`
    模块文档），转发形式还要在 BVLC 头与 NPDU 之间带 6 字节原始广播地址。
    """
    routed = 0
    for entry in catalog.operations.values():
        shape = get_shape(entry.layout)
        if not shape.routed:
            continue
        routed += 1
        parsed = framing.parse_frame(adapter.build(Operation(op=entry.name), ctx).payload)
        assert parsed["destination_network"] == framing.GLOBAL_NETWORK, entry.name
        assert parsed["destination_address"] == b"", entry.name
        assert parsed["hop_count"] == framing.DEFAULT_HOP_COUNT, entry.name
        assert parsed["expecting_reply"] is False, entry.name
        if parsed["bvlc_function"] == framing.BVLC_FORWARDED:
            assert parsed["origin_port"] == framing.BACNET_PORT, entry.name
            assert len(bytes(parsed["origin_ip"])) == 4, entry.name
    assert routed == 2, routed
    assert BACNET_PORT == framing.BACNET_PORT, "端口只能有一处事实"


# ---- tshark 交叉校验（CI 上跳过） ----

LEGIT_FIELDS = [
    "frame.number",
    "_ws.col.Protocol",
    "udp.length",
    "bvlc.type",
    "bvlc.function",
    "bacnet.version",
    "bacnet.control",
    "bacnet.control_expect",
    "bacnet.dnet",
    "bacnet.hopc",
    "bacapp.type",
    "bacapp.invoke_id",
    "bacapp.confirmed_service",
    "bacapp.unconfirmed_service",
]

#: APDU 类型（高 4 位）→ tshark 的 `bacapp.type` 枚举值
TSHARK_APDU_TYPES = {
    framing.APDU_CONFIRMED: 0,
    framing.APDU_UNCONFIRMED: 1,
    framing.APDU_SIMPLE_ACK: 2,
    framing.APDU_COMPLEX_ACK: 3,
    framing.APDU_ERROR: 5,
}


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_the_legit_frames_are_dissected_without_a_single_warning(tmp_path, adapter, ctx, catalog):
    """正常 + 边界的全部请求与应答 → 一帧一行、零 expert 告警。

    51 帧 = 31 条请求 + 20 条应答。零告警覆盖了 BACnet/IP 会被 tshark 拦下的
    两类问题（BVLC 长度与实际载荷、tagged value 的构造边界），但**漏得了
    取值类型**（见下面几条），故逐字段比数字的部分一个都不能省。
    """
    tshark = shutil.which("tshark")
    collected = _collect(adapter, ctx, catalog, ("normal", "boundary"))
    assert len(collected) == 51, len(collected)
    pcap = tmp_path / "bacnet_legit.pcap"
    _write_pcap(pcap, [payload for _, payload, _ in collected])

    assert _expert_rows(tshark, pcap) == [], "有 expert 告警（长度不符 / 结构越界）"
    rows = _tshark_fields(tshark, pcap, LEGIT_FIELDS, None)
    assert len(rows) == len(collected), f"解出 {len(rows)} 行，期望 {len(collected)} 行"

    for (label, payload, parsed), row in zip(collected, rows, strict=True):
        values = dict(zip(LEGIT_FIELDS, row, strict=True))
        management = not parsed["has_npdu"]
        assert values["_ws.col.Protocol"] == ("BVLC" if management else "BACnet-APDU"), label
        assert values["bvlc.type"] == "0x81", label
        assert int(values["bvlc.function"], 16) == parsed["bvlc_function"], label
        # UDP 载荷长度是 tshark 自己算的，与 BVLC 声明值一致才算「帧没撒谎」
        assert int(values["udp.length"]) == len(payload) + 8, label
        if management:
            assert values["bacapp.type"] == "", label
            continue
        assert int(values["bacnet.version"]) == framing.NPDU_VERSION, label
        assert int(values["bacnet.control"], 16) == parsed["npdu_control"], label
        assert (values["bacnet.control_expect"] == "True") is parsed["expecting_reply"], label
        assert int(values["bacapp.type"]) == TSHARK_APDU_TYPES[parsed["apdu_type"]], label
        # 应答类 PDU 回显被应答的那个服务码，tshark 与确认请求用同一个字段
        unconfirmed = parsed["apdu_type"] == framing.APDU_UNCONFIRMED
        service_field = "bacapp.unconfirmed_service" if unconfirmed else "bacapp.confirmed_service"
        other_field = "bacapp.confirmed_service" if unconfirmed else "bacapp.unconfirmed_service"
        assert int(values[service_field]) == parsed["service"], label
        assert values[other_field] == "", label
        if parsed["invoke_id"] is None:
            assert values["bacapp.invoke_id"] == "", label
        else:
            assert int(values["bacapp.invoke_id"]) == INVOKE_ID, label
        if parsed["destination_network"] is not None:
            assert int(values["bacnet.dnet"]) == parsed["destination_network"], label
            assert int(values["bacnet.hopc"]) == parsed["hop_count"], label


#: (操作, 变体, 侧) → 期望字段值。全部取自本机 tshark 4.4 对这些帧的实际输出。
VALUE_EXPECTATIONS: list[tuple[str, str, str, dict[str, str]]] = [
    (
        "bacnet.read_property",
        "normal",
        "res",
        {
            "bacapp.type": "3",
            "bacapp.objectType": "2",
            "bacapp.instance_number": "1",
            "bacapp.property_identifier": "85",
            "bacapp.present_value.real": "50",
        },
    ),
    (
        "bacnet.write_property_real",
        "normal",
        "req",
        {
            "bacapp.confirmed_service": "15",
            "bacapp.property_identifier": "85",
            "bacapp.present_value.real": "50",
        },
    ),
    (
        "bacnet.read_property_array",
        "normal",
        "res",
        {
            "bacapp.objectType": "8,0",
            "bacapp.instance_number": "108,1",
            "bacapp.property_identifier": "76",
        },
    ),
    (
        "bacnet.read_property_multiple",
        "normal",
        "res",
        {
            "bacapp.objectType": "1,1",
            "bacapp.instance_number": "101,101",
            "bacapp.property_identifier": "75,85,22",
            "bacapp.present_value.real": "50",
        },
    ),
    (
        "bacnet.read_property_multiple",
        "boundary",
        "res",
        {
            "bacapp.objectType": "1,1",
            "bacapp.instance_number": "4194303,4194303",
            "bacapp.property_identifier": "255,255,255",
        },
    ),
    (
        "bacnet.read_property",
        "boundary",
        "res",
        {
            "bacapp.instance_number": "4194303",
            "bacapp.property_identifier": "255",
            "bacapp.present_value.real": "",
        },
    ),
    (
        "bacnet.who_is",
        "normal",
        "req",
        {
            "bacapp.unconfirmed_service": "8",
            "bacapp.who_is.low_limit": "108",
            "bacapp.who_is.high_limit": "108",
        },
    ),
    (
        "bacnet.who_is",
        "normal",
        "res",
        {
            "bacapp.unconfirmed_service": "0",
            "bacapp.objectType": "8",
            "bacapp.instance_number": "108",
            "bacapp.vendor_identifier": "260",
        },
    ),
    (
        "bacnet.i_am",
        "boundary",
        "req",
        {
            "bacapp.instance_number": "4194303",
            "bacapp.vendor_identifier": "65535",
        },
    ),
    (
        "bacnet.who_has",
        "normal",
        "req",
        {
            "bacapp.unconfirmed_service": "7",
            "bacapp.objectType": "8",
            "bacapp.instance_number": "108",
        },
    ),
    (
        "bacnet.i_have",
        "normal",
        "req",
        {
            "bacapp.unconfirmed_service": "1",
            "bacapp.objectType": "8,5",
            "bacapp.instance_number": "4194303,1",
        },
    ),
]

NUMERIC_FIELDS = [
    "frame.number",
    "bacapp.type",
    "bacapp.unconfirmed_service",
    "bacapp.confirmed_service",
    "bacapp.objectType",
    "bacapp.instance_number",
    "bacapp.property_identifier",
    "bacapp.present_value.real",
    "bacapp.who_is.low_limit",
    "bacapp.who_is.high_limit",
    "bacapp.vendor_identifier",
]


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_the_dissector_reads_the_numbers_we_encoded(tmp_path, adapter, ctx):
    """⚠️ 数字必须被 tshark 解成**同一个数字** —— 零告警不等于数字对。

    这一段是本轮修掉的两个真缺陷的对外口径：

      · **REAL 的端序**：布局里 REAL 是 `bytes,count=4`，`decode → encode`
        往返对它恒等，端序写反（DNP3 是最低位字节在前，BACnet 相反）时帧
        结构全对、一条告警都没有，只是 50.0 变成 2.59e-41。能发现它的只有
        `bacapp.present_value.real` 这个数字。
      · **属性号与应答值类型必须配对**：RPM 用 objectIdentifier(75) 问对象
        标识符、present-value(85) 问 REAL，tshark 因此给出
        `objectType "1,1"` / `instance_number "101,101"` 与 `present_value.real`。
        换成 objectName(77) 会被它按 CHARACTER STRING 解成**空字符串**、
        同样零告警。属性号顶到 255 之后 tshark 不再把它叫 present-value
        （故边界那条的期望值是空串而不是 50）—— 名字由属性号决定，
        这正是「答非所问」在工具里的样子。
    """
    tshark = shutil.which("tshark")
    payloads = [
        _frame(adapter, ctx, op_name, side, Variant(variant))
        for op_name, variant, side, _ in VALUE_EXPECTATIONS
    ]
    labels = [
        f"{op_name[len('bacnet.'):]:32s}{variant:9s}{side}"
        for op_name, variant, side, _ in VALUE_EXPECTATIONS
    ]
    pcap = tmp_path / "bacnet_values.pcap"
    _write_pcap(pcap, payloads)
    rows = _tshark_fields(tshark, pcap, NUMERIC_FIELDS, None)
    assert len(rows) == len(payloads)
    for label, (op_name, _, _, expectations), row in zip(labels, VALUE_EXPECTATIONS, rows, strict=True):
        values = dict(zip(NUMERIC_FIELDS, row, strict=True))
        for field, expected in expectations.items():
            assert values[field] == expected, (
                f"{label}：tshark 把 {field} 读成 {values[field]!r}，我们写的是 {expected!r}"
            )


#: (标签, 操作, 侧, 变体, 期望) —— 链路管理报文的异常形态用 exc- 前缀
MANAGEMENT_CASES: list[tuple[str, str, str, Variant, dict[str, str]]] = [
    ("register/req", "bacnet.register_foreign_node", "req", Variant.NORMAL, {"bvlc.function": "0x05"}),
    ("register/res", "bacnet.register_foreign_node", "res", Variant.NORMAL, {"bvlc.function": "0x00", "bvlc.result": "0x0000"}),
    ("register/NAK", "bacnet.register_foreign_node", "res", Variant.EXCEPTION, {"bvlc.function": "0x00", "bvlc.result": "0x0030"}),
    ("read_bdt/req", "bacnet.read_broadcast_distribution_table", "req", Variant.NORMAL, {"bvlc.function": "0x02"}),
    ("read_bdt/ack", "bacnet.read_broadcast_distribution_table", "res", Variant.NORMAL, {"bvlc.function": "0x03", "bvlc.bdt_ip": "192.168.0.1", "bvlc.bdt_port": "47808", "bvlc.bdt_mask": "ffffff00"}),
    ("read_bdt/ack-boundary", "bacnet.read_broadcast_distribution_table", "res", Variant.BOUNDARY, {"bvlc.function": "0x03", "bvlc.bdt_port": "65535"}),
    ("read_bdt/NAK", "bacnet.read_broadcast_distribution_table", "res", Variant.EXCEPTION, {"bvlc.function": "0x00", "bvlc.result": "0x0020"}),
    ("bvlc_result/ok", "bacnet.bvlc_result", "req", Variant.NORMAL, {"bvlc.function": "0x00", "bvlc.result": "0x0000"}),
    ("bvlc_result/NAK", "bacnet.bvlc_result", "req", Variant.EXCEPTION, {"bvlc.function": "0x00", "bvlc.result": "0x0010"}),
]


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_the_link_management_numbers_survive_the_dissector(tmp_path, adapter, ctx):
    """BDT 表项与结果码：tshark 解出来的就是那三个字段，顺序与数值都不能错。

    ⚠️ Read-BDT-Ack 的载荷顺序是「地址 4 + 端口 2 + 掩码 4」，**前面没有
    结果码**（`layouts._READ_BDT` 的 ⚠️）：把结果码放前面，tshark 会把
    `0000` 当地址头、整个表项错位却不报任何告警。三个 NAK 码同样逐个比
    —— 它们出自真帧（`81000006 0030` / `0020`），是本仓异常形态的依据。
    """
    tshark = shutil.which("tshark")
    fields = [
        "frame.number",
        "bvlc.function",
        "bvlc.result",
        "bvlc.bdt_ip",
        "bvlc.bdt_port",
        "bvlc.bdt_mask",
    ]
    payloads = [
        _frame(adapter, ctx, op_name, side, variant)
        for _, op_name, side, variant, _ in MANAGEMENT_CASES
    ]
    pcap = tmp_path / "bacnet_management.pcap"
    _write_pcap(pcap, payloads)
    rows = _tshark_fields(tshark, pcap, fields, None)
    assert len(rows) == len(payloads)
    for (label, _, _, _, expectations), row in zip(MANAGEMENT_CASES, rows, strict=True):
        values = dict(zip(fields, row, strict=True))
        for field, expected in expectations.items():
            assert values[field] == expected, f"{label} 的 {field}：tshark 读出 {values[field]!r}"
        # BDT 表项只在 Read-BDT-Ack（0x03）里出现，别的管理报文不该解出它
        if values["bvlc.function"] != "0x03":
            assert values["bvlc.bdt_ip"] == "" and values["bvlc.bdt_mask"] == "", label


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_the_exception_responses_are_read_as_error_pdus(tmp_path, adapter, ctx, catalog):
    """异常应答被 tshark 认成 Error PDU，(类, 码) 两个数字按操作对上。

    ⚠️ 错误应答**不产生任何 expert** —— tshark 视之为完全合法的报文，
    故「零告警」在这里帮不上忙，只能比 `bacapp.type`（Error = 5）与那两个
    十进制枚举值。链路管理报文的异常形态（BVLC-Result 带 NAK 码）由上面
    那条测试管，非确认服务根本不产异常应答（适配器测试里钉着）。
    """
    tshark = shutil.which("tshark")
    error_pairs = {
        "bacnet.read_property": ("2", "32"),
        "bacnet.read_property_array": ("2", "32"),
        "bacnet.read_property_multiple": ("2", "32"),
        "bacnet.write_property_real": ("4", "40"),
        "bacnet.write_property_state": ("4", "40"),
        "bacnet.device_communication_control": ("5", "26"),
        "bacnet.reinitialize_device": ("5", "26"),
    }
    collected = _collect(adapter, ctx, catalog, ("exception",))
    assert len(collected) == 19, len(collected)
    pcap = tmp_path / "bacnet_exception.pcap"
    _write_pcap(pcap, [payload for _, payload, _ in collected])
    assert _expert_rows(tshark, pcap) == [], "Error PDU 本来就不该有告警"

    fields = ["frame.number", "bacapp.type", "bacapp.invoke_id", "bacapp.error_class", "bacapp.error_code"]
    rows = _tshark_fields(tshark, pcap, fields, None)
    for (label, _, parsed), row in zip(collected, rows, strict=True):
        values = dict(zip(fields, row, strict=True))
        name, _, direction = label.rpartition("/")
        op_name = f"bacnet.{name}"
        if direction == "req":
            # 异常是应答侧的事：请求与正常请求逐字节相同（适配器测试已钉）
            if not parsed["has_npdu"]:
                assert values["bacapp.type"] == "", f"{label} 是链路管理报文，不该有 APDU"
                continue
            assert values["bacapp.type"] == "0", f"{label} 的请求不该是 Error"
            continue
        if op_name not in error_pairs:
            continue
        assert values["bacapp.type"] == "5", label
        assert values["bacapp.invoke_id"] == str(INVOKE_ID), label
        assert parsed["apdu_type"] == framing.APDU_ERROR, label
        assert (values["bacapp.error_class"], values["bacapp.error_code"]) == error_pairs[op_name], label


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark —— CI 上跳过")
def test_the_malformed_frames_are_read_as_length_faults(tmp_path, adapter, ctx, catalog):
    """畸形帧的 tshark 判据是 `-V` 里的 `invalid length`，16/16 都成立。

    ⚠️ 为什么不用 expert 通道做唯一判据：Wireshark 4.4 只在 16 条里报了 13 条
    —— read_property_array、i_am、i_have 三条它的 dissector 在越界之前就走完
    了自己的流程（长度谎只在格式串里，没有 fault）。那是**工具的边界**，不是
    本仓帧的差别：三条的声明长度同样与实际载荷不符，自研解析器一律拒收。
    故这里以文本判据为主，expert 计数只作下界 —— 将来某个版本报满 16 条
    是改进，不该让本测试变红。
    """
    tshark = shutil.which("tshark")
    payloads = [
        adapter.build(Operation(op=entry.name, variant=Variant.MALFORMED), ctx).payload
        for entry in catalog.operations.values()
    ]
    assert len(payloads) == catalog.count() == 16
    pcap = tmp_path / "bacnet_malformed.pcap"
    _write_pcap(pcap, payloads)

    counts = _verbose_fault_counts(tshark, pcap, "invalid length")
    assert sorted(counts) == list(range(1, len(payloads) + 1))
    assert all(value == 1 for value in counts.values()), counts
    expert = _expert_rows(tshark, pcap)
    assert len(expert) >= 13, len(expert)
    assert all(row[2] == "Malformed Packet (Exception occurred)" for row in expert), expert


# ---- 场景与数据集 ----


def test_the_demo_scenario_loads(catalog):
    scenario = load_scenario(SCENARIO_PATH, catalog)
    assert scenario.name == "bacnet_demo"
    assert scenario.transport["kind"] == "udp"
    assert scenario.transport["dport"] == BACNET_PORT
    # 41 条覆盖条目全在场景里（16 正常 + 15 边界 + 10 异常）
    assert len(scenario.operations) == catalog.coverage_count() == 41
    variants = {operation.variant for operation in scenario.operations}
    assert {Variant.NORMAL, Variant.BOUNDARY, Variant.EXCEPTION} <= variants


def test_the_dataset_manifest_lists_the_bacnet_protocol(tmp_path, catalog):
    scenario = load_scenario(SCENARIO_PATH, catalog)
    root = tmp_path / "ds"
    build_dataset(scenario, load_bacnet_adapter(), root, name=scenario.name, mode=MODE_SYNTHETIC)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["protocols"] == ["bacnet"]
    # tier 由 variant 推导：normal / boundary → legit，exception → abnormal
    assert manifest["counts"]["legit"] == 31
    assert manifest["counts"]["abnormal"] == 10
    assert all(entry["protocol"] == "bacnet" for entry in manifest["artifacts"])


# ---- CLI ----


def test_cli_generates_and_mutates_a_bacnet_dataset(tmp_path):
    """CLI 的 generate / mutate 对 BACnet 同样跑得通 —— 白名单按协议取。

    ⚠️ `--rules all` 里 `crc_corrupt` 一条产物都没有（协议没有校验字段），
    这正是要在 CLI 这一层看到的：不适用 ≠ 失败。
    """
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
            "bacnet",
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
    assert manifest["counts"]["mutated"] > 0
    assert all(entry["protocol"] == "bacnet" for entry in manifest["artifacts"])


def test_cli_catalog_reports_the_bacnet_counts():
    runner = CliRunner()
    result = runner.invoke(app, ["catalog", "--protocol", "bacnet"])
    assert result.exit_code == 0, result.output
    assert "16" in result.stdout
    assert "41" in result.stdout


# ---- 覆盖度 ----


def test_the_bacnet_coverage_meets_the_ci_threshold():
    """覆盖条目数不得低于 CI 门槛（registry 里给 BACnet 定的 36）。"""
    info = get_protocol("bacnet")
    catalog = get_catalog("bacnet")
    assert info.coverage_threshold == 36
    assert catalog.count() == 16
    assert catalog.coverage_count() == 41
    assert catalog.coverage_count() >= info.coverage_threshold
