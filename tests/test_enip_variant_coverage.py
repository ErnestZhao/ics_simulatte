"""ENIP 变体覆盖 —— 规格 §10 指标 13「每个声明的变体都能构建成功」。

catalog 声明 48 个操作 × 各自变体 = 112 组。此前**没有任何测试守住**这条 ——
适配器的构建逻辑若在某个操作的某个变体上崩溃，现有测试不会发现。

本文件补上这条，并把它做成**有牙齿**的版本：

1. 构建不崩，产出非空帧（规格的字面要求）
2. 封装头的 length 字段与实际数据块长度自洽（ENIP 封装层的硬约束）
3. 每一帧都能被 Scapy 的 ENIPTCP 解析（推广规格 §10 指标 7）
4. 响应侧同样能构建
5. **路径的段顺序与段宽度符合 ODVA 的非紧凑形式** —— 类段 8 位、实例段 16 位、
   属性段 16 位，顺序是「类 → 实例 →（可选）属性」。「构建成功」若把路径
   拼错了（段顺序颠倒、宽度用错），字节仍然是合法的一帧，但第三方解出来
   的语义是错的 —— 这条守住**构建得对**。
6. **边界变体真的把路径参数顶到了 catalog 的上界** —— 「构建成功」若被
   静默截断破坏，就不算成功；这条守住 Task 10 的边界顶界约定。
"""

import pytest
from scapy.contrib.enipTCP import ENIPTCP

from icsgen.protocols.base import BuildContext
from icsgen.protocols.enip import epath, framing
from icsgen.protocols.enip.adapter import load_enip_adapter
from icsgen.protocols.registry import get_catalog
from icsgen.spec.model import Operation, Variant

#: CIP 消息在整帧里的偏移：24 字节封装头 + 12 字节 SendRRData 数据块头
CIP_OFFSET = framing.HEADER_LEN + 12

#: 边界变体要顶上界的路径参数（与适配器的约定一致）
PATH_PARAMS = ("class_id", "instance_id", "attribute_id")

#: EPATH 逻辑段的种类 → catalog 参数名
KIND_TO_PARAM = {"class": "class_id", "instance": "instance_id", "attribute": "attribute_id"}

#: ODVA 非紧凑形式下各路径段的取值宽度（位）
EXPECTED_WIDTH = {"class": 8, "instance": 16, "attribute": 16}

#: 路径段的合法顺序：类 → 实例 →（可选）属性
EXPECTED_KINDS = ("class", "instance")
EXPECTED_KINDS_WITH_ATTRIBUTE = ("class", "instance", "attribute")


@pytest.fixture(scope="module")
def adapter():
    return load_enip_adapter()


@pytest.fixture(scope="module")
def catalog():
    return get_catalog("enip")


@pytest.fixture(scope="module")
def ctx():
    return BuildContext(transaction_id=0, unit_id=0xFF, transport="tcp", seed=0)


def _variants(catalog):
    """catalog 里声明的 (操作, 变体) 组合。"""
    for entry in catalog.operations.values():
        for variant in entry.variants:
            yield entry, Variant(variant)


def _path_segments(frame: bytes) -> list[dict]:
    """从整帧里取出 EPATH 并解析成段列表。

    CIP 体的第 0 字节是服务码、第 1 字节是**按字计**的路径长度，
    路径从第 2 字节开始 —— 路径长度是权威的，不靠猜偏移。
    """
    body = frame[CIP_OFFSET:]
    path = body[2 : 2 + body[1] * 2]
    return epath.parse_path(path)


def test_every_declared_variant_can_be_built(adapter, catalog, ctx):
    """每个声明的变体都要能构建成功（规格 §10 指标 13）。

    `params={}` 让适配器用 catalog 的默认值；边界变体的上界由适配器自己顶
    （`plan_variant` 只认布局字段，看不见路径参数）—— 所以这条走得到
    边界顶界那条路径。
    """
    total = 0
    for entry, variant in _variants(catalog):
        total += 1
        op = Operation(op=entry.name, params={}, variant=variant)
        frame = adapter.build(op, ctx)
        assert frame.payload, f"{entry.name}[{variant.value}] 产出了空帧"

        # 封装头的 length 字段必须与实际数据块长度自洽 —— 长度字段撒谎时，
        # 第三方解析器会把下一帧的字节吃进本帧。
        declared = int.from_bytes(frame.payload[2:4], "little")
        assert declared == len(frame.payload) - framing.HEADER_LEN, (
            f"{entry.name}[{variant.value}] 的 length 字段是 {declared}，"
            f"实际数据块 {len(frame.payload) - framing.HEADER_LEN} 字节"
        )

        # 每一帧都要能被第三方解析（规格 §10 指标 7 的推广）
        parsed = ENIPTCP(frame.payload)
        assert parsed.length == len(frame.payload) - framing.HEADER_LEN

        # 响应侧同样要能构建
        response = adapter.build_response(op, ctx)
        assert response is not None, f"{entry.name}[{variant.value}] 没有响应帧"
        assert response.payload, f"{entry.name}[{variant.value}] 产出了空响应帧"

        # 路径的段顺序与段宽度 —— 封装层操作没有 CIP 消息，不查
        if int.from_bytes(frame.payload[0:2], "little") != framing.COMMAND_SEND_RR_DATA:
            continue
        segments = _path_segments(frame.payload)
        kinds = tuple(seg["kind"] for seg in segments)
        assert kinds in (EXPECTED_KINDS, EXPECTED_KINDS_WITH_ATTRIBUTE), (
            f"{entry.name}[{variant.value}] 的路径段顺序是 {kinds}，"
            f"应为 {EXPECTED_KINDS} 或 {EXPECTED_KINDS_WITH_ATTRIBUTE}"
        )
        for seg in segments:
            assert seg["width"] == EXPECTED_WIDTH[seg["kind"]], (
                f"{entry.name}[{variant.value}] 的 {seg['kind']} 段宽度是 "
                f"{seg['width']} 位，应为 {EXPECTED_WIDTH[seg['kind']]} 位"
            )

    assert total == 112, f"变体组合数是 {total}，与 catalog 声明的 112 不符"


def test_boundary_variants_top_the_path_parameters_to_their_maximum(adapter, catalog, ctx):
    """边界变体必须把路径参数顶到 catalog 声明的上界。

    「构建成功」不等于「构建得对」：适配器的边界顶界逻辑若坏掉（例如把
    `instance_id` 从名单里漏掉），构建照样成功 —— 但实例号会停在默认值上，
    边界变体就退化成了普通变体。这条守住 Task 10 的边界顶界约定。

    路径参数不在 catalog 的 `params` 里时（如标签服务、连接管理器服务走
    固定默认路径），本操作没有可顶的路径参数，跳过。
    """
    checked = 0
    for entry in catalog.operations.values():
        if "boundary" not in entry.variants:
            continue
        expected = {}
        for name in PATH_PARAMS:
            schema = entry.params.get(name)
            if isinstance(schema, dict) and "maximum" in schema:
                expected[name] = int(schema["maximum"])
        if not expected:
            continue

        op = Operation(op=entry.name, params={}, variant=Variant("boundary"))
        frame = adapter.build(op, ctx)
        segments = _path_segments(frame.payload)
        got = {
            KIND_TO_PARAM[seg["kind"]]: seg["value"]
            for seg in segments
            if seg["family"] == "logical" and seg["kind"] in KIND_TO_PARAM
        }
        for name, want in expected.items():
            assert got.get(name) == want, (
                f"{entry.name}[boundary] 的 {name} 是 {got.get(name)}，"
                f"应顶到上界 {want}"
            )
        checked += 1

    assert checked == 12, f"核了 {checked} 个有路径参数的边界操作，应为 12"
