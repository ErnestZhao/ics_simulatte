"""ENIP 变异白名单的契约断言（Task 11 修复轮 R1）。

这一份测试钉住的是**「字段在哪些帧里存在」**，不是「字段在哪个偏移」：

- ``address`` 是 CIP **请求路径**里的实例号；CIP 响应根本没有路径
  （响应的结构是「服务码 | 0x80 | 保留 | 通用状态 | 扩展状态大小 | 扩展状态 |
  数据」），所以响应帧的第 42-43 字节是**响应数据载荷**，不是地址。
  修复前 ``address_corrupt`` 改掉的是载荷，字段名与实际改的字节对不上。
- ``min_value`` 是取值下界，**含**下界（候选集是 ``range(min_value, limit)``）。
- Web 层不为具体协议写分支 —— 整个 Web 树（含 ``.js`` / ``.html`` / ``.css``）
  都不该出现 ``enip`` 字样。
- 未知操作的报错要同时给出**出错的 op 名**与**可用 op 的提示**。
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import yaml

from icsgen.codec.mutation import FieldLocation, MutationWhitelist, load_whitelist
from icsgen.mutate.engine import mutate, mutate_frames
from icsgen.protocols.base import BuildContext
from icsgen.protocols.enip import framing
from icsgen.protocols.enip.adapter import load_enip_adapter
from icsgen.protocols.enip.layouts import get_layout
from icsgen.protocols.registry import get_catalog, get_whitelist
from icsgen.spec.loader import ScenarioError, load_scenario
from icsgen.spec.model import Operation, Variant

ROOT = Path(__file__).resolve().parents[1]

#: CIP 消息在整帧里的偏移：24 字节封装头 + 12 字节 SendRRData 数据块头
CIP_OFFSET = framing.HEADER_LEN + 12

#: 实例号在 CIP 请求体里的偏移（路径形态：类段 2 字节 | 实例段 4 字节）
ADDRESS_OFFSET = CIP_OFFSET + 6

#: 复评点名的 8 个 op —— 它们的响应帧是 44–58 字节，第 42-43 字节**落在帧内**，
#: 修复前 ``address_corrupt`` 改掉的是响应数据载荷。
#:
#: ⚠️ 复评报告里第 8 个 op 写作 ``enip.read_modify_write_tag_fragmented``；
#: 本仓 catalog 用的是 ODVA 口径的名字 ``enip.write_tag_structured``
#: （同一个 ``cip_tag_rmw`` 布局，服务码 0x4F）。
AFFECTED_OPS = (
    "enip.get_attribute_single_set",
    "enip.get_attribute_single_all",
    "enip.get_instance_attribute_list",
    "enip.get_instance_attribute_list_all",
    "enip.read_tag",
    "enip.write_tag",
    "enip.read_modify_write_tag",
    "enip.write_tag_structured",
)

#: 会产出响应帧的变体（malformed 变体没有可解析的响应）
RESPONSE_VARIANTS = (Variant.NORMAL, Variant.BOUNDARY, Variant.EXCEPTION)


@pytest.fixture(scope="module")
def adapter():
    return load_enip_adapter()


@pytest.fixture(scope="module")
def whitelist():
    return get_whitelist("enip")


def _build(adapter, op_name: str, variant: Variant = Variant.NORMAL):
    """构建某个 op 某个变体的请求帧与响应帧。"""
    ctx = BuildContext(transaction_id=0, unit_id=0xFF, transport="tcp", seed=0)
    op = Operation(op=op_name, params={}, variant=variant)
    request = adapter.build(op, ctx).payload
    response = adapter.build_response(op, ctx)
    return request, (response.payload if response is not None else None)


# ---- MAJOR-1：address 在响应帧上不成立 ----


@pytest.mark.parametrize("op_name", AFFECTED_OPS)
def test_address_concept_does_not_exist_on_response_frames(op_name, adapter, whitelist):
    """复评点名的 8 个 op：响应帧上 address_corrupt 必须**不生效**。

    逐个 op 覆盖，不是抽样。修复前守卫只看帧首是不是 SendRRData，响应帧
    同样满足，于是 locate 落到第 42-43 字节 —— 那是响应数据载荷。
    """
    _, response = _build(adapter, op_name)
    # 第 42-43 字节确实落在帧内：这正是修复前的踩点现场
    assert len(response) >= ADDRESS_OFFSET + 2, op_name
    assert whitelist.locate("address", response) is None, op_name
    # 规则整体不适用 —— 变异后帧原样不动
    assert mutate(response, ["address_corrupt"], 42, whitelist) == [], op_name


@pytest.mark.parametrize("op_name", AFFECTED_OPS)
def test_address_corrupt_still_applies_to_request_frames(op_name, adapter, whitelist):
    """请求帧上 address_corrupt 仍然生效，且改的是实例号那两字节。"""
    request, _ = _build(adapter, op_name)
    assert whitelist.locate("address", request) == (ADDRESS_OFFSET, 2, "little"), op_name
    results = mutate(request, ["address_corrupt"], 42, whitelist)
    assert len(results) == 1, op_name
    frame = results[0].frames[0]
    assert frame[:ADDRESS_OFFSET] == request[:ADDRESS_OFFSET], op_name
    assert (
        frame[ADDRESS_OFFSET : ADDRESS_OFFSET + 2]
        != request[ADDRESS_OFFSET : ADDRESS_OFFSET + 2]
    ), op_name
    assert frame[ADDRESS_OFFSET + 2 :] == request[ADDRESS_OFFSET + 2 :], op_name


def test_no_response_frame_of_any_operation_exposes_the_address_concept(
    adapter, whitelist
):
    """穷举：任何一个 op 的任何一个变体，响应帧上都没有 address 这个概念。

    逐个 op 的断言之外再加这条全局断言 —— 以后新增 op 时不必记得补名单。
    """
    catalog = get_catalog("enip")
    offenders = []
    for op_name in sorted(catalog.operations):
        for variant in RESPONSE_VARIANTS:
            _, response = _build(adapter, op_name, variant)
            if response is None:
                continue
            if whitelist.locate("address", response) is not None:
                offenders.append((op_name, variant.value))
    assert offenders == []


def test_address_concept_exists_only_on_cip_request_frames(adapter, whitelist):
    """穷举：承载 CIP 的 op 的请求帧上 address 在 42；封装层帧上没有。"""
    catalog = get_catalog("enip")
    for op_name, entry in sorted(catalog.operations.items()):
        request, _ = _build(adapter, op_name)
        located = whitelist.locate("address", request)
        if get_layout(entry.layout).carries_cip:
            assert located == (ADDRESS_OFFSET, 2, "little"), op_name
        else:
            assert located is None, op_name


# ---- MINOR 3.1：min_value 的断言 ----


def test_enip_whitelist_declares_the_min_value_lower_bounds(whitelist):
    """ENIP 白名单声明的取值下界。

    ``min_value`` 与 ``width`` / ``offset`` 是一类的东西（白名单声明的
    字段性质），之前只有后两者有断言。
    """
    assert whitelist.min_value("length") == 0
    assert whitelist.min_value("code") == 1
    assert whitelist.min_value("address") == 0


def test_min_value_is_an_inclusive_lower_bound():
    """下界**含** ``min_value`` 本身 —— 候选集是 ``range(min_value, limit)``。

    用下界 255 的假白名单：候选只有 255 这一个。若实现是「不含下界」，
    候选集为空，规则不适用 —— 不会有任何变异。
    """
    whitelist = MutationWhitelist(
        protocol="demo",
        anchors={"frame": 0},
        fields={
            "code": FieldLocation(
                offset=0, width=1, endian="big", anchor="frame", min_value=255
            )
        },
    )
    results = mutate_frames([b"\x00"], ["func_code_corrupt"], 42, whitelist)
    assert results, "下界若是排他的，候选集为空 —— 不会有变异"
    assert results[0].frames[0][0] == 255


def test_min_value_bounds_the_candidates():
    """篡改后的取值必须落在白名单声明的下界之上。

    用下界 250 的假白名单：下界若没被尊重，候选会掉回 0 附近。
    """
    whitelist = MutationWhitelist(
        protocol="demo",
        anchors={"frame": 0},
        fields={
            "code": FieldLocation(
                offset=0, width=1, endian="big", anchor="frame", min_value=250
            )
        },
    )
    for seed in range(100):
        results = mutate_frames([b"\xff\x01\x03"], ["func_code_corrupt"], seed, whitelist)
        assert results, f"seed {seed} 没有产生变异"
        assert results[0].frames[0][0] >= 250


def test_func_code_mutation_respects_the_declared_lower_bound(adapter, whitelist):
    """真实白名单上：功能码永远不会被改成 0（下界是 1，0 不是有效服务码）。"""
    request, _ = _build(adapter, "enip.get_attribute_single")
    for seed in range(50):
        results = mutate(request, ["func_code_corrupt"], seed, whitelist)
        assert results, f"seed {seed} 没有产生变异"
        assert results[0].frames[0][CIP_OFFSET] != 0, f"seed {seed}"


# ---- MINOR 3.3：Web 零改动（整个 Web 树） ----


def test_web_tree_contains_no_enip_specific_code():
    """Web 层不为具体协议写分支 —— 整个 Web 树里出现 "enip" 就是有人改了 Web。

    扫描范围是 ``icsgen/web`` **整棵树**：``.py`` / ``.js`` / ``.html`` /
    ``.css`` 全都算，大小写不敏感。只扫 ``*.py`` 的话，往 ``app.js`` 里
    注入一个协议分支就能溜过去。
    """
    web_root = ROOT / "icsgen" / "web"
    offenders = []
    scanned = 0
    for path in sorted(web_root.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        scanned += 1
        text = path.read_text(encoding="utf-8", errors="ignore").lower()
        if "enip" in text:
            offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []
    # 扫描必须真的覆盖了 Web 树 —— 否则「零命中」可能只是空扫描的假象
    assert scanned >= 10, f"只扫到了 {scanned} 个文件"


# ---- MINOR 3.4：未知操作的报错 ----


def test_unknown_operation_error_names_the_op_and_the_available_ops(tmp_path):
    """未知 op 的报错要同时给出：出错的 op 名 + 可用 op 的提示。"""
    catalog = get_catalog("enip")
    scenario = tmp_path / "typo.yaml"
    scenario.write_text(
        "name: typo\noperations:\n  - op: enip.read_tagg\n", encoding="utf-8"
    )
    with pytest.raises(ScenarioError) as excinfo:
        load_scenario(scenario, catalog)
    message = str(excinfo.value)
    assert "不存在操作" in message
    mentioned = set(re.findall(r"enip\.[a-z_]+", message))
    # 出错的 op 名在报错里
    assert "enip.read_tagg" in mentioned
    # 提示里给出的 op 名是真的存在的（不是编的）
    real = mentioned & set(catalog.operations)
    assert real, message
    assert "enip.read_tagg" not in real
    # 提示里应当有相近的可用操作
    assert "enip.read_tag" in real, message
def test_a_guard_with_a_mismatched_mask_length_is_rejected_at_load_time(tmp_path):
    """掩码长度与比较长度不一致的白名单**必须在加载期被拒收**。

    守卫的比较是逐字节的 ``zip(chunk, guard.mask, strict=True)`` ——
    长度不一致时若不报错，就会**比一半就不比了**，那个守卫会**恒成立**
    （掩码多出来的字节被静默丢掉，剩下的比上了 → 前提条件被悄悄放宽）。
    内核因此有加载期校验：``mask`` 长度与 ``bytes`` 长度不一致就抛
    ``ValueError``，**加载期就拦下**，而不是留到运行期在某一帧上炸。

    ⚠️ 这条校验此前**没有任何断言守着** —— 把它关掉（改成 ``if False:``）
    全套测试**照样全绿**，而行为确有差异：长度不匹配的白名单从
    「抛可读 ValueError」变成**静默加载成功**。这是复评唯一的「有牙齿的
    断言缺口」。
    """
    path = tmp_path / "whitelist.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "protocol": "enip",
                "anchors": {"frame": 0},
                "fields": {
                    "code": {
                        "offset": 0,
                        "width": 1,
                        "endian": "little",
                        # 掩码 2 字节、比较字节 1 字节 —— 长度不一致
                        "guard": {"offset": 0, "bytes": [0x00], "mask": [0x80, 0xFF]},
                    }
                },
            },
            allow_unicode=True,
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="mask") as excinfo:
        load_whitelist(path)
    assert "bytes" in str(excinfo.value), str(excinfo.value)
