"""catalog 加载与场景校验。"""

import pytest
import yaml

from icsgen.spec.catalog import Catalog, OperationEntry, load_catalog
from icsgen.spec.loader import (
    ScenarioError,
    ScenarioOperationModel,
    load_scenario,
    validate_operations,
)
from icsgen.spec.model import Tier, Variant


def _write(tmp_path, name, content):
    p = tmp_path / name
    p.write_text(yaml.safe_dump(content, allow_unicode=True), encoding="utf-8")
    return p


CATALOG = {
    "protocol": "demo",
    "operations": [
        {
            "name": "demo.read_holding",
            "summary": "读保持寄存器",
            "layout": "fc03",
            "variants": ["normal", "boundary"],
            "params": {
                "quantity": {"type": "integer", "minimum": 1, "maximum": 125, "default": 1}
            },
        }
    ],
}


def test_load_catalog(tmp_path):
    path = _write(tmp_path, "catalog.yaml", CATALOG)
    catalog = load_catalog(path)
    assert catalog.protocol == "demo"
    assert catalog.count() == 1
    entry = catalog.get("demo.read_holding")
    assert entry.layout == "fc03"
    assert entry.params["quantity"]["maximum"] == 125


def test_catalog_unknown_operation_raises(tmp_path):
    path = _write(tmp_path, "catalog.yaml", CATALOG)
    catalog = load_catalog(path)
    with pytest.raises(KeyError, match="不存在操作"):
        catalog.get("demo.nope")


def test_duplicate_operation_name_rejected(tmp_path):
    bad = {
        "protocol": "demo",
        "operations": [CATALOG["operations"][0], CATALOG["operations"][0]],
    }
    path = _write(tmp_path, "catalog.yaml", bad)
    with pytest.raises(ValueError, match="重复"):
        load_catalog(path)


def test_load_scenario_validates_params(tmp_path):
    cat_path = _write(tmp_path, "catalog.yaml", CATALOG)
    catalog = load_catalog(cat_path)
    scn_path = _write(
        tmp_path,
        "scenario.yaml",
        {
            "name": "s1",
            "operations": [{"op": "demo.read_holding", "params": {"quantity": 3}}],
        },
    )
    scenario = load_scenario(scn_path, catalog)
    assert scenario.name == "s1"
    assert scenario.operations[0].params == {"quantity": 3}
    assert scenario.operations[0].tier is Tier.LEGIT


def test_load_scenario_rejects_unknown_op(tmp_path):
    cat_path = _write(tmp_path, "catalog.yaml", CATALOG)
    catalog = load_catalog(cat_path)
    scn_path = _write(
        tmp_path,
        "scenario.yaml",
        {"name": "s1", "operations": [{"op": "demo.unknown"}]},
    )
    with pytest.raises(ScenarioError, match="不存在操作"):
        load_scenario(scn_path, catalog)


def test_load_scenario_rejects_out_of_range_param(tmp_path):
    cat_path = _write(tmp_path, "catalog.yaml", CATALOG)
    catalog = load_catalog(cat_path)
    scn_path = _write(
        tmp_path,
        "scenario.yaml",
        {"name": "s1", "operations": [{"op": "demo.read_holding", "params": {"quantity": 500}}]},
    )
    with pytest.raises(ScenarioError, match="参数校验失败"):
        load_scenario(scn_path, catalog)


def test_load_scenario_rejects_unsupported_variant(tmp_path):
    cat_path = _write(tmp_path, "catalog.yaml", CATALOG)
    catalog = load_catalog(cat_path)
    scn_path = _write(
        tmp_path,
        "scenario.yaml",
        {"name": "s1", "operations": [{"op": "demo.read_holding", "variant": "exception"}]},
    )
    with pytest.raises(ScenarioError, match="不支持的变体"):
        load_scenario(scn_path, catalog)


def test_load_scenario_rejects_unknown_param(tmp_path):
    """catalog 未声明的参数一律拒绝 —— catalog 是操作参数的唯一事实源。"""
    cat_path = _write(tmp_path, "catalog.yaml", CATALOG)
    catalog = load_catalog(cat_path)
    scn_path = _write(
        tmp_path,
        "scenario.yaml",
        {"name": "s1", "operations": [{"op": "demo.read_holding", "params": {"bogus": 1}}]},
    )
    with pytest.raises(ScenarioError, match="参数校验失败"):
        load_scenario(scn_path, catalog)


def test_load_scenario_rejects_tier_variant_conflict(tmp_path):
    """显式 tier 与 variant 冲突时按场景错误报告，而不是逃逸裸 ValueError。"""
    cat_path = _write(tmp_path, "catalog.yaml", CATALOG)
    catalog = load_catalog(cat_path)
    scn_path = _write(
        tmp_path,
        "scenario.yaml",
        {
            "name": "s1",
            "operations": [
                {"op": "demo.read_holding", "variant": "boundary", "tier": "abnormal"}
            ],
        },
    )
    with pytest.raises(ScenarioError, match="冲突"):
        load_scenario(scn_path, catalog)


def test_load_catalog_rejects_unknown_param_type(tmp_path):
    """catalog 里的参数 schema 引用未知类型时报错，而不是逃逸第三方异常。"""
    bad = {
        "protocol": "demo",
        "operations": [
            {
                "name": "demo.read_holding",
                "layout": "fc03",
                "params": {"quantity": {"type": "not-a-real-type"}},
            }
        ],
    }
    path = _write(tmp_path, "catalog.yaml", bad)
    with pytest.raises(ValueError, match="schema 非法"):
        load_catalog(path)


def test_load_catalog_rejects_non_object_param_schema(tmp_path):
    """catalog 里的参数 schema 不是对象时报错。"""
    bad = {
        "protocol": "demo",
        "operations": [
            {
                "name": "demo.read_holding",
                "layout": "fc03",
                "params": {"quantity": "integer"},
            }
        ],
    }
    path = _write(tmp_path, "catalog.yaml", bad)
    with pytest.raises(ValueError, match="必须是对象"):
        load_catalog(path)


def test_validate_operations_reports_unknown_op(tmp_path):
    cat_path = _write(tmp_path, "catalog.yaml", CATALOG)
    catalog = load_catalog(cat_path)
    items = [ScenarioOperationModel(op="demo.unknown")]
    with pytest.raises(ScenarioError, match="不存在操作"):
        validate_operations(catalog, items)


def test_validate_operations_reports_bad_param(tmp_path):
    cat_path = _write(tmp_path, "catalog.yaml", CATALOG)
    catalog = load_catalog(cat_path)
    items = [ScenarioOperationModel(op="demo.read_holding", params={"quantity": 500})]
    with pytest.raises(ScenarioError, match="参数校验失败"):
        validate_operations(catalog, items)


def test_validate_operations_rejects_unsupported_variant(tmp_path):
    cat_path = _write(tmp_path, "catalog.yaml", CATALOG)
    catalog = load_catalog(cat_path)
    items = [ScenarioOperationModel(op="demo.read_holding", variant=Variant.EXCEPTION)]
    with pytest.raises(ScenarioError, match="不支持的变体"):
        validate_operations(catalog, items)


def test_validate_operations_rejects_tier_variant_conflict(tmp_path):
    cat_path = _write(tmp_path, "catalog.yaml", CATALOG)
    catalog = load_catalog(cat_path)
    items = [
        ScenarioOperationModel(op="demo.read_holding", variant=Variant.BOUNDARY, tier=Tier.ABNORMAL)
    ]
    with pytest.raises(ScenarioError, match="冲突"):
        validate_operations(catalog, items)


def test_validate_operations_returns_operations(tmp_path):
    cat_path = _write(tmp_path, "catalog.yaml", CATALOG)
    catalog = load_catalog(cat_path)
    items = [ScenarioOperationModel(op="demo.read_holding", params={"quantity": 3})]
    operations = validate_operations(catalog, items)
    assert len(operations) == 1
    assert operations[0].params == {"quantity": 3}
    assert operations[0].tier is Tier.LEGIT


def test_load_catalog_reads_per_operation_transports(tmp_path):
    """catalog.yaml 里可以逐操作声明传输 —— PROFINET 的每个操作只在一种传输上。"""
    content = {
        "protocol": "demo",
        "transports": ["l2", "udp"],
        "operations": [
            {"name": "demo.l2_op", "layout": "x", "variants": ["normal"], "transports": ["l2"]},
            {"name": "demo.any_op", "layout": "x", "variants": ["normal"]},
        ],
    }
    path = _write(tmp_path, "catalog.yaml", content)
    catalog = load_catalog(path)
    assert catalog.get("demo.l2_op").transports == ["l2"]
    assert catalog.get("demo.any_op").transports is None
    # l2_op 只算 1 条；any_op 按全局两个传输算 2 条
    assert catalog.coverage_count() == 3


def test_coverage_count_uses_each_operation_s_own_transports():
    """操作声明了自己的传输时，按它算 —— 否则 84 会被乘成 168。"""
    catalog = Catalog(
        protocol="pnio",
        transports=("l2", "udp"),
        operations={
            "a": OperationEntry(name="a", layout="x", variants=["normal"], transports=["l2"]),
            "b": OperationEntry(name="b", layout="x", variants=["normal"]),
        },
    )
    # a 声明 l2（1 条）；b 没声明，按目录的两个传输算（2 条）
    assert catalog.coverage_count() == 3


def test_coverage_count_counts_each_declared_transport():
    """一个 op 声明两个传输时按 2 条算。"""
    catalog = Catalog(
        protocol="demo",
        transports=("l2", "udp"),
        operations={
            "a": OperationEntry(name="a", layout="x", variants=["normal"], transports=["l2", "udp"]),
        },
    )
    assert catalog.coverage_count() == 2


def test_load_catalog_rejects_transport_outside_catalog(tmp_path):
    """op 声明的传输必须是目录全局传输的子集。

    传输名写错时覆盖条目数不会失真（只看 len），错误会一路留到生成阶段
    才炸 —— 那时堆栈指向生成器而不是 catalog。
    """
    content = {
        "protocol": "demo",
        "transports": ["l2", "udp"],
        "operations": [
            {"name": "demo.typo_op", "layout": "x", "variants": ["normal"], "transports": ["upd"]},
        ],
    }
    path = _write(tmp_path, "catalog.yaml", content)
    with pytest.raises(ValueError) as excinfo:
        load_catalog(path)
    message = str(excinfo.value)
    assert "demo.typo_op" in message
    assert "upd" in message


def test_load_catalog_rejects_empty_transports(tmp_path):
    """空列表不等于「未声明」—— 它会让覆盖条目数静默少算。

    「忘写」这条路已经被 YAML 里裸写 `transports:`（解析成 None）覆盖，
    所以空列表只能是错误。
    """
    content = {
        "protocol": "demo",
        "transports": ["l2", "udp"],
        "operations": [
            {"name": "demo.empty_op", "layout": "x", "variants": ["normal"], "transports": []},
        ],
    }
    path = _write(tmp_path, "catalog.yaml", content)
    with pytest.raises(ValueError) as excinfo:
        load_catalog(path)
    assert "demo.empty_op" in str(excinfo.value)


def test_load_catalog_rejects_duplicate_transports(tmp_path):
    """重复的传输会重复计数，把覆盖条目数静默抬高。"""
    content = {
        "protocol": "demo",
        "transports": ["l2", "udp"],
        "operations": [
            {"name": "demo.dup_op", "layout": "x", "variants": ["normal"], "transports": ["l2", "l2"]},
        ],
    }
    path = _write(tmp_path, "catalog.yaml", content)
    with pytest.raises(ValueError) as excinfo:
        load_catalog(path)
    assert "demo.dup_op" in str(excinfo.value)


def test_load_catalog_accepts_bare_transports_key(tmp_path):
    """YAML 里裸写 `transports:`（冒号后无值）是「未声明」，不是错误。"""
    p = tmp_path / "catalog.yaml"
    p.write_text(
        "protocol: demo\n"
        "transports: [l2, udp]\n"
        "operations:\n"
        "  - name: demo.bare_op\n"
        "    layout: x\n"
        "    variants: [normal]\n"
        "    transports:\n",
        encoding="utf-8",
    )
    catalog = load_catalog(p)
    assert catalog.get("demo.bare_op").transports is None
    assert catalog.coverage_count() == 2


def test_validate_operations_context_appears_in_message(tmp_path):
    cat_path = _write(tmp_path, "catalog.yaml", CATALOG)
    catalog = load_catalog(cat_path)
    items = [ScenarioOperationModel(op="demo.unknown")]
    with pytest.raises(ScenarioError, match="提交的操作"):
        validate_operations(catalog, items, context="提交的操作")
