"""PROFINET 的操作目录与布局：条目数、覆盖条目数、per-op 传输与布局引用。

本任务只用 pytest 钉三件事（计划 Task 7 Step 1）：

  1. 目录声明 **30** 个操作类型；
  2. 覆盖条目数 = 24 带参 × 3 + 6 无参 × 2 = **84**（门槛 60，余量 24）；
  3. **每个操作都声明自己的 `transports`** —— 不声明就会被按全局传输
     （`[l2, udp]`）乘一遍，84 会变成 168（裁定 P4-10）。

外加一条布局引用完整性断言：每个 op 的 `layout` 必须能在 `layouts.py`
的 `LAYOUTS` 里查到 —— 目录与布局是同一个事实的两份抄本，对不上就是有
一个操作引用了不存在的布局。

⚠️ 帧的实际构造、`icsgen catalog --protocol pnio --count` 与逐字节交叉校验
分属 Task 8（适配器/注册表）与 Task 9（端到端），不在本文件断言。
"""

from __future__ import annotations

from pathlib import Path

from icsgen.protocols.pnio.layouts import LAYOUTS, get_layout
from icsgen.spec.catalog import load_catalog

CATALOG = (
    Path(__file__).resolve().parents[1]
    / "icsgen"
    / "protocols"
    / "pnio"
    / "catalog.yaml"
)

catalog = load_catalog(CATALOG)

#: 规格 §4 的 24 个带参操作名
PARAMETERIZED_OPERATIONS = {
    "pnio.rt3_cyclic_read",
    "pnio.rt3_cyclic_write",
    "pnio.rt3_alarm_high",
    "pnio.rt3_alarm_low",
    "pnio.rt3_alarm_ack",
    "pnio.rt_fragmentation",
    "pnio.rt3_frag_follow",
    "pnio.dcp_identify_response",
    "pnio.dcp_get_request",
    "pnio.dcp_get_response",
    "pnio.dcp_set_request",
    "pnio.ptcp_sync",
    "pnio.ptcp_announce",
    "pnio.ptcp_delay_req",
    "pnio.ptcp_delay_res",
    "pnio.cm_connect",
    "pnio.cm_release",
    "pnio.cm_read",
    "pnio.cm_write",
    "pnio.cm_control",
    "pnio.cm_read_implicit",
    "pnio.ps_read_fparameter",
    "pnio.ps_write_fparameter",
    "pnio.ps_write_multiple",
}

#: 规格 §4 的 6 个无参操作名
BARE_OPERATIONS = {
    "pnio.rt1_cyclic",
    "pnio.rt_class_udp",
    "pnio.dcp_identify_request",
    "pnio.dcp_identify_all",
    "pnio.dcp_set_response",
    "pnio.dcp_hello_request",
}


# ---------------------------------------------------------------- 目录规模


def test_catalog_declares_the_thirty_operations():
    assert len(catalog.operations) == 30


def test_operation_names_match_the_spec():
    assert set(catalog.operations) == (PARAMETERIZED_OPERATIONS | BARE_OPERATIONS)


def test_coverage_count_reaches_the_p4_threshold():
    """24 带参 × 3 + 6 无参 × 2 = 84 —— 门槛 60，余量 24。"""
    assert catalog.coverage_count() == 84
    assert catalog.coverage_count() >= 60


def test_every_operation_declares_its_own_transports():
    """不声明传输就会被按全局传输数乘一遍 —— 覆盖条目数失真。"""
    for name, entry in catalog.operations.items():
        assert entry.transports, name


# ------------------------------------------------------ 变体与带参/无参一致


def test_parameterized_operations_have_three_variants():
    for name in PARAMETERIZED_OPERATIONS:
        entry = catalog.get(name)
        assert entry.variants == ["normal", "boundary", "exception"], name


def test_bare_operations_have_two_variants():
    for name in BARE_OPERATIONS:
        entry = catalog.get(name)
        assert entry.variants == ["normal", "exception"], name
        assert entry.params == {}, name


# -------------------------------------------------------- 传输与层的对应


def test_rpc_and_parameter_block_operations_run_on_udp():
    for name in catalog.operations:
        if name.startswith(("pnio.cm_", "pnio.ps_", "pnio.rt_class_udp")):
            assert catalog.get(name).transports == ["udp"], name


def test_l2_layer_operations_run_on_l2():
    for name in catalog.operations:
        if name.startswith(("pnio.rt3_", "pnio.rt1_", "pnio.rt_fragmentation", "pnio.dcp_", "pnio.ptcp_")):
            assert catalog.get(name).transports == ["l2"], name


# ------------------------------------------------------ 布局引用完整性


def test_every_operation_references_an_existing_layout():
    for entry in catalog.operations.values():
        assert entry.layout in LAYOUTS, f"{entry.name} 引用了不存在的布局 {entry.layout}"
        assert get_layout(entry.layout) is LAYOUTS[entry.layout]


def test_get_layout_raises_for_unknown_name():
    import pytest

    with pytest.raises(KeyError):
        get_layout("no_such_layout")
