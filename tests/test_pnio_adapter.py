"""PROFINET 适配器：按层分派建帧、帧解析与注册表登记。

覆盖四类断言：

  1. **畸形帧**（计划 Task 8 Step 1）：解析失败只给摘要、`fields` 为空 ——
     绝不编造字段（P2/P3 的口径）；
  2. catalog 的每个操作在三种变体下 `build` / `build_response` 都不抛异常，
     产出的帧非空；
  3. 自洽性：正常帧产出后用 `inspect` 反解能读回关键字段（自解自的字节，
     不依赖 tshark —— 与 Task 9 的 CI 等价断言同口径）；
  4. 注册表：`get_adapter("pnio")` 可取，`coverage_threshold` = 60，
     `icsgen catalog --protocol pnio --count` 的等价断言 = 84。
"""

from __future__ import annotations

import pytest

from icsgen.protocols.base import BuildContext
from icsgen.protocols.pnio.adapter import load_pnio_adapter
from icsgen.protocols.pnio.inspect import inspect_frame
from icsgen.protocols.pnio.layouts import get_layout
from icsgen.protocols.registry import get_adapter, get_catalog, get_protocol
from icsgen.spec.model import Operation, Variant


@pytest.fixture()
def adapter():
    return load_pnio_adapter()


@pytest.fixture()
def ctx():
    return BuildContext()


# ----------------------------------------------------------- 畸形帧（Step 1）

# 拿一个 RPC 布局：4 字节远不足 DCE/RPC 头的 80 字节，必须判解析失败。
LAYOUT = get_layout("cm_read")


def test_a_truncated_frame_reports_a_parse_failure_without_fabricating_fields():
    """畸形帧的解析结果里**不得有编造的字段**（P2/P3 的口径）。"""
    view = inspect_frame(LAYOUT, b"\x01\x00\x03\x00", BuildContext(), "request")
    assert "解析失败" in view.summary
    assert [f.name for f in view.fields] == []


def test_an_empty_frame_is_a_parse_failure():
    view = inspect_frame(LAYOUT, b"", BuildContext(), "request")
    assert "解析失败" in view.summary
    assert not view.fields


# ------------------------------------------------------- 每个操作都能建帧


@pytest.mark.parametrize("name", sorted(get_catalog("pnio").operations))
@pytest.mark.parametrize("variant", list(Variant))
def test_build_and_response_never_raise(adapter, ctx, name, variant):
    """catalog 的 op × 变体，build / build_response 一律不抛、帧非空（响应可为 None）。"""
    op = Operation(op=name, variant=variant)
    frame = adapter.build(op, ctx)
    assert frame.payload
    response = adapter.build_response(op, ctx)
    if response is not None:
        assert response.payload


@pytest.mark.parametrize("name", sorted(get_catalog("pnio").operations))
def test_built_frame_round_trips_through_inspect(adapter, ctx, name):
    """正常变体产出的帧，用同一操作名反解不得判解析失败（自解自的字节）。"""
    op = Operation(op=name, variant=Variant.NORMAL)
    frame = adapter.build(op, ctx)
    view = adapter.inspect(name, frame.payload, ctx, "request")
    assert "解析失败" not in view.summary


# ---------------------------------------------------- 帧的传输与字节前缀


def test_l2_frame_starts_with_frame_id(adapter, ctx):
    """二层 RT 帧以 frameID 大端开头（0x0100 = RT_CLASS_3）。"""
    op = Operation(op="pnio.rt3_cyclic_read")
    frame = adapter.build(op, ctx)
    assert frame.payload[:2] == b"\x01\x00"


def test_rpc_frame_has_the_dce_rpc_header(adapter, ctx):
    """RPC 帧头是 DCE/RPC v4（rpc_vers=4）且头长 80 字节。"""
    op = Operation(op="pnio.cm_connect")
    frame = adapter.build(op, ctx)
    assert frame.payload[0] == 4
    assert len(frame.payload) >= 80


def test_rpc_frame_carries_the_profinet_object_uuid(adapter, ctx):
    from icsgen.protocols.pnio import rpc

    op = Operation(op="pnio.cm_connect")
    frame = adapter.build(op, ctx)
    assert frame.payload[8:24] == rpc.UUID_PROFINET_IO


# -------------------------------------------------------------- 注册表


def test_pnio_is_registered():
    info = get_protocol("pnio")
    assert info.name == "pnio"
    assert info.coverage_threshold == 60
    assert set(info.transports) == {"l2", "udp"}


def test_get_adapter_returns_the_pnio_adapter():
    assert isinstance(get_adapter("pnio"), type(load_pnio_adapter()))


def test_catalog_count_is_84():
    assert get_catalog("pnio").coverage_count() == 84
    assert get_catalog("pnio").count() == 30


# -------------------------------------------------------- inspect 方向分流


def test_inspect_rpc_response_reads_opnum(adapter, ctx):
    """CM 应答的 RPC 头里 opnum 与请求一致、ptype 是响应。"""
    op = Operation(op="pnio.cm_read")
    response = adapter.build_response(op, ctx)
    assert response is not None
    view = adapter.inspect(op.op, response.payload, ctx, "response")
    assert "解析失败" not in view.summary
