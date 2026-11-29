"""PROFINET IO 单元测试合集：adapter / catalog / dcp / rpc / rt / self_consistency / server。"""

from __future__ import annotations

import pytest
import struct
import uuid
import socket
from icsgen.protocols.base import BuildContext
from icsgen.protocols.pnio.adapter import load_pnio_adapter
from icsgen.protocols.pnio.inspect import inspect_frame
from icsgen.protocols.pnio.layouts import get_layout, LAYOUTS, LAYER_DCP, LAYER_RPC, LAYER_RT
from icsgen.protocols.registry import get_adapter, get_catalog, get_protocol
from icsgen.spec.model import Operation, Variant
from pathlib import Path
from icsgen.spec.catalog import load_catalog
from icsgen.protocols.pnio import dcp, rt, rpc, server as pnio_server
from typer.testing import CliRunner
from icsgen.cli import app


# ================= 源：tests/test_pnio_adapter.py =================

@pytest.fixture()
def adapter():
    return load_pnio_adapter()

@pytest.fixture()
def ctx():
    return BuildContext()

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

def test_inspect_rpc_response_reads_opnum(adapter, ctx):
    """CM 应答的 RPC 头里 opnum 与请求一致、ptype 是响应。"""
    op = Operation(op="pnio.cm_read")
    response = adapter.build_response(op, ctx)
    assert response is not None
    view = adapter.inspect(op.op, response.payload, ctx, "response")
    assert "解析失败" not in view.summary


# ================= 源：tests/test_pnio_catalog.py =================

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

def test_parameterized_operations_have_three_variants():
    for name in PARAMETERIZED_OPERATIONS:
        entry = catalog.get(name)
        assert entry.variants == ["normal", "boundary", "exception"], name

def test_bare_operations_have_two_variants():
    for name in BARE_OPERATIONS:
        entry = catalog.get(name)
        assert entry.variants == ["normal", "exception"], name
        assert entry.params == {}, name

def test_rpc_and_parameter_block_operations_run_on_udp():
    for name in catalog.operations:
        if name.startswith(("pnio.cm_", "pnio.ps_", "pnio.rt_class_udp")):
            assert catalog.get(name).transports == ["udp"], name

def test_l2_layer_operations_run_on_l2():
    for name in catalog.operations:
        if name.startswith(("pnio.rt3_", "pnio.rt1_", "pnio.rt_fragmentation", "pnio.dcp_", "pnio.ptcp_")):
            assert catalog.get(name).transports == ["l2"], name

def test_every_operation_references_an_existing_layout():
    for entry in catalog.operations.values():
        assert entry.layout in LAYOUTS, f"{entry.name} 引用了不存在的布局 {entry.layout}"
        assert get_layout(entry.layout) is LAYOUTS[entry.layout]

def test_get_layout_raises_for_unknown_name():
    import pytest

    with pytest.raises(KeyError):
        get_layout("no_such_layout")


# ================= 源：tests/test_pnio_dcp.py =================

def test_the_dcp_identify_response_matches_the_verified_golden_bytes():
    """黄金字节是 tshark 实测零告警的那一帧 —— 逐字节钉死。"""
    message = dcp.build_dcp_message(
        service_id=dcp.DCP_SERVICE_IDENTIFY,
        service_type=dcp.DCP_RESPONSE,
        xid=1,
        blocks=(
            dcp.build_block(option=0x02, sub_option=0x02, value=b"device1\x00")
            + dcp.build_block(option=0x02, sub_option=0x03, value=bytes.fromhex("002a0313"))
        ),
    )
    assert message == bytes.fromhex(
        "05010000000100000018" "0202000a00006465766963653100" "020300060000002a0313"
    )

def test_the_dcp_header_is_ten_bytes():
    """DCP 头 10 字节：service_id(1) | service_type(1) | xid(4) | reserved(2) | 长度(2)。"""
    header = dcp.build_dcp_header(
        service_id=dcp.DCP_SERVICE_IDENTIFY, service_type=dcp.DCP_RESPONSE, xid=1
    )
    assert len(header) == 10
    assert header == bytes.fromhex("0501" "00000001" "0000" "0000")

def test_the_dcp_header_is_big_endian():
    """xid 与长度都是大端 —— 写成小端，xid=1 会变成 0x01000000。"""
    header = dcp.build_dcp_header(
        service_id=dcp.DCP_SERVICE_IDENTIFY, service_type=dcp.DCP_RESPONSE, xid=1,
        data_length=0x0018,
    )
    assert header[2:6] == bytes.fromhex("00000001")
    assert header[8:10] == bytes.fromhex("0018")

def test_the_reserved_field_of_the_header_is_two_bytes():
    """reserved 占 **2** 字节 —— 做成 1 字节，整条报文就会错位一字节。

    实测：把这两字节换成 `abcd`，tshark 报 `Reserved: 43981`（= 0xABCD）。
    """
    header = dcp.build_dcp_header(service_id=0x05, service_type=0x01, xid=1)
    assert header[6:8] == b"\x00\x00"

def test_parse_dcp_header_reads_every_field():
    """解析头：六个字段全解出来，值与字节一一对应。"""
    header = dcp.parse_dcp_header(bytes.fromhex("0501" "00000001" "0000" "0018"))
    assert header == {
        "service_id": 0x05,
        "service_type": 0x01,
        "xid": 1,
        "reserved": 0,
        "data_length": 0x18,
    }

def test_parse_dcp_header_rejects_a_short_buffer():
    """不足 10 字节连头都不全 —— 报错，不许解出半截。"""
    with pytest.raises(ValueError, match="不足"):
        dcp.parse_dcp_header(bytes.fromhex("0501000000010000"))

def test_build_dcp_header_rejects_out_of_range_values():
    """长度字段只有 2 字节 —— 越界必须报 ValueError，不能漏出 struct.error。"""
    with pytest.raises(ValueError, match="数据长度"):
        dcp.build_dcp_header(service_id=0x05, service_type=0x01, data_length=0x10000)
    with pytest.raises(ValueError, match="Xid"):
        dcp.build_dcp_header(service_id=0x05, service_type=0x01, xid=0x100000000)
    with pytest.raises(ValueError, match="服务 ID"):
        dcp.build_dcp_header(service_id=0x100, service_type=0x01)

def test_the_dcp_block_length_counts_the_block_info():
    """**F3 实测结论**：`dcp_block_length` **含** 2 字节 BlockInfo。

    NameOfStation 块的值是 8 字节（"device1\\0"），tshark 解出的
    `DCPBlockLength` 是 **10** —— 2（BlockInfo）+ 8（值）。
    """
    block = dcp.build_block(option=0x02, sub_option=0x02, value=b"device1\x00")
    assert block[2:4] == bytes.fromhex("000a")
    assert block == bytes.fromhex("0202" "000a" "0000" "6465766963653100")

def test_the_dcp_block_length_does_not_count_the_option_and_sub_option():
    """`dcp_block_length` **不含** option / sub_option 这两个字节。

    DeviceID 块的整块是 10 字节（2 + 4 + 4），但长度字段只有 6。
    """
    block = dcp.build_block(
        option=0x02, sub_option=0x03, value=bytes.fromhex("002a0313")
    )
    assert len(block) == 10
    assert block[2:4] == bytes.fromhex("0006")

def test_the_dcp_block_header_is_six_bytes():
    """块头 6 字节：option(1) | sub_option(1) | 长度(2) | BlockInfo(2)。"""
    block = dcp.build_block(option=0x02, sub_option=0x02)
    assert len(block) == 6
    assert block == bytes.fromhex("0202" "0002" "0000")

def test_the_dcp_block_info_is_big_endian():
    """BlockInfo 是 2 字节大端 —— 写成小端，0x0100 会变成 0x0001。"""
    block = dcp.build_block(option=0x02, sub_option=0x02, block_info=0x0100)
    assert block[4:6] == bytes.fromhex("0100")

def test_the_dcp_block_info_carries_the_ip_state():
    """IP 参数块的 BlockInfo 是「IP 状态」标志位（1 = IP set）。"""
    block = dcp.build_block(
        option=0x01,
        sub_option=0x02,
        block_info=1,
        value=bytes.fromhex("c0a80002" "ffffff00" "c0a80001"),
    )
    assert block == bytes.fromhex("0102" "000e" "0001" "c0a80002ffffff00c0a80001")

def test_parse_dcp_block_reads_every_field():
    """解析块：长度字段决定了值取多少字节。"""
    block = dcp.parse_block(bytes.fromhex("0202" "000a" "0000" "6465766963653100"))
    assert block == {
        "option": 0x02,
        "sub_option": 0x02,
        "block_length": 0x0A,
        "block_info": 0x00,
        "value": b"device1\x00",
    }

def test_parse_dcp_block_rejects_a_short_buffer():
    """不足 6 字节连块头都不全 —— 报错。"""
    with pytest.raises(ValueError, match="不足"):
        dcp.parse_block(bytes.fromhex("0202000a"))

def test_parse_dcp_block_rejects_a_truncated_value():
    """声明的值长度大于实际字节数 —— 块被截断，必须报错，不许静默返回短值。"""
    with pytest.raises(ValueError, match="截断"):
        dcp.parse_block(bytes.fromhex("0202" "000a" "0000" "6465"))

def test_parse_dcp_block_rejects_a_length_below_the_block_info():
    """长度小于 2 的块连 BlockInfo 都装不下 —— 必须报错。"""
    with pytest.raises(ValueError, match="块长度非法"):
        dcp.parse_block(bytes.fromhex("0202" "0001" "0000" "00"))

def test_build_dcp_block_rejects_an_over_long_value():
    """长度字段只有 2 字节 —— 值最长 65533 字节，超界必须报 ValueError。"""
    with pytest.raises(ValueError, match="过长"):
        dcp.build_block(option=0x02, sub_option=0x02, value=b"\x00" * 0xFFFE)

def test_the_dcp_data_length_counts_all_the_blocks():
    """**F3 实测结论**：`dcp_data_length` = 头之后全部块的字节数 = Σ(4 + BlockLength)。

    黄金帧里是 (4 + 10) + (4 + 6) = 24 = 0x0018 —— tshark 也解出 24。
    """
    message = dcp.build_dcp_message(
        service_id=dcp.DCP_SERVICE_IDENTIFY,
        service_type=dcp.DCP_RESPONSE,
        xid=1,
        blocks=(
            dcp.build_block(option=0x02, sub_option=0x02, value=b"device1\x00")
            + dcp.build_block(option=0x02, sub_option=0x03, value=bytes.fromhex("002a0313"))
        ),
    )
    assert message[8:10] == bytes.fromhex("0018")
    assert len(message) == 10 + 24

def test_build_dcp_message_without_blocks_is_a_bare_header():
    """Hello 请求就是**只有头**的报文：长度字段为 0（tshark 实测零告警）。"""
    message = dcp.build_dcp_message(
        service_id=dcp.DCP_SERVICE_HELLO, service_type=dcp.DCP_REQUEST, xid=1
    )
    assert message == bytes.fromhex("0600" "00000001" "0000" "0000")
    assert len(message) == 10

def test_build_dcp_message_rejects_blocks_that_overflow_the_length_field():
    """长度字段只有 2 字节 —— 块总长超过 65535 必须报错，不能漏出 struct.error。"""
    with pytest.raises(ValueError, match="过长"):
        dcp.build_dcp_message(
            service_id=dcp.DCP_SERVICE_IDENTIFY,
            service_type=dcp.DCP_RESPONSE,
            xid=1,
            blocks=b"\x00" * 0x10000,
        )

def test_parse_dcp_message_splits_the_header_and_the_blocks():
    """解析整条报文：头字段 + 块列表。"""
    message = bytes.fromhex(
        "05010000000100000018" "0202000a00006465766963653100" "020300060000002a0313"
    )
    parsed = dcp.parse_dcp_message(message)
    assert parsed["service_id"] == dcp.DCP_SERVICE_IDENTIFY
    assert parsed["service_type"] == dcp.DCP_RESPONSE
    assert parsed["xid"] == 1
    assert parsed["data_length"] == 24
    assert len(parsed["blocks"]) == 2
    assert parsed["blocks"][0]["value"] == b"device1\x00"
    assert parsed["blocks"][1]["value"] == bytes.fromhex("002a0313")

def test_parse_dcp_message_round_trips_the_golden_frame():
    """构造 → 解析 → 再构造，字节不变。"""
    message = bytes.fromhex(
        "05010000000100000018" "0202000a00006465766963653100" "020300060000002a0313"
    )
    parsed = dcp.parse_dcp_message(message)
    rebuilt = dcp.build_dcp_message(
        service_id=parsed["service_id"],
        service_type=parsed["service_type"],
        xid=parsed["xid"],
        blocks=b"".join(
            dcp.build_block(
                option=block["option"],
                sub_option=block["sub_option"],
                block_info=block["block_info"],
                value=block["value"],
            )
            for block in parsed["blocks"]
        ),
    )
    assert rebuilt == message

def test_parse_dcp_message_rejects_a_truncated_body():
    """声明的数据长度大于实际字节数 —— 报文被截断，必须报错。"""
    with pytest.raises(ValueError, match="截断"):
        dcp.parse_dcp_message(bytes.fromhex("0501" "00000001" "0000" "0018" "0202000a0000"))

def test_parse_dcp_message_rejects_a_body_that_is_not_a_block_sequence():
    """块头不足 6 字节 —— 报文体不是块序列（也不是 Get 报文体），必须报错。"""
    with pytest.raises(ValueError, match="不足"):
        dcp.parse_dcp_message(bytes.fromhex("0500" "00000001" "0000" "0004" "ffff0000"))

def test_parse_dcp_message_ignores_the_bytes_after_the_data_length():
    """`dcp_data_length` 之后的字节（以太网补齐）**必须忽略**。

    二层帧会被补齐到 60 字节 —— 报文解析不能把补齐的零当成块来解。
    """
    message = bytes.fromhex(
        "05010000000100000018" "0202000a00006465766963653100" "020300060000002a0313"
    )
    padded = message + b"\x00" * 12
    parsed = dcp.parse_dcp_message(padded)
    assert len(parsed["blocks"]) == 2
    assert parsed["data_length"] == 24

def test_parse_dcp_message_skips_the_word_alignment_pad_of_an_odd_block():
    """奇数长度值（如真设备 NameOfStation `"%n%n%n "`）的块尾有 1 个
    字对齐 pad —— 它不计入 `block_length`、但计入 `dcp_data_length`，
    下一块必须跳过它。

    字节直接取自真样本 `emrek/Profinet/pro6.pcap` 帧 3（DCP Set 请求），
    tshark 逐块解为 `option=2/qualifier=1` + `option=5/qualifier=0`。
    不依赖 tshark，故 CI 上也会跑（尾巴 #4 的回归护栏）。
    """
    message = bytes.fromhex(
        "0400" "00000001" "0000" "0014"  # Set / Request / xid=1 / 数据长 20
        "0202" "0009" "0001" "256e256e256e20" "00"  # NameOfStation 值 7 字节 + pad
        "0502" "0002" "0000"  # Control / End-Transaction，qualifier 0
    )
    parsed = dcp.parse_dcp_message(message)
    assert parsed["service_id"] == dcp.DCP_SERVICE_SET
    assert parsed["data_length"] == 20
    assert len(parsed["blocks"]) == 2
    name_block, control_block = parsed["blocks"]
    assert (name_block["option"], name_block["sub_option"]) == (2, 2)
    assert name_block["block_length"] == 9  # 2 + 7，不含 pad
    assert name_block["block_info"] == 1  # Set 请求里即 BlockQualifier
    assert name_block["value"] == b"%n%n%n "  # 7 字节，不含尾随 pad
    assert (control_block["option"], control_block["sub_option"]) == (5, 2)
    assert control_block["block_info"] == 0  # End-Transaction 临时语义

def test_build_block_pads_odd_values_so_our_own_parser_reads_them_back():
    """build ↔ parse 对称：奇数长的块必须由 `build_block` 补字对齐 pad。

    P5 Task 5 只改了 parse 侧（跳过 pad）时，本仓自造的「奇数长非末尾块」
    会被**自己的**解析器读成块截断（独立复评登记的重要项）：
    parse 把 pad 后的下一块 option 字节当作长度字段的一部分。
    现在两侧按同一条规则走，真设备的字节形状（规范 §7.3.2.1）也才能
    由本仓生成出来。
    """
    name_value = b"abcd\x00"  # 5 字节，奇数
    device_id = bytes.fromhex("002a0313")
    blocks = dcp.build_block(
        option=0x02, sub_option=0x02, value=name_value
    ) + dcp.build_block(option=0x02, sub_option=0x03, value=device_id)

    # 块头 6 字节 + 5 字节值 + 1 字节 pad = 12；长度字段仍是 2 + 5 = 7
    assert blocks[:12] == bytes.fromhex("0202" "0007" "0000" "6162636400" "00")

    message = dcp.build_dcp_message(
        service_id=dcp.DCP_SERVICE_IDENTIFY,
        service_type=dcp.DCP_RESPONSE,
        xid=1,
        blocks=blocks,
    )
    parsed = dcp.parse_dcp_message(message)
    assert len(parsed["blocks"]) == 2
    # 值保真 round-trip：pad 不属于值
    assert [b["value"] for b in parsed["blocks"]] == [name_value, device_id]
    assert [b["block_length"] for b in parsed["blocks"]] == [7, 6]

def test_build_block_does_not_pad_even_values():
    """偶数长的块一个字节都不多 —— 本仓全部生产路径（adapter 的
    `b"device1\\x00"`、server 的 DeviceID `>HHH`）都是偶数长，故 P4 的
    84 个 pnio 黄金变体逐字节不变。这条是「生成路径字节不许变」的护栏。"""
    block = dcp.build_block(option=0x02, sub_option=0x02, value=b"device1\x00")
    assert block == bytes.fromhex("0202" "000a" "0000" "6465766963653100")
    assert len(block) == 14  # 6 字节头 + 8 字节值，无 pad

    empty = dcp.build_block(option=0x02, sub_option=0x02)
    assert empty == bytes.fromhex("0202" "0002" "0000")

def test_the_dcp_get_request_body_is_four_bytes():
    """Get 请求的报文体是 `option(1) | sub_option(1) | response_delay(2)`。

    缺省 0xFF/0xFF 是 All Selector / ALL Selector —— 真实设备发的形态。
    """
    body = dcp.build_dcp_get_body()
    assert body == bytes.fromhex("ffff0000")
    assert len(body) == dcp.DCP_GET_BODY_LEN == 4

def test_the_dcp_get_request_body_carries_the_selectors():
    """选择器按原样写入 —— Get 请求没有块头那 2 字节。"""
    body = dcp.build_dcp_get_body(option=0x02, sub_option=0x03, response_delay=0x0102)
    assert body == bytes.fromhex("0203" "0102")

def test_the_dcp_get_request_message_is_the_header_plus_the_body():
    """`build_dcp_get_request` 造的是**完整消息**（头 + 报文体）——
    与 `build_dcp_message` 的形态对齐（都返回整条消息）。

    `build_dcp_get_body` 只造报文体；头里 `dcp_data_length` 恒为 4。
    """
    message = dcp.build_dcp_get_request(xid=1)
    assert message == bytes.fromhex("0300" "00000001" "0000" "0004" "ffff0000")
    assert len(message) == dcp.DCP_HEADER_LEN + dcp.DCP_GET_BODY_LEN

def test_the_dcp_get_request_message_carries_the_selectors():
    """选择器与响应延时都进报文体 —— 服务端要按选择器应答。"""
    message = dcp.build_dcp_get_request(
        option=0x02, sub_option=0x03, xid=0x11223344, response_delay=0x0102
    )
    assert message == bytes.fromhex(
        "0300" "11223344" "0000" "0004" "0203" "0102"
    )

def test_parse_dcp_get_body_reads_the_selectors():
    """解析 Get 报文体：option / sub_option / response_delay。"""
    assert dcp.parse_dcp_get_body(bytes.fromhex("02030102")) == {
        "option": 0x02,
        "sub_option": 0x03,
        "response_delay": 0x0102,
    }

def test_parse_dcp_get_body_rejects_a_wrong_length():
    """Get 报文体恒为 4 字节 —— 别的长度不是合法的 Get 报文体，必须报错。"""
    with pytest.raises(ValueError, match="4 字节"):
        dcp.parse_dcp_get_body(bytes.fromhex("020301"))

def test_parse_dcp_get_request_reads_the_selectors():
    """解析**完整** Get 请求消息：头字段 + 选择器。"""
    message = bytes.fromhex("0300" "00000001" "0000" "0004" "02030102")
    parsed = dcp.parse_dcp_get_request(message)
    assert parsed["service_id"] == dcp.DCP_SERVICE_GET
    assert parsed["service_type"] == dcp.DCP_REQUEST
    assert parsed["xid"] == 1
    assert parsed["option"] == 0x02
    assert parsed["sub_option"] == 0x03
    assert parsed["response_delay"] == 0x0102

def test_parse_dcp_get_request_rejects_a_message_that_is_not_a_get_request():
    """不是 Get 请求的报文 —— 报错，不许解出怪东西。"""
    with pytest.raises(ValueError, match="Get 请求"):
        dcp.parse_dcp_get_request(bytes.fromhex("0501" "00000001" "0000" "0000"))

def test_parse_dcp_message_returns_the_get_shape_for_a_get_request():
    """Get **请求**的报文体不是块序列 —— 解析结果**不带 `blocks` 键**。"""
    message = bytes.fromhex("0300" "00000001" "0000" "0004" "ffff0000")
    parsed = dcp.parse_dcp_message(message)
    assert "blocks" not in parsed
    assert parsed["option"] == 0xFF
    assert parsed["sub_option"] == 0xFF
    assert parsed["response_delay"] == 0

def test_parse_dcp_message_rejects_a_get_request_with_a_wrong_body_length():
    """Get 请求的报文体恒为 4 字节 —— 别的长度必须报错，不许按块序列硬解。"""
    with pytest.raises(ValueError, match="4 字节"):
        dcp.parse_dcp_message(bytes.fromhex("0300" "00000001" "0000" "0006" "ffff00000000"))

def test_parse_dcp_message_treats_a_get_response_as_a_block_sequence():
    """Get 的**响应**（service_id=0x03 / service_type=0x01）是块序列形态。

    分派必须按 `(service_id, service_type)` 组合 —— 只看 service_id 会把
    Get 响应错当成 Get 请求。
    """
    message = dcp.build_dcp_message(
        service_id=dcp.DCP_SERVICE_GET,
        service_type=dcp.DCP_RESPONSE,
        xid=1,
        blocks=dcp.build_block(option=0x02, sub_option=0x03, value=bytes.fromhex("002a0313")),
    )
    parsed = dcp.parse_dcp_message(message)
    assert len(parsed["blocks"]) == 1
    assert parsed["blocks"][0]["value"] == bytes.fromhex("002a0313")

def test_the_dcp_service_ids():
    """服务 ID：Get=0x03、Set=0x04、Identify=0x05、Hello=0x06。"""
    assert dcp.DCP_SERVICE_GET == 0x03
    assert dcp.DCP_SERVICE_SET == 0x04
    assert dcp.DCP_SERVICE_IDENTIFY == 0x05
    assert dcp.DCP_SERVICE_HELLO == 0x06

def test_the_dcp_service_types():
    """服务类型：Request=0x00、Response=0x01。"""
    assert dcp.DCP_REQUEST == 0x00
    assert dcp.DCP_RESPONSE == 0x01

def test_the_dcp_block_constants():
    """块常量是 (option, sub_option) 二元组。

    ⚠️ **Device Role 的 sub_option 是 0x04，不是 0x07** —— 0x07 是
    Device Instance。tshark 实测：option=0x02/sub=0x04 解出
    `Suboption: Device Role (4)`，option=0x02/sub=0x07 解出
    `Suboption: Device Instance (7)`。
    """
    assert dcp.DCP_BLOCK_IP_PARAM == (0x01, 0x02)
    assert dcp.DCP_BLOCK_DEVICE_NAME_OF_STATION == (0x02, 0x02)
    assert dcp.DCP_BLOCK_DEVICE_ID == (0x02, 0x03)
    assert dcp.DCP_BLOCK_DEVICE_ROLE == (0x02, 0x04)
    assert dcp.DCP_BLOCK_DEVICE_INSTANCE == (0x02, 0x07)

def test_the_dcp_frame_ids():
    """二层 FrameID：DCP 只走 EtherType 0x8892，帧内第一层用 FrameID 区分服务。"""
    assert dcp.DCP_FRAME_ID_GET_SET == 0xFEFD
    assert dcp.DCP_FRAME_ID_IDENTIFY_REQUEST == 0xFEFE
    assert dcp.DCP_FRAME_ID_IDENTIFY_RESPONSE == 0xFEFF
    assert dcp.DCP_FRAME_ID_HELLO_REQUEST == 0xFEFC
    assert dcp.DCP_ETHERTYPE == 0x8892

def test_the_dcp_frame_ids_have_a_single_source_of_truth():
    """DCP 层的 FrameID **值只在 `rt.py` 定义一份** —— 两份真值来源迟早不同步。

    DCP 层的 FrameID 就是 RT 层的 DCP FrameID（同一张 FrameID 名字表），
    所以 `dcp.py` 只能 import，不许另立一份常量。
    """
    assert dcp.DCP_FRAME_ID_GET_SET == rt.DCP_GET_SET
    assert dcp.DCP_FRAME_ID_IDENTIFY_REQUEST == rt.DCP_IDENTIFY_REQUEST
    assert dcp.DCP_FRAME_ID_IDENTIFY_RESPONSE == rt.DCP_IDENTIFY_RESPONSE
    assert dcp.DCP_FRAME_ID_HELLO_REQUEST == rt.DCP_HELLO_REQUEST

def test_the_dcp_header_length_constant():
    """头长常量与实际构造长度一致 —— 拿它切帧的人靠它。"""
    assert dcp.DCP_HEADER_LEN == 10
    assert len(
        dcp.build_dcp_header(service_id=0x05, service_type=0x01, xid=1)
    ) == dcp.DCP_HEADER_LEN


# ================= 源：tests/test_pnio_rpc.py =================

def test_a_connect_request_carries_the_dce_rpc_stub_and_the_ar_block():
    """Connect 是 opnum 0 —— 承载 ARBlockReq。"""
    frame = rpc.build_dce_rpc_stub(
        opnum=rpc.OPNUM_CONNECT, body=rpc.build_ar_block(ar_uuid=bytes(16))
    )
    parsed = rpc.parse_dce_rpc_stub(frame)
    assert parsed["opnum"] == 0
    assert parsed["ptype"] == 0

def test_the_rpc_header_is_80_bytes_and_starts_with_the_dce_rpc_version():
    """DCE/RPC v4 connectionless 头是 80 字节（DG 布局）。"""
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONNECT)
    assert len(frame) > rpc.RPC_HEADER_LEN
    assert frame[0] == 4  # rpc_vers = 4
    assert frame[1] == rpc.PTYPE_REQUEST  # ptype
    assert frame[4:7] == b"\x00\x00\x00"  # DREP = 大端 / ASCII / IEEE

def test_the_fragment_length_counts_the_stub_and_nothing_else():
    """`fragment_length` = **stub 长度**（NDR 封装 + 块序列），不含 80 字节头。

    这是 tshark 的阈值（实测 `stub-1` 就报 Malformed、`stub` 起正常）与
    Scapy 的 `LenField`（「filled with the size of the payload」）**共同**的口径。
    """
    body = rpc.build_ar_block(ar_uuid=bytes(16), station_name=b"test")
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONNECT, body=body)
    stub_len = len(frame) - rpc.RPC_HEADER_LEN
    assert struct.unpack(">H", frame[74:76])[0] == stub_len

def test_the_rpc_header_is_byte_for_byte_the_scapy_dce_rpc_layout():
    """80 字节头与 Scapy 的 `DceRpc4` **逐字节相同**（含 fragment_length）。"""
    from scapy.contrib.pnio_rpc import ARBlockReq, PNIOServiceReqPDU
    from scapy.layers.dcerpc import DceRpc4

    ar_block = rpc.build_ar_block(ar_uuid=bytes(16), station_name=b"")
    mine = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONNECT, body=ar_block)

    scapy_block = ARBlockReq(
        ARType=1,
        ARUUID=uuid.UUID(bytes=bytes(16)),
        SessionKey=0,
        CMInitiatorMacAdd="00:00:00:00:00:00",
        CMInitiatorObjectUUID=uuid.UUID(bytes=rpc.UUID_IO_DEVICE_INTERFACE),
        CMInitiatorStationName="",
    )
    scapy_frame = bytes(
        DceRpc4(
            ptype=0,
            flags1=rpc.PFC_FLAGS,
            flags2=0,
            endian=0,  # 大端 DREP —— PROFINET 恒为大端
            encoding=0,
            float=0,
            reserved1=0,
            serial_hi=0,
            object=uuid.UUID(bytes=rpc.UUID_PROFINET_IO),
            if_id=uuid.UUID(bytes=rpc.UUID_IO_DEVICE_INTERFACE),
            act_id=uuid.UUID(bytes=bytes(16)),
            server_boot=0,
            if_vers=1,
            seqnum=1,
            opnum=0,
            ihint=0xFFFF,
            ahint=0xFFFF,
            auth_proto=0,
            serial_lo=0,
        )
        / PNIOServiceReqPDU(blocks=[scapy_block])
    )
    assert mine[: rpc.RPC_HEADER_LEN] == scapy_frame[: rpc.RPC_HEADER_LEN]

def test_the_object_uuid_is_the_profinet_io_object_by_default():
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONNECT)
    parsed = rpc.parse_dce_rpc_stub(frame)
    assert parsed["object_id"] == "dea00000-6c97-11d1-8271-00c04e208814"
    assert parsed["interface_id"] == "dea00001-6c97-11d1-8271-00a02442df7d"

def test_a_response_carries_the_status_and_no_args_max():
    """响应方向：第一个 4 字节是 `status`（四个错误码字节），**没有** `args_max`。"""
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONNECT, ptype=rpc.PTYPE_RESPONSE)
    parsed = rpc.parse_dce_rpc_stub(frame)
    assert "status" in parsed
    assert "args_max" not in parsed
    assert parsed["status"] == 0

def test_the_status_is_four_error_code_bytes():
    """`status` 的四个字节是 ErrorCode / ErrorDecode / ErrorCode1 / ErrorCode2。"""
    frame = bytearray(rpc.build_dce_rpc_stub(opnum=0, ptype=rpc.PTYPE_RESPONSE))
    frame[rpc.RPC_HEADER_LEN : rpc.RPC_HEADER_LEN + 4] = b"\x01\x02\x03\x04"
    parsed = rpc.parse_dce_rpc_stub(bytes(frame))
    assert parsed["status"] == 0x01020304
    # 响应方向第一个 4 字节是 status，不是 args_max
    assert frame[rpc.RPC_HEADER_LEN : rpc.RPC_HEADER_LEN + 4] == b"\x01\x02\x03\x04"

def test_a_response_defaults_to_the_controller_interface():
    """响应方向的 interface 槽缺省是**控制器**接口（请求方向才是设备接口）。"""
    response = rpc.build_dce_rpc_stub(opnum=0, ptype=rpc.PTYPE_RESPONSE)
    request = rpc.build_dce_rpc_stub(opnum=0, ptype=rpc.PTYPE_REQUEST)
    assert rpc.parse_dce_rpc_stub(response)["interface_id"] == (
        "dea00002-6c97-11d1-8271-00a02442df7d"
    )
    assert rpc.parse_dce_rpc_stub(request)["interface_id"] == (
        "dea00001-6c97-11d1-8271-00a02442df7d"
    )

def test_the_dead_call_id_parameter_is_gone():
    """DCE/RPC v4 connectionless 头里没有 call id 槽 —— 那个参数是死参数，已删。"""
    with pytest.raises(TypeError):
        rpc.build_dce_rpc_stub(opnum=0, call_id=42)

def test_an_argument_body_shorter_than_announced_is_rejected():
    """报文体被截断（args_len > 实际字节）必须报错，不能静默返回半截。"""
    frame = bytearray(
        rpc.build_dce_rpc_stub(opnum=0, body=rpc.build_ar_block(ar_uuid=bytes(16)))
    )
    struct.pack_into(">I", frame, rpc.RPC_HEADER_LEN + 4, 999)  # args_len
    with pytest.raises(ValueError, match="截断"):
        rpc.parse_dce_rpc_stub(bytes(frame))

def test_an_invalid_block_sequence_is_rejected():
    """块序列不合法时必须报错 —— 块个数要填进 max_count，数错了 tshark 那边是乱码。"""
    with pytest.raises(ValueError):
        rpc.build_dce_rpc_stub(opnum=0, body=b"\x01\x02\x03")
    with pytest.raises(ValueError):
        rpc.build_dce_rpc_stub(
            opnum=0, body=rpc.build_rpc_block(block_type=1, body=b"abcd")[:-1]
        )

def test_an_over_long_stub_is_rejected_with_a_value_error():
    """stub 长到 fragment_length 溢出 u16 时报 ValueError，不能漏出 struct.error。"""
    big = rpc.build_rpc_block(block_type=0x0101, block_version=0x0100, body=b"\x00" * 65533)
    with pytest.raises(ValueError):
        rpc.build_dce_rpc_stub(opnum=0, body=big)

def test_a_block_length_below_two_is_rejected():
    """块长度字段至少要装下 2 字节的版本号。"""
    with pytest.raises(ValueError):
        rpc.parse_rpc_block(b"\x01\x01\x00\x01\x01\x00")

def test_the_uuid_constants_are_the_raw_16_byte_rfc4122_order():
    """UUID 常量是**线上字节序**（RFC 4122 大端），不是 GUID 混合端序。"""
    assert rpc.UUID_PROFINET_IO == bytes.fromhex("dea000006c9711d1827100c04e208814")
    assert rpc.UUID_IO_DEVICE_INTERFACE == bytes.fromhex(
        "dea000016c9711d1827100a02442df7d"
    )
    assert rpc.UUID_IO_CONTROLLER_INTERFACE == bytes.fromhex(
        "dea000026c9711d1827100a02442df7d"
    )
    assert len(rpc.UUID_PROFINET_IO) == 16

def test_a_response_uses_ptype_2():
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONNECT, ptype=rpc.PTYPE_RESPONSE)
    parsed = rpc.parse_dce_rpc_stub(frame)
    assert parsed["ptype"] == rpc.PTYPE_RESPONSE
    assert frame[1] == 2

def test_the_opnum_constants_match_the_measured_semantics():
    assert rpc.OPNUM_CONNECT == 0
    assert rpc.OPNUM_RELEASE == 1
    assert rpc.OPNUM_READ == 2
    assert rpc.OPNUM_WRITE == 3
    assert rpc.OPNUM_CONTROL == 4
    assert rpc.OPNUM_READ_IMPLICIT == 5
    assert rpc.RPC_PORT == 34964

def test_the_opnum_name_table_is_the_tshark_measured_one():
    """opnum 语义表出自 tshark 的 Info 文本（Scapy 里没有这张表）。"""
    assert rpc.OPNUM_NAMES[rpc.OPNUM_CONNECT] == "Connect request, ARBlockReq"
    assert rpc.OPNUM_NAMES[rpc.OPNUM_RELEASE] == "Release request, ARBlockReq"
    assert rpc.OPNUM_NAMES[rpc.OPNUM_READ] == "Read request, ARBlockReq"
    assert rpc.OPNUM_NAMES[rpc.OPNUM_WRITE] == "Write request, ARBlockReq"
    assert rpc.OPNUM_NAMES[rpc.OPNUM_CONTROL] == "Control request, ARBlockReq"
    assert rpc.OPNUM_NAMES[rpc.OPNUM_READ_IMPLICIT] == "Read Implicit request, ARBlockReq"

def test_an_unsupported_ptype_is_rejected():
    with pytest.raises(ValueError, match="ptype"):
        rpc.build_dce_rpc_stub(opnum=0, ptype=11)

def test_a_truncated_stub_is_rejected_instead_of_returning_half_a_frame():
    with pytest.raises(ValueError):
        rpc.parse_dce_rpc_stub(b"\x04\x00")

def test_the_body_survives_a_build_parse_round_trip():
    body = rpc.build_alarm_cr_block()
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONTROL, body=body)
    assert rpc.parse_dce_rpc_stub(frame)["body"] == body

def test_the_uuid_mixed_endian_helper_round_trips():
    """`_uuid_to_bytes_mixed` / `_uuid_from_bytes_mixed` 互逆，且与真设备字节一致。"""
    canonical = rpc.UUID_IO_DEVICE_INTERFACE  # dea00001-6c97-11d1-8271-00a02442df7d
    wire = rpc._uuid_to_bytes_mixed(canonical)
    # 真设备的 if UUID 线上字节（profinet.pcap 实测）
    assert wire.hex() == "0100a0de976cd111827100a02442df7d"
    assert rpc._uuid_from_bytes_mixed(wire) == canonical

def test_build_little_endian_drep_sets_drep_byte_and_mixed_uuid():
    """`drep="little"` → DREP byte0=0x10，UUID 走混合端序。"""
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_READ_IMPLICIT, drep="little")
    assert frame[4] == rpc.DREP_LITTLE == 0x10
    # object UUID 默认 dea00000-…，混合端序线上 = 00 00 a0 de …
    assert frame[8:12] == bytes.fromhex("0000a0de")
    parsed = rpc.parse_dce_rpc_stub(frame)
    assert parsed["drep_mode"] == "little"
    # 解回来的仍是规范字符串（不因为 LE 而变形成 0000a0de-…）
    assert parsed["object_id"] == "dea00000-6c97-11d1-8271-00c04e208814"

def test_big_and_little_drep_round_trip_to_equivalent_logical_fields():
    """同一逻辑字段，大端与小端各生成一次，parse 结果必须等价。

    覆盖 opnum / sequence_number / fragment_length / object_id / interface_id 五项
    —— 这正是 P5 Task 1 Step 1 要求的等价断言。
    """
    body = rpc.build_iocd_read_block(
        seq_num=10,
        ar_uuid=bytes(16),
        api=0,
        slot=0,
        subslot=1,
        index=0xF840,
        record_data_length=32768,
    )
    common = dict(opnum=rpc.OPNUM_READ_IMPLICIT, body=body, sequence_number=7)
    big = rpc.parse_dce_rpc_stub(rpc.build_dce_rpc_stub(drep="big", **common))
    lit = rpc.parse_dce_rpc_stub(rpc.build_dce_rpc_stub(drep="little", **common))
    assert big["drep_mode"] == "big"
    assert lit["drep_mode"] == "little"
    for key in (
        "opnum",
        "sequence_number",
        "fragment_length",
        "object_id",
        "interface_id",
    ):
        assert big[key] == lit[key], f"{key} 两端不等价：big={big[key]!r} lit={lit[key]!r}"
    # 块序列恒为大端：两方向的 body 逐字节相同
    assert big["body"] == lit["body"] == body

def test_the_default_drep_is_still_big_endian():
    """默认路径不变 —— 84 变体黄金快照依赖这一条。"""
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_WRITE)
    assert frame[4] == rpc.DREP_BIG == 0x00
    assert rpc.parse_dce_rpc_stub(frame)["drep_mode"] == "big"

def test_an_invalid_drep_is_rejected():
    with pytest.raises(ValueError, match="drep"):
        rpc.build_dce_rpc_stub(opnum=0, drep="middle")

def test_a_block_header_is_type_length_version():
    """块头：block_type(2) | block_length(2) | version_high(1) | version_low(1)。"""
    block = rpc.build_rpc_block(block_type=0x0101, block_version=0x0100, body=b"\xaa\xbb")
    assert block[:2] == struct.pack(">H", 0x0101)
    assert block[2:4] == struct.pack(">H", 4)  # 2 字节版本 + 2 字节体
    assert block[4:6] == b"\x01\x00"
    assert block[6:] == b"\xaa\xbb"

def test_the_block_length_counts_the_version_bytes_but_not_the_type_and_length():
    """block_length = 版本(2) + 体；**不含** block_type 与长度字段本身。"""
    block = rpc.build_rpc_block(block_type=0x0102, block_version=0x0100, body=b"x" * 10)
    assert struct.unpack(">H", block[2:4])[0] == 12
    assert len(block) == 16

def test_a_block_round_trips():
    block = rpc.build_rpc_block(block_type=0x0103, block_version=0x0100, body=b"hello")
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0103
    assert parsed["block_version"] == 0x0100
    assert parsed["block_length"] == 7
    assert parsed["body"] == b"hello"

def test_a_truncated_block_is_rejected():
    block = rpc.build_rpc_block(block_type=0x0101, body=b"abcd")
    with pytest.raises(ValueError):
        rpc.parse_rpc_block(block[:-1])

def test_an_over_long_block_is_rejected():
    with pytest.raises(ValueError):
        rpc.build_rpc_block(block_type=0x0101, body=b"x" * 0xFFFF)

def test_the_ar_block_carries_the_uuid_the_session_key_and_the_station_name():
    ar_uuid = bytes.fromhex("11111111222233334444555555555555")
    block = rpc.build_ar_block(
        ar_uuid=ar_uuid,
        session_key=0x1234,
        cm_initiator_mac=bytes.fromhex("001122334455"),
        station_name=b"test",
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0101
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)  # ARType
    assert body[2:18] == ar_uuid
    assert body[18:20] == struct.pack(">H", 0x1234)  # SessionKey
    assert body[20:26] == bytes.fromhex("001122334455")
    assert body[26:42] == rpc.UUID_IO_DEVICE_INTERFACE
    assert body[42:46] == struct.pack(">I", 1)  # ARProperties：State = Active
    assert body[46:48] == struct.pack(">H", 1000)  # ActivityTimeoutFactor
    assert body[48:50] == struct.pack(">H", 0x8892)  # UDPRTPort
    assert body[50:52] == struct.pack(">H", 4)  # StationNameLength
    assert body[52:] == b"test"

def test_the_ar_block_is_big_endian_throughout():
    """PROFINET 全链路大端 —— SessionKey / 端口号 / 名字长度都是大端。"""
    block = rpc.build_ar_block(session_key=0x0102, station_name=b"ab")
    body = rpc.parse_rpc_block(block)["body"]
    assert body[18:20] == b"\x01\x02"

def test_the_ar_properties_state_bit_is_the_default():
    block = rpc.build_ar_block()
    body = rpc.parse_rpc_block(block)["body"]
    assert body[42:46] == struct.pack(">I", rpc.AR_PROPERTIES_STATE_ACTIVE)

def test_an_ar_block_with_a_16_byte_uuid_is_accepted_and_a_15_byte_one_is_not():
    rpc.build_ar_block(ar_uuid=bytes(16))
    with pytest.raises(ValueError):
        rpc.build_ar_block(ar_uuid=bytes(15))

def test_the_iocr_block_carries_the_frame_id_and_the_api_list():
    block = rpc.build_iocr_block(
        iocr_reference=1,
        frame_id=0x8000,
        apis=[(0, [(0, 1, 0)], [(0, 0x40, 0)])],
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0102
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)  # IOCRType = Input CR
    assert body[2:4] == struct.pack(">H", 1)  # IOCRReference
    assert body[4:6] == struct.pack(">H", 0x8892)  # LT
    assert body[6:10] == struct.pack(">I", 0)  # IOCRProperties
    assert body[10:12] == struct.pack(">H", 40)  # DataLength
    assert body[12:14] == struct.pack(">H", 0x8000)  # FrameID
    # API 列表在固定部分之后
    api_list = body[38:]
    assert api_list[0:2] == struct.pack(">H", 1)  # NumberOfAPIs
    assert api_list[2:6] == struct.pack(">I", 0)  # API
    assert api_list[6:8] == struct.pack(">H", 1)  # NumberOfIODataObjects
    assert api_list[8:14] == struct.pack(">HHH", 0, 1, 0)  # IODataObject
    assert api_list[14:16] == struct.pack(">H", 1)  # NumberOfIOCS
    assert api_list[16:22] == struct.pack(">HHH", 0, 0x40, 0)  # IOCS

def test_the_iocr_api_items_are_six_bytes_each():
    """IO 数据对象 / IOCS 都是 Slot(2) | Subslot(2) | FrameOffset(2)。"""
    block = rpc.build_iocr_block(apis=[(0, [(1, 2, 3)], [(4, 5, 6)])])
    body = rpc.parse_rpc_block(block)["body"]
    api_list = body[38:]
    assert len(api_list) == 2 + 4 + 2 + 6 + 2 + 6

def test_the_expected_submodule_block_lists_apis_and_submodules():
    block = rpc.build_expected_submodule_block(
        apis=[(0, 1, 0x00000001, 0, [(1, 0x00000002, 0, [(1, 4, 1, 1)])])]
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0104
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)  # NumberOfAPIs
    assert body[2:6] == struct.pack(">I", 0)  # API
    assert body[6:8] == struct.pack(">H", 1)  # SlotNumber
    assert body[8:12] == struct.pack(">I", 0x00000001)  # ModuleIdentNumber
    assert body[12:14] == struct.pack(">H", 0)  # ModuleProperties
    assert body[14:16] == struct.pack(">H", 1)  # NumberOfSubmodules
    assert body[16:18] == struct.pack(">H", 1)  # SubslotNumber
    assert body[18:22] == struct.pack(">I", 0x00000002)  # SubmoduleIdentNumber
    assert body[22:24] == struct.pack(">H", 0)  # SubmoduleProperties
    assert body[24:26] == struct.pack(">H", 1)  # DataDescription = Input
    assert body[26:28] == struct.pack(">H", 4)  # SubmoduleDataLength
    assert body[28] == 1  # LengthIOCS
    assert body[29] == 1  # LengthIOPS

def test_a_submodule_with_input_and_output_writes_two_data_descriptions():
    """子模块属性低两位 = 3（输入+输出）时**要写两条** DataDescription。"""
    block = rpc.build_expected_submodule_block(
        apis=[
            (
                0,
                1,
                0x00000001,
                0,
                [
                    (
                        1,
                        0x00000002,
                        rpc.SUBMODULE_PROPERTIES_TYPE_INPUT_AND_OUTPUT,
                        [(1, 4, 1, 1), (2, 2, 1, 1)],
                    )
                ],
            )
        ]
    )
    body = rpc.parse_rpc_block(block)["body"]
    assert body[22:24] == struct.pack(">H", 0x0003)  # SubmoduleProperties
    assert body[24:26] == struct.pack(">H", 1)  # 第一条：Input
    assert body[26:28] == struct.pack(">H", 4)  # SubmoduleDataLength
    assert body[28] == 1  # LengthIOCS
    assert body[29] == 1  # LengthIOPS
    assert body[30:32] == struct.pack(">H", 2)  # 第二条：Output
    assert body[32:34] == struct.pack(">H", 2)  # SubmoduleDataLength
    assert body[34] == 1  # LengthIOCS
    assert body[35] == 1  # LengthIOPS

def test_a_submodule_with_input_and_output_needs_two_data_descriptions():
    """条数不足两条时必须报错 —— 少写一条，tshark 那边就是 `[Malformed Packet]`。"""
    with pytest.raises(ValueError, match="DataDescription"):
        rpc.build_expected_submodule_block(
            apis=[
                (
                    0,
                    1,
                    0x00000001,
                    0,
                    [(1, 0x00000002, rpc.SUBMODULE_PROPERTIES_TYPE_INPUT_AND_OUTPUT,
                      [(1, 4, 1, 1)])],
                )
            ]
        )

def test_the_alarm_cr_block_carries_the_reference_and_the_tag_headers():
    block = rpc.build_alarm_cr_block(
        local_alarm_reference=0x1234, tag_header_high=0xC000, tag_header_low=0xA000
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0103
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)  # AlarmCRType
    assert body[2:4] == struct.pack(">H", 0x8892)  # LT
    assert body[4:8] == struct.pack(">I", 0)  # AlarmCRProperties
    assert body[8:10] == struct.pack(">H", 1)  # RTATimeoutFactor
    assert body[10:12] == struct.pack(">H", 3)  # RTARetries
    assert body[12:14] == struct.pack(">H", 0x1234)  # LocalAlarmReference
    assert body[14:16] == struct.pack(">H", 0x00C8)  # MaxAlarmDataLength
    assert body[16:18] == struct.pack(">H", 0xC000)
    assert body[18:20] == struct.pack(">H", 0xA000)

def test_the_alarm_cr_properties_bits_are_the_low_two_bits():
    """Transport = bit1、priority = bit0（tshark 实测位序）。"""
    block = rpc.build_alarm_cr_block(
        alarm_cr_properties=rpc.ALARM_CR_PROPERTIES_TRANSPORT_UDP
    )
    body = rpc.parse_rpc_block(block)["body"]
    assert body[4:8] == struct.pack(">I", 0x00000002)

def test_the_ar_properties_bit_positions_are_the_measured_ones():
    """ARProperties 位序出自 tshark 的逐位实测（对 32 个单比特值逐帧对拍）。"""
    assert rpc.AR_PROPERTIES_PULL_MODULE_ALARM_ALLOWED == 1 << 31
    assert rpc.AR_PROPERTIES_STARTUP_MODE_ADVANCED == 1 << 30
    assert rpc.AR_PROPERTIES_COMBINED_OBJECT_CONTAINER == 1 << 29
    assert rpc.AR_PROPERTIES_TIME_AWARE_SYSTEM == 1 << 28
    assert rpc.AR_PROPERTIES_ACKNOWLEDGE_COMPANION_AR == 1 << 11
    assert rpc.AR_PROPERTIES_DEVICE_ACCESS_BY_IO_DEVICE_APP == 1 << 8
    assert rpc.AR_PROPERTIES_PARAMETERIZATION_SERVER_CM_INITIATOR == 1 << 4
    assert rpc.AR_PROPERTIES_SUPERVISOR_TAKEOVER_ALLOWED == 1 << 3
    assert rpc.AR_PROPERTIES_STATE_ACTIVE == 0x001

def test_the_iocr_properties_bit_positions_are_the_measured_ones():
    """MediaRedundancy 在 bit11、RTClass 是 bit3..bit0 —— 逐位实测，不是猜的。"""
    assert rpc.IOCR_PROPERTIES_FULL_SUBFRAME_STRUCTURE == 1 << 31
    assert rpc.IOCR_PROPERTIES_DISTRIBUTED_SUBFRAME_WATCHDOG == 1 << 30
    assert rpc.IOCR_PROPERTIES_FAST_FORWARDING_MAC_ADR == 1 << 29
    assert rpc.IOCR_PROPERTIES_MEDIA_REDUNDANCY == 1 << 11
    assert rpc.IOCR_PROPERTIES_RT_CLASS_MASK == 0x0F

def test_the_alarm_cr_properties_bit_positions_are_the_measured_ones():
    assert rpc.ALARM_CR_PROPERTIES_PRIORITY_LOW_ONLY == 1 << 0
    assert rpc.ALARM_CR_PROPERTIES_TRANSPORT_UDP == 1 << 1

def test_the_read_block_carries_the_ar_uuid_the_api_and_the_index():
    """IODReadReqHeader（0x0009）：`seq(2) | ARUUID(16) | API(4) | slot(2) |
    subslot(2) | pad(2) | index(2) | 记录长度(4) | 填充(24)`。"""
    ar_uuid = bytes.fromhex("11111111222233334444555555555555")
    block = rpc.build_iocd_read_block(
        seq_num=7, ar_uuid=ar_uuid, api=0x0100, slot=1, subslot=2, index=0x8000
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0009
    assert parsed["block_version"] == 0x0100
    body = parsed["body"]
    assert len(body) == 58
    assert body[0:2] == struct.pack(">H", 7)  # 序号
    assert body[2:18] == ar_uuid
    assert body[18:22] == struct.pack(">I", 0x0100)  # API
    assert body[22:24] == struct.pack(">H", 1)  # 槽号
    assert body[24:26] == struct.pack(">H", 2)  # 子槽号
    assert body[26:28] == b"\x00\x00"  # 填充
    assert body[28:30] == struct.pack(">H", 0x8000)  # index
    assert body[30:34] == struct.pack(">I", 0)  # 记录数据长度
    assert body[34:58] == b"\x00" * 24  # 填充

def test_the_write_block_carries_the_record_data_length():
    """IODWriteReqHeader（0x0008）—— 与读块同形，只是块类型不同。"""
    block = rpc.build_iocd_write_block(
        seq_num=1, api=0, slot=0, subslot=1, index=0x0100, record_data_length=4
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0008
    body = parsed["body"]
    assert body[28:30] == struct.pack(">H", 0x0100)
    assert body[30:34] == struct.pack(">I", 4)

def test_the_record_data_travels_after_the_write_block():
    """记录数据**在块之外**（紧跟块）—— 这是 Scapy 与 tshark 的一致口径。"""
    record = b"\xde\xad\xbe\xef"
    frame = rpc.build_dce_rpc_stub(
        opnum=rpc.OPNUM_WRITE,
        body=rpc.build_iocd_write_block(record_data_length=len(record)),
        record_data=record,
    )
    parsed = rpc.parse_dce_rpc_stub(frame)
    assert parsed["body"] == rpc.build_iocd_write_block(record_data_length=len(record))
    assert frame.endswith(record)
    assert parsed["args_len"] == len(parsed["body"]) + len(record)

def test_the_write_multiple_block_wraps_the_inner_write_blocks():
    """写多帧：外层块（index = 0xe040）+ 若干条 IODWriteReq 块。"""
    inner = rpc.build_iocd_write_block(seq_num=1, index=0x0100, record_data_length=4)
    block = rpc.build_iocd_write_multiple_block(records=[inner])
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0008
    body = parsed["body"]
    assert len(body) == 58
    assert body[28:30] == struct.pack(">H", 0xE040)  # index = MultipleWrite
    assert body[30:34] == struct.pack(">I", len(inner))  # 记录长度 = 内层块的总长
    # 内层块紧跟在外层块之后
    assert block[len(block) - len(inner):] == inner

def test_the_write_multiple_block_needs_at_least_one_record():
    with pytest.raises(ValueError):
        rpc.build_iocd_write_multiple_block(records=[])

def test_the_control_block_type_follows_the_control_command():
    """块类型由 ControlCommand 的位决定（0x0110~0x0118）。"""
    assert (
        rpc.parse_rpc_block(
            rpc.build_iocd_control_block(control_command=rpc.CONTROL_COMMAND_PRM_END)
        )["block_type"]
        == 0x0110
    )
    assert (
        rpc.parse_rpc_block(
            rpc.build_iocd_control_block(
                control_command=rpc.CONTROL_COMMAND_APPLICATION_READY
            )
        )["block_type"]
        == 0x0112
    )
    assert (
        rpc.parse_rpc_block(
            rpc.build_iocd_control_block(control_command=rpc.CONTROL_COMMAND_RELEASE)
        )["block_type"]
        == 0x0114
    )
    assert (
        rpc.parse_rpc_block(
            rpc.build_iocd_control_block(
                control_command=rpc.CONTROL_COMMAND_READY_FOR_RT_CLASS_3
            )
        )["block_type"]
        == 0x0117
    )
    assert (
        rpc.parse_rpc_block(
            rpc.build_iocd_control_block(control_command=rpc.CONTROL_COMMAND_PRM_BEGIN)
        )["block_type"]
        == 0x0118
    )

def test_the_plug_variants_carry_the_alarm_sequence_number():
    """Plug 变体（0x0111 / 0x0113）才带 AlarmSequenceNumber。"""
    plug = rpc.build_iocd_control_block(
        control_command=rpc.CONTROL_COMMAND_PRM_END, alarm_sequence_number=5
    )
    assert rpc.parse_rpc_block(plug)["block_type"] == 0x0111
    plain = rpc.build_iocd_control_block(
        control_command=rpc.CONTROL_COMMAND_PRM_END
    )
    assert rpc.parse_rpc_block(plain)["block_type"] == 0x0110

def test_the_control_block_carries_the_ar_uuid_the_command_and_the_properties():
    """控制块体：`pad(2) | ARUUID(16) | SessionKey(2) | AlarmSeq(2) |
    ControlCommand(2) | ControlBlockProperties(2)`。"""
    ar_uuid = bytes.fromhex("11111111222233334444555555555555")
    block = rpc.build_iocd_control_block(
        ar_uuid=ar_uuid,
        session_key=0x1234,
        control_command=rpc.CONTROL_COMMAND_APPLICATION_READY,
        control_block_properties=0x0001,
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0112
    assert parsed["block_length"] == 28  # 版本(2) + 体(26)
    body = parsed["body"]
    assert body[0:2] == b"\x00\x00"  # 保留
    assert body[2:18] == ar_uuid
    assert body[18:20] == struct.pack(">H", 0x1234)  # SessionKey
    assert body[20:22] == struct.pack(">H", 0)  # AlarmSequenceNumber
    assert body[22:24] == struct.pack(">H", 0x0002)  # ControlCommand
    assert body[24:26] == struct.pack(">H", 0x0001)  # ControlBlockProperties

def test_the_ar_block_response_carries_the_responder_mac_and_port():
    """ARBlockRes（0x8101）：`ARType(2) | ARUUID(16) | SessionKey(2) |
    CMResponderMacAdd(6) | CMResponderUDPRTPort(2)`。"""
    ar_uuid = bytes.fromhex("11111111222233334444555555555555")
    block = rpc.build_ar_block_res(
        ar_uuid=ar_uuid,
        session_key=0x1234,
        cm_responder_mac=bytes.fromhex("001122334455"),
        udprt_port=0x8894,
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x8101
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)  # ARType
    assert body[2:18] == ar_uuid
    assert body[18:20] == struct.pack(">H", 0x1234)
    assert body[20:26] == bytes.fromhex("001122334455")
    assert body[26:28] == struct.pack(">H", 0x8894)

def test_the_iocr_block_response_carries_the_type_the_reference_and_the_frame_id():
    """IOCRBlockRes（0x8102）：`IOCRType(2) | IOCRReference(2) | FrameID(2)`。"""
    block = rpc.build_iocr_block_res(
        iocr_type=1, iocr_reference=3, frame_id=0x8001
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x8102
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)
    assert body[2:4] == struct.pack(">H", 3)
    assert body[4:6] == struct.pack(">H", 0x8001)

def test_the_alarm_cr_block_response_carries_the_reference():
    """AlarmCRBlockRes（0x8103）：`AlarmCRType(2) | LocalAlarmReference(2) |
    MaxAlarmDataLength(2)`。"""
    block = rpc.build_alarm_cr_block_res(
        local_alarm_reference=0x1234, max_alarm_data_length=0x00C8
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x8103
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)
    assert body[2:4] == struct.pack(">H", 0x1234)
    assert body[4:6] == struct.pack(">H", 0x00C8)

def test_the_module_diff_block_lists_apis_modules_and_submodules():
    """ModuleDiffBlock（0x8104）：`API 数(2) | API(4) | 模块数(2) |
    槽(2) | 模块标识(4) | 模块状态(2) | 子模块数(2) | 子槽(2) | 子模块标识(4) |
    子模块状态(2)`。"""
    block = rpc.build_module_diff_block(
        apis=[
            (
                0,
                [
                    (
                        1,
                        0x00000001,
                        0x0001,
                        [(1, 0x00000002, 0x0002)],
                    )
                ],
            )
        ]
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x8104
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)  # API 数
    assert body[2:6] == struct.pack(">I", 0)  # API
    assert body[6:8] == struct.pack(">H", 1)  # 模块数
    assert body[8:10] == struct.pack(">H", 1)  # 槽号
    assert body[10:14] == struct.pack(">I", 0x00000001)  # 模块标识号
    assert body[14:16] == struct.pack(">H", 0x0001)  # 模块状态
    assert body[16:18] == struct.pack(">H", 1)  # 子模块数
    assert body[18:20] == struct.pack(">H", 1)  # 子槽号
    assert body[20:24] == struct.pack(">I", 0x00000002)  # 子模块标识号
    assert body[24:26] == struct.pack(">H", 0x0002)  # 子模块状态

def test_the_f_parameter_record_carries_the_two_flag_bytes_and_the_crcs():
    """F 参数记录：`F_Prm_Flag1(1) | F_Prm_Flag2(1) | 源地址(2) | 目的地址(2) |
    F_WD_Time(2) | [F_WD_Time_2(2)] | [F_iPar_CRC(4)] | F_Par_CRC(2)`。"""
    record = rpc.build_f_parameter_record(
        block_id=1, source_address=0x1234, dest_address=0x5678, wd_time=100,
        ipar_crc=0xDEADBEEF, par_crc=0xABCD,
    )
    assert len(record) == 14  # 无 F_WD_Time_2，有 F_iPar_CRC
    assert record[0] & 0xC0 == 0  # F_Prm_Flag1 的高两位是保留
    assert record[1] & 0x38 == 0x08  # F_Block_ID = 1
    assert record[2:4] == struct.pack(">H", 0x1234)
    assert record[4:6] == struct.pack(">H", 0x5678)
    assert record[6:8] == struct.pack(">H", 100)
    assert record[8:12] == struct.pack(">I", 0xDEADBEEF)
    assert record[12:14] == struct.pack(">H", 0xABCD)

def test_the_f_parameter_record_grows_with_the_block_id():
    """块 ID 决定有没有 F_WD_Time_2 / F_iPar_CRC（Scapy 的条件字段语义）。"""
    assert len(rpc.build_f_parameter_record(block_id=0)) == 10
    assert len(rpc.build_f_parameter_record(block_id=1)) == 14
    assert len(rpc.build_f_parameter_record(block_id=2)) == 12
    assert len(rpc.build_f_parameter_record(block_id=3)) == 16

def test_the_parameter_server_interface_uuid_is_the_rfc4122_wire_bytes():
    """参数服务器接口 UUID —— `ps_read_fparameter` 打给参数服务器时用。"""
    assert rpc.UUID_IO_PARAMETER_SERVER_INTERFACE == bytes.fromhex(
        "dea000046c9711d1827100a02442df7d"
    )
    assert len(rpc.UUID_IO_PARAMETER_SERVER_INTERFACE) == 16


# ================= 源：tests/test_pnio_rt.py =================

#: 去掉 IOxS 字节后的 RTCPDU 在整帧里的切片 —— Scapy 的 `PNIORealTimeCyclicPDU`
#: 没有 IOxS 字段（IOxS 属于循环数据区），故与 Scapy 对拍的范围就是这一段
RTCPDU_SLICE = slice(3, None)

def test_an_rt3_frame_is_stable_byte_for_byte():
    """RT 帧的字节必须逐字节钉死 —— 大端，帧 ID 在前。

    布局（tshark 4.4.14 实测）：frameID(2) | IOxS(1) | 循环数据 | CycleCounter(2)
    | DataStatus(1) | TransferStatus(1) —— **RT 头在帧尾**。
    """
    frame = rt.build_rt_frame(frame_id=0x0100, data=b"\x11\x22\x33\x44")
    assert frame == bytes.fromhex(
        "0100"  # frameID(2, 大端)
        "00"  # IOxS(1)
        "11223344"  # 循环数据(4)
        "0000"  # CycleCounter(2, 大端)
        "35"  # DataStatus(1)
        "00"  # TransferStatus(1)
    )
    assert len(frame) == 2 + 9

def test_the_rt_header_sits_after_the_cyclic_data():
    """RT 头在**帧尾** 4 字节 —— 循环数据在它前面（F1 实测结论）。"""
    frame = rt.build_rt_frame(
        frame_id=0x0100, data=b"\x11\x22\x33\x44", cycle_counter=0x0102
    )
    assert frame[-4:] == bytes.fromhex("01023500")
    assert frame[3:-4] == bytes.fromhex("11223344")

def test_the_frame_id_and_the_cycle_counter_are_big_endian():
    """PROFINET 全链路大端 —— 两个 2 字节字段都要按大端读。"""
    frame = rt.build_rt_frame(frame_id=0xABCD, data=b"", cycle_counter=0x1234)
    assert frame[:2] == bytes.fromhex("abcd")
    assert frame[-4:-2] == bytes.fromhex("1234")

def test_the_data_status_default_is_0x35():
    """缺省 DataStatus = 0x35 —— 与 Scapy `PNIORealTimeCyclicPDU` 的缺省一致。"""
    frame = rt.build_rt_frame(frame_id=0x0100, data=b"")
    assert frame[-2] == 0x35
    assert frame[-1] == 0x00

def test_the_ioxs_byte_sits_at_the_head_of_the_cyclic_data():
    """IOxS 属于循环数据区（在最前面），不是 RTCPDU 的头字段（F2 实测结论）。"""
    frame = rt.build_rt_frame(frame_id=0x0100, data=b"\xaa\xbb", ioxs=0x35)
    assert frame[2] == 0x35
    assert frame[3:5] == bytes.fromhex("aabb")

def test_the_ioxs_byte_follows_the_iec_bit_table():
    """IOxS 的位序按 IEC 61158-6-10：bit0=dataState、bit1-2=instance、
    bit3-6=reserved、bit7=extension —— Scapy 的位序是反的，不能拿它对拍。"""
    ioxs = rt.build_ioxs(data_state=1, instance=2, extension=True)
    assert ioxs == 0x85  # bit0=1 | instance=2 → bit2=1 | bit7=1
    assert ioxs & rt.IOXS_DATA_STATE_BIT == 0x01
    assert (ioxs & rt.IOXS_INSTANCE_MASK) >> rt.IOXS_INSTANCE_SHIFT == 2
    assert ioxs & rt.IOXS_EXTENSION_BIT == 0x80

def test_the_frame_id_class_follows_the_profinet_ranges():
    assert rt.frame_id_class(0x0100) == "RT_CLASS_3"
    assert rt.frame_id_class(0x8000) == "RT_CLASS_1"
    assert rt.frame_id_class(0xC000) == "RT_CLASS_UDP"
    assert rt.frame_id_class(0xFF80) == "FRAGMENTATION"

def test_the_frame_id_class_covers_the_named_frame_ids():
    """DCP / 报警 / PTCP 的 FrameID 是散点，必须逐个认。"""
    assert rt.frame_id_class(rt.DCP_IDENTIFY_REQUEST) == "DCP"
    assert rt.frame_id_class(rt.DCP_IDENTIFY_RESPONSE) == "DCP"
    assert rt.frame_id_class(rt.DCP_GET_SET) == "DCP"
    assert rt.frame_id_class(rt.DCP_HELLO_REQUEST) == "DCP"
    assert rt.frame_id_class(rt.ALARM_HIGH) == "ALARM"
    assert rt.frame_id_class(rt.ALARM_LOW) == "ALARM"
    assert rt.frame_id_class(rt.PTCP_ANNOUNCE) == "PTCP"
    assert rt.frame_id_class(rt.PTCP_SYNC) == "PTCP"
    assert rt.frame_id_class(0x0000) == "OTHER"

def test_the_frame_id_class_range_edges_are_exact():
    """区间的开闭要钉死 —— 差一位就把 RT_CLASS_3 的帧说成别的类。"""
    assert rt.frame_id_class(0x00FF) == "OTHER"
    assert rt.frame_id_class(0x0FFF) == "RT_CLASS_3"
    assert rt.frame_id_class(0x1000) == "OTHER"
    assert rt.frame_id_class(0xBFFF) == "RT_CLASS_1"
    assert rt.frame_id_class(0xC000) == "RT_CLASS_UDP"
    assert rt.frame_id_class(0xFBFF) == "RT_CLASS_UDP"
    assert rt.frame_id_class(0xFF8F) == "FRAGMENTATION"
    assert rt.frame_id_class(0xFF90) == "OTHER"

def test_parse_rt_frame_reads_back_every_field():
    """解析结果逐字段对着字节切片核 —— 不做「解出来相等」式的断言。"""
    frame = rt.build_rt_frame(
        frame_id=0x0100,
        data=b"\x11\x22\x33\x44",
        cycle_counter=0x0102,
        data_status=0x35,
        transfer_status=0x00,
        ioxs=0x01,
    )
    parsed = rt.parse_rt_frame(frame)
    assert parsed["frame_id"] == struct.unpack(">H", frame[0:2])[0]
    assert parsed["ioxs"] == frame[2]
    assert parsed["data"] == frame[3:-4]
    assert parsed["cycle_counter"] == struct.unpack(">H", frame[-4:-2])[0]
    assert parsed["data_status"] == frame[-2]
    assert parsed["transfer_status"] == frame[-1]

def test_parse_rt_frame_rejects_a_truncated_frame():
    """最短的 RT 帧是 2 + 1 + 4 = 7 字节 —— 少一个字节都要报错。"""
    with pytest.raises(ValueError):
        rt.parse_rt_frame(bytes.fromhex("010000000000"))
    with pytest.raises(ValueError):
        rt.parse_rt_frame(b"")

def test_build_rt_frame_rejects_out_of_range_values():
    """越界必须报错 —— 静默截断会造出「看着合法」的帧。"""
    with pytest.raises(ValueError):
        rt.build_rt_frame(frame_id=0x10000, data=b"")
    with pytest.raises(ValueError):
        rt.build_rt_frame(frame_id=0x0100, data=b"", cycle_counter=0x10000)
    with pytest.raises(ValueError):
        rt.build_rt_frame(frame_id=0x0100, data=b"", data_status=0x100)
    with pytest.raises(ValueError):
        rt.build_rt_frame(frame_id=0x0100, data=b"", transfer_status=0x100)
    with pytest.raises(ValueError):
        rt.build_rt_frame(frame_id=0x0100, data=b"", ioxs=0x100)

def test_build_rt_frame_rejects_a_non_bytes_payload():
    """数据本体必须是字节串 —— 类型错抛 TypeError（与本仓其它层一致）。"""
    with pytest.raises(TypeError):
        rt.build_rt_frame(frame_id=0x0100, data="1234")

@pytest.mark.parametrize("frame_id", [0x0100, 0x8000])
def test_the_rt_frame_is_byte_identical_to_scapys_cyclic_pdu(frame_id):
    """F1 核实：**去掉 IOxS 字节后的 RTCPDU** 与 Scapy 逐字节一致。

    Scapy 的 `PNIORealTimeCyclicPDU` 没有 IOxS 字段（IOxS 属于循环数据区，
    见 F2），故对拍范围是 `RTCPDU_SLICE`（= 去掉 IOxS 字节后的那段），
    不是整帧 —— IOxS 那 1 字节 Scapy 的位序是反的，对不了。

    RTC3（0x0100）与 RTC1（0x8000）两种 frameID 都要对拍 —— RT 头在帧尾，
    与 frameID 的类别无关。
    """
    pnio = pytest.importorskip("scapy.contrib.pnio")
    frame = rt.build_rt_frame(
        frame_id=frame_id, data=b"\x11\x22\x33\x44", cycle_counter=0x1234
    )
    scapy_pdu = pnio.PNIORealTimeCyclicPDU(
        data=[pnio.PNIORealTimeCyclicDefaultRawData(data=b"\x11\x22\x33\x44")],
        padding=b"",
        cycleCounter=0x1234,
        dataStatus=0x35,
        transferStatus=0,
    )
    assert bytes(scapy_pdu) == frame[RTCPDU_SLICE]

def test_there_is_no_rt_class_2_frame_id():
    """**没有 RT_CLASS_2 这个 FrameID 类别** —— 别再编一个别名出来。

    Scapy 的 `i2s_frameid`（`pnio.py:40-58`）里 0x4000–0x7FFF 无归属（tshark
    把 0x1000–0x7FFF 标成 reserved ID）；`pnio_rpc.py` 里的 `RT_CLASS_2` 是
    **IOCR 的属性码 2**，不是 FrameID —— 与本模块无关。
    """
    assert not hasattr(rt, "RT_CLASS_2")
    assert rt.frame_id_class(0x4000) == "OTHER"
    assert rt.frame_id_class(0x7FFF) == "OTHER"

def test_build_ioxs_rejects_out_of_range_field_values():
    """IOxS 的三个字段各有取值域 —— 越界要报 ValueError。"""
    with pytest.raises(ValueError):
        rt.build_ioxs(data_state=2)
    with pytest.raises(ValueError):
        rt.build_ioxs(instance=4)
    with pytest.raises(ValueError):
        rt.build_ioxs(reserved=16)

def test_build_ioxs_rejects_a_non_boolean_extension():
    """`extension` 是布尔标志 —— 传整数/字符串都不许（否则 2 会被当真值接受）。"""
    with pytest.raises(TypeError):
        rt.build_ioxs(extension=2)
    with pytest.raises(TypeError):
        rt.build_ioxs(extension="yes")
    assert rt.build_ioxs(extension=True) == 0x81  # bit0=1（缺省 good）| bit7=1

def test_the_field_type_checks_reject_non_integers():
    """类型错是 TypeError（不是 ValueError）—— 与本仓其它层一致。"""
    with pytest.raises(TypeError):
        rt.build_ioxs(data_state="1")
    with pytest.raises(TypeError):
        rt.build_ioxs(instance=1.0)
    with pytest.raises(TypeError):
        rt.build_rt_frame(frame_id="0100", data=b"")
    with pytest.raises(TypeError):
        rt.build_rt_frame(frame_id=0x0100, data=b"", cycle_counter=1.0)
    with pytest.raises(TypeError):
        rt.build_rt_frame(frame_id=0x0100, data=b"", data_status="35")

def test_a_bool_is_not_an_acceptable_field_value():
    """`bool` 是 `int` 的子类，但不是合法的协议字段值 —— 拒掉。"""
    with pytest.raises(TypeError):
        rt.build_ioxs(data_state=True)
    with pytest.raises(TypeError):
        rt.build_rt_frame(frame_id=0x0100, data=b"", cycle_counter=True)

def test_parse_rt_frame_accepts_the_seven_byte_minimum():
    """最短的可用 RT 帧是 7 字节（frameID(2) + IOxS(1) + RT 头(4)）—— 恰好可解析。"""
    frame = bytes.fromhex("0100" "01" "1234" "35" "00")
    assert len(frame) == 7
    parsed = rt.parse_rt_frame(frame)
    assert parsed["frame_id"] == 0x0100
    assert parsed["ioxs"] == 0x01
    assert parsed["data"] == b""
    assert parsed["cycle_counter"] == 0x1234
    assert parsed["data_status"] == 0x35
    assert parsed["transfer_status"] == 0x00

def test_the_default_ioxs_byte_means_a_bad_data_state():
    """缺省 `ioxs=0` → bit0=0 → DataState=**bad**（IEC 位表）。

    要发 good 的数据，必须显式 `build_ioxs(data_state=1)` —— 缺省值不是 good。
    """
    frame = rt.build_rt_frame(frame_id=0x0100, data=b"\xaa")
    assert frame[2] == 0x00
    assert frame[2] & rt.IOXS_DATA_STATE_BIT == 0x00  # bit0=0 → bad
    good = rt.build_ioxs(data_state=1)
    assert good == 0x01
    good_frame = rt.build_rt_frame(frame_id=0x0100, data=b"\xaa", ioxs=good)
    assert good_frame[2] & rt.IOXS_DATA_STATE_BIT == 0x01


# ================= 源：tests/test_pnio_self_consistency.py =================

pytestmark = pytest.mark.skipif(
    False,
    reason="本文件不依赖 tshark —— CI 与本机都要跑",
)

def _peek_rw_block(stub_body: bytes) -> dict[str, int] | None:
    for blk in rpc._split_blocks(stub_body):
        if blk["block_type"] in (0x0008, 0x0009):
            inner = blk["body"]
            if len(inner) < 34:
                continue
            return {
                "seq_number": int.from_bytes(inner[0:2], "big"),
                "api": int.from_bytes(inner[18:22], "big"),
                "slot_nr": int.from_bytes(inner[22:24], "big"),
                "subslot_nr": int.from_bytes(inner[24:26], "big"),
                "index": int.from_bytes(inner[28:30], "big"),
                "record_data_length": int.from_bytes(inner[30:34], "big"),
            }
    return None

def our_l2_fields(entry, payload: bytes) -> dict[str, int]:
    if len(payload) < 2:
        return {}
    fid = int.from_bytes(payload[:2], "big")
    layer = get_layout(entry.layout).layer
    if layer == LAYER_DCP:
        header = dcp.parse_dcp_header(payload[2:])
        return {
            "frame_id": fid,
            "service_id": header["service_id"],
            "service_type": header["service_type"],
            "xid": header["xid"],
            "data_length": header["data_length"],
        }
    if layer == LAYER_RT:
        cls = rt.frame_id_class(fid)
        if cls in ("RT_CLASS_1", "RT_CLASS_3") and len(payload) >= 7:
            parsed = rt.parse_rt_frame(payload)
            return {
                "frame_id": parsed["frame_id"],
                "cycle_counter": parsed["cycle_counter"],
                "data_status": parsed["data_status"],
                "transfer_status": parsed["transfer_status"],
            }
        return {"frame_id": fid}
    return {}

def our_rpc_fields(payload: bytes) -> dict[str, int]:
    stub = rpc.parse_dce_rpc_stub(payload)
    out = {
        "rpc_vers": stub["rpc_vers"],
        "ptype": stub["ptype"],
        "opnum": stub["opnum"],
        "fragment_length": stub["fragment_length"],
    }
    if stub["opnum"] in (rpc.OPNUM_READ, rpc.OPNUM_WRITE, rpc.OPNUM_READ_IMPLICIT):
        rw = _peek_rw_block(stub["body"])
        if rw is not None:
            out.update(rw)
    return out

@pytest.fixture(scope='module')
def adapter_pnio_self_consistency():
    return load_pnio_adapter()

@pytest.fixture(scope='module')
def catalog_pnio_self_consistency():
    return get_catalog('pnio')

def _layer_of(entry) -> str:
    return get_layout(entry.layout).layer

def _expected_key_for_layer(layer: str) -> str:
    """`func_code` 在三种层里对应的解析器字段名。"""
    return {
        LAYER_RT: "frame_id",
        LAYER_DCP: "service_id",
        LAYER_RPC: "opnum",
    }[layer]

def _iter_frames(adapter_pnio_self_consistency, catalog_pnio_self_consistency):
    """遍历 catalog 30 op × 变体 → yield (entry, variant, layer, payload)。

    请求与响应各 yield 一次（响应可能为 None → 跳过）。
    """
    for entry in catalog_pnio_self_consistency.operations.values():
        layer = _layer_of(entry)
        for variant_name in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant_name))
            request = adapter_pnio_self_consistency.build(op, BuildContext())
            yield (entry, variant_name, layer, 'request', request.payload)
            response = adapter_pnio_self_consistency.build_response(op, BuildContext())
            if response is not None:
                yield (entry, variant_name, layer, 'response', response.payload)

def test_every_catalog_entry_agrees_with_its_own_func_code(adapter_pnio_self_consistency, catalog_pnio_self_consistency):
    """catalog 每条 op × variant × (req|resp) 的解析结果必须命中 func_code。

    这是尾巴 #2 的核心断言：**CI 无 tshark 时**，用 catalog 自身派生的期望
    取代 tshark 的读值，覆盖 30 op × 84 变体（本机实测 168 帧，含响应）。
    """
    checked = 0
    for entry, variant_name, layer, direction, payload in _iter_frames(adapter_pnio_self_consistency, catalog_pnio_self_consistency):
        if layer == LAYER_RPC:
            ours = our_rpc_fields(payload)
        else:
            ours = our_l2_fields(entry, payload)
        expected_key = _expected_key_for_layer(layer)
        assert expected_key in ours, f'{entry.name}/{variant_name}/{direction}：层 {layer} 应解出 {expected_key}，实际字段集 = {sorted(ours.keys())}'
        assert ours[expected_key] == entry.func_code, f'{entry.name}/{variant_name}/{direction}：{expected_key} 不一致 —— catalog 声明 func_code={entry.func_code} (0x{entry.func_code:x}) vs 解析得到 {ours[expected_key]} (0x{ours[expected_key]:x})'
        checked += 1
    assert checked >= 100, f'参与自洽断言的帧数太少：{checked} —— 应至少 100（覆盖 catalog 大多数）'

def test_rpc_frames_have_valid_vers_ptype_and_rw_block(adapter_pnio_self_consistency, catalog_pnio_self_consistency):
    """RPC 帧的 `rpc_vers` 恒 4，`ptype` ∈ {0=Request, 2=Response}；
    读写类 opnum（2 Read / 3 Write / 5 Read Implicit）的请求必须能抽出
    rw 块（否则我们的生成器造了个 tshark 会拒收的畸形帧）。
    """
    rpc_frames = 0
    rw_op_frames = 0
    for entry, variant_name, layer, direction, payload in _iter_frames(adapter_pnio_self_consistency, catalog_pnio_self_consistency):
        if layer != LAYER_RPC:
            continue
        ours = our_rpc_fields(payload)
        assert ours.get('rpc_vers') == 4, f"{entry.name}/{variant_name}/{direction}：rpc_vers={ours.get('rpc_vers')} —— 应为 4"
        assert ours.get('ptype') in (0, 2), f"{entry.name}/{variant_name}/{direction}：ptype={ours.get('ptype')} —— 应为 0（Request）或 2（Response）"
        rpc_frames += 1
        opnum = ours.get('opnum')
        if direction == 'request' and opnum in (rpc.OPNUM_READ, rpc.OPNUM_WRITE, rpc.OPNUM_READ_IMPLICIT):
            rw_op_frames += 1
            for key in ('seq_number', 'api', 'slot_nr', 'subslot_nr', 'index', 'record_data_length'):
                assert key in ours, f'{entry.name}/{variant_name}：读写 opnum={opnum} 的请求应解出 rw 块字段 {key}，实际字段集 = {sorted(ours.keys())}'
    assert rpc_frames >= 30, f'RPC 帧太少：{rpc_frames}'
    assert rw_op_frames >= 6, f'读写请求帧太少：{rw_op_frames}'

def test_dcp_frames_have_valid_service_type_and_xid_width(adapter_pnio_self_consistency, catalog_pnio_self_consistency):
    """DCP 帧的 `service_type` ∈ {0=Request, 1=Response}；`xid` 必须在 u32
    位宽内（4 字节，我们 header 里读法固定）；`data_length` 非负。
    """
    dcp_frames = 0
    for entry, variant_name, layer, direction, payload in _iter_frames(adapter_pnio_self_consistency, catalog_pnio_self_consistency):
        if layer != LAYER_DCP:
            continue
        ours = our_l2_fields(entry, payload)
        st = ours.get('service_type')
        assert st in (0, 1), f'{entry.name}/{variant_name}/{direction}：service_type={st} —— 应为 0（Request）或 1（Response）'
        xid = ours.get('xid', 0)
        assert 0 <= xid <= 4294967295, f'{entry.name}/{variant_name}/{direction}：xid=0x{xid:x} 超 u32 位宽'
        dl = ours.get('data_length', 0)
        assert dl >= 0, f'{entry.name}/{variant_name}/{direction}：data_length={dl} 负数'
        dcp_frames += 1
    assert dcp_frames >= 15, f'DCP 帧太少：{dcp_frames}'

def test_rt_cyclic_frames_have_valid_counters(adapter_pnio_self_consistency, catalog_pnio_self_consistency):
    """RT 循环类帧（frameID 落在 RTC1 / RTC3 段）的 `cycle_counter` 与
    `data_status` 必须在合理位宽内（u16 / u8）；`frame_id` 前缀与 catalog
    声明一致。
    """
    rt_cyclic = 0
    for entry, variant_name, layer, direction, payload in _iter_frames(adapter_pnio_self_consistency, catalog_pnio_self_consistency):
        if layer != LAYER_RT:
            continue
        ours = our_l2_fields(entry, payload)
        fid = ours.get('frame_id', 0)
        cls = rt.frame_id_class(fid)
        if cls not in ('RT_CLASS_1', 'RT_CLASS_3'):
            continue
        cc = ours.get('cycle_counter')
        ds = ours.get('data_status')
        assert cc is not None and 0 <= cc <= 65535, f'{entry.name}/{variant_name}/{direction}：cycle_counter={cc} 超 u16 位宽'
        assert ds is not None and 0 <= ds <= 255, f'{entry.name}/{variant_name}/{direction}：data_status={ds} 超 u8 位宽'
        rt_cyclic += 1
    assert rt_cyclic >= 4, f'RTC1 / RTC3 循环帧太少：{rt_cyclic}'

def test_the_ci_would_not_skip_this_module(catalog_pnio_self_consistency):
    """门槛兜底：本模块的 `pytestmark` **不许**被加上 tshark skip。

    尾巴 #2 的闭合判据 = 「CI 上 pnio 相关测试从 skip 变 pass」—— 一旦开
    发者不小心在 `pytestmark` 里加了 `shutil.which("tshark")` 之类的 skip
    条件，本文件在 CI 上又变空跑 → 兜底失效。本测试**不依赖外部工具**，
    只核对 `pytestmark` 集合里没有真正的 skip 触发器。
    """
    marks = list(pytestmark) if isinstance(pytestmark, (list, tuple)) else [pytestmark]
    for m in marks:
        if m.name == 'skipif':
            cond = m.kwargs.get('condition', False)
            assert cond is False, f'本文件被加上了 skipif(condition={cond!r}) —— 违背尾巴 #2 的闭合判据；CI 上此模块必须真跑，不接受 tshark-依赖式 skip'


# ================= 源：tests/test_pnio_server.py =================

#: 一条记录的四元组定位键
KEY = (0, 1, 1, 2)  # api, slot, subslot, index

#: 写进去再读回来的值
VALUE = bytes([0x11, 0x22, 0x33, 0x44])

def _write_request(api, slot, subslot, index, value):
    """自研编码的写记录请求（Write 块 + 块外 record_data 携带值）。"""
    write_block = rpc.build_iocd_write_block(
        ar_uuid=rpc_block_ar_uuid(), api=api, slot=slot, subslot=subslot,
        index=index, record_data_length=len(value),
    )
    return rpc.build_dce_rpc_stub(
        opnum=rpc.OPNUM_WRITE, body=write_block, record_data=value,
    )

def _read_request(api, slot, subslot, index):
    """自研编码的读记录请求。"""
    read_block = rpc.build_iocd_read_block(
        ar_uuid=rpc_block_ar_uuid(), api=api, slot=slot, subslot=subslot, index=index,
    )
    return rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_READ, body=read_block)

def rpc_block_ar_uuid():
    """读写块里的 AR UUID —— 用生成器侧同一个非零 AR（见 adapter._RW_AR_UUID）。"""
    from icsgen.protocols.pnio.adapter import _RW_AR_UUID

    return _RW_AR_UUID

def test_the_server_reads_back_the_value_our_encoder_wrote():
    """自研编码 → 服务端存 → 再读 → 读回**同样的字节**（P4 版交叉校验）。"""
    dev = pnio_server.PnioIoDeviceServer()
    api, slot, subslot, index = KEY

    ack = dev.handle_rpc_request(_write_request(api, slot, subslot, index, VALUE))
    stub = rpc.parse_dce_rpc_stub(ack)
    assert stub["rpc_vers"] == 4
    assert stub["ptype"] == rpc.PTYPE_RESPONSE
    assert stub["opnum"] == rpc.OPNUM_WRITE

    response = dev.handle_rpc_request(_read_request(api, slot, subslot, index))
    stub = rpc.parse_dce_rpc_stub(response)
    assert stub["opnum"] == rpc.OPNUM_READ
    assert stub["record_data"] == VALUE

def test_a_read_of_an_unwritten_record_returns_empty():
    """没写过的记录读回来是空 —— 而不是编造一个值。"""
    dev = pnio_server.PnioIoDeviceServer()
    response = dev.handle_rpc_request(_read_request(0, 99, 99, 99))
    assert rpc.parse_dce_rpc_stub(response)["record_data"] == b""

def test_the_connect_response_carries_the_expected_blocks():
    """Connect 应答回 AR / IOCR / AlarmCR Res 与 ModuleDiff —— opnum 仍是 0。"""
    dev = pnio_server.PnioIoDeviceServer()
    connect = load_pnio_adapter().build(
        Operation(op="pnio.cm_connect"), BuildContext()
    ).payload
    response = dev.handle_rpc_request(connect)
    stub = rpc.parse_dce_rpc_stub(response)
    assert stub["ptype"] == rpc.PTYPE_RESPONSE
    assert stub["opnum"] == rpc.OPNUM_CONNECT
    block_types = [b["block_type"] for b in rpc._split_blocks(stub["body"])]
    assert rpc.BLOCK_TYPE_AR_BLOCK_RES in block_types
    assert rpc.BLOCK_TYPE_IOCR_BLOCK_RES in block_types
    assert rpc.BLOCK_TYPE_MODULE_DIFF_BLOCK in block_types

def test_the_dcp_identify_handler_answers_our_request():
    """自研编码的 DCP Identify 请求 → 服务端 → 回 Identify 响应。"""
    dev = pnio_server.PnioIoDeviceServer()
    request = load_pnio_adapter().build(
        Operation(op="pnio.dcp_identify_request"), BuildContext()
    ).payload
    response = dev.handle_dcp_request(request)
    assert response is not None
    # 去掉二层 frameID(2) 后是 DCP 报文
    parsed = dcp.parse_dcp_message(response[2:])
    assert parsed["service_id"] == dcp.DCP_SERVICE_IDENTIFY
    assert parsed["service_type"] == dcp.DCP_RESPONSE

@pytest.fixture()
def udp_server():
    dev = pnio_server.PnioIoDeviceServer(host="127.0.0.1", port=0)
    dev.start()
    try:
        yield dev
    finally:
        dev.stop()

def test_the_server_answers_rpc_over_a_real_udp_socket(udp_server):
    """真实 UDP 往返：写一帧、读一帧，读回的值与写进去的一致。"""
    host, port = udp_server.host, udp_server.port
    assert port > 0, "端口 0 应由内核分配"

    def exchange(frame: bytes) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3.0)
            sock.sendto(frame, (host, port))
            data, _ = sock.recvfrom(65535)
        return data

    exchange(_write_request(*KEY, VALUE))
    response = exchange(_read_request(*KEY))
    stub = rpc.parse_dce_rpc_stub(response)
    assert stub["record_data"] == VALUE

def test_l2_transport_reports_clearly_without_privilege():
    """二层（AF_PACKET）需 CAP_NET_RAW：无权限时明确报错，而不是静默降级。

    本机若有权限（root）则跳过 —— 不在测试里真跑一个二层收发循环
    （依赖具体网卡、跨 CI 环捣不稳）。裁定 P4-17：二层的互通验收
    不如 UDP 硬，本文件只验「无权限时明确报错」这一降级路径。
    """
    if pnio_server.l2_capture_available():
        pytest.skip("本机有 AF_PACKET 权限 —— 二层能起，无需验证降级路径")
    with pytest.raises(RuntimeError) as excinfo:
        pnio_server.run_pnio_server(transport="l2", iface="lo")
    assert "权限" in str(excinfo.value) or "CAP_NET_RAW" in str(excinfo.value)

def test_cli_serve_dispatches_to_the_pnio_server(monkeypatch):
    """`serve --protocol pnio` 要落到 PROFINET 服务端上（UDP 34964）。"""
    calls = []

    def fake_run(**kwargs):
        calls.append(kwargs)

    monkeypatch.setattr("icsgen.protocols.pnio.server.run_pnio_server", fake_run)
    result = CliRunner().invoke(
        app, ["serve", "--protocol", "pnio", "--transport", "udp", "--port", "34964"]
    )
    assert result.exit_code == 0, result.output
    assert calls and calls[0]["transport"] == "udp"
    assert calls[0]["port"] == 34964

def test_cli_serve_rejects_an_unsupported_transport_for_pnio():
    """PROFINET 没有串口 / ISO-on-TCP —— 传错传输要明确报错。"""
    result = CliRunner().invoke(
        app, ["serve", "--protocol", "pnio", "--transport", "serial"]
    )
    assert result.exit_code != 0
    assert "Traceback" not in result.output


# ================= live：服务端按请求参数判错（t6c） =================

#: 设备声明持有的记录集（与 `icsgen/live/endpoints/pnio.py` 的 DEVICE_RECORDS 同形）
LIVE_RECORDS = ((0, 0, 0, 0), (0, 1, 1, 0), (0, 1, 1, 1), (0, 1, 1, 2), (0, 2, 1, 0))


def _live_device():
    """开了严格记录集的自研 IO-Device —— live 服务端用的就是这一份。"""
    return pnio_server.PnioIoDeviceServer(records=LIVE_RECORDS)


def _pnio_frame(name, **params):
    """按 catalog 操作名造一帧请求：与 live 端点造请求的同一条路。"""
    return load_pnio_adapter().build(
        Operation(op=name, params=params), BuildContext()
    ).payload


def _dcp_body(reply):
    """去掉二层 frameID(2) 后解 DCP 报文。"""
    return dcp.parse_dcp_message(reply[2:])


def test_the_ndr_status_bytes_are_ordered_as_tshark_names_them():
    """NDR status 的四字节次序 = error_code | error_decode | code1 | code2。

    这一条是探针实测钉下来的（`.scratch/probe_rpc_err*.py`）：摆错列时
    tshark 只解出 `(0x80)(0x1)(0xb0)` 这种未命名的碎片，整个错误语义就丢了。
    """
    assert rpc.ndr_status(0x81, 0x80, 0xB0, 0x00) == 0x8180B000
    assert rpc.STATUS_ACCESS_INVALID_INDEX == 0x8180B000
    assert rpc.STATUS_ACCESS_INVALID_SLOT == 0x8180B200
    assert rpc.STATUS_CONNECT_FAULTY_AR == 0x81810104
    assert rpc.STATUS_CONTROL_FAULTY_BLOCK == 0x81811400
    with pytest.raises(ValueError):
        rpc.ndr_status(0x181, 0, 0, 0)  # 每一字节都得在 0-255

def test_a_declared_record_set_turns_an_unknown_index_into_invalid_index():
    """同一槽/子槽下还有别的记录 → 错的是索引，应答给 invalid index。"""
    dev = _live_device()
    reply = dev.handle_rpc_request(
        _pnio_frame("pnio.cm_read", api=0, slot=1, subslot=1, index=0x0F0F)
    )
    stub = rpc.parse_dce_rpc_stub(reply)
    assert stub["status"] == rpc.STATUS_ACCESS_INVALID_INDEX
    assert stub["record_data"] == b"", "报错时不该把记录内容一起交出去"

def test_a_declared_record_set_turns_an_unplugged_slot_into_invalid_slot():
    """那个槽位上根本没插模块 → invalid slot/subslot。"""
    dev = _live_device()
    reply = dev.handle_rpc_request(
        _pnio_frame("pnio.cm_read_implicit", api=0, slot=0x0F0F, subslot=0x0F0F)
    )
    assert rpc.parse_dce_rpc_stub(reply)["status"] == rpc.STATUS_ACCESS_INVALID_SLOT

def test_without_a_declared_record_set_reads_still_succeed():
    """没给记录集时保持既有语义：任何读写都不判错。"""
    dev = pnio_server.PnioIoDeviceServer()
    reply = dev.handle_rpc_request(_read_request(0, 99, 99, 99))
    stub = rpc.parse_dce_rpc_stub(reply)
    assert stub["status"] == rpc.STATUS_OK
    assert stub["record_data"] == b""

def test_connect_with_an_unknown_ar_type_answers_faulty_ar():
    """ARType 不在值表里 → Connect: Faulty ARBlockReq，且只回 AR 块。"""
    dev = _live_device()
    reply = dev.handle_rpc_request(_pnio_frame("pnio.cm_connect", ar_type=0x0F0F))
    stub = rpc.parse_dce_rpc_stub(reply)
    assert stub["status"] == rpc.STATUS_CONNECT_FAULTY_AR
    assert [b["block_type"] for b in rpc._split_blocks(stub["body"])] == [
        rpc.BLOCK_TYPE_AR_BLOCK_RES
    ]

def test_control_with_an_unknown_command_bit_answers_faulty_block():
    """ControlCommand 置上位表之外的位 → IODControl: Faulty ControlBlockConnect。"""
    dev = _live_device()
    reply = dev.handle_rpc_request(
        _pnio_frame("pnio.cm_control", control_command=0xFF81)
    )
    assert rpc.parse_dce_rpc_stub(reply)["status"] == rpc.STATUS_CONTROL_FAULTY_BLOCK

def test_a_write_to_the_wildcard_address_is_accepted_but_not_stored():
    """批量参数化写（api/slot/subslot 全 1）：收下、回 OK，但不逐条落记录。"""
    dev = _live_device()
    reply = dev.handle_rpc_request(_pnio_frame("pnio.ps_write_multiple"))
    stub = rpc.parse_dce_rpc_stub(reply)
    assert stub["status"] == rpc.STATUS_OK
    assert dev._records.get((0xFFFFFFFF, 0xFFFF, 0xFFFF, 0xE040)) is None

def test_an_error_response_still_carries_an_ar_block():
    """错误应答也得带 ARBlockRes：实测空体让 tshark 报 [Malformed Packet]。"""
    dev = _live_device()
    reply = dev.handle_rpc_request(
        _pnio_frame("pnio.cm_write", api=0, slot=1, subslot=1, index=0x0F0F)
    )
    stub = rpc.parse_dce_rpc_stub(reply)
    assert stub["status"] == rpc.STATUS_ACCESS_INVALID_INDEX
    assert rpc._split_blocks(stub["body"])[0]["block_type"] == rpc.BLOCK_TYPE_AR_BLOCK_RES

def test_the_device_answers_every_dcp_get_option_it_has():
    """全选 / NameOfStation / DeviceID 三种 Get 都回成功应答与对应的块。"""
    dev = _live_device()
    adapter = load_pnio_adapter()
    cases = {
        (0xFF, 0xFF): 2,
        dcp.DCP_BLOCK_DEVICE_NAME_OF_STATION: 1,
        dcp.DCP_BLOCK_DEVICE_ID: 1,
    }
    for (option, sub_option), block_count in cases.items():
        request = adapter.build(
            Operation(op="pnio.dcp_get_request", params={"option": option, "sub_option": sub_option}),
            BuildContext(),
        ).payload
        parsed = _dcp_body(dev.handle_dcp_request(request))
        assert parsed["service_type"] == dcp.DCP_RESPONSE
        assert len(parsed["blocks"]) == block_count, f"option {option}/0x{sub_option:x}"

def test_an_unknown_dcp_option_answers_not_supported_with_an_empty_body():
    """设备没有的 option → service_type=0x05 且报文体为空。

    带 0xF0/0x01 的 Error 块会被两套 dissector 当成未解内容（实测
    `.scratch/probe_dcp_err3.py`），所以不支持应答就是「只有 DCP 头」。
    """
    dev = _live_device()
    request = _pnio_frame("pnio.dcp_get_request", option=0x99, sub_option=0x01)
    reply = dev.handle_dcp_request(request)
    parsed = _dcp_body(reply)
    assert parsed["service_type"] == dcp.DCP_RESPONSE_NOT_SUPPORTED
    assert parsed["data_length"] == 0
    assert not parsed["blocks"]

def test_a_dcp_set_renames_the_device_from_the_block_bytes():
    """Set 后设备真的改名 —— 而且名字取自块的**字节**，不是 bytes 的 repr。"""
    dev = _live_device()
    assert dev.device_name == "device1"
    request = _pnio_frame("pnio.dcp_set_request", block_qualifier=1)
    parsed = _dcp_body(dev.handle_dcp_request(request))
    assert parsed["service_type"] == dcp.DCP_RESPONSE
    identify = load_pnio_adapter().build(
        Operation(op="pnio.dcp_identify_request"), BuildContext()
    ).payload
    blocks = _dcp_body(dev.handle_dcp_request(identify))["blocks"]
    name = next(b for b in blocks if (b["option"], b["sub_option"]) == (0x02, 0x02))
    assert name["value"] == b"device1\x00", f"名字被写成了 repr：{name['value']!r}"

def test_the_device_ignores_frames_that_are_not_dcp_requests():
    """RT 的循环帧与已经是响应形态的 DCP 帧都不该被回话。"""
    dev = _live_device()
    adapter = load_pnio_adapter()
    for op in ("pnio.rt3_cyclic_write", "pnio.ptcp_sync", "pnio.dcp_get_response"):
        request = adapter.build(Operation(op=op), BuildContext()).payload
        assert dev.handle_dcp_request(request) is None, op

def test_the_layer_two_loop_is_only_started_on_request():
    """`start_l2` 要真的接口名；没开二层时 `stop()` 也得幂等。"""
    dev = pnio_server.PnioIoDeviceServer()
    assert dev._l2 is None
    dev.stop()  # 没起过也要收得干净
    dev.stop()

