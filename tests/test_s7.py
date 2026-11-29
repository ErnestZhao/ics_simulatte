"""S7comm 单元测试合集：adapter / catalog / comm / iso / item / server。"""

from __future__ import annotations

import pytest
import struct
import socket
from icsgen.protocols.base import BuildContext
from icsgen.protocols.registry import available_protocols, get_adapter, get_catalog, get_protocol
from icsgen.protocols.s7.adapter import ERROR_CLASS, ERROR_CODE, ERROR_ROSCTR, RESPONSE_ROSCTR, S7_EXCEPTION_CODE, load_s7_adapter
from icsgen.protocols.s7.asm import BLOCK_SUFFIX_DOWNLOAD, BLOCK_SUFFIX_UPLOAD, build_block_address, build_clock, build_download_sizes, encode_password
from icsgen.protocols.s7.inspect import inspect_frame
from icsgen.protocols.s7.layouts import BOUNDARY_SAME_FRAME_OPERATIONS, get_layout, LAYOUTS, build_wire_item
from icsgen.protocols.s7.s7 import ROSCTR_JOB
from icsgen.spec.model import Operation, Variant
from pathlib import Path
from icsgen.protocols.s7 import item, s7, item as item_mod, iso, areas as s7_areas, server as s7_server
from icsgen.spec.catalog import load_catalog
from icsgen.cli import app
from typer.testing import CliRunner


# ================= 源：tests/test_s7_adapter.py =================

@pytest.fixture()
def adapter():
    return load_s7_adapter()

@pytest.fixture()
def ctx():
    return BuildContext()

def _request(adapter, op: str, ctx, **params):
    return adapter.build(Operation(op=op, params=params), ctx).payload

def _response(adapter, op: str, ctx, variant=Variant.NORMAL, **params):
    return adapter.build_response(
        Operation(op=op, params=params, variant=variant), ctx
    ).payload

def test_read_var_request_bytes_are_stable():
    """整帧逐字节钉死：TPKT(4) + COTP DT(3) + S7 头(10) + 参数块(14) + 数据块(0)。"""
    frame = _request(load_s7_adapter(), "s7.read_var", BuildContext())
    assert frame.hex() == "0300001f02f080320100000001000e00000401120a10020004000184000000"

def test_write_var_request_bytes_are_stable():
    """写变量：参数块 14 字节 + 数据块 9 字节（4 字节头 + 4 字节载荷）。"""
    frame = _request(load_s7_adapter(), "s7.write_var", BuildContext())
    assert frame.hex() == (
        "0300002702f080320100000001000e00080501120a10020004000184000000"
        "0004002001020304"
    )

def test_setup_communication_request_bytes_are_stable():
    """建立通信：PDU 长度 480 = 0x01E0，AMQ 双方都是 1。"""
    frame = _request(load_s7_adapter(), "s7.setup_communication", BuildContext())
    assert frame.hex() == "0300001902f08032010000000100080000f0000001000101e0"

def test_plc_control_request_bytes_are_stable():
    """PI 服务：参数块第 8-9 字节是固定常量 FD00H —— 线上是 `fd 00`，不是字节序问题。"""
    frame = _request(load_s7_adapter(), "s7.plc_control", BuildContext())
    assert frame.hex() == (
        "0300002502f0803201000000010014000028000000000000fd000009505f50524f4752414d"
    )

def test_request_download_request_bytes_are_stable():
    """请求下载：9 字节块地址（尾符 `P`）+ 13 字节长度表（空块 → 全零长度）。"""
    frame = _request(load_s7_adapter(), "s7.request_download", BuildContext())
    assert frame.hex() == (
        "0300003102f080320100000001002000001a0001000000000009"
        "5f3041303030303150"
        "0d31303030303030303030303030"
    )

def test_read_szl_request_bytes_are_stable():
    """USERDATA 读 SZL：10 字节头 + 8 字节「UC」参数块 + 8 字节载荷。"""
    frame = _request(load_s7_adapter(), "s7.read_szl", BuildContext())
    assert frame.hex() == (
        "0300002102f080320700000001000800080001120411440100ff09000400110000"
    )

def test_set_clock_request_bytes_are_stable():
    """设时钟：10 字节 BCD 时刻（1990-01-01 00:00:00，周一 → 星期位 2）。"""
    frame = _request(load_s7_adapter(), "s7.set_clock", BuildContext())
    assert frame.hex() == (
        "0300002702f0803207000000010008000e0001120411470200ff09000a00199001010000000002"
    )

def test_set_password_request_bytes_are_stable():
    """设口令：8 字节编码口令（`encode_password("a")` = 34 75 41 00 34 75 41 00）。"""
    frame = _request(load_s7_adapter(), "s7.set_password", BuildContext())
    assert frame.hex() == (
        "0300002502f0803207000000010008000c0001120411450100ff0900083475410034754100"
    )

def test_start_upload_uses_the_upload_terminator():
    """开始上传的块地址尾符是 `A` —— 下载三件套是 `P`，弄反了 PLC 认不出要哪个块。"""
    frame = _request(load_s7_adapter(), "s7.start_upload", BuildContext())
    assert frame.hex().endswith("5f3041303030303141")

def test_download_block_uses_the_download_terminator():
    frame = _request(load_s7_adapter(), "s7.download_block", BuildContext())
    assert frame.hex().endswith("5f3041303030303150")

def test_block_address_is_nine_bytes():
    """块地址 = `_0` + 块类型 + 5 位 ASCII 块号 + 尾符。"""
    assert build_block_address(0x41, 1, BLOCK_SUFFIX_DOWNLOAD) == b"_0A00001P"
    assert build_block_address(0x41, 1, BLOCK_SUFFIX_UPLOAD) == b"_0A00001A"
    assert build_block_address(0x38, 12345, BLOCK_SUFFIX_UPLOAD) == b"_0" + b"8" + b"12345" + b"A"

def test_block_address_rejects_an_impossible_block_number():
    with pytest.raises(ValueError, match="块号越界"):
        build_block_address(0x41, 100000, BLOCK_SUFFIX_DOWNLOAD)

def test_encode_password_is_the_eight_byte_snap7_encoding():
    """snap7 的 `encode_password`：补空格 → 异或 0x55 → 与前第 2 字节链式异或。"""
    assert encode_password("a") == bytes([0x34, 0x75, 0x41, 0x00, 0x34, 0x75, 0x41, 0x00])
    assert len(encode_password("a")) == 8

def test_encode_password_rejects_an_empty_password():
    """空口令与超长口令都报错 —— 截断出来的口令是对端解不出来的另一个口令。"""
    with pytest.raises(ValueError, match="口令长度非法"):
        encode_password("")
    with pytest.raises(ValueError, match="口令长度非法"):
        encode_password("123456789")

def test_clock_is_ten_bytes_of_bcd():
    """1990-01-01 00:00:00 是周一 → 星期位 2（1 = 周日 … 7 = 周六）。"""
    assert build_clock(90, 1, 1) == bytes([0x00, 0x19, 0x90, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02])
    # 2024-02-29 13:05:09 是周四 → 星期位 5
    assert build_clock(24, 2, 29, 13, 5, 9) == bytes(
        [0x00, 0x19, 0x24, 0x02, 0x29, 0x13, 0x05, 0x09, 0x00, 0x05]
    )

def test_clock_maps_the_two_digit_year_like_snap7():
    """两位年：90..99 → 1990..1999，00..89 → 2000..2089。"""
    assert build_clock(90, 1, 1)[2] == 0x90
    assert build_clock(89, 1, 1)[2] == 0x89

def test_download_sizes_is_thirteen_ascii_bytes():
    """长度表 = `1` + 6 位总长 + 6 位 MC7 长度；空块时两个长度都是 0。"""
    assert build_download_sizes(0, 0) == b"1000000000000"
    assert build_download_sizes(1234, 56) == b"1001234000056"
    assert len(build_download_sizes(0, 0)) == 13

def test_read_response_pads_odd_length_items_but_not_the_last():
    """奇数长度的载荷之间补一个 0x00，最后一项不补。"""
    adapter = load_s7_adapter()
    payload = _response(
        adapter, "s7.read_var_multi", BuildContext(), transport_size=1, count=1
    )
    # 数据块：两个 (返回码 00 + 传输尺寸 04 + 长度 0008 + 1 字节载荷)，中间补 00
    assert payload.hex().endswith("ff04000800" + "00" + "ff04000800")

def test_write_request_pads_odd_length_items_but_not_the_last():
    """多项写的数据段：每项 4 字节头 + 载荷，奇数长度之间补零。"""
    adapter = load_s7_adapter()
    payload = _request(adapter, "s7.write_var_multi", BuildContext(), data=[1, 2, 3])
    assert payload.hex().endswith("00040018010203" + "00" + "00040018010203")

def test_normal_responses_are_ack_data_for_every_operation():
    """正常应答一律 ACK_DATA(0x03)。

    依据：snap7 服务端对读、写、建立通信、PI 服务与块传送的应答全是
    ACK_DATA；tshark 也只在 rosctr = 0x03 时才解参数块与数据块。
    """
    adapter = load_s7_adapter()
    catalog = get_catalog("s7")
    for name, entry in catalog.operations.items():
        if get_layout(entry.layout).rosctr != ROSCTR_JOB:
            continue  # USERDATA 的应答仍是 0x07，不是 Job 层的应答
        payload = _response(adapter, name, BuildContext())
        assert payload[8] == RESPONSE_ROSCTR, f"{name} 的应答 PDU 类型不是 ACK_DATA"

def test_userdata_responses_keep_the_userdata_pdu_type():
    """USERDATA 的应答仍是 0x07 —— 它不是 Job 层的应答。"""
    adapter = load_s7_adapter()
    payload = _response(adapter, "s7.read_szl", BuildContext())
    assert payload[8] == 0x07

def test_exception_response_is_a_bare_ack_with_the_error_class():
    """异常应答是裸 ACK(0x02)：12 字节头，参数块与数据块皆空。"""
    adapter = load_s7_adapter()
    payload = _response(adapter, "s7.read_var", BuildContext(), variant=Variant.EXCEPTION)
    assert payload.hex() == "0300001302f080320200000001000000008400"
    assert payload[8] == ERROR_ROSCTR
    assert payload[-2:] == bytes([ERROR_CLASS, ERROR_CODE])

def test_userdata_exception_keeps_a_ten_byte_header():
    """USERDATA 的异常应答头仍是 10 字节 —— 错误码在参数块里，头里没有那两字节。"""
    adapter = load_s7_adapter()
    payload = _response(adapter, "s7.read_szl", BuildContext(), variant=Variant.EXCEPTION)
    # TPKT(4) + COTP(3) + 头(10) + 参数块(12) + 数据块(4)
    assert len(payload) == 4 + 3 + 10 + 12 + 4
    # 头里的 PDU 类型是 USERDATA，没有错误类/错误码两字节
    assert payload[8] == 0x07
    # 错误码在参数块的末尾两字节（高位在前）
    assert payload[-6:-4] == bytes([ERROR_CLASS, ERROR_CODE])

def test_exception_metadata_carries_the_wire_error_code():
    """metadata 里的异常码要与线上的错误类/错误码对得上。"""
    adapter = load_s7_adapter()
    frame = adapter.build_response(
        Operation(op="s7.read_var", variant=Variant.EXCEPTION), BuildContext()
    )
    assert frame.metadata["exception_code"] == S7_EXCEPTION_CODE

def _registered_same_frame_operations() -> set[str]:
    """**显式登记**的「边界变体与正常变体同帧」例外集。

    例外集写在 `layouts.BOUNDARY_SAME_FRAME_OPERATIONS` 里 —— 不是靠
    「从 catalog 推导」这种隐式办法：例外要在代码里看得见，还要与
    catalog 摘要里的登记一致（由 `tests/test_s7_catalog.py` 钉住两者一致）。
    """
    return set(BOUNDARY_SAME_FRAME_OPERATIONS)

def test_every_boundary_variant_differs_from_the_normal_variant():
    """遍历 catalog 的全部操作，断言正常变体与边界变体的帧不相同。

    例外只有登记在案的那些（`s7.plc_control`）—— PI 服务的参数块在 snap7
    里有 16/18/20/22 四种长度，本仓只产热启动（20 字节）形态，那个操作
    没有可变的参数维度。
    """
    adapter = load_s7_adapter()
    catalog = get_catalog("s7")
    same_frame = _registered_same_frame_operations()
    checked = []
    for name, entry in catalog.operations.items():
        if "boundary" not in entry.variants:
            continue
        normal = _request(adapter, name, BuildContext())
        boundary = adapter.build(
            Operation(op=name, variant=Variant.BOUNDARY), BuildContext()
        ).payload
        if name in same_frame:
            assert normal == boundary, f"{name} 是登记在案的例外，却与边界变体不同"
            continue
        assert normal != boundary, f"{name} 的边界变体与正常变体逐字节相同"
        checked.append(name)
    assert len(checked) == 19

def test_the_only_registered_same_frame_operation_is_plc_control():
    """登记在案的例外只有一个 —— 它是 catalog 声明的常量参数，不是漏顶。"""
    assert _registered_same_frame_operations() == {"s7.plc_control"}

def test_a_truncated_frame_reports_a_parse_failure_without_fabricating_fields():
    """畸形帧的解析结果里**不得有编造的字段**（P2 Task 8 的口径）。"""
    layout = get_layout("s7_read_var")
    view = inspect_frame(layout, b"\x03\x00\x00\x10" + b"\x00" * 8, BuildContext(), "request")
    assert "解析失败" in view.summary
    assert [f.name for f in view.fields] == []

def test_inspect_reports_the_pdu_type_and_the_function_code():
    adapter = load_s7_adapter()
    payload = _request(adapter, "s7.read_var", BuildContext())
    view = adapter.inspect("s7.read_var", payload, BuildContext(), "request")
    names = [f.name for f in view.fields]
    assert "PDU 类型" in names
    assert "功能码" in names
    assert "解析失败" not in view.summary
    fields = {f.name: f.value for f in view.fields}
    assert fields["PDU 类型"] == "0x01（Job）"
    assert fields["功能码"] == "0x04（Read Var）"
    assert fields["项数"] == "1"

def test_inspect_reports_the_data_item_of_a_read_response():
    adapter = load_s7_adapter()
    payload = _response(adapter, "s7.read_var", BuildContext())
    view = adapter.inspect("s7.read_var", payload, BuildContext(), "response")
    fields = {f.name: f.value for f in view.fields}
    assert fields["PDU 类型"] == "0x03（Ack_Data）"
    assert "数据项 1" in fields
    assert "返回码 0xFF（Success）" in fields["数据项 1"]

def test_inspect_reports_an_exception_response():
    adapter = load_s7_adapter()
    payload = _response(adapter, "s7.read_var", BuildContext(), variant=Variant.EXCEPTION)
    view = adapter.inspect("s7.read_var", payload, BuildContext(), "response")
    assert view.is_exception
    assert view.exception_code == S7_EXCEPTION_CODE

def test_inspect_of_a_frame_with_a_wrong_protocol_id_fails():
    """协议标识不对就是不对 —— 不许拿别的协议的头凑出一个「看起来能解」的预览。"""
    layout = get_layout("s7_read_var")
    frame = bytearray(_request(load_s7_adapter(), "s7.read_var", BuildContext()))
    frame[7] = 0x33
    view = inspect_frame(layout, bytes(frame), BuildContext(), "request")
    assert "解析失败" in view.summary
    assert [f.name for f in view.fields] == []

def test_the_response_pdu_type_comes_from_the_layout():
    """线上那个 PDU 类型字节必须等于**布局声明**的值。

    布局的头是唯一的事实来源 —— 适配器不许再注入第二份（两份可能对不上的
    说法，迟早会有一份是错的；2026-11-12 的复评就抓到过布局写 0x02、
    适配器写 0x03 的这么一处）。
    """
    adapter = load_s7_adapter()
    catalog = get_catalog("s7")
    for name, entry in catalog.operations.items():
        layout = get_layout(entry.layout)
        frame = adapter.build_response(Operation(op=name), BuildContext())
        assert frame.payload[8] == layout.response_rosctr, f"{name} 的应答 PDU 类型与布局不符"
        assert frame.metadata["rosctr"] == layout.response_rosctr, f"{name} 的 metadata 与布局不符"

def test_no_job_response_carries_the_bare_ack():
    """Job 层的正常应答里不该再出现 ACK(0x02) —— 那是异常应答的形状。"""
    adapter = load_s7_adapter()
    catalog = get_catalog("s7")
    for name, entry in catalog.operations.items():
        if get_layout(entry.layout).rosctr != ROSCTR_JOB:
            continue
        payload = _response(adapter, name, BuildContext())
        assert payload[8] != ERROR_ROSCTR, f"{name} 的正常应答用了 ACK(0x02)"

def _userdata_data_block(frame: bytes) -> bytes:
    """USERDATA 帧的数据块 —— 头(10) + 参数块(parlg) 之后的那一段。"""
    parameter_length = int.from_bytes(frame[13:15], "big")
    start = 7 + 10 + parameter_length
    return frame[start : start + int.from_bytes(frame[15:17], "big")]

@pytest.mark.parametrize(
    ("op", "szl_id"),
    [("s7.read_szl", b"\x00\x11"), ("s7.system_state", b"\x04\x24")],
)
def test_the_szl_response_echoes_the_requested_szl_id(op, szl_id):
    """SZL 读的应答必须回显请求里的 SZL ID —— 写死一个固定值就与请求对不上。

    边界变体请求的是 0xFFFF，应答也得是 0xFFFF。
    """
    adapter = load_s7_adapter()
    normal = _response(adapter, op, BuildContext())
    boundary = _response(adapter, op, BuildContext(), variant=Variant.BOUNDARY)
    # 数据项：返回码(1) + 传输尺寸(1) + 长度(2)，之后才是载荷
    assert _userdata_data_block(normal)[4:6] == szl_id
    assert _userdata_data_block(boundary)[4:6] == b"\xff\xff"

def test_the_system_state_response_echoes_its_own_szl_id():
    """`s7.system_state` 的 SZL ID 是 0x0424 —— 与 `read_szl` 的 0x0011 不同。"""
    adapter = load_s7_adapter()
    payload = _response(adapter, "s7.system_state", BuildContext())
    assert _userdata_data_block(payload)[4:6] == b"\x04\x24"

def test_inspect_flags_a_userdata_exception_response():
    """USERDATA 应答的错误码在**参数块末尾两字节**里 —— 预览必须认出来。

    认不出来的话，web 预览会把异常帧显示成正常帧（`is_exception` 是
    `icsgen/web/service.py` 唯一的判据）。
    """
    adapter = load_s7_adapter()
    payload = _response(adapter, "s7.read_szl", BuildContext(), variant=Variant.EXCEPTION)
    view = adapter.inspect("s7.read_szl", payload, BuildContext(), "response")
    assert view.is_exception
    assert view.exception_code == S7_EXCEPTION_CODE
    assert "解析失败" not in view.summary

def test_a_normal_userdata_response_is_not_flagged_as_an_exception():
    adapter = load_s7_adapter()
    payload = _response(adapter, "s7.read_szl", BuildContext())
    view = adapter.inspect("s7.read_szl", payload, BuildContext(), "response")
    assert not view.is_exception

def test_inspect_rejects_a_parameter_block_whose_item_count_lies():
    """参数块说 3 项却只带 1 项 —— 把截断的帧显示成完整的帧就是在编造字段。"""
    layout = get_layout("s7_read_var")
    frame = bytearray(_request(load_s7_adapter(), "s7.read_var", BuildContext()))
    frame[18] = 0x03  # 项数撒谎
    view = inspect_frame(layout, bytes(frame), BuildContext(), "request")
    assert "解析失败" in view.summary
    assert "项数" in view.summary
    assert [f.name for f in view.fields] == []

def test_inspect_rejects_a_data_item_whose_length_lies():
    """数据项说 65535 字节而实际只有 4 字节 —— 同上。"""
    layout = get_layout("s7_read_var")
    frame = bytearray(_response(load_s7_adapter(), "s7.read_var", BuildContext()))
    frame[23:25] = b"\xff\xff"  # 数据项的长度字段撒谎
    view = inspect_frame(layout, bytes(frame), BuildContext(), "response")
    assert "解析失败" in view.summary
    assert [f.name for f in view.fields] == []

def test_inspect_rejects_a_frame_whose_data_block_length_lies():
    """头里的数据块长度撒谎 —— 报文被截断。"""
    layout = get_layout("s7_read_var")
    frame = bytearray(_request(load_s7_adapter(), "s7.read_var", BuildContext()))
    frame[15:17] = b"\x00\x05"
    view = inspect_frame(layout, bytes(frame), BuildContext(), "request")
    assert "解析失败" in view.summary
    assert [f.name for f in view.fields] == []

def test_inspect_rejects_a_frame_whose_cotp_type_is_wrong():
    """COTP 类型不对 —— 不是 DT 就不是 S7comm 的帧。"""
    layout = get_layout("s7_read_var")
    frame = bytearray(_request(load_s7_adapter(), "s7.read_var", BuildContext()))
    frame[5] = 0xE0  # COTP CR，不是 DT
    view = inspect_frame(layout, bytes(frame), BuildContext(), "request")
    assert "解析失败" in view.summary
    assert [f.name for f in view.fields] == []

def test_inspect_rejects_a_tpkt_frame_that_is_truncated():
    """TPKT 声明的长度比实际长 —— 帧被截断了。"""
    layout = get_layout("s7_read_var")
    frame = bytearray(_request(load_s7_adapter(), "s7.read_var", BuildContext()))
    frame[2:4] = b"\x00\xff"
    view = inspect_frame(layout, bytes(frame), BuildContext(), "request")
    assert "解析失败" in view.summary
    assert [f.name for f in view.fields] == []

def test_registry_lists_the_s7_protocol():
    info = get_protocol("s7")
    assert info.name == "s7"
    assert info.coverage_threshold == 60
    assert info.transports == ("tcp",)

def test_registry_adapter_is_usable():
    adapter = get_adapter("s7")
    assert adapter.name == "s7"
    assert len(adapter.operations) == 24

def test_registry_lists_the_registered_protocols():
    # 注册表的完整清单由 tests/test_registry.py 把守，这里只断言 s7 自己在册
    names = [info.name for info in available_protocols()]
    assert "s7" in names
    assert names == sorted(set(names))

def test_catalog_has_68_coverage_entries():
    catalog = get_catalog("s7")
    assert catalog.count() == 24
    assert catalog.coverage_count() == 68


# ================= 源：tests/test_s7_catalog.py =================

try:
    import snap7  # noqa: F401 —— 只为判断在不在

    HAVE_SNAP7 = True
except ImportError:  # pragma: no cover —— 取决于环境有没有装
    HAVE_SNAP7 = False

#: 下面「黄金字节对照」那一组要**拿 snap7 自己的构造器**逐字节比 ——
#: snap7 没装时只跳**这一组**，本文件其余的纯数据断言照常执行。
#: （snap7 是可选依赖：`pip install 'icsgen[s7]'`）
requires_snap7 = pytest.mark.skipif(
    not HAVE_SNAP7,
    reason="snap7 是可选依赖（pip install 'icsgen[s7]'）",
)

CATALOG = (
    Path(__file__).resolve().parents[1]
    / "icsgen"
    / "protocols"
    / "s7"
    / "catalog.yaml"
)

catalog = load_catalog(CATALOG)

#: 规格 §5 的 24 个操作名
EXPECTED_OPERATIONS = {
    "s7.read_var",
    "s7.write_var",
    "s7.read_var_multi",
    "s7.write_var_multi",
    "s7.request_download",
    "s7.download_block",
    "s7.download_ended",
    "s7.start_upload",
    "s7.upload",
    "s7.end_upload",
    "s7.plc_control",
    "s7.plc_stop",
    "s7.setup_communication",
    "s7.read_var_userdata",
    "s7.read_szl",
    "s7.system_state",
    "s7.list_blocks",
    "s7.list_blocks_of_type",
    "s7.block_info",
    "s7.set_password",
    "s7.clear_password",
    "s7.get_clock",
    "s7.set_clock",
    "s7.read_multi_szl",
}

#: 读/写变量类的操作（它们带 area/db/address/count/transport_size 参数）
VAR_OPERATIONS = {
    "s7.read_var",
    "s7.write_var",
    "s7.read_var_multi",
    "s7.write_var_multi",
}

#: USERDATA 层的操作（组号 + 子功能号两字节功能码）
USERDATA_OPERATIONS = {
    "s7.read_var_userdata",
    "s7.read_szl",
    "s7.system_state",
    "s7.list_blocks",
    "s7.list_blocks_of_type",
    "s7.block_info",
    "s7.set_password",
    "s7.clear_password",
    "s7.get_clock",
    "s7.set_clock",
    "s7.read_multi_szl",
}

def _userdata_ops() -> list:
    return [catalog.get(name) for name in sorted(USERDATA_OPERATIONS)]

def test_catalog_declares_the_twenty_four_operations():
    assert len(catalog.operations) == 24

def test_operation_names_match_the_spec():
    assert set(catalog.operations) == EXPECTED_OPERATIONS

def test_coverage_count_reaches_the_p3_threshold():
    # 20 个带参数的操作 × 3 变体 + 4 个无参数的操作 × 2 变体 = 68
    assert catalog.coverage_count() == 68
    assert catalog.coverage_count() >= 60

def test_every_operation_references_an_existing_layout():
    for entry in catalog.operations.values():
        assert entry.layout in LAYOUTS, f"{entry.name} 引用了不存在的布局 {entry.layout}"
        assert get_layout(entry.layout) is LAYOUTS[entry.layout]

def test_catalog_declares_the_tcp_transport_only():
    assert catalog.protocol == "s7"
    assert catalog.transports == ("tcp",)

def test_userdata_operations_use_a_two_byte_function_code():
    for entry in _userdata_ops():
        assert entry.code_width == 2, f"{entry.name} 的功能码必须占两个字节"

def test_userdata_function_code_decodes_to_group_and_subfunction():
    """组号与子功能号都要能从 `func_code` 里还原出来，不许丢一个字节。"""
    for entry in _userdata_ops():
        group = entry.func_code >> 8
        subfunction = entry.func_code & 0xFF
        # 组号落在高字节、子功能号落在低字节
        assert group in s7.USERDATA_GROUPS, f"{entry.name} 的组号非法：0x{group:02X}"
        assert subfunction in s7.USERDATA_SUBFUNCTIONS[group], (
            f"{entry.name} 的子功能号 0x{subfunction:02X} 不在组 0x{group:02X} 的支持列表里"
        )
        # 重新拼回去必须还是同一个功能码（没有截断、没有进位）
        assert (group << 8) | subfunction == entry.func_code

def test_userdata_summary_names_the_group_and_the_subfunction():
    """摘要必须说清「哪个组、哪个子功能」—— 两字节功能码单看数字没有意义。"""
    for entry in _userdata_ops():
        group = entry.func_code >> 8
        subfunction = entry.func_code & 0xFF
        assert f"0x{group:02X}" in entry.summary, f"{entry.name} 的摘要没写组号"
        assert f"0x{subfunction:02X}" in entry.summary, f"{entry.name} 的摘要没写子功能号"

def test_job_operations_use_a_single_byte_function_code():
    for entry in catalog.operations.values():
        if entry.name in USERDATA_OPERATIONS:
            continue
        assert entry.code_width == 1, f"{entry.name} 的功能码是一个字节"
        assert entry.func_code in s7.FUNCTIONS, (
            f"{entry.name} 的功能码 0x{entry.func_code:02X} 不在 snap7 的功能码表里"
        )

def test_userdata_groups_are_supported_by_snap7():
    """用 snap7 导出的组/子功能表断言 —— 不许手抄一份表。"""
    for entry in _userdata_ops():
        group = entry.func_code >> 8
        subfunction = entry.func_code & 0xFF
        assert group not in s7.USERDATA_UNSUPPORTED_GROUPS, (
            f"{entry.name} 用了本仓不支持的组 0x{group:02X}"
            f"（{s7.USERDATA_GROUPS[group]}）—— snap7 的 S7UserDataSubfunction "
            f"没给这组列出任何子功能号"
        )
        assert group in s7.USERDATA_SUBFUNCTIONS, (
            f"{entry.name} 的组 0x{group:02X} 不在 snap7 的子功能表里"
        )
        assert subfunction in s7.USERDATA_SUBFUNCTIONS[group]

def test_no_operation_uses_the_unsupported_programmer_group():
    """规格 §5 第 14 行原写的组 0x01（Programmer）必须已被替换掉。"""
    for entry in _userdata_ops():
        assert (entry.func_code >> 8) != 0x01

def test_address_is_a_byte_address():
    """`address` 是字节地址 —— 摘要必须写明，且上界换算后仍装得下 3 字节。"""
    for name in VAR_OPERATIONS:
        entry = catalog.get(name)
        assert "字节地址" in entry.summary, f"{name} 的摘要没写明 address 是字节地址"
        maximum = entry.params["address"]["maximum"]
        assert maximum * 8 <= 0xFFFFFF, f"{name} 的 address 上界换算成线上地址会溢出 3 字节"

def test_db_is_non_zero_only_for_db_areas():
    """DB 区（0x84/0x85）的 DB 号非零，其余区域一律 0 —— snap7 客户端也这么清零。"""
    for name in VAR_OPERATIONS:
        entry = catalog.get(name)
        assert entry.params["db"]["default"] == 1
        assert entry.params["area"]["default"] == 0x84
        assert "0x84/0x85" in entry.summary, f"{name} 的摘要没写 DB 号的清零规则"

def test_bit_count_never_exceeds_eight():
    """BIT 的字节长度口径（恒 1 字节）只在 `count ≤ 8` 时成立。"""
    for name in VAR_OPERATIONS:
        entry = catalog.get(name)
        count = entry.params["count"]
        assert count["maximum"] <= 8, f"{name} 的 count 上界超过 8"
        assert count["default"] <= 8, f"{name} 的 count 缺省值超过 8"

def test_wire_item_keeps_the_db_number_for_db_areas():
    for area in (0x84, 0x85):
        parsed = item.parse_item(
            build_wire_item(
                area=area, db=7, address=0, count=4, transport_size=0x02
            )
        )
        assert parsed["db"] == 7, f"区域 0x{area:02X} 应当保留 DB 号"

def test_wire_item_clears_the_db_number_for_other_areas():
    for area in (0x81, 0x82, 0x83, 0x1C, 0x1D):
        parsed = item.parse_item(
            build_wire_item(
                area=area, db=7, address=0, count=4, transport_size=0x02
            )
        )
        assert parsed["db"] == 0, f"区域 0x{area:02X} 的 DB 号必须清零"

def test_wire_address_is_the_byte_address_times_eight():
    for transport_size in (0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08):
        parsed = item.parse_item(
            build_wire_item(
                area=0x84, db=1, address=3, count=1, transport_size=transport_size
            )
        )
        assert parsed["address"] == 3 * 8, f"传输尺寸 0x{transport_size:02X} 的地址换算不对"

def test_wire_address_is_the_element_index_for_timers_and_counters():
    for transport_size in (0x1C, 0x1D, 0x1E, 0x1F):
        parsed = item.parse_item(
            build_wire_item(
                area=0x1D, db=0, address=3, count=1, transport_size=transport_size
            )
        )
        assert parsed["address"] == 3, f"传输尺寸 0x{transport_size:02X} 的地址不该乘 8"

def test_wire_item_uses_the_golden_address_item():
    """默认参数（DB1、BYTE、4 个）拼出来就是 `item.py` 的黄金值。"""
    assert (
        build_wire_item(area=0x84, db=1, address=0, count=4, transport_size=0x02).hex()
        == "120a10020004000184000000"
    )

def test_every_layout_encodes_a_frame():
    """每个布局都要能编码出一帧，且头里的长度字段与实际段长一致。"""
    for name, layout in LAYOUTS.items():
        frame = layout.encode_request({})
        # 头是 protid(1) | rosctr(1) | redid(2) | pduref(2) | parlg(2) | datlg(2)
        parameter_length, data_length = struct.unpack(">HH", frame[6:10])
        assert len(frame) == 10 + parameter_length + data_length, name
        assert frame[10 : 10 + parameter_length], name

def test_header_declares_the_s7_protocol_id():
    for name, layout in LAYOUTS.items():
        assert layout.header.request[0].default == s7.PROTOCOL_ID == 0x32, name

def test_userdata_layouts_use_the_userdata_pdu_type():
    for name, layout in LAYOUTS.items():
        expected = (
            s7.ROSCTR_USERDATA
            if name.startswith("s7_userdata")
            else s7.ROSCTR_JOB
        )
        assert layout.rosctr == expected, name
        assert layout.header.request[1].default == expected, name

def _snap7_protocol():
    import snap7.s7protocol

    return snap7.s7protocol.S7Protocol()

def _request_frame(layout_name: str, **values) -> bytes:
    """按布局拼一帧请求。

    序列号落在 `pduref`（PDU 引用号）里 —— snap7 的头是
    `protid | rosctr | 冗余号(2) | 序列号(2) | parlg(2) | datlg(2)`，
    它的首个请求序列号是 1。
    """
    layout = get_layout(layout_name)
    return layout.encode_request({"pduref": 1, **values})

@requires_snap7
def test_read_var_matches_snap7_byte_for_byte():
    from snap7.datatypes import S7Area, S7WordLen

    snap = _snap7_protocol()
    expected = snap.build_read_request(S7Area.DB, 1, 0, S7WordLen.BYTE, 4)
    actual = _request_frame(
        "s7_read_var",
        items=item.build_item(
            area=0x84, db=1, address=0, count=4, transport_size=0x02
        ),
    )
    assert actual == expected

@requires_snap7
def test_write_var_matches_snap7_byte_for_byte():
    from snap7.datatypes import S7Area, S7WordLen

    snap = _snap7_protocol()
    expected = snap.build_write_request(S7Area.DB, 1, 0, S7WordLen.BYTE, b"\x01\x02\x03\x04")
    actual = _request_frame(
        "s7_write_var",
        items=item.build_item(
            area=0x84, db=1, address=0, count=4, transport_size=0x02
        ),
        data=b"\x01\x02\x03\x04",
    )
    assert actual == expected

@requires_snap7
def test_setup_communication_matches_snap7_byte_for_byte():
    snap = _snap7_protocol()
    expected = snap.build_setup_communication_request(1, 1, 480)
    actual = _request_frame("s7_setup_communication")
    assert actual == expected

@requires_snap7
def test_plc_control_matches_snap7_byte_for_byte():
    snap = _snap7_protocol()
    expected = snap.build_plc_control_request("hot_start")
    actual = _request_frame("s7_plc_control")
    assert actual == expected

@requires_snap7
def test_plc_stop_matches_snap7_byte_for_byte():
    snap = _snap7_protocol()
    expected = snap.build_plc_control_request("stop")
    actual = _request_frame("s7_plc_stop")
    assert actual == expected

@requires_snap7
def test_start_upload_matches_snap7_byte_for_byte():
    snap = _snap7_protocol()
    expected = snap.build_start_upload_request(0x41, 1)
    actual = _request_frame("s7_start_upload")
    assert actual == expected

@requires_snap7
def test_upload_matches_snap7_byte_for_byte():
    snap = _snap7_protocol()
    expected = snap.build_upload_request(1)
    actual = _request_frame("s7_upload")
    assert actual == expected

@requires_snap7
def test_end_upload_matches_snap7_byte_for_byte():
    snap = _snap7_protocol()
    expected = snap.build_end_upload_request(1)
    actual = _request_frame("s7_end_upload")
    assert actual == expected

@requires_snap7
def test_request_download_matches_snap7_byte_for_byte():
    snap = _snap7_protocol()
    expected = snap.build_download_request(0x41, 1, b"")
    actual = _request_frame("s7_request_download")
    assert actual == expected

@requires_snap7
def test_read_szl_matches_snap7_byte_for_byte():
    snap = _snap7_protocol()
    expected = snap.build_read_szl_request(0x0011, 0)
    actual = _request_frame("s7_userdata_szl")
    assert actual == expected

@requires_snap7
def test_get_clock_matches_snap7_byte_for_byte():
    snap = _snap7_protocol()
    expected = snap.build_get_clock_request()
    actual = _request_frame("s7_userdata_get_clock")
    assert actual == expected

@requires_snap7
def test_set_clock_matches_snap7_byte_for_byte():
    import datetime

    snap = _snap7_protocol()
    expected = snap.build_set_clock_request(datetime.datetime(1990, 1, 1, 0, 0, 0))
    actual = _request_frame("s7_userdata_set_clock")
    assert actual == expected

@requires_snap7
def test_set_password_matches_snap7_byte_for_byte():
    snap = _snap7_protocol()
    expected = snap.build_set_session_password_request(snap.encode_password("a"))
    actual = _request_frame("s7_userdata_set_password")
    assert actual == expected

@requires_snap7
def test_clear_password_matches_snap7_byte_for_byte():
    snap = _snap7_protocol()
    expected = snap.build_clear_session_password_request()
    actual = _request_frame("s7_userdata_clear_password")
    assert actual == expected

@requires_snap7
def test_list_blocks_matches_snap7_byte_for_byte():
    snap = _snap7_protocol()
    expected = snap.build_list_blocks_request()
    actual = _request_frame("s7_userdata_list_blocks")
    assert actual == expected

@requires_snap7
def test_list_blocks_of_type_matches_snap7_byte_for_byte():
    snap = _snap7_protocol()
    expected = snap.build_list_blocks_of_type_request(0x41)
    actual = _request_frame("s7_userdata_list_blocks_of_type")
    assert actual == expected

@requires_snap7
def test_block_info_matches_snap7_byte_for_byte():
    snap = _snap7_protocol()
    expected = snap.build_get_block_info_request(0x41, 1)
    actual = _request_frame("s7_userdata_block_info")
    assert actual == expected

@requires_snap7
def test_the_list_blocks_response_payload_is_a_legal_block_count_response():
    """「列出全部块」的应答载荷必须是 7 个**合法的块计数项**。

    snap7 的 `parse_list_blocks_response` 要求载荷正好 28 字节，每项是
    `0x30 | 块类型 | 计数(2)`，块类型取遍 0x38/0x41/0x42/0x43/0x44/0x45/
    0x46 —— 全零的载荷它会判 "Invalid block-count response entry"。
    """
    from snap7.s7protocol import S7Protocol

    layout = get_layout("s7_userdata_list_blocks")
    frame = layout.encode_response({})
    parameter_length = struct.unpack(">H", frame[6:8])[0]
    data = frame[10 + parameter_length :]
    payload = data[4:]
    assert len(payload) == 28, payload.hex()
    types = [payload[offset + 1] for offset in range(0, 28, 4)]
    assert types == [0x38, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46], payload.hex()
    for offset in range(0, 28, 4):
        assert payload[offset] == 0x30, payload.hex()

    # snap7 自己的客户端解析器要认得这个应答
    response = S7Protocol().parse_response(frame)
    counts = S7Protocol().parse_list_blocks_response(response)
    assert counts["DBCount"] == 0

@pytest.mark.parametrize(
    "name",
    sorted(LAYOUTS),
)
def test_layout_request_and_response_encode(name):
    layout = get_layout(name)
    assert layout.encode_request({})
    assert layout.encode_response({})

def test_plc_control_names_the_constant_instead_of_a_block_count():
    """PI 服务参数块的 `fd 00` 是**固定常量** —— 不许再叫「块数」。"""
    entry = catalog.get("s7.plc_control")
    assert "pi_block_count" in entry.params, "PI 服务的常量字段得叫 pi_block_count"
    assert "block_count" not in entry.params, "「块数」这个说法没有协议依据"
    fields = {f.name: f for f in get_layout("s7_plc_control").layout.request}
    assert "pi_block_count" in fields
    assert fields["pi_block_count"].default == 0xFD00

def test_plc_control_summary_states_the_constant_and_drops_the_false_claims():
    """摘要里的事实依据必须是真的 —— 「小端」「253」都是编的。"""
    summary = catalog.get("s7.plc_control").summary
    assert "FD00H" in summary, "摘要得说清这是 FD00H 常量"
    assert "常量" in summary, "摘要得说清这是常量"
    for lie in ("小端", "253", "块数"):
        assert lie not in summary, f"摘要里不该再有「{lie}」这个说法"

@requires_snap7
def test_plc_control_keeps_the_fd00_bytes_on_the_wire():
    """常量在线上仍是 `fd 00` —— 改的是解释，不是字节。"""
    frame = _request_frame("s7_plc_control")
    assert frame[17:19] == b"\xfd\x00", frame.hex()
    snap = _snap7_protocol()
    assert frame == snap.build_plc_control_request("hot_start")

def test_plc_control_constant_cannot_be_moved_by_a_variant():
    """常量不许被边界变体顶到别的值上 —— 值域就是一个点。"""
    schema = catalog.get("s7.plc_control").params["pi_block_count"]
    assert schema["minimum"] == schema["maximum"] == 0xFD00

def test_items_of_a_non_multiple_length_are_rejected():
    """13 字节的请求项静默整除会造出自相矛盾的帧 —— 必须报错。"""
    layout = get_layout("s7_read_var")
    with pytest.raises(ValueError, match="12"):
        layout.encode_request({"items": b"\x00" * 13})

@pytest.mark.parametrize(("length", "expected"), [(12, 1), (24, 2), (36, 3)])
def test_item_count_follows_the_item_byte_length(length, expected):
    layout = get_layout("s7_read_var")
    frame = layout.encode_request({"items": b"\x00" * length})
    assert frame[11] == expected, frame.hex()

def test_read_responses_carry_ack_data():
    """读回数据的应答是 0x03（Ack_Data）—— 0x02 是没有数据的确认。"""
    for name in ("s7_read_var",):
        assert get_layout(name).encode_response({})[1] == 0x03, name

def test_every_job_response_carries_ack_data():
    """Job 层的**成功**应答一律是 0x03（Ack_Data）。

    依据：snap7 服务端对读、写、建立通信、PI 服务与块传送的应答全是
    ACK_DATA（`server/__init__.py` 的 847/891/975/1095/1180/1221/1250/
    2443/2521/2569/2650 行）；**只有** `_build_error_response`（第 1679 行）
    用 Ack(0x02)，那是异常应答，由适配器单独编码。

    ⚠️ 这条断言与「写与其它操作是 0x02」的旧说法**互相矛盾** —— 旧说法把
    「没有数据」当成了 Ack 的判据，而 snap7 的事实是 Ack 只出现在异常应答
    里（2026-11-12 的复评订正）。
    """
    for name, layout in LAYOUTS.items():
        if name.startswith("s7_userdata"):
            continue
        assert layout.encode_response({})[1] == 0x03, name

def test_userdata_response_header_is_ten_bytes():
    """USERDATA 的应答头是 10 字节 —— 错误码在参数块里，不在头里。"""
    for name, layout in LAYOUTS.items():
        if not name.startswith("s7_userdata"):
            continue
        assert len(layout.header.response) == 6, name
        assert layout.encode_response({})[1] == 0x07, name

def test_the_response_header_declares_its_own_rosctr():
    """头布局里的缺省值就是应答的 rosctr —— 声明与产出不许两说。"""
    for name, layout in LAYOUTS.items():
        assert layout.header.response[1].default == layout.encode_response({})[1], name

def _response_field(name: str, field: str):
    for f in get_layout(name).layout.response:
        if f.name == field:
            return f
    raise AssertionError(f"{name} 的应答里没有字段 {field}")

def test_list_blocks_response_default_is_seven_block_types_of_four_bytes():
    """「列出全部」的应答是 7 种块类型 × 4 字节（snap7 服务端）。

    每项是 `0x30 | 块类型 | 计数(2)` —— 全零不是合法的块计数表
    （snap7 的 `parse_list_blocks_response` 会拒收）。
    """
    default = _response_field("s7_userdata_list_blocks", "data").default
    assert len(default) == 28
    assert [default[offset + 1] for offset in range(0, 28, 4)] == [
        0x38,
        0x41,
        0x42,
        0x43,
        0x44,
        0x45,
        0x46,
    ]
    assert all(default[offset] == 0x30 for offset in range(0, 28, 4))

def test_list_blocks_of_type_response_default_is_not_the_copied_28():
    """「按类型列出」的应答是**每个匹配块 4 字节** —— 长度随实际块数走。"""
    default = _response_field("s7_userdata_list_blocks_of_type", "data").default
    assert bytes(default) == b"", "不能留一个没有依据的 28"

@pytest.mark.parametrize(
    "name",
    sorted(LAYOUTS),
)
def test_no_layout_has_duplicate_field_names(name):
    """参数块与数据块合并后不许有重名字段。

    重名不是「重复定义」那么无害：变体规划按**名字**把参数灌进取值字典，
    两段里同名的字段会互相覆盖（USERDATA 参数块的长度与数据块的长度就
    是这么串的）。
    """
    layout = get_layout(name)
    for side in ("request", "response"):
        names = [f.name for f in getattr(layout.layout, side)]
        assert len(names) == len(set(names)), f"{name} 的 {side} 布局里有重名字段"

@pytest.mark.parametrize(
    "name",
    sorted(catalog.operations),
)
def test_every_operation_produces_an_encodable_frame(name):
    """catalog 的缺省参数喂给变体规划后，帧必须编得出来。"""
    from icsgen.protocols.variants import plan_variant
    from icsgen.spec.model import Variant

    entry = catalog.get(name)
    layout = get_layout(entry.layout)
    params = _catalog_defaults(name)
    plan = plan_variant(
        layout.layout, entry.name, entry.func_code or 0, params, Variant.NORMAL
    )
    assert layout.encode_request(plan.request_values)
    assert layout.encode_response(plan.response_values)

def test_catalog_defaults_match_the_layout_defaults():
    """同名参数上，catalog 的缺省值必须与布局字段的缺省值一致。

    两处缺省值是**同一个事实**的两份抄本 —— 不一致就意味着有一份是错的，
    而帧里只会出现一份。
    """
    for entry in catalog.operations.values():
        layout = get_layout(entry.layout)
        fields = {f.name: f for f in layout.layout.request}
        for param, schema in entry.params.items():
            field = fields.get(param)
            if field is None or field.default is None:
                continue
            default = field.default
            if isinstance(default, (bytes, bytearray)):
                default = list(default)
            assert schema["default"] == default, (
                f"{entry.name} 的参数 {param}：catalog 缺省 {schema['default']!r} "
                f"与布局缺省 {field.default!r} 不一致"
            )

def _catalog_defaults(name: str) -> dict:
    entry = catalog.get(name)
    return {param: schema["default"] for param, schema in entry.params.items()}

@requires_snap7
def test_read_var_frame_from_catalog_defaults_matches_snap7():
    """catalog 的缺省参数 + 布局 → 的帧与 snap7 逐字节相同。"""
    from snap7.datatypes import S7Area, S7WordLen

    snap = _snap7_protocol()
    params = _catalog_defaults("s7.read_var")
    layout = get_layout(catalog.get("s7.read_var").layout)
    values = {
        **params,
        "items": build_wire_item(
            area=params["area"],
            db=params["db"],
            address=params["address"],
            count=params["count"],
            transport_size=params["transport_size"],
        ),
    }
    expected = snap.build_read_request(S7Area.DB, 1, 0, S7WordLen.BYTE, 4)
    assert layout.encode_request(values) == expected

@requires_snap7
def test_write_var_frame_from_catalog_defaults_matches_snap7():
    """写帧的数据段传输尺寸是 0x04（数据项那一档），不是地址项的 0x02。"""
    from snap7.datatypes import S7Area, S7WordLen

    snap = _snap7_protocol()
    params = _catalog_defaults("s7.write_var")
    layout = get_layout(catalog.get("s7.write_var").layout)
    values = {
        **params,
        "items": build_wire_item(
            area=params["area"],
            db=params["db"],
            address=params["address"],
            count=params["count"],
            transport_size=params["transport_size"],
        ),
    }
    expected = snap.build_write_request(S7Area.DB, 1, 0, S7WordLen.BYTE, b"\x01\x02\x03\x04")
    frame = layout.encode_request(values)
    assert frame == expected
    # 数据项的结构是「返回码(1) + 传输尺寸(1) + 长度(2) + 数据」
    parameter_length = struct.unpack(">H", frame[6:8])[0]
    assert frame[10 + parameter_length] == 0x00  # 返回码
    assert frame[10 + parameter_length + 1] == 0x04  # 数据项的传输尺寸

def test_start_upload_response_parameter_block_is_sixteen_bytes():
    """开始上传的应答参数块恒是 16 字节。

    依据：snap7 服务端 `_handle_start_upload`（`server/__init__.py` 第
    2437-2439 行）回的参数块是「功能码 + 6 保留 + 上传 ID + 3 保留 +
    5 位 ASCII 块长度」；tshark 4.4.14 要求正好 16 字节，短于此判
    Malformed（实测）。
    """
    layout = get_layout("s7_start_upload")
    frame = layout.encode_response({})
    parameter_length = struct.unpack(">H", frame[6:8])[0]
    assert parameter_length == 16, frame.hex()
    assert frame[12 : 12 + parameter_length] == (
        bytes([0x1D]) + bytes(6) + bytes([0x01]) + bytes(3) + b"00000"
    )

@pytest.mark.parametrize(
    "name",
    ["s7_userdata_szl", "s7_userdata_system_state"],
)
def test_szl_response_payload_is_at_least_eight_bytes(name):
    """SZL 读的应答载荷至少 8 字节 —— tshark 短于此判 Malformed（实测）。

    载荷的形状是「SZL ID(2) + 索引(2) + 记录长度(2) + 记录个数(2)」。
    """
    layout = get_layout(name)
    frame = layout.encode_response({})
    data_length = struct.unpack(">H", frame[8:10])[0]
    data = frame[10 + struct.unpack(">H", frame[6:8])[0] :][:data_length]
    # 数据项：返回码(1) + 传输尺寸(1) + 长度(2) + 载荷
    declared = struct.unpack(">H", data[2:4])[0]
    assert declared >= 8, f"{name} 的 SZL 载荷只有 {declared} 字节"
    assert len(data) - 4 == declared

@pytest.mark.parametrize(
    "name",
    ["s7_userdata_get_clock", "s7_userdata_set_clock"],
)
def test_clock_response_carries_a_valid_bcd_timestamp(name):
    """时钟应答的时刻必须是合法 BCD —— snap7 的 `parse_get_clock_response`
    对全零时刻报 "invalid BCD timestamp"（互验时会炸）。"""
    layout = get_layout(name)
    frame = layout.encode_response({})
    parameter_length = struct.unpack(">H", frame[6:8])[0]
    data = frame[10 + parameter_length :]
    clock = data[4:]
    assert len(clock) == 10
    assert clock[:2] == bytes([0x00, 0x19]), clock.hex(" ")
    for byte in clock[2:9]:
        assert byte >> 4 <= 9 and byte & 0x0F <= 9, f"非法 BCD：{clock.hex(' ')}"

def test_system_state_uses_the_szl_read_subfunction():
    """`s7.system_state` 走组 0x04 / 子功能 0x01（Read SZL）。

    规格 §5 第 16 行原写的子功能 0x02 在 snap7 侧**没有请求构造器**
    （`S7UserDataSubfunction.SYSTEM_STATE` 定义了却没人用），且 tshark
    4.4.14 会把它解成 Message service 而判 Malformed（实测）。改用
    组 0x04 / 子功能 0x01 + SZL ID 0x0424 —— 依据是 snap7 的
    `get_cpu_state` 实际走 `read_szl(0x0424, 0)`。
    """
    entry = catalog.get("s7.system_state")
    assert entry.func_code == 0x0401
    assert entry.func_code >> 8 == 0x04
    assert entry.func_code & 0xFF == 0x01
    assert entry.params["szl_id"]["default"] == 0x0424
    layout = get_layout(entry.layout)
    # 参数块里的 type|group 与子功能字节也要跟上
    # （USERDATA 请求头 10 字节，参数块第 6 字节是 type|group、第 7 字节是子功能）
    frame = _request_frame(entry.layout)
    assert frame[15] == 0x44, frame.hex()  # 0x4 << 4 | 组 0x04
    assert frame[16] == 0x01, frame.hex()  # 子功能 0x01

def test_system_state_summary_registers_the_spec_erratum():
    """勘误必须**登记在案** —— 摘要里要写清为什么改、依据是什么。"""
    summary = catalog.get("s7.system_state").summary
    assert "勘误" in summary
    assert "0x02" in summary, "摘要得写清规格原写的子功能 0x02"
    assert "0x0424" in summary, "摘要得写清改用的 SZL ID"
    assert "get_cpu_state" in summary, "摘要得写清 snap7 的依据"

def test_system_state_shares_the_function_code_with_read_szl():
    """两个操作共享功能码 0x0401 —— 靠 **SZL ID** 区分。

    这与 `read_szl` / `read_multi_szl` 共享 0x0401 的既有模式一致。
    """
    read_szl = catalog.get("s7.read_szl")
    system_state = catalog.get("s7.system_state")
    assert read_szl.func_code == system_state.func_code == 0x0401
    assert read_szl.params["szl_id"]["default"] != system_state.params["szl_id"]["default"]

def test_plc_control_summary_registers_the_boundary_exception():
    """「边界变体与正常变体同帧」这条例外必须**登记在案**。"""
    summary = catalog.get("s7.plc_control").summary
    assert "例外" in summary
    assert "边界变体" in summary
    assert "热启动" in summary
    for length in ("16", "18", "20", "22"):
        assert length in summary, f"摘要里没有提参数块的 {length} 字节形态"

def test_boundary_same_frame_operations_is_the_registered_exception():
    """例外集是**显式登记**的常量 —— 不是靠从 catalog 推导出来的。"""
    from icsgen.protocols.s7.layouts import BOUNDARY_SAME_FRAME_OPERATIONS

    assert BOUNDARY_SAME_FRAME_OPERATIONS == frozenset({"s7.plc_control"})

def test_the_registered_exception_matches_the_catalog_degenerate_operations():
    """显式登记的例外集与 catalog 里「参数值域是一个点」的操作必须一致。

    两者对不上就是有人改了一处没改另一处 —— 那种不一致正是「例外被藏起来」
    的开始。
    """
    from icsgen.protocols.s7.layouts import BOUNDARY_SAME_FRAME_OPERATIONS

    degenerate = set()
    for name, entry in catalog.operations.items():
        if "boundary" not in entry.variants or not entry.params:
            continue
        if all(
            isinstance(spec, dict)
            and spec.get("minimum") is not None
            and spec.get("minimum") == spec.get("maximum")
            for spec in entry.params.values()
        ):
            degenerate.add(name)
    assert degenerate == set(BOUNDARY_SAME_FRAME_OPERATIONS)


# ================= 源：tests/test_s7_comm.py =================

def test_request_header_is_ten_bytes_big_endian():
    """请求头 10 字节：protid(1)=0x32 rosctr(1) redid(2) pduref(2) parlg(2) datlg(2)。"""
    header = s7.build_header(s7.ROSCTR_JOB, pduref=1, parlg=14, datlg=0)
    assert len(header) == 10
    assert header == bytes.fromhex("320100000001000e0000")

def test_response_header_carries_the_error_class_and_code():
    """应答头 12 字节 —— 末尾两字节是错误类与错误码。"""
    header = s7.build_header(s7.ROSCTR_ACK_DATA, pduref=1, parlg=2, datlg=8)
    assert len(header) == 12
    assert header[:10] == bytes.fromhex("32030000000100020008")
    assert header[10:] == b"\x00\x00"

def test_response_header_matches_the_snap7_server_golden_bytes():
    """snap7 服务端读应答的头是 `>BBHHHHBB`（server/__init__.py 第 888-898 行）。"""
    header = s7.build_header(s7.ROSCTR_ACK_DATA, pduref=1, parlg=2, datlg=8)
    assert header == bytes.fromhex("320300000001000200080000")

def test_userdata_header_is_ten_bytes():
    """USERDATA 是 10 字节头 —— 它的头里没有错误类/错误码两字节。

    照 snap7 的 `parse_response`（s7protocol.py 第 1547-1555 行）：USERDATA
    走 `>BBHHHH`，其余走 `>BBHHHHBB`。
    """
    header = s7.build_header(s7.ROSCTR_USERDATA, pduref=1, parlg=8, datlg=4)
    assert len(header) == 10
    assert header == bytes.fromhex("32070000000100080004")

def test_ack_header_is_twelve_bytes():
    """Ack（0x02）也是 12 字节头 —— 只有 Job 与 Userdata 是 10 字节。"""
    header = s7.build_header(s7.ROSCTR_ACK, pduref=1, parlg=2, datlg=0)
    assert len(header) == 12
    assert header == bytes.fromhex("320200000001000200000000")

def test_protocol_id_is_always_zero_32():
    """protid 恒为 0x32 —— snap7 每处构造都写死它。"""
    for rosctr in (s7.ROSCTR_JOB, s7.ROSCTR_ACK, s7.ROSCTR_ACK_DATA, s7.ROSCTR_USERDATA):
        assert s7.build_header(rosctr)[0] == 0x32

def test_reserved_field_is_zero():
    """redid 恒为 0 —— snap7 构造时写死 0x0000。"""
    assert s7.build_header(s7.ROSCTR_JOB)[2:4] == b"\x00\x00"

def test_pdu_reference_is_big_endian():
    """pduref 是 2 字节大端 —— 写成小端，0x0102 会变成 0x0201。"""
    header = s7.build_header(s7.ROSCTR_JOB, pduref=0x0102)
    assert header[4:6] == b"\x01\x02"

def test_parameter_and_data_lengths_are_big_endian():
    """parlg / datlg 是 2 字节大端。"""
    header = s7.build_header(s7.ROSCTR_JOB, parlg=0x0102, datlg=0x0304)
    assert header[6:8] == b"\x01\x02"
    assert header[8:10] == b"\x03\x04"

def test_error_class_and_code_land_in_the_last_two_bytes():
    """错误类与错误码在应答头的末尾两字节。"""
    header = s7.build_header(s7.ROSCTR_ACK, pduref=1, errcls=0x81, errcod=0x04)
    assert header[10] == 0x81
    assert header[11] == 0x04

def test_request_header_rejects_an_error_class():
    """请求头里没有错误类/错误码字段 —— 给了必须报错，不许静默丢弃。"""
    with pytest.raises(ValueError, match="错误类"):
        s7.build_header(s7.ROSCTR_JOB, errcls=0x81)
    with pytest.raises(ValueError, match="错误码"):
        s7.build_header(s7.ROSCTR_USERDATA, errcod=0x04)

def test_build_header_rejects_an_unknown_rosctr():
    """rosctr 只能是 1/2/3/7 —— 别的值是拼错的，不是「将来会用到的」。"""
    with pytest.raises(ValueError, match="rosctr"):
        s7.build_header(0x09)

def test_build_header_rejects_out_of_range_lengths():
    """长度字段只有 2 字节 —— 越界必须报 ValueError，不能漏出 struct.error。"""
    with pytest.raises(ValueError) as excinfo:
        s7.build_header(s7.ROSCTR_JOB, parlg=0x10000)
    assert not isinstance(excinfo.value, struct.error)
    with pytest.raises(ValueError):
        s7.build_header(s7.ROSCTR_JOB, datlg=0x10000)

def test_parse_header_reads_a_request_header():
    """请求头解析出的字段逐个对上（解析结果也按大端读）。"""
    parsed = s7.parse_header(bytes.fromhex("320100000001000e0000"))
    assert parsed["protid"] == 0x32
    assert parsed["rosctr"] == s7.ROSCTR_JOB
    assert parsed["redid"] == 0
    assert parsed["pduref"] == 1
    assert parsed["parlg"] == 14
    assert parsed["datlg"] == 0
    assert parsed["errcls"] == 0
    assert parsed["errcod"] == 0

def test_parse_header_reports_the_request_header_length():
    """`header_len` 是调用方唯一能知道「参数块从哪开始」的依据 —— 头长随 rosctr
    在 10 / 12 字节之间变（请求与 USERDATA 是 10，应答是 12）。"""
    parsed = s7.parse_header(bytes.fromhex("320100000001000e0000"))
    assert parsed["header_len"] == s7.HEADER_LEN_REQUEST
    assert parsed["header_len"] == 10

def test_parse_header_reads_a_response_header():
    """应答头多两字节错误类/错误码。"""
    parsed = s7.parse_header(bytes.fromhex("320300000001000200088104"))
    assert parsed["rosctr"] == s7.ROSCTR_ACK_DATA
    assert parsed["parlg"] == 2
    assert parsed["datlg"] == 8
    assert parsed["errcls"] == 0x81
    assert parsed["errcod"] == 0x04

def test_parse_header_reports_the_response_header_length():
    """应答头 12 字节 —— 参数块从第 13 字节开始。"""
    parsed = s7.parse_header(bytes.fromhex("320300000001000200088104"))
    assert parsed["header_len"] == s7.HEADER_LEN_RESPONSE
    assert parsed["header_len"] == 12

def test_parse_header_reads_a_userdata_header():
    """USERDATA 走 10 字节头那条分支 —— 它的头里没有错误类/错误码两字节。"""
    parsed = s7.parse_header(bytes.fromhex("32070000000100080004"))
    assert parsed["rosctr"] == s7.ROSCTR_USERDATA
    assert parsed["header_len"] == s7.HEADER_LEN_REQUEST
    assert parsed["header_len"] == 10
    assert parsed["errcls"] == 0
    assert parsed["errcod"] == 0

def test_parse_header_rejects_a_wrong_protocol_id():
    """protid 不是 0x32 就不是 S7 报文 —— 报错，不许照解。"""
    with pytest.raises(ValueError, match="protid"):
        s7.parse_header(bytes.fromhex("330100000001000e0000"))

def test_parse_header_rejects_a_short_buffer():
    """不足 10 字节连头都不全 —— 报错。"""
    with pytest.raises(ValueError, match="不足"):
        s7.parse_header(bytes.fromhex("32010000000100"))

def test_parse_header_rejects_a_truncated_response_header():
    """应答头要 12 字节 —— 只给 11 字节必须报错，不许把错误码读成半个。"""
    with pytest.raises(ValueError, match="不足"):
        s7.parse_header(bytes.fromhex("32030000000100020008") + b"\x00")

def test_parse_header_rejects_an_unknown_rosctr():
    """未知 rosctr 报错 —— 免得把别的协议当 S7 解。"""
    with pytest.raises(ValueError, match="rosctr"):
        s7.parse_header(bytes.fromhex("320900000001000e0000"))

def test_parameters_are_function_code_then_item_count():
    """请求参数块：功能码(1) + 项数(1) + 各请求项。"""
    params = s7.build_parameters(0x04, 1)
    assert params == bytes.fromhex("0401")
    assert len(params) == 2

def test_parameters_carry_the_request_items():
    """项跟在功能码与项数之后 —— 顺序错了对端就解不出地址。

    这里的请求项是 snap7 的 12 字节地址规格（`snap7/datatypes.py` 第 112-122 行）：
    12 | 0A | 语法 | 尺寸 | 个数(2) | DB(2) | 区域 | 地址(3)。
    """
    items = bytes.fromhex("120a10020004000184000000")
    params = s7.build_parameters(0x04, 1, items)
    assert params == bytes.fromhex("0401" "120a10020004000184000000")
    assert len(params) == 2 + 12

def test_response_parameters_are_only_two_bytes():
    """应答参数块只有功能码与项数。"""
    assert s7.build_parameters(0x04, 1) == bytes.fromhex("0401")

def test_build_parameters_rejects_an_item_count_above_255():
    """项数字段只有 1 字节 —— 超界必须报 ValueError，不能漏出 struct.error。"""
    with pytest.raises(ValueError) as excinfo:
        s7.build_parameters(0x04, 256)
    assert not isinstance(excinfo.value, struct.error)

def test_build_parameters_rejects_an_unknown_function_code():
    """功能码不在表里就报错 —— 免得把拼错的码发出去。"""
    with pytest.raises(ValueError, match="功能码"):
        s7.build_parameters(0x99, 1)

def test_build_parameters_rejects_an_item_count_that_does_not_match_the_items():
    """项数与项字节数对不上必须报错 —— 静默产出一份「项数说 2、实际只给 1 项」的
    参数块，对端按项数去切就会切错。"""
    items = bytes.fromhex("120a10020004000184000000")
    with pytest.raises(ValueError) as excinfo:
        s7.build_parameters(0x04, 2, items)
    assert not isinstance(excinfo.value, struct.error)

def test_build_parameters_rejects_items_that_are_not_twelve_bytes_each():
    """S7 的请求项恒为 12 字节（变量规格）—— 长度不是 12 的倍数要报错。"""
    with pytest.raises(ValueError):
        s7.build_parameters(0x04, 1, b"\x00" * 11)

def test_build_parameters_accepts_the_response_form_without_items():
    """应答的参数块只有功能码与项数 —— 没有项字节可校验，不许报错。"""
    assert s7.build_parameters(0x04, 2) == bytes.fromhex("0402")

def test_build_parameters_does_not_check_item_length_for_other_functions():
    """**非**变量规格类功能码不做项长校验 —— 它们的参数块不是项列表。

    `0x1A` Request Download 的参数块是 9 字节的文件标识，不是「项列表」——
    用「项长 = 项数 × 12」去卡它会误伤一条合法的报文。项长校验只对
    0x04 Read Var / 0x05 Write Var 生效（它们的参数块真的是项列表）。
    """
    file_id = bytes.fromhex("000102030405060708")
    params = s7.build_parameters(0x1A, 1, file_id)
    assert params == bytes.fromhex("1a01" "000102030405060708")

def test_build_parameters_still_checks_item_length_for_read_and_write_var():
    """0x04 / 0x05 仍要校验项长 —— 它们的参数块就是「项列表」。"""
    items = bytes.fromhex("120a10020004000184000000")
    with pytest.raises(ValueError):
        s7.build_parameters(0x04, 1, b"\x00" * 11)
    with pytest.raises(ValueError):
        s7.build_parameters(0x05, 2, items)

def test_request_item_length_constant_has_a_single_definition():
    """请求项长度（12 字节）全仓**只有一处**定义 —— `item.py` 的 `ITEM_LEN`。

    `s7.py` 直接引用它，不再抄一份：两处各写一个 12，改一处就与另一处
    不一致了，而这种不一致不会让任何测试变红。
    """
    assert s7.ITEM_LEN == item_mod.ITEM_LEN == 12
    # 拼出来是为了让本测试的源码本身不含那个名字（否则会匹配到自己）
    legacy_name = "REQUEST_" + "ITEM_LEN"
    root = Path(__file__).resolve().parents[1]
    for path in sorted(root.rglob("*.py")):
        if ".venv" in path.parts or ".git" in path.parts:
            continue
        assert legacy_name not in path.read_text(encoding="utf-8"), path

def test_build_parameters_reports_a_non_integer_function_code_clearly():
    """功能码不是整数时，报错消息要说得清 —— 不是 struct 的「Unknown format code」。"""
    with pytest.raises(TypeError) as excinfo:
        s7.build_parameters(0.04, 1)
    message = str(excinfo.value)
    assert "功能码" in message
    assert "float" in message

def test_data_item_length_is_counted_in_bits():
    """读应答的数据项：返回码 + 传输尺寸 + **按位**的长度。"""
    item = s7.build_data_item(0xFF, 0x04, b"\x00\x01\x02\x03")
    assert item[:4] == bytes.fromhex("ff040020")

def test_data_item_is_four_byte_header_plus_data():
    """数据项 = 4 字节头 + 数据本体。"""
    item = s7.build_data_item(0xFF, 0x04, b"\xab\xcd")
    assert item == bytes.fromhex("ff040010" "abcd")
    assert len(item) == 6

def test_data_item_matches_the_snap7_server_golden_bytes():
    """照 snap7 服务端 `struct.pack(">BBH", return_code, transport_size, len(read_data) * 8)`
    （server/__init__.py 第 903 行）—— 长度是**位**。"""
    item = s7.build_data_item(0xFF, 0x04, b"\x00\x01\x02\x03")
    assert item == bytes.fromhex("ff040020" "00010203")

def test_data_item_of_an_error_carries_no_data():
    """出错的数据项：返回码非 0xFF、长度为 0。

    传输尺寸 0x00（NULL）在 snap7 的解析规则里属「按字节计长」那一档 ——
    长度是 0，两种单位数值相同，单位无从体现（见 `length_unit`）。
    """
    item = s7.build_data_item(0x05, 0x00, b"", length_unit=s7.LENGTH_UNIT_BYTE)
    assert item == bytes.fromhex("05000000")

def test_data_item_of_zero_length_accepts_either_length_unit():
    """长度为 0 时**两种单位都放行** —— 单位无从体现，不该报错。

    snap7 的错误项是 `struct.pack(">BBH", rc, 0x00, 0)` —— 传输尺寸 0x00
    属「按字节计长」那一档。若此时仍按档校验单位，默认的
    `length_unit='bit'` 就会把这条**合法**的错误项挡下来（ValueError）。
    """
    assert s7.build_data_item(0x05, 0x00, b"") == bytes.fromhex("05000000")
    assert s7.build_data_item(0x05, 0x00, b"", length_unit=s7.LENGTH_UNIT_BYTE) == bytes.fromhex(
        "05000000"
    )
    # 按字节计长的另一档（0x09 = USERDATA）同样放行
    assert s7.build_data_item(0xFF, 0x09, b"") == bytes.fromhex("ff090000")

def test_data_item_of_zero_length_with_a_bit_sized_transport_is_unchanged():
    """按位计长的传输尺寸 + 空数据 —— 原来就放行，别被改坏。"""
    item = s7.build_data_item(0xFF, 0x04, b"")
    assert item == bytes.fromhex("ff040000")

def test_data_item_length_unit_error_names_the_unit_to_pass():
    """单位报错要说清该传哪个 —— 免得调用方猜。

    传输尺寸 0x00 按 snap7 的规则是按「字节」计长，故声明成 `'bit'` 时
    报错消息里要写明「请显式传 `length_unit='byte'`」。
    """
    with pytest.raises(ValueError) as excinfo:
        s7.build_data_item(0xFF, 0x00, b"\x00")
    assert "length_unit='byte'" in str(excinfo.value)

def test_data_item_rejects_data_that_does_not_fit_the_length_field():
    """长度字段只有 2 字节 —— 超过 8191 字节的数据必须报 ValueError。

    不能漏出 struct.error —— 后者不是 ValueError 的子类。
    """
    with pytest.raises(ValueError) as excinfo:
        s7.build_data_item(0xFF, 0x04, b"\x00" * 8192)
    assert not isinstance(excinfo.value, struct.error)

def test_data_item_byte_unit_counts_the_length_in_bytes():
    """USERDATA 的数据项按**字节**计长 —— 28 字节的数据长度字段是 0x1c，不是 0xe0。

    写错的后果是「静默错帧」：不报错、不告警，对端按字节切片只拿到 1/8 的数据。
    """
    item = s7.build_data_item(0xFF, 0x09, b"\x00" * 28, length_unit=s7.LENGTH_UNIT_BYTE)
    assert item[:4] == bytes.fromhex("ff09001c")
    assert len(item) == 4 + 28

def test_data_item_byte_unit_matches_the_snap7_userdata_golden_bytes():
    """snap7 服务端 USERDATA 应答的数据项是 `struct.pack(">BBH", 0xFF, 0x09, len(data))`
    （server/__init__.py 第 2367 行）—— 长度是**字节**。"""
    data = bytes(range(28))
    item = s7.build_data_item(0xFF, 0x09, data, length_unit=s7.LENGTH_UNIT_BYTE)
    assert item == bytes.fromhex("ff09001c") + data

def test_data_item_rejects_the_bit_unit_for_a_byte_sized_transport():
    """按字节计长的传输尺寸配「按位」声明 —— 必须报错，不许静默造出错帧。"""
    for transport_size in sorted(s7.BYTE_LENGTH_TRANSPORT_SIZES):
        with pytest.raises(ValueError) as excinfo:
            s7.build_data_item(0xFF, transport_size, b"\x00" * 28)
        assert not isinstance(excinfo.value, struct.error)

def test_data_item_rejects_the_byte_unit_for_a_bit_sized_transport():
    """按位计长的传输尺寸配「按字节」声明 —— 同样要报错（交叉校验是双向的）。"""
    for transport_size in (0x01, 0x02, 0x04, 0x05, 0x08):
        with pytest.raises(ValueError):
            s7.build_data_item(
                0xFF, transport_size, b"\x00" * 28, length_unit=s7.LENGTH_UNIT_BYTE
            )

def test_data_item_byte_unit_allows_the_full_length_field():
    """按字节计长时上限是 65535 字节（不是按位的 8191）。"""
    item = s7.build_data_item(
        0xFF, 0x09, b"\x00" * 0xFFFF, length_unit=s7.LENGTH_UNIT_BYTE
    )
    assert item[2:4] == b"\xff\xff"

def test_data_item_byte_unit_rejects_data_that_does_not_fit():
    """按字节计长时超过 65535 字节要报 ValueError —— 不能漏出 struct.error。"""
    with pytest.raises(ValueError) as excinfo:
        s7.build_data_item(
            0xFF, 0x09, b"\x00" * 0x10000, length_unit=s7.LENGTH_UNIT_BYTE
        )
    assert not isinstance(excinfo.value, struct.error)

def test_data_item_rejects_an_unknown_length_unit():
    """长度单位只能是 bit / byte —— 别的写法是拼错了。"""
    with pytest.raises(ValueError):
        s7.build_data_item(0xFF, 0x04, b"", length_unit="bits")

def test_functions_table_matches_snap7_and_tshark():
    """功能码表照 snap7 的 `S7Function`（s7protocol.py 第 20-33 行）。

    tshark 另列 `0x00` = CPU services（snap7 的枚举里没有这一条）。
    """
    assert s7.FUNCTIONS[0x04] == "Read Var"
    assert s7.FUNCTIONS[0x05] == "Write Var"
    assert s7.FUNCTIONS[0x1A] == "Request Download"
    assert s7.FUNCTIONS[0x1B] == "Download Block"
    assert s7.FUNCTIONS[0x1C] == "Download Ended"
    assert s7.FUNCTIONS[0x1E] == "Upload"
    assert s7.FUNCTIONS[0x1F] == "End Upload"
    assert s7.FUNCTIONS[0x28] == "PI-Service"
    assert s7.FUNCTIONS[0x29] == "PLC Stop"
    assert s7.FUNCTIONS[0xF0] == "Setup Communication"
    assert s7.FUNCTIONS[0x00] == "CPU services"

def test_start_upload_is_0x1d():
    """`0x1D` = Start Upload —— snap7 的 `S7Function.START_UPLOAD`（第 28 行）。

    设计规格 §1.3 的表里漏了这一条，但操作清单要用它 —— 以源码为准。
    """
    assert s7.FUNCTIONS[0x1D] == "Start Upload"

def test_functions_table_covers_exactly_the_known_codes():
    """表里不许有凭记忆加的码 —— 多一条就可能发出错的功能码。"""
    assert set(s7.FUNCTIONS) == {
        0x00, 0x04, 0x05, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x28, 0x29, 0xF0,
    }

def test_return_codes_table_has_twenty_one_entries():
    """返回码表照 snap7 的 `S7_RETURN_CODES`（s7protocol.py 第 78-100 行）。

    设计规格 §1.3 写「24 条」并列出 21 条 —— 源码里就是 21 条，以源码为准。
    """
    assert len(s7.RETURN_CODES) == 21

def test_return_codes_table_covers_the_known_codes():
    """逐条钉住 —— 少一条就少一种错误语义。"""
    assert s7.RETURN_CODES[0x00] == "Reserved"
    assert s7.RETURN_CODES[0x01] == "Hardware error"
    assert s7.RETURN_CODES[0x03] == "Accessing the object not allowed"
    assert s7.RETURN_CODES[0x05] == "Invalid address"
    assert s7.RETURN_CODES[0x06] == "Data type not supported"
    assert s7.RETURN_CODES[0x07] == "Data type inconsistent"
    assert s7.RETURN_CODES[0x0A] == "Object does not exist"
    assert s7.RETURN_CODES[0x10] == "Invalid block type number"
    assert s7.RETURN_CODES[0x11] == "Block not found in storage medium"
    assert s7.RETURN_CODES[0x12] == "Block already exists"
    assert s7.RETURN_CODES[0x13] == "Block is protected"
    assert s7.RETURN_CODES[0x14] == "Block download without proper block first"
    assert s7.RETURN_CODES[0x19] == "Block download sequence error"
    assert s7.RETURN_CODES[0x1A] == "Insufficient working memory"
    assert s7.RETURN_CODES[0x1B] == "Insufficient load memory"
    assert s7.RETURN_CODES[0x1C] == "Not enough work retentive data (instance DBs)"
    assert s7.RETURN_CODES[0x1D] == "Interface error"
    assert s7.RETURN_CODES[0x1E] == "Delete block refused"
    assert s7.RETURN_CODES[0x20] == "Invalid parameter"
    assert s7.RETURN_CODES[0x21] == "PG resource error (max connections reached)"
    assert s7.RETURN_CODES[0xFF] == "Success"

def test_success_return_code_is_0xff():
    """成功是 0xFF —— 数据项里最常见的返回值。"""
    assert s7.RETURN_CODES[0xFF] == "Success"

def test_userdata_groups_match_snap7():
    """组号照 snap7 的 `S7UserDataGroup`（s7protocol.py 第 45-53 行）。"""
    assert s7.USERDATA_GROUPS[0x01] == "Programmer"
    assert s7.USERDATA_GROUPS[0x02] == "Cyclic Data"
    assert s7.USERDATA_GROUPS[0x03] == "Block Info"
    assert s7.USERDATA_GROUPS[0x04] == "SZL"
    assert s7.USERDATA_GROUPS[0x05] == "Security"
    assert s7.USERDATA_GROUPS[0x07] == "Clock"
    assert set(s7.USERDATA_GROUPS) == {0x01, 0x02, 0x03, 0x04, 0x05, 0x07}

def test_userdata_subfunctions_match_snap7():
    """子功能号照 snap7 的 `S7UserDataSubfunction`（s7protocol.py 第 56-74 行）。"""
    assert s7.USERDATA_SUBFUNCTIONS[0x03] == {
        0x01: "List All",
        0x02: "List Blocks Of Type",
        0x03: "Block Info",
    }
    assert s7.USERDATA_SUBFUNCTIONS[0x04] == {
        0x01: "Read SZL",
        0x02: "System State",
    }
    assert s7.USERDATA_SUBFUNCTIONS[0x05] == {
        0x01: "Set Session Password",
        0x02: "Clear Session Password",
    }
    assert s7.USERDATA_SUBFUNCTIONS[0x07] == {
        0x01: "Get Clock",
        0x02: "Set Clock",
    }

def test_userdata_parameter_block_is_five_bytes_spec_literal_form():
    """USERDATA 的**经典 5 字节**参数块 —— 规格 §1.6 的**字面形态**。

    ⚠️ 这**不是线上形态**：snap7 不足 8 字节就放弃解析（回错误项
    `81 00 00 00`），tshark 也解不出（解成 `Unknown function group`）。
    保留它只为兼容规格 §1.6 的字面描述，**不得用于任何真实链路**。
    """
    params = s7.build_userdata_parameters(0x04, 0x01, seq=0x11)
    assert params == bytes.fromhex("0000040111")
    assert len(params) == 5

def test_userdata_uc_parameter_block_matches_snap7():
    """snap7 用的「UC」形式：8 字节参数块 —— 黄金字节照它的构造
    （s7protocol.py 第 807-817 行：List Blocks Of Type 请求）。"""
    params = s7.build_userdata_uc_parameters(0x03, 0x02)
    assert params == bytes.fromhex("0001120411430200")
    assert len(params) == 8

def test_userdata_uc_parameter_block_encodes_the_group_in_the_low_nibble():
    """UC 形式里组号在 type|group 字节的低半字节 —— 高半字节是请求/应答。"""
    request = s7.build_userdata_uc_parameters(0x04, 0x01)
    assert request[4] == 0x11  # 方法：请求
    assert request[5] == 0x44  # 0x4（请求）| 0x4（SZL 组）
    assert request[6] == 0x01  # 子功能：Read SZL

def test_userdata_uc_parameter_block_length_byte_counts_the_following_bytes():
    """UC 形式的长度字节 = 其后跟着的字节数（请求是 4 字节）。"""
    params = s7.build_userdata_uc_parameters(0x03, 0x01)
    assert params[3] == 4
    assert params[3] == len(params) - 4

def test_build_userdata_parameters_rejects_an_unknown_group():
    """组号不在表里就报错 —— 免得发出一个对端不认的 USERDATA。"""
    with pytest.raises(ValueError, match="组号"):
        s7.build_userdata_parameters(0x06, 0x01)

def test_build_userdata_parameters_rejects_an_unknown_subfunction():
    """子功能号必须属于该组 —— 子功能号在组之间是重复的，跨组用就错了。

    `0x03`（Block Info）属于组 `0x03`，对组 `0x04`（SZL）无效。
    """
    with pytest.raises(ValueError, match="子功能号"):
        s7.build_userdata_parameters(0x04, 0x03)
    assert s7.build_userdata_parameters(0x03, 0x03) == bytes.fromhex("0000030300")

def test_userdata_uc_response_parameter_block_matches_the_snap7_server_golden_bytes():
    """snap7 服务端的 USERDATA 应答参数块（server/__init__.py 第 2345-2360 行）
    —— 12 字节：`00 01 12 08 12 8X sub seq ref last errHi errLo`。

    snap7 客户端 `s7protocol.py` 第 1636-1641 行写死「USERDATA 应答参数块必须
    正好 12 字节」，少一个字节就抛 `S7ProtocolError` —— 8 字节应答必被拒。
    """
    params = s7.build_userdata_uc_response_parameters(0x04, 0x01, seq=0x03)
    assert params == bytes.fromhex("000112081284010300000000")
    assert len(params) == 12

def test_userdata_uc_response_parameter_block_marks_the_type_as_response():
    """应答的 type|group 字节高半字节是 0x8（请求是 0x4）。"""
    params = s7.build_userdata_uc_response_parameters(0x03, 0x02)
    assert params[4] == s7.USERDATA_UC_METHOD_RESPONSE
    assert params[5] == 0x83

def test_userdata_uc_response_parameter_block_carries_the_data_unit_reference():
    """seq / data_ref / last_data_unit 依次落在第 8、9、10 字节（0 基）。"""
    params = s7.build_userdata_uc_response_parameters(
        0x04, 0x01, seq=0x07, data_ref=0x05, last_data_unit=0x01
    )
    assert params[7] == 0x07
    assert params[8] == 0x05
    assert params[9] == 0x01

def test_userdata_uc_response_parameter_block_carries_the_error_code():
    """错误码占末尾两字节 —— 高字节在前。"""
    params = s7.build_userdata_uc_response_parameters(0x04, 0x01, error_code=0x1234)
    assert params[10:12] == bytes.fromhex("1234")

def test_userdata_uc_response_method_constant_is_not_dead():
    """USERDATA_UC_METHOD_RESPONSE 必须真的被构造用上 —— 死常量说明这块做了一半。"""
    assert s7.USERDATA_UC_METHOD_RESPONSE == 0x12
    params = s7.build_userdata_uc_response_parameters(0x03, 0x01)
    assert params[4] == s7.USERDATA_UC_METHOD_RESPONSE

def test_userdata_uc_response_parameter_block_rejects_an_unknown_group():
    """组号校验对 12 字节应答参数块同样生效。"""
    with pytest.raises(ValueError, match="组号"):
        s7.build_userdata_uc_response_parameters(0x06, 0x01)

def test_build_header_rejects_a_non_integer_rosctr():
    """类型不对要报 TypeError —— 不能漏出 struct.error（后者不是 TypeError）。"""
    with pytest.raises(TypeError) as excinfo:
        s7.build_header(1.0)
    assert not isinstance(excinfo.value, struct.error)

def test_build_header_rejects_non_integer_field_values():
    """头里的每个数值字段都要挡住非整数。"""
    with pytest.raises(TypeError):
        s7.build_header(s7.ROSCTR_JOB, parlg=1.5)
    with pytest.raises(TypeError):
        s7.build_header(s7.ROSCTR_JOB, pduref="1")
    with pytest.raises(TypeError):
        s7.build_header(s7.ROSCTR_JOB, errcls=0.0)

def test_build_parameters_rejects_non_integer_fields():
    """参数块的两个数值字段都要挡住非整数。"""
    with pytest.raises(TypeError):
        s7.build_parameters(4, 1.0)
    with pytest.raises(TypeError):
        s7.build_parameters(0x04, "1")

def test_build_data_item_rejects_non_integer_fields():
    """数据项的返回码与传输尺寸都要挡住非整数。"""
    with pytest.raises(TypeError):
        s7.build_data_item(0xFF, 4.0, b"")
    with pytest.raises(TypeError):
        s7.build_data_item(0.5, 0x04, b"")

def test_build_userdata_parameters_rejects_non_integer_fields():
    """USERDATA 的组号与子功能号也要挡住非整数 —— 报错消息里要看得见类型。"""
    with pytest.raises(TypeError) as excinfo:
        s7.build_userdata_parameters(0.04, 1)
    message = str(excinfo.value)
    assert "组号" in message
    assert "float" in message

def test_build_userdata_uc_response_parameters_rejects_non_integer_fields():
    """12 字节应答参数块的数值字段同样要挡住非整数。"""
    with pytest.raises(TypeError):
        s7.build_userdata_uc_response_parameters(0x04, 0x01, error_code=1.5)
    with pytest.raises(TypeError):
        s7.build_userdata_uc_response_parameters(0x04, 0x01, seq="1")

def test_userdata_groups_without_subfunctions_are_marked_unsupported():
    """Programmer（0x01）与 Cyclic Data（0x02）两组在 snap7 的
    `S7UserDataSubfunction` 里没有任何子功能号 —— 表里 advertise 了用不了的码，
    必须标出来，不许让人以为能造。"""
    assert s7.USERDATA_UNSUPPORTED_GROUPS == frozenset({0x01, 0x02})
    with pytest.raises(ValueError, match="暂不支持"):
        s7.build_userdata_parameters(0x01, 0x01)
    with pytest.raises(ValueError, match="暂不支持"):
        s7.build_userdata_uc_parameters(0x02, 0x01)
    with pytest.raises(ValueError, match="暂不支持"):
        s7.build_userdata_uc_response_parameters(0x01, 0x01)


# ================= 源：tests/test_s7_iso.py =================

def test_tpkt_header_is_four_bytes_big_endian():
    """TPKT 头：version(1)=3、reserved(1)=0、length(2) 大端，覆盖整帧。"""
    frame = iso.build_tpkt(b"\x01\x02\x03")
    assert frame[:4] == bytes([0x03, 0x00, 0x00, 0x07])
    assert len(frame) == 7

def test_cotp_dt_header_carries_the_eot_bit():
    """COTP DT 头 3 字节；第三字节的 bit7 是 EOT 位（末片为 1）。"""
    dt = iso.build_cotp_dt(b"\xaa\xbb")
    assert dt[0] == 0x02 and dt[1] == 0xF0 and dt[2] == 0x80
    assert dt[3:] == b"\xaa\xbb"

def test_parse_tpkt_rejects_a_short_frame():
    with pytest.raises(ValueError):
        iso.parse_tpkt(b"\x03\x00")

def test_parse_tpkt_rejects_a_wrong_version():
    with pytest.raises(ValueError):
        iso.parse_tpkt(b"\x04\x00\x00\x04")

def test_tpkt_length_covers_the_whole_frame():
    """length 字段含这 4 字节头 —— 写成「只算载荷」会让对端切帧错位。"""
    frame = iso.build_tpkt(b"\x00" * 100)
    assert frame[2:4] == b"\x00\x68"  # 4 + 100 = 104
    assert len(frame) == 104

def test_tpkt_of_an_empty_payload_is_just_the_header():
    """空载荷的帧长 4 —— 长度字段不能少算头。"""
    frame = iso.build_tpkt(b"")
    assert frame == bytes.fromhex("03000004")
    assert len(frame) == iso.TPKT_HEADER_LEN

def test_tpkt_reserved_byte_is_zero():
    """reserved 恒为 0 —— 写别的值会让部分解析器怀疑自己解析错了。"""
    assert iso.build_tpkt(b"\x01")[1] == 0x00

def test_tpkt_length_field_is_big_endian():
    """长度是大端 —— 写成小端，0x0104 会变成 0x0401。"""
    frame = iso.build_tpkt(b"\x00" * 256)
    assert frame[2:4] == b"\x01\x04"  # 260 = 0x0104

def test_tpkt_rejects_a_payload_that_does_not_fit_the_length_field():
    """长度字段只有 2 字节 —— 超界必须报 ValueError，不能漏出 struct.error。"""
    with pytest.raises(ValueError):
        iso.build_tpkt(b"\x00" * 0x10000)

def test_tpkt_accepts_the_maximum_frame_length():
    """65535 是合法帧长 —— 边界不能被 `>=` 误伤。"""
    frame = iso.build_tpkt(b"\x00" * (0xFFFF - iso.TPKT_HEADER_LEN))
    assert frame[2:4] == b"\xff\xff"
    assert len(frame) == 0xFFFF

def test_parse_tpkt_returns_the_length_and_the_payload():
    """返回值是（整帧长度, 载荷）。"""
    length, payload = iso.parse_tpkt(iso.build_tpkt(b"\x11\x22\x33"))
    assert length == 7
    assert payload == b"\x11\x22\x33"

def test_parse_tpkt_rejects_a_truncated_frame():
    """声明长度大于实际字节数 —— 帧被截断，必须报错，不许静默返回短载荷。"""
    with pytest.raises(ValueError, match="截断"):
        iso.parse_tpkt(bytes.fromhex("03000010") + b"\x00" * 4)

def test_parse_tpkt_rejects_a_frame_with_trailing_bytes():
    """声明长度小于实际字节数 —— 后面粘了别的帧，不能把它算进本帧载荷。"""
    with pytest.raises(ValueError, match="不符"):
        iso.parse_tpkt(bytes.fromhex("03000005") + b"\x00" * 4)

def test_parse_tpkt_rejects_a_length_below_the_header_size():
    """声明长度不得小于头长 —— 那样的帧连头都装不下。"""
    with pytest.raises(ValueError, match="声明长度"):
        iso.parse_tpkt(bytes.fromhex("03000002") + b"\x00" * 4)

def test_cotp_dt_without_eot_is_a_middle_fragment():
    """eot=False 的第三字节是 0 —— 分片中间片不能带 EOT 位。"""
    dt = iso.build_cotp_dt(b"\xaa", eot=False)
    assert dt == bytes.fromhex("02f000aa")

def test_cotp_dt_header_length_is_three():
    """DT 头恒为 3 字节。"""
    assert iso.COTP_DT_HEADER_LEN == 3
    assert len(iso.build_cotp_dt(b"")) == 3

def test_parse_cotp_dt_reports_the_eot_bit_and_the_payload():
    """末片与非末片都要能解出来 —— EOT 位是分片重组的唯一依据。"""
    eot, data = iso.parse_cotp_dt(iso.build_cotp_dt(b"\x01\x02\x03"))
    assert eot is True
    assert data == b"\x01\x02\x03"
    eot, data = iso.parse_cotp_dt(iso.build_cotp_dt(b"\x01", eot=False))
    assert eot is False
    assert data == b"\x01"

def test_parse_cotp_dt_rejects_a_short_payload():
    """不足 3 字节连头都不全 —— 报错。"""
    with pytest.raises(ValueError):
        iso.parse_cotp_dt(b"\x02\xf0")

def test_parse_cotp_dt_rejects_a_non_dt_type():
    """类型码不是 0xF0 就不是 DT —— CR/CC/DR/DC 都不能当 DT 解。"""
    with pytest.raises(ValueError, match="不是 COTP DT"):
        iso.parse_cotp_dt(bytes.fromhex("11e00000000100"))

def test_cotp_cr_matches_the_snap7_client_byte_layout():
    """CR 黄金字节：变参排布 Calling TSAP → Called TSAP → PDU 长度。

    照 snap7 客户端 `snap7/connection.py` 的 `_build_cotp_cr`（第 293-339 行）：
    变参顺序是 Calling(0xC1) → Called(0xC2) → PDU 长度(0xC0)。
    长度字节的值 = 固定头 6 字节 + 变参长度。
    """
    cr = iso.build_cotp_cr(
        dst_ref=0x0000,
        src_ref=0x0001,
        pdu_size=1024,
        calling_tsap=b"\x01\x00",
        called_tsap=b"\x01\x02",
    )
    assert cr == bytes.fromhex("11e00000000100" "c1020100" "c2020102" "c0010a")
    assert len(cr) == 18

def test_cotp_cc_matches_the_snap7_server_byte_layout():
    """CC 黄金字节：变参排布 PDU 长度 → Calling TSAP → Called TSAP。

    照 snap7 服务端 `snap7/server/__init__.py` 的 `_build_cotp_cc`
    （第 2922-2947 行）—— 与客户端的 CR 顺序**不同**，本模块两边都对齐参照系。
    """
    cc = iso.build_cotp_cc(
        dst_ref=0x0001,
        src_ref=0x0002,
        pdu_size=1024,
        calling_tsap=b"\x01\x00",
        called_tsap=b"\x01\x02",
    )
    assert cc == bytes.fromhex("11d00001000200" "c0010a" "c1020100" "c2020102")
    assert len(cc) == 18

def test_cotp_cr_length_byte_counts_the_fixed_part_and_the_parameters():
    """长度字节 = 固定头 6 + 变参长度；短一个字节，对端就会少读一个变参。"""
    cr = iso.build_cotp_cr(
        dst_ref=0x0000,
        src_ref=0x0001,
        pdu_size=1024,
        calling_tsap=b"\x01\x00",
        called_tsap=b"\x01\x02",
    )
    assert cr[0] == 6 + 11
    assert cr[0] == len(cr) - 1

def test_cotp_references_are_big_endian():
    """dst_ref / src_ref 是 2 字节大端 —— 写成小端，0x0001 会变成 0x0100。"""
    cr = iso.build_cotp_cr(
        dst_ref=0x0102,
        src_ref=0x0304,
        pdu_size=1024,
        calling_tsap=b"\x01\x00",
        called_tsap=b"\x01\x02",
    )
    assert cr[2:4] == b"\x01\x02"
    assert cr[4:6] == b"\x03\x04"

def test_cotp_class_option_byte_is_zero():
    """class_opt 恒为 0（class 0，无扩展格式）。"""
    cr = iso.build_cotp_cr(
        dst_ref=0,
        src_ref=1,
        pdu_size=1024,
        calling_tsap=b"\x01\x00",
        called_tsap=b"\x01\x02",
    )
    assert cr[6] == 0x00

def test_cotp_tsap_length_prefix_counts_the_tsap_bytes():
    """TSAP 变参是「码(1) + 长度(1) + 值」—— 长度必须与实际字节数一致。"""
    cr = iso.build_cotp_cr(
        dst_ref=0,
        src_ref=1,
        pdu_size=1024,
        calling_tsap=b"\x03\x04",
        called_tsap=b"\x01\x02",
    )
    assert cr[7:11] == bytes.fromhex("c1020304")
    assert cr[11:15] == bytes.fromhex("c2020102")

def test_cotp_accepts_a_long_called_tsap():
    """Called TSAP 可以是变长字符串（snap7 的 remote_tsap 支持 bytes）—— 长度前缀跟着变。"""
    called = b"SIMATIC-ROOT-HMI"
    cr = iso.build_cotp_cr(
        dst_ref=0,
        src_ref=1,
        pdu_size=1024,
        calling_tsap=b"\x01\x00",
        called_tsap=called,
    )
    assert cr[11] == 0xC2
    assert cr[12] == len(called)
    assert cr[13:13 + len(called)] == called

def test_cotp_pdu_size_parameter_is_the_iso_8073_exponent():
    """PDU 长度变参的值是**指数**：1024 字节 → 0x0A。

    snap7 的 `tpdu_size` 就是指数（0x0A = 2^10 = 1024），字节级必须一致。
    """
    cr = iso.build_cotp_cr(
        dst_ref=0,
        src_ref=1,
        pdu_size=1024,
        calling_tsap=b"\x01\x00",
        called_tsap=b"\x01\x02",
    )
    assert cr[-3:] == bytes.fromhex("c0010a")

def test_cotp_rejects_the_exponent_form_of_the_pdu_size():
    """`pdu_size` 只收**字节数** —— 指数写法（10 = 2^10）必须报错。

    两种语义混收会静默把错值编成完全不同的 TPDU 长度：指数 10 会被当成
    1024 字节，而本意可能只是「10 字节」。
    """
    with pytest.raises(ValueError, match="PDU 长度"):
        iso.build_cotp_cr(
            dst_ref=0,
            src_ref=1,
            pdu_size=0x0A,
            calling_tsap=b"\x01\x00",
            called_tsap=b"\x01\x02",
        )

def test_cotp_rejects_a_pdu_size_that_is_not_a_power_of_two():
    """480 不是合法的 COTP TPDU 长度（那是 S7 报文层的 PDU 长度）—— 必须报错。"""
    with pytest.raises(ValueError, match="PDU 长度"):
        iso.build_cotp_cr(
            dst_ref=0,
            src_ref=1,
            pdu_size=480,
            calling_tsap=b"\x01\x00",
            called_tsap=b"\x01\x02",
        )

def test_cotp_pdu_size_maps_both_ends_of_the_iso_8073_range():
    """128 → 指数 7、8192 → 指数 13 —— ISO 8073 允许的区间两端都要能编码。

    只测默认值的话，把区间收窄的变异体（8192 → 4096）会存活。
    """
    def exponent_of(pdu_size: int) -> int:
        cr = iso.build_cotp_cr(
            dst_ref=0,
            src_ref=1,
            pdu_size=pdu_size,
            calling_tsap=b"\x01\x00",
            called_tsap=b"\x01\x02",
        )
        return cr[-1]

    assert exponent_of(128) == 7
    assert exponent_of(8192) == 13

def test_cotp_rejects_a_pdu_size_outside_the_iso_8073_range():
    """64 与 16384 都在合法区间之外 —— 必须报错，不许悄悄编码成一个错的指数。"""
    for pdu_size in (64, 16384):
        with pytest.raises(ValueError, match="PDU 长度"):
            iso.build_cotp_cr(
                dst_ref=0,
                src_ref=1,
                pdu_size=pdu_size,
                calling_tsap=b"\x01\x00",
                called_tsap=b"\x01\x02",
            )

def test_cotp_rejects_out_of_range_references():
    """引用字段只有 2 字节 —— 越界必须报 ValueError，不能漏出 struct.error。"""
    with pytest.raises(ValueError, match="目的引用"):
        iso.build_cotp_cr(
            dst_ref=0x10000,
            src_ref=1,
            pdu_size=1024,
            calling_tsap=b"\x01\x00",
            called_tsap=b"\x01\x02",
        )
    with pytest.raises(ValueError, match="源引用"):
        iso.build_cotp_cc(
            dst_ref=0,
            src_ref=0x10000,
            pdu_size=1024,
            calling_tsap=b"\x01\x00",
            called_tsap=b"\x01\x02",
        )

def test_cotp_rejects_an_over_long_tsap():
    """TSAP 长度字段只有 1 字节 —— 256 字节的 TSAP 必须报错。"""
    with pytest.raises(ValueError, match="TSAP 过长"):
        iso.build_cotp_cr(
            dst_ref=0,
            src_ref=1,
            pdu_size=1024,
            calling_tsap=b"\x00" * 256,
            called_tsap=b"\x01\x02",
        )

def test_cotp_rejects_parameters_that_overflow_the_length_byte():
    """LI 字节只有 1 字节 —— 变参总长上限 249（固定部分 6 + 变参 ≤ 255）。

    单个 TSAP 的 0xFF 上限挡不住这一类：两个 TSAP 各自合法，合起来仍可能
    把 LI 顶出 1 字节。这里必须报 `ValueError`，不能漏出 `struct.error`
    —— 后者不是 `ValueError` 的子类，调用方的 `except ValueError` 接不住。
    """
    with pytest.raises(ValueError, match="变参过长") as excinfo:
        iso.build_cotp_cr(
            dst_ref=0,
            src_ref=1,
            pdu_size=1024,
            calling_tsap=b"\x00" * 243,
            called_tsap=b"",
        )
    assert not isinstance(excinfo.value, struct.error)

def test_cotp_cc_rejects_parameters_that_overflow_the_length_byte():
    """CC 侧同样受限 —— 两个各 122 字节的 TSAP 合起来就顶出 LI。"""
    with pytest.raises(ValueError, match="变参过长") as excinfo:
        iso.build_cotp_cc(
            dst_ref=0,
            src_ref=1,
            pdu_size=1024,
            calling_tsap=b"\x00" * 122,
            called_tsap=b"\x00" * 122,
        )
    assert not isinstance(excinfo.value, struct.error)

def test_cotp_accepts_the_largest_parameter_block_that_fits():
    """边界内合法：两个 TSAP 合计 242 字节 → LI = 255（1 字节的最大值）。

    用 `>=` 判越界的变异体会把这一条误伤，所以要钉住。
    """
    cr = iso.build_cotp_cr(
        dst_ref=0,
        src_ref=1,
        pdu_size=1024,
        calling_tsap=b"\x00" * 242,
        called_tsap=b"",
    )
    assert cr[0] == 0xFF
    assert len(cr) == 256

def test_tpkt_carries_a_cotp_dt_with_an_s7_payload():
    """一帧 = TPKT + COTP DT + S7 报文 —— 三层套起来字节位置不能错。"""
    s7 = bytes.fromhex("320100000001000e0000")
    frame = iso.build_tpkt(iso.build_cotp_dt(s7))
    assert frame == bytes.fromhex("03000011" "02f080" "320100000001000e0000")
    length, payload = iso.parse_tpkt(frame)
    assert length == len(frame)
    eot, data = iso.parse_cotp_dt(payload)
    assert eot is True
    assert data == s7

def test_cotp_dt_fragments_are_reassembled_in_order():
    """分片：每片一个 TPKT 帧，EOT 位只出现在最后一片上。"""
    first = iso.build_cotp_dt(b"\x01\x02", eot=False)
    second = iso.build_cotp_dt(b"\x03", eot=True)
    fragments = []
    for part in (first, second):
        _, payload = iso.parse_tpkt(iso.build_tpkt(part))
        fragments.append(iso.parse_cotp_dt(payload))
    assert [eot for eot, _ in fragments] == [False, True]
    assert b"".join(data for _, data in fragments) == b"\x01\x02\x03"

def test_cotp_pdu_type_constants():
    """PDU 类型码照 ISO 8073 / snap7 的 `ServerISOConnection`。"""
    assert iso.COTP_TYPE_CR == 0xE0
    assert iso.COTP_TYPE_CC == 0xD0
    assert iso.COTP_TYPE_DT == 0xF0
    assert iso.COTP_TYPE_DR == 0x80
    assert iso.COTP_TYPE_DC == 0xC0

def test_cotp_parameter_codes():
    """变参码照 snap7 的 `COTP_PARAM_*`。"""
    assert iso.COTP_PARAM_PDU_SIZE == 0xC0
    assert iso.COTP_PARAM_CALLING_TSAP == 0xC1
    assert iso.COTP_PARAM_CALLED_TSAP == 0xC2


# ================= 源：tests/test_s7_item.py =================

def test_item_is_twelve_bytes_with_a_three_byte_address():
    """请求项 12 字节：0x12 | 0x0A | 语法 | 尺寸 | 个数(2) | DB(2) | 区域 | 地址(3)。"""
    item = item_mod.build_item(
        transport_size=0x02, count=4, db=1, area=0x84, address=0
    )
    assert len(item) == 12
    assert item == bytes.fromhex("120a10020004000184000000")

def test_item_matches_the_snap7_golden_bytes():
    """黄金值照 snap7 `S7DataTypes.encode_address`（datatypes.py 第 112-122 行）。

    三个区域各来一份：DB（带 DB 号）、标志位 M（DB 号恒 0）、输入 I。
    地址是 snap7 换算过的**线上值**（字节地址 × 8，见 `encode_address`）。
    """
    assert item_mod.build_item(
        transport_size=0x02, count=4, db=1, area=0x84, address=0
    ) == bytes.fromhex("120a10020004000184000000")
    assert item_mod.build_item(
        transport_size=0x02, count=4, db=0, area=0x83, address=0
    ) == bytes.fromhex("120a10020004000083000000")
    # 输入 IW20 —— snap7 把字节地址 20 换成位地址 160（0xA0）。
    assert item_mod.build_item(
        transport_size=0x04, count=1, db=0, area=0x81, address=160
    ) == bytes.fromhex("120a100400010000810000a0")

def test_item_carries_the_variable_specification_marker():
    """头两字节是 0x12（变量规格标记）与 0x0A（其后地址规格 10 字节）。"""
    item = item_mod.build_item(
        transport_size=0x02, count=1, db=0, area=0x84, address=0
    )
    assert item[0] == 0x12
    assert item[1] == 0x0A
    # 0x0A 正是其后 10 字节的地址规格
    assert item[1] == item_mod.ITEM_LEN - 2

def test_item_carries_the_s7any_syntax_id():
    """语法 ID 是 0x10（S7ANY）—— snap7 每处构造都写死它。"""
    item = item_mod.build_item(
        transport_size=0x02, count=1, db=0, area=0x84, address=0
    )
    assert item[2] == 0x10
    assert item_mod.SYNTAX_ID_S7ANY == 0x10

def test_item_places_the_transport_size_at_the_fourth_byte():
    """传输尺寸在第 4 字节（0 基）—— 它决定对端怎么解释后面的数据。"""
    item = item_mod.build_item(
        transport_size=0x08, count=1, db=0, area=0x84, address=0
    )
    assert item[3] == 0x08

def test_item_count_is_big_endian():
    """个数是 2 字节大端 —— 写成小端，0x0102 会变成 0x0201。"""
    item = item_mod.build_item(
        transport_size=0x02, count=0x0102, db=0, area=0x84, address=0
    )
    assert item[4:6] == b"\x01\x02"

def test_item_db_number_is_big_endian():
    """DB 号是 2 字节大端。"""
    item = item_mod.build_item(
        transport_size=0x02, count=1, db=0x0102, area=0x84, address=0
    )
    assert item[6:8] == b"\x01\x02"

def test_item_area_code_is_at_the_ninth_byte():
    """区域码在第 9 字节（0 基）—— DB 是 0x84，不是 snap7 服务端的 5。"""
    item = item_mod.build_item(
        transport_size=0x02, count=1, db=1, area=0x84, address=0
    )
    assert item[8] == 0x84
    assert item_mod.AREA_CODES[0x84] == "Data blocks (DB)"

def test_item_address_is_three_bytes_big_endian():
    """地址是 3 字节大端 —— 不是 2 字节。"""
    item = item_mod.build_item(
        transport_size=0x02, count=1, db=1, area=0x84, address=0x010203
    )
    assert item[9:12] == b"\x01\x02\x03"

def test_item_keeps_the_db_number_the_caller_gave():
    """DB 号照调用方给的值写 —— snap7 客户端对非 DB 区域写 0，但 0x85（实例 DB）
    同样要带 DB 号，故本模块不做那个「自动清零」。"""
    item = item_mod.build_item(
        transport_size=0x02, count=1, db=7, area=0x85, address=0
    )
    assert item[6:8] == b"\x00\x07"

def test_address_above_twenty_four_bits_is_rejected():
    """地址是 3 字节 —— 超过 0xFFFFFF 必须报错，不许静默截断。"""
    with pytest.raises(ValueError, match="地址"):
        item_mod.build_item(
            transport_size=0x02, count=1, db=1, area=0x84, address=0x1000000
        )

def test_negative_address_is_rejected():
    """负地址不是「从 0xFFFFFF 起数」—— 报错。"""
    with pytest.raises(ValueError, match="地址"):
        item_mod.build_item(
            transport_size=0x02, count=1, db=1, area=0x84, address=-1
        )

def test_count_above_the_two_byte_field_is_rejected():
    """个数是 2 字节 —— 超界要报 ValueError，不能漏出 struct.error。"""
    with pytest.raises(ValueError) as excinfo:
        item_mod.build_item(
            transport_size=0x02, count=0x10000, db=1, area=0x84, address=0
        )
    assert not isinstance(excinfo.value, struct.error)

def test_db_number_above_the_two_byte_field_is_rejected():
    """DB 号是 2 字节 —— 超界要报 ValueError。"""
    with pytest.raises(ValueError) as excinfo:
        item_mod.build_item(
            transport_size=0x02, count=1, db=0x10000, area=0x84, address=0
        )
    assert not isinstance(excinfo.value, struct.error)

def test_build_item_rejects_an_unknown_area_code():
    """区域码不在表里就报错 —— 免得拼出一个对端不认的地址。"""
    with pytest.raises(ValueError, match="区域码"):
        item_mod.build_item(
            transport_size=0x02, count=1, db=1, area=0x99, address=0
        )

def test_build_item_rejects_an_unknown_transport_size():
    """传输尺寸不在表里就报错。"""
    with pytest.raises(ValueError, match="传输尺寸"):
        item_mod.build_item(
            transport_size=0x99, count=1, db=1, area=0x84, address=0
        )

def test_build_item_rejects_a_syntax_id_other_than_s7any():
    """别的语法 ID 是另一种地址项格式（长度字段不是 0x0A）—— 拼出来对端解不出。"""
    with pytest.raises(ValueError, match="语法 ID"):
        item_mod.build_item(
            syntax_id=0x11, transport_size=0x02, count=1, db=1, area=0x84, address=0
        )

def test_build_item_rejects_non_integer_fields():
    """类型不对要报 TypeError —— 不能漏出 struct.error（后者不是 TypeError）。"""
    with pytest.raises(TypeError):
        item_mod.build_item(
            transport_size=0.02, count=1, db=1, area=0x84, address=0
        )
    with pytest.raises(TypeError):
        item_mod.build_item(
            transport_size=0x02, count="1", db=1, area=0x84, address=0
        )
    with pytest.raises(TypeError):
        item_mod.build_item(
            transport_size=0x02, count=1, db=1, area=0x84, address=1.5
        )

def test_byte_length_follows_the_transport_size():
    """元素个数 × 尺寸宽度 —— BYTE 1 字节、WORD/INT 2 字节、DWORD/DINT/REAL 4 字节。"""
    assert item_mod.byte_length(0x02, 4) == 4  # BYTE
    assert item_mod.byte_length(0x04, 4) == 8  # WORD
    assert item_mod.byte_length(0x08, 4) == 16  # REAL

def test_byte_length_covers_every_two_and_four_byte_width():
    """WORD/INT/TIMER/COUNTER → 2 字节；DWORD/DINT/REAL → 4 字节。

    口径照 snap7 服务端把传输尺寸换算成字节数的那两段
    （server/__init__.py 第 941-949 行与第 1009-1017 行）。
    """
    assert item_mod.byte_length(0x05, 3) == 6  # INT
    assert item_mod.byte_length(0x06, 3) == 12  # DWORD
    assert item_mod.byte_length(0x07, 3) == 12  # DINT
    assert item_mod.byte_length(0x1C, 3) == 6  # COUNTER
    assert item_mod.byte_length(0x1D, 3) == 6  # TIMER

def test_byte_length_for_bit_is_one_byte_regardless_of_the_count():
    """BIT 恒 1 字节 —— snap7 服务端判的是 `byte_count = 1`，**不乘个数**。

    服务端 `server/__init__.py` 第 946-947 行：`elif word_len == S7WordLen.BIT:
    byte_count = 1`。按「个数 × 1」算会与服务端实际读的字节数对不上。
    """
    assert item_mod.byte_length(0x01, 1) == 1
    assert item_mod.byte_length(0x01, 8) == 1

def test_byte_length_for_bit_stays_one_byte_for_sixteen_bits():
    """BIT 恒 1 字节 —— **不**改成 `ceil(count/8)`。

    真实协议里 16 个位是 2 字节，tshark 也把请求项里 BIT 项的 `count` 当
    **位数**解（`count=16` 显示为 `BIT 16`，占 2 字节）；但已裁定的 S3-6 与
    规格 §1.5 走 snap7 **服务端**的口径（只读 1 字节），这一口径只对
    `count ≤ 8` 成立。这一条把那个口径钉住 —— 将来有人「顺手修正」成
    `(count + 7) // 8` 时，这里会红。
    """
    assert item_mod.byte_length(0x01, 16) == 1

def test_byte_length_for_the_remaining_sizes_is_one_byte_per_element():
    """其余尺寸（CHAR/TOD/TIME/S5TIME/DATE_AND_TIME/IEC TIMER/IEC COUNTER）按
    1 字节一个元素算 —— 服务端它们落到 `else` 分支（`byte_count = count`）。"""
    for transport_size in (0x03, 0x0A, 0x0B, 0x0C, 0x0F, 0x1E, 0x1F, 0x20):
        assert item_mod.byte_length(transport_size, 4) == 4

def test_byte_length_of_zero_elements_is_zero():
    """个数为 0 时没有字节 —— 但 BIT 例外（服务端恒 1 字节）。"""
    assert item_mod.byte_length(0x02, 0) == 0
    assert item_mod.byte_length(0x04, 0) == 0

def test_byte_length_rejects_an_unknown_transport_size():
    """传输尺寸不在表里就报错 —— 不许按「其余」那档默默算出个数个字节。"""
    with pytest.raises(ValueError, match="传输尺寸"):
        item_mod.byte_length(0x99, 4)

def test_byte_length_rejects_a_negative_count():
    """负个数报错。"""
    with pytest.raises(ValueError, match="元素个数"):
        item_mod.byte_length(0x02, -1)

def test_byte_length_rejects_non_integer_arguments():
    """类型不对要报 TypeError。"""
    with pytest.raises(TypeError):
        item_mod.byte_length(0.02, 4)
    with pytest.raises(TypeError):
        item_mod.byte_length(0x02, "4")

def test_parse_item_reads_every_field():
    """解析出的字段逐个对上。"""
    parsed = item_mod.parse_item(bytes.fromhex("120a10020004000184000003"))
    assert parsed["spec_type"] == 0x12
    assert parsed["spec_len"] == 0x0A
    assert parsed["syntax_id"] == 0x10
    assert parsed["transport_size"] == 0x02
    assert parsed["count"] == 4
    assert parsed["db"] == 1
    assert parsed["area"] == 0x84
    assert parsed["address"] == 3

def test_parse_item_reports_the_item_length():
    """`item_len` 是调用方唯一能知道「下一项从哪开始」的依据。"""
    parsed = item_mod.parse_item(bytes.fromhex("120a10020004000184000000"))
    assert parsed["item_len"] == 12

def test_parse_item_ignores_the_bytes_after_the_item():
    """参数块里可能连着好几项 —— 多余的字节不算错，但 `item_len` 要说清项长。"""
    parsed = item_mod.parse_item(
        bytes.fromhex("120a10020004000184000000") + bytes.fromhex("deadbeef")
    )
    assert parsed["address"] == 0
    assert parsed["item_len"] == 12

def test_parse_item_round_trips_a_built_item():
    """构造出来的项解回去要一样 —— 少一个字节或端序写反都会在这里露馅。"""
    item = item_mod.build_item(
        transport_size=0x08, count=2, db=5, area=0x84, address=0x010203
    )
    parsed = item_mod.parse_item(item)
    assert parsed["transport_size"] == 0x08
    assert parsed["count"] == 2
    assert parsed["db"] == 5
    assert parsed["area"] == 0x84
    assert parsed["address"] == 0x010203

def test_parse_item_rejects_a_short_buffer():
    """不足 12 字节连项都不全 —— 报错，不许把半个字段读成值。"""
    with pytest.raises(ValueError, match="不足"):
        item_mod.parse_item(bytes.fromhex("120a100200040001840000"))

def test_parse_item_rejects_a_wrong_specification_type():
    """第 1 字节不是 0x12 就不是地址项 —— 报错，不许照解。"""
    with pytest.raises(ValueError, match="0x12"):
        item_mod.parse_item(bytes.fromhex("130a10020004000184000000"))

def test_parse_item_rejects_a_wrong_specification_length():
    """第 2 字节必须是 0x0A —— 它说的是其后地址规格有多少字节。"""
    with pytest.raises(ValueError, match="0x0A"):
        item_mod.parse_item(bytes.fromhex("120910020004000184000000"))

def test_parse_item_rejects_a_non_bytes_buffer():
    """类型不对要报 TypeError。"""
    with pytest.raises(TypeError):
        item_mod.parse_item("120a10020004000184000000")

def test_parse_item_accepts_an_area_code_outside_the_table():
    """解析面对的是**对端发来的字节** —— 表外的区域码要照实报出。

    `build_item` 校验白名单（不许拼出对端不认的地址项），`parse_item`
    **故意不**校验（对端的陌生码不是「非法报文」，只是本仓不认识）。这个
    **有意的**不对称必须钉住 —— 将来有人做「一致性重构」给 `parse_item`
    也加上白名单，Task 8 服务端对陌生码的容忍度会**静默**消失，而测试
    不红。
    """
    parsed = item_mod.parse_item(bytes.fromhex("120a10020004000199000000"))
    assert parsed["area"] == 0x99

def test_parse_item_accepts_a_transport_size_outside_the_table():
    """传输尺寸同理 —— 表外的尺寸照实报出（本仓不认识 ≠ 对端发错了）。"""
    parsed = item_mod.parse_item(bytes.fromhex("120a10990200040084000000"))
    assert parsed["transport_size"] == 0x99

def test_area_codes_match_snap7_and_tshark():
    """区域码表照 snap7 的 `S7Area`（datatypes.py 第 23-31 行）与 tshark 的
    `s7comm.param.item.area` 值表（tshark 4.4.14）。

    snap7 只覆盖 6 个码（PE/PA/MK/DB/CT/TM），其余来自 tshark ——
    snap7 的枚举里根本没有那些区域。
    """
    assert item_mod.AREA_CODES[0x81] == "Inputs (I)"
    assert item_mod.AREA_CODES[0x82] == "Outputs (Q)"
    assert item_mod.AREA_CODES[0x83] == "Flags (M)"
    assert item_mod.AREA_CODES[0x84] == "Data blocks (DB)"
    assert item_mod.AREA_CODES[0x85] == "Instance data blocks (DI)"
    assert item_mod.AREA_CODES[0x86] == "Local data (L)"
    assert item_mod.AREA_CODES[0x1C] == "S7 counters (C)"
    assert item_mod.AREA_CODES[0x1D] == "S7 timers (T)"
    assert item_mod.AREA_CODES[0x03] == "System info of 200 family"
    assert item_mod.AREA_CODES[0x05] == "System flags of 200 family"
    assert item_mod.AREA_CODES[0x06] == "Analog inputs of 200 family"
    assert item_mod.AREA_CODES[0x07] == "Analog outputs of 200 family"
    assert item_mod.AREA_CODES[0x1E] == "IEC counters (200 family)"
    assert item_mod.AREA_CODES[0x1F] == "IEC timers (200 family)"

def test_area_codes_are_the_wire_codes_not_the_server_area_ids():
    """线上码 ≠ snap7 服务端的 `SrvArea`（PE=0/PA=1/MK=2/CT=3/TM=4/DB=5）。

    本模块只管线上码 —— 服务端那套的换算留给 Task 8。线上的 DB 是 `0x84`，
    不是服务端那套的 5；表里的 `0x05` 是「200 系系统标志」，与 DB 无关。
    """
    assert item_mod.AREA_CODES[0x84] == "Data blocks (DB)"
    assert item_mod.AREA_CODES[0x05] == "System flags of 200 family"
    assert 0 not in item_mod.AREA_CODES
    assert 4 not in item_mod.AREA_CODES

def test_area_codes_cover_exactly_the_known_codes():
    """表里不许有凭记忆加的码 —— 多一条就可能发出对端不认的区域。"""
    assert set(item_mod.AREA_CODES) == {
        0x01, 0x03, 0x05, 0x06, 0x07,
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x1C, 0x1D, 0x1E, 0x1F,
    }

def test_transport_sizes_match_snap7_and_tshark():
    """传输尺寸表照 snap7 的 `S7WordLen`（datatypes.py 第 34-48 行）与 tshark 的
    `s7comm.param.item.transp_size` 值表。

    TOD/TIME/S5TIME/DATE_AND_TIME snap7 的枚举里没有 —— 那几个来自 tshark。
    """
    assert item_mod.TRANSPORT_SIZES[0x01] == "BIT"
    assert item_mod.TRANSPORT_SIZES[0x02] == "BYTE"
    assert item_mod.TRANSPORT_SIZES[0x03] == "CHAR"
    assert item_mod.TRANSPORT_SIZES[0x04] == "WORD"
    assert item_mod.TRANSPORT_SIZES[0x05] == "INT"
    assert item_mod.TRANSPORT_SIZES[0x06] == "DWORD"
    assert item_mod.TRANSPORT_SIZES[0x07] == "DINT"
    assert item_mod.TRANSPORT_SIZES[0x08] == "REAL"
    assert item_mod.TRANSPORT_SIZES[0x0A] == "TOD"
    assert item_mod.TRANSPORT_SIZES[0x0B] == "TIME"
    assert item_mod.TRANSPORT_SIZES[0x0C] == "S5TIME"
    assert item_mod.TRANSPORT_SIZES[0x0F] == "DATE_AND_TIME"
    assert item_mod.TRANSPORT_SIZES[0x1C] == "COUNTER"
    assert item_mod.TRANSPORT_SIZES[0x1D] == "TIMER"
    assert item_mod.TRANSPORT_SIZES[0x1E] == "IEC TIMER"
    assert item_mod.TRANSPORT_SIZES[0x1F] == "IEC COUNTER"

def test_transport_sizes_cover_exactly_the_known_codes():
    """表里不许有凭记忆加的码 —— 多一条就可能发出对端不认的尺寸。"""
    assert set(item_mod.TRANSPORT_SIZES) == {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x0A, 0x0B, 0x0C, 0x0F,
        0x1C, 0x1D, 0x1E, 0x1F, 0x20,
    }


# ================= 源：tests/test_s7_server.py =================

try:
    from snap7.client import Client

    HAVE_SNAP7 = True
except ImportError:  # pragma: no cover —— 取决于环境有没有装
    Client = None  # type: ignore[assignment]
    HAVE_SNAP7 = False

#: 线上 DB 区域码
AREA_DB = 0x84

#: catalog 里 `address` 参数的上界（字节地址）
CATALOG_ADDRESS_MAX = 2097151

#: catalog 里 `count` 参数的上界（元素个数，BYTE 传输尺寸下即字节数）
CATALOG_COUNT_MAX = 8

@pytest.fixture()
def plc():
    """起一个 S7 服务端（内核分配的临时端口），测完就停。

    没装 snap7 时在这里跳过 —— **不是**整个文件跳过（那两条纯数据的
    换算断言要照常执行）。
    """
    if not HAVE_SNAP7:  # pragma: no cover —— 取决于环境有没有装
        pytest.skip("snap7 是可选依赖（pip install 'icsgen[s7]'）")
    server = s7_server.S7PlcServer(host="127.0.0.1", port=0)
    server.start()
    try:
        yield server
    finally:
        server.stop()

def _write_frame(**params):
    """用本仓适配器造一帧写请求 —— 整帧（TPKT + COTP DT + S7）都是自研编码。"""
    adapter = get_adapter("s7")
    operation = Operation(op="s7.write_var", params=params)
    return adapter.build(operation, BuildContext()).payload

def _read_with_snap7(host, port, db_number, start, size):
    """用 snap7 客户端读一块数据。"""
    client = Client()
    # ⚠️ 第 4 个参数才是端口 —— 写成 connect(host, 0, port) 会连到 102。
    client.connect(host, 0, 0, port)
    try:
        return bytes(client.db_read(db_number, start, size))
    finally:
        client.disconnect()

def test_wire_area_code_maps_to_srv_area():
    """线上码 → SrvArea 的换算（裁定 S3-3）。

    snap7 服务端的 `SrvArea` 是**另一套码**：DB 是 **5**、TM 是 4 ——
    与线上的 0x84 / 0x1D 都不是一回事。

    这条断言落在**不依赖 snap7** 的 `areas.py` 上，故没装 snap7 也照跑。
    """
    assert s7_areas.srv_area_value(AREA_DB) == 5  # DB
    assert s7_areas.srv_area_value(0x81) == 0  # PE 过程输入 I
    assert s7_areas.srv_area_value(0x82) == 1  # PA 过程输出 Q
    assert s7_areas.srv_area_value(0x83) == 2  # MK 标志位 M
    assert s7_areas.srv_area_value(0x1C) == 3  # CT 计数器 C
    assert s7_areas.srv_area_value(0x1D) == 4  # TM 定时器 T

def test_unsupported_wire_area_is_rejected():
    """snap7 服务端没有实例 DB（0x85）那一档 —— 换算不成要明确报错。"""
    with pytest.raises(ValueError) as excinfo:
        s7_areas.srv_area_value(0x85)
    assert "0x85" in str(excinfo.value)

def test_the_area_table_is_not_the_wire_code():
    """换算表不是恒等映射 —— 「线上码 = 服务端码」的误解要留在测试里。"""
    assert s7_areas.AREA_DB == 0x84
    assert s7_areas.WIRE_TO_SRV_AREA[s7_areas.AREA_DB] == 5
    assert s7_areas.WIRE_TO_SRV_AREA != {
        code: code for code in s7_areas.WIRE_TO_SRV_AREA
    }

@requires_snap7
def test_register_area_rejects_a_wire_area_code(plc):
    """把线上的 0x84 直接喂给 `register_area` 会炸 —— 坑要留在测试里。

    snap7 的 `register_area` 收 `SrvArea`（DB = 5）；传 132（0x84）会
    `ValueError: Unsupported area: 132`。
    """
    with pytest.raises(ValueError):
        plc.backend.register_area(AREA_DB, 1, bytearray(16))

@requires_snap7
def test_snap7_reads_the_value_our_encoder_wrote(plc):
    """自研编码 → snap7 服务端 → snap7 客户端读回**同样的值**。

    本仓的帧（TPKT + COTP DT + S7 报文）经**本仓自己的 ISO 层**完成
    COTP 握手后送进 snap7 服务端；再用 snap7 客户端读回同一块数据。
    """
    payload = bytes([0x11, 0x22, 0x33, 0x44])
    frame = _write_frame(data=list(payload))

    with s7_server.open_iso_session(plc.host, plc.port) as sock:
        response = s7_server.exchange(sock, frame)

    # 应答是 ACK_DATA(0x03)，无错误类/错误码
    assert response[0] == 0x32
    assert response[1] == 0x03
    assert response[10] == 0x00
    assert response[11] == 0x00

    read = _read_with_snap7(plc.host, plc.port, 1, 0, len(payload))
    assert read == payload

@requires_snap7
def test_write_at_the_catalog_address_limit_survives(plc):
    """区域大小要容得下 catalog 声明的地址上界 —— 边界变体的写也要落得住。

    catalog 的 `address` 上界是 2097151 字节、`count` 上界 8 字节，故区域
    至少要 2097159 字节；区域小了这次写就被服务端判「越界」丢掉。
    """
    payload = bytes(range(8))
    frame = _write_frame(address=CATALOG_ADDRESS_MAX, count=8, data=list(payload))

    with s7_server.open_iso_session(plc.host, plc.port) as sock:
        response = s7_server.exchange(sock, frame)

    assert response[1] == 0x03
    read = _read_with_snap7(plc.host, plc.port, 1, CATALOG_ADDRESS_MAX, len(payload))
    assert read == payload

def test_area_size_covers_the_catalog_address_range():
    """区域大小的依据写死在常量里 —— 依据是 catalog 的地址/长度上界。"""
    assert s7_server.AREA_SIZE >= CATALOG_ADDRESS_MAX + CATALOG_COUNT_MAX

@requires_snap7
def test_unwritten_area_reads_back_as_zero(plc):
    """注册过的区域没写过就是全零（而不是「区域不存在」）。"""
    assert _read_with_snap7(plc.host, plc.port, 1, 0, 4) == b"\x00\x00\x00\x00"

@requires_snap7
def test_server_binds_an_ephemeral_port_and_releases_it(plc):
    """端口 0 由内核分配；停掉之后端口要能重新绑上（没有残留）。"""
    assert plc.port > 0
    plc.stop()
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", plc.port))
    finally:
        probe.close()

def test_cli_serve_dispatches_to_the_s7_server(monkeypatch):
    """`serve --protocol s7` 要落到 S7 服务端上。"""
    calls = []

    def fake_run(**kwargs):
        calls.append(kwargs)

    monkeypatch.setattr("icsgen.protocols.s7.server.run_s7_server", fake_run)
    result = CliRunner().invoke(app, ["serve", "--protocol", "s7", "--port", "1102"])
    assert result.exit_code == 0, result.output
    assert calls and calls[0]["port"] == 1102

def test_cli_serve_rejects_a_non_tcp_transport_for_s7(monkeypatch):
    """S7comm 只有 ISO-on-TCP —— 串口要明确报错。"""
    result = CliRunner().invoke(
        app, ["serve", "--protocol", "s7", "--transport", "serial"]
    )
    assert result.exit_code != 0
    assert "Traceback" not in result.output
