"""S7 适配器：帧组装、帧解析与注册表登记。

黄金字节逐个钉死 —— S7 全链路大端，一个字节序写错就是静默错帧。
"""

from __future__ import annotations

import pytest

from icsgen.protocols.base import BuildContext
from icsgen.protocols.registry import available_protocols, get_adapter, get_catalog, get_protocol
from icsgen.protocols.s7.adapter import (
    ERROR_CLASS,
    ERROR_CODE,
    ERROR_ROSCTR,
    RESPONSE_ROSCTR,
    S7_EXCEPTION_CODE,
    load_s7_adapter,
)
from icsgen.protocols.s7.asm import (
    BLOCK_SUFFIX_DOWNLOAD,
    BLOCK_SUFFIX_UPLOAD,
    build_block_address,
    build_clock,
    build_download_sizes,
    encode_password,
)
from icsgen.protocols.s7.inspect import inspect_frame
from icsgen.protocols.s7.layouts import BOUNDARY_SAME_FRAME_OPERATIONS, get_layout
from icsgen.protocols.s7.s7 import ROSCTR_JOB
from icsgen.spec.model import Operation, Variant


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


# ---- 请求帧的黄金字节 ----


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


# ---- 三处整块字节的装配 ----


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


# ---- 多项读写的项间补零 ----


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


# ---- 应答的 PDU 类型（裁定）----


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


# ---- 边界变体 ----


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


# ---- 帧解析 ----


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


# ---- 复评订正：应答的 PDU 类型只有一个事实来源 ----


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


# ---- 复评订正：USERDATA 的 SZL 应答回显请求里的 SZL ID ----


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


# ---- 复评订正：USERDATA 的异常应答要在预览里被标出来 ----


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


# ---- 复评订正：内层的两处「撒谎」也要查出来 ----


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


# ---- 注册表 ----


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
    assert [info.name for info in available_protocols()] == ["enip", "modbus", "pnio", "s7"]


def test_catalog_has_68_coverage_entries():
    catalog = get_catalog("s7")
    assert catalog.count() == 24
    assert catalog.coverage_count() == 68
