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
from icsgen.protocols.s7.layouts import get_layout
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


def _degenerate_ops() -> set[str]:
    """参数全是「值域是一个点」的操作。

    它们的边界变体必然与正常变体同帧 —— 没有可顶的维度。catalog 里唯一的
    这种操作是 `s7.plc_control`（`pi_block_count` 是常量 FD00H，catalog 明说
    「边界变体也不许把它顶到别处去」）。
    """
    catalog = get_catalog("s7")
    result = set()
    for name, entry in catalog.operations.items():
        if "boundary" not in entry.variants or not entry.params:
            continue
        if all(
            isinstance(spec, dict)
            and spec.get("minimum") is not None
            and spec.get("minimum") == spec.get("maximum")
            for spec in entry.params.values()
        ):
            result.add(name)
    return result


def test_every_boundary_variant_differs_from_the_normal_variant():
    """遍历 catalog 的全部操作，断言正常变体与边界变体的帧不相同。"""
    adapter = load_s7_adapter()
    catalog = get_catalog("s7")
    degenerate = _degenerate_ops()
    checked = []
    for name, entry in catalog.operations.items():
        if "boundary" not in entry.variants:
            continue
        normal = _request(adapter, name, BuildContext())
        boundary = adapter.build(
            Operation(op=name, variant=Variant.BOUNDARY), BuildContext()
        ).payload
        if name in degenerate:
            assert normal == boundary, f"{name} 是退化操作，却与边界变体不同"
            continue
        assert normal != boundary, f"{name} 的边界变体与正常变体逐字节相同"
        checked.append(name)
    assert len(checked) == 19


def test_the_only_degenerate_operation_is_plc_control():
    """退化操作只有一个 —— 它是 catalog 声明的常量参数，不是漏顶。"""
    assert _degenerate_ops() == {"s7.plc_control"}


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


def test_registry_lists_the_three_protocols():
    assert [info.name for info in available_protocols()] == ["enip", "modbus", "s7"]


def test_catalog_has_68_coverage_entries():
    catalog = get_catalog("s7")
    assert catalog.count() == 24
    assert catalog.coverage_count() == 68
