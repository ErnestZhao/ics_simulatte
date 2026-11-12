"""S7 操作目录与布局：条目数、覆盖条目数、布局引用与三条已裁定的口径。

三条裁定（规格 §5 与 snap7 源码冲突处）在这里钉住：

  1. USERDATA 的功能码是**两个字节**（组号 << 8 | 子功能号）——
     一个字节装不下，不许静默截断；
  2. USERDATA 的组号必须在 snap7 的 `S7UserDataSubfunction` 支持的组里
     （组 0x01/0x02 没有子功能号，造不出合法参数块）；
  3. 读/写变量的 `address` 是**字节地址**，`db` 只在 DB 区（0x84/0x85）
     非零；BIT 的 `count` 不得超过 8（`item.byte_length` 的 BIT 口径只在
     `count ≤ 8` 时成立）。

布局的字节结构另外与 snap7 自己的构造器逐条对照（黄金字节）——
布局若与 snap7 不一致，帧就会在线上被对端拒收。
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from icsgen.protocols.s7 import item, s7
from icsgen.protocols.s7.layouts import LAYOUTS, build_wire_item, get_layout
from icsgen.spec.catalog import load_catalog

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


# ---------------------------------------------------------------- 目录规模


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


# ------------------------------------------------- 裁定 1：双字节功能码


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


# --------------------------------------- 裁定 2：USERDATA 组号必须有依据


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


# ------------------------------------ 裁定 3：字节地址 / DB 号 / BIT 个数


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


# ---------------------------------- 字节地址 → 线上地址 / DB 号清零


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


# ------------------------------------------------------------ 布局与字节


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


# ---------------------------------------------------------- 黄金字节对照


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


# ----------------------------------------- 复评订正：FD00H 是常量不是计数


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


# --------------------------------------- 复评订正：请求项字节数必须整除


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


# --------------------------------------- 复评订正：应答头的 rosctr 要分读写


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


# --------------------------------- 复评订正：块列表的应答缺省要有依据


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


# ------------------------------------- catalog 参数驱动的帧与 snap7 一致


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


# --------------------------- 复评订正：tshark 零告警的载荷形状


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


# --------------------------- 复评订正：system_state 的子功能勘误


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


# --------------------------- 复评订正：PI 服务的边界变体例外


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
