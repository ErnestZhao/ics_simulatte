"""S7comm 的报文层：S7 头、参数块、数据块与 USERDATA。

S7 全链路是**大端**（网络序）—— 与 ENIP 的小端相反，这是本项目最容易写错
的地方。所以这里的断言一律**逐字节**：期望值写成十六进制常量，不做「解出来
相等」式的断言 —— 那样端序写反了也测不出来。

黄金值的出处：python-snap7 3.5.0 的
  · `snap7/s7protocol.py`（枚举与请求构造：第 20-100 行、第 155-192 行、
    第 291-375 行、第 764-833 行），
  · `snap7/server/__init__.py`（应答构造：第 844-916 行、USERDATA 解析：
    第 1533-1583 行）。
snap7 不是本仓的依赖，故这里只引用其字节布局，不在测试里 import 它。
"""

import struct

import pytest

from icsgen.protocols.s7 import s7


# ---- S7 头 ----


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


# ---- 头解析 ----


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


def test_parse_header_reads_a_response_header():
    """应答头多两字节错误类/错误码。"""
    parsed = s7.parse_header(bytes.fromhex("320300000001000200088104"))
    assert parsed["rosctr"] == s7.ROSCTR_ACK_DATA
    assert parsed["parlg"] == 2
    assert parsed["datlg"] == 8
    assert parsed["errcls"] == 0x81
    assert parsed["errcod"] == 0x04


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


# ---- 参数块 ----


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


# ---- 数据块 ----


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
    """出错的数据项：返回码非 0xFF、长度为 0。"""
    item = s7.build_data_item(0x05, 0x00, b"")
    assert item == bytes.fromhex("05000000")


def test_data_item_rejects_data_that_does_not_fit_the_length_field():
    """长度字段只有 2 字节 —— 超过 8191 字节的数据必须报 ValueError。

    不能漏出 struct.error —— 后者不是 ValueError 的子类。
    """
    with pytest.raises(ValueError) as excinfo:
        s7.build_data_item(0xFF, 0x04, b"\x00" * 8192)
    assert not isinstance(excinfo.value, struct.error)


# ---- 功能码与返回码表 ----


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


# ---- USERDATA ----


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


def test_userdata_parameter_block_is_five_bytes():
    """USERDATA 参数块：type(1)=0x00 | redundancy(1) | group(1) | subfunction(1) | seq(1)。"""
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
