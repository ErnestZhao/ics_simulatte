"""CIP 应用层：服务码表、消息结构与 EPATH 段。

期望字节直接写成十六进制常量 —— 端序错了只有这样才测得出来。
"""

import pytest

from icsgen.protocols.enip import cip, epath


# ---- 服务码表 ----


def test_service_tables_cover_the_three_families():
    assert len(cip.SERVICE_COMMON) == 23
    assert len(cip.SERVICE_TAG) == 4
    assert len(cip.SERVICE_CONNECTION_MANAGER) == 15
    assert len(cip.SERVICE_ALL) == 42


def test_service_codes_are_unique_across_the_three_families():
    """三个族的服务码在同一个 1 字节空间里，不能互相撞车。"""
    codes = (
        list(cip.SERVICE_COMMON)
        + list(cip.SERVICE_TAG)
        + list(cip.SERVICE_CONNECTION_MANAGER)
    )
    assert len(codes) == len(set(codes))


def test_every_service_code_fits_in_one_byte():
    """所有 CIP 服务码都是 1 字节 —— 最高位留给响应标志。"""
    for code in cip.SERVICE_ALL:
        assert 0 <= code <= cip.CIP_SC_MASK


def test_odva_service_codes_are_used_where_odva_defines_them():
    assert cip.service_name(0x01) == "Get_Attributes_All"
    assert cip.service_name(0x0E) == "Get_Attribute_Single"
    assert cip.service_name(0x10) == "Set_Attribute_Single"
    assert cip.service_name(0x4C) == "Read_Tag"
    assert cip.service_name(0x52) == "Unconnected_Send"
    assert cip.service_name(0x54) == "Forward_Open"


def test_forward_close_avoids_the_tag_service_code():
    """ODVA 的 Forward_Close 是 0x4E，与标签服务 Read_Modify_Write_Tag 撞车。"""
    assert cip.service_name(0x4E) == "Read_Modify_Write_Tag"
    assert cip.service_name(0x60) == "Forward_Close"


def test_unknown_service_code_gets_a_readable_name():
    assert cip.service_name(0x7E) == "Service_0x7E"


def test_general_status_names_cover_the_common_failures():
    assert cip.general_status_name(0x00) == "Success"
    assert cip.general_status_name(0x04) == "Bad path"
    assert cip.general_status_name(0x08) == "Bad service"
    assert cip.general_status_name(0xFF) == "Still processing"


# ---- CIP 请求 ----


def test_get_attribute_single_request_golden_bytes():
    """请求结构是「服务码 | 路径长度 | 路径」—— 没有保留字节，没有 service_data。"""
    path = epath.build_path([epath.build_class(0x01), epath.build_instance(0x012C)])
    request = cip.build_request(0x0E, path)
    assert request == bytes.fromhex("0e03200125002c01")


def test_request_data_follows_the_path():
    path = epath.build_path([epath.build_class(0x01), epath.build_instance(0x012C)])
    request = cip.build_request(0x0E, path, data=b"\xaa\xbb")
    assert request == bytes.fromhex("0e03200125002c01aabb")


def test_path_length_is_counted_in_words():
    """路径长度按 16 位字计 —— 6 字节路径是 3 字。"""
    path = epath.build_path([epath.build_class(0x01), epath.build_instance(0x012C)])
    assert len(path) == 6
    assert cip.build_request(0x0E, path)[1] == 3


def test_request_with_attribute_segment_golden_bytes():
    path = epath.build_path(
        [
            epath.build_class(0x01),
            epath.build_instance(0x012C),
            epath.build_attribute(0x0007),
        ]
    )
    assert cip.build_request(0x0E, path) == bytes.fromhex("0e05200125002c0131000700")


def test_parse_request_round_trips():
    path = epath.build_path([epath.build_class(0x01), epath.build_instance(0x012C)])
    request = cip.build_request(0x0E, path, data=b"\x01\x02")
    assert cip.parse_request(request) == {
        "service": 0x0E,
        "path_size": 3,
        "path": bytes.fromhex("200125002c01"),
        "data": b"\x01\x02",
    }


def test_parse_request_rejects_a_truncated_path():
    request = bytes.fromhex("0e0320012500")  # 声明 3 字，只给了 4 字节路径
    with pytest.raises(ValueError):
        cip.parse_request(request)


def test_request_with_odd_path_length_is_rejected():
    """路径必须是偶数字节 —— 半条路径在线上不成立。"""
    with pytest.raises(ValueError):
        cip.build_request(0x0E, b"\x20\x01\x25")


# ---- CIP 响应 ----


def test_success_reply_golden_bytes():
    assert cip.build_reply(0x0E) == bytes.fromhex("8e000000")


def test_success_reply_carries_data():
    assert cip.build_reply(0x0E, data=b"\x07\x00") == bytes.fromhex("8e0000000700")


def test_error_reply_golden_bytes():
    """错误响应首字节同样是 服务码|0x80，错误由通用状态承载。"""
    assert cip.build_reply(0x0E, general_status=0x04) == bytes.fromhex("8e000400")


def test_error_reply_with_additional_status():
    """扩展状态大小按字计 —— 1 字 = 2 字节。"""
    reply = cip.build_reply(0x0E, general_status=0x04, additional_status=b"\x01\x00")
    assert reply == bytes.fromhex("8e0004010100")


def test_build_error_reply_matches_build_reply():
    assert cip.build_error_reply(0x0E, 0x04) == cip.build_reply(0x0E, general_status=0x04)


def test_parse_reply_round_trips():
    reply = cip.build_reply(0x0E, general_status=0x04, additional_status=b"\x01\x00", data=b"\xaa")
    assert cip.parse_reply(reply) == {
        "service": 0x0E,
        "general_status": 0x04,
        "additional_status": b"\x01\x00",
        "data": b"\xaa",
    }


def test_parse_reply_rejects_a_truncated_header():
    with pytest.raises(ValueError):
        cip.parse_reply(b"\x8e\x00\x00")


def test_reply_with_odd_additional_status_is_rejected():
    with pytest.raises(ValueError):
        cip.build_reply(0x0E, additional_status=b"\x01")


# ---- EPATH 段 ----


def test_logical_segment_golden_bytes():
    assert epath.build_class(0x01) == bytes.fromhex("2001")
    assert epath.build_instance(0x012C) == bytes.fromhex("25002c01")
    assert epath.build_attribute(0x0007) == bytes.fromhex("31000700")
    assert epath.build_member(0x0003) == bytes.fromhex("29000300")
    assert epath.build_connection_point(0x0001) == bytes.fromhex("2d000100")
    assert epath.build_service_id(0x01) == bytes.fromhex("3801")


def test_logical_segment_values_are_little_endian():
    """逻辑段的取值是小端 —— 逐字节断言。"""
    assert epath.build_instance(0x1234) == bytes.fromhex("25003412")
    assert epath.build_attribute(0x1234) == bytes.fromhex("31003412")


def test_port_segment_golden_bytes():
    assert epath.build_port(1) == bytes.fromhex("0100")


def test_simple_data_segment_golden_bytes():
    """简单数据段的长度按字计 —— 4 字节是 2 字。"""
    assert epath.build_data(b"\x01\x02\x03\x04") == bytes.fromhex("800201020304")


def test_symbol_segment_golden_bytes():
    """简单符号段：类型字节低 5 位是名字长度。"""
    assert epath.build_symbol(b"tag") == bytes.fromhex("63746167")


def test_extended_symbol_segment_golden_bytes():
    """ANSI 扩展符号段：类型字节 | 长度字节 | 名字 | 补齐字节。"""
    assert epath.build_extended_symbol(b"tag") == bytes.fromhex("910374616700")
    assert epath.build_extended_symbol(b"tag_") == bytes.fromhex("91047461675f")


def test_symbol_segment_rejects_an_over_long_name():
    with pytest.raises(ValueError):
        epath.build_symbol(b"x" * 32)


def test_parse_path_round_trips_the_logical_segments():
    path = epath.build_path(
        [
            epath.build_class(0x01),
            epath.build_instance(0x012C),
            epath.build_attribute(0x0007),
        ]
    )
    assert epath.parse_path(path) == [
        {"family": "logical", "kind": "class", "width": 8, "value": 1},
        {"family": "logical", "kind": "instance", "width": 16, "value": 0x012C},
        {"family": "logical", "kind": "attribute", "width": 16, "value": 0x0007},
    ]


def test_parse_path_reads_a_data_segment():
    assert epath.parse_path(epath.build_data(b"\x01\x02\x03\x04")) == [
        {"family": "data", "kind": "simple", "length": 4, "value": b"\x01\x02\x03\x04"},
    ]


def test_parse_path_reads_an_extended_symbol_segment():
    assert epath.parse_path(epath.build_extended_symbol(b"tag")) == [
        {"family": "data", "kind": "extended_symbol", "length": 3, "value": b"tag"},
    ]


def test_instance_value_sits_at_cip_body_offset_six():
    """实例号在 CIP 体内偏移 6 —— 变异白名单的 address 依赖这个位置（裁定 R6/R11）。"""
    path = epath.build_path([epath.build_class(0x01), epath.build_instance(0x012C)])
    request = cip.build_request(0x0E, path)
    assert request[epath.INSTANCE_OFFSET : epath.INSTANCE_OFFSET + 2] == b"\x2c\x01"


# ---- 补强：请求与响应的边界 ----


def test_parse_request_rejects_a_buffer_shorter_than_the_header():
    """请求头是「服务码 | 路径长度」两个字节 —— 少一个也要报错，不能漏出 IndexError。"""
    with pytest.raises(ValueError):
        cip.parse_request(b"\x0e")


def test_parse_reply_rejects_a_truncated_additional_status():
    """扩展状态声明的字数与实际字节不符时必须报错，不能静默返回短一截的数据。"""
    with pytest.raises(ValueError):
        cip.parse_reply(bytes.fromhex("8e00040101"))


def test_request_service_code_drops_the_response_flag():
    """请求首字节的最高位是响应标志 —— 请求里必须被掩掉。"""
    path = epath.build_path([epath.build_class(0x01), epath.build_instance(0x012C)])
    assert cip.build_request(0x8E, path)[0] == 0x0E


def test_parse_request_drops_the_response_flag():
    assert cip.parse_request(bytes.fromhex("8e03200125002c01"))["service"] == 0x0E


# ---- 补强：EPATH 段的解析侧 ----


def test_simple_data_segment_rejects_an_odd_length():
    """简单数据段的长度按字计 —— 奇数字节凑不成整字，必须报错。"""
    with pytest.raises(ValueError):
        epath.build_data(b"\x01\x02\x03")


def test_parse_path_reads_a_port_segment():
    assert epath.parse_path(epath.build_port(1)) == [{"family": "port", "port": 1}]


def test_parse_path_reads_a_symbol_segment():
    """简单符号段也要能解析回来 —— 类型字节低 5 位是名字长度。"""
    assert epath.parse_path(epath.build_symbol(b"tag")) == [
        {"family": "symbolic", "kind": "symbol", "length": 3, "value": b"tag"},
    ]


def test_parse_path_advances_past_a_symbol_segment():
    """符号段后面还有段时，解析必须按符号段自己的长度推进 —— 不能多啃一个字节。"""
    path = epath.build_path([epath.build_symbol(b"tag"), epath.build_class(0x01)])
    assert epath.parse_path(path) == [
        {"family": "symbolic", "kind": "symbol", "length": 3, "value": b"tag"},
        {"family": "logical", "kind": "class", "width": 8, "value": 1},
    ]


def test_parse_path_reads_a_service_id_segment():
    """服务 id 段也要能解析回来 —— 它是 8 位宽的逻辑段，但种类特殊。"""
    assert epath.parse_path(epath.build_service_id(0x01)) == [
        {"family": "logical", "kind": "service_id", "width": 8, "value": 1},
    ]


def test_parse_path_reads_a_thirty_two_bit_logical_segment():
    """32 位逻辑段的解析必须与构造的宽度一致 —— 取值 4 字节小端。"""
    assert epath.parse_path(bytes.fromhex("220078563412")) == [
        {"family": "logical", "kind": "class", "width": 32, "value": 0x12345678},
    ]


def test_parse_path_rejects_an_unknown_logical_kind():
    """0x1C 是 ODVA 定义的扩展逻辑段（Extended Logical Segment）—— 本期不实现，必须报 ValueError，不能漏出 KeyError。"""
    with pytest.raises(ValueError):
        epath.parse_path(bytes.fromhex("3c01"))


def test_parse_path_rejects_an_unknown_data_subtype():
    with pytest.raises(ValueError):
        epath.parse_path(bytes.fromhex("8500"))


def test_parse_path_rejects_a_network_segment():
    """网络段本期不实现 —— 必须明确报错，不能静默跳过。"""
    with pytest.raises(ValueError):
        epath.parse_path(bytes.fromhex("4000"))


def test_parse_path_rejects_an_unknown_logical_format():
    """逻辑段的宽度位只有 8 / 16 / 32 三种 —— 其它值必须报错。"""
    with pytest.raises(ValueError):
        epath.parse_path(bytes.fromhex("2301"))


def test_parse_path_rejects_an_unknown_segment_family():
    with pytest.raises(ValueError):
        epath.parse_path(bytes.fromhex("a100"))
