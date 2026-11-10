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
    """ODVA 的 Forward_Close 是 0x4E，与标签服务 Read_Modify_Write_Tag 撞车。

    故 0x60 用合成码，并改名 ``CM_Forward_Close_Synthetic`` —— 免得与
    ODVA 的 0x4E 直接撞名（Task 9 修复轮 R1 / MINOR-3）。
    """
    assert cip.service_name(0x4E) == "Read_Modify_Write_Tag"
    assert cip.service_name(0x60) == "CM_Forward_Close_Synthetic"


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


def test_request_rejects_a_service_code_with_the_response_flag_set():
    """请求字节的最高位是响应标志 —— 请求侧必须已经掩好再传进来。

    掩码会把 0x8E 静默折叠成 0x0E，但 0x8E 不是合法的**请求**服务码：
    折叠会掩盖调用方的错误，让「我传了一个响应字节」这件事悄无声息。
    """
    path = epath.build_path([epath.build_class(0x01), epath.build_instance(0x012C)])
    with pytest.raises(ValueError, match="服务码越界"):
        cip.build_request(0x8E, path)


def test_reply_sets_the_response_flag_itself():
    """响应侧的最高位由 build_reply 自己加 —— 调用方传的是不带标志的服务码。"""
    assert cip.build_reply(0x0E)[0] == 0x8E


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


# ---- Task 8 修复轮 R1：值域与长度的契约 ----
#
# 独立复评把「构造侧静默裁剪」与「解析侧静默补零」合并成一条裁定：两者都
# 是缺陷，共同根因是 epath.py 把「值域/长度的合法性」整个漏掉了。共同修法：
# **构造侧先校验后掩码，解析侧先校验后取值**。
#
# 下面的用例分三组：
#   ① 构造侧 —— 越界值必须报错，合法上界必须正常产出；
#   ② 解析侧 —— 截断的段必须报错，**绝不返回编造出来的取值**；
#   ③ 契约的其余边界 —— 端口号、未知状态占位名、最小合法请求/响应。


# ---- ① 构造侧：值域校验 ----


def test_logical_segment_rejects_an_out_of_range_value():
    """逻辑段的取值必须装得下段类型字节声明的宽度 —— 越界要报错，不能静默裁剪。

    静默裁剪的坏处不是「值丢了」，而是它把非法输入**改写成另一个合法值**：
    ``build_instance(65536)`` 产出的 ``25 00 00 00`` 是一个指向实例 0 的
    完全合法的请求帧 —— 第三方读它读不出任何异常。
    """
    with pytest.raises(ValueError, match="逻辑段取值越界"):
        epath.build_class(0x100)
    with pytest.raises(ValueError, match="逻辑段取值越界"):
        epath.build_instance(0x10000)
    with pytest.raises(ValueError, match="逻辑段取值越界"):
        epath.build_attribute(0x10000)
    with pytest.raises(ValueError, match="逻辑段取值越界"):
        epath.build_member(0x10000)
    with pytest.raises(ValueError, match="逻辑段取值越界"):
        epath.build_connection_point(0x10000)


def test_logical_segment_rejects_a_negative_value():
    """负值经掩码会变成大正数 —— 最恶劣的一种静默改写，必须报错。

    ``build_instance(-1)`` 若不拦，产出的 ``25 00 ff ff`` 指向实例 65535。
    """
    with pytest.raises(ValueError, match="逻辑段取值越界"):
        epath.build_instance(-1)


def test_logical_segments_accept_their_maximum_values():
    """每个段宽的合法上界都必须正常产出 —— 守卫不能误伤合法输入。

    只测「越界侧」的话，把上界**改小**的变异体（16 位段上界 0xFFFF →
    0xFF00）会存活：合法值被误杀，测试却全绿。
    """
    assert epath.build_class(0xFF) == bytes.fromhex("20ff")
    assert epath.build_instance(0xFFFF) == bytes.fromhex("2500ffff")
    assert epath.build_attribute(0xFFFF) == bytes.fromhex("3100ffff")
    assert epath.build_member(0xFFFF) == bytes.fromhex("2900ffff")
    assert epath.build_connection_point(0xFFFF) == bytes.fromhex("2d00ffff")


def test_service_id_segment_rejects_an_out_of_range_value():
    """服务 id 段是 8 位宽的 —— 越界要报错，不能砍成另一个服务 id。"""
    with pytest.raises(ValueError, match="服务 id 越界"):
        epath.build_service_id(0x100)
    with pytest.raises(ValueError, match="服务 id 越界"):
        epath.build_service_id(-1)


def test_port_segment_rejects_a_port_number_above_fifteen():
    """端口号占类型字节的位 0-3 —— 16 以上不是「取低位」，是越界。

    砍成 0 会把「越界」伪装成「端口 0」，而且 0x10 在端口类型字节里是
    ODVA 的「扩展链路地址」标志位（``CI_PORT_SEG_EX_LINK_ADDRESS``）。
    """
    with pytest.raises(ValueError, match="端口号越界"):
        epath.build_port(16)
    with pytest.raises(ValueError, match="端口号越界"):
        epath.build_port(-1)


def test_port_segment_accepts_its_maximum_port_number():
    """端口号的合法上界 15 必须正常产出。"""
    assert epath.build_port(0x0F) == bytes.fromhex("0f00")


def test_reply_rejects_an_out_of_range_general_status():
    """通用状态没有「掩掉高位」的协议语义 —— 0x100 绝不能被裁成 Success。

    这是四条 MAJOR 里后果最重的一条：Success 是所有状态里最不能被编造的
    一个 —— 被裁成 0x00 就等于**伪造了协议的成败判定**。
    """
    with pytest.raises(ValueError, match="通用状态越界"):
        cip.build_reply(0x0E, general_status=0x100)
    with pytest.raises(ValueError, match="通用状态越界"):
        cip.build_reply(0x0E, general_status=-1)


def test_reply_accepts_its_maximum_general_status():
    """通用状态的合法上界 0xFF 必须正常产出 —— 守卫不能误伤合法输入。"""
    assert cip.build_reply(0x0E, general_status=0xFF) == bytes.fromhex("8e00ff00")


def test_request_rejects_an_out_of_range_service_code():
    """服务码的 7 位掩码是 ODVA 规定的编码步骤 —— 但 0x1FF 不是存在的服务码。

    掩码本身合法（最高位就是响应标志），但**受理**时要拦住越界：0x1FF
    会被静默折叠成 0x7F。
    """
    with pytest.raises(ValueError, match="服务码越界"):
        cip.build_request(0x1FF, b"")
    with pytest.raises(ValueError, match="服务码越界"):
        cip.build_reply(0x1FF)
    with pytest.raises(ValueError, match="服务码越界"):
        cip.build_request(-1, b"")


def test_request_accepts_its_maximum_service_code():
    """服务码的合法上界 0x7F 必须正常产出。"""
    assert cip.build_request(0x7F, b"")[0] == 0x7F


# ---- ② 解析侧：先校验后取值，绝不编造 ----


def test_parse_path_rejects_a_truncated_logical_segment():
    """段被截断时必须报错 —— 不能用短切片补零编造出一个取值。

    补零的后果：``25 00`` 会解出「实例 0」，而它在 inspector 里显示成
    ``instance=0`` —— 与真实设备交互的人分辨不出这是编造出来的。
    """
    with pytest.raises(ValueError, match="逻辑段被截断"):
        epath.parse_path(bytes.fromhex("2500"))
    with pytest.raises(ValueError, match="逻辑段被截断"):
        epath.parse_path(bytes.fromhex("2200"))


def test_parse_path_rejects_a_logical_segment_without_its_value():
    """8 位段只给了类型字节 —— 不能漏出裸 IndexError。

    裸 ``IndexError`` 与已修掉的裸 ``KeyError`` 是同一类：调用方按「解析
    失败抛 ValueError」的契约处理，会把它误判成别处的错误。
    """
    with pytest.raises(ValueError, match="逻辑段被截断"):
        epath.parse_path(bytes.fromhex("20"))


def test_parse_path_rejects_a_truncated_port_segment():
    """端口段后面还要跟 1 个链路地址字节 —— 少一个也不能漏出 IndexError。"""
    with pytest.raises(ValueError, match="端口段被截断"):
        epath.parse_path(bytes.fromhex("00"))


def test_parse_path_rejects_a_truncated_data_segment():
    """数据段声明 2 字却只剩 0 字节 —— 不能返回「length 说 4、值是空」的段。"""
    with pytest.raises(ValueError, match="数据段被截断"):
        epath.parse_path(bytes.fromhex("8002"))


def test_parse_path_rejects_a_data_segment_without_its_length_byte():
    """数据段连长度字节都没有 —— 不能漏出裸 IndexError。"""
    with pytest.raises(ValueError, match="数据段被截断"):
        epath.parse_path(bytes.fromhex("80"))


def test_parse_path_rejects_a_truncated_extended_symbol_segment():
    """扩展符号段声明 3 字节却只剩 0 字节 —— 不能返回空载荷。"""
    with pytest.raises(ValueError, match="扩展符号段被截断"):
        epath.parse_path(bytes.fromhex("9103"))


def test_parse_path_rejects_a_truncated_symbol_segment():
    """简单符号段声明 3 字节却只剩 1 字节 —— 不能返回短一截的载荷。"""
    with pytest.raises(ValueError, match="符号段被截断"):
        epath.parse_path(bytes.fromhex("6374"))


def test_parse_path_rejects_an_extended_logical_segment_with_a_self_explanatory_message():
    """0x1C 是 ODVA 定义的扩展逻辑段（不是未分配的位模式）。

    错误消息要说清这一点：调用方要能分辨「保留 / 未分配」与「已定义但本期
    没做」—— 真实 Logix 的标签路径就用扩展逻辑段，这句话会被人读到。
    """
    with pytest.raises(ValueError, match="扩展逻辑段"):
        epath.parse_path(bytes.fromhex("3c01"))


def test_parse_path_rejects_a_sixteen_bit_service_id_segment():
    """ODVA 定义了 8 / 16 / 32 位三种服务 id 段（0x38 / 0x39 / 0x3A）。

    本期只实现 8 位 —— 其余必须**显式拒绝**。原来的实现忽略宽度位，把
    0x39 静默切成「8 位服务 id + 一个端口段」，是**静默错分段**而不是报错。
    """
    with pytest.raises(ValueError, match="服务 id 段的 16 位形式"):
        epath.parse_path(bytes.fromhex("3901"))
    with pytest.raises(ValueError, match="服务 id 段的 32 位形式"):
        epath.parse_path(bytes.fromhex("3a01000000"))


# ---- ③ 契约的其余边界 ----


def test_minimal_valid_request_is_two_bytes():
    """最小的合法请求：服务码 + 路径长度 0 —— 没有路径也没有数据。"""
    request = cip.build_request(0x0E, b"")
    assert request == bytes.fromhex("0e00")
    assert cip.parse_request(request) == {
        "service": 0x0E,
        "path_size": 0,
        "path": b"",
        "data": b"",
    }


def test_minimal_valid_reply_is_four_bytes():
    """最小的合法响应：服务码|0x80 | 保留 | 通用状态 | 扩展状态大小 0。"""
    reply = cip.build_reply(0x0E)
    assert reply == bytes.fromhex("8e000000")
    assert cip.parse_reply(reply) == {
        "service": 0x0E,
        "general_status": 0,
        "additional_status": b"",
        "data": b"",
    }


def test_unknown_general_status_gets_a_readable_name():
    """未知通用状态给一个可读的占位名 —— 不能漏出 KeyError。"""
    assert cip.general_status_name(0x7E) == "Status_0x7E"


def test_error_reply_rejects_an_out_of_range_general_status():
    """错误响应同样要校验通用状态 —— build_error_reply 委托 build_reply。"""
    with pytest.raises(ValueError, match="通用状态越界"):
        cip.build_error_reply(0x0E, 0x100)


@pytest.mark.parametrize("width", [0, 7, 64, 128])
def test_logical_segment_rejects_an_unsupported_width(width):
    """段宽只能是 8 / 16 / 32 —— 其它宽度必须报错。

    `_logical` 是私有的，公开的构造器只覆盖 8 位与 16 位；这条直接测它，
    是因为宽度守卫本身要有人守 —— 否则把 `width not in (8, 16, 32)` 放宽成
    `width not in (8, 16, 32, 64)` 的变异体会存活。

    参数化取**多个**非法宽度：只测一个的话，放开那个特定值的变异体活下来。
    """
    with pytest.raises(ValueError, match="宽度只能是 8 / 16 / 32"):
        epath._logical(epath.KIND_CLASS, 1, width)


def test_parse_path_masks_the_port_number_to_four_bits():
    """端口号只占类型字节的位 0-3 —— 位 4 是 ODVA 的扩展链路地址标志位。

    解析侧不掩的话，`1f 00`（端口 15 + 扩展标志）会解出端口 31。
    """
    assert epath.parse_path(bytes.fromhex("1f00")) == [{"family": "port", "port": 15}]
