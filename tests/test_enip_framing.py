"""ENIP 封装层：头、命令数据块与端序。

封装层是小端 —— 期望字节直接写成十六进制常量，不做「解出来相等」式的
断言：那样端序写反了也测不出来。
"""

import pytest
from scapy.contrib.enipTCP import ENIPTCP, ENIPListIdentityItem

from icsgen.protocols.enip import framing


def test_register_session_golden_bytes():
    """RegisterSession：命令 0x0065、长度 4、上下文回送事务 id（裁定 R3）。"""
    frame = framing.build_register_session(framing.build_context(0x11223344))
    assert frame == bytes.fromhex(
        "65000400000000000000000044332211000000000000000001000000"
    )


def test_send_rr_data_golden_bytes():
    """SendRRData：命令 0x006F、接口 0、超时 0xFFFF、一个非连接项。"""
    frame = framing.build_send_data(
        framing.COMMAND_SEND_RR_DATA,
        bytes.fromhex("01000000"),
        session=0x11223344,
        context=framing.build_context(0x55667788),
    )
    assert frame == bytes.fromhex(
        "6f001000443322110000000088776655000000000000000000000000ffff0100b200040001000000"
    )
    # 24 字节头 + 接口句柄 4 + 超时 2 + 项数 2 + ItemData 头 4 + CIP 4
    assert len(frame) == 40


def test_header_is_little_endian():
    """多字节字段一律小端 —— 逐字节断言。"""
    header = framing.build_header(
        framing.COMMAND_SEND_RR_DATA, 0x0102, session=0x03040506, status=0x0708090A
    )
    assert header[0:2] == b"\x6f\x00"          # 命令 0x006F
    assert header[2:4] == b"\x02\x01"          # 长度 0x0102
    assert header[4:8] == b"\x06\x05\x04\x03"  # 会话句柄 0x03040506 小端
    assert header[8:12] == b"\x0a\x09\x08\x07"  # 状态 0x0708090A 小端


def test_context_carries_transaction_id_in_low_four_bytes():
    assert framing.build_context(0x11223344) == bytes.fromhex("4433221100000000")


def test_register_session_data_block_is_four_bytes():
    """数据块是协议版本 + 选项标志（各 2 字节），不是规格 §4.3 写的 6 字节。"""
    frame = framing.build_register_session(framing.build_context(1))
    assert len(frame) == framing.HEADER_LEN + 4
    assert frame[framing.HEADER_LEN:] == b"\x01\x00\x00\x00"


def test_payload_builders_return_the_data_block_only():
    """数据块构造器不带封装头 —— 适配器要拿它编解码 CIP 载荷。"""
    assert framing.build_register_session_payload() == bytes.fromhex("01000000")
    payload = framing.build_send_data_payload(bytes.fromhex("01000000"))
    assert payload == bytes.fromhex("00000000ffff0100b200040001000000")


def test_whole_frames_are_built_on_top_of_the_payload_builders():
    """整帧 = 24 字节头 + 数据块 —— 两处构造器不能各写一套拼装逻辑。"""
    frame = framing.build_send_data(
        framing.COMMAND_SEND_RR_DATA,
        bytes.fromhex("01000000"),
        session=0x11223344,
        context=framing.build_context(0x55667788),
    )
    payload = framing.build_send_data_payload(bytes.fromhex("01000000"))
    assert frame[framing.HEADER_LEN:] == payload
    assert framing.parse_frame(frame)["length"] == len(payload)


def test_parse_frame_round_trips():
    frame = framing.build_send_data(
        framing.COMMAND_SEND_RR_DATA, b"\x01\x02\x03", session=7,
        context=framing.build_context(9),
    )
    parsed = framing.parse_frame(frame)
    assert parsed["command"] == framing.COMMAND_SEND_RR_DATA
    assert parsed["length"] == len(frame) - framing.HEADER_LEN
    assert parsed["session"] == 7
    assert parsed["status"] == 0
    assert parsed["context"] == framing.build_context(9)
    assert parsed["payload"].endswith(b"\x01\x02\x03")


def test_frame_is_parsed_by_scapy():
    """自研字节必须能被 Scapy 的 ENIPTCP 解析出相同的字段（规格 §4.2）。"""
    frame = framing.build_send_data(
        framing.COMMAND_SEND_RR_DATA, b"\x01\x02\x03", session=0x11223344,
        context=framing.build_context(0x55667788),
    )
    parsed = ENIPTCP(frame)
    assert parsed.commandId == framing.COMMAND_SEND_RR_DATA
    assert parsed.length == len(frame) - framing.HEADER_LEN
    assert parsed.session == 0x11223344
    assert parsed.status == 0
    assert parsed.senderContext == 0x55667788
    assert parsed.options == 0
    assert bytes(parsed.payload).endswith(b"\x01\x02\x03")


def test_parse_frame_rejects_truncated_header():
    with pytest.raises(ValueError):
        framing.parse_frame(b"\x00" * 10)


def test_list_services_reply_carries_version_and_name():
    reply = framing.build_list_services_reply()
    assert reply[0:2] == b"\x01\x00"      # 协议版本 1
    assert reply[2:4] == b"\x00\x00"      # 能力标志
    assert reply[4:20] == b"Communications".ljust(16, b"\x00")


def test_list_identity_reply_carries_identity_item():
    reply = framing.build_list_identity_reply()
    assert reply[0:2] == b"\x01\x00"   # 项数 1
    assert reply[2:4] == b"\x0c\x00"   # 项类型 0x000C
    length = int.from_bytes(reply[4:6], "little")
    assert length == len(reply) - 6
    assert reply[-8] == 6             # 产品名长度前缀
    assert reply[-7:-1] == b"icsgen"  # 产品名
    assert reply[-1] == 0             # 状态字节


def test_list_identity_reply_matches_the_cip_vol2_layout():
    """身份项按 CIP Vol 2 的完整布局：协议版本 + socket 地址 + 末尾状态字节。

    缺任何一段，第三方解析器都会整体错位 —— 黄金字节把每一段都钉住。
    """
    reply = framing.build_list_identity_reply()
    assert reply == bytes.fromhex(
        "01000c00280001000000000000000000000000000000000043000c0001000100"
        "3000010000000669637367656e00"
    )


def test_list_interfaces_reply_carries_interface_item():
    reply = framing.build_list_interfaces_reply()
    assert reply[0:2] == b"\x01\x00"   # 项数 1
    assert reply[2:4] == b"\x00\x01"   # 项类型 0x0100


def test_status_is_written_into_the_header():
    """错误应答要带上状态码 —— 封装层的状态码在固定偏移 8。"""
    frame = framing.build_frame(
        framing.COMMAND_REGISTER_SESSION, b"", session=1, status=0x0064
    )
    assert frame[8:12] == b"\x64\x00\x00\x00"


def test_parse_send_data_returns_items():
    """SendRRData 的数据块要能解回接口句柄、超时与 ItemData 列表。"""
    cp = bytes.fromhex("01000000")
    frame = framing.build_send_data(
        framing.COMMAND_SEND_RR_DATA, cp, interface=3, timeout=0x0010
    )
    parsed = framing.parse_frame(frame)
    data = framing.parse_send_data(parsed["payload"])
    assert data["interface"] == 3
    assert data["timeout"] == 0x0010
    assert len(data["items"]) == 1
    assert data["items"][0]["type_id"] == framing.ITEM_UNCONNECTED_DATA
    assert data["items"][0]["length"] == len(cp)
    assert data["items"][0]["data"] == cp


def test_list_reply_builders_are_registered():
    """三个查询类命令各有对应的应答构造器（供适配器按命令分发）。"""
    assert set(framing.LIST_REPLY_BUILDERS) == {
        framing.COMMAND_LIST_SERVICES,
        framing.COMMAND_LIST_IDENTITY,
        framing.COMMAND_LIST_INTERFACES,
    }
    assert framing.LIST_REPLY_BUILDERS[framing.COMMAND_LIST_SERVICES]() == (
        framing.build_list_services_reply()
    )


def test_parse_frame_reads_options_from_the_last_four_bytes():
    """options 在头的最后 4 字节 —— 读错偏移也不能通过。"""
    header = framing.build_header(
        framing.COMMAND_LIST_SERVICES, 0, options=0x01020304
    )
    assert framing.parse_frame(header)["options"] == 0x01020304


def test_build_header_rejects_a_context_of_the_wrong_length():
    """上下文必须正好 8 字节 —— 短了或长了都会破坏头的结构。"""
    with pytest.raises(ValueError):
        framing.build_header(framing.COMMAND_REGISTER_SESSION, 0, context=b"\x00" * 4)
    with pytest.raises(ValueError):
        framing.build_header(framing.COMMAND_REGISTER_SESSION, 0, context=b"\x00" * 9)


def test_build_header_rejects_a_length_that_does_not_fit():
    """长度字段只有 2 字节 —— 超界必须报错，不能静默截断（裁定 R12）。"""
    with pytest.raises(ValueError):
        framing.build_header(framing.COMMAND_SEND_RR_DATA, 0x10000)


def test_build_header_rejects_a_negative_length():
    """负数长度也要报 ValueError —— 不能漏出 struct.error。"""
    with pytest.raises(ValueError):
        framing.build_header(framing.COMMAND_SEND_RR_DATA, -1)


def test_build_send_data_payload_rejects_an_oversized_cip_message():
    """CIP 消息长度进的是 2 字节字段 —— 超界必须报 ValueError，不能漏出 struct.error。"""
    with pytest.raises(ValueError):
        framing.build_send_data_payload(b"\x00" * 70000)


def test_parse_send_data_rejects_truncated_item_data():
    """ItemData 声明的长度大于实际剩余字节 —— 报错，不静默截断。

    静默截断会让返回的 `length` 与 `data` 自相矛盾，下游只信 `length` 就越界。
    """
    payload = bytes.fromhex("00000000ffff0100") + bytes.fromhex("b200ff") + b"\x01\x02"
    with pytest.raises(ValueError):
        framing.parse_send_data(payload)


def test_send_data_payload_is_cross_checked_by_scapy():
    """数据块也要有独立参照 —— 它是 Task 8 之后最常改动的地方。"""
    frame = framing.build_send_data(
        framing.COMMAND_SEND_RR_DATA, b"\x01\x02\x03", session=0x11223344,
        context=framing.build_context(0x55667788),
    )
    parsed = ENIPTCP(frame).payload
    assert parsed.interface == 0
    assert parsed.timeout == 0xFFFF
    assert parsed.itemCount == 1
    assert parsed.items[0].typeId == framing.ITEM_UNCONNECTED_DATA
    assert parsed.items[0].length == 3


def test_identity_item_body_is_cross_checked_by_scapy():
    """身份项本体可以拿 Scapy 当交叉参照 —— 字段语义比黄金字节更强。

    只有**顶层** itemCount 不能：Scapy 的 `ENIPListIdentity.itemCount` 用
    `FieldLenField`（大端），与 ENIP/CPF 的小端不符，会把 `01 00` 读成 256。
    身份项的建模本身与 CIP Vol 2 一致（socket 地址 16 字节）。
    """
    reply = framing.build_list_identity_reply()
    item = ENIPListIdentityItem(reply[2:])
    assert item.itemTypeCode == framing.ITEM_IDENTITY
    assert item.protocolVersion == 1
    assert item.vendorId == 0x0043
    assert item.deviceType == 0x000C
    assert item.productCode == 1
    assert item.status == 0x0030
    assert item.serialNumber == 1
    assert item.productName == b"icsgen"
    assert item.state == 0


def test_list_identity_reply_rejects_a_socket_address_of_the_wrong_length():
    """socket 地址必须正好 16 字节 —— 少一截会让整个身份项静默错位。"""
    with pytest.raises(ValueError):
        framing.build_list_identity_reply(socket_address=b"\x00" * 12)
    with pytest.raises(ValueError):
        framing.build_list_identity_reply(socket_address=b"\x00" * 20)


def test_parse_frame_keeps_the_whole_payload_of_stuck_together_frames():
    """payload 是头之后的**全部**字节 —— 调用方自己按 length 切帧。

    Task 10 的适配器要靠这条契约切 TCP 流；实现若改成按 length 截断，
    粘包场景会静默丢数据。
    """
    first = framing.build_frame(framing.COMMAND_SEND_RR_DATA, b"\x01\x02")
    second = framing.build_frame(framing.COMMAND_SEND_RR_DATA, b"\x03\x04")
    parsed = framing.parse_frame(first + second)
    assert parsed["length"] == 2
    # payload 是首帧头之后的**全部**字节：首帧数据块 + 第二帧的整帧（含其头）。
    assert parsed["payload"] == b"\x01\x02" + second
    assert len(parsed["payload"]) > parsed["length"]


def test_build_header_accepts_the_maximum_length():
    """65535 是合法值 —— 边界必须钉住，不能被 `>=` 误伤。"""
    header = framing.build_header(framing.COMMAND_SEND_RR_DATA, 0xFFFF)
    assert header[2:4] == b"\xff\xff"


def test_build_send_data_payload_accepts_the_maximum_length():
    """65535 字节的 CIP 消息是合法的。"""
    payload = framing.build_send_data_payload(b"\x00" * 0xFFFF)
    # ItemData 的长度字段在偏移 10:12（接口 4 + 超时 2 + 项数 2 + 类型码 2）。
    assert payload[10:12] == b"\xff\xff"


def test_build_send_data_payload_rejects_one_byte_over_the_limit():
    """65536 字节超出 2 字节字段 —— 必须报 ValueError，不能漏出 struct.error。"""
    with pytest.raises(ValueError):
        framing.build_send_data_payload(b"\x00" * 0x10000)
