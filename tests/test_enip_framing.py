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


def test_list_services_reply_carries_the_cpf_wrapper_and_the_service_name():
    """ListServices 的应答必须带 CPF 包装 —— 只有裸项体在字节层不是合法报文。

    规范（CIP Vol 2 表 2-4.11）的 Command specific data 是
    「项数 + 项类型码 + 项长 + 项体」，项体才是「版本 + 能力标志 + 服务名」。
    少一层包装，第三方会把版本号读成项数、把项长读成类型码。
    """
    reply = framing.build_list_services_reply()
    assert reply[0:2] == b"\x01\x00"      # 项数 1
    assert reply[2:4] == b"\x00\x01"      # 项类型 0x0100
    assert reply[4:6] == b"\x14\x00"      # 项长 20
    assert reply[6:8] == b"\x01\x00"      # 版本 1
    assert reply[8:10] == b"\x00\x00"     # 能力标志
    assert reply[10:26] == b"Communications".ljust(16, b"\x00")
    assert len(reply) == 26


def test_list_services_reply_matches_the_golden_bytes():
    """ListServices 应答的 26 字节黄金值 —— 每一段的位置都被钉住。"""
    reply = framing.build_list_services_reply()
    assert reply == bytes.fromhex(
        "01000001140001000000436f6d6d756e69636174696f6e730000"
    )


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


def test_list_identity_reply_accepts_the_maximum_state_byte():
    """状态字节的合法上界 0xFF 必须正常产出 —— 守卫不能误伤合法输入。

    只测「越界侧」的话，把上界**改小**的变异体（0xFF → 0x00）会存活：
    合法值被误杀，测试却全绿。
    """
    reply = framing.build_list_identity_reply(state=0xFF)
    assert reply[-1] == 0xFF


def test_list_identity_reply_rejects_an_out_of_range_state_byte():
    """状态字节越界必须由守卫拦下 —— 消息要能分辨出是哪一层。

    `bytes([state])` 越界时抛的**也是** `ValueError`，但消息是
    「bytes must be in range(0, 256)」—— 守卫一旦被放宽，异常类型照样是
    ValueError，只断言类型就分不出来。用 `match=` 钉住。
    """
    with pytest.raises(ValueError, match="状态字节越界"):
        framing.build_list_identity_reply(state=0x100)


def test_list_identity_reply_accepts_a_maximum_length_product_name():
    """产品名的合法上界 255 字节必须正常产出。

    上限被**改小**（255 → 254）的变异体只靠「越界侧」断言杀不掉 ——
    255 字节是合法值，被误杀之后测试仍然全绿。
    """
    reply = framing.build_list_identity_reply(product_name=b"x" * 255)
    assert reply[-257] == 255           # 产品名长度前缀
    assert reply[-256:-1] == b"x" * 255  # 产品名
    assert reply[-1] == 0               # 状态字节


def test_list_identity_reply_rejects_an_over_long_product_name():
    """产品名超过 255 字节必须报「产品名过长」。

    `bytes([len(product_name)])` 越界时抛的**也是** `ValueError`，消息却是
    「bytes must be in range(0, 256)」—— 用 `match=` 钉住是哪一层拦的。
    """
    with pytest.raises(ValueError, match="产品名过长"):
        framing.build_list_identity_reply(product_name=b"x" * 256)


def test_list_interfaces_reply_carries_interface_item():
    """ListInterfaces 的项体逐字段断言 —— 句柄 / 类型 / 状态一个都不能错。"""
    reply = framing.build_list_interfaces_reply()
    assert reply[0:2] == b"\x01\x00"          # 项数 1
    assert reply[2:4] == b"\x01\x01"          # 项类型 0x0101（厂商自定义）
    assert reply[4:6] == b"\x08\x00"          # 项长 8
    assert reply[6:10] == b"\x00\x00\x00\x00"  # 接口句柄
    assert reply[10:12] == b"\x00\x00"        # 接口类型
    assert reply[12:14] == b"\x00\x00"        # 接口状态


def test_list_interfaces_reply_matches_the_golden_bytes():
    """ListInterfaces 应答的 14 字节黄金值。"""
    reply = framing.build_list_interfaces_reply()
    assert reply == bytes.fromhex("0100010108000000000000000000")
    assert len(reply) == 14


def test_list_interfaces_reply_keeps_the_three_interface_fields_apart():
    """三个字段的值互不相同时，位置不能互换。

    默认值**全是 0** —— 只断言默认值的话，「接口类型 ↔ 接口状态」互换是
    **等价变异**：字节完全一样，测不出来。所以必须用一组互不相同的值。
    """
    reply = framing.build_list_interfaces_reply(
        interface_handle=0x11223344, interface_type=0x000C, state=0x0001
    )
    assert reply[6:10] == b"\x44\x33\x22\x11"  # 接口句柄（小端）
    assert reply[10:12] == b"\x0c\x00"         # 接口类型
    assert reply[12:14] == b"\x01\x00"         # 接口状态


def test_list_interfaces_reply_rejects_out_of_range_parameters():
    """越界参数必须报 ValueError —— 不能漏出 struct.error。

    `match=` 钉住是**哪一层**拦的：守卫一旦被放宽，越界值会漏到下游的
    `struct.pack`，那里抛的是 `struct.error`（**不是** `ValueError` 的
    子类）—— 只断言异常类型就分不出是守卫拦的还是下游兜的。
    """
    with pytest.raises(ValueError, match="接口句柄越界"):
        framing.build_list_interfaces_reply(interface_handle=0x100000000)
    with pytest.raises(ValueError, match="接口类型越界"):
        framing.build_list_interfaces_reply(interface_type=0x10000)
    with pytest.raises(ValueError, match="接口状态越界"):
        framing.build_list_interfaces_reply(state=0x10000)


def test_list_interfaces_reply_accepts_the_maximum_values():
    """每个字段的合法上界都必须正常产出 —— 守卫不能误伤合法输入。

    只测「越界侧」的话，守卫的另一半是零覆盖的：把上界**改小**的变异体
    （接口类型上界 0xFFFF → 0x00FF）会存活 —— 合法值被误杀，测试却全绿。
    """
    reply = framing.build_list_interfaces_reply(
        interface_handle=0xFFFFFFFF, interface_type=0xFFFF, state=0xFFFF
    )
    assert len(reply) == 14
    assert reply[6:10] == b"\xff\xff\xff\xff"  # 接口句柄
    assert reply[10:12] == b"\xff\xff"        # 接口类型
    assert reply[12:14] == b"\xff\xff"        # 接口状态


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
    assert item.revisionMajor == 1
    assert item.revisionMinor == 0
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


def test_identity_revision_is_major_then_minor_in_that_order():
    """revision 的 2 个字节是「先主版本后次版本」—— 大端。

    CIP Vol 2 把它定义为 USINT[2]，Wireshark 与 Scapy 都按先 major 后 minor
    读。写成小端会把 1.02 读成 2.01；而默认值的字节恰好两种写法一样，
    缺陷会被默认值掩盖 —— 所以要用一个**非默认值**来钉住。
    """
    reply = framing.build_list_identity_reply(revision=0x0102)
    assert reply[30:32] == b"\x01\x02"
    item = ENIPListIdentityItem(reply[2:])
    assert item.revisionMajor == 1
    assert item.revisionMinor == 2


def test_list_identity_reply_rejects_out_of_range_parameters():
    """越界参数必须报 ValueError —— 不能漏出 struct.error。

    `struct.pack` 越界抛的是 `struct.error`，它**不是** `ValueError` 的
    子类 —— 对外承诺 ValueError 就必须自己先拦。
    """
    with pytest.raises(ValueError):
        framing.build_list_identity_reply(protocol_version=0x10000)
    with pytest.raises(ValueError):
        framing.build_list_identity_reply(vendor_id=0x10000)
    with pytest.raises(ValueError):
        framing.build_list_identity_reply(device_type=0x10000)
    with pytest.raises(ValueError):
        framing.build_list_identity_reply(product_code=0x10000)
    with pytest.raises(ValueError):
        framing.build_list_identity_reply(revision=0x10000)
    with pytest.raises(ValueError):
        framing.build_list_identity_reply(status=0x10000)
    with pytest.raises(ValueError):
        framing.build_list_identity_reply(serial_number=0x100000000)
    with pytest.raises(ValueError):
        framing.build_list_identity_reply(state=0x100)
    with pytest.raises(ValueError):
        framing.build_list_identity_reply(product_name=b"x" * 256)


def test_list_identity_reply_keeps_every_field_in_its_own_place():
    """每个字段都换成互不相同的值 —— 任何两个字段换位置都必须看得见。

    默认值里有好几个字段**相等**（协议版本 / 产品代码 / 序列号都是 1），
    只断言默认值的话，这些字段互换是**等价变异**（字节完全一样）。

    socket 地址也换成非零 —— 它的 sinFamily / sinPort / sinAddr 是**大端**
    （Wireshark `:3228` / `:3231` / `:3234` 三处都是 `ENC_BIG_ENDIAN`），
    全零的默认值让端序无从体现。
    """
    socket = bytes.fromhex("0002af127f0000010000000000000000")
    reply = framing.build_list_identity_reply(
        vendor_id=0x1111,
        device_type=0x2222,
        product_code=0x3333,
        revision=0x0405,
        status=0x0607,
        serial_number=0x08091011,
        protocol_version=0x1213,
        socket_address=socket,
        state=0x14,
        product_name=b"zz",
    )
    item = ENIPListIdentityItem(reply[2:])
    assert item.protocolVersion == 0x1213
    assert item.vendorId == 0x1111
    assert item.deviceType == 0x2222
    assert item.productCode == 0x3333
    assert (item.revisionMajor, item.revisionMinor) == (4, 5)
    assert item.status == 0x0607
    assert item.serialNumber == 0x08091011
    assert item.productName == b"zz"
    assert item.state == 0x14
    # socket 地址是大端：sinFamily=2 / sinPort=44818 / sinAddr=127.0.0.1
    assert item.sinFamily == 2
    assert item.sinPort == 44818
    assert item.sinAddress == "127.0.0.1"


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
