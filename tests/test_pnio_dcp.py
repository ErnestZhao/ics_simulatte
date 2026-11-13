"""PROFINET IO 的 DCP 层字节层：DCP 头与 DCP Block 的编解码。

断言一律**逐字节**：期望值写成十六进制常量，不做「解出来相等」式的断言
—— 那样端序写反了也测不出来。DCP 全链路是**大端**。

黄金字节的出处：tshark 4.4.14 实测**零 expert 告警**的一帧（Identify
Response）：

    feff | 05 01 00000001 0000 0018 | 0202 000a 0000 "device1\\0" | 0203 0006 0000 002a 0313

其中 `feff` 是二层 FrameID，**不属于**本模块（DCP 头从 `05` 开始）。
"""

import pytest

from icsgen.protocols.pnio import dcp
from icsgen.protocols.pnio import rt


# ---- 黄金字节 ----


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


# ---- Block ----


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


# ---- 整条报文 ----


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


# ---- Get 请求（报文体**不是**块序列）----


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


# ---- 常量 ----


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
