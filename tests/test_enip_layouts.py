"""ENIP 布局的数据块字节结构。"""

from icsgen.codec.decoder import decode
from icsgen.codec.encoder import encode

from icsgen.protocols.enip.layouts import get_layout

#: ODVA Forward_Open 请求**数据块**的偏移表。
#:
#: 依据 Wireshark 4.6.4 的 ``epan/dissectors/packet-cip.c``：
#:
#: - ``dissect_cip_cm_fwd_open_req`` —— 请求主体；
#: - ``dissect_cip_cm_timeout`` —— +0 的 priority/tick 与 +1 的 timeout ticks
#:   **各只读一个字节**（不是各 2 字节）；
#: - ``dissect_connection_triad`` —— +10 的三元组：连接序号 2 字节 +
#:   厂商号 2 字节 + **发起方序号 4 字节**（``hf_orig_serial``，UDINT）；
#: - ``dissect_net_param16`` —— +26 / +32 的 16 位网络参数；
#: - ``dissect_transport_type_trigger`` —— +34 的传输类别 + 触发方式。
#:
#: 每项是（偏移, 宽度, 缺省取值下的字节）。这张表是**独立于实现**写出来的：
#: 黄金字节必须由第三方事实推出，而不是由实现自己产出 —— 后者是自证循环，
#: 实现改了黄金字节跟着改，测试永远绿。
ODVA_FORWARD_OPEN_FIELDS: list[tuple[int, int, str]] = [
    (0, 1, "0a"),  # priority / tick time
    (1, 1, "05"),  # timeout ticks
    (2, 4, "00000000"),  # O->T Network Connection ID
    (6, 4, "00000000"),  # T->O Network Connection ID
    (10, 2, "0000"),  # Connection Serial Number
    (12, 2, "0100"),  # Originator Vendor ID（1 = Rockwell）
    (14, 4, "00000000"),  # Originator Serial Number（UDINT）
    (18, 1, "01"),  # Connection Timeout Multiplier
    (19, 3, "000000"),  # Reserved
    (22, 4, "00c00000"),  # O->T RPI（49152）
    (26, 2, "f843"),  # O->T Network Parameters（0x43f8，小端）
    (28, 4, "00c00000"),  # T->O RPI（49152）
    (32, 2, "f843"),  # T->O Network Parameters（0x43f8，小端）
    (34, 1, "a3"),  # Transport Type + Trigger
    (35, 1, "03"),  # Connection Path Size（值以**字**计）
    (36, 6, "200124012c01"),  # Connection Path
]

#: Forward_Open 数据块的黄金字节 —— ODVA 修正版。
#:
#: ⚠️ 复评报告散文里的同一串把 +34 的传输类别字节写成了 ``00``，而它自己
#: 引用的 tshark 实测输出是 ``Transport Type/Trigger: 0xa3`` —— 两者矛盾，
#: 散文串是转写笔误（复评自己的 pcap 脚本用的也是 ``0xa3``）。
#: 本仓取 ``0xa3``：类别 0 是非法的传输类别，复评尾巴③也点名要修掉它。
FORWARD_OPEN_GOLDEN = bytes.fromhex(
    "0a05000000000000000000000100000000000100000000c00000f84300c00000f843a303200124012c01"
)

#: Unconnected_Send 数据块的黄金字节 —— Wireshark
#: ``dissect_cip_cm_unconnected_send_req`` 的结构：
#: priority/tick(1) | timeout ticks(1) | message request size(2) |
#: 内嵌 CIP 消息(8) | route path size(1) | reserved(1)。
UNCONNECTED_SEND_GOLDEN = bytes.fromhex("0a0508000e03200125002c010000")


def test_forward_open_request_matches_the_odva_offset_table():
    """Forward_Open 数据块逐字段对齐 ODVA 偏移表 —— 不是只断言总长度。

    实现版与 ODVA 版的固定段**恰好都是 36 字节**，长度断言对两种布局都成立；
    只有逐字段的偏移断言才咬得住错位。
    """
    data = encode(get_layout("cip_forward_open").layout.request, {})
    for offset, width, expected in ODVA_FORWARD_OPEN_FIELDS:
        actual = data[offset : offset + width].hex()
        assert actual == expected, f"偏移 +{offset}（宽 {width} 字节）"
    assert len(data) == 42


def test_forward_open_request_golden_bytes():
    """Forward_Open 请求数据块的黄金字节（ODVA 修正版）。"""
    layout = get_layout("cip_forward_open")
    assert encode(layout.layout.request, {}) == FORWARD_OPEN_GOLDEN


def test_forward_open_field_widths_match_the_odva_table():
    """字段宽度照 ODVA —— priority/tick 与 timeout ticks 各 1 字节，
    发起方序号是 4 字节的 UDINT（写成 2 字节会让 +2 起整体错位 1 字节）。"""
    types = {f.name: f.type for f in get_layout("cip_forward_open").layout.request}
    assert types["priority_tick"] == "uint8"
    assert types["timeout_ticks"] == "uint8"
    assert types["oep_conn_id"] == "uint32"
    assert types["t2o_conn_id"] == "uint32"
    assert types["connection_serial"] == "uint16"
    assert types["vendor_id"] == "uint16"
    assert types["originator_serial"] == "uint32"
    assert types["timeout_multiplier"] == "uint8"
    assert types["oep_rpi"] == "uint32"
    assert types["t2o_rpi"] == "uint32"
    assert types["transport_class_trigger"] == "uint8"
    assert types["connection_path_size"] == "uint8"


def test_forward_open_request_decodes_field_by_field():
    """按布局解回来，每个字段的取值都要对得上。"""
    layout = get_layout("cip_forward_open")
    values = decode(layout.layout.request, FORWARD_OPEN_GOLDEN)
    assert values["priority_tick"] == 10
    assert values["timeout_ticks"] == 5
    assert values["oep_conn_id"] == 0
    assert values["t2o_conn_id"] == 0
    assert values["connection_serial"] == 0
    assert values["vendor_id"] == 1
    assert values["originator_serial"] == 0
    assert values["timeout_multiplier"] == 1
    assert values["reserved"] == [0, 0, 0]
    assert values["oep_rpi"] == 49152
    assert values["t2o_rpi"] == 49152
    assert values["transport_class_trigger"] == 0xA3
    assert values["o2t_net_params"] == {
        "connection_size": 504,
        "variable": 1,
        "priority": 0,
        "reserved": 0,
        "connection_type": 2,
        "redundant_owner": 0,
    }
    assert values["t2o_net_params"] == values["o2t_net_params"]


def test_forward_open_carries_its_connection_path():
    """连接路径进布局：声明了 3 个字，数据块里就得有 3 个字（6 字节）。

    Connection Path Size 在线上的单位是**字**（Wireshark 读出该字节后乘 2
    才是字节数），所以「3」对应 6 字节路径。声明了长度却不给字节，
    帧在第三方解剖器眼里就是残缺的。
    """
    layout = get_layout("cip_forward_open")
    values = decode(layout.layout.request, FORWARD_OPEN_GOLDEN)
    assert values["connection_path_size"] == 3
    assert values["connection_path"] == bytes.fromhex("200124012c01")
    assert len(values["connection_path"]) == values["connection_path_size"] * 2
    # 编码方向：长度字段由路径字节数推出，不是写死的常量。
    assert FORWARD_OPEN_GOLDEN[35] == len(values["connection_path"]) // 2


def test_forward_open_net_params_are_odva_bit_fields():
    """Network Parameters 的位定义 —— connection_size 504 / type 2 / 数值 0x43f8。"""
    layout = get_layout("cip_forward_open")
    net_params = next(
        field
        for field in layout.layout.request
        if field.name == "o2t_net_params"
    )
    assert net_params.bit_width == 16
    assert net_params.bit_order == "lsb"
    assert net_params.bit_fields == {
        "connection_size": 9,
        "variable": 1,
        "priority": 2,
        "reserved": 1,
        "connection_type": 2,
        "redundant_owner": 1,
    }


def test_unconnected_send_request_golden_bytes():
    """Unconnected_Send 请求数据块 —— Wireshark 的 dissect_cip_cm_unconnected_send_req。

    结构是 priority/tick(1) | timeout ticks(1) | message request size(2) |
    内嵌 CIP 消息 | route path size(1) | reserved(1)。
    旧的实现多了 ODVA 里没有的 message_type 字段、又缺了首部两字节。
    """
    layout = get_layout("cip_unconnected_send")
    assert encode(layout.layout.request, {}) == UNCONNECTED_SEND_GOLDEN


def test_unconnected_send_request_decodes_field_by_field():
    layout = get_layout("cip_unconnected_send")
    values = decode(layout.layout.request, UNCONNECTED_SEND_GOLDEN)
    assert values["priority_tick"] == 10
    assert values["timeout_ticks"] == 5
    assert values["message_request_size"] == 8
    assert values["message"] == bytes.fromhex("0e03200125002c01")
    assert values["route_path_size"] == 0
    assert values["reserved"] == 0


def test_unconnected_send_has_no_message_type_field():
    """ODVA 的 Unconnected_Send 请求里没有 message_type —— 多一个字段就整体错位。"""
    names = {f.name for f in get_layout("cip_unconnected_send").layout.request}
    assert "message_type" not in names
    assert "message_length" not in names
    assert names == {
        "priority_tick",
        "timeout_ticks",
        "message_request_size",
        "message",
        "route_path_size",
        "reserved",
    }


def test_register_session_protocol_version_is_one():
    """RegisterSession 的协议版本是 1 —— Scapy 的 ENIPRegisterSession 缺省也是 1。

    写成 2 会与 Task 7 的 build_register_session_payload() 及其黄金字节
    （``01 00 00 00``）对不上（计划缺陷 #24）。
    """
    layout = get_layout("enip_register_session")
    encoded = encode(layout.layout.request, {})
    assert encoded == b"\x01\x00\x00\x00"
