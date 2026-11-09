"""ENIP 布局的数据块字节结构。"""

from icsgen.codec.encoder import encode

from icsgen.protocols.enip.layouts import get_layout


def test_forward_open_request_golden_bytes():
    """Forward_Open 请求的数据块 —— 字段顺序与宽度照 ODVA CIP Vol 1 的 Forward_Open。

    偏移对照 Wireshark 的 dissect_cip_cm_fwd_open_req：
    +0 priority_tick / +2 timeout_ticks / +4 oep_conn_id / +8 t2o_conn_id /
    +12 connection_serial / +14 vendor_id / +16 originator_serial /
    +18 timeout_multiplier / +19 reserved(3) / +22 oep_rpi /
    +26 o2t_net_params / +28 t2o_rpi / +32 t2o_net_params /
    +34 transport_class_trigger / +35 connection_path_size / +36 是连接路径
    """
    layout = get_layout("cip_forward_open")
    encoded = encode(layout.layout.request, {})
    assert encoded == bytes.fromhex(
        "0a00050000000000000000000000010000000100000000c00000f84300c00000f8430003"
    )
    assert len(encoded) == 36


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


def test_register_session_protocol_version_is_one():
    """RegisterSession 的协议版本是 1 —— Scapy 的 ENIPRegisterSession 缺省也是 1。

    写成 2 会与 Task 7 的 build_register_session_payload() 及其黄金字节
    （``01 00 00 00``）对不上（计划缺陷 #24）。
    """
    layout = get_layout("enip_register_session")
    encoded = encode(layout.layout.request, {})
    assert encoded == b"\x01\x00\x00\x00"
