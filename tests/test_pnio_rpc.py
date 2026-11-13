"""PROFINET IO 的 RPC/CM 层字节层测试。

本层 = DCE/RPC v4 connectionless（DG）头 + PROFINET 的 NDR 参数封装 +
RPC 块（ARBlockReq / IOCRBlockReq / ExpectedSubmoduleBlockReq /
AlarmCRBlockReq）。

字节口径以 tshark 4.4.14 实测为准（见 `icsgen/protocols/pnio/rpc.py`
的模块 docstring）—— 本文件只测纯字节逻辑，不依赖 tshark。
"""

from __future__ import annotations

import struct
import uuid

import pytest

from icsgen.protocols.pnio import rpc


# ---------------------------------------------------------------- DCE/RPC 头


def test_a_connect_request_carries_the_dce_rpc_stub_and_the_ar_block():
    """Connect 是 opnum 0 —— 承载 ARBlockReq。"""
    frame = rpc.build_dce_rpc_stub(
        opnum=rpc.OPNUM_CONNECT, body=rpc.build_ar_block(ar_uuid=bytes(16))
    )
    parsed = rpc.parse_dce_rpc_stub(frame)
    assert parsed["opnum"] == 0
    assert parsed["ptype"] == 0


def test_the_rpc_header_is_80_bytes_and_starts_with_the_dce_rpc_version():
    """DCE/RPC v4 connectionless 头是 80 字节（DG 布局）。"""
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONNECT)
    assert len(frame) > rpc.RPC_HEADER_LEN
    assert frame[0] == 4  # rpc_vers = 4
    assert frame[1] == rpc.PTYPE_REQUEST  # ptype
    assert frame[4:7] == b"\x00\x00\x00"  # DREP = 大端 / ASCII / IEEE


def test_the_fragment_length_counts_the_stub_and_nothing_else():
    """`fragment_length` = **stub 长度**（NDR 封装 + 块序列），不含 80 字节头。

    这是 tshark 的阈值（实测 `stub-1` 就报 Malformed、`stub` 起正常）与
    Scapy 的 `LenField`（「filled with the size of the payload」）**共同**的口径。
    """
    body = rpc.build_ar_block(ar_uuid=bytes(16), station_name=b"test")
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONNECT, body=body)
    stub_len = len(frame) - rpc.RPC_HEADER_LEN
    assert struct.unpack(">H", frame[74:76])[0] == stub_len


def test_the_rpc_header_is_byte_for_byte_the_scapy_dce_rpc_layout():
    """80 字节头与 Scapy 的 `DceRpc4` **逐字节相同**（含 fragment_length）。"""
    from scapy.contrib.pnio_rpc import ARBlockReq, PNIOServiceReqPDU
    from scapy.layers.dcerpc import DceRpc4

    ar_block = rpc.build_ar_block(ar_uuid=bytes(16), station_name=b"")
    mine = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONNECT, body=ar_block)

    scapy_block = ARBlockReq(
        ARType=1,
        ARUUID=uuid.UUID(bytes=bytes(16)),
        SessionKey=0,
        CMInitiatorMacAdd="00:00:00:00:00:00",
        CMInitiatorObjectUUID=uuid.UUID(bytes=rpc.UUID_IO_DEVICE_INTERFACE),
        CMInitiatorStationName="",
    )
    scapy_frame = bytes(
        DceRpc4(
            ptype=0,
            flags1=rpc.PFC_FLAGS,
            flags2=0,
            endian=0,  # 大端 DREP —— PROFINET 恒为大端
            encoding=0,
            float=0,
            reserved1=0,
            serial_hi=0,
            object=uuid.UUID(bytes=rpc.UUID_PROFINET_IO),
            if_id=uuid.UUID(bytes=rpc.UUID_IO_DEVICE_INTERFACE),
            act_id=uuid.UUID(bytes=bytes(16)),
            server_boot=0,
            if_vers=1,
            seqnum=1,
            opnum=0,
            ihint=0xFFFF,
            ahint=0xFFFF,
            auth_proto=0,
            serial_lo=0,
        )
        / PNIOServiceReqPDU(blocks=[scapy_block])
    )
    assert mine[: rpc.RPC_HEADER_LEN] == scapy_frame[: rpc.RPC_HEADER_LEN]


def test_the_object_uuid_is_the_profinet_io_object_by_default():
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONNECT)
    parsed = rpc.parse_dce_rpc_stub(frame)
    assert parsed["object_id"] == "dea00000-6c97-11d1-8271-00c04e208814"
    assert parsed["interface_id"] == "dea00001-6c97-11d1-8271-00a02442df7d"


def test_a_response_carries_the_status_and_no_args_max():
    """响应方向：第一个 4 字节是 `status`（四个错误码字节），**没有** `args_max`。"""
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONNECT, ptype=rpc.PTYPE_RESPONSE)
    parsed = rpc.parse_dce_rpc_stub(frame)
    assert "status" in parsed
    assert "args_max" not in parsed
    assert parsed["status"] == 0


def test_the_status_is_four_error_code_bytes():
    """`status` 的四个字节是 ErrorCode / ErrorDecode / ErrorCode1 / ErrorCode2。"""
    frame = bytearray(rpc.build_dce_rpc_stub(opnum=0, ptype=rpc.PTYPE_RESPONSE))
    frame[rpc.RPC_HEADER_LEN : rpc.RPC_HEADER_LEN + 4] = b"\x01\x02\x03\x04"
    parsed = rpc.parse_dce_rpc_stub(bytes(frame))
    assert parsed["status"] == 0x01020304
    # 响应方向第一个 4 字节是 status，不是 args_max
    assert frame[rpc.RPC_HEADER_LEN : rpc.RPC_HEADER_LEN + 4] == b"\x01\x02\x03\x04"


def test_a_response_defaults_to_the_controller_interface():
    """响应方向的 interface 槽缺省是**控制器**接口（请求方向才是设备接口）。"""
    response = rpc.build_dce_rpc_stub(opnum=0, ptype=rpc.PTYPE_RESPONSE)
    request = rpc.build_dce_rpc_stub(opnum=0, ptype=rpc.PTYPE_REQUEST)
    assert rpc.parse_dce_rpc_stub(response)["interface_id"] == (
        "dea00002-6c97-11d1-8271-00a02442df7d"
    )
    assert rpc.parse_dce_rpc_stub(request)["interface_id"] == (
        "dea00001-6c97-11d1-8271-00a02442df7d"
    )


def test_the_dead_call_id_parameter_is_gone():
    """DCE/RPC v4 connectionless 头里没有 call id 槽 —— 那个参数是死参数，已删。"""
    with pytest.raises(TypeError):
        rpc.build_dce_rpc_stub(opnum=0, call_id=42)


def test_an_argument_body_shorter_than_announced_is_rejected():
    """报文体被截断（args_len > 实际字节）必须报错，不能静默返回半截。"""
    frame = bytearray(
        rpc.build_dce_rpc_stub(opnum=0, body=rpc.build_ar_block(ar_uuid=bytes(16)))
    )
    struct.pack_into(">I", frame, rpc.RPC_HEADER_LEN + 4, 999)  # args_len
    with pytest.raises(ValueError, match="截断"):
        rpc.parse_dce_rpc_stub(bytes(frame))


def test_an_invalid_block_sequence_is_rejected():
    """块序列不合法时必须报错 —— 块个数要填进 max_count，数错了 tshark 那边是乱码。"""
    with pytest.raises(ValueError):
        rpc.build_dce_rpc_stub(opnum=0, body=b"\x01\x02\x03")
    with pytest.raises(ValueError):
        rpc.build_dce_rpc_stub(
            opnum=0, body=rpc.build_rpc_block(block_type=1, body=b"abcd")[:-1]
        )


def test_an_over_long_stub_is_rejected_with_a_value_error():
    """stub 长到 fragment_length 溢出 u16 时报 ValueError，不能漏出 struct.error。"""
    big = rpc.build_rpc_block(block_type=0x0101, block_version=0x0100, body=b"\x00" * 65533)
    with pytest.raises(ValueError):
        rpc.build_dce_rpc_stub(opnum=0, body=big)


def test_a_block_length_below_two_is_rejected():
    """块长度字段至少要装下 2 字节的版本号。"""
    with pytest.raises(ValueError):
        rpc.parse_rpc_block(b"\x01\x01\x00\x01\x01\x00")


def test_the_uuid_constants_are_the_raw_16_byte_rfc4122_order():
    """UUID 常量是**线上字节序**（RFC 4122 大端），不是 GUID 混合端序。"""
    assert rpc.UUID_PROFINET_IO == bytes.fromhex("dea000006c9711d1827100c04e208814")
    assert rpc.UUID_IO_DEVICE_INTERFACE == bytes.fromhex(
        "dea000016c9711d1827100a02442df7d"
    )
    assert rpc.UUID_IO_CONTROLLER_INTERFACE == bytes.fromhex(
        "dea000026c9711d1827100a02442df7d"
    )
    assert len(rpc.UUID_PROFINET_IO) == 16


def test_a_response_uses_ptype_2():
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONNECT, ptype=rpc.PTYPE_RESPONSE)
    parsed = rpc.parse_dce_rpc_stub(frame)
    assert parsed["ptype"] == rpc.PTYPE_RESPONSE
    assert frame[1] == 2


def test_the_opnum_constants_match_the_measured_semantics():
    assert rpc.OPNUM_CONNECT == 0
    assert rpc.OPNUM_RELEASE == 1
    assert rpc.OPNUM_READ == 2
    assert rpc.OPNUM_WRITE == 3
    assert rpc.OPNUM_CONTROL == 4
    assert rpc.OPNUM_READ_IMPLICIT == 5
    assert rpc.RPC_PORT == 34964


def test_the_opnum_name_table_is_the_tshark_measured_one():
    """opnum 语义表出自 tshark 的 Info 文本（Scapy 里没有这张表）。"""
    assert rpc.OPNUM_NAMES[rpc.OPNUM_CONNECT] == "Connect request, ARBlockReq"
    assert rpc.OPNUM_NAMES[rpc.OPNUM_RELEASE] == "Release request, ARBlockReq"
    assert rpc.OPNUM_NAMES[rpc.OPNUM_READ] == "Read request, ARBlockReq"
    assert rpc.OPNUM_NAMES[rpc.OPNUM_WRITE] == "Write request, ARBlockReq"
    assert rpc.OPNUM_NAMES[rpc.OPNUM_CONTROL] == "Control request, ARBlockReq"
    assert rpc.OPNUM_NAMES[rpc.OPNUM_READ_IMPLICIT] == "Read Implicit request, ARBlockReq"


def test_an_unsupported_ptype_is_rejected():
    with pytest.raises(ValueError, match="ptype"):
        rpc.build_dce_rpc_stub(opnum=0, ptype=11)


def test_a_truncated_stub_is_rejected_instead_of_returning_half_a_frame():
    with pytest.raises(ValueError):
        rpc.parse_dce_rpc_stub(b"\x04\x00")


def test_the_body_survives_a_build_parse_round_trip():
    body = rpc.build_alarm_cr_block()
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONTROL, body=body)
    assert rpc.parse_dce_rpc_stub(frame)["body"] == body


# ---------------------------------------------------------------- DREP 大小端（P5 Task 1）


def test_the_uuid_mixed_endian_helper_round_trips():
    """`_uuid_to_bytes_mixed` / `_uuid_from_bytes_mixed` 互逆，且与真设备字节一致。"""
    canonical = rpc.UUID_IO_DEVICE_INTERFACE  # dea00001-6c97-11d1-8271-00a02442df7d
    wire = rpc._uuid_to_bytes_mixed(canonical)
    # 真设备的 if UUID 线上字节（profinet.pcap 实测）
    assert wire.hex() == "0100a0de976cd111827100a02442df7d"
    assert rpc._uuid_from_bytes_mixed(wire) == canonical


def test_build_little_endian_drep_sets_drep_byte_and_mixed_uuid():
    """`drep="little"` → DREP byte0=0x10，UUID 走混合端序。"""
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_READ_IMPLICIT, drep="little")
    assert frame[4] == rpc.DREP_LITTLE == 0x10
    # object UUID 默认 dea00000-…，混合端序线上 = 00 00 a0 de …
    assert frame[8:12] == bytes.fromhex("0000a0de")
    parsed = rpc.parse_dce_rpc_stub(frame)
    assert parsed["drep_mode"] == "little"
    # 解回来的仍是规范字符串（不因为 LE 而变形成 0000a0de-…）
    assert parsed["object_id"] == "dea00000-6c97-11d1-8271-00c04e208814"


def test_big_and_little_drep_round_trip_to_equivalent_logical_fields():
    """同一逻辑字段，大端与小端各生成一次，parse 结果必须等价。

    覆盖 opnum / sequence_number / fragment_length / object_id / interface_id 五项
    —— 这正是 P5 Task 1 Step 1 要求的等价断言。
    """
    body = rpc.build_iocd_read_block(
        seq_num=10,
        ar_uuid=bytes(16),
        api=0,
        slot=0,
        subslot=1,
        index=0xF840,
        record_data_length=32768,
    )
    common = dict(opnum=rpc.OPNUM_READ_IMPLICIT, body=body, sequence_number=7)
    big = rpc.parse_dce_rpc_stub(rpc.build_dce_rpc_stub(drep="big", **common))
    lit = rpc.parse_dce_rpc_stub(rpc.build_dce_rpc_stub(drep="little", **common))
    assert big["drep_mode"] == "big"
    assert lit["drep_mode"] == "little"
    for key in (
        "opnum",
        "sequence_number",
        "fragment_length",
        "object_id",
        "interface_id",
    ):
        assert big[key] == lit[key], f"{key} 两端不等价：big={big[key]!r} lit={lit[key]!r}"
    # 块序列恒为大端：两方向的 body 逐字节相同
    assert big["body"] == lit["body"] == body


def test_the_default_drep_is_still_big_endian():
    """默认路径不变 —— 84 变体黄金快照依赖这一条。"""
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_WRITE)
    assert frame[4] == rpc.DREP_BIG == 0x00
    assert rpc.parse_dce_rpc_stub(frame)["drep_mode"] == "big"


def test_an_invalid_drep_is_rejected():
    with pytest.raises(ValueError, match="drep"):
        rpc.build_dce_rpc_stub(opnum=0, drep="middle")


# ---------------------------------------------------------------- 块头


def test_a_block_header_is_type_length_version():
    """块头：block_type(2) | block_length(2) | version_high(1) | version_low(1)。"""
    block = rpc.build_rpc_block(block_type=0x0101, block_version=0x0100, body=b"\xaa\xbb")
    assert block[:2] == struct.pack(">H", 0x0101)
    assert block[2:4] == struct.pack(">H", 4)  # 2 字节版本 + 2 字节体
    assert block[4:6] == b"\x01\x00"
    assert block[6:] == b"\xaa\xbb"


def test_the_block_length_counts_the_version_bytes_but_not_the_type_and_length():
    """block_length = 版本(2) + 体；**不含** block_type 与长度字段本身。"""
    block = rpc.build_rpc_block(block_type=0x0102, block_version=0x0100, body=b"x" * 10)
    assert struct.unpack(">H", block[2:4])[0] == 12
    assert len(block) == 16


def test_a_block_round_trips():
    block = rpc.build_rpc_block(block_type=0x0103, block_version=0x0100, body=b"hello")
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0103
    assert parsed["block_version"] == 0x0100
    assert parsed["block_length"] == 7
    assert parsed["body"] == b"hello"


def test_a_truncated_block_is_rejected():
    block = rpc.build_rpc_block(block_type=0x0101, body=b"abcd")
    with pytest.raises(ValueError):
        rpc.parse_rpc_block(block[:-1])


def test_an_over_long_block_is_rejected():
    with pytest.raises(ValueError):
        rpc.build_rpc_block(block_type=0x0101, body=b"x" * 0xFFFF)


# ---------------------------------------------------------------- AR 块


def test_the_ar_block_carries_the_uuid_the_session_key_and_the_station_name():
    ar_uuid = bytes.fromhex("11111111222233334444555555555555")
    block = rpc.build_ar_block(
        ar_uuid=ar_uuid,
        session_key=0x1234,
        cm_initiator_mac=bytes.fromhex("001122334455"),
        station_name=b"test",
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0101
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)  # ARType
    assert body[2:18] == ar_uuid
    assert body[18:20] == struct.pack(">H", 0x1234)  # SessionKey
    assert body[20:26] == bytes.fromhex("001122334455")
    assert body[26:42] == rpc.UUID_IO_DEVICE_INTERFACE
    assert body[42:46] == struct.pack(">I", 1)  # ARProperties：State = Active
    assert body[46:48] == struct.pack(">H", 1000)  # ActivityTimeoutFactor
    assert body[48:50] == struct.pack(">H", 0x8892)  # UDPRTPort
    assert body[50:52] == struct.pack(">H", 4)  # StationNameLength
    assert body[52:] == b"test"


def test_the_ar_block_is_big_endian_throughout():
    """PROFINET 全链路大端 —— SessionKey / 端口号 / 名字长度都是大端。"""
    block = rpc.build_ar_block(session_key=0x0102, station_name=b"ab")
    body = rpc.parse_rpc_block(block)["body"]
    assert body[18:20] == b"\x01\x02"


def test_the_ar_properties_state_bit_is_the_default():
    block = rpc.build_ar_block()
    body = rpc.parse_rpc_block(block)["body"]
    assert body[42:46] == struct.pack(">I", rpc.AR_PROPERTIES_STATE_ACTIVE)


def test_an_ar_block_with_a_16_byte_uuid_is_accepted_and_a_15_byte_one_is_not():
    rpc.build_ar_block(ar_uuid=bytes(16))
    with pytest.raises(ValueError):
        rpc.build_ar_block(ar_uuid=bytes(15))


# ---------------------------------------------------------------- IOCR 块


def test_the_iocr_block_carries_the_frame_id_and_the_api_list():
    block = rpc.build_iocr_block(
        iocr_reference=1,
        frame_id=0x8000,
        apis=[(0, [(0, 1, 0)], [(0, 0x40, 0)])],
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0102
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)  # IOCRType = Input CR
    assert body[2:4] == struct.pack(">H", 1)  # IOCRReference
    assert body[4:6] == struct.pack(">H", 0x8892)  # LT
    assert body[6:10] == struct.pack(">I", 0)  # IOCRProperties
    assert body[10:12] == struct.pack(">H", 40)  # DataLength
    assert body[12:14] == struct.pack(">H", 0x8000)  # FrameID
    # API 列表在固定部分之后
    api_list = body[38:]
    assert api_list[0:2] == struct.pack(">H", 1)  # NumberOfAPIs
    assert api_list[2:6] == struct.pack(">I", 0)  # API
    assert api_list[6:8] == struct.pack(">H", 1)  # NumberOfIODataObjects
    assert api_list[8:14] == struct.pack(">HHH", 0, 1, 0)  # IODataObject
    assert api_list[14:16] == struct.pack(">H", 1)  # NumberOfIOCS
    assert api_list[16:22] == struct.pack(">HHH", 0, 0x40, 0)  # IOCS


def test_the_iocr_api_items_are_six_bytes_each():
    """IO 数据对象 / IOCS 都是 Slot(2) | Subslot(2) | FrameOffset(2)。"""
    block = rpc.build_iocr_block(apis=[(0, [(1, 2, 3)], [(4, 5, 6)])])
    body = rpc.parse_rpc_block(block)["body"]
    api_list = body[38:]
    assert len(api_list) == 2 + 4 + 2 + 6 + 2 + 6


# ---------------------------------------------------------------- ExpectedSubmodule 块


def test_the_expected_submodule_block_lists_apis_and_submodules():
    block = rpc.build_expected_submodule_block(
        apis=[(0, 1, 0x00000001, 0, [(1, 0x00000002, 0, [(1, 4, 1, 1)])])]
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0104
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)  # NumberOfAPIs
    assert body[2:6] == struct.pack(">I", 0)  # API
    assert body[6:8] == struct.pack(">H", 1)  # SlotNumber
    assert body[8:12] == struct.pack(">I", 0x00000001)  # ModuleIdentNumber
    assert body[12:14] == struct.pack(">H", 0)  # ModuleProperties
    assert body[14:16] == struct.pack(">H", 1)  # NumberOfSubmodules
    assert body[16:18] == struct.pack(">H", 1)  # SubslotNumber
    assert body[18:22] == struct.pack(">I", 0x00000002)  # SubmoduleIdentNumber
    assert body[22:24] == struct.pack(">H", 0)  # SubmoduleProperties
    assert body[24:26] == struct.pack(">H", 1)  # DataDescription = Input
    assert body[26:28] == struct.pack(">H", 4)  # SubmoduleDataLength
    assert body[28] == 1  # LengthIOCS
    assert body[29] == 1  # LengthIOPS


def test_a_submodule_with_input_and_output_writes_two_data_descriptions():
    """子模块属性低两位 = 3（输入+输出）时**要写两条** DataDescription。"""
    block = rpc.build_expected_submodule_block(
        apis=[
            (
                0,
                1,
                0x00000001,
                0,
                [
                    (
                        1,
                        0x00000002,
                        rpc.SUBMODULE_PROPERTIES_TYPE_INPUT_AND_OUTPUT,
                        [(1, 4, 1, 1), (2, 2, 1, 1)],
                    )
                ],
            )
        ]
    )
    body = rpc.parse_rpc_block(block)["body"]
    assert body[22:24] == struct.pack(">H", 0x0003)  # SubmoduleProperties
    assert body[24:26] == struct.pack(">H", 1)  # 第一条：Input
    assert body[26:28] == struct.pack(">H", 4)  # SubmoduleDataLength
    assert body[28] == 1  # LengthIOCS
    assert body[29] == 1  # LengthIOPS
    assert body[30:32] == struct.pack(">H", 2)  # 第二条：Output
    assert body[32:34] == struct.pack(">H", 2)  # SubmoduleDataLength
    assert body[34] == 1  # LengthIOCS
    assert body[35] == 1  # LengthIOPS


def test_a_submodule_with_input_and_output_needs_two_data_descriptions():
    """条数不足两条时必须报错 —— 少写一条，tshark 那边就是 `[Malformed Packet]`。"""
    with pytest.raises(ValueError, match="DataDescription"):
        rpc.build_expected_submodule_block(
            apis=[
                (
                    0,
                    1,
                    0x00000001,
                    0,
                    [(1, 0x00000002, rpc.SUBMODULE_PROPERTIES_TYPE_INPUT_AND_OUTPUT,
                      [(1, 4, 1, 1)])],
                )
            ]
        )


# ---------------------------------------------------------------- AlarmCR 块


def test_the_alarm_cr_block_carries_the_reference_and_the_tag_headers():
    block = rpc.build_alarm_cr_block(
        local_alarm_reference=0x1234, tag_header_high=0xC000, tag_header_low=0xA000
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0103
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)  # AlarmCRType
    assert body[2:4] == struct.pack(">H", 0x8892)  # LT
    assert body[4:8] == struct.pack(">I", 0)  # AlarmCRProperties
    assert body[8:10] == struct.pack(">H", 1)  # RTATimeoutFactor
    assert body[10:12] == struct.pack(">H", 3)  # RTARetries
    assert body[12:14] == struct.pack(">H", 0x1234)  # LocalAlarmReference
    assert body[14:16] == struct.pack(">H", 0x00C8)  # MaxAlarmDataLength
    assert body[16:18] == struct.pack(">H", 0xC000)
    assert body[18:20] == struct.pack(">H", 0xA000)


def test_the_alarm_cr_properties_bits_are_the_low_two_bits():
    """Transport = bit1、priority = bit0（tshark 实测位序）。"""
    block = rpc.build_alarm_cr_block(
        alarm_cr_properties=rpc.ALARM_CR_PROPERTIES_TRANSPORT_UDP
    )
    body = rpc.parse_rpc_block(block)["body"]
    assert body[4:8] == struct.pack(">I", 0x00000002)


# ---------------------------------------------------------------- 位域位序


def test_the_ar_properties_bit_positions_are_the_measured_ones():
    """ARProperties 位序出自 tshark 的逐位实测（对 32 个单比特值逐帧对拍）。"""
    assert rpc.AR_PROPERTIES_PULL_MODULE_ALARM_ALLOWED == 1 << 31
    assert rpc.AR_PROPERTIES_STARTUP_MODE_ADVANCED == 1 << 30
    assert rpc.AR_PROPERTIES_COMBINED_OBJECT_CONTAINER == 1 << 29
    assert rpc.AR_PROPERTIES_TIME_AWARE_SYSTEM == 1 << 28
    assert rpc.AR_PROPERTIES_ACKNOWLEDGE_COMPANION_AR == 1 << 11
    assert rpc.AR_PROPERTIES_DEVICE_ACCESS_BY_IO_DEVICE_APP == 1 << 8
    assert rpc.AR_PROPERTIES_PARAMETERIZATION_SERVER_CM_INITIATOR == 1 << 4
    assert rpc.AR_PROPERTIES_SUPERVISOR_TAKEOVER_ALLOWED == 1 << 3
    assert rpc.AR_PROPERTIES_STATE_ACTIVE == 0x001


def test_the_iocr_properties_bit_positions_are_the_measured_ones():
    """MediaRedundancy 在 bit11、RTClass 是 bit3..bit0 —— 逐位实测，不是猜的。"""
    assert rpc.IOCR_PROPERTIES_FULL_SUBFRAME_STRUCTURE == 1 << 31
    assert rpc.IOCR_PROPERTIES_DISTRIBUTED_SUBFRAME_WATCHDOG == 1 << 30
    assert rpc.IOCR_PROPERTIES_FAST_FORWARDING_MAC_ADR == 1 << 29
    assert rpc.IOCR_PROPERTIES_MEDIA_REDUNDANCY == 1 << 11
    assert rpc.IOCR_PROPERTIES_RT_CLASS_MASK == 0x0F


def test_the_alarm_cr_properties_bit_positions_are_the_measured_ones():
    assert rpc.ALARM_CR_PROPERTIES_PRIORITY_LOW_ONLY == 1 << 0
    assert rpc.ALARM_CR_PROPERTIES_TRANSPORT_UDP == 1 << 1


# ---------------------------------------------------------------- 读写块


def test_the_read_block_carries_the_ar_uuid_the_api_and_the_index():
    """IODReadReqHeader（0x0009）：`seq(2) | ARUUID(16) | API(4) | slot(2) |
    subslot(2) | pad(2) | index(2) | 记录长度(4) | 填充(24)`。"""
    ar_uuid = bytes.fromhex("11111111222233334444555555555555")
    block = rpc.build_iocd_read_block(
        seq_num=7, ar_uuid=ar_uuid, api=0x0100, slot=1, subslot=2, index=0x8000
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0009
    assert parsed["block_version"] == 0x0100
    body = parsed["body"]
    assert len(body) == 58
    assert body[0:2] == struct.pack(">H", 7)  # 序号
    assert body[2:18] == ar_uuid
    assert body[18:22] == struct.pack(">I", 0x0100)  # API
    assert body[22:24] == struct.pack(">H", 1)  # 槽号
    assert body[24:26] == struct.pack(">H", 2)  # 子槽号
    assert body[26:28] == b"\x00\x00"  # 填充
    assert body[28:30] == struct.pack(">H", 0x8000)  # index
    assert body[30:34] == struct.pack(">I", 0)  # 记录数据长度
    assert body[34:58] == b"\x00" * 24  # 填充


def test_the_write_block_carries_the_record_data_length():
    """IODWriteReqHeader（0x0008）—— 与读块同形，只是块类型不同。"""
    block = rpc.build_iocd_write_block(
        seq_num=1, api=0, slot=0, subslot=1, index=0x0100, record_data_length=4
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0008
    body = parsed["body"]
    assert body[28:30] == struct.pack(">H", 0x0100)
    assert body[30:34] == struct.pack(">I", 4)


def test_the_record_data_travels_after_the_write_block():
    """记录数据**在块之外**（紧跟块）—— 这是 Scapy 与 tshark 的一致口径。"""
    record = b"\xde\xad\xbe\xef"
    frame = rpc.build_dce_rpc_stub(
        opnum=rpc.OPNUM_WRITE,
        body=rpc.build_iocd_write_block(record_data_length=len(record)),
        record_data=record,
    )
    parsed = rpc.parse_dce_rpc_stub(frame)
    assert parsed["body"] == rpc.build_iocd_write_block(record_data_length=len(record))
    assert frame.endswith(record)
    assert parsed["args_len"] == len(parsed["body"]) + len(record)


def test_the_write_multiple_block_wraps_the_inner_write_blocks():
    """写多帧：外层块（index = 0xe040）+ 若干条 IODWriteReq 块。"""
    inner = rpc.build_iocd_write_block(seq_num=1, index=0x0100, record_data_length=4)
    block = rpc.build_iocd_write_multiple_block(records=[inner])
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0008
    body = parsed["body"]
    assert len(body) == 58
    assert body[28:30] == struct.pack(">H", 0xE040)  # index = MultipleWrite
    assert body[30:34] == struct.pack(">I", len(inner))  # 记录长度 = 内层块的总长
    # 内层块紧跟在外层块之后
    assert block[len(block) - len(inner):] == inner


def test_the_write_multiple_block_needs_at_least_one_record():
    with pytest.raises(ValueError):
        rpc.build_iocd_write_multiple_block(records=[])


# ---------------------------------------------------------------- 控制块


def test_the_control_block_type_follows_the_control_command():
    """块类型由 ControlCommand 的位决定（0x0110~0x0118）。"""
    assert (
        rpc.parse_rpc_block(
            rpc.build_iocd_control_block(control_command=rpc.CONTROL_COMMAND_PRM_END)
        )["block_type"]
        == 0x0110
    )
    assert (
        rpc.parse_rpc_block(
            rpc.build_iocd_control_block(
                control_command=rpc.CONTROL_COMMAND_APPLICATION_READY
            )
        )["block_type"]
        == 0x0112
    )
    assert (
        rpc.parse_rpc_block(
            rpc.build_iocd_control_block(control_command=rpc.CONTROL_COMMAND_RELEASE)
        )["block_type"]
        == 0x0114
    )
    assert (
        rpc.parse_rpc_block(
            rpc.build_iocd_control_block(
                control_command=rpc.CONTROL_COMMAND_READY_FOR_RT_CLASS_3
            )
        )["block_type"]
        == 0x0117
    )
    assert (
        rpc.parse_rpc_block(
            rpc.build_iocd_control_block(control_command=rpc.CONTROL_COMMAND_PRM_BEGIN)
        )["block_type"]
        == 0x0118
    )


def test_the_plug_variants_carry_the_alarm_sequence_number():
    """Plug 变体（0x0111 / 0x0113）才带 AlarmSequenceNumber。"""
    plug = rpc.build_iocd_control_block(
        control_command=rpc.CONTROL_COMMAND_PRM_END, alarm_sequence_number=5
    )
    assert rpc.parse_rpc_block(plug)["block_type"] == 0x0111
    plain = rpc.build_iocd_control_block(
        control_command=rpc.CONTROL_COMMAND_PRM_END
    )
    assert rpc.parse_rpc_block(plain)["block_type"] == 0x0110


def test_the_control_block_carries_the_ar_uuid_the_command_and_the_properties():
    """控制块体：`pad(2) | ARUUID(16) | SessionKey(2) | AlarmSeq(2) |
    ControlCommand(2) | ControlBlockProperties(2)`。"""
    ar_uuid = bytes.fromhex("11111111222233334444555555555555")
    block = rpc.build_iocd_control_block(
        ar_uuid=ar_uuid,
        session_key=0x1234,
        control_command=rpc.CONTROL_COMMAND_APPLICATION_READY,
        control_block_properties=0x0001,
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x0112
    assert parsed["block_length"] == 28  # 版本(2) + 体(26)
    body = parsed["body"]
    assert body[0:2] == b"\x00\x00"  # 保留
    assert body[2:18] == ar_uuid
    assert body[18:20] == struct.pack(">H", 0x1234)  # SessionKey
    assert body[20:22] == struct.pack(">H", 0)  # AlarmSequenceNumber
    assert body[22:24] == struct.pack(">H", 0x0002)  # ControlCommand
    assert body[24:26] == struct.pack(">H", 0x0001)  # ControlBlockProperties


# ---------------------------------------------------------------- 响应方向的块


def test_the_ar_block_response_carries_the_responder_mac_and_port():
    """ARBlockRes（0x8101）：`ARType(2) | ARUUID(16) | SessionKey(2) |
    CMResponderMacAdd(6) | CMResponderUDPRTPort(2)`。"""
    ar_uuid = bytes.fromhex("11111111222233334444555555555555")
    block = rpc.build_ar_block_res(
        ar_uuid=ar_uuid,
        session_key=0x1234,
        cm_responder_mac=bytes.fromhex("001122334455"),
        udprt_port=0x8894,
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x8101
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)  # ARType
    assert body[2:18] == ar_uuid
    assert body[18:20] == struct.pack(">H", 0x1234)
    assert body[20:26] == bytes.fromhex("001122334455")
    assert body[26:28] == struct.pack(">H", 0x8894)


def test_the_iocr_block_response_carries_the_type_the_reference_and_the_frame_id():
    """IOCRBlockRes（0x8102）：`IOCRType(2) | IOCRReference(2) | FrameID(2)`。"""
    block = rpc.build_iocr_block_res(
        iocr_type=1, iocr_reference=3, frame_id=0x8001
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x8102
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)
    assert body[2:4] == struct.pack(">H", 3)
    assert body[4:6] == struct.pack(">H", 0x8001)


def test_the_alarm_cr_block_response_carries_the_reference():
    """AlarmCRBlockRes（0x8103）：`AlarmCRType(2) | LocalAlarmReference(2) |
    MaxAlarmDataLength(2)`。"""
    block = rpc.build_alarm_cr_block_res(
        local_alarm_reference=0x1234, max_alarm_data_length=0x00C8
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x8103
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)
    assert body[2:4] == struct.pack(">H", 0x1234)
    assert body[4:6] == struct.pack(">H", 0x00C8)


def test_the_module_diff_block_lists_apis_modules_and_submodules():
    """ModuleDiffBlock（0x8104）：`API 数(2) | API(4) | 模块数(2) |
    槽(2) | 模块标识(4) | 模块状态(2) | 子模块数(2) | 子槽(2) | 子模块标识(4) |
    子模块状态(2)`。"""
    block = rpc.build_module_diff_block(
        apis=[
            (
                0,
                [
                    (
                        1,
                        0x00000001,
                        0x0001,
                        [(1, 0x00000002, 0x0002)],
                    )
                ],
            )
        ]
    )
    parsed = rpc.parse_rpc_block(block)
    assert parsed["block_type"] == 0x8104
    body = parsed["body"]
    assert body[0:2] == struct.pack(">H", 1)  # API 数
    assert body[2:6] == struct.pack(">I", 0)  # API
    assert body[6:8] == struct.pack(">H", 1)  # 模块数
    assert body[8:10] == struct.pack(">H", 1)  # 槽号
    assert body[10:14] == struct.pack(">I", 0x00000001)  # 模块标识号
    assert body[14:16] == struct.pack(">H", 0x0001)  # 模块状态
    assert body[16:18] == struct.pack(">H", 1)  # 子模块数
    assert body[18:20] == struct.pack(">H", 1)  # 子槽号
    assert body[20:24] == struct.pack(">I", 0x00000002)  # 子模块标识号
    assert body[24:26] == struct.pack(">H", 0x0002)  # 子模块状态


# ---------------------------------------------------------------- F 参数


def test_the_f_parameter_record_carries_the_two_flag_bytes_and_the_crcs():
    """F 参数记录：`F_Prm_Flag1(1) | F_Prm_Flag2(1) | 源地址(2) | 目的地址(2) |
    F_WD_Time(2) | [F_WD_Time_2(2)] | [F_iPar_CRC(4)] | F_Par_CRC(2)`。"""
    record = rpc.build_f_parameter_record(
        block_id=1, source_address=0x1234, dest_address=0x5678, wd_time=100,
        ipar_crc=0xDEADBEEF, par_crc=0xABCD,
    )
    assert len(record) == 14  # 无 F_WD_Time_2，有 F_iPar_CRC
    assert record[0] & 0xC0 == 0  # F_Prm_Flag1 的高两位是保留
    assert record[1] & 0x38 == 0x08  # F_Block_ID = 1
    assert record[2:4] == struct.pack(">H", 0x1234)
    assert record[4:6] == struct.pack(">H", 0x5678)
    assert record[6:8] == struct.pack(">H", 100)
    assert record[8:12] == struct.pack(">I", 0xDEADBEEF)
    assert record[12:14] == struct.pack(">H", 0xABCD)


def test_the_f_parameter_record_grows_with_the_block_id():
    """块 ID 决定有没有 F_WD_Time_2 / F_iPar_CRC（Scapy 的条件字段语义）。"""
    assert len(rpc.build_f_parameter_record(block_id=0)) == 10
    assert len(rpc.build_f_parameter_record(block_id=1)) == 14
    assert len(rpc.build_f_parameter_record(block_id=2)) == 12
    assert len(rpc.build_f_parameter_record(block_id=3)) == 16


def test_the_parameter_server_interface_uuid_is_the_rfc4122_wire_bytes():
    """参数服务器接口 UUID —— `ps_read_fparameter` 打给参数服务器时用。"""
    assert rpc.UUID_IO_PARAMETER_SERVER_INTERFACE == bytes.fromhex(
        "dea000046c9711d1827100a02442df7d"
    )
    assert len(rpc.UUID_IO_PARAMETER_SERVER_INTERFACE) == 16
