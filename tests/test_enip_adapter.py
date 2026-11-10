"""ENIP 适配器：请求帧的黄金字节、变体语义与注册表登记。"""

from scapy.contrib.enipTCP import ENIPTCP

from icsgen.protocols.base import BuildContext
from icsgen.protocols.enip.adapter import ENIP_STATUS_INVALID_COMMAND, load_enip_adapter
from icsgen.protocols.enip import framing
from icsgen.protocols.registry import available_protocols, get_adapter, get_protocol
from icsgen.spec.model import Operation, Variant


def _adapter():
    """造一个适配器实例。

    catalog 与协议对象都不持有可变状态，每个用例各造一个即可 —— 用普通
    函数而不是 pytest fixture，免得测试体里拿到的是 fixture 函数本身
    而不是适配器实例。
    """
    return load_enip_adapter()


def _build(op_name, **kwargs):
    return _adapter().build(Operation(op=op_name, **kwargs), BuildContext())


def test_get_attribute_single_request_golden_bytes():
    """请求帧 = 24 字节封装头 + SendRRData 数据块 + CIP 消息。

    CIP 消息是「服务码 0x0E | 路径 5 字 | 类 2 | 实例 1 | 属性 7」——
    路径共 10 字节，故路径长度是 5。
    """
    frame = _build("enip.get_attribute_single")
    assert frame.payload == bytes.fromhex(
        "6f0018000100000000000000000000000000000000000000"
        "00000000ffff0100b2000c00"
        "0e0520022500010031000700"
    )


def test_cip_body_starts_at_frame_offset_thirty_six():
    """CIP 消息在整帧的偏移 36 —— 变异白名单的 cip 锚点依赖这个位置。"""
    frame = _build("enip.get_attribute_single")
    assert frame.payload[36] == 0x0E


def test_adapter_frame_is_parsed_by_scapy():
    """自研字节必须能被 Scapy 的 ENIPTCP 解析（规格 §4.2 / §10 指标 7）。"""
    frame = _build("enip.get_attribute_single")
    parsed = ENIPTCP(frame.payload)
    assert parsed.commandId == framing.COMMAND_SEND_RR_DATA
    assert parsed.length == len(frame.payload) - framing.HEADER_LEN
    assert parsed.status == 0


def test_register_session_carries_the_four_byte_data_block():
    """数据块是协议版本 + 选项标志（各 2 字节）—— 不是规格 §4.3 写的 6 字节。

    协议版本是 **1**（Scapy 的 ``ENIPRegisterSession.protocolVersion`` 缺省
    就是 1，Task 7 的 ``build_register_session_payload()`` 也取 1）——
    布局里写成 2 会与那两处对不上（计划缺陷 #24）。
    """
    frame = _build("enip.register_session")
    assert frame.payload[:2] == b"\x65\x00"
    assert frame.payload[24:] == b"\x01\x00\x00\x00"


def test_list_services_uses_its_own_command():
    frame = _build("enip.list_services")
    assert frame.payload[:2] == b"\x04\x00"


def test_boundary_variant_tops_the_instance_id():
    """边界变体把实例号顶到 16 位上界 0xFFFF（裁定 R12）。"""
    normal = _build("enip.get_attribute_single")
    boundary = _build("enip.get_attribute_single", variant=Variant.BOUNDARY)
    assert normal.payload[42:44] == b"\x01\x00"
    assert boundary.payload[42:44] == b"\xff\xff"
    assert normal.payload != boundary.payload


def test_exception_variant_produces_a_cip_error_reply():
    """异常变体的响应是 CIP 错误响应：通用状态 0x04（路径段错误）。"""
    adapter = load_enip_adapter()
    op = Operation(op="enip.get_attribute_single", variant=Variant.EXCEPTION)
    response = adapter.build_response(op, BuildContext())
    assert response is not None
    # CIP 消息在整帧的偏移 36
    assert response.payload[36:] == bytes.fromhex("8e000400")


def test_normal_variant_response_carries_the_attribute_value():
    adapter = load_enip_adapter()
    op = Operation(op="enip.get_attribute_single")
    response = adapter.build_response(op, BuildContext())
    assert response.payload[36:] == bytes.fromhex("8e0000000100")


def test_unconnected_send_carries_a_nested_cip_message():
    """非连接发送的数据块里嵌一段 CIP 消息，长度字段与实际长度一致。

    CIP 消息头是「服务码 1 | 路径长度 1 | 路径 2×路径长度」—— 连接管理器
    的路径是 3 个字（类 6 | 实例 1），所以数据从消息的第 8 字节开始。
    """
    frame = _build("enip.unconnected_send")
    body = frame.payload[36:]
    assert body[0] == 0x52          # Unconnected_Send
    assert body[1] == 0x03          # 路径长度 3 个字
    message_length = int.from_bytes(body[8:10], "little")
    assert message_length == 8
    assert body[12:12 + message_length] == bytes.fromhex("0e03200125002c01")


def test_every_operation_builds_in_every_declared_variant():
    """每个操作类型的每个变体都能构建出请求帧（规格 §10 指标 13）。"""
    adapter = load_enip_adapter()
    ctx = BuildContext()
    for name, entry in adapter.catalog.operations.items():
        for variant in entry.variants:
            frame = adapter.build(Operation(op=name, variant=Variant(variant)), ctx)
            assert frame.payload, f"{name}/{variant}"


def test_metadata_names_the_command_and_the_service():
    """元数据同时给出封装命令与 CIP 服务码（规格 §6.3）。"""
    frame = _build("enip.get_attribute_single")
    assert frame.metadata["enip_command"] == framing.COMMAND_SEND_RR_DATA
    assert frame.metadata["cip_service"] == 0x0E


def test_inspect_reports_the_service_and_the_path():
    adapter = _adapter()
    frame = _build("enip.get_attribute_single")
    view = adapter.inspect("enip.get_attribute_single", frame.payload, BuildContext(), "request")
    names = {field.name for field in view.fields}
    assert "命令" in names
    assert "CIP 服务码" in names
    assert "路径" in names
    assert "Get_Attribute_Single" in view.summary


def test_inspect_reports_the_general_status_of_an_error_reply():
    adapter = load_enip_adapter()
    op = Operation(op="enip.get_attribute_single", variant=Variant.EXCEPTION)
    response = adapter.build_response(op, BuildContext())
    view = adapter.inspect("enip.get_attribute_single", response.payload, BuildContext(), "response")
    assert view.is_exception is True
    assert view.exception_code == 0x04


def test_inspect_slices_the_frame_by_the_declared_length():
    """两帧粘在一起时，按 length 字段切帧 —— 不能把下一帧当成本帧的数据块。

    Task 7 的 NIT-3 裁定把切帧的责任交给本层：``parse_frame`` 给的 payload
    是头之后的**全部**字节。
    """
    adapter = _adapter()
    frame = _build("enip.get_attribute_single")
    glued = frame.payload + frame.payload
    view = adapter.inspect("enip.get_attribute_single", glued, BuildContext(), "request")
    assert "Get_Attribute_Single" in view.summary
    assert "解析失败" not in view.summary


def test_inspect_rejects_a_truncated_data_block():
    """对端声明的长度大于实际剩余时，报「数据块被截断」而不是继续解析。

    长度字段撒谎若被静默接受，切出来的数据块会带着下一帧的字节。
    """
    adapter = _adapter()
    frame = _build("enip.get_attribute_single")
    truncated = frame.payload[:-4]
    view = adapter.inspect("enip.get_attribute_single", truncated, BuildContext(), "request")
    assert "解析失败" in view.summary
    assert "截断" in view.summary


def test_registry_lists_the_enip_protocol():
    assert [info.name for info in available_protocols()] == ["enip", "modbus"]
    info = get_protocol("enip")
    assert info.coverage_threshold == 110
    assert info.transports == ("tcp",)


def test_registry_adapter_is_usable():
    adapter = get_adapter("enip")
    assert adapter.name == "enip"
    assert len(adapter.operations) == 48


def test_encapsulation_error_status_is_the_standard_invalid_command_code():
    """封装层异常状态码必须是 0x0001 = INVALID_CMD（Wireshark packet-enip.c:70）。

    全仓库对该常量的既有断言都是**与常量自比**（``== ENIP_STATUS_INVALID_COMMAND``）
    —— 常量一改，断言跟着一起改，测试仍然全绿（复评变异体 R1 存活）。
    这里钉的是**字面量**。
    """
    assert ENIP_STATUS_INVALID_COMMAND == 0x0001


def test_encapsulation_exception_response_carries_the_literal_status_bytes():
    """封装层异常响应的封装状态字段字节必须是 01 00 00 00（小端 0x0001）。

    状态在封装头的第 8..12 字节（小端）—— CIP 的通用状态在另一处，两者别混。
    """
    adapter = load_enip_adapter()
    op = Operation(op="enip.list_services", variant=Variant.EXCEPTION)
    response = adapter.build_response(op, BuildContext())
    assert response is not None
    assert response.payload[8:12] == b"\x01\x00\x00\x00"


def test_send_rr_data_carries_the_catalog_cip_service():
    """封装层命令 send_rr_data 承载的 CIP 服务码取自 catalog 的 cip_service 参数。

    偏移 36 的来历：封装头 24 字节（``framing.HEADER_LEN``）+ SendRRData 数据块
    的接口句柄 4 + 超时 2 + 项数 2 + CPF 项类型 2 + CPF 项长 2 = 36，
    其后才是 CIP 消息的第 1 字节（服务码）。

    这个操作是「封装层命令 + 承载 CIP」—— 其余 41 个 CIP 操作的服务码都被
    catalog / 黄金字节间接覆盖，唯独它既没有字面量断言、也没有跟 catalog 缺省值
    挂钩的断言，是个盲区（复评变异体 R2 / R3 存活）。
    """
    frame = _build("enip.send_rr_data")
    assert frame.payload[36] == 0x0E
    assert frame.metadata["cip_service"] == 0x0E
