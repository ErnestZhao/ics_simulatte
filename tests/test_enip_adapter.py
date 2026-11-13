"""ENIP 适配器：请求帧的黄金字节、变体语义与注册表登记。"""

from scapy.contrib.enipTCP import ENIPTCP

from icsgen.codec.encoder import encode
from icsgen.codec.fields import FIELD_SIZES, Field
from icsgen.protocols.base import BuildContext
from icsgen.protocols.enip.adapter import ENIP_STATUS_INVALID_COMMAND, load_enip_adapter
from icsgen.protocols.enip import cip, framing
from icsgen.protocols.enip.layouts import get_layout
from icsgen.protocols.registry import available_protocols, get_adapter, get_protocol
from icsgen.spec.model import Operation, Variant


def _layout_field_offsets(layout_name: str) -> dict[str, tuple[int, Field]]:
    """按布局推导出请求数据块里各字段的（字节偏移, 字段声明）。

    做法是把布局的请求字段**逐个前缀**交给编码器：前缀的编码长度就是下一个
    字段的起始偏移。偏移因此来自布局声明本身（字段顺序 + 字段宽度），不是
    写死的字节数 —— 布局改了（例如 Task 9 修复轮 R1 按 Wireshark 4.6.4 加的
    priority/tick 前缀），偏移跟着改，断言仍然咬在同一个字段上。

    取值用布局声明的缺省值（本仓 ENIP 请求布局的字段都带缺省值），长度字段
    由 ``count_of`` 关系与被引用字段的缺省值解出。

    ⚠️ **代价**：偏移因此依赖被引用字段的**缺省值长度**，而不是帧里的**实际
    长度**（复评的 MINOR-1）。本仓 ``cip_unconnected_send`` 的全部变体里
    ``message`` 恒为 8 字节，与缺省值一致 —— 用例里有一条断言把这「一致」钉死，
    一旦不再一致就会**明确报错**，而不是让偏移断言拿错偏移去比（误报/漏报）。
    """
    layout = get_layout(layout_name)
    fields = layout.layout.request
    values = {field.name: field.default for field in fields if field.default is not None}
    return {
        field.name: (len(encode(fields[:index], values)), field)
        for index, field in enumerate(fields)
    }


def _read_field(data: bytes, offset: int, field: Field) -> int:
    """按字段声明的宽度与端序，从数据块里取出一个整数值。"""
    width = FIELD_SIZES[field.type]
    return int.from_bytes(data[offset : offset + width], field.endian)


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

    锚点与偏移全部**按布局推导**，不写死字节位置：

    - CIP 消息的起点由封装头长度与 SendRRData 数据块的结构给出
      （``framing.parse_send_data`` 按结构切分，不靠人肉数偏移）；
    - 路径长度（字）取自 CIP 消息自己的路径长度字段；
    - 请求数据块里各字段的偏移由布局的字段顺序与宽度推出
      （``_layout_field_offsets``）。

    Task 9 修复轮 R1 按 Wireshark 4.6.4 给这个布局加了 priority/tick 前缀，
    ``message_request_size`` 因此从数据块的第 0 字节挪到第 2 字节 ——
    写死 ``body[8:10]`` 的旧断言会错位到 priority/tick 两个字节上
    （读出 0x050A = 1290）。按布局推导则不会错位。
    """
    frame = _build("enip.unconnected_send")
    header = framing.parse_frame(frame.payload)
    send = framing.parse_send_data(header["payload"])
    items = [
        item for item in send["items"] if item["type_id"] == framing.ITEM_UNCONNECTED_DATA
    ]
    assert len(items) == 1, "SendRRData 数据块里恰有一个未连接数据项"
    try:
        parsed = cip.parse_request(items[0]["data"])
    except ValueError as exc:
        # 解析器抛的是 ValueError —— 那**不是**断言失败。红点形态必须唯一，
        # 否则将来只看这条用例的失败形态会误判（复评的变异体 H8）。
        raise AssertionError(f"内嵌 CIP 请求解析失败：{exc}") from exc
    assert parsed["service"] == 0x52      # Unconnected_Send
    assert parsed["path_size"] == 3       # 路径 3 个字（类 6 | 实例 1）

    data = parsed["data"]
    fields = _layout_field_offsets("cip_unconnected_send")
    size_offset, size_field = fields["message_request_size"]
    message_offset, _ = fields["message"]
    message_length = _read_field(data, size_offset, size_field)
    assert message_length == 8
    assert data[message_offset : message_offset + message_length] == bytes.fromhex(
        "0e03200125002c01"
    )
    # 推导偏移用的是布局**缺省值**的长度 —— 帧里的实际长度与之不同时，
    # 推导出的 route_path_size 偏移就失配了（复评的 MINOR-1）。把它钉死：
    # 不一致时**明确报错**，而不是让下面那条断言拿错偏移去比。
    assert message_length == len(fields["message"][1].default), (
        "帧里的 message 长度与布局缺省值不同 —— 推导偏移已失配，"
        "_layout_field_offsets 必须改成按帧里的实际长度推导"
    )
    # 长度字段声明的字节数必须正好走到下一个布局字段（路由路径大小）为止
    assert message_offset + message_length == fields["route_path_size"][0]
    # 无路由路径 + 保留字节
    route_offset, route_field = fields["route_path_size"]
    reserved_offset, reserved_field = fields["reserved"]
    assert _read_field(data, route_offset, route_field) == 0
    assert _read_field(data, reserved_offset, reserved_field) == 0


def test_unconnected_send_frame_golden_bytes():
    """非连接发送请求帧的黄金字节 —— 整帧 58 字节逐字节钉死。

    字节结构（Task 9 修复轮 R1 按 Wireshark 4.6.4 的
    ``dissect_cip_cm_unconnected_send_req`` 校正过）：

    ====== ========= ==========================================
    偏移   长度    内容
    ====== ========= ==========================================
    0      2       命令 0x006F（SendRRData）
    2      2       数据块长度 0x0022（34 字节）
    4      4       会话句柄 0x00000001
    8      4       封装状态 0
    12     8       发送上下文
    20     4       选项 0
    24     4       接口句柄 0
    28     2       超时 0xFFFF
    30     2       项数 1
    32     2       项类型 0x00B2（未连接数据）
    34     2       项长 0x0016（22 字节）
    36     1       CIP 服务码 0x52（Unconnected_Send）
    37     1       路径长度 3（字）
    38     6       路径：类 6（20 06）| 实例 1（25 00 01 00）
    44     1       priority / tick time = 10
    45     1       timeout ticks = 5
    46     2       message request size = 8
    48     8       内嵌 CIP 消息 0e 03 20 01 25 00 2c 01
    56     1       路由路径大小 0
    57     1       保留字节 0
    ====== ========= ==========================================
    """
    frame = _build("enip.unconnected_send")
    assert frame.payload == bytes.fromhex(
        "6f002200"          # 命令 + 数据块长度
        "01000000"          # 会话句柄
        "00000000"          # 封装状态
        "0000000000000000"  # 发送上下文
        "00000000"          # 选项
        "00000000"          # 接口句柄
        "ffff"              # 超时
        "0100"              # 项数
        "b200"              # 项类型 0x00B2
        "1600"              # 项长 22
        "5203200625000100"  # CIP 服务码 + 路径长度 + 路径
        "0a050800"          # priority/tick + timeout ticks + 消息长度
        "0e03200125002c01"  # 内嵌 CIP 消息
        "0000"              # 路由路径大小 + 保留字节
    )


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
    assert [info.name for info in available_protocols()] == ["enip", "modbus", "pnio", "s7"]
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


def test_send_rr_data_layout_declares_the_same_cip_service():
    """布局声明的 CIP 服务码也必须是 0x0E。

    适配器取的是 **catalog 参数**的缺省值（14 = 0x0E），布局里的
    ``cip_service`` 只是「catalog 没声明该项时的兜底」—— 两者今天都是
    0x0E，但只钉住 catalog 那一侧的话，把布局里的值改掉不会有任何用例
    变红（复评变异体 R3b 存活）。这里把布局那一侧也钉死。
    """
    assert get_layout("enip_send_rr_data").cip_service == 0x0E
