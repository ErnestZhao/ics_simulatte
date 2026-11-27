"""EtherNet/IP & CIP 单元测试合集。"""

from __future__ import annotations

from scapy.contrib.enipTCP import ENIPTCP, ENIPListIdentityItem
from icsgen.codec.encoder import encode
from icsgen.codec.fields import FIELD_SIZES, Field
from icsgen.protocols.base import BuildContext
from icsgen.protocols.enip.adapter import ENIP_STATUS_INVALID_COMMAND, load_enip_adapter
from icsgen.protocols.enip import cip, framing, epath
from icsgen.protocols.enip.layouts import get_layout, LAYOUTS
from icsgen.protocols.registry import available_protocols, get_adapter, get_protocol, get_catalog, get_whitelist
from icsgen.spec.model import Operation, Variant
import inspect
import re
import socket
import struct
import sys
import pytest
import yaml
from jsonschema import Draft202012Validator
from icsgen.spec.catalog import load_catalog
from pathlib import Path
from icsgen.codec.decoder import decode
from icsgen.protocols.enip.inspect import inspect_frame
from icsgen.codec.mutation import FieldLocation, MutationWhitelist, load_whitelist
from icsgen.mutate.engine import mutate, mutate_frames
from icsgen.spec.loader import ScenarioError, load_scenario
from icsgen.live import endpoint as live_endpoint
from icsgen.live.endpoints import enip as enip_endpoint
from icsgen.live.topology import Topology
from icsgen.protocols.enip import server as enip_server
from icsgen.transport.spec import TransportSpec


# ================= 源：tests/test_enip_adapter.py =================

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
    # 注册表的完整清单由 tests/test_registry.py 把守，这里只断言 enip 自己在册
    assert "enip" in [info.name for info in available_protocols()]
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


# ================= 源：tests/test_enip_catalog.py =================

CATALOG = (
    Path(__file__).resolve().parents[1]
    / "icsgen"
    / "protocols"
    / "enip"
    / "catalog.yaml"
)

#: 合成码的服务名与操作名不对应的少数几处 —— 服务名带族前缀（CM_），
#: 操作名用的是规格 §6.1 的清单名。
SYNTHETIC_SERVICE_NAMES = {
    "CM_Forward_Close_Synthetic": "forward_close",
}

#: 规格 §6.1 的 48 个操作名
EXPECTED_OPERATIONS = {
    "enip.list_services",
    "enip.list_identity",
    "enip.list_interfaces",
    "enip.register_session",
    "enip.unregister_session",
    "enip.send_rr_data",
    "enip.get_attributes_all",
    "enip.set_attributes_all",
    "enip.get_attribute_single",
    "enip.set_attribute_single",
    "enip.reset",
    "enip.start",
    "enip.stop",
    "enip.create",
    "enip.delete",
    "enip.multiple_service_request",
    "enip.apply_attributes",
    "enip.get_attribute_single_set",
    "enip.set_attribute_single_set",
    "enip.get_attribute_single_all",
    "enip.set_attribute_single_all",
    "enip.enter_set_attribute_mode",
    "enip.exit_set_attribute_mode",
    "enip.start_application",
    "enip.start_session",
    "enip.start_session_all",
    "enip.get_instance_attribute_list",
    "enip.set_instance_attribute_list",
    "enip.get_instance_attribute_list_all",
    "enip.read_tag",
    "enip.write_tag",
    "enip.read_modify_write_tag",
    "enip.write_tag_structured",
    "enip.forward_open",
    "enip.forward_close",
    "enip.unconnected_send",
    "enip.unconnected_send_rru",
    "enip.set_config_parameter",
    "enip.get_config_parameter",
    "enip.cim_list_identity",
    "enip.cim_list_services",
    "enip.cim_list_interfaces",
    "enip.cim_register_session",
    "enip.cim_unregister_session",
    "enip.cim_list_identity_all",
    "enip.cim_list_interfaces_all",
    "enip.close_forward_open",
    "enip.unconnected_send_common",
}

@pytest.fixture(scope="module")
def catalog():
    return load_catalog(CATALOG)

def test_catalog_declares_the_forty_eight_operations(catalog):
    """规格 §6.1 的清单是权威的 —— 48 个（裁定 R1）。"""
    assert set(catalog.operations) == EXPECTED_OPERATIONS
    assert catalog.count() == 48

def test_coverage_count_reaches_the_p2_threshold(catalog):
    """16 个带参数的操作 3 变体 + 32 个无参数的 2 变体 = 112（裁定 R2）。"""
    assert catalog.coverage_count() == 112
    assert catalog.coverage_count() >= 110

def test_variant_assignment_matches_the_parameter_count(catalog):
    """带参数的操作类型有 boundary 变体，无参数的没有。"""
    with_boundary = [
        name
        for name, entry in catalog.operations.items()
        if "boundary" in entry.variants
    ]
    assert len(with_boundary) == 16
    for name, entry in catalog.operations.items():
        expected = ["normal", "boundary", "exception"] if entry.params else ["normal", "exception"]
        assert entry.variants == expected, name

def test_cip_service_codes_are_unique(catalog):
    """1 字节空间的 CIP 服务码不能互相撞车。"""
    codes = [
        entry.func_code
        for entry in catalog.operations.values()
        if entry.code_width == 1
    ]
    assert len(codes) == 42
    assert len(set(codes)) == 42

def test_encapsulation_commands_use_two_byte_codes(catalog):
    """6 个封装层操作的命令码是 2 字节。"""
    two_byte = [
        entry for entry in catalog.operations.values() if entry.code_width == 2
    ]
    assert {entry.func_code for entry in two_byte} == {0x0004, 0x0063, 0x0064, 0x0065, 0x0066, 0x006F}

def test_every_operation_references_an_existing_layout(catalog):
    for name, entry in catalog.operations.items():
        assert entry.layout in LAYOUTS, name
        assert get_layout(entry.layout) is LAYOUTS[entry.layout]

def test_params_declare_an_upper_bound(catalog):
    """边界变体靠 catalog 的 maximum 定上界 —— 每个参数都要有。"""
    for name, entry in catalog.operations.items():
        for param, schema in entry.params.items():
            assert "maximum" in schema, f"{name}.{param}"

def test_instance_id_upper_bound_fits_the_sixteen_bit_segment(catalog):
    """16 位实例段装不下 0xFFFFFFFF —— 上界必须是 0xFFFF（裁定 R12）。"""
    for name, entry in catalog.operations.items():
        schema = entry.params.get("instance_id")
        if schema is not None:
            assert schema["maximum"] == 0xFFFF, name

def test_cip_service_codes_match_the_service_table(catalog):
    """catalog 的 CIP 服务码集合必须等于 cip.SERVICE_ALL 的键集合。

    6 个封装层命令是 ENIP 命令（2 字节），不在这条集合里，另算。
    光断言「服务码唯一」不够 —— 改错一个码（0x4C → 0x4B）照样唯一。
    """
    codes = {
        entry.func_code
        for entry in catalog.operations.values()
        if entry.code_width == 1
    }
    assert codes == set(cip.SERVICE_ALL)
    assert len(codes) == 42

def test_cip_operation_names_follow_their_service_names(catalog):
    """CIP 操作名的后半段必须是 CIP 服务表里的服务名。

    服务码改了而操作名没改（或反过来），目录与协议层就对不上了。
    """
    for name, entry in catalog.operations.items():
        if entry.code_width != 1:
            continue
        service = cip.service_name(entry.func_code)
        suffix = name.removeprefix("enip.")
        if service in SYNTHETIC_SERVICE_NAMES:
            assert suffix == SYNTHETIC_SERVICE_NAMES[service], name
            continue
        assert suffix.replace("_", "") == service.lower().replace("_", ""), name

def test_param_defaults_satisfy_their_schema():
    """每个参数的缺省值都要满足自己声明的 schema。

    **直接读 YAML**、不走 load_catalog：加载期的守卫会把越界的缺省值变成
    一次**加载失败**（fixture error），那不是断言失败。这条测试要给出的是
    断言失败 —— 值域与类型两条都要当场咬住。
    """
    raw = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    for entry in raw["operations"]:
        for param, schema in entry["params"].items():
            where = f"{entry['name']}.{param}"
            assert "default" in schema, where
            value = schema["default"]
            # 先过类型：类型不对时后面的值域比较会拿字符串跟整数比，
            # 报出来的是 TypeError 而不是「缺省值不合法」。
            errors = list(Draft202012Validator(schema).iter_errors(value))
            assert not errors, f"{where}: {errors[0].message if errors else ''}"
            minimum = schema.get("minimum")
            maximum = schema.get("maximum")
            if minimum is not None:
                assert value >= minimum, where
            if maximum is not None:
                assert value <= maximum, where

#: 一条只含单个越界参数的最小 catalog —— 用来在**用例体内**对着守卫本身
#: 越界一次。它不碰仓库里的真实 catalog，因此守卫被摘掉时红的是这条断言，
#: 而不是别的测试模块的 collection error。
def _catalog_with_a_broken_default(broken_default, **overrides):
    param = {
        "type": "integer",
        "minimum": 0,
        "maximum": 5,
        "default": 10,
    }
    param.update(overrides)
    param["default"] = broken_default
    return {
        "protocol": "enip",
        "transports": ["tcp"],
        "operations": [
            {
                "name": "enip.probe",
                "summary": "探针操作",
                "layout": "cip_cm_no_data",
                "func_code": 1,
                "code_width": 1,
                "variants": ["normal"],
                "params": {"priority_tick": param},
            }
        ],
    }

def _error_detail(message):
    """报错消息里 **jsonschema 说的那一句**（全角冒号之后的 detail 部分）。

    只看整条消息的话，数值断言可能被**路径**里的数字偶然满足
    （``tmp_path`` 落在 ``/tmp/pytest-of-root/pytest-20/…``）—— 那是路径，
    不是**越界的那个值**。
    """
    return message.rsplit("：", 1)[-1]

def test_load_catalog_rejects_a_default_above_its_own_maximum(tmp_path):
    """守卫的**断言失败形态**：缺省值越过自己声明的上界必须被拒收。

    加载期的守卫（``icsgen/spec/catalog.py`` 的 ``_check_default``）确实会
    拒收越界的缺省值，但那条路径是从 ``load_catalog`` 抛出的 ValueError ——
    在真实 catalog 上它发生于**模块导入期**，炸掉一批测试模块（collection
    error），断言一次都没跑过。

    这条用例走**另一条路径**：在用例体内写一个临时 catalog，直接对着守卫
    越界一次，用 ``pytest.raises`` 把 ValueError 接住。于是守卫被摘掉
    （或上界比较被改坏）时，红的是**这条断言**（``DID NOT RAISE``），
    而不是别的模块的 collection error —— 这正是本项目「只有断言失败
    才算红」的判据要的形态。
    """
    path = tmp_path / "broken_catalog.yaml"
    path.write_text(
        yaml.safe_dump(
            _catalog_with_a_broken_default(10), allow_unicode=True, sort_keys=False
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as excinfo:
        load_catalog(path)
    message = str(excinfo.value)
    assert "priority_tick" in message, message
    detail = _error_detail(message)
    assert "maximum" in detail, detail
    assert "10" in detail and "5" in detail, detail

def test_load_catalog_rejects_a_default_below_its_own_minimum(tmp_path):
    """缺省值越过自己声明的**下界**同样必须被拒收。

    与「上界」那条成对 —— 守卫是把整个 schema 交给 jsonschema 校验的，
    上下界都在其中。只钉上界的话，把下界检查摘掉的变异体会存活：
    越界下界的缺省值会一路走进帧里，在最下游变成一个说不清来源的字节。
    """
    path = tmp_path / "broken_catalog.yaml"
    path.write_text(
        yaml.safe_dump(
            _catalog_with_a_broken_default(-1), allow_unicode=True, sort_keys=False
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as excinfo:
        load_catalog(path)
    message = str(excinfo.value)
    assert "priority_tick" in message, message
    detail = _error_detail(message)
    assert "minimum" in detail, detail
    assert "-1" in detail and "0" in detail, detail

def test_load_catalog_rejects_a_default_of_the_wrong_type(tmp_path):
    """缺省值类型不对同样必须被拒收（整数写成字符串是最常见的手写错）。

    与上一条同源：守卫的红点形态必须是**断言失败**，不是 collection error。
    """
    path = tmp_path / "broken_catalog.yaml"
    path.write_text(
        yaml.safe_dump(
            _catalog_with_a_broken_default("10", maximum=100),
            allow_unicode=True,
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as excinfo:
        load_catalog(path)
    message = str(excinfo.value)
    assert "priority_tick" in message, message
    assert "not of type" in _error_detail(message), message

def test_write_tag_structured_keeps_the_repo_rmw_data_block(catalog):
    """0x4F 的**服务名**是 ODVA 的 Write_Tag_Structured，**数据块**沿用本仓 RMW 结构。

    这是**已知且刻意**的口径差（见 ``icsgen/protocols/enip/cip.py`` 的
    SERVICE_TAG 口径注释）：名字取 ODVA 有出处的那个，数据块沿用本仓
    ``cip_tag_rmw`` 的 5 字段 —— 本仓没有 ODVA 那个结构的协议依据，
    另造一个就是编造。这条断言把「沿用哪个布局、哪 5 个字段」钉死，
    免得日后有人悄悄换掉布局而没人发现。
    """
    entry = catalog.get("enip.write_tag_structured")
    assert entry.layout == "cip_tag_rmw"
    request = get_layout("cip_tag_rmw").layout.request
    assert [field.name for field in request] == [
        "tag_type",
        "tag_id",
        "mask",
        "or_mask",
        "and_mask",
    ]

def _cip_comment_sentences():
    """``cip.py`` 里所有注释的**句子**列表（连续注释行拼成段，再断句）。

    口径登记在注释里，所以断言只能对着注释的**文本**做。这条辅助函数把注释
    切成句子，让断言能要求「**同一句**里既点名 0x4F 又点名 cip_tag_rmw」——
    注释怎么换行都不影响判定。
    """
    sentences = []
    paragraph: list[str] = []

    def flush() -> None:
        if not paragraph:
            return
        for part in re.split(r"[。；]", " ".join(paragraph)):
            part = part.strip()
            if part:
                sentences.append(part)
        paragraph.clear()

    for line in inspect.getsource(cip).splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            paragraph.append(stripped.lstrip("#").strip())
        else:
            flush()
    flush()
    return sentences

def test_cip_documents_the_0x4f_rmw_caveat():
    """0x4F 的口径差必须**登记在案**，且登记必须**落在 0x4F 身上**。

    仓里没有可断言的机器可读字段承载这条口径（catalog 的 ``summary``
    与布局名都表达不了「非 ODVA 结构」），所以口径以 ``cip.py`` 的注释
    登记；注释被删 = 口径丢失。这条断言把注释的**存在性与要点**守住。

    两处写法各踩过一次坑，都记在这里（复评的变异体 V10 / V13）：

    ① 口径行**必须点名 0x4F**。只按关键词筛（「含 RMW 且含 cip_tag_rmw」）
       会让一句**与 0x4F 无关**的诱饵注释冒充口径 —— 而那时 0x4F 的口径其实
       已经从注释里消失了（V10 存活）。
    ② 要点按**语义关键词集合**判（「ODVA」+ 一个否定词），不钉逐字措辞 ——
       钉死 `非 ODVA 结构` 的话，改成「不是 ODVA 结构」就假红（V13）。
    """
    sentences = _cip_comment_sentences()
    caveat = [s for s in sentences if "0x4F" in s and "cip_tag_rmw" in s]
    assert caveat, (
        "cip.py 必须登记：0x4F 的数据块沿用本仓 RMW 结构（布局 cip_tag_rmw）—— "
        "登记必须写在**同一句**里同时点名 0x4F 与 cip_tag_rmw"
    )
    text = caveat[0]
    assert "ODVA" in text, "cip.py 必须点明：0x4F 的**服务名**取自 ODVA 口径"
    assert any(word in text for word in ("非", "不是", "并非")), (
        "cip.py 必须点明 0x4F 的数据块**不是** ODVA 结构"
        "（本仓没有 ODVA 那个结构的协议依据，名字与数据块结构对不上是已知且刻意的）"
    )


# ================= 源：tests/test_enip_cip.py =================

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

def test_get_attribute_single_request_golden_bytes_enip_cip():
    """请求结构是「服务码 | 路径长度 | 路径」—— 没有保留字节，没有 service_data。"""
    path = epath.build_path([epath.build_class(1), epath.build_instance(300)])
    request = cip.build_request(14, path)
    assert request == bytes.fromhex('0e03200125002c01')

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


# ================= 源：tests/test_enip_epath_contract.py =================

def test_symbol_segment_accepts_a_payload_of_exactly_the_declared_length():
    """符号段：类型字节低 5 位是名字长度，段总长 = 1 + 长度。

    「声明长度**恰好等于**实际」是合法输入 —— 阈值钉在这里，一字节都不多。
    """
    assert epath.parse_path(b"\x63abc") == [
        {"family": "symbolic", "kind": "symbol", "length": 3, "value": b"abc"}
    ]

def test_symbol_segment_rejects_a_payload_one_byte_short():
    """符号段缺 1 字节必须报错 —— 阈值就是 ``1 + size``。

    变异体 M25 把检查从 ``1 + size`` 放宽成 ``size``：本用例会**解析成功**，
    返回「声明 3 字节、载荷只有 2 字节」的自相矛盾结果。
    """
    with pytest.raises(ValueError, match="符号段被截断"):
        epath.parse_path(b"\x63ab")

def test_data_segment_accepts_a_payload_of_exactly_the_declared_length():
    """简单数据段：长度字节按**字**计，段总长 = 2 + 长度字节 × 2。

    「声明长度**恰好等于**实际」是合法输入。
    """
    assert epath.parse_path(b"\x80\x02\xaa\xbb\xcc\xdd") == [
        {"family": "data", "kind": "simple", "length": 4, "value": b"\xaa\xbb\xcc\xdd"}
    ]

def test_data_segment_rejects_a_payload_one_byte_short():
    """数据段缺 1 字节必须报错 —— 阈值就是 ``2 + need``。

    变异体 M37 把检查从 ``2 + need`` 放宽成 ``1 + need``：本用例会**解析成功**，
    返回「length 4、载荷只有 3 字节」的自相矛盾结果。
    """
    with pytest.raises(ValueError, match="数据段被截断"):
        epath.parse_path(b"\x80\x02\xaa\xbb\xcc")

def test_extended_symbol_segment_accepts_a_payload_of_exactly_the_declared_length():
    """扩展符号段：段总长 = 2 + 长度字节（长度字节为偶数时不补齐）。

    「声明长度**恰好等于**实际」是合法输入。
    """
    assert epath.parse_path(b"\x91\x04abcd") == [
        {
            "family": "data",
            "kind": "extended_symbol",
            "length": 4,
            "value": b"abcd",
        }
    ]

def test_extended_symbol_segment_rejects_a_payload_one_byte_short():
    """扩展符号段缺 1 字节必须报错 —— 阈值就是 ``2 + need``。

    变异体 M38 把检查从 ``2 + need`` 放宽成 ``1 + need``：本用例会**解析成功**，
    返回「length 4、载荷只有 3 字节」的自相矛盾结果。
    """
    with pytest.raises(ValueError, match="扩展符号段被截断"):
        epath.parse_path(b"\x91\x04abc")

def test_service_id_segment_accepts_its_maximum_value():
    """服务 id 段的取值是 1 字节，**255 是合法值**。

    变异体 M28 把上界从 255 改成 254：255 是合法值，被误杀之后测试仍然全绿。
    """
    assert epath.build_service_id(0xFF) == bytes.fromhex("38ff")

def test_service_id_segment_rejects_a_value_above_its_maximum():
    """256 越界必须报错 —— 上界是 255，不是 254 也不是 256。"""
    with pytest.raises(ValueError, match="服务 id 越界"):
        epath.build_service_id(0x100)

def test_simple_data_segment_accepts_a_payload_of_its_maximum_length():
    """简单数据段的长度字节是 1 字节（最多 255 字 = 510 字节）—— 510 必须放过。"""
    assert epath.build_data(b"\x00" * 510) == bytes([0x80, 0xFF]) + b"\x00" * 510

def test_simple_data_segment_rejects_a_payload_above_its_maximum_length():
    """512 字节（256 字）越界必须报**可读**的消息。

    没有显式校验时抛的是内建的「bytes must be in range(0, 256)」—— 类型对，
    但既没说哪个段、也没说声明多少、实际多少。
    """
    with pytest.raises(ValueError, match="简单数据段的长度字节最多 255"):
        epath.build_data(b"\x00" * 512)

def test_extended_symbol_segment_accepts_a_name_of_its_maximum_length():
    """扩展符号段的长度字节是 1 字节（名字最长 255）—— 255 必须放过。

    255 是奇数，段尾会补一个对齐字节。
    """
    out = epath.build_extended_symbol(b"\x00" * 255)
    assert out[:2] == bytes([0x91, 0xFF])
    assert out[2:257] == b"\x00" * 255
    assert out[257:] == b"\x00"  # 补齐字节

def test_extended_symbol_segment_rejects_a_name_above_its_maximum_length():
    """256 字节的名字越界必须报**可读**的消息。

    没有显式校验时抛的是内建的「bytes must be in range(0, 256)」。
    """
    with pytest.raises(ValueError, match="扩展符号段的长度字节最多 255"):
        epath.build_extended_symbol(b"\x00" * 256)

def test_parse_path_rejects_a_special_logical_segment_with_a_self_explanatory_message():
    """``0x14`` 在 ODVA 里是 **Electronic Key Segment**，本仓本期不实现。

    Wireshark 4.6.4 对同一串字节走 ``dissect_segment_logical_special``
    （``packet-cip.c:6276-6278``），结构是「类型字节 | key_format |
    vendor_id(2) | device_type(2) | major_rev | minor_rev | …」—— **变长**，
    与普通逻辑段的「类型字节 + 取值」结构无关。

    本仓原来把它当普通逻辑段，**静默错分段**：``b"\\x34\\x10\\x12\\x34"`` 会
    被解析成「8 位特殊逻辑段 + 一个端口段」。现在显式报错。
    """
    with pytest.raises(ValueError, match="Electronic Key Segment"):
        epath.parse_path(b"\x34\x10\x12\x34")

def test_special_logical_segment_is_not_in_the_kind_name_table():
    """``0x14`` 不在 ``KIND_NAMES`` 里 —— 留着它就等于宣告「本仓支持这个段」。

    去掉它之后，即使有人把 ``_parse_logical`` 的显式分支挪走，兜底分支
    「不支持的逻辑段种类」也会拦下 0x14 —— 两道防线。
    """
    assert epath.KIND_SPECIAL not in epath.KIND_NAMES

def test_logical_segment_supports_the_thirty_two_bit_format():
    """32 位逻辑段：类型字节 = 0x20 | 0x00 | 0x02 = 0x22，取值 4 字节小端。

    变异体 M35 把宽度守卫从 ``(8, 16, 32)`` 放宽成 ``(8, 16)``：本用例会
    抛「宽度只能是 8 / 16 / 32」而不是产出正确的字节。
    """
    assert epath._logical(epath.KIND_CLASS, 0x01020304, 32) == bytes.fromhex(
        "220004030201"
    )

def test_logical_segment_rejects_a_value_above_the_thirty_two_bit_range():
    """32 位的上界是 0xFFFFFFFF —— 越界必须报错，不是掩码成别的值。"""
    with pytest.raises(ValueError, match="逻辑段取值越界"):
        epath._logical(epath.KIND_CLASS, 0x1_0000_0000, 32)

def test_logical_segment_accepts_its_thirty_two_bit_maximum_value():
    """32 位的**合法上界**是 0xFFFFFFFF —— 守卫不能误伤合法输入。

    只测「越界侧」的话，把 32 位上界改小 1（0xFFFFFFFF → 0xFFFFFFFE）
    的变异体会存活：合法值被误杀，测试却全绿。

    与 :func:`test_logical_segment_rejects_a_value_above_the_thirty_two_bit_range`
    成对 —— 一条守「越界必须报错」，一条守「上界必须放过」。

    守卫**误杀**合法值时也报「断言失败」（而不是把 ``ValueError`` 漏给
    pytest）—— 误杀与越界是两种不同的缺陷，报告里要能一眼分开。
    """
    try:
        produced = epath._logical(epath.KIND_CLASS, 0xFFFFFFFF, 32)
    except ValueError as exc:
        raise AssertionError(f"32 位的合法上界 0xFFFFFFFF 被守卫误杀：{exc}") from exc
    assert produced == bytes.fromhex("2200ffffffff")


# ================= 源：tests/test_enip_framing.py =================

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


# ================= 源：tests/test_enip_inspect_slice.py =================

def _register_session_frame() -> bytes:
    """一帧 RegisterSession：24 字节封装头 + 4 字节数据块（版本 + 选项）。"""
    adapter = load_enip_adapter()
    return adapter.build(Operation(op="enip.register_session"), BuildContext()).payload

def _data_block_value(view) -> str:
    """取解析结果里的「数据块」字段。"""
    for field in view.fields:
        if field.name == "数据块":
            return field.value
    raise AssertionError(f"解析结果里没有「数据块」字段：{[f.name for f in view.fields]}")

def test_slice_bounds_the_data_block_to_the_declared_length():
    """两帧粘在一起时，数据块只能有本帧声明的那 4 字节。

    头之后的字节是「头之后的全部字节」—— 不按 length 切，下一帧的字节
    会一起算进本帧的数据块。
    """
    adapter = load_enip_adapter()
    frame = _register_session_frame()
    glued = frame + frame
    view = adapter.inspect("enip.register_session", glued, BuildContext(), "request")
    assert "解析失败" not in view.summary
    assert _data_block_value(view) == "01 00 00 00"

def test_slice_reports_a_truncated_data_block():
    """对端声明的长度大于实际剩余时，报「数据块被截断」而不是继续解析。

    断言的是完整措辞「数据块被截断」而不是「截断」二字 —— CPF 层的
    「ItemData 数据被截断」也含「截断」，只查两个字钉不住这一层。
    """
    adapter = load_enip_adapter()
    frame = _register_session_frame()
    truncated = frame[:24]  # 只剩封装头，数据块一个字节都没有
    view = adapter.inspect("enip.register_session", truncated, BuildContext(), "request")
    assert "解析失败" in view.summary
    assert "数据块被截断" in view.summary

def test_encapsulation_exception_response_carries_the_invalid_command_status():
    """封装层操作的异常变体回一个封装状态非 0 的空数据块。

    封装状态在封装头的第 8..12 字节（小端）—— CIP 的通用状态是另一处，
    两者别混。
    """
    adapter = load_enip_adapter()
    op = Operation(op="enip.list_services", variant=Variant.EXCEPTION)
    response = adapter.build_response(op, BuildContext())
    assert response is not None
    assert response.payload[24:] == b""
    assert int.from_bytes(response.payload[8:12], "little") == ENIP_STATUS_INVALID_COMMAND
    assert response.metadata["enip_status"] == ENIP_STATUS_INVALID_COMMAND

    view = adapter.inspect("enip.list_services", response.payload, BuildContext(), "response")
    assert view.is_exception is True
    assert view.exception_code == ENIP_STATUS_INVALID_COMMAND


# ================= 源：tests/test_enip_layouts.py =================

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


# ================= 源：tests/test_enip_malformed_path.py =================

#: 被测布局：承载 CIP 消息的读属性操作
LAYOUT = get_layout("cip_read_attribute")

#: ENIP 封装层的字段名 —— 解析失败时解析结果里**只该有**这些
ENIP_LAYER_FIELDS = frozenset({"命令", "会话句柄", "封装状态", "长度"})

def _frame(cip_body: bytes) -> bytes:
    """把一段 CIP 消息包进一帧 SendRRData。"""
    payload = framing.build_send_data_payload(cip_body)
    return (
        framing.build_header(
            framing.COMMAND_SEND_RR_DATA,
            len(payload),
            session=framing.SESSION_HANDLE,
            context=framing.build_context(0),
        )
        + payload
    )

def _request(path: bytes) -> bytes:
    """一帧带指定路径的 CIP 请求（路径长度按字计，与实际字节一致）。"""
    return _frame(cip.build_request(0x0E, path))

def _summary(path: bytes) -> str:
    return inspect_frame(LAYOUT, _request(path), BuildContext(), "request").summary

def _path_field(path: bytes) -> str:
    """解析结果里的「路径」字段 —— 畸形帧没有这个字段（解析失败时只有摘要）。"""
    view = inspect_frame(LAYOUT, _request(path), BuildContext(), "request")
    for field in view.fields:
        if field.name == "路径":
            return field.value
    raise AssertionError(f"解析结果里没有「路径」字段：{[f.name for f in view.fields]}")

def test_a_truncated_instance_segment_is_reported_as_a_parse_failure():
    """实例段只给了类型字节与补齐字节 —— 必须报「解析失败」，不能显示 instance=0。"""
    assert "解析失败" in _summary(bytes.fromhex("20012500"))

def test_a_truncated_thirty_two_bit_segment_is_reported_as_a_parse_failure():
    """32 位段被截断 —— 必须报「解析失败」，不能显示 class=0。"""
    assert "解析失败" in _summary(bytes.fromhex("2200"))

def test_a_truncated_data_segment_is_reported_as_a_parse_failure():
    """数据段声明 2 字却只剩 0 字节 —— 必须报「解析失败」，不能显示 simple[4]。"""
    assert "解析失败" in _summary(bytes.fromhex("8002"))

def test_a_truncated_symbol_segment_is_reported_as_a_parse_failure():
    """符号段声明 3 字节却只剩 1 字节 —— 必须报「解析失败」，不能显示 symbol[3]。"""
    assert "解析失败" in _summary(bytes.fromhex("6374"))

def test_a_truncated_extended_symbol_segment_is_reported_as_a_parse_failure():
    """扩展符号段声明 3 字节却只剩 0 字节 —— 必须报「解析失败」。"""
    assert "解析失败" in _summary(bytes.fromhex("9103"))

def test_a_normal_path_is_still_parsed():
    """正常路径不受影响 —— 守卫不能把合法帧也拒了。

    只测「畸形侧」的话，把长度检查的比较方向写反的变异体（``<`` 写成 ``>``）
    会存活：合法段被误拒，测试却全绿。
    """
    summary = _summary(bytes.fromhex("200125002c01"))
    assert "解析失败" not in summary
    assert _path_field(bytes.fromhex("200125002c01")) == "class=1 / instance=300"

@pytest.mark.parametrize(
    "path_hex",
    [
        "20012500",  # 实例段截断 —— 复评里编造的是「路径 = instance=0」
        "2200",  # 32 位段截断 —— 复评里编造的是「路径 = class=0」
        "8002",  # 数据段截断 —— 复评里编造的是「路径 = simple[4]」
        "6374",  # 符号段截断 —— 复评里编造的是「路径 = symbol[3]」
        "9103",  # 扩展符号段截断 —— 复评里编造的是「路径 = symbol[3]」
    ],
)
def test_a_malformed_path_yields_no_fabricated_path_field(path_hex: str):
    """畸形帧的解析结果里**不得出现编造的字段** —— 失败即编造。

    上一条（摘要维度）只守住了「解析失败」这几个字，**没守住**解析结果里
    的字段：复评自建的变异体 M40 在 ``inspect.py`` 的 ``except`` 分支里
    **既**报「解析失败」**又**编造一个「路径」字段
    （``FrameField("路径", "class=0 / instance=0")``），结果**存活** ——
    编造的字段与「解析失败」同屏出现。

    本用例守两层：

    1. 字段名里**没有「路径」** —— 直接对上 M40 编造的那个字段；
    2. 字段名**恰好是 ENIP 封装层的四个**（命令 / 会话句柄 / 封装状态 / 长度）
       —— 将来有人在 ``except`` 分支里编造**别名字段**（比如
       「CIP 服务码 = 0x0E」）也会被咬住。

    ⚠️ 这条断言**只对畸形帧成立** —— ``inspect_frame`` 对正常帧还会加
    CIP 层的字段（「CIP 服务码」「路径」等），正常帧由
    :func:`test_a_normal_path_is_still_parsed` 守。
    """
    view = inspect_frame(LAYOUT, _request(bytes.fromhex(path_hex)), BuildContext(), "request")
    assert "解析失败" in view.summary
    names = [field.name for field in view.fields]
    # 1) 直接对上 M40 编造的那个字段名
    assert names.count("路径") == 0
    # 2) 字段名**恰好**是 ENIP 封装层的四个 —— 比「子集」更严：
    #    「子集」对「字段被清空」也成立（空集是任何集合的子集），
    #    「相等」把那种情况也咬住；将来编造**别名字段**同样会被咬住。
    assert set(names) == ENIP_LAYER_FIELDS

def test_a_truncated_send_data_block_yields_no_fabricated_path_field():
    """**封装层**的 SendRRData 解析失败时也不得编造字段 —— 另一条「解析失败」分支。

    ``inspect.py`` 里有**两条**会返回「解析失败」的分支：``parse_send_data``
    失败的那条与 ``_cip_fields`` 失败的那条。前面的参数化用例只覆盖了后者
    （畸形 EPATH 走的就是那条）。这条覆盖前者 —— 数据块里的 ItemData 声明了
    比实际剩余更多的字节。

    两条分支的 ``fields`` 都应该是 ENIP 封装层的四个字段 —— 少一个说明
    解析结果被清空了，多一个说明有人编造了。
    """
    payload = framing.build_send_data_payload(cip.build_request(0x0E, bytes.fromhex("200125002c01")))
    truncated = payload[:-2]  # ItemData 声明的长度比实际剩余多 2 字节
    frame = (
        framing.build_header(
            framing.COMMAND_SEND_RR_DATA,
            len(truncated),
            session=framing.SESSION_HANDLE,
            context=framing.build_context(0),
        )
        + truncated
    )
    view = inspect_frame(LAYOUT, frame, BuildContext(), "request")
    assert "解析失败" in view.summary
    names = [field.name for field in view.fields]
    assert names.count("路径") == 0
    assert set(names) == ENIP_LAYER_FIELDS

def test_a_truncated_data_block_yields_no_fields_at_all():
    """封装头的 ``length`` 字段撒谎时，**一个字段都不该有**。

    ``inspect.py`` 里有**三条**会返回「解析失败」的分支：

    - ``_slice`` 失败 —— 封装头的 ``length`` 声明比实际剩余多，**连头都切不出来**；
    - ``parse_send_data`` 失败 —— 数据块里的 ItemData 声明了比实际剩余更多的字节；
    - ``_cip_fields`` 失败 —— CIP 消息里的路径畸形。

    后两条**解出了封装头**，所以 ``fields`` 是 ENIP 封装层的四个字段
    （命令 / 会话句柄 / 封装状态 / 长度）。第一条**连头都没有** —— 声明的长度
    都对不上，无从说起哪个字段是多少 —— 所以 ``fields`` 必须是**空的**。

    ⚠️ 这条分支此前**没有任何断言守着**：R3 的复评自建变异体 **M63**
    （在该分支里编造一个「路径」字段 ``class=0 / instance=0``）**存活** ——
    编造的字段与「解析失败」同屏出现，正是 MINOR-5 当初要根除的失败模式。
    """
    frame = (
        framing.build_header(
            framing.COMMAND_SEND_RR_DATA,
            100,  # 声明 100 字节的数据块
            session=framing.SESSION_HANDLE,
            context=framing.build_context(0),
        )
        + b"\x00" * 10  # 实际只剩 10 字节
    )
    view = inspect_frame(LAYOUT, frame, BuildContext(), "request")
    assert "解析失败" in view.summary
    assert view.fields == ()


# ================= 源：tests/test_enip_mutation_contract.py =================

ROOT = Path(__file__).resolve().parents[1]

#: CIP 消息在整帧里的偏移：24 字节封装头 + 12 字节 SendRRData 数据块头
CIP_OFFSET = framing.HEADER_LEN + 12

#: 实例号在 CIP 请求体里的偏移（路径形态：类段 2 字节 | 实例段 4 字节）
ADDRESS_OFFSET = CIP_OFFSET + 6

#: 复评点名的 8 个 op —— 它们的响应帧是 44–58 字节，第 42-43 字节**落在帧内**，
#: 修复前 ``address_corrupt`` 改掉的是响应数据载荷。
#:
#: ⚠️ 复评报告里第 8 个 op 写作 ``enip.read_modify_write_tag_fragmented``；
#: 本仓 catalog 用的是 ODVA 口径的名字 ``enip.write_tag_structured``
#: （同一个 ``cip_tag_rmw`` 布局，服务码 0x4F）。
AFFECTED_OPS = (
    "enip.get_attribute_single_set",
    "enip.get_attribute_single_all",
    "enip.get_instance_attribute_list",
    "enip.get_instance_attribute_list_all",
    "enip.read_tag",
    "enip.write_tag",
    "enip.read_modify_write_tag",
    "enip.write_tag_structured",
)

#: 会产出响应帧的变体（malformed 变体没有可解析的响应）
RESPONSE_VARIANTS = (Variant.NORMAL, Variant.BOUNDARY, Variant.EXCEPTION)

@pytest.fixture(scope="module")
def adapter():
    return load_enip_adapter()

@pytest.fixture(scope="module")
def whitelist():
    return get_whitelist("enip")

def _build_enip_mutation_contract(adapter, op_name: str, variant: Variant=Variant.NORMAL):
    """构建某个 op 某个变体的请求帧与响应帧。"""
    ctx = BuildContext(transaction_id=0, unit_id=255, transport='tcp', seed=0)
    op = Operation(op=op_name, params={}, variant=variant)
    request = adapter.build(op, ctx).payload
    response = adapter.build_response(op, ctx)
    return (request, response.payload if response is not None else None)

@pytest.mark.parametrize('op_name', AFFECTED_OPS)
def test_address_concept_does_not_exist_on_response_frames(op_name, adapter, whitelist):
    """复评点名的 8 个 op：响应帧上 address_corrupt 必须**不生效**。

    逐个 op 覆盖，不是抽样。修复前守卫只看帧首是不是 SendRRData，响应帧
    同样满足，于是 locate 落到第 42-43 字节 —— 那是响应数据载荷。
    """
    _, response = _build_enip_mutation_contract(adapter, op_name)
    assert len(response) >= ADDRESS_OFFSET + 2, op_name
    assert whitelist.locate('address', response) is None, op_name
    assert mutate(response, ['address_corrupt'], 42, whitelist) == [], op_name

@pytest.mark.parametrize('op_name', AFFECTED_OPS)
def test_address_corrupt_still_applies_to_request_frames(op_name, adapter, whitelist):
    """请求帧上 address_corrupt 仍然生效，且改的是实例号那两字节。"""
    request, _ = _build_enip_mutation_contract(adapter, op_name)
    assert whitelist.locate('address', request) == (ADDRESS_OFFSET, 2, 'little'), op_name
    results = mutate(request, ['address_corrupt'], 42, whitelist)
    assert len(results) == 1, op_name
    frame = results[0].frames[0]
    assert frame[:ADDRESS_OFFSET] == request[:ADDRESS_OFFSET], op_name
    assert frame[ADDRESS_OFFSET:ADDRESS_OFFSET + 2] != request[ADDRESS_OFFSET:ADDRESS_OFFSET + 2], op_name
    assert frame[ADDRESS_OFFSET + 2:] == request[ADDRESS_OFFSET + 2:], op_name

def test_no_response_frame_of_any_operation_exposes_the_address_concept(adapter, whitelist):
    """穷举：任何一个 op 的任何一个变体，响应帧上都没有 address 这个概念。

    逐个 op 的断言之外再加这条全局断言 —— 以后新增 op 时不必记得补名单。
    """
    catalog = get_catalog('enip')
    offenders = []
    for op_name in sorted(catalog.operations):
        for variant in RESPONSE_VARIANTS:
            _, response = _build_enip_mutation_contract(adapter, op_name, variant)
            if response is None:
                continue
            if whitelist.locate('address', response) is not None:
                offenders.append((op_name, variant.value))
    assert offenders == []

def test_address_concept_exists_only_on_cip_request_frames(adapter, whitelist):
    """穷举：承载 CIP 的 op 的请求帧上 address 在 42；封装层帧上没有。"""
    catalog = get_catalog('enip')
    for op_name, entry in sorted(catalog.operations.items()):
        request, _ = _build_enip_mutation_contract(adapter, op_name)
        located = whitelist.locate('address', request)
        if get_layout(entry.layout).carries_cip:
            assert located == (ADDRESS_OFFSET, 2, 'little'), op_name
        else:
            assert located is None, op_name

def test_enip_whitelist_declares_the_min_value_lower_bounds(whitelist):
    """ENIP 白名单声明的取值下界。

    ``min_value`` 与 ``width`` / ``offset`` 是一类的东西（白名单声明的
    字段性质），之前只有后两者有断言。
    """
    assert whitelist.min_value("length") == 0
    assert whitelist.min_value("code") == 1
    assert whitelist.min_value("address") == 0

def test_min_value_is_an_inclusive_lower_bound():
    """下界**含** ``min_value`` 本身 —— 候选集是 ``range(min_value, limit)``。

    用下界 255 的假白名单：候选只有 255 这一个。若实现是「不含下界」，
    候选集为空，规则不适用 —— 不会有任何变异。
    """
    whitelist = MutationWhitelist(
        protocol="demo",
        anchors={"frame": 0},
        fields={
            "code": FieldLocation(
                offset=0, width=1, endian="big", anchor="frame", min_value=255
            )
        },
    )
    results = mutate_frames([b"\x00"], ["func_code_corrupt"], 42, whitelist)
    assert results, "下界若是排他的，候选集为空 —— 不会有变异"
    assert results[0].frames[0][0] == 255

def test_min_value_bounds_the_candidates():
    """篡改后的取值必须落在白名单声明的下界之上。

    用下界 250 的假白名单：下界若没被尊重，候选会掉回 0 附近。
    """
    whitelist = MutationWhitelist(
        protocol="demo",
        anchors={"frame": 0},
        fields={
            "code": FieldLocation(
                offset=0, width=1, endian="big", anchor="frame", min_value=250
            )
        },
    )
    for seed in range(100):
        results = mutate_frames([b"\xff\x01\x03"], ["func_code_corrupt"], seed, whitelist)
        assert results, f"seed {seed} 没有产生变异"
        assert results[0].frames[0][0] >= 250

def test_func_code_mutation_respects_the_declared_lower_bound(adapter, whitelist):
    """真实白名单上：功能码永远不会被改成 0（下界是 1，0 不是有效服务码）。"""
    request, _ = _build_enip_mutation_contract(adapter, 'enip.get_attribute_single')
    for seed in range(50):
        results = mutate(request, ['func_code_corrupt'], seed, whitelist)
        assert results, f'seed {seed} 没有产生变异'
        assert results[0].frames[0][CIP_OFFSET] != 0, f'seed {seed}'

def test_web_tree_contains_no_enip_specific_code():
    """Web 层不为具体协议写分支 —— 整个 Web 树里出现 "enip" 就是有人改了 Web。

    扫描范围是 ``icsgen/web`` **整棵树**：``.py`` / ``.js`` / ``.html`` /
    ``.css`` 全都算，大小写不敏感。只扫 ``*.py`` 的话，往 ``app.js`` 里
    注入一个协议分支就能溜过去。
    """
    web_root = ROOT / "icsgen" / "web"
    offenders = []
    scanned = 0
    for path in sorted(web_root.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        scanned += 1
        text = path.read_text(encoding="utf-8", errors="ignore").lower()
        if "enip" in text:
            offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []
    # 扫描必须真的覆盖了 Web 树 —— 否则「零命中」可能只是空扫描的假象
    assert scanned >= 10, f"只扫到了 {scanned} 个文件"

def test_unknown_operation_error_names_the_op_and_the_available_ops(tmp_path):
    """未知 op 的报错要同时给出：出错的 op 名 + 可用 op 的提示。"""
    catalog = get_catalog("enip")
    scenario = tmp_path / "typo.yaml"
    scenario.write_text(
        "name: typo\noperations:\n  - op: enip.read_tagg\n", encoding="utf-8"
    )
    with pytest.raises(ScenarioError) as excinfo:
        load_scenario(scenario, catalog)
    message = str(excinfo.value)
    assert "不存在操作" in message
    mentioned = set(re.findall(r"enip\.[a-z_]+", message))
    # 出错的 op 名在报错里
    assert "enip.read_tagg" in mentioned
    # 提示里给出的 op 名是真的存在的（不是编的）
    real = mentioned & set(catalog.operations)
    assert real, message
    assert "enip.read_tagg" not in real
    # 提示里应当有相近的可用操作
    assert "enip.read_tag" in real, message

def test_a_guard_with_a_mismatched_mask_length_is_rejected_at_load_time(tmp_path):
    """掩码长度与比较长度不一致的白名单**必须在加载期被拒收**。

    守卫的比较是逐字节的 ``zip(chunk, guard.mask, strict=True)`` ——
    长度不一致时若不报错，就会**比一半就不比了**，那个守卫会**恒成立**
    （掩码多出来的字节被静默丢掉，剩下的比上了 → 前提条件被悄悄放宽）。
    内核因此有加载期校验：``mask`` 长度与 ``bytes`` 长度不一致就抛
    ``ValueError``，**加载期就拦下**，而不是留到运行期在某一帧上炸。

    ⚠️ 这条校验此前**没有任何断言守着** —— 把它关掉（改成 ``if False:``）
    全套测试**照样全绿**，而行为确有差异：长度不匹配的白名单从
    「抛可读 ValueError」变成**静默加载成功**。这是复评唯一的「有牙齿的
    断言缺口」。
    """
    path = tmp_path / "whitelist.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "protocol": "enip",
                "anchors": {"frame": 0},
                "fields": {
                    "code": {
                        "offset": 0,
                        "width": 1,
                        "endian": "little",
                        # 掩码 2 字节、比较字节 1 字节 —— 长度不一致
                        "guard": {"offset": 0, "bytes": [0x00], "mask": [0x80, 0xFF]},
                    }
                },
            },
            allow_unicode=True,
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="mask") as excinfo:
        load_whitelist(path)
    assert "bytes" in str(excinfo.value), str(excinfo.value)


# ================= 源：tests/test_enip_variant_coverage.py =================

#: 边界变体要顶上界的路径参数（与适配器的约定一致）
PATH_PARAMS = ("class_id", "instance_id", "attribute_id")

#: EPATH 逻辑段的种类 → catalog 参数名
KIND_TO_PARAM = {"class": "class_id", "instance": "instance_id", "attribute": "attribute_id"}

#: ODVA 非紧凑形式下各路径段的取值宽度（位）
EXPECTED_WIDTH = {"class": 8, "instance": 16, "attribute": 16}

#: 路径段的合法顺序：类 → 实例 →（可选）属性
EXPECTED_KINDS = ("class", "instance")

EXPECTED_KINDS_WITH_ATTRIBUTE = ("class", "instance", "attribute")

@pytest.fixture(scope='module')
def catalog_enip_variant_coverage():
    return get_catalog('enip')

@pytest.fixture(scope="module")
def ctx():
    return BuildContext(transaction_id=0, unit_id=0xFF, transport="tcp", seed=0)

def _variants(catalog_enip_variant_coverage):
    """catalog 里声明的 (操作, 变体) 组合。"""
    for entry in catalog_enip_variant_coverage.operations.values():
        for variant in entry.variants:
            yield (entry, Variant(variant))

def _path_segments(frame: bytes) -> list[dict]:
    """从整帧里取出 EPATH 并解析成段列表。

    CIP 体的第 0 字节是服务码、第 1 字节是**按字计**的路径长度，
    路径从第 2 字节开始 —— 路径长度是权威的，不靠猜偏移。
    """
    body = frame[CIP_OFFSET:]
    path = body[2 : 2 + body[1] * 2]
    return epath.parse_path(path)

def test_every_declared_variant_can_be_built(adapter, catalog_enip_variant_coverage, ctx):
    """每个声明的变体都要能构建成功（规格 §10 指标 13）。

    `params={}` 让适配器用 catalog 的默认值；边界变体的上界由适配器自己顶
    （`plan_variant` 只认布局字段，看不见路径参数）—— 所以这条走得到
    边界顶界那条路径。
    """
    total = 0
    for entry, variant in _variants(catalog_enip_variant_coverage):
        total += 1
        op = Operation(op=entry.name, params={}, variant=variant)
        frame = adapter.build(op, ctx)
        assert frame.payload, f'{entry.name}[{variant.value}] 产出了空帧'
        declared = int.from_bytes(frame.payload[2:4], 'little')
        assert declared == len(frame.payload) - framing.HEADER_LEN, f'{entry.name}[{variant.value}] 的 length 字段是 {declared}，实际数据块 {len(frame.payload) - framing.HEADER_LEN} 字节'
        parsed = ENIPTCP(frame.payload)
        assert parsed.length == len(frame.payload) - framing.HEADER_LEN
        response = adapter.build_response(op, ctx)
        assert response is not None, f'{entry.name}[{variant.value}] 没有响应帧'
        assert response.payload, f'{entry.name}[{variant.value}] 产出了空响应帧'
        if int.from_bytes(frame.payload[0:2], 'little') != framing.COMMAND_SEND_RR_DATA:
            continue
        segments = _path_segments(frame.payload)
        kinds = tuple((seg['kind'] for seg in segments))
        assert kinds in (EXPECTED_KINDS, EXPECTED_KINDS_WITH_ATTRIBUTE), f'{entry.name}[{variant.value}] 的路径段顺序是 {kinds}，应为 {EXPECTED_KINDS} 或 {EXPECTED_KINDS_WITH_ATTRIBUTE}'
        for seg in segments:
            assert seg['width'] == EXPECTED_WIDTH[seg['kind']], f"{entry.name}[{variant.value}] 的 {seg['kind']} 段宽度是 {seg['width']} 位，应为 {EXPECTED_WIDTH[seg['kind']]} 位"
    assert total == 112, f'变体组合数是 {total}，与 catalog 声明的 112 不符'

def test_boundary_variants_top_the_path_parameters_to_their_maximum(adapter, catalog_enip_variant_coverage, ctx):
    """边界变体必须把路径参数顶到 catalog 声明的上界。

    「构建成功」不等于「构建得对」：适配器的边界顶界逻辑若坏掉（例如把
    `instance_id` 从名单里漏掉），构建照样成功 —— 但实例号会停在默认值上，
    边界变体就退化成了普通变体。这条守住 Task 10 的边界顶界约定。

    路径参数不在 catalog 的 `params` 里时（如标签服务、连接管理器服务走
    固定默认路径），本操作没有可顶的路径参数，跳过。
    """
    checked = 0
    for entry in catalog_enip_variant_coverage.operations.values():
        if 'boundary' not in entry.variants:
            continue
        expected = {}
        for name in PATH_PARAMS:
            schema = entry.params.get(name)
            if isinstance(schema, dict) and 'maximum' in schema:
                expected[name] = int(schema['maximum'])
        if not expected:
            continue
        op = Operation(op=entry.name, params={}, variant=Variant('boundary'))
        frame = adapter.build(op, ctx)
        segments = _path_segments(frame.payload)
        got = {KIND_TO_PARAM[seg['kind']]: seg['value'] for seg in segments if seg['family'] == 'logical' and seg['kind'] in KIND_TO_PARAM}
        for name, want in expected.items():
            assert got.get(name) == want, f'{entry.name}[boundary] 的 {name} 是 {got.get(name)}，应顶到上界 {want}'
        checked += 1
    assert checked == 12, f'核了 {checked} 个有路径参数的边界操作，应为 12'


# ================= 源：tests/test_enip_server.py =================

SERVER_CONTEXT = b"\x11" * 8
#: Null Data Address Item（CIP Vol 2 表 C-1.1）：发送侧的空地址项，不承载 CIP
ITEM_NULL_ADDRESS = 0x0000


def _path(class_id: int = 2, instance_id: int = 1, attribute_id: int | None = 7) -> bytes:
    """类段 | 实例段 [| 属性段] —— 与服务端寻址用的同一套构造器。"""
    segments = [epath.build_class(class_id), epath.build_instance(instance_id)]
    if attribute_id is not None:
        segments.append(epath.build_attribute(attribute_id))
    return epath.build_path(segments)


def _rr(message: bytes, *, session: int = 0, command: int = framing.COMMAND_SEND_RR_DATA) -> bytes:
    """把一段 CIP 消息包进 SendRRData。"""
    return framing.build_frame(
        command,
        framing.build_send_data_payload(message),
        session=session,
        context=SERVER_CONTEXT,
    )


def _reply(frame: bytes) -> tuple[dict, dict]:
    """应答帧 → （封装头，CIP 响应）。封装层报错的帧没有 CIP 项，第二个给 None。"""
    head = framing.parse_frame(frame)
    body = bytes(head["payload"])
    if not body:
        return head, None
    info = framing.parse_send_data(body)
    item = next((i for i in info["items"] if int(i["type_id"]) in enip_server.CIP_ITEM_TYPES), None)
    if item is None:
        return head, None
    return head, cip.parse_reply(bytes(item["data"]))


def _req_frame(
    service: int, path: bytes, data: bytes = b"", *, session: int = 0
) -> bytes:
    return _rr(cip.build_request(service, path, data), session=session)


def _payload_of(frame: bytes) -> bytes:
    """帧的数据块（24 字节头之后按 length 截好的那段）。"""
    head = framing.parse_frame(frame)
    return bytes(head["payload"])[: int(head["length"])]


def _reply_message(frame: bytes) -> bytes:
    """应答里那一段裸 CIP 消息（响应位在最高位上，未经 parse_reply 抹掉）。"""
    info = framing.parse_send_data(_payload_of(frame))
    item = next(i for i in info["items"] if int(i["type_id"]) in enip_server.CIP_ITEM_TYPES)
    return bytes(item["data"])


def _first_item(body: bytes) -> tuple[int, bytes]:
    """查询类应答的数据块：项数(2) + 首项的类型(2) + 长度(2) + 数据。

    不能拿 :func:`icsgen.protocols.enip.framing.parse_send_data` 去解：那个函数
    解的是 SendRRData 的「接口句柄(4) + 超时(2) + 项数(2) + 项」，头一项就多
    吞了 4 个字节。
    """
    count, type_id, length = struct.unpack("<HHH", body[:6])
    assert count >= 1, f"应答里一个项都没有：{body[:6].hex()}"
    return type_id, body[6 : 6 + length]


@pytest.fixture()
def device():
    """不起监听的服务端：封装层与 CIP 层的判定都是纯函数，直接测它。"""
    return enip_server.EnipDeviceServer(host="127.0.0.1", port=0)


# ---- 封装层 ----


def test_server_registers_a_session_with_a_new_handle(device):
    """RegisterSession 成功：回 8 字节（版本 + 选项 + 句柄），句柄非 0。"""
    head, _ = _reply(
        device.handle_frame(
            framing.build_frame(
                framing.COMMAND_REGISTER_SESSION, struct.pack("<HH", 1, 0), context=SERVER_CONTEXT
            )
        )
    )
    assert int(head["status"]) == 0
    assert int(head["session"]) == framing.SESSION_HANDLE
    assert bytes(head["payload"]) == struct.pack("<HHI", 1, 0, framing.SESSION_HANDLE)
    assert bytes(head["context"]) == SERVER_CONTEXT


def test_server_refuses_a_protocol_revision_other_than_one(device):
    """版本不是 1 → 封装状态 0x0069，但响应数据块仍是完整的 8 字节。

    给 0 长度（Nil Response）在规范上读得通，但 Wireshark 的 ENIP 解析器不看
    Status 就先读 8 字节，会把整帧标成 Malformed —— 抓包验收里就是「我们的
    字节有问题」。失败应答按表 2-3.4 的固定形状给，错误只体现在 Status 上。
    """
    head, _ = _reply(
        device.handle_frame(
            framing.build_frame(
                framing.COMMAND_REGISTER_SESSION, struct.pack("<HH", 2, 0), context=SERVER_CONTEXT
            )
        )
    )
    assert int(head["status"]) == enip_server.ENIP_STATUS_UNSUPPORTED_REVISION
    assert int(head["session"]) == 0
    assert bytes(head["payload"]) == struct.pack("<HHI", 2, 0, 0)


def test_server_reports_invalid_length_for_a_truncated_register_payload(device):
    """数据块凑不出「版本 + 选项」：这一支的请求本身就不成帧，回 Nil 才是对的。"""
    request = framing.build_frame(
        framing.COMMAND_REGISTER_SESSION, b"\x01", context=SERVER_CONTEXT
    )
    head, _ = _reply(device.handle_frame(request))
    assert int(head["status"]) == enip_server.ENIP_STATUS_INVALID_LENGTH
    assert bytes(head["payload"]) == b""


def test_server_does_not_answer_an_unregister_request(device):
    """UnregisterSession 不该有应答（pycomm3 也把它标成 no_response）。"""
    request = framing.build_frame(framing.COMMAND_UNREGISTER_SESSION, b"", session=1)
    assert device.handle_frame(request) is None


def test_server_echoes_the_session_handle_it_was_given(device):
    """不维护会话：带了句柄就原样回，不另发一个真设备不会给的号。

    ⚠️ 这一条同时守住「不双消耗」：回显已有句柄时不能把计数器推一格。
    """
    frame = _req_frame(0x0E, _path(), session=0x00ABCDEF)
    head, _ = _reply(device.handle_frame(frame))
    assert int(head["session"]) == 0x00ABCDEF


def test_server_hands_out_distinct_handles_for_repeated_registrations(device):
    """连续注册得拿到不同的句柄，而不是同一个号被反复发出去。"""
    handles = []
    for _ in range(3):
        head, _ = _reply(
            device.handle_frame(
                framing.build_frame(framing.COMMAND_REGISTER_SESSION, struct.pack("<HH", 1, 0))
            )
        )
        handles.append(int(head["session"]))
    assert handles == sorted(set(handles)) == handles[:1] + [handles[0] + 1, handles[0] + 2]


def test_server_answers_a_list_query_with_its_own_item(device):
    """三个封装层查询都回自己的项（服务表 / 身份项 / 接口项）。"""
    for command, type_id in (
        (framing.COMMAND_LIST_SERVICES, framing.ITEM_LIST_SERVICES),
        (framing.COMMAND_LIST_IDENTITY, framing.ITEM_IDENTITY),
        (framing.COMMAND_LIST_INTERFACES, framing.ITEM_INTERFACE),
    ):
        query = device.handle_frame(framing.build_frame(command, b"", session=1))
        head = framing.parse_frame(query)
        assert int(head["status"]) == 0, f"命令 0x{command:04X} 被当成不认的了"
        got, _ = _first_item(bytes(head["payload"]))
        assert got == type_id, f"0x{command:04X} 的项类型是 0x{got:04X}，应为 0x{type_id:04X}"


def test_list_identity_names_the_address_the_socket_actually_listens_on():
    """身份项里的 sockaddr 得是设备**真的**在听的地址，不是 0.0.0.0:0。

    族与端口都是**大端**（本机 tshark 裁定：`enip.sinfamily` / `enip.sinport`
    能解出 2 与真实端口才算对），写错一个字节整个身份项会静默错位。
    """
    srv = enip_server.EnipDeviceServer(host="127.0.0.1", port=0).start()
    try:
        query = srv.handle_frame(
            framing.build_frame(framing.COMMAND_LIST_IDENTITY, b"", session=1)
        )
        head = framing.parse_frame(query)
        type_id, body = _first_item(bytes(head["payload"]))
        assert type_id == framing.ITEM_IDENTITY
        sockaddr = body[2:18]
        assert sockaddr[:2] == struct.pack(">H", 2)
        assert struct.unpack(">H", sockaddr[2:4])[0] == srv.port
        assert socket.inet_ntoa(sockaddr[4:8]) == "127.0.0.1"
        # 第三方解析器得能整项解开（scapy 的 ENIPListIdentityItem 从项头算起）
        parsed = ENIPListIdentityItem(struct.pack("<HH", type_id, len(body)) + body)
        assert parsed.sinPort == srv.port
        assert parsed.sinAddress == "127.0.0.1"
        assert parsed.productName == b"icsgen"
    finally:
        srv.stop()


def test_server_refuses_an_unknown_encapsulation_command(device):
    """不认的封装命令：数据块空着，错误在封装状态上（0x0001 Invalid Command）。"""
    frame = framing.build_frame(0x00F0, b"", session=1, context=SERVER_CONTEXT)
    head, _ = _reply(device.handle_frame(frame))
    assert int(head["status"]) == enip_server.ENIP_STATUS_INVALID_COMMAND
    assert bytes(head["payload"]) == b""


# ---- CIP 层 ----


def test_get_attribute_single_reads_the_object_dictionary(device):
    head, reply = _reply(device.handle_frame(_req_frame(0x0E, _path(2, 1, 7))))
    assert int(head["status"]) == 0, "CIP 的错误不能往封装状态上抹"
    assert int(reply["general_status"]) == 0
    assert bytes(reply["data"]) == struct.pack("<H", device._objects[(2, 1)][7])


def test_set_attribute_single_actually_stores_the_value(device):
    """写服务真改对象字典：同一个连接里的后续读能看见新值。

    这一条是 live 的根：如果服务端把写吞掉不存，「写 5 再读」就得回成原来的 1，
    抓下来的就不是一个真设备的行为了。
    """
    device.handle_frame(_req_frame(0x10, _path(2, 1, 7), struct.pack("<H", 5)))
    _, reply = _reply(device.handle_frame(_req_frame(0x0E, _path(2, 1, 7))))
    assert bytes(reply["data"]) == struct.pack("<H", 5)


def test_set_attribute_single_answers_without_response_data(device):
    """Set_Attribute_Single 的响应没有数据块（ODVA CIP Vol 1 的通用服务表）。

    本仓的合成布局这里多了一个 ``value`` 字段 —— 模块开头登记的那条偏差。
    """
    _, reply = _reply(device.handle_frame(_req_frame(0x10, _path(2, 1, 7), struct.pack("<H", 3))))
    assert int(reply["general_status"]) == 0
    assert bytes(reply["data"]) == b""


def test_get_attributes_all_returns_every_declared_attribute(device):
    """Get_Attributes_All 把整项属性按升序拼回去（而不是回空数据块）。"""
    _, reply = _reply(device.handle_frame(_req_frame(0x01, _path(2, 1, None))))
    assert int(reply["general_status"]) == 0
    assert bytes(reply["data"]) == b"".join(
        struct.pack("<H", device._objects[(2, 1)][n]) for n in sorted(device._objects[(2, 1)])
    )


def test_get_attributes_all_refuses_a_non_empty_request_data(device):
    _, reply = _reply(device.handle_frame(_req_frame(0x01, _path(2, 1, None), b"\x01\x00")))
    assert int(reply["general_status"]) == enip_server.GS_INVALID_MESSAGE_FORMAT


def test_a_service_the_object_does_not_implement_answers_zero_08(device):
    """只实现五个服务；连 Reset 也答 0x08 —— 答成功却什么都不复位是假的成功。"""
    assert 0x05 not in enip_server.IMPLEMENTED_SERVICES
    _, reply = _reply(device.handle_frame(_req_frame(0x05, _path(2, 1, None))))
    assert int(reply["general_status"]) == enip_server.GS_SERVICE_NOT_SUPPORTED


def test_an_unknown_class_is_reported_before_the_service_is_checked(device):
    """判错顺序：先解路径，再看服务。顺序反了会让不存在的类拿到 0x08。

    0x05（Reset）本身也没实现 —— 一个请求同时踩两个错时，路那个才是根因。
    """
    _, reply = _reply(device.handle_frame(_req_frame(0x05, _path(0xF0, 1, None))))
    assert int(reply["general_status"]) == enip_server.GS_PATH_DESTINATION_UNKNOWN


def test_an_unknown_instance_answers_destination_unknown(device):
    _, reply = _reply(device.handle_frame(_req_frame(0x0E, _path(2, 65535, 7))))
    assert int(reply["general_status"]) == enip_server.GS_PATH_DESTINATION_UNKNOWN


def test_a_path_without_class_and_instance_segments_is_a_segment_error(device):
    """只有属性段、没有类与实例段：不是「对象不存在」，是「路径解不出」。"""
    request = _req_frame(0x0E, epath.build_path([epath.build_attribute(7)]))
    _, reply = _reply(device.handle_frame(request))
    assert int(reply["general_status"]) == enip_server.GS_PATH_SEGMENT_ERROR


def test_an_undeclared_attribute_answers_attribute_not_supported(device):
    request = _req_frame(0x0E, _path(2, 1, 0x0F0F))
    _, reply = _reply(device.handle_frame(request))
    assert int(reply["general_status"]) == enip_server.GS_ATTRIBUTE_NOT_SUPPORTED


def test_a_single_attribute_service_without_an_attribute_segment_is_a_path_error(device):
    """Get/Set_Attribute_Single 的路径必须到属性那一层，缺了就是路径段错。"""
    for service in (0x0E, 0x10):
        _, reply = _reply(device.handle_frame(_req_frame(service, _path(2, 1, None))))
        assert int(reply["general_status"]) == enip_server.GS_PATH_SEGMENT_ERROR, f"{service:02X}"


def test_a_set_without_any_value_data_answers_not_enough_data(device):
    _, reply = _reply(device.handle_frame(_req_frame(0x10, _path(2, 1, 7), b"\x05")))
    assert int(reply["general_status"]) == enip_server.GS_NOT_ENOUGH_DATA


def test_tag_services_address_by_the_identifier_in_the_data_block(device):
    """Read_Tag / Write_Tag 寻址看请求数据里的 (类型, id)，不看路径。"""
    probe = _req_frame(0x4C, _path(1, 1, None), struct.pack("<HI", 13, 1))
    _, reply = _reply(device.handle_frame(probe))
    assert int(reply["general_status"]) == 0
    assert bytes(reply["data"]) == struct.pack("<HHH", 1, 13, device._tags[(13, 1)])


def test_write_tag_updates_the_tag_table(device):
    device.handle_frame(_req_frame(0x4D, _path(1, 1, None), struct.pack("<HIH", 13, 1, 9)))
    probe = _req_frame(0x4C, _path(1, 1, None), struct.pack("<HI", 13, 1))
    _, reply = _reply(device.handle_frame(probe))
    assert int(reply["general_status"]) == 0
    assert bytes(reply["data"]) == struct.pack("<HHH", 1, 13, 9)


def test_a_tag_the_device_does_not_have_answers_object_does_not_exist(device):
    _, reply = _reply(
        device.handle_frame(_req_frame(0x4C, _path(1, 1, None), struct.pack("<HI", 13, 0xFFFFFFFF)))
    )
    assert int(reply["general_status"]) == enip_server.GS_OBJECT_DOES_NOT_EXIST


def test_a_tag_request_shorter_than_the_addressing_header_is_refused(device):
    """寻址至少要「类型 2 字节 + id 4 字节」，读与写都少不了。"""
    for service in (0x4C, 0x4D):
        request = _req_frame(service, _path(1, 1, None), b"\x0d\x00\x01")
        _, reply = _reply(device.handle_frame(request))
        assert int(reply["general_status"]) == enip_server.GS_NOT_ENOUGH_DATA, f"{service:02X}"


def test_a_write_tag_without_the_value_word_is_refused(device):
    request = _req_frame(0x4D, _path(1, 1, None), struct.pack("<HI", 13, 1))
    _, reply = _reply(device.handle_frame(request))
    assert int(reply["general_status"]) == enip_server.GS_NOT_ENOUGH_DATA


def test_read_modify_write_is_refused_instead_of_inventing_a_value(device):
    """本仓没有标签掩码代数的规范依据 —— 没依据就不发明语义，直接回 0x08。"""
    _, reply = _reply(
        device.handle_frame(
            _req_frame(0x4E, _path(1, 1, None), struct.pack("<HI III", 13, 1, 0xFFFFFFFF, 0, 0))
        )
    )
    assert int(reply["general_status"]) == enip_server.GS_SERVICE_NOT_SUPPORTED


def test_a_message_too_short_to_hold_a_service_and_a_path_reports_format_error(device):
    """连服务码 + 路径长度都凑不齐 → 0x24，但响应仍得带上请求那个服务码。"""
    reply = cip.parse_reply(device.handle_cip(bytes.fromhex("0e")))
    assert int(reply["service"]) == 0x0E
    assert int(reply["general_status"]) == enip_server.GS_INVALID_MESSAGE_FORMAT


def test_a_completely_empty_cip_message_still_gets_a_reply(device):
    reply = cip.parse_reply(device.handle_cip(b""))
    assert int(reply["general_status"]) == enip_server.GS_INVALID_MESSAGE_FORMAT


def test_a_send_data_block_without_a_cip_item_answers_incorrect_data(device):
    """项里根本没有 0x00B2 / 0x00B1：错误在封装层（0x0003 Incorrect Data）。"""
    body = struct.pack("<IHH", 0, 0, 1) + struct.pack("<HH", 0x00A1, 2) + b"\x00\x00"
    frame = framing.build_frame(
        framing.COMMAND_SEND_RR_DATA, body, session=1, context=SERVER_CONTEXT
    )
    head, reply = _reply(device.handle_frame(frame))
    assert int(head["status"]) == enip_server.ENIP_STATUS_INCORRECT_DATA
    assert reply is None


def test_a_malformed_send_data_block_answers_incorrect_data(device):
    head, _ = _reply(
        device.handle_frame(
            framing.build_frame(
                framing.COMMAND_SEND_RR_DATA, b"\x00\x00", session=1, context=SERVER_CONTEXT
            )
        )
    )
    assert int(head["status"]) == enip_server.ENIP_STATUS_INCORRECT_DATA


def test_the_cip_item_is_swapped_and_the_other_items_come_back_untouched(device):
    """客户端给「空地址项 + CIP 项」，应答得保持同样的项布局。

    否则 pycomm3 那一侧按项位置取数据会错位，而项布局本来就是发起侧自己定的。
    """
    message = cip.build_request(0x0E, _path(2, 1, 7))
    items = [(ITEM_NULL_ADDRESS, b""), (framing.ITEM_UNCONNECTED_DATA, message)]
    body = enip_server.build_send_data_payload(items, interface=0, timeout=0xFFFF)
    frame = framing.build_frame(
        framing.COMMAND_SEND_RR_DATA, body, session=1, context=SERVER_CONTEXT
    )
    out = framing.parse_send_data(_payload_of(device.handle_frame(frame)))
    types = [int(item["type_id"]) for item in out["items"]]
    assert types == [ITEM_NULL_ADDRESS, framing.ITEM_UNCONNECTED_DATA]
    assert bytes(out["items"][0]["data"]) == b""
    assert bytes(out["items"][1]["data"]) != message
    assert int(out["interface"]) == 0 and int(out["timeout"]) == 0xFFFF


def test_send_unit_data_is_answered_like_send_rr_data(device):
    """两个承载 CIP 的封装命令走同一条应答路，只是命令码不同。"""
    frame = _rr(cip.build_request(0x0E, _path(2, 1, 7)), command=framing.COMMAND_SEND_UNIT_DATA)
    head, reply = _reply(device.handle_frame(frame))
    assert int(head["command"]) == framing.COMMAND_SEND_UNIT_DATA
    assert int(reply["general_status"]) == 0


# ---- 真监听循环 ----


def test_the_real_socket_loop_answers_frame_by_frame():
    """真套接字上粘两帧一起发，得按顺序回两条 —— 切帧得按头里的 length。"""
    srv = enip_server.EnipDeviceServer(host="127.0.0.1", port=0).start()
    sock = socket.create_connection(("127.0.0.1", srv.port), timeout=3.0)
    try:
        sock.settimeout(3.0)
        first = _req_frame(0x0E, _path(2, 1, 7), session=1)
        second = _req_frame(0x01, _path(2, 1, None), session=1)
        sock.sendall(first + second)
        got = b""
        replies: list[bytes] = []
        while len(replies) < 2:
            chunk = sock.recv(65535)
            assert chunk, "服务端在凑够两帧之前就断了连接"
            got += chunk
            frames, got = enip_server._slice_frames(got)
            replies.extend(frames)
        for frame, service in zip(replies, (0x0E, 0x01)):
            head = framing.parse_frame(frame)
            assert int(head["command"]) == framing.COMMAND_SEND_RR_DATA
            assert int(head["session"]) == 1, "句柄没回显，这一对在 enip.session 上对不上"
            assert bytes(head["context"]) == SERVER_CONTEXT, "上下文没回显，请求应答配不上对"
            _, reply = _reply(frame)
            # parse_reply 会把响应位抹掉，所以那一位单独核
            assert int(reply["service"]) == service
            assert _reply_message(frame)[0] & cip.CIP_SC_RESPONSE_MASK
    finally:
        sock.close()
        srv.stop()


def test_the_socket_loop_keeps_the_connection_open_between_frames():
    """同一连接上接着发第三帧仍得答 —— 不能回完一帧就把连接关掉。

    live 驱动靠一条 TCP 会话把多条 op 串起来（写后读），服务端提前断
    连会让后面的操作变成无应答。
    """
    srv = enip_server.EnipDeviceServer(host="127.0.0.1", port=0).start()
    sock = socket.create_connection(("127.0.0.1", srv.port), timeout=3.0)
    try:
        sock.settimeout(3.0)
        for value in (3, 4, 5):
            sock.sendall(_req_frame(0x10, _path(2, 1, 7), struct.pack("<H", value), session=1))
            frames, _rest = enip_server._slice_frames(sock.recv(65535))
            assert len(frames) == 1, f"第 {value} 帧拿到了 {len(frames)} 个应答"
            _, reply = _reply(frames[0])
            assert int(reply["general_status"]) == 0
        sock.sendall(_req_frame(0x0E, _path(2, 1, 7), session=1))
        frames, _rest = enip_server._slice_frames(sock.recv(65535))
        _, reply = _reply(frames[0])
        assert bytes(reply["data"]) == struct.pack("<H", 5), "同连接上的写没被后续读看见"
    finally:
        sock.close()
        srv.stop()


def test_slice_frames_keeps_a_partial_tail_for_the_next_read():
    whole = _req_frame(0x0E, _path(2, 1, 7), session=1)
    half = whole[: len(whole) // 2]
    frames, rest = enip_server._slice_frames(whole + half)
    assert frames == [whole]
    assert bytes(rest) == half


def test_slice_frames_holds_a_header_that_is_not_complete_yet():
    frames, rest = enip_server._slice_frames(b"\x6f\x00\x10\x00" + b"\x00" * 8)
    assert frames == []
    assert len(bytes(rest)) == 12


# ---- live 端点 ----


def _live_context(
    adapter, slot: str = "", dport: int = framing.DEFAULT_PORT
) -> live_endpoint.LiveContext:
    """一个指向环回的真拓扑形状：端点单测不建命名空间，只校选路与记账。"""
    topo = Topology(
        netns="icsgen-test",
        host_iface="iheniptest",
        device_iface="deniptest",
        src_ip="127.0.0.1",
        dst_ip="127.0.0.1",
        mac_src="02:00:00:00:00:01",
        mac_dst="02:00:00:00:00:02",
    )
    spec = TransportSpec(
        kind="tcp", dport=dport, src_ip="127.0.0.1", dst_ip="127.0.0.1"
    )
    return live_endpoint.LiveContext(
        topology=topo,
        spec=spec,
        build=BuildContext(transaction_id=1, unit_id=1, transport="tcp", seed=1),
        adapter=adapter,
        slot=slot,
    )


def _op(name: str, variant: Variant = Variant.NORMAL, **params) -> Operation:
    return Operation(op=name, variant=variant, params=params)


def _frame_of(name: str, variant: Variant = Variant.NORMAL, **params) -> bytes:
    """本仓 codec 眼里的这一帧 —— 与端点 :func:`_codec_frame` 同一条路。"""
    return _adapter().build(_op(name, variant, **params), BuildContext()).payload


# ---- 选路与契约 ----


def test_the_operations_pycomm3_cannot_express_get_their_own_session():
    """两个没有现成报文类的、一个把应答延后发送的 —— 都得单独成会话。"""
    endpoint = enip_endpoint.EnipEndpoint()
    spec = TransportSpec(kind="tcp", dport=framing.DEFAULT_PORT)
    for name in sorted(enip_endpoint.CODEC_ONLY):
        assert endpoint.session_slot(_op(name), spec) == enip_endpoint.CODEC_SLOT, name
    for name in ("enip.get_attribute_single", "enip.register_session", "enip.list_identity"):
        assert endpoint.session_slot(_op(name), spec) == enip_endpoint.STACK_SLOT, name


def test_a_real_stack_session_refuses_a_codec_only_operation():
    """宁可报错，也不能悄悄换一套客户端机制把第二条 TCP 连接混进同一个 pcap。"""
    endpoint = enip_endpoint.EnipEndpoint()
    endpoint._client = enip_endpoint._StackClient(_live_context(_adapter()))
    with pytest.raises(live_endpoint.LiveUnavailableError, match="不在 pycomm3 的映射表"):
        endpoint.drive(_op("enip.list_services"), _live_context(_adapter()))


def test_driving_before_open_says_the_session_is_not_up_yet():
    endpoint = enip_endpoint.EnipEndpoint()
    with pytest.raises(live_endpoint.LiveUnavailableError, match="还没建立"):
        endpoint.drive(_op("enip.get_attribute_single"), _live_context(_adapter()))


@pytest.mark.parametrize(
    "slot,wanted",
    [("", "stack"), ("r2", "stack"), ("codec", "codec"), ("codec2", "codec")],
)
def test_open_picks_the_client_from_the_slot_prefix(monkeypatch, slot, wanted):
    """runner 会给重复用到的槽位加轮次号。

    拿名字比相等而不是比前缀，真栈槽的第二段 ``r2`` 就会被误选成 codec，
    一个 pcap 里混进两套封装器。
    """
    seen: list[str] = []
    monkeypatch.setattr(enip_endpoint._StackClient, "connect", lambda self: seen.append("stack"))
    monkeypatch.setattr(enip_endpoint._CodecClient, "connect", lambda self: seen.append("codec"))
    endpoint = enip_endpoint.EnipEndpoint()
    endpoint.open(_live_context(_adapter(), slot=slot))
    assert seen == [wanted]
    wanted_cls = enip_endpoint._StackClient if wanted == "stack" else enip_endpoint._CodecClient
    assert isinstance(endpoint._client, wanted_cls)


def test_the_endpoint_only_claims_tcp():
    endpoint = enip_endpoint.EnipEndpoint()
    assert (endpoint.protocol, tuple(endpoint.transports)) == ("enip", ("tcp",))
    assert endpoint.supports("tcp") is True
    assert endpoint.supports("udp") is False


def test_the_capture_filter_narrows_by_address_and_port_only():
    """按协议内容筛会把真栈自己的 ACK / 握手 / 拆连挡在窗口外。"""
    ctx = _live_context(_adapter())
    expr = enip_endpoint.EnipEndpoint().bpf(None, ctx.topology, ctx.spec)
    assert f"tcp and port {framing.DEFAULT_PORT}" in expr
    assert "host 127.0.0.1" in expr
    assert "enip" not in expr and "cip" not in expr


# ---- 设备侧 ----


def test_the_device_server_is_the_builtin_one_and_really_listens():
    """``describe`` 得说清后端是谁；起了监听就得真能连上并拿到应答。"""
    config = live_endpoint.DeviceConfig(
        protocol="enip", transport="tcp", listen_ip="127.0.0.1", peer_ip="127.0.0.1", port=0
    )
    server = enip_endpoint.EnipEndpoint().make_server(config)
    server.start()
    try:
        described = server.describe()
        assert described["backend"] == "icsgen 自研"
        assert described["services"] == sorted(enip_server.IMPLEMENTED_SERVICES)
        assert described["address"] == ("127.0.0.1", server._server.port)
        assert server._server.port > 0, "port=0 时得把内核真分的号报回去"
        with socket.create_connection(("127.0.0.1", server._server.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(framing.build_frame(framing.COMMAND_LIST_IDENTITY, b"", session=1))
            replies, _rest = enip_server._slice_frames(sock.recv(65535))
        assert replies, "起了监听却没答这一帧"
        assert int(framing.parse_frame(replies[0])["status"]) == 0
    finally:
        server.stop()


# ---- 异常触发表 ----


def test_a_normal_variant_is_not_touched_at_all():
    ctx = _live_context(_adapter())
    op = _op("enip.get_attribute_single")
    assert enip_endpoint._exception_trigger(op, ctx) == (op, None)


def test_an_exception_variant_pushes_the_attribute_out_of_the_object_dictionary():
    ctx = _live_context(_adapter())
    moved, trigger = enip_endpoint._exception_trigger(
        _op("enip.get_attribute_single", Variant.EXCEPTION), ctx
    )
    assert moved.params["attribute_id"] == enip_endpoint.OUT_OF_RANGE_ATTRIBUTE
    assert "0x14" in trigger["reason"] and "服务端" in trigger["reason"]
    # from 取自 catalog 缺省，不是场景里写没写这个参数
    assert trigger["params"]["attribute_id"]["from"] == 7


def test_a_tag_service_is_pushed_on_the_tag_identity_instead():
    """标签读的路径里没有属性段，顶它会凭空多出一段 —— 按标签身份顶才是这条。"""
    ctx = _live_context(_adapter())
    moved, trigger = enip_endpoint._exception_trigger(
        _op("enip.read_tag", Variant.EXCEPTION), ctx
    )
    assert moved.params["tag_id"] == enip_endpoint.UNKNOWN_TAG
    assert "attribute_id" not in moved.params
    assert "0x16" in trigger["reason"]


def test_a_cip_operation_without_anything_narrower_is_pushed_on_the_class():
    ctx = _live_context(_adapter())
    moved, trigger = enip_endpoint._exception_trigger(
        _op("enip.reset", Variant.EXCEPTION), ctx
    )
    assert moved.params["class_id"] == enip_endpoint.UNKNOWN_CLASS
    assert "0x05" in trigger["reason"]


def test_register_session_is_pushed_on_the_session_protocol_version():
    """这一帧不承载 CIP，能顶的只有封装层的会话版本 —— 看布局而不是 catalog。"""
    ctx = _live_context(_adapter())
    moved, trigger = enip_endpoint._exception_trigger(
        _op("enip.register_session", Variant.EXCEPTION), ctx
    )
    assert moved.params["version"] == enip_endpoint.UNSUPPORTED_REVISION
    assert "0x0069" in trigger["reason"]


def test_an_operation_with_nothing_to_push_is_recorded_instead_of_invented():
    ctx = _live_context(_adapter())
    op = _op("enip.list_identity", Variant.EXCEPTION)
    moved, trigger = enip_endpoint._exception_trigger(op, ctx)
    assert moved is op
    assert trigger["params"] == {}
    assert "没有可顶出异常的参数" in trigger["reason"]


def test_the_pushed_parameters_reach_the_request_bytes():
    """触发表不能只在 params 上打转：顶了就得真改帧。

    适配器把 ``op.params`` 盲并进字节里，所以这里的断言落在路径段上 ——
    不真改帧的「异常」只是个没发出去的参数。
    """
    plain = _frame_of("enip.get_attribute_single")
    moved, _ = enip_endpoint._exception_trigger(
        _op("enip.get_attribute_single", Variant.EXCEPTION), _live_context(_adapter())
    )
    pushed = _adapter().build(moved, BuildContext()).payload
    assert pushed != plain
    assert enip_endpoint.OUT_OF_RANGE_ATTRIBUTE.to_bytes(2, "little").hex() in (
        enip_endpoint._frame_facts(pushed)["path"]
    )


# ---- 外部栈的调用参数从本仓那一帧里解 ----


def test_the_stack_arguments_are_read_back_out_of_our_own_frame():
    """让端点再拼一份缺省值就是两处真相。"""
    message = bytes(enip_endpoint._cip_message(_frame_of("enip.get_attribute_single")))
    args = enip_endpoint._cip_arguments(message)
    assert args["service"] == 0x0E
    assert (args["class_code"], args["instance"], args["attribute"]) == (2, 1, 7)
    assert args["request_data"] == b""


def test_a_path_without_an_attribute_segment_is_handed_over_as_no_attribute():
    """传 0 会凭空多出一个属性段，那就不再是 Get_Attributes_All 了。"""
    message = bytes(enip_endpoint._cip_message(_frame_of("enip.get_attributes_all")))
    assert enip_endpoint._cip_arguments(message)["attribute"] == b""


def test_the_request_data_block_travels_with_the_call():
    """写服务的取值就在数据块里，丢了它就发了一个空写。"""
    message = bytes(enip_endpoint._cip_message(_frame_of("enip.set_attribute_single", value=5)))
    args = enip_endpoint._cip_arguments(message)
    assert args["service"] == 0x10
    assert args["request_data"] == struct.pack("<H", 5)


def test_a_path_without_a_class_segment_cannot_be_expressed_by_pycomm3():
    message = cip.build_request(0x0E, epath.build_path([epath.build_attribute(7)]))
    with pytest.raises(live_endpoint.LiveUnavailableError, match="解不出类与实例"):
        enip_endpoint._cip_arguments(message)


def test_a_frame_that_carries_no_cip_message_has_no_message_to_give():
    assert enip_endpoint._cip_message(_frame_of("enip.list_identity")) is None


# ---- 帧事实 ----


def test_a_request_frame_never_reports_a_general_status():
    """请求与响应共用服务码那一字节。

    拿 ``parse_reply`` 去解一份请求，会把路径的首字节读成「通用状态」，
    凭空造出一个从没发生过的错误码 —— 这一条是那个 bug 的回归锁。
    """
    facts = enip_endpoint._frame_facts(_frame_of("enip.get_attribute_single"))
    assert facts["is_response"] is False
    assert "general_status" not in facts
    assert "general_status_name" not in facts
    assert "response_data" not in facts
    assert facts["request_data"] == ""


def test_a_response_frame_reports_the_status_the_server_computed():
    device = enip_server.EnipDeviceServer(host="127.0.0.1", port=0)
    facts = enip_endpoint._frame_facts(device.handle_frame(_req_frame(0x0E, _path(2, 1, 0x0F0F))))
    assert facts["is_response"] is True
    assert facts["general_status"] == enip_server.GS_ATTRIBUTE_NOT_SUPPORTED
    assert facts["general_status_name"] == "Undefined attribute"
    assert "path" not in facts and "request_data" not in facts


def test_the_item_layout_is_recorded_for_a_send_data_frame():
    facts = enip_endpoint._frame_facts(_frame_of("enip.get_attribute_single"))
    assert facts["command"] == framing.COMMAND_SEND_RR_DATA
    assert facts["command_name"] == "SendRRData"
    assert facts["item_types"] == [framing.ITEM_UNCONNECTED_DATA]
    assert facts["interface"] == 0 and facts["timeout"] == 0xFFFF


def test_the_sender_context_is_kept_as_hex_so_the_pairing_can_be_checked():
    frame = _frame_of("enip.get_attribute_single")
    assert enip_endpoint._frame_facts(frame)["context"] == bytes(
        framing.parse_frame(frame)["context"]
    ).hex()


def test_a_frame_that_is_not_an_enip_header_at_all_is_kept_as_raw_bytes():
    assert enip_endpoint._frame_facts(b"\xff\xfe") == {"unparsed": "fffe"}


def test_a_send_data_block_that_does_not_parse_is_recorded_not_dropped():
    """项布局解不开：封装头仍是事实，得能看出是哪里断了。"""
    frame = framing.build_frame(framing.COMMAND_SEND_RR_DATA, b"\x00\x00", session=1)
    facts = enip_endpoint._frame_facts(frame)
    assert facts["command"] == framing.COMMAND_SEND_RR_DATA
    assert "send_data_unparsed" in facts
    assert "item_types" not in facts


# ---- 解释偏差 ----


def test_identical_bytes_are_not_explained_at_all():
    frame = _frame_of("enip.get_attribute_single")
    endpoint = enip_endpoint.EnipEndpoint()
    assert live_endpoint.endpoint_explain(endpoint, "request", frame, frame) == {}


def test_explain_without_an_expected_frame_leaves_a_note():
    """「本仓没有这一侧字节」与「设备答得不一样」得分开记。"""
    facts = enip_endpoint.EnipEndpoint().explain(
        "response", None, _frame_of("enip.list_identity")
    )
    assert facts == {
        "response_deviation": "本仓没有这一侧的预期字节，只记录链路上实际抓到的"
    }


def test_explain_says_nothing_when_nothing_was_observed():
    frame = _frame_of("enip.list_identity")
    assert enip_endpoint.EnipEndpoint().explain("request", frame, None) == {}


def _with_context(frame: bytes, context: bytes) -> bytes:
    head = framing.parse_frame(frame)
    return framing.build_frame(
        int(head["command"]),
        _payload_of(frame),
        session=int(head["session"]),
        context=context,
        status=int(head["status"]),
    )


def _with_cip_message(frame: bytes, message: bytes) -> bytes:
    """只换掉承载 CIP 的那一个项，其余项与封装头原样保留。"""
    head = framing.parse_frame(frame)
    info = framing.parse_send_data(_payload_of(frame))
    items = [
        (
            int(item["type_id"]),
            message
            if int(item["type_id"]) in enip_server.CIP_ITEM_TYPES
            else bytes(item["data"]),
        )
        for item in info["items"]
    ]
    body = enip_server.build_send_data_payload(
        items, interface=int(info["interface"]), timeout=int(info["timeout"])
    )
    return framing.build_frame(
        int(head["command"]),
        body,
        session=int(head["session"]),
        context=bytes(head["context"]),
        status=int(head["status"]),
    )


def test_a_context_only_difference_is_blamed_on_the_stack():
    frame = _frame_of("enip.get_attribute_single")
    facts = enip_endpoint.EnipEndpoint().explain(
        "request", frame, _with_context(frame, b"_pycomm_")
    )
    assert facts["request_encap_matches"] is True
    assert facts["request_cip_matches"] is True
    assert facts["request_deviation"] == "CIP 消息一字不差，只有发送上下文由 pycomm3 自己编"


def test_a_segment_width_difference_is_pointed_at_the_path_not_at_the_semantics():
    """同一个类号写成 8 位段还是 16 位段，是 pycomm3 的选段规则，不是语义偏差。"""
    frame = _frame_of("enip.get_attribute_single")
    wide_class = epath._logical(epath.KIND_CLASS, 2, 16)  # 21000200；本仓走 8 位段 2002
    other = epath.build_path([wide_class, epath.build_instance(1), epath.build_attribute(7)])
    swapped = _with_cip_message(frame, cip.build_request(0x0E, other))
    facts = enip_endpoint.EnipEndpoint().explain("request", frame, swapped)
    assert facts["request_cip_matches"] is False
    assert facts["request_deviation"].startswith("路径段不同")
    assert "8 位段还是 16 位段" in facts["request_deviation"]


def test_a_different_general_status_is_named_with_its_meaning():
    want = _rr(cip.build_reply(0x0E, 0, data=b"\x01\x00"), session=1)
    got = _rr(cip.build_reply(0x0E, enip_server.GS_SERVICE_NOT_SUPPORTED), session=1)
    facts = enip_endpoint.EnipEndpoint().explain("response", want, got)
    deviation = facts["response_deviation"]
    assert deviation.startswith("CIP 通用状态不同")
    # 状态码名取自本仓自己的表（0x08 在 ODVA 里叫 Bad Service）
    assert "08（" + cip.general_status_name(0x08) + "）" in deviation


def test_the_response_data_difference_is_blamed_on_the_synthetic_layout():
    """通用状态一致、数据块不同 —— 就是模块开头登记的那两条布局偏差。"""
    want = _rr(cip.build_reply(0x0E, 0, data=b"\x09\x00"), session=1)
    got = _rr(cip.build_reply(0x0E, 0, data=b"\x01\x00"), session=1)
    facts = enip_endpoint.EnipEndpoint().explain("response", want, got)
    assert "本仓的合成应答与真设备不完全对齐" in facts["response_deviation"]


def test_a_matching_answer_says_so_in_one_sentence():
    frame = _rr(cip.build_reply(0x0E, 0, data=b"\x01\x00"), session=1)
    facts = enip_endpoint.EnipEndpoint().explain("response", frame, frame)
    assert facts["response_deviation"] == "CIP 应答一字不差"


def test_an_encapsulation_command_difference_wins_over_everything_else():
    want = _frame_of("enip.get_attribute_single")
    got = _frame_of("enip.list_identity")
    facts = enip_endpoint.EnipEndpoint().explain("request", want, got)
    assert facts["request_encap_matches"] is False
    assert facts["request_deviation"].startswith("封装命令不同")


def test_a_query_answer_is_not_judged_against_a_fabricated_cip_expectation():
    """封装层查询本仓没有 CIP 预期：话要落在「本仓没逐项预期」上。"""
    want = _frame_of("enip.list_identity")
    got = framing.build_frame(
        framing.COMMAND_LIST_IDENTITY,
        framing.build_list_identity_reply(),
        session=1,
        context=bytes(framing.parse_frame(want)["context"]),
    )
    facts = enip_endpoint.EnipEndpoint().explain("response", want, got)
    assert facts["response_deviation"] == "封装层查询的应答由服务端给，本仓没有逐项的预期字节"


# ---- pycomm3 客户端（打桩）----


class _FakeRegister:
    def __init__(self, version, options):
        self.version = version
        self.options = options


class _FakeIdentity:
    def __init__(self):
        pass


class _FakeDriver:
    """只记录调用形状：本测试要校的是端点怎么选 API，不是 pycomm3 自干什么。"""

    def __init__(self):
        self.generic: list[dict] = []
        self.sent: list[object] = []
        self.opened = 0
        self.closed = 0

    def open(self):
        self.opened += 1

    def close(self):
        self.closed += 1

    def generic_message(self, **kwargs):
        self.generic.append(kwargs)
        return kwargs

    def send(self, packet):
        self.sent.append(packet)
        return packet


def _fake_stack(monkeypatch, driver=None):
    driver = driver or _FakeDriver()
    monkeypatch.setattr(
        enip_endpoint,
        "_import_pycomm3",
        lambda: (lambda *args, **kwargs: driver, _FakeIdentity, _FakeRegister),
    )
    return driver


def _stack_client(monkeypatch, driver=None):
    ctx = _live_context(_adapter())
    client = enip_endpoint._StackClient(ctx)
    client._driver = _fake_stack(monkeypatch, driver)
    return client, ctx


def test_the_cip_operations_go_out_as_an_ucmm_generic_message(monkeypatch):
    """``connected=True`` 会先做一遍 ForwardOpen。

    那趟前置握手落进抓包窗口就成了「一个窗口两个操作」，所以只能走 UCMM。
    """
    client, ctx = _stack_client(monkeypatch)
    driver = client._driver
    client.exchange(_op("enip.get_attribute_single"), ctx)
    assert len(driver.generic) == 1
    call = driver.generic[0]
    assert call["connected"] is False and call["route_path"] is False
    assert call["service"] == 0x0E
    assert (call["class_code"], call["instance"], call["attribute"]) == (2, 1, 7)


def test_the_stack_client_leaves_the_request_bytes_to_the_capture(monkeypatch):
    """外部栈编了什么不必声明，链路上那份才是事实源。"""
    client, ctx = _stack_client(monkeypatch)
    assert client.exchange(_op("enip.get_attribute_single"), ctx).request is None


def test_the_two_encapsulation_packets_use_the_ready_made_classes(monkeypatch):
    client, ctx = _stack_client(monkeypatch)
    driver = client._driver
    client.exchange(_op("enip.list_identity"), ctx)
    client.exchange(_op("enip.register_session"), ctx)
    assert [type(packet).__name__ for packet in driver.sent] == [
        "_FakeIdentity",
        "_FakeRegister",
    ]
    assert driver.generic == []


def test_the_register_session_values_come_from_our_own_frame(monkeypatch):
    """catalog 没把版本声明成参数，顶过的版本只在本仓那一帧的字节里看得见。"""
    client, ctx = _stack_client(monkeypatch)
    client.exchange(_op("enip.register_session", Variant.EXCEPTION), ctx)
    packet = client._driver.sent[0]
    assert struct.unpack("<H", packet.version)[0] == enip_endpoint.UNSUPPORTED_REVISION
    assert struct.unpack("<H", packet.options)[0] == 0


def test_an_exception_trigger_is_recorded_on_the_metadata(monkeypatch):
    client, ctx = _stack_client(monkeypatch)
    result = client.exchange(_op("enip.get_attribute_single", Variant.EXCEPTION), ctx)
    assert result.metadata["live_level"] == "stack"
    assert result.metadata["exception_trigger"]["params"]["attribute_id"]["to"] == 0x0F0F


def test_a_frame_without_a_cip_message_is_refused_before_sending(monkeypatch):
    """硬发出去就成了另一个操作 —— 宁可报错。"""
    client, ctx = _stack_client(monkeypatch, driver=_FakeDriver())
    with pytest.raises(live_endpoint.LiveUnavailableError, match="没有可承载的 CIP 消息"):
        client.exchange(_op("enip.list_services"), ctx)


def test_a_driver_error_is_recorded_instead_of_dropping_the_window(monkeypatch):
    """服务端报错也是真交互：窗口里的字节要留下，异常换成一条 note。"""

    class _Boom(_FakeDriver):
        def generic_message(self, **kwargs):
            raise RuntimeError("目标拒绝")

    client, ctx = _stack_client(monkeypatch, driver=_Boom())
    result = client.exchange(_op("enip.get_attribute_single"), ctx)
    assert "pycomm3 报 RuntimeError: 目标拒绝" == result.note
    assert result.metadata["stack_error"].startswith("RuntimeError: 目标拒绝")
    assert "stack_response" not in result.metadata
    assert result.request is None, "窗口不能丢：抓下来的字节仍是这一问的全部事实"


def test_a_failed_pycomm3_open_is_turned_into_a_live_error(monkeypatch):
    def boom(*args, **kwargs):
        raise ConnectionRefusedError("没人听")

    monkeypatch.setattr(
        enip_endpoint, "_import_pycomm3", lambda: (boom, _FakeIdentity, _FakeRegister)
    )
    client = enip_endpoint._StackClient(_live_context(_adapter()))
    with pytest.raises(live_endpoint.LiveUnavailableError, match="pycomm3 连不上"):
        client.connect()


def test_a_failing_driver_close_does_not_break_the_teardown():
    class _Boom(_FakeDriver):
        def close(self):
            raise OSError("已经断了")

    client = enip_endpoint._StackClient(_live_context(_adapter()))
    driver = _Boom()
    client._driver = driver
    client.close()
    assert client._driver is None


def test_a_missing_pycomm3_is_reported_as_an_installable_dependency(monkeypatch):
    monkeypatch.setitem(sys.modules, "pycomm3", None)
    with pytest.raises(live_endpoint.LiveUnavailableError, match=r"icsgen\[live\]"):
        enip_endpoint._import_pycomm3()


# ---- 本仓 codec + 裸套接字（二级降级）----


class _FakeSock:
    """只记写了什么：这一侧要校的是端点怎么走这一问一答。"""

    def __init__(self):
        self.written: list[bytes] = []

    def sendall(self, data):
        self.written.append(data)

    def recv(self, size):
        raise AssertionError("本例不该等到应答")

    def shutdown(self, how):
        pass

    def close(self):
        pass


def _codec_client():
    """一个已经「连上」的二级客户端：不真开套接字，只看它怎么走这一问一答。"""
    ctx = _live_context(_adapter())
    client = enip_endpoint._CodecClient(ctx)
    client._sock = _FakeSock()
    return client, client._sock


def test_driving_the_codec_client_before_connect_says_so():
    client = enip_endpoint._CodecClient(_live_context(_adapter()))
    with pytest.raises(live_endpoint.LiveUnavailableError, match="还没建立"):
        client.exchange(_op("enip.get_attribute_single"), client.ctx)


def test_the_codec_client_puts_our_own_bytes_on_the_wire(monkeypatch):
    """二级降级的请求就是本仓 codec 那一份字节 —— 与抓包窗口里的应当一致。"""
    client, sock = _codec_client()
    frame = _adapter().build(_op("enip.get_attribute_single"), client.ctx.build).payload
    answer = _rr(cip.build_reply(0x0E, 0, data=b"\x01\x00"), session=1)
    monkeypatch.setattr(enip_endpoint, "_recv_frame", lambda _sock: answer)
    result = client.exchange(_op("enip.get_attribute_single"), client.ctx)
    assert sock.written == [frame]
    assert result.request == frame
    assert result.metadata["live_level"] == "codec"


def test_a_silent_server_is_recorded_without_losing_the_request(monkeypatch):
    """等满上限就是服务端对这一帧不回话，而不是链路慢。"""

    def silence(sock):
        raise TimeoutError("等满上限也没等到")

    client, sock = _codec_client()
    monkeypatch.setattr(enip_endpoint, "_recv_frame", silence)
    result = client.exchange(_op("enip.get_attribute_single"), client.ctx)
    assert result.request == sock.written[0]
    assert result.metadata["server_silent"] is True
    assert "没给出可解析的应答" in result.note


def test_a_peer_that_hangs_up_is_recorded_the_same_way(monkeypatch):
    def hang_up(sock):
        raise ValueError("连接被对端关闭，没有等到应答")

    client, _sock = _codec_client()
    monkeypatch.setattr(enip_endpoint, "_recv_frame", hang_up)
    result = client.exchange(_op("enip.get_attribute_single"), client.ctx)
    assert result.metadata["server_silent"] is True


def test_an_operation_that_should_not_be_answered_is_not_waited_for(monkeypatch):
    """``expect_response: false`` 的操作不能拿 RESPONSE_TIMEOUT 去堵会话。"""
    client, sock = _codec_client()

    def never(sock):
        raise AssertionError("这一帧不该等应答")

    monkeypatch.setattr(enip_endpoint, "_recv_frame", never)
    op = Operation(op="enip.unregister_session", expect_response=False)
    result = client.exchange(op, client.ctx)
    assert result.request == sock.written[0]
    assert "server_silent" not in result.metadata


def test_the_codec_client_records_the_shape_of_the_answer(monkeypatch):
    reply = _rr(cip.build_reply(0x0E, enip_server.GS_ATTRIBUTE_NOT_SUPPORTED), session=1)
    client, _sock = _codec_client()
    monkeypatch.setattr(enip_endpoint, "_recv_frame", lambda _sock: reply)
    metadata = client.exchange(_op("enip.get_attribute_single"), client.ctx).metadata
    assert metadata["response_command"] == framing.COMMAND_SEND_RR_DATA
    assert metadata["response_general_status"] == enip_server.GS_ATTRIBUTE_NOT_SUPPORTED
    assert metadata["response_is_response"] is True
    assert metadata["response_general_status_name"] == cip.general_status_name(
        enip_server.GS_ATTRIBUTE_NOT_SUPPORTED
    )


def test_a_dead_port_names_the_address_that_was_tried():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    dead = probe.getsockname()[1]
    probe.close()
    client = enip_endpoint._CodecClient(_live_context(_adapter(), dport=dead))
    with pytest.raises(live_endpoint.LiveUnavailableError, match=f"连不上 127.0.0.1:{dead}"):
        client.connect()


def test_the_codec_client_close_is_idempotent():
    client, _sock = _codec_client()
    client.close()
    assert client._sock is None
    client.close()


# ---- 收帧与取值形态 ----


def test_recv_frame_stops_at_the_encapsulation_boundary():
    """粘两帧一起发，只能取回第一帧 —— 下一问的应答不能算进这个窗口。"""
    first = _rr(cip.build_reply(0x0E, 0, data=b"\x01\x00"), session=1)
    second = _rr(cip.build_reply(0x01, 0, data=b"\x02\x00"), session=1)
    left, right = socket.socketpair()
    try:
        right.sendall(first + second)
        assert enip_endpoint._recv_frame(left) == first
    finally:
        left.close()
        right.close()


def test_recv_frame_does_not_invent_a_frame_from_a_closed_connection():
    left, right = socket.socketpair()
    right.close()
    try:
        with pytest.raises(ValueError, match="连接被对端关闭"):
            enip_endpoint._recv_frame(left)
    finally:
        left.close()


def test_register_values_fall_back_to_the_layout_defaults():
    """解不出就回布局缺省（版本 1、选项 0），不拿半截字节当版本。"""
    assert enip_endpoint._register_values(b"\xff\xfe") == (1, 0)
    short = framing.build_frame(framing.COMMAND_REGISTER_SESSION, b"\x01")
    assert enip_endpoint._register_values(short) == (1, 0)
    assert enip_endpoint._register_values(_frame_of("enip.register_session")) == (1, 0)


def test_value_shape_reads_both_return_shapes_of_the_external_stack():
    """``generic_message`` 返回 Tag，``send`` 返回响应包 —— 两种都要看得懂。"""

    class Tag:
        value = b"\x05\x00"
        error = None

    class Packet:
        value = None
        error = "Bad service"

    assert enip_endpoint._value_shape(Tag()) == "Tag value=0500"
    assert enip_endpoint._value_shape(Packet()) == "Packet error=Bad service"


def test_value_shape_does_not_run_away_with_a_huge_dump():
    class Blob:
        value = b"\x00" * 4096
        error = None

    assert len(enip_endpoint._value_shape(Blob())) <= 200
