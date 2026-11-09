"""CIP 的 EPATH：路径段的构造与解析。

段族由类型字节的高 3 位给出：端口 ``0x00``、逻辑 ``0x20``、网络 ``0x40``、
符号 ``0x60``、数据 ``0x80``。逻辑段的类型字节里，位 3-2 是段的种类（类 /
实例 / 成员 / 连接点 / 属性 / 特殊 / 服务 id），位 1-0 是取值的宽度
（8 位 / 16 位 / 32 位）。

逻辑段采用 ODVA 的**非紧凑形式**：每个段的取值从字边界开始 —— 8 位段是
「类型字节 | 取值」，16 位段是「类型字节 | 补齐字节 | 取值」，32 位段是
「类型字节 | 补齐字节 | 取值」。这与 Wireshark ``packet-cip.c`` 的
``dissect_cia``（``packed=false`` 分支）逐字节一致，也让实例号稳定落在
CIP 体内的偏移 6（``INSTANCE_OFFSET``）。
"""

from __future__ import annotations

from typing import Iterable

#: 段族（类型字节的高 3 位）
FAMILY_PORT = 0x00
FAMILY_LOGICAL = 0x20
FAMILY_NETWORK = 0x40
FAMILY_SYMBOLIC = 0x60
FAMILY_DATA = 0x80

#: 逻辑段的种类（类型字节的位 3-2）
KIND_CLASS = 0x00
KIND_INSTANCE = 0x04
KIND_MEMBER = 0x08
KIND_CONNECTION_POINT = 0x0C
KIND_ATTRIBUTE = 0x10
KIND_SPECIAL = 0x14
KIND_SERVICE_ID = 0x18

#: 逻辑段的取值宽度（类型字节的位 1-0）
FORMAT_8 = 0x00
FORMAT_16 = 0x01
FORMAT_32 = 0x02

#: 数据段的子类型（类型字节的低 5 位）
DATA_SEG_SIMPLE = 0x00
DATA_SEG_SYMBOL = 0x11

#: 种类 → 名字
KIND_NAMES: dict[int, str] = {
    KIND_CLASS: "class",
    KIND_INSTANCE: "instance",
    KIND_MEMBER: "member",
    KIND_CONNECTION_POINT: "connection_point",
    KIND_ATTRIBUTE: "attribute",
    KIND_SPECIAL: "special",
    KIND_SERVICE_ID: "service_id",
}

#: 实例号在 CIP 请求体内的偏移（非紧凑形式下路径以「类段 | 实例段」开头）
INSTANCE_OFFSET = 6


def _logical(kind: int, value: int, width: int) -> bytes:
    """构造一个逻辑段（非紧凑形式）。"""
    if width == 8:
        return bytes([FAMILY_LOGICAL | kind | FORMAT_8, value & 0xFF])
    if width == 16:
        head = bytes([FAMILY_LOGICAL | kind | FORMAT_16, 0x00])
        return head + (value & 0xFFFF).to_bytes(2, "little")
    if width == 32:
        head = bytes([FAMILY_LOGICAL | kind | FORMAT_32, 0x00])
        return head + (value & 0xFFFFFFFF).to_bytes(4, "little")
    raise ValueError(f"逻辑段的宽度只能是 8 / 16 / 32，实际 {width}")


def build_class(class_id: int) -> bytes:
    """类段（8 位）。"""
    return _logical(KIND_CLASS, class_id, 8)


def build_instance(instance_id: int) -> bytes:
    """实例段（16 位）。"""
    return _logical(KIND_INSTANCE, instance_id, 16)


def build_attribute(attribute_id: int) -> bytes:
    """属性段（16 位）。"""
    return _logical(KIND_ATTRIBUTE, attribute_id, 16)


def build_member(member_id: int) -> bytes:
    """成员段（16 位）。"""
    return _logical(KIND_MEMBER, member_id, 16)


def build_connection_point(point_id: int) -> bytes:
    """连接点段（16 位）。"""
    return _logical(KIND_CONNECTION_POINT, point_id, 16)


def build_service_id(service_id: int) -> bytes:
    """服务 id 段（只有 8 位形式）。"""
    return bytes([FAMILY_LOGICAL | KIND_SERVICE_ID, service_id & 0xFF])


def build_port(port: int) -> bytes:
    """端口段：类型字节低 4 位是端口号，后跟 1 个链路地址字节。"""
    return bytes([FAMILY_PORT | (port & 0x0F), 0x00])


def build_data(value: bytes) -> bytes:
    """简单数据段：长度按字计。"""
    if len(value) % 2 != 0:
        raise ValueError(f"简单数据段的数据必须是偶数字节，实际 {len(value)}")
    return bytes([FAMILY_DATA, len(value) // 2]) + value


def build_symbol(name: bytes) -> bytes:
    """简单符号段：类型字节低 5 位是名字长度（1..31）。"""
    if not 1 <= len(name) <= 31:
        raise ValueError(f"简单符号段的名字长度必须在 1..31 之间，实际 {len(name)}")
    return bytes([FAMILY_SYMBOLIC | len(name)]) + name


def build_extended_symbol(name: bytes) -> bytes:
    """ANSI 扩展符号段：类型字节 | 长度字节 | 名字 | 补齐字节。"""
    out = bytes([FAMILY_DATA | DATA_SEG_SYMBOL, len(name)]) + name
    if len(name) % 2:
        out += b"\x00"
    return out


def build_path(segments: Iterable[bytes]) -> bytes:
    """把若干段拼成一条路径。"""
    return b"".join(segments)


def _parse_logical(data: bytes, offset: int) -> tuple[dict, int]:
    """解析一个逻辑段，返回（段描述，消耗的字节数）。"""
    type_byte = data[offset]
    kind = type_byte & 0x1C
    fmt = type_byte & 0x03
    if kind not in KIND_NAMES:
        # 0x1C 是 ODVA 定义的扩展逻辑段（Extended Logical Segment），
        # 本期不实现 —— 必须报 ValueError，不能漏出裸 KeyError
        # （那会让调用方误以为是别处的错误）。
        raise ValueError(f"不支持的逻辑段种类 {kind:#04x}")
    if kind == KIND_SERVICE_ID:
        return (
            {"family": "logical", "kind": "service_id", "width": 8, "value": data[offset + 1]},
            2,
        )
    if fmt == FORMAT_8:
        return (
            {"family": "logical", "kind": KIND_NAMES[kind], "width": 8, "value": data[offset + 1]},
            2,
        )
    if fmt == FORMAT_16:
        value = int.from_bytes(data[offset + 2 : offset + 4], "little")
        return ({"family": "logical", "kind": KIND_NAMES[kind], "width": 16, "value": value}, 4)
    if fmt == FORMAT_32:
        value = int.from_bytes(data[offset + 2 : offset + 6], "little")
        return ({"family": "logical", "kind": KIND_NAMES[kind], "width": 32, "value": value}, 6)
    raise ValueError(f"未知的逻辑段格式位 {fmt:#04x}")


def parse_path(data: bytes) -> list[dict]:
    """把一条路径拆成若干段描述。"""
    segments: list[dict] = []
    offset = 0
    while offset < len(data):
        type_byte = data[offset]
        family = type_byte & 0xE0
        if family == FAMILY_LOGICAL:
            segment, size = _parse_logical(data, offset)
            segments.append(segment)
            offset += size
        elif family == FAMILY_PORT:
            segments.append({"family": "port", "port": type_byte & 0x0F})
            offset += 2
        elif family == FAMILY_DATA:
            sub = type_byte & 0x1F
            size = data[offset + 1]
            if sub == DATA_SEG_SIMPLE:
                payload = data[offset + 2 : offset + 2 + size * 2]
                segments.append(
                    {"family": "data", "kind": "simple", "length": size * 2, "value": payload}
                )
                offset += 2 + size * 2
            elif sub == DATA_SEG_SYMBOL:
                payload = data[offset + 2 : offset + 2 + size]
                segments.append(
                    {
                        "family": "data",
                        "kind": "extended_symbol",
                        "length": size,
                        "value": payload,
                    }
                )
                offset += 2 + size + (size % 2)
            else:
                raise ValueError(f"未知的数据段子类型 {sub:#04x}")
        elif family == FAMILY_SYMBOLIC:
            size = type_byte & 0x1F
            segments.append(
                {"family": "symbolic", "kind": "symbol", "length": size, "value": data[offset + 1 : offset + 1 + size]}
            )
            offset += 1 + size
        elif family == FAMILY_NETWORK:
            raise ValueError("网络段尚未实现 —— 本期的路径只用逻辑段、符号段与数据段")
        else:
            raise ValueError(f"未知的路径段族 {family:#04x}")
    return segments
