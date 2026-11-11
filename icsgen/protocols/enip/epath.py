"""CIP 的 EPATH：路径段的构造与解析。

段族由类型字节的高 3 位给出：端口 ``0x00``、逻辑 ``0x20``、网络 ``0x40``、
符号 ``0x60``、数据 ``0x80``。逻辑段的类型字节里，**位 4-2 是段的种类**
（3 位：位 4 是「特殊段」标志，位 3-2 是 2 位的类 / 实例 / 成员 / 连接点；
完整取值 类 ``0x00`` / 实例 ``0x04`` / 成员 ``0x08`` / 连接点 ``0x0C`` /
属性 ``0x10`` / 特殊 ``0x14`` / 服务 id ``0x18`` / 扩展逻辑段 ``0x1C``），
位 1-0 是取值的宽度（8 位 / 16 位 / 32 位）。

其中 ``0x14``（特殊段）在 ODVA 里是 **Electronic Key Segment** —— 结构是
「类型字节 | key_format | vendor_id(2) | device_type(2) | major_rev |
minor_rev | …」，**变长**，与普通逻辑段的「类型字节 + 取值」结构无关
（Wireshark ``packet-cip.c`` 走 ``dissect_segment_logical_special``）。本仓
把它当普通逻辑段解析会**静默错分段**，因此显式拒绝。

逻辑段采用 ODVA 的**非紧凑形式**：每个段的取值从字边界开始 —— 8 位段是
「类型字节 | 取值」，16 位段是「类型字节 | 补齐字节 | 取值」，32 位段是
「类型字节 | 补齐字节 | 取值」。这与 Wireshark ``packet-cip.c`` 的
``dissect_cia``（``packed=false`` 分支）逐字节一致，也让实例号稳定落在
CIP 体内的偏移 6（``INSTANCE_OFFSET``）。

**值域与长度的契约（构造侧先校验后掩码，解析侧先校验后取值）：**

- 构造侧：段类型字节的宽度位**声明**了取值占多少位，取值必须装得下 ——
  装不下是协议错误，不是「取低位」。掩码是**编码**步骤（把取值塞进声明的
  宽度里），校验是**受理**步骤（取值越界就报错）。两者分开做。
- 解析侧：``parse_path`` **绝不返回编造出来的取值**。段被截断（声明的长度
  大于实际剩余）时报 ``ValueError``，不静默补零、不返回短一截的载荷。
  对**结构不认识**的段（网络段、扩展逻辑段、未知数据子类型、未知段族）
  同样报 ``ValueError``。
"""

from __future__ import annotations

from typing import Iterable

#: 段族（类型字节的高 3 位）
FAMILY_PORT = 0x00
FAMILY_LOGICAL = 0x20
FAMILY_NETWORK = 0x40
FAMILY_SYMBOLIC = 0x60
FAMILY_DATA = 0x80

#: 逻辑段的种类（类型字节的位 4-2 —— 位 4 是「特殊段」标志，位 3-2 是 2 位的类 / 实例 / 成员 / 连接点）
KIND_CLASS = 0x00
KIND_INSTANCE = 0x04
KIND_MEMBER = 0x08
KIND_CONNECTION_POINT = 0x0C
KIND_ATTRIBUTE = 0x10
#: 特殊段 —— ODVA 定义为 Electronic Key Segment，结构与普通逻辑段无关，本期不实现
KIND_SPECIAL = 0x14
KIND_SERVICE_ID = 0x18
#: 扩展逻辑段 —— ODVA 定义但本期不实现（真实 Logix 的标签路径用它）
KIND_EXT_LOGICAL = 0x1C

#: 逻辑段的取值宽度（类型字节的位 1-0）
FORMAT_8 = 0x00
FORMAT_16 = 0x01
FORMAT_32 = 0x02

#: 格式位 → 该段的总长度（类型字节 + 补齐字节 + 取值）
_SEGMENT_LENGTH = {FORMAT_8: 2, FORMAT_16: 4, FORMAT_32: 6}

#: 格式位 → 取值的位宽（用于错误消息）
_FORMAT_BITS = {FORMAT_8: 8, FORMAT_16: 16, FORMAT_32: 32}

#: 数据段的子类型（类型字节的低 5 位）
DATA_SEG_SIMPLE = 0x00
DATA_SEG_SYMBOL = 0x11

#: 种类 → 名字
#:
#: 注意 ``KIND_SPECIAL``（``0x14``）**不在**这张表里 —— 它是 ODVA 的
#: Electronic Key Segment，结构与普通逻辑段无关；把它列进来会让
#: ``parse_path`` 把它当普通逻辑段解析（**静默错分段**）。它由
#: ``_parse_logical`` 的显式分支拦下。
KIND_NAMES: dict[int, str] = {
    KIND_CLASS: "class",
    KIND_INSTANCE: "instance",
    KIND_MEMBER: "member",
    KIND_CONNECTION_POINT: "connection_point",
    KIND_ATTRIBUTE: "attribute",
    KIND_SERVICE_ID: "service_id",
}

#: 实例号在 CIP 请求体内的偏移（非紧凑形式下路径以「类段 | 实例段」开头）
INSTANCE_OFFSET = 6


def _logical(kind: int, value: int, width: int) -> bytes:
    """构造一个逻辑段（非紧凑形式）。

    **先校验后掩码**：段类型字节的宽度位声明了取值占多少位，取值必须装得下
    —— 装不下是协议错误，不是「取低位」。掩码是**编码**步骤（把取值塞进
    声明的宽度里），校验是**受理**步骤（取值越界就报错）。两件事分开做，
    既保留位标志的正当用法，又拦住越界值被静默改写成另一个合法取值。
    """
    if width not in (8, 16, 32):
        raise ValueError(f"逻辑段的宽度只能是 8 / 16 / 32，实际 {width}")
    high = (1 << width) - 1
    if not 0 <= value <= high:
        raise ValueError(f"逻辑段取值越界：{value}（取值 0..{high}）")
    if width == 8:
        return bytes([FAMILY_LOGICAL | kind | FORMAT_8, value & 0xFF])
    if width == 16:
        head = bytes([FAMILY_LOGICAL | kind | FORMAT_16, 0x00])
        return head + (value & 0xFFFF).to_bytes(2, "little")
    head = bytes([FAMILY_LOGICAL | kind | FORMAT_32, 0x00])
    return head + (value & 0xFFFFFFFF).to_bytes(4, "little")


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
    if not 0 <= service_id <= 0xFF:
        raise ValueError(f"服务 id 越界：{service_id}（取值 0..255）")
    return bytes([FAMILY_LOGICAL | KIND_SERVICE_ID, service_id & 0xFF])


def build_port(port: int) -> bytes:
    """端口段：类型字节低 4 位是端口号，后跟 1 个链路地址字节。

    端口号占类型字节的位 0-3（Wireshark 的 ``CI_PORT_SEG_PORT_ID_MASK 0x0F``），
    取值必须在 0..15。ODVA 的扩展端口形式（类型字节位 4 的
    ``CI_PORT_SEG_EX_LINK_ADDRESS 0x10``）本期不实现 —— 端口号 >= 16 时
    **明确报错**，不静默砍成 0（砍成 0 会把「越界」伪装成「端口 0」）。
    """
    if not 0 <= port <= 0x0F:
        raise ValueError(f"端口号越界：{port}（取值 0..15）")
    return bytes([FAMILY_PORT | (port & 0x0F), 0x00])


def build_data(value: bytes) -> bytes:
    """简单数据段：长度按字计。

    **长度字段有显式的域校验**：长度字节是 1 字节，最多 255 字（510 字节）。
    没有这道校验时越界只会撞上 ``bytes()`` 构造器的内建报错
    （「bytes must be in range(0, 256)」）—— 类型对，但消息既没说哪个段、
    也没说声明多少、实际多少。显式校验让消息与本模块其它段级消息一致。
    """
    if len(value) % 2 != 0:
        raise ValueError(f"简单数据段的数据必须是偶数字节，实际 {len(value)}")
    if len(value) // 2 > 0xFF:
        raise ValueError(
            f"简单数据段的长度字节最多 255（510 字节），实际 {len(value) // 2} 字"
        )
    return bytes([FAMILY_DATA, len(value) // 2]) + value


def build_symbol(name: bytes) -> bytes:
    """简单符号段：类型字节低 5 位是名字长度（1..31）。"""
    if not 1 <= len(name) <= 31:
        raise ValueError(f"简单符号段的名字长度必须在 1..31 之间，实际 {len(name)}")
    return bytes([FAMILY_SYMBOLIC | len(name)]) + name


def build_extended_symbol(name: bytes) -> bytes:
    """ANSI 扩展符号段：类型字节 | 长度字节 | 名字 | 补齐字节。

    **长度字段有显式的域校验**：长度字节是 1 字节，名字最长 255 字节。
    与 ``build_data`` 同理 —— 不显式校验就只会撞上 ``bytes()`` 构造器的内建
    报错，消息不可读。
    """
    if len(name) > 0xFF:
        raise ValueError(
            f"扩展符号段的长度字节最多 255，实际 {len(name)} 字节"
        )
    out = bytes([FAMILY_DATA | DATA_SEG_SYMBOL, len(name)]) + name
    if len(name) % 2:
        out += b"\x00"
    return out


def build_path(segments: Iterable[bytes]) -> bytes:
    """把若干段拼成一条路径。"""
    return b"".join(segments)


def _parse_logical(data: bytes, offset: int) -> tuple[dict, int]:
    """解析一个逻辑段，返回（段描述，消耗的字节数）。

    **先校验后取值**：段类型字节的宽度位声明了取值占多少位，取值前先确认
    这一段在数据里是**完整**的 —— 不足就报 ``ValueError``，不用短切片补零
    编造出一个取值。
    """
    type_byte = data[offset]
    kind = type_byte & 0x1C
    fmt = type_byte & 0x03
    if kind == KIND_EXT_LOGICAL:
        # 0x1C 是 ODVA 定义的扩展逻辑段（Extended Logical Segment），**不是**
        # 未分配的位模式 —— 真实 Logix 的标签路径就用它。错误消息要说清这一点，
        # 调用方才能分辨「保留」与「已定义但本期没做」。
        raise ValueError(
            "扩展逻辑段（Extended Logical Segment，ODVA 定义）本期不实现：0x1c"
        )
    if kind == KIND_SPECIAL:
        # 0x14 在 ODVA 里是 **Electronic Key Segment** —— 结构是
        # 「类型字节 | key_format | vendor_id(2) | device_type(2) | major_rev |
        # minor_rev | …」，**变长**，与普通逻辑段的「类型字节 + 取值」结构完全
        # 无关（Wireshark 走 dissect_segment_logical_special）。把它当普通逻辑段
        # 解析会**静默错分段**：同一串字节本仓会解析出「8 位特殊逻辑段 + 一个
        # 端口段」，而真实语义根本不是这样。因此显式拒绝，与 0x1C 同等对待。
        raise ValueError(
            "特殊逻辑段（Electronic Key Segment，ODVA 定义）本期不实现：0x14"
        )
    if kind not in KIND_NAMES:
        raise ValueError(f"不支持的逻辑段种类 {kind:#04x}")
    if fmt not in _FORMAT_BITS:
        raise ValueError(f"未知的逻辑段格式位 {fmt:#04x}")
    if kind == KIND_SERVICE_ID and fmt != FORMAT_8:
        # ODVA 定义了 8 / 16 / 32 位三种服务 id 段（0x38 / 0x39 / 0x3A），
        # 本期只实现 8 位 —— 其余**显式拒绝**，不能静默错分段。
        raise ValueError(
            f"服务 id 段的 {_FORMAT_BITS[fmt]} 位形式本期不实现（只有 8 位形式）"
        )

    need = _SEGMENT_LENGTH[fmt]
    available = len(data) - offset
    if available < need:
        raise ValueError(
            f"逻辑段被截断：声明 {need} 字节，实际只剩 {available} 字节"
        )

    if fmt == FORMAT_8:
        return (
            {"family": "logical", "kind": KIND_NAMES[kind], "width": 8, "value": data[offset + 1]},
            2,
        )
    if fmt == FORMAT_16:
        value = int.from_bytes(data[offset + 2 : offset + 4], "little")
        return ({"family": "logical", "kind": KIND_NAMES[kind], "width": 16, "value": value}, 4)
    value = int.from_bytes(data[offset + 2 : offset + 6], "little")
    return ({"family": "logical", "kind": KIND_NAMES[kind], "width": 32, "value": value}, 6)


def parse_path(data: bytes) -> list[dict]:
    """把一条路径拆成若干段描述。

    **绝不返回编造出来的取值**：段被截断（声明的长度大于实际剩余）时报
    ``ValueError``，不静默补零、不返回短一截的载荷。对**结构不认识**的段
    （网络段、扩展逻辑段、未知数据子类型、未知段族）同样报 ``ValueError``。
    """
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
            if len(data) - offset < 2:
                raise ValueError(
                    f"端口段被截断：声明 2 字节，实际只剩 {len(data) - offset} 字节"
                )
            segments.append({"family": "port", "port": type_byte & 0x0F})
            offset += 2
        elif family == FAMILY_DATA:
            sub = type_byte & 0x1F
            if len(data) - offset < 2:
                raise ValueError(
                    f"数据段被截断：声明 2 字节，实际只剩 {len(data) - offset} 字节"
                )
            size = data[offset + 1]
            if sub == DATA_SEG_SIMPLE:
                need = size * 2
                if len(data) - offset < 2 + need:
                    raise ValueError(
                        f"数据段被截断：声明 {2 + need} 字节，"
                        f"实际只剩 {len(data) - offset} 字节"
                    )
                payload = data[offset + 2 : offset + 2 + need]
                segments.append(
                    {"family": "data", "kind": "simple", "length": need, "value": payload}
                )
                offset += 2 + need
            elif sub == DATA_SEG_SYMBOL:
                need = size + (size % 2)
                if len(data) - offset < 2 + need:
                    raise ValueError(
                        f"扩展符号段被截断：声明 {2 + need} 字节，"
                        f"实际只剩 {len(data) - offset} 字节"
                    )
                payload = data[offset + 2 : offset + 2 + size]
                segments.append(
                    {
                        "family": "data",
                        "kind": "extended_symbol",
                        "length": size,
                        "value": payload,
                    }
                )
                offset += 2 + need
            else:
                raise ValueError(f"未知的数据段子类型 {sub:#04x}")
        elif family == FAMILY_SYMBOLIC:
            size = type_byte & 0x1F
            if len(data) - offset < 1 + size:
                raise ValueError(
                    f"符号段被截断：声明 {1 + size} 字节，"
                    f"实际只剩 {len(data) - offset} 字节"
                )
            segments.append(
                {"family": "symbolic", "kind": "symbol", "length": size, "value": data[offset + 1 : offset + 1 + size]}
            )
            offset += 1 + size
        elif family == FAMILY_NETWORK:
            raise ValueError("网络段尚未实现 —— 本期的路径只用逻辑段、符号段与数据段")
        else:
            raise ValueError(f"未知的路径段族 {family:#04x}")
    return segments
