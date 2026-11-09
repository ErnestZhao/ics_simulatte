"""ENIP 封装层：24 字节头 + 命令数据块。

字段结构对照 ODVA CIP Vol 2 与 Scapy 的 `scapy.contrib.enipTCP`。
**全程小端** —— 这与 Modbus 相反，是最容易写错的地方。

头（24 字节）：

===== ======== ==================================
偏移  长度  字段
===== ======== ==================================
0     2      command（uint16 LE）
2     2      length（uint16 LE，后续数据字节数）
4     4      session（uint32 LE，会话句柄）
8     4      status（uint32 LE，0 表示成功）
12    8      sender_context（原样回送）
20    4      options（uint32 LE，0）
===== ======== ==================================
"""

from __future__ import annotations

import struct
from typing import Callable

#: 封装头长度（字节）
HEADER_LEN = 24

#: ENIP 的默认端口
DEFAULT_PORT = 44818

#: 生成器使用的会话句柄：一个连接内的所有帧共用同一个句柄
SESSION_HANDLE = 0x00000001

#: 命令码（ODVA CIP Vol 2）
COMMAND_LIST_SERVICES = 0x0004
COMMAND_LIST_IDENTITY = 0x0063
COMMAND_LIST_INTERFACES = 0x0064
COMMAND_REGISTER_SESSION = 0x0065
COMMAND_UNREGISTER_SESSION = 0x0066
COMMAND_SEND_RR_DATA = 0x006F
COMMAND_SEND_UNIT_DATA = 0x0070

COMMAND_NAMES: dict[int, str] = {
    COMMAND_LIST_SERVICES: "ListServices",
    COMMAND_LIST_IDENTITY: "ListIdentity",
    COMMAND_LIST_INTERFACES: "ListInterfaces",
    COMMAND_REGISTER_SESSION: "RegisterSession",
    COMMAND_UNREGISTER_SESSION: "UnregisterSession",
    COMMAND_SEND_RR_DATA: "SendRRData",
    COMMAND_SEND_UNIT_DATA: "SendUnitData",
}

#: ItemData 的类型码
ITEM_UNCONNECTED_DATA = 0x00B2
ITEM_CONNECTED_DATA = 0x00B1

#: 身份项的类型码
ITEM_IDENTITY = 0x000C

#: ListServices 应答项的类型码 —— CIP Vol 2 表 2-6.3 公开定义。
ITEM_LIST_SERVICES = 0x0100

#: ListInterfaces 项的类型码 —— **厂商自定义**。
#:
#: CIP Vol 2 表 2-4.6 明确说 ListInterfaces 不返回任何公开定义的项，
#: 类型码由厂商自定；而 0x0100 已被表 2-6.3 定义为「ListServices 应答」。
#: Wireshark 的 `dissect_cpf` 只看项类型码、**不看外层命令**，用它会让
#: 第三方把本项当 ListServices 应答来解。0x0101 未被 CIP 表 2-6.3、
#: Wireshark 与 Scapy 的任何类型码表占用。
#:
#: ⚠️ **不能用 Scapy 交叉验证本项的项长**：Scapy 2.6.1 的
#: `ENIPListInterfacesItem.itemLength` 是**大端**，而本项的项长按
#: CIP Vol 2 的约定是**小端**（`framing.build_list_interfaces_reply` 里
#: `struct.pack("<HH", ...)`）。两者字节序相反，拿 Scapy 的字段长度去比
#: 会得到相反的结论 —— Scapy 这一处只能用来核对**类型码**，不能核对项长。
ITEM_INTERFACE = 0x0101


def build_context(transaction_id: int) -> bytes:
    """8 字节发送上下文：事务 id（小端）占低 4 字节，高 4 字节为 0。

    请求与响应回送同一段上下文，两者因此可配对。
    """
    return struct.pack("<I", transaction_id & 0xFFFFFFFF) + b"\x00" * 4


def build_header(
    command: int,
    length: int,
    session: int = 0,
    status: int = 0,
    context: bytes = b"\x00" * 8,
    options: int = 0,
) -> bytes:
    """24 字节封装头。"""
    if len(context) != 8:
        raise ValueError("发送上下文必须是 8 字节")
    if not 0 <= length <= 0xFFFF:
        # 长度字段只有 2 字节：掩码截断会让长度字段撒谎（裁定 R12）。
        # 负数也要拦 —— 否则会漏出 struct.error 而不是 ValueError（修复轮 R2 / N2）。
        raise ValueError(f"数据块长度非法：{length}（取值 0..65535）")
    return (
        struct.pack("<H", command & 0xFFFF)
        + struct.pack("<H", length)
        + struct.pack("<I", session & 0xFFFFFFFF)
        + struct.pack("<I", status & 0xFFFFFFFF)
        + context
        + struct.pack("<I", options & 0xFFFFFFFF)
    )


def build_frame(
    command: int,
    payload: bytes = b"",
    session: int = 0,
    context: bytes = b"\x00" * 8,
    status: int = 0,
) -> bytes:
    """封装头 + 数据块。length 字段由数据块长度推出。"""
    return build_header(
        command, len(payload), session=session, status=status, context=context
    ) + payload


def build_register_session_payload() -> bytes:
    """RegisterSession 的数据块：协议版本（2 字节，版本号 1）+ 选项标志（2 字节）。

    裁定 R3：规格 §4.3 写的 6 字节不存在 —— ODVA CIP Vol 2 与 Scapy 的
    `ENIPRegisterSession` 都是 4 字节。
    """
    return struct.pack("<HH", 1, 0)


def build_register_session(
    context: bytes = b"\x00" * 8, session: int = 0, status: int = 0
) -> bytes:
    """RegisterSession 帧：命令 0x0065 + 4 字节数据块（协议版本 + 选项标志）。"""
    return build_frame(
        COMMAND_REGISTER_SESSION,
        build_register_session_payload(),
        session=session,
        context=context,
        status=status,
    )


def build_send_data_payload(
    cp: bytes,
    interface: int = 0,
    timeout: int = 0xFFFF,
    type_id: int = ITEM_UNCONNECTED_DATA,
) -> bytes:
    """SendRRData / SendUnitData 的数据块：接口句柄 + 超时 + 一个 ItemData。

    ItemData 的长度字段由 CIP 消息长度推出。
    """
    if len(cp) > 0xFFFF:
        # 长度字段只有 2 字节：越界要报 ValueError，不能漏出 struct.error。
        raise ValueError(f"CIP 消息过长：{len(cp)} 字节（上限 65535）")
    return (
        struct.pack("<I", interface & 0xFFFFFFFF)
        + struct.pack("<H", timeout & 0xFFFF)
        + struct.pack("<H", 1)
        + struct.pack("<HH", type_id & 0xFFFF, len(cp))
        + cp
    )


def build_send_data(
    command: int,
    cp: bytes,
    session: int = 0,
    context: bytes = b"\x00" * 8,
    interface: int = 0,
    timeout: int = 0xFFFF,
    type_id: int = ITEM_UNCONNECTED_DATA,
    status: int = 0,
) -> bytes:
    """SendRRData / SendUnitData 帧：命令 + 数据块。"""
    payload = build_send_data_payload(
        cp, interface=interface, timeout=timeout, type_id=type_id
    )
    return build_frame(command, payload, session=session, context=context, status=status)


def _check_uint(name: str, value: int, high: int) -> None:
    """校验一个无符号整数的取值范围，超界报 ValueError。

    `struct.pack` 越界抛的是 `struct.error`，它**不是** `ValueError` 的
    子类 —— 对外承诺 ValueError，就只能自己先拦。
    """
    if not 0 <= value <= high:
        raise ValueError(f"{name}越界：{value}（取值 0..{high}）")


def _validate_identity_fields(
    protocol_version: int,
    vendor_id: int,
    device_type: int,
    product_code: int,
    revision: int,
    status: int,
    serial_number: int,
    state: int,
    product_name: bytes,
) -> None:
    """身份项各字段的取值范围校验。

    越界一律报 ValueError，不让 `struct.error` 漏出去 —— 后者不是
    ValueError 的子类，调用方按 ValueError 兜底就会漏出第三方异常。
    """
    _check_uint("协议版本", protocol_version, 0xFFFF)
    _check_uint("厂商 id", vendor_id, 0xFFFF)
    _check_uint("设备类型", device_type, 0xFFFF)
    _check_uint("产品代码", product_code, 0xFFFF)
    _check_uint("修订字", revision, 0xFFFF)
    _check_uint("状态", status, 0xFFFF)
    _check_uint("序列号", serial_number, 0xFFFFFFFF)
    _check_uint("状态字节", state, 0xFF)
    if len(product_name) > 255:
        raise ValueError(f"产品名过长：{len(product_name)} 字节（上限 255）")


def build_list_services_reply(name: bytes = b"Communications") -> bytes:
    """ListServices 的应答数据块：CPF 包装 + 版本 + 能力标志 + 16 字节服务名。

    规范（CIP Vol 2 表 2-4.11）的 Command specific data 是
    「项数 + 项类型码 + 项长 + 项体」，项体才是「版本 + 能力标志 + 服务名」。
    **少一层 CPF 包装，字节层就不是合法报文** —— 第三方会把版本号读成项数、
    把项长读成类型码。
    """
    body = struct.pack("<HH", 1, 0) + name.ljust(16, b"\x00")[:16]
    item = struct.pack("<HH", ITEM_LIST_SERVICES, len(body)) + body
    return struct.pack("<H", 1) + item


def build_list_identity_reply(
    vendor_id: int = 0x0043,
    device_type: int = 0x000C,
    product_code: int = 1,
    revision: int = 0x0100,
    status: int = 0x0030,
    serial_number: int = 1,
    product_name: bytes = b"icsgen",
    protocol_version: int = 1,
    socket_address: bytes = b"\x00" * 16,
    state: int = 0,
) -> bytes:
    """ListIdentity 的应答数据块：项数 + 一个身份项（类型 0x000C）。

    身份项按 **CIP Vol 2 表 2-4.4** 的完整布局：协议版本 + socket 地址 +
    厂商/设备/产品/版本/状态/序列号 + 产品名 + 状态字节。少一段，第三方
    解析器就会整体错位。

    `revision` 是 **16 位修订字**：`major << 8 | minor`。它的 2 个字节按
    **大端**写出（先主版本后次版本）—— CIP Vol 2 把它定义为 USINT[2]，
    Wireshark 与 Scapy 都这么读。写成小端会把 1.02 读成 2.01。

    `vendor_id` 默认借 Rockwell（0x0043）、`device_type` 默认借
    Communications Adapter（0x000C），是为了让 Wireshark 等第三方按已知
    厂商解码；本工具不冒充该厂商。

    socket 地址固定 16 字节 —— 少一截会让整个身份项错位，而错位是**静默**的。
    """
    if len(socket_address) != 16:
        raise ValueError(f"socket 地址必须是 16 字节：{len(socket_address)}")
    _validate_identity_fields(
        protocol_version,
        vendor_id,
        device_type,
        product_code,
        revision,
        status,
        serial_number,
        state,
        product_name,
    )
    body = (
        struct.pack("<H", protocol_version)
        + socket_address
        + struct.pack("<HHH", vendor_id, device_type, product_code)
        + struct.pack(">H", revision)
        + struct.pack("<H", status)
        + struct.pack("<I", serial_number)
        + bytes([len(product_name)])
        + product_name
        + bytes([state])
    )
    item = struct.pack("<HH", ITEM_IDENTITY, len(body)) + body
    return struct.pack("<H", 1) + item


def build_list_interfaces_reply(
    interface_handle: int = 0,
    interface_type: int = 0x0000,
    state: int = 0x0000,
) -> bytes:
    """ListInterfaces 的应答数据块：项数 + 一个接口项（类型 0x0101）。

    项体是**最小布局**：接口句柄（4）+ 接口类型（2）+ 接口状态（2）。
    CIP Vol 2 表 2-4.6 只要求「至少返回一个 32 位接口句柄」，能力位与
    接口名可选 —— 本工具不返回它们。
    """
    _check_uint("接口句柄", interface_handle, 0xFFFFFFFF)
    _check_uint("接口类型", interface_type, 0xFFFF)
    _check_uint("接口状态", state, 0xFFFF)
    body = struct.pack("<IHH", interface_handle, interface_type, state)
    item = struct.pack("<HH", ITEM_INTERFACE, len(body)) + body
    return struct.pack("<H", 1) + item


def parse_frame(data: bytes) -> dict:
    """解析一个封装帧，返回头字段与数据块。

    `payload` 是**头之后的全部字节**，不按 `length` 字段截断 —— TCP 流里
    两帧粘在一起时 payload 会包含两帧的数据块。调用方要自己按 `length` 切帧。

    ⚠️ **本函数不校验 `length` 的自洽性**：头里声明的长度可以大于实际
    剩余字节（对端在说谎），也可以小于（多出来的字节会被当成下一帧）。
    R3 复评的 NIT-3 裁定「本层不修」—— **切帧与截断检查由 Task 10 的
    `icsgen/protocols/enip/inspect.py` 的 `_slice()` 承接**（那里会按
    `length` 切出本帧数据块，声明长度大于剩余时报「数据块被截断」）。
    直接调用本函数的调用方需自行处理这一点。
    """
    if len(data) < HEADER_LEN:
        raise ValueError(f"ENIP 帧不足 {HEADER_LEN} 字节：{len(data)}")
    command, length = struct.unpack("<HH", data[0:4])
    session, status = struct.unpack("<II", data[4:12])
    context = data[12:20]
    options = struct.unpack("<I", data[20:24])[0]
    return {
        "command": command,
        "length": length,
        "session": session,
        "status": status,
        "context": context,
        "options": options,
        "payload": data[HEADER_LEN:],
    }


def parse_send_data(payload: bytes) -> dict:
    """解析 SendRRData / SendUnitData 的数据块。

    返回 `interface` / `timeout` / `items`；每个 ItemData 项含
    `type_id` / `length` / `data`。
    """
    if len(payload) < 8:
        raise ValueError(f"SendData 数据块不足 8 字节：{len(payload)}")
    interface = struct.unpack("<I", payload[0:4])[0]
    timeout = struct.unpack("<H", payload[4:6])[0]
    count = struct.unpack("<H", payload[6:8])[0]
    offset = 8
    items = []
    for _ in range(count):
        if offset + 4 > len(payload):
            raise ValueError("ItemData 头被截断")
        type_id, length = struct.unpack("<HH", payload[offset:offset + 4])
        offset += 4
        if offset + length > len(payload):
            # 声明的长度与实际剩余对不上 —— 静默截断会让 length 与 data 自相矛盾。
            raise ValueError(
                f"ItemData 数据被截断：声明 {length} 字节，剩 {len(payload) - offset} 字节"
            )
        items.append({
            "type_id": type_id,
            "length": length,
            "data": payload[offset:offset + length],
        })
        offset += length
    return {"interface": interface, "timeout": timeout, "items": items}


#: 查询类命令 → 应答数据块构造器。适配器按命令码查表即可。
LIST_REPLY_BUILDERS: dict[int, Callable[[], bytes]] = {
    COMMAND_LIST_SERVICES: build_list_services_reply,
    COMMAND_LIST_IDENTITY: build_list_identity_reply,
    COMMAND_LIST_INTERFACES: build_list_interfaces_reply,
}
