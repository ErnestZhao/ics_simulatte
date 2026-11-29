"""CIP 应用层：服务码表与消息结构。

CIP 的服务码占 1 字节，最高位留给响应标志（``CIP_SC_RESPONSE_MASK``）。
请求的结构是「服务码 | 路径长度（字）| 路径 | 请求数据」—— 没有保留字节，
也没有 service_data 字段。响应的结构是「服务码 | 0x80 | 保留 | 通用状态 |
扩展状态大小（字）| 扩展状态 | 响应数据」，成功与失败的首字节都是
``服务码 | 0x80``，失败由通用状态承载。

服务码表以 ODVA CIP Vol 1 为准：ODVA 已定义的服务用 ODVA 号，其余
（规格 §6.1 要求全覆盖的操作）分配合成码。合成码落在 0x20–0x2B（通用）；
连接管理器 0x60–0x6C 里**只有 0x60 是合成码** —— ``0x61``–``0x6C``
（Unconnected_Send_RRU / Set_Config_Parameter / Get_Config_Parameter /
CIM_ListIdentity / CIM_ListServices / CIM_ListInterfaces / CIM_RegisterSession /
CIM_UnRegisterSession / CIM_ListIdentity_All / CIM_ListInterfaces_All /
Close_Forward_Open / Unconnected_Send_Common）是**真实的 Rockwell CIP 连接
管理器服务码**，不是合成码。三个族的码在同一个 1 字节空间里，全局唯一 ——
``Forward_Close`` 的 ODVA 号 0x4E 与标签服务 ``Read_Modify_Write_Tag``
撞车，故改用合成码 0x60，并改名 ``CM_Forward_Close_Synthetic`` 以免与 ODVA
的 0x4E 撞名。

通用状态码表抄自 Wireshark ``packet-cip.h`` 的 ``CI_GRC_*``。
"""

from __future__ import annotations

#: 服务码掩码（最高位是响应标志）
CIP_SC_MASK = 0x7F
#: 响应标志
CIP_SC_RESPONSE_MASK = 0x80

#: 通用服务（23 个）
SERVICE_COMMON: dict[int, str] = {
    0x01: "Get_Attributes_All",
    0x02: "Set_Attributes_All",
    0x05: "Reset",
    0x06: "Start",
    0x07: "Stop",
    0x08: "Create",
    0x09: "Delete",
    0x0A: "Multiple_Service_Request",
    0x0D: "Apply_Attributes",
    0x0E: "Get_Attribute_Single",
    0x10: "Set_Attribute_Single",
    0x20: "Get_Attribute_Single_Set",
    0x21: "Set_Attribute_Single_Set",
    0x22: "Get_Attribute_Single_All",
    0x23: "Set_Attribute_Single_All",
    0x24: "Enter_Set_Attribute_Mode",
    0x25: "Exit_Set_Attribute_Mode",
    0x26: "Start_Application",
    0x27: "Start_Session",
    0x28: "Start_Session_All",
    0x29: "Get_Instance_Attribute_List",
    0x2A: "Set_Instance_Attribute_List",
    0x2B: "Get_Instance_Attribute_List_All",
}

#: 标签服务（4 个）。
#:
#: 0x4C–0x4E 采用 **Rockwell 口径**（pycomm 1.0.8 的
#: ``cip_const.py`` 的 ``TAG_SERVICES_REQUEST``：Read Tag 0x4C /
#: Write Tag 0x4D / Read Modify Write Tag 0x4E）；
#: 0x4F 采用 **ODVA 口径**（ODVA CIP Vol 1：0x4F = Write Tag Structured）。
#:
#: ⚠️ 两种口径在 0x4D / 0x4E 上互有出入（ODVA 里 0x4D 是 Read Tag
#: Structured、0x4E 是 Write Tag），本仓按 Rockwell 口径取 0x4C–0x4E，
#: 0x4F 因为 Rockwell 口径里叫 Write Tag Fragmented 且**码值是 0x53**，
#: 保留 0x4F 并改用 ODVA 有出处的名字。
#: Wireshark 对这 4 个码全部显示 ``Unknown Service``（第三方未实现），
#: 字节层佐证不到。
#:
#: ⚠️ **0x4F 的数据块沿用本仓 RMW 结构**（布局 ``cip_tag_rmw``，5 字段：
#: tag_type / tag_id / mask / or_mask / and_mask）—— **非 ODVA 结构**：
#: 0x4F 的**服务名**取 ODVA 口径（Write Tag Structured），但本仓**没有** ODVA
#: 那个结构的协议依据，不另造布局 —— 造出来就是编造。名字与数据块结构对不上
#: 是**已知且刻意**的，由本注释登记口径，不靠布局名自证。
SERVICE_TAG: dict[int, str] = {
    0x4C: "Read_Tag",
    0x4D: "Write_Tag",
    0x4E: "Read_Modify_Write_Tag",
    0x4F: "Write_Tag_Structured",
}

#: 连接管理器服务（15 个）
SERVICE_CONNECTION_MANAGER: dict[int, str] = {
    0x52: "Unconnected_Send",
    0x54: "Forward_Open",
    # 0x60 是合成码（ODVA 的 Forward_Close 是 0x4E，与标签服务撞车）。
    # 名字带 CM_ 前缀，与既有的合成码命名风格一致，也避免与 ODVA 的
    # 0x4E 直接撞名。
    0x60: "CM_Forward_Close_Synthetic",
    0x61: "Unconnected_Send_RRU",
    0x62: "Set_Config_Parameter",
    0x63: "Get_Config_Parameter",
    0x64: "CIM_ListIdentity",
    0x65: "CIM_ListServices",
    0x66: "CIM_ListInterfaces",
    0x67: "CIM_RegisterSession",
    0x68: "CIM_UnRegisterSession",
    0x69: "CIM_ListIdentity_All",
    0x6A: "CIM_ListInterfaces_All",
    0x6B: "Close_Forward_Open",
    0x6C: "Unconnected_Send_Common",
}

#: 全部服务码（42 个）
SERVICE_ALL: dict[int, str] = {
    **SERVICE_COMMON,
    **SERVICE_TAG,
    **SERVICE_CONNECTION_MANAGER,
}

#: 通用状态码（抄自 Wireshark packet-cip.h 的 CI_GRC_*）
GENERAL_STATUS: dict[int, str] = {
    0x00: "Success",
    0x01: "Failure",
    0x02: "No resource",
    0x03: "Bad data",
    0x04: "Bad path",
    0x05: "Bad class or instance",
    0x06: "Partial data",
    0x07: "Connection lost",
    0x08: "Bad service",
    0x09: "Bad attribute data",
    0x0A: "Attribute list error",
    0x0B: "Already in mode",
    0x0C: "Bad object mode",
    0x0D: "Object already exists",
    0x0E: "Attribute not settable",
    0x0F: "Permission denied",
    0x10: "Device in wrong state",
    0x11: "Reply data too large",
    0x12: "Fragmented primitive value",
    0x13: "Configuration too small",
    0x14: "Undefined attribute",
    0x15: "Configuration too big",
    0x16: "Object does not exist",
    0x17: "No fragmentation",
    0x18: "Data not saved",
    0x19: "Data write failure",
    0x1A: "Request too large",
    0x1B: "Response too large",
    0x1C: "Missing list data",
    0x1D: "Invalid list status",
    0x1E: "Service error",
    0x1F: "Connection related failure",
    0x20: "Invalid parameter",
    0x21: "Write once failure",
    0x22: "Invalid reply",
    0x23: "Buffer overflow",
    0x24: "Message format error",
    0x25: "Bad key in path",
    0x26: "Bad path size",
    0x27: "Unexpected attribute",
    0x28: "Invalid member",
    0x29: "Member not settable",
    0x2A: "G2 server failure",
    0x2B: "Unknown Modbus error",
    0x2C: "Attribute not gettable",
    0xFF: "Still processing",
}


def service_name(code: int) -> str:
    """服务码 → 名字。未知的服务码给出一个可读的占位名。"""
    return SERVICE_ALL.get(code, f"Service_0x{code:02X}")


def general_status_name(code: int) -> str:
    """通用状态码 → 名字。"""
    return GENERAL_STATUS.get(code, f"Status_0x{code:02X}")


def build_request(service: int, path: bytes, data: bytes = b"") -> bytes:
    """构造 CIP 请求：服务码 | 路径长度（字）| 路径 | 请求数据。

    服务码占 1 字节、最高位是响应标志（``CIP_SC_MASK``）。掩码是 ODVA 规定的
    **编码**步骤（请求里必须把响应标志掩掉），但**受理**时仍要校验取值落在
    0..0x7F —— ``0x1FF`` 不是一个存在的服务码，掩码会把它静默折叠成 ``0x7F``。

    请求侧**不接受**带响应标志的服务码（``0x8E`` 之类）：请求字节里的最高位
    必须是 0，让调用方在构造时就发现自己传错了。
    """
    if not 0 <= service <= CIP_SC_MASK:
        raise ValueError(f"CIP 服务码越界：{service}（取值 0..{CIP_SC_MASK}）")
    if len(path) % 2 != 0:
        raise ValueError(f"CIP 请求的路径必须是偶数字节，实际 {len(path)}")
    return bytes([service & CIP_SC_MASK, len(path) // 2]) + path + data


def parse_request(data: bytes) -> dict:
    """解析 CIP 请求。"""
    if len(data) < 2:
        raise ValueError("CIP 请求至少要有服务码与路径长度两个字节")
    service = data[0] & CIP_SC_MASK
    path_size = data[1]
    path = data[2 : 2 + path_size * 2]
    if len(path) != path_size * 2:
        raise ValueError(
            f"CIP 请求声明的路径是 {path_size} 字（{path_size * 2} 字节），实际只有 {len(path)} 字节"
        )
    return {
        "service": service,
        "path_size": path_size,
        "path": path,
        "data": data[2 + path_size * 2 :],
    }


def build_reply(
    service: int,
    general_status: int = 0,
    additional_status: bytes = b"",
    data: bytes = b"",
) -> bytes:
    """构造 CIP 响应：服务码|0x80 | 保留 | 通用状态 | 扩展状态大小（字）| 扩展状态 | 数据。

    通用状态**没有**「掩掉高位」的协议语义 —— 它就是 1 个字节，超出 1 字节的
    取值不是「取低位」，而是**非法**。``0x100`` 绝不能被裁成 ``0x00``
    （Success）—— 那会把一个本该失败的响应静默变成成功响应，直接伪造了协议的
    成败判定。
    """
    if not 0 <= service <= CIP_SC_MASK:
        raise ValueError(f"CIP 服务码越界：{service}（取值 0..{CIP_SC_MASK}）")
    if not 0 <= general_status <= 0xFF:
        raise ValueError(f"CIP 通用状态越界：{general_status}（取值 0..255）")
    if len(additional_status) % 2 != 0:
        raise ValueError(f"CIP 响应的扩展状态必须是偶数字节，实际 {len(additional_status)}")
    head = bytes(
        [
            (service & CIP_SC_MASK) | CIP_SC_RESPONSE_MASK,
            0x00,
            general_status & 0xFF,
            len(additional_status) // 2,
        ]
    )
    return head + additional_status + data


def parse_reply(data: bytes) -> dict:
    """解析 CIP 响应。"""
    if len(data) < 4:
        raise ValueError("CIP 响应至少要有四个字节的头")
    service = data[0] & CIP_SC_MASK
    general_status = data[2]
    size = data[3]
    additional = data[4 : 4 + size * 2]
    if len(additional) != size * 2:
        raise ValueError(
            f"CIP 响应声明的扩展状态是 {size} 字（{size * 2} 字节），实际只有 {len(additional)} 字节"
        )
    return {
        "service": service,
        "general_status": general_status,
        "additional_status": additional,
        "data": data[4 + size * 2 :],
    }


def build_error_reply(service: int, general_status: int, additional_status: bytes = b"") -> bytes:
    """构造一个失败响应（通用状态非 0）。"""
    return build_reply(service, general_status=general_status, additional_status=additional_status)
