"""PROFINET IO 的 DCP（Dynamic Configuration Protocol）层：字节编解码。

DCP 是 PROFINET 的**发现 / 命名**层（Identify / Get / Set / Hello），跑在
**以太网二层**（EtherType 0x8892）上 —— DCP **不走 UDP**（实测：放 UDP 上
tshark 根本不解析）。

本模块只管**字节层**：DCP 头与 DCP Block 的编解码。二层的 EtherType 与
FrameID 由上层（帧装配）负责，本模块只给出常量。

⚠️ **PROFINET 全链路是大端**（网络序）—— 与 ENIP 的小端相反。

## 事实依据与出处

  · Scapy 2.8.0 `scapy/contrib/pnio_dcp.py`：
    - 第 37-39 行 —— FrameID：Get/Set=0xFEFD、Identify Request=0xFEFE、
      Identify Response=0xFEFF；
    - 第 44-56 行 —— 服务 ID：Get=0x03、Set=0x04、Identify=0x05、
      Hello=0x06；服务类型：Request=0x00、Response=0x01；
    - 第 177-191 行 —— Block 头：option(1) | sub_option(1) |
      dcp_block_length(2) | block_info(2) | data(变长)；
    - 第 574-582 行 —— DCP 头 10 字节：service_id(1) | service_type(1) |
      xid(4) | reserved(2) | dcp_data_length(2)。
  · Scapy 2.8.0 `scapy/contrib/pnio.py` 第 22-37 行 —— FrameID 名字表
    （0xFEFC = DCP-Hello-Req）。

## F3 的核实结论（2026-11-13，tshark 4.4.14 实测）

**`dcp_block_length` 含 2 字节 BlockInfo**（**不含** option / sub_option
这两个字节）；**`dcp_data_length` = 头之后全部块的字节数 = Σ(4 + BlockLength)**。

实测帧（tshark 解出的原文）：

    feff | 05 01 00000001 0000 0018 | 0202 000a 0000 "device1\\0" | 0203 0006 0000 002a 0313

  · `DCPBlockLength: 10` —— NameOfStation 值 8 字节，10 = 2（BlockInfo）+ 8；
  · `DCPBlockLength: 6` —— DeviceID 值 4 字节，6 = 2（BlockInfo）+ 4；
  · `DCPDataLength: 24` —— (4 + 10) + (4 + 6) = 24，与 Σ(4 + BlockLength) 一致；
  · `tshark -Y "_ws.expert"` 输出为空 —— 零 expert 告警。

另测：把头里 reserved 那两字节换成 `abcd`，tshark 报 `Reserved: 43981`
（= 0xABCD）—— 证明 reserved 确实是 **2 字节**，DCP 头因此是 10 字节。

## ⚠️ 口径差异：Scapy 只能当 dissector，不能当字节 oracle

Scapy 的 DCP **构造器**有实测缺陷，拿它对齐字节会引入错误：

  · `DCPDeviceIDBlock`（`pnio_dcp.py` 第 293-300 行）用
    `LenField("dcp_block_length", None)` 且**没有 `length_of`** → 序列化成 0；
  · `DCPNameOfStationBlock`（第 273-291 行）长度没把名字补到偶数 →
    PadField 落到了长度计数之外。

所以本层的交叉校验方向是：**tshark 是字节 oracle**（本模块造的帧喂给 tshark，
它解出的字段必须全对且零 expert 告警），**Scapy 只当 dissector**（它能认出
并解出本模块的块结构即可 —— 实测可以）。

## 报文体形态（Request 与 Response 不同）

  · **Response**（Identify Response / Hello Response）与 **Set 请求**的报文体
    都是**块序列** —— 本模块的 `build_block` / `build_dcp_message` 覆盖这两种；
    Set 请求里块头的那个 2 字节字段语义是 BlockQualifier（不是 BlockInfo），
    字节布局完全一致。
  · **Get 请求**的报文体**不是**块序列，而是
    `option(1) | sub_option(1) | 2 字节`（数据长 4）—— tshark 实测：它把
    最后那 2 字节当又一对 option/suboption 解出来（`Option: Reserved (0)`），
    零 expert 告警。用 `build_dcp_header` + 裸字节拼：

        build_dcp_header(service_id=DCP_SERVICE_GET, service_type=DCP_REQUEST,
                         xid=x, data_length=4) + bytes([0xFF, 0xFF, 0x00, 0x00])

    （那 2 字节在 PROFINET 规范里是响应延时；tshark 4.4.14 的 Get 请求路径
    没有把它单独解成 `pn_dcp.response_delay`，而是当成 option/suboption 对。）
"""

from __future__ import annotations

import struct

#: DCP 头长度（字节）—— service_id(1) + service_type(1) + xid(4)
#: + reserved(2) + dcp_data_length(2)
DCP_HEADER_LEN = 10

#: DCP 块头长度（字节）—— option(1) + sub_option(1) + dcp_block_length(2)
#: + block_info(2)
DCP_BLOCK_HEADER_LEN = 6

#: DCP 只走二层 —— EtherType 0x8892（**不走 UDP**）
DCP_ETHERTYPE = 0x8892

#: DCP 服务 ID
DCP_SERVICE_GET = 0x03
DCP_SERVICE_SET = 0x04
DCP_SERVICE_IDENTIFY = 0x05
DCP_SERVICE_HELLO = 0x06

#: DCP 服务类型
DCP_REQUEST = 0x00
DCP_RESPONSE = 0x01

#: 二层 FrameID（PROFINET IO 帧内第一层）
DCP_FRAME_ID_GET_SET = 0xFEFD
DCP_FRAME_ID_IDENTIFY_REQUEST = 0xFEFE
DCP_FRAME_ID_IDENTIFY_RESPONSE = 0xFEFF
DCP_FRAME_ID_HELLO_REQUEST = 0xFEFC

#: 块常量：(option, sub_option) 二元组
DCP_BLOCK_IP_PARAM = (0x01, 0x02)
DCP_BLOCK_DEVICE_NAME_OF_STATION = (0x02, 0x02)
DCP_BLOCK_DEVICE_ID = (0x02, 0x03)
#: Device Role 的 sub_option 是 **0x04**；0x07 是 Device Instance。
#: tshark 实测：option=0x02/sub=0x04 → `Suboption: Device Role (4)`，
#: option=0x02/sub=0x07 → `Suboption: Device Instance (7)`。
DCP_BLOCK_DEVICE_ROLE = (0x02, 0x04)
DCP_BLOCK_DEVICE_INSTANCE = (0x02, 0x07)

#: 块长度字段能表示的最大值 —— 长度字段只有 2 字节，且至少要装下 BlockInfo
_DCP_MAX_BLOCK_VALUE_LEN = 0xFFFF - 2


def _check_u8(name: str, value: int) -> None:
    """单字节字段的边界检查 —— 越界必须报 ValueError，不能漏出 struct.error。"""
    if not 0 <= value <= 0xFF:
        raise ValueError(f"{name}越界：{value}（取值 0..255）")


def _check_u16(name: str, value: int) -> None:
    """2 字节字段的边界检查 —— 越界必须报 ValueError，不能漏出 struct.error。"""
    if not 0 <= value <= 0xFFFF:
        raise ValueError(f"{name}越界：{value}（取值 0..65535）")


def _check_u32(name: str, value: int) -> None:
    """4 字节字段的边界检查 —— 越界必须报 ValueError，不能漏出 struct.error。"""
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"{name}越界：{value}（取值 0..4294967295）")


def build_dcp_header(
    *,
    service_id: int,
    service_type: int,
    xid: int = 0,
    data_length: int = 0,
) -> bytes:
    """DCP 头：10 字节大端。

    布局：`service_id(1) | service_type(1) | xid(4) | reserved(2) |
    dcp_data_length(2)`。

    `data_length` 是**头之后**的字节数（块序列总长）—— 不是整条报文的长度。
    `reserved` 恒为 0。
    """
    _check_u8("服务 ID", service_id)
    _check_u8("服务类型", service_type)
    _check_u32("Xid", xid)
    _check_u16("DCP 数据长度", data_length)
    return struct.pack(">BBIHH", service_id, service_type, xid, 0, data_length)


def parse_dcp_header(data: bytes) -> dict:
    """解析 DCP 头（10 字节），返回各字段。

    返回字典的键：`service_id` / `service_type` / `xid` / `reserved` /
    `data_length`。
    """
    if len(data) < DCP_HEADER_LEN:
        raise ValueError(f"DCP 头不足 {DCP_HEADER_LEN} 字节：{len(data)}")
    service_id, service_type, xid, reserved, data_length = struct.unpack(
        ">BBIHH", data[:DCP_HEADER_LEN]
    )
    return {
        "service_id": service_id,
        "service_type": service_type,
        "xid": xid,
        "reserved": reserved,
        "data_length": data_length,
    }


def build_block(
    *,
    option: int,
    sub_option: int,
    block_info: int = 0,
    value: bytes = b"",
) -> bytes:
    """DCP 块：`option(1) | sub_option(1) | dcp_block_length(2) | block_info(2) | 值`。

    ⚠️ **`dcp_block_length` 含 2 字节 BlockInfo**（F3 实测结论）——
    即 `2 + len(value)`；它**不含** option / sub_option 那两个字节。

    `value` 按**原样**写入，不做补齐 —— NameOfStation 的名字通常自带结尾的
    NUL（`b"device1\\x00"`），由调用方决定是否补。
    """
    _check_u8("option", option)
    _check_u8("sub_option", sub_option)
    _check_u16("BlockInfo", block_info)
    if len(value) > _DCP_MAX_BLOCK_VALUE_LEN:
        raise ValueError(
            f"块值过长：{len(value)} 字节（长度字段只有 2 字节，"
            f"扣掉 2 字节 BlockInfo 最多 {_DCP_MAX_BLOCK_VALUE_LEN} 字节）"
        )
    return struct.pack(">BBHH", option, sub_option, 2 + len(value), block_info) + value


def parse_block(data: bytes) -> dict:
    """解析一个 DCP 块，返回各字段。

    返回字典的键：`option` / `sub_option` / `block_length` / `block_info` /
    `value`。值的长度由 `block_length` 决定（`block_length - 2` 字节）。
    """
    if len(data) < DCP_BLOCK_HEADER_LEN:
        raise ValueError(f"DCP 块头不足 {DCP_BLOCK_HEADER_LEN} 字节：{len(data)}")
    option, sub_option, block_length, block_info = struct.unpack(
        ">BBHH", data[:DCP_BLOCK_HEADER_LEN]
    )
    if block_length < 2:
        raise ValueError(
            f"DCP 块长度非法：{block_length}（不得小于 2 —— 至少要装下 BlockInfo）"
        )
    # 块的整块长度 = option + sub_option + 长度字段 + BlockInfo + 值
    total = 4 + block_length
    if len(data) < total:
        raise ValueError(
            f"DCP 块被截断：声明 {block_length} 字节的值，实际只剩 "
            f"{len(data) - DCP_BLOCK_HEADER_LEN} 字节"
        )
    return {
        "option": option,
        "sub_option": sub_option,
        "block_length": block_length,
        "block_info": block_info,
        "value": data[DCP_BLOCK_HEADER_LEN:total],
    }


def build_dcp_message(
    *,
    service_id: int,
    service_type: int,
    xid: int,
    blocks: bytes = b"",
) -> bytes:
    """DCP 报文：DCP 头 + 块序列。

    `dcp_data_length` 由 `blocks` 的长度**自动算出**（= Σ(4 + BlockLength)），
    不单独传 —— 手填长度字段迟早会与实际块序列不一致，而 tshark 对这种不一致
    直接报 `[Malformed Packet]`。
    """
    if not isinstance(blocks, (bytes, bytearray)):
        raise TypeError(f"块序列必须是 bytes，实际是 {type(blocks).__name__}")
    if len(blocks) > 0xFFFF:
        raise ValueError(
            f"块序列过长：{len(blocks)} 字节（DCP 数据长度字段只有 2 字节，上限 65535）"
        )
    return build_dcp_header(
        service_id=service_id,
        service_type=service_type,
        xid=xid,
        data_length=len(blocks),
    ) + bytes(blocks)


def parse_dcp_message(data: bytes) -> dict:
    """解析 DCP 报文（头 + 块序列）。

    返回头字段（见 `parse_dcp_header`）加一个 `blocks` 键 —— 块列表，每项
    是 `parse_block` 的返回值。

    只按 `dcp_data_length` 取报文体：**多出来的字节**（以太网补齐）忽略，
    **少掉的字节**报错 —— 报文被截断时静默返回半截比报错更糟。
    """
    header = parse_dcp_header(data)
    body = data[DCP_HEADER_LEN:]
    if len(body) < header["data_length"]:
        raise ValueError(
            f"DCP 报文被截断：声明 {header['data_length']} 字节的报文体，"
            f"实际只剩 {len(body)} 字节"
        )
    body = body[: header["data_length"]]

    blocks = []
    offset = 0
    while offset < len(body):
        block = parse_block(body[offset:])
        blocks.append(block)
        offset += 4 + block["block_length"]
    header["blocks"] = blocks
    return header
