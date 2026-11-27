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

⚠️ **块的字对齐（P5 Task 4/5 真样本实测订正）**：`parse_dcp_message` 逐块走位
不是简单 `4 + block_length`。真样本（`emrek/Profinet/pro6.pcap` 帧 3 的
DCP Set）里 NameOfStation 值为 `"%n%n%n "`（**7 字节、奇数**），
`DCPBlockLength=9`（= 2 + 7），块尾却多 1 个 `00` pad —— **pad 不计入
`block_length`、但计入 `dcp_data_length`**。故下一块从 `4 + block_length`
向上取偶的偏移起（`size + (size & 1)`）。本仓自造的 NameOfStation 用
`"device1\x00"`（8 字节、偶数），不触发 pad；只有吃真字节才需要这条对齐。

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
    `option(1) | sub_option(1) | response_delay(2)`（数据长恒为 4）——
    本模块的 `build_dcp_get_body` / `build_dcp_get_request` /
    `parse_dcp_get_body` / `parse_dcp_get_request` 覆盖这种形态；
    `parse_dcp_message` 按 `(service_id, service_type)` **组合**分派：
    Get **请求**（0x03/0x00）走 Get 形态（**不带 `blocks` 键**），
    Get **响应**（0x03/0x01）与其余服务仍走块序列形态。

    tshark 4.4.14 实测：它把 Get 请求的最后那 2 字节（响应延时）当又一对
    option/suboption 解出来（`Option: Reserved (0)`），零 expert 告警；
    那 2 字节它没有单独解成 `pn_dcp.response_delay`。

    ⚠️ **FrameID 的真值来源在 `rt.py`** —— DCP 层的 FrameID 就是 RT 层的
    DCP FrameID（同一张 FrameID 名字表），本模块只 import，不另立一份。
"""

from __future__ import annotations

import struct

from .rt import (
    DCP_GET_SET,
    DCP_HELLO_REQUEST,
    DCP_IDENTIFY_REQUEST,
    DCP_IDENTIFY_RESPONSE,
)

#: DCP 头长度（字节）—— service_id(1) + service_type(1) + xid(4)
#: + reserved(2) + dcp_data_length(2)
DCP_HEADER_LEN = 10

#: DCP 块头长度（字节）—— option(1) + sub_option(1) + dcp_block_length(2)
#: + block_info(2)
DCP_BLOCK_HEADER_LEN = 6

#: Get 请求的**报文体**长度（字节）—— option(1) | sub_option(1) |
#: response_delay(2)。Get 请求的报文体**不是块序列**，恒为 4 字节。
DCP_GET_BODY_LEN = 4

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
#: 「这个服务 / 选项我不支持」的应答。**两套独立实现 —— Scapy
#: `pnio_dcp.DCP_SERVICE_TYPE` 与 tshark 的 `pn_dcp.service_type` 值表 ——
#: 里都只有 0x00 / 0x01 / 0x05 三个值，都没有 0x02**（填 0x02 整个数据块都
#: 不解，只剩 `Undecoded Data, 8 bytes`）。
#: ⚠️ 带上规范里的 DCP Error 块（option 0xF0 / sub 0x01）时两家都没有解析
#: 路径，只留 `Warning/Undecoded: Undecoded Data, 4 bytes`；不带块则 Info
#: 直接命名成 `Get unsupported` 且**零 expert**（实测
#: `.scratch/probe_dcp_err3.py`）。所以本仓设备侧的不支持应答**只置 0x05、
#: 不带 Error 块**，错误细节走产物 metadata。
DCP_RESPONSE_NOT_SUPPORTED = 0x05

#: DCP 的二层 FrameID —— **值只在 `rt.py` 定义一份**，这里只是对外别名。
#: WHY：FrameID 是 RT 层的概念（同一张 FrameID 名字表），DCP 层再抄一份
#: 就是两份真值来源，Task 7 装帧时必然选错一份。
DCP_FRAME_ID_GET_SET = DCP_GET_SET
DCP_FRAME_ID_IDENTIFY_REQUEST = DCP_IDENTIFY_REQUEST
DCP_FRAME_ID_IDENTIFY_RESPONSE = DCP_IDENTIFY_RESPONSE
DCP_FRAME_ID_HELLO_REQUEST = DCP_HELLO_REQUEST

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

    ⚠️ `block_info` 那 2 字节的**语义随报文变**：**Set 请求**里是
    **BlockQualifier**（0 = Use the value temporary，1 = Save the value
    permanent；Scapy `pnio_dcp.py:162-166`，与 tshark 一致），
    **Response** 里是 **BlockInfo** —— 布局相同、语义不同。

    `value` 本身不做内容补齐（NameOfStation 的名字通常自带结尾的 NUL，
    `b"device1\\x00"`，由调用方决定是否补）；但若 `len(value)` 为**奇数**，
    块尾会补 **1 字节字对齐 pad**。

    ⚠️ 字对齐 pad（P5 Task 5 由真样本 `emrek/Profinet/pro6.pcap` 帧 3 确证）：
    PROFINET 规范 §7.3.2.1 要求 DCP 块按 **16-bit 字对齐**，真设备发的字节
    一律如此（tshark 4.4.14 实测）。pad **不计入** `dcp_block_length`，但
    **计入** `dcp_data_length`（调用方由 `len(blocks)` 自然得到）。本函数与
    `parse_dcp_message` 的走位规则必须对称 —— 否则本仓自造的「奇数长非末尾
    块」会被自己的解析器读成块截断。
    """
    _check_u8("option", option)
    _check_u8("sub_option", sub_option)
    _check_u16("BlockInfo", block_info)
    if len(value) > _DCP_MAX_BLOCK_VALUE_LEN:
        raise ValueError(
            f"块值过长：{len(value)} 字节（长度字段只有 2 字节，"
            f"扣掉 2 字节 BlockInfo 最多 {_DCP_MAX_BLOCK_VALUE_LEN} 字节）"
        )
    block = struct.pack(">BBHH", option, sub_option, 2 + len(value), block_info) + value
    if len(value) & 1:
        block += b"\x00"  # 字对齐 pad：计入 data_length，不计入 block_length
    return block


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
            f"DCP 块被截断：声明 {block_length - 2} 字节的值，"
            f"实际只剩 {len(data) - DCP_BLOCK_HEADER_LEN} 字节"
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
    不单独传 —— 手填长度字段迟早会与实际块序列不一致，而**长度字段填得比
    实际大时** tshark 报 `[Malformed Packet]`（填得比实际小时 tshark 静默
    按帧长解析，不报任何告警）。

    ⚠️ 本函数造的是**块序列**形态的报文（Response / Set 请求）。
    Get **请求**的报文体不是块序列，用 `build_dcp_get_request`。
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


def build_dcp_get_body(
    *,
    option: int = 0xFF,
    sub_option: int = 0xFF,
    response_delay: int = 0,
) -> bytes:
    """Get 请求的**报文体**：`option(1) | sub_option(1) | response_delay(2)`。

    ⚠️ Get 的报文体**不是块序列** —— 与 Response / Set 请求形态不同，
    长度恒为 4 字节（`dcp_data_length` 也恒为 4）。

    缺省 0xFF/0xFF 是 All Selector / ALL Selector（真实设备发的形态）。

    只造报文体；整条消息用 `build_dcp_get_request`。
    """
    _check_u8("option", option)
    _check_u8("sub_option", sub_option)
    _check_u16("响应延时", response_delay)
    return struct.pack(">BBH", option, sub_option, response_delay)


def build_dcp_get_request(
    *,
    option: int = 0xFF,
    sub_option: int = 0xFF,
    xid: int = 0,
    response_delay: int = 0,
) -> bytes:
    """Get 请求的**完整消息**（DCP 头 + 报文体）。

    形态与 `build_dcp_message` 对齐：**都返回整条消息**（10 字节头 +
    报文体）。报文体本身用 `build_dcp_get_body` 单独造。

    ⚠️ Get 的报文体**不是块序列** —— 与 Response / Set 请求形态不同。
    缺省 0xFF/0xFF 是 All Selector / ALL Selector（真实设备发的形态）。
    """
    body = build_dcp_get_body(
        option=option, sub_option=sub_option, response_delay=response_delay
    )
    return build_dcp_header(
        service_id=DCP_SERVICE_GET,
        service_type=DCP_REQUEST,
        xid=xid,
        data_length=len(body),
    ) + body


def parse_dcp_get_body(data: bytes) -> dict:
    """解析 Get 请求的**报文体**（4 字节）。

    返回字典的键：`option` / `sub_option` / `response_delay`。

    长度不是 4 字节就不是合法的 Get 报文体 —— 报错，不许按块序列硬解。
    """
    if len(data) != DCP_GET_BODY_LEN:
        raise ValueError(
            f"DCP Get 请求的报文体必须是 {DCP_GET_BODY_LEN} 字节，实际 {len(data)} 字节"
        )
    option, sub_option, response_delay = struct.unpack(">BBH", data)
    return {
        "option": option,
        "sub_option": sub_option,
        "response_delay": response_delay,
    }


def parse_dcp_get_request(data: bytes) -> dict:
    """解析 Get 请求的**完整消息**（DCP 头 + 报文体）。

    返回头字段（见 `parse_dcp_header`）加 `option` / `sub_option` /
    `response_delay` —— **不带 `blocks` 键**（Get 请求没有块序列）。

    只收**完整消息**；光报文体用 `parse_dcp_get_body`。
    """
    header = parse_dcp_header(data)
    if (header["service_id"], header["service_type"]) != (DCP_SERVICE_GET, DCP_REQUEST):
        raise ValueError(
            f"不是 DCP Get 请求：service_id={header['service_id']} / "
            f"service_type={header['service_type']}"
        )
    body = data[DCP_HEADER_LEN:]
    if len(body) < header["data_length"]:
        raise ValueError(
            f"DCP 报文被截断：声明 {header['data_length']} 字节的报文体，"
            f"实际只剩 {len(body)} 字节"
        )
    body = body[: header["data_length"]]
    return {**header, **parse_dcp_get_body(body)}


def parse_dcp_message(data: bytes) -> dict:
    """解析 DCP 报文（头 + 报文体）。

    返回头字段（见 `parse_dcp_header`）加报文体 —— **报文体有两种形态**，
    按 `(service_id, service_type)` **组合**分派：

      · **Get 请求**（service_id=0x03 / service_type=0x00）—— 报文体
        `option(1) | sub_option(1) | response_delay(2)`，返回 `option` /
        `sub_option` / `response_delay`，**不带 `blocks` 键**；
      · 其余（Response / Set 请求 / Get 的响应）—— 报文体是块序列，返回
        `blocks` 键（块列表，每项是 `parse_block` 的返回值）。

    ⚠️ 只看 service_id 会把 **Get 的响应**（0x03 / 0x01）错当成 Get 请求。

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

    if (header["service_id"], header["service_type"]) == (DCP_SERVICE_GET, DCP_REQUEST):
        return {**header, **parse_dcp_get_body(body)}

    blocks = []
    offset = 0
    while offset < len(body):
        block = parse_block(body[offset:])
        blocks.append(block)
        # 块按 **2 字节字对齐**：物理块 = 4 字节头 + block_length，再补到偶数
        # （真设备的 NameOfStation 值常为奇数长度，块尾有 1 个不计入
        # block_length、但计入 dcp_data_length 的 pad 字节 —— 真样本实测）。
        # 本仓生成侧 `build_block` 按同一条规则补 pad，两侧对称。
        size = 4 + block["block_length"]
        offset += size + (size & 1)
    header["blocks"] = blocks
    return header
