"""PROFINET IO 的 RPC/CM 层（Context Management）：字节编解码。

RPC/CM 是 PROFINET IO 的**连接建立与读写**层：跑在 **UDP 34964** 上，用
**DCE/RPC v4 connectionless（DG）**。本模块只管**字节层** —— DCE/RPC 头、
PROFINET 的 NDR 参数封装，以及 RPC 块（ARBlockReq / IOCRBlockReq /
ExpectedSubmoduleBlockReq / AlarmCRBlockReq）。UDP/IP 头由上层（帧装配）负责。

⚠️ **PROFINET 全链路是大端**（网络序）—— 与 ENIP 的小端相反，是本项目最容易
写错的地方。

## ⚠️ 命名：RPC 的「块」与 DCP 的「块」结构不同

DCP 层（`dcp.py`）的块是 `option / sub_option / block_length / block_info /
value`；RPC 层的块是 `block_type / block_length / block_version / body`。
两者形状不同、名字撞车 —— 所以本层的函数一律带 **`rpc_` 前缀**
（`build_rpc_block` / `parse_rpc_block`），别和 `dcp.build_block` 混。

## 事实依据与出处

  · **DCE/RPC v4 connectionless（DG）头 = 80 字节**，字段顺序：
    `rpc_vers(1)=4 | ptype(1) | pfc_flags(1) | flags2(1) | drep(3) |
    serial_hi(1) | object(16) | interface(16) | activity(16) |
    server_boot(4) | interface_version(4) | sequence_number(4) | opnum(2) |
    interface_hint(2) | activity_hint(2) | fragment_length(2) |
    fragment_number(2) | auth_proto(1) | serial_lo(1)`。
    出处：Scapy 2.8.0 `scapy/layers/dcerpc.py` 的 `DceRpc4`（第 286-322 行）
    与 `scapy/contrib/pnio_rpc.py` 第 23 行的引用；**字节序经 tshark 实测确认
    是大端**（见下）。
  · **PROFINET 的 NDR 参数封装**（请求）：`args_max(4) | args_len(4) |
    max_count(4) | offset(4) | actual_count(4) | 块序列`；响应把第一个 4 字节
    换成 `status(4)`（tshark 拆成 ErrorCode / ErrorDecode / ErrorCode1 /
    ErrorCode2 四个字节）。出处：Scapy `pnio_rpc.py:1492-1551` 的
    `PNIOServiceReqPDU` / `PNIOServiceResPDU`（结构一致），**字节序与
    max_count/actual_count 的语义经 tshark 实测校正**（见下）。
  · **块头**：`block_type(2) | block_length(2) | block_version_high(1) |
    block_version_low(1)`，`block_length` = 版本(2) + 体长，**不含**
    block_type 与长度字段本身。出处：Scapy `pnio_rpc.py:325-365`
    （`BlockHeader` + `Block.post_build`：`length = len(p) - 4`）。
  · **ARBlockReq**（`:776-809`）：`ARType(2) | ARUUID(16) | SessionKey(2) |
    CMInitiatorMacAdd(6) | CMInitiatorObjectUUID(16) | ARProperties(4) |
    CMInitiatorActivityTimeoutFactor(2) | CMInitiatorUDPRTPort(2) |
    StationNameLength(2) | CMInitiatorStationName(变长)`。
  · **IOCRBlockReq**（`:868-901`）、**ExpectedSubmoduleBlockReq**（`:1105-1114`）、
    **AlarmCRBlockReq**（`:1133-1151`）：见各构造函数的 docstring。
  · **UUID**：`UUID_PROFINET_IO` = `dea00000-6c97-11d1-8271-00c04e208814`
    （RPC 头的 object 槽）、`UUID_IO_DEVICE_INTERFACE` =
    `dea00001-6c97-11d1-8271-00a02442df7d`（interface 槽）。
    出处：`pnio_rpc.py:313-321` 的 `RPC_INTERFACE_UUID` 与 `:1492-1518`
    的 `PNIOServiceReqPDU.overload_fields`。

## F4 的核实结论（2026-11-13，tshark 4.4.14 实测）

**Scapy 的 `DceRpc4` 头布局与 tshark 一致 —— 但只在 DREP 取大端时成立。**

  · Scapy 的 `DceRpc4` 头是 80 字节，字段顺序与 tshark 解出的
    `Object UUID / Interface / Activity / Server boot time / Interface Ver /
    Sequence num / Opnum / Interface Hint / Activity Hint / Fragment len /
    Fragment num / Auth proto / Serial Low` **逐项对得上**；
  · ⚠️ **UUID 的线上字节序由 DREP 决定**：Scapy 的 `EField` 会按 DREP 的
    endianness 在 `UUIDField.FORMAT_BE` 与 `FORMAT_LE` 之间切换。PROFINET 用
    **大端 DREP（`00 00 00`）**，此时 UUID 走 RFC 4122 字节序
    （`dea00001-…`），tshark 才会认成 `PNIO (Device Interface)`；
    换成小端 DREP（UUID 变成 `0100a0de-…`）时 **tshark 不再切到 pn_io**，
    只剩一个泛泛的 DCE/RPC 帧。→ **PROFINET 的 DREP 恒为大端**，这也解释了
    「PROFINET 全链路大端」。
  · ⚠️ **`pfc_flags` 不能是 0**：UDP 34964 上没有静态绑定的 dissector，靠启发式
    认帧；`pfc_flags = 0` 时 WireGuard 的启发式（首字节 4、其后 3 字节为 0）
    会先把 UDP 载荷抢走，帧就变成 `WireGuard Protocol`。本模块取
    `0x83`（first_frag | last_frag | object），非零即可避开。
  · **`fragment_length` = stub 长度**（NDR 封装 + 块序列，**不含** 80 字节头）。
    这是本仓的口径，与 **tshark 的阈值**、**Scapy 的 `LenField` 语义**
    （「If None, it will be filled with the size of the payload」）**一致**：
    tshark 把 `fragment_length` 当作 stub 的**上界**
    （`stub_len = min(剩余字节, fragment_length)`）—— 实测 `stub-1` 报
    `[Malformed Packet: DCERPC]`、`stub` 起正常；尾部多塞的字节在
    `fragment_length = stub` 时被忽略、在 `stub + 12` 时会被 tshark 当成块解。
    Scapy 那边 `DceRpc4.len`（`LenField`）填的也是 payload（stub）长度 ——
    改口径后本仓的 80 字节头与 Scapy **逐字节相同**。
    ⚠️ **真实设备的口径未对拍**（本机没有 PROFINET 抓包样本）—— 若真机填的是
    「从 `opnum` 起到帧尾」（= stub + 12），这里会与之不符，登记为待对拍项。
  · **块版本必须是 1.0**：`block_version = 0` 时 tshark 报
    `Block version 0.0 not implemented yet!`（expert 告警）。
  · **Scapy 与 tshark 有出入的四处**（本模块以 tshark / 规范为准）：
    1. **NDR 的 `max_count` / `actual_count`**：Scapy 的
       `FieldLenField(length_of="blocks")` 填的是**字节数**，tshark 把它当
       **块个数** —— 实测：1 个块时 Scapy 填 62（字节数），tshark 期望 1。
    2. **`ARProperties` 的 bit29 / bit28**：Scapy 当保留位，tshark 分别是
       `CombinedObjectContainer` / `TimeAwareSystem`。
    3. **`IOCRProperties` 的 bit11**：Scapy 当保留位，tshark 是
       `MediaRedundancy`。
    4. **`AlarmCRProperties`**：Scapy 把 Priority / Transport 放在
       bit31 / bit30，tshark 实测在 **bit0 / bit1**（低位）。
    （除此之外，**ARBlockReq / IOCRBlockReq / ExpectedSubmoduleBlockReq /
    AlarmCRBlockReq 与 Scapy 逐字节一致** —— 详见上面的对拍结论。）
  · **位域位序是逐位实测钉死的**（对 32 个单比特值各造一帧，看 tshark 认成哪个
    字段）：
    - `ARProperties`：bit31 PullModuleAlarmAllowed、bit30 StartupMode、
      bit29 CombinedObjectContainer、bit28 TimeAwareSystem、bit12..27 保留、
      bit11 AcknowledgeCompanionAR、bit10..9 CompanionAR、bit8 DeviceAccess、
      bit7..5 保留、bit4 ParameterizationServer、bit3 SupervisorTakeoverAllowed、
      bit2..0 State；
    - `IOCRProperties`：bit31 FullSubFrameStructure、bit30 DistributedSubFrame-
      WatchDog、bit29 FastForwardingMACAdr、bit27..24 Reserved3、
      bit23..12 Reserved2、**bit11 MediaRedundancy**、bit10..4 Reserved1、
      **bit3..0 RTClass**；
    - `AlarmCRProperties`：**bit1 Transport**、**bit0 priority**，其余保留。
  · **交叉校验口径**：本模块造的帧喂给 tshark，它解出的 `pn_io.*` 字段必须
    全对且 `-Y "_ws.expert"` 输出为空 —— **tshark 是字节 oracle**。Scapy 用来
    对拍**块**的编码：ARBlockReq / IOCRBlockReq / ExpectedSubmoduleBlockReq /
    AlarmCRBlockReq 与本模块**逐字节一致**（属性位取 0 时）。
  · ⚠️ **Control 请求的 expert Note**：`tshark` 对「只带 AlarmCRBlockReq、
    没有对应 AR 上下文」的 Control 请求会报 Note
    `AlarmCRBlockReq: no corresponding AR found!` —— 这是 tshark 的**会话状态**
    要求（它要先把 AR 建立起来），**不是字节层错误**：同一帧里带上 AR 块，
    该 Note 立刻消失。

## ⚠️ 已删的参数：`call_id`

DCE/RPC v4 connectionless（DG）头里**没有** call id 槽 —— 之前的 `call_id`
参数声明了、校验了，却**从未写进任何字节**，调用方传什么都不生效。已删除，
免得造成「传了就有用」的错觉。

## ⚠️ `CM_UDPRT_PORT`（0x8892）的口径 —— 未与真机对拍

`CM_UDPRT_PORT` 是 AR 块的 `CMInitiatorUDPRTPort` 与 IOCR / AlarmCR 块的 `LT`
的缺省值。**0x8892 = 34962 既是 PROFINET 的 EtherType，也是一个 PROFINET IO 的
UDP 端口** —— Wireshark 的 PROFINET RT 解码器就绑在 `udp.port 34962`
（`packet-pn-rt.c` 的 `PROFINET_UDP_PORT 0x8892`），Scapy 的
`bind_layers(UDP, ProfinetIO, dport=0x8892)` 同理；tshark 把该字段注册成
`BASE_PT_UDP`（**UDP 端口**），且只用于显示、不做任何校验。
⚠️ 它**不是** RPC 端口（RPC 走 UDP 34964 = 0x8894，那是本模块的
`RPC_PORT`，是**传输层**的事，与 AR 块里的这个字段不是一回事）。
⚠️ **真实设备的 AR 块里这个字段填什么 —— 本机无 PROFINET 抓包样本，查不到**，
按「不许猜」的口径登记为**未对拍**（与 Scapy 一致）。

## opnum 语义表（tshark 实测，Scapy 里没有这张表）

| opnum | tshark 的 Info 文本 |
|---|---|
| 0 | Connect request, ARBlockReq |
| 1 | Release request, ARBlockReq |
| 2 | Read request, ARBlockReq |
| 3 | Write request, ARBlockReq |
| 4 | Control request, ARBlockReq |
| ≥ 6 | Unknown operation N request |

（opnum 5 = `Read Implicit request, ARBlockReq`。）

## ⚠️ P4-14 的单重校验登记：IOConnect 的 IOObjectID / SequenceNumber

**IOConnect 的顶层字段 `IOObjectID` 与 `SequenceNumber` 在 Scapy 与 tshark 里
都不可见** —— tshark 4.4.14 的字段表里没有任何 PROFINET 的 `io_object_id`，
唯一的候选 `pn_io.reserved16` 也不在 IOConnect 的参数链上（实测：把它塞进
stub 开头，tshark 会把 `args_max` 读歪成 0x12340000）。

按 **IEC 61158-6-10**，本层把这两个字段落在协议里**真实存在**的槽位上：

  · `IOObjectID` → DCE/RPC 头的 **object UUID 槽**（`object_id` 参数，
    默认 `UUID_PROFINET_IO`）；
  · `SequenceNumber` → DCE/RPC 头的 **sequence number 槽**
    （`sequence_number` 参数）。

**这两处只有规范依据，没有第二个实现可以对拍 —— 登记为「单重校验」。**
本模块不额外造字节：stub 体的开头就是 NDR 参数封装（tshark 实测如此，
见上）。
"""

from __future__ import annotations

import struct
import uuid
from typing import Iterable, Sequence

#: PROFINET IO 的 RPC/CM 走 **UDP 34964**
RPC_PORT = 34964

#: DCE/RPC v4 connectionless（DG）头长度（字节）
RPC_HEADER_LEN = 80

#: opnum —— CM 层的操作码（tshark 实测的语义表见模块 docstring）
OPNUM_CONNECT = 0
OPNUM_RELEASE = 1
OPNUM_READ = 2
OPNUM_WRITE = 3
OPNUM_CONTROL = 4
OPNUM_READ_IMPLICIT = 5

#: ptype —— DCE/RPC 报文类型（connectionless 只用请求与响应）
PTYPE_REQUEST = 0
PTYPE_RESPONSE = 2

#: opnum → tshark 的 Info 文本（**tshark 实测**，Scapy 里没有这张表）
OPNUM_NAMES = {
    OPNUM_CONNECT: "Connect request, ARBlockReq",
    OPNUM_RELEASE: "Release request, ARBlockReq",
    OPNUM_READ: "Read request, ARBlockReq",
    OPNUM_WRITE: "Write request, ARBlockReq",
    OPNUM_CONTROL: "Control request, ARBlockReq",
    OPNUM_READ_IMPLICIT: "Read Implicit request, ARBlockReq",
}

#: RPC 头 object 槽的 UUID —— PROFINET IO 对象（RFC 4122 字节序，16 字节）
UUID_PROFINET_IO = bytes.fromhex("dea000006c9711d1827100c04e208814")

#: RPC 头 interface 槽的 UUID —— IO 设备接口（请求的方向）
UUID_IO_DEVICE_INTERFACE = bytes.fromhex("dea000016c9711d1827100a02442df7d")

#: RPC 头 interface 槽的 UUID —— IO 控制器接口（响应的方向）
UUID_IO_CONTROLLER_INTERFACE = bytes.fromhex("dea000026c9711d1827100a02442df7d")

#: `pfc_flags` —— first_frag | last_frag | object。
#: ⚠️ 不能是 0：UDP 34964 靠启发式认帧，0 会被 WireGuard 的启发式抢走。
PFC_FLAGS = 0x83

#: 块版本 —— PROFINET 的 RPC 块版本是 **1.0**。
#: ⚠️ 0.0 会让 tshark 报 `Block version 0.0 not implemented yet!`。
BLOCK_VERSION_1_0 = 0x0100

#: 块类型
BLOCK_TYPE_AR_BLOCK_REQ = 0x0101
BLOCK_TYPE_IOCR_BLOCK_REQ = 0x0102
BLOCK_TYPE_ALARM_CR_BLOCK_REQ = 0x0103
BLOCK_TYPE_EXPECTED_SUBMODULE_BLOCK_REQ = 0x0104

#: ARProperties 的位掩码（tshark 4.4.14 逐位实测的位序，见模块 docstring）
AR_PROPERTIES_PULL_MODULE_ALARM_ALLOWED = 1 << 31
AR_PROPERTIES_STARTUP_MODE_ADVANCED = 1 << 30
AR_PROPERTIES_COMBINED_OBJECT_CONTAINER = 1 << 29
AR_PROPERTIES_TIME_AWARE_SYSTEM = 1 << 28
AR_PROPERTIES_ACKNOWLEDGE_COMPANION_AR = 1 << 11
AR_PROPERTIES_COMPANION_AR_FIRST = 1 << 9
AR_PROPERTIES_COMPANION_AR_COMPANION = 2 << 9
AR_PROPERTIES_DEVICE_ACCESS_BY_IO_DEVICE_APP = 1 << 8
AR_PROPERTIES_PARAMETERIZATION_SERVER_CM_INITIATOR = 1 << 4
AR_PROPERTIES_SUPERVISOR_TAKEOVER_ALLOWED = 1 << 3
#: ARProperties 的 State 字段（bit2..bit0）—— 1 = Active
AR_PROPERTIES_STATE_ACTIVE = 0x001

#: IOCRProperties 的位掩码（tshark 4.4.14 逐位实测的位序）
IOCR_PROPERTIES_FULL_SUBFRAME_STRUCTURE = 1 << 31
IOCR_PROPERTIES_DISTRIBUTED_SUBFRAME_WATCHDOG = 1 << 30
IOCR_PROPERTIES_FAST_FORWARDING_MAC_ADR = 1 << 29
#: MediaRedundancy 在 **bit11**（不是 bit13）—— 逐位实测钉死的
IOCR_PROPERTIES_MEDIA_REDUNDANCY = 1 << 11
#: IOCRProperties 的 RTClass 字段（bit3..bit0，**4 位**）
IOCR_PROPERTIES_RT_CLASS_MASK = 0x0F

#: AlarmCRProperties 的位掩码（tshark 实测：Transport = bit1、priority = bit0）
ALARM_CR_PROPERTIES_PRIORITY_LOW_ONLY = 1 << 0
ALARM_CR_PROPERTIES_TRANSPORT_UDP = 1 << 1

#: IOCRType —— 1 = Input CR
IOCR_TYPE_INPUT = 1

#: 子模块属性（`SubmoduleProperties`）的位掩码（tshark 4.4.14 逐位实测）。
#: 低两位是 **Type**：0 = 无 / 1 = 输入 / 2 = 输出 / **3 = 输入+输出**。
SUBMODULE_PROPERTIES_TYPE_MASK = 0x0003
SUBMODULE_PROPERTIES_TYPE_NONE = 0x0000
SUBMODULE_PROPERTIES_TYPE_INPUT = 0x0001
SUBMODULE_PROPERTIES_TYPE_OUTPUT = 0x0002
SUBMODULE_PROPERTIES_TYPE_INPUT_AND_OUTPUT = 0x0003
#: bit2 = SharedInput
SUBMODULE_PROPERTIES_SHARED_INPUT = 1 << 2
#: bit5 = DiscardIOXS
SUBMODULE_PROPERTIES_DISCARD_IOXS = 1 << 5

#: `DataDescription` 的取值（tshark 的 `pn_io_data_description` 表）
DATA_DESCRIPTION_INPUT = 0x0001
DATA_DESCRIPTION_OUTPUT = 0x0002

#: CMInitiatorUDPRTPort / LT —— PROFINET IO 的 **UDP** 端口（0x8892 = 34962）。
#: ⚠️ **未与真机对拍**（本机没有 PROFINET 抓包样本）—— 口径登记见模块 docstring。
CM_UDPRT_PORT = 0x8892

#: NDR 参数封装的长度（字节）—— 请求与响应都是 5 个 4 字节字段
_NDR_HEADER_LEN = 20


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


def _uuid_to_bytes(value: bytes | bytearray | str | uuid.UUID, name: str) -> bytes:
    """UUID → 线上字节序（RFC 4122 大端，16 字节）。

    ⚠️ **不是 GUID 混合端序** —— PROFINET 用大端 DREP，UUID 走 RFC 4122 顺序。
    """
    if isinstance(value, uuid.UUID):
        raw = value.bytes
    elif isinstance(value, str):
        raw = uuid.UUID(value).bytes
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        raise TypeError(f"{name}必须是 bytes / str / uuid.UUID，实际是 {type(value).__name__}")
    if len(raw) != 16:
        raise ValueError(f"{name}长度非法：{len(raw)} 字节（UUID 必须是 16 字节）")
    return raw


def _uuid_to_str(raw: bytes) -> str:
    """线上字节序 → 规范的小写连字符 UUID 字符串（`uuid.UUID(bytes=…)` 的格式）。"""
    return str(uuid.UUID(bytes=raw))


# ---------------------------------------------------------------- 块


def build_rpc_block(*, block_type: int, block_version: int = 0, body: bytes = b"") -> bytes:
    """RPC 块：`block_type(2) | block_length(2) | block_version(2) | 体`。

    `block_length` = **版本(2) + len(body)** —— **不含** block_type 与长度字段
    本身（与 Scapy `Block.post_build` 的 `len(p) - 4` 一致）。

    `block_version` 是 16 位的版本号：高字节 = 主版本、低字节 = 次版本，
    所以 **1.0 = 0x0100**。

    ⚠️ **默认的 0（= 0.0）是占位** —— PROFINET 的块版本是 **1.0**
    （`BLOCK_VERSION_1_0`），tshark 对 0.0 会报
    `Block version 0.0 not implemented yet!`。四个专用构造器
    （`build_ar_block` 等）用的都是 1.0。
    """
    _check_u16("块类型", block_type)
    _check_u16("块版本", block_version)
    if len(body) > 0xFFFF - 2:
        raise ValueError(
            f"块体过长：{len(body)} 字节（长度字段只有 2 字节，扣掉 2 字节版本"
            "最多 65533 字节）"
        )
    return struct.pack(">HHH", block_type, len(body) + 2, block_version) + body


def parse_rpc_block(data: bytes) -> dict:
    """解析一个 RPC 块，返回各字段。

    返回字典的键：`block_type` / `block_version` / `block_length` / `body` /
    `total_length`。`body` 的长度由 `block_length - 2` 决定；`total_length`
    是这个块占的总字节数（4 + block_length）—— 遍历块序列时按它步进。

    尾部多出来的字节**不报错**（调用方可能在一条报文里顺序解析多个块），
    但声明的长度超过实际字节数时**报错** —— 块被截断时静默返回半截比报错更糟。
    """
    if len(data) < 6:
        raise ValueError(f"RPC 块头不足 6 字节：{len(data)}")
    block_type, block_length, block_version = struct.unpack(">HHH", data[:6])
    if block_length < 2:
        raise ValueError(
            f"RPC 块长度非法：{block_length}（不得小于 2 —— 至少要装下块版本）"
        )
    total = 4 + block_length
    if len(data) < total:
        raise ValueError(
            f"RPC 块被截断：声明 {block_length} 字节的块体，实际只剩 "
            f"{len(data) - 6} 字节"
        )
    return {
        "block_type": block_type,
        "block_version": block_version,
        "block_length": block_length,
        "body": data[6:total],
        "total_length": total,
    }


def _split_blocks(body: bytes) -> list[dict]:
    """把块序列切成一个个块 —— 顺便验证它确实是合法的块序列。"""
    blocks: list[dict] = []
    offset = 0
    while offset < len(body):
        if len(body) - offset < 6:
            raise ValueError(
                f"块序列尾部不完整：偏移 {offset} 处只剩 {len(body) - offset} 字节"
            )
        block = parse_rpc_block(body[offset:])
        blocks.append(block)
        offset += block["total_length"]
    return blocks


# ---------------------------------------------------------------- DCE/RPC 头 + NDR


def build_dce_rpc_stub(
    *,
    opnum: int,
    ptype: int = PTYPE_REQUEST,
    object_id: bytes | str | uuid.UUID | None = None,
    interface_id: bytes | str | uuid.UUID | None = None,
    body: bytes = b"",
    sequence_number: int = 1,
) -> bytes:
    """PROFINET IO 的 RPC 帧：DCE/RPC v4 connectionless 头 + NDR 参数封装 + 体。

    布局（**全大端**）：

        [0]  rpc_vers(1)=4 | ptype(1) | pfc_flags(1) | flags2(1) | drep(3)
             | serial_hi(1)
        [8]  object(16) | interface(16) | activity(16)
        [56] server_boot(4) | interface_version(4) | sequence_number(4)
             | opnum(2) | interface_hint(2) | activity_hint(2)
             | fragment_length(2) | fragment_number(2) | auth_proto(1)
             | serial_lo(1)
        [80] NDR 参数封装（20 字节）+ 块序列

    NDR 参数封装：请求是 `args_max | args_len | max_count | offset |
    actual_count`，响应把 `args_max` 换成 `status`（四个字节分别是
    ErrorCode / ErrorDecode / ErrorCode1 / ErrorCode2）。五个字段都是 4 字节。

    `max_count` / `actual_count` 是**块个数**（不是字节数）—— Scapy 在这里填
    的是字节数，tshark 按块个数解，本模块以 tshark 为准。

    `object_id` 默认 `UUID_PROFINET_IO`。`interface_id` 的缺省**按方向分流**：
    请求 → `UUID_IO_DEVICE_INTERFACE`（打给设备），响应 →
    `UUID_IO_CONTROLLER_INTERFACE`（打给控制器）。

    ⚠️ **P4-14（单重校验）**：IOConnect 的 `IOObjectID` / `SequenceNumber`
    在 Scapy 与 tshark 里都不可见 —— 本层把它们落在 DCE/RPC 头里**真实存在**
    的 object 槽与 sequence number 槽上（见模块 docstring 的登记）。

    `body` 必须是**合法的块序列** —— 不合法直接报错：块个数要填进
    `max_count`，数错了 tshark 那边就是一片乱码。
    """
    _check_u8("ptype", ptype)
    if ptype not in (PTYPE_REQUEST, PTYPE_RESPONSE):
        raise ValueError(
            f"ptype 非法：{ptype}（PROFINET IO 的 connectionless RPC 只用 "
            f"{PTYPE_REQUEST}（请求）与 {PTYPE_RESPONSE}（响应））"
        )
    _check_u16("opnum", opnum)
    _check_u32("序列号", sequence_number)

    obj = UUID_PROFINET_IO if object_id is None else _uuid_to_bytes(object_id, "对象 UUID")
    if interface_id is None:
        ifid = (
            UUID_IO_CONTROLLER_INTERFACE
            if ptype == PTYPE_RESPONSE
            else UUID_IO_DEVICE_INTERFACE
        )
    else:
        ifid = _uuid_to_bytes(interface_id, "接口 UUID")

    blocks = _split_blocks(body)
    count = len(blocks)
    args_len = len(body)
    if ptype == PTYPE_REQUEST:
        ndr = struct.pack(">IIIII", args_len, args_len, count, 0, count)
    else:
        ndr = struct.pack(">IIIII", 0, args_len, count, 0, count)
    stub = ndr + body

    # fragment_length = stub 长度（NDR 封装 + 块序列）—— 见模块 docstring 的口径登记
    fragment_length = len(stub)
    _check_u16("分片长度", fragment_length)

    header = (
        struct.pack(">BBBB", 4, ptype, PFC_FLAGS, 0x00)
        + b"\x00\x00\x00"  # DREP：大端 / ASCII / IEEE
        + b"\x00"  # serial high
        + obj
        + ifid
        + b"\x00" * 16  # activity
        + struct.pack(">III", 0, 1, sequence_number)
        + struct.pack(">H", opnum)
        + struct.pack(">HH", 0xFFFF, 0xFFFF)  # interface / activity hint
        + struct.pack(">HH", fragment_length, 0)  # fragment length / number
        + b"\x00\x00"  # auth proto / serial low
    )
    assert len(header) == RPC_HEADER_LEN  # noqa: S101 —— 结构自检，不是运行时校验
    return header + stub


def parse_dce_rpc_stub(data: bytes) -> dict:
    """解析 PROFINET IO 的 RPC 帧，返回头字段 + NDR 字段 + 体。

    返回字典的键：

      · 头：`rpc_vers` / `ptype` / `pfc_flags` / `flags2` / `drep` /
        `serial` / `object_id` / `interface_id` / `activity_id` /
        `server_boot` / `interface_version` / `sequence_number` / `opnum` /
        `interface_hint` / `activity_hint` / `fragment_length` /
        `fragment_number` / `auth_proto`；
      · NDR：`args_max` / `status` / `args_len` / `max_count` / `offset` /
        `actual_count`（**请求才有 `args_max`、响应才有 `status`**；不属于该
        方向的那个字段缺席，而不是填 0 —— 0 是有意义的取值）；
      · `body`：块序列的原始字节。

    UUID 字段给的是**规范字符串**（`dea00000-6c97-11d1-8271-00c04e208814`）。
    """
    if len(data) < RPC_HEADER_LEN:
        raise ValueError(f"DCE/RPC 头不足 {RPC_HEADER_LEN} 字节：{len(data)}")

    (
        rpc_vers,
        ptype,
        pfc_flags,
        flags2,
        drep0,
        drep1,
        drep2,
        serial_hi,
    ) = struct.unpack(">BBBBBBBB", data[:8])
    object_id = data[8:24]
    interface_id = data[24:40]
    activity_id = data[40:56]
    server_boot, interface_version, sequence_number = struct.unpack(">III", data[56:68])
    opnum = struct.unpack(">H", data[68:70])[0]
    interface_hint, activity_hint = struct.unpack(">HH", data[70:74])
    fragment_length, fragment_number = struct.unpack(">HH", data[74:78])
    auth_proto, serial_lo = data[78], data[79]

    if len(data) < RPC_HEADER_LEN + _NDR_HEADER_LEN:
        raise ValueError(
            f"NDR 参数封装不足 {_NDR_HEADER_LEN} 字节："
            f"{len(data) - RPC_HEADER_LEN}"
        )
    first, args_len, max_count, offset, actual_count = struct.unpack(
        ">IIIII", data[RPC_HEADER_LEN : RPC_HEADER_LEN + _NDR_HEADER_LEN]
    )
    body_start = RPC_HEADER_LEN + _NDR_HEADER_LEN
    body = data[body_start:]
    if len(body) < args_len:
        raise ValueError(
            f"RPC 帧被截断：声明 {args_len} 字节的报文体，实际只剩 {len(body)} 字节"
        )
    body = body[:args_len]

    parsed = {
        "rpc_vers": rpc_vers,
        "ptype": ptype,
        "pfc_flags": pfc_flags,
        "flags2": flags2,
        "drep": bytes((drep0, drep1, drep2)),
        "serial": (serial_hi << 8) | serial_lo,
        "object_id": _uuid_to_str(object_id),
        "interface_id": _uuid_to_str(interface_id),
        "activity_id": _uuid_to_str(activity_id),
        "server_boot": server_boot,
        "interface_version": interface_version,
        "sequence_number": sequence_number,
        "opnum": opnum,
        "interface_hint": interface_hint,
        "activity_hint": activity_hint,
        "fragment_length": fragment_length,
        "fragment_number": fragment_number,
        "auth_proto": auth_proto,
        "args_len": args_len,
        "max_count": max_count,
        "offset": offset,
        "actual_count": actual_count,
        "body": body,
    }
    if ptype == PTYPE_RESPONSE:
        parsed["status"] = first
    else:
        parsed["args_max"] = first
    return parsed


# ---------------------------------------------------------------- 具体的块


def build_ar_block(
    *,
    ar_uuid: bytes | str | uuid.UUID = b"\x00" * 16,
    session_key: int = 0,
    cm_initiator_mac: bytes = b"\x00" * 6,
    cm_initiator_object_uuid: bytes | str | uuid.UUID = UUID_IO_DEVICE_INTERFACE,
    ar_type: int = 1,
    ar_properties: int = AR_PROPERTIES_STATE_ACTIVE,
    activity_timeout_factor: int = 1000,
    udprt_port: int = CM_UDPRT_PORT,
    station_name: bytes = b"",
) -> bytes:
    """ARBlockReq（块类型 0x0101）—— 建立应用关系（AR）时用。

    体布局（**全大端**）：`ARType(2) | ARUUID(16) | SessionKey(2) |
    CMInitiatorMacAdd(6) | CMInitiatorObjectUUID(16) | ARProperties(4) |
    CMInitiatorActivityTimeoutFactor(2) | CMInitiatorUDPRTPort(2) |
    StationNameLength(2) | CMInitiatorStationName(变长)`。

    依据：Scapy `pnio_rpc.py:776-809` 的 `ARBlockReq` 形状 +
    **tshark 4.4.14 实测**（逐字段对拍，零 expert 告警）。

    `ARProperties` 是个 32 位的位域，位序见模块 docstring —— 默认值
    `AR_PROPERTIES_STATE_ACTIVE`（State = Active）。
    """
    _check_u16("AR 类型", ar_type)
    _check_u16("Session Key", session_key)
    _check_u32("AR 属性", ar_properties)
    _check_u16("活动超时因子", activity_timeout_factor)
    _check_u16("UDPRT 端口", udprt_port)
    if len(cm_initiator_mac) != 6:
        raise ValueError(
            f"CMInitiatorMacAdd 长度非法：{len(cm_initiator_mac)} 字节（MAC 是 6 字节）"
        )
    if len(station_name) > 0xFFFF:
        raise ValueError(f"站名过长：{len(station_name)} 字节（长度字段只有 2 字节）")
    body = (
        struct.pack(">H", ar_type)
        + _uuid_to_bytes(ar_uuid, "AR UUID")
        + struct.pack(">H", session_key)
        + cm_initiator_mac
        + _uuid_to_bytes(cm_initiator_object_uuid, "CMInitiator 对象 UUID")
        + struct.pack(">I", ar_properties)
        + struct.pack(">H", activity_timeout_factor)
        + struct.pack(">H", udprt_port)
        + struct.pack(">H", len(station_name))
        + station_name
    )
    return build_rpc_block(
        block_type=BLOCK_TYPE_AR_BLOCK_REQ, block_version=BLOCK_VERSION_1_0, body=body
    )


def build_iocr_block(
    *,
    iocr_type: int = IOCR_TYPE_INPUT,
    iocr_reference: int = 1,
    lt: int = CM_UDPRT_PORT,
    iocr_properties: int = 0,
    data_length: int = 40,
    frame_id: int = 0x8000,
    send_clock_factor: int = 32,
    reduction_ratio: int = 32,
    phase: int = 1,
    sequence: int = 0,
    frame_send_offset: int = 0xFFFFFFFF,
    watchdog_factor: int = 10,
    data_hold_factor: int = 10,
    iocr_tag_header: int = 0xC000,
    multicast_mac: bytes = b"\x01\x00\x5e\x01\x00\x00",
    apis: Iterable[Sequence] = (),
) -> bytes:
    """IOCRBlockReq（块类型 0x0102）—— 建立 IO 连接关系（IOCR）时用。

    体布局（**全大端**）：`IOCRType(2) | IOCRReference(2) | LT(2) |
    IOCRProperties(4) | DataLength(2) | FrameID(2) | SendClockFactor(2) |
    ReductionRatio(2) | Phase(2) | Sequence(2) | FrameSendOffset(4) |
    WatchdogFactor(2) | DataHoldFactor(2) | IOCRTagHeader(2) |
    IOCRMulticastMACAdd(6) | API 列表`。

    API 列表：`NumberOfAPIs(2)`，然后每个 API 是
    `API(4) | NumberOfIODataObjects(2) | IO 数据对象… |
    NumberOfIOCS(2) | IOCS…`。IO 数据对象与 IOCS 都是
    `SlotNumber(2) | SubslotNumber(2) | FrameOffset(2)`（**各 6 字节**）。

    `apis` 的每一项是 `(API 号, IO 数据对象列表, IOCS 列表)`，
    后两个列表的元素是 `(slot, subslot, frame_offset)` 三元组。

    依据：Scapy `pnio_rpc.py:868-901` 的 `IOCRBlockReq` 形状 +
    **tshark 4.4.14 实测**（逐字段对拍，零 expert 告警）。
    """
    _check_u16("IOCR 类型", iocr_type)
    _check_u16("IOCR 引用号", iocr_reference)
    _check_u16("LT", lt)
    _check_u32("IOCR 属性", iocr_properties)
    _check_u16("数据长度", data_length)
    _check_u16("Frame ID", frame_id)
    _check_u16("发送时钟因子", send_clock_factor)
    _check_u16("缩减比", reduction_ratio)
    _check_u16("相位", phase)
    _check_u16("序号", sequence)
    _check_u32("帧发送偏移", frame_send_offset)
    _check_u16("看门狗因子", watchdog_factor)
    _check_u16("数据保持因子", data_hold_factor)
    _check_u16("IOCR 标签头", iocr_tag_header)
    if len(multicast_mac) != 6:
        raise ValueError(
            f"组播 MAC 长度非法：{len(multicast_mac)} 字节（MAC 是 6 字节）"
        )

    api_bytes = b""
    api_count = 0
    for api in apis:
        api_number, io_data_objects, iocs = api
        _check_u32("API 号", api_number)
        _check_u16("IO 数据对象数", len(io_data_objects))
        _check_u16("IOCS 条数", len(iocs))
        api_bytes += struct.pack(">I", api_number)
        api_bytes += struct.pack(">H", len(io_data_objects))
        for item in io_data_objects:
            slot, subslot, frame_offset = item
            _check_u16("槽号", slot)
            _check_u16("子槽号", subslot)
            _check_u16("帧偏移", frame_offset)
            api_bytes += struct.pack(">HHH", slot, subslot, frame_offset)
        api_bytes += struct.pack(">H", len(iocs))
        for item in iocs:
            slot, subslot, frame_offset = item
            _check_u16("槽号", slot)
            _check_u16("子槽号", subslot)
            _check_u16("帧偏移", frame_offset)
            api_bytes += struct.pack(">HHH", slot, subslot, frame_offset)
        api_count += 1

    _check_u16("API 数", api_count)
    body = (
        struct.pack(">HHH", iocr_type, iocr_reference, lt)
        + struct.pack(">I", iocr_properties)
        + struct.pack(">H", data_length)
        + struct.pack(">H", frame_id)
        + struct.pack(">H", send_clock_factor)
        + struct.pack(">H", reduction_ratio)
        + struct.pack(">H", phase)
        + struct.pack(">H", sequence)
        + struct.pack(">I", frame_send_offset)
        + struct.pack(">H", watchdog_factor)
        + struct.pack(">H", data_hold_factor)
        + struct.pack(">H", iocr_tag_header)
        + multicast_mac
        + struct.pack(">H", api_count)
        + api_bytes
    )
    return build_rpc_block(
        block_type=BLOCK_TYPE_IOCR_BLOCK_REQ, block_version=BLOCK_VERSION_1_0, body=body
    )


def build_expected_submodule_block(
    *,
    apis: Iterable[Sequence] = (),
) -> bytes:
    """ExpectedSubmoduleBlockReq（块类型 0x0104）—— 声明预期的子模块结构。

    体布局（**全大端**）：`NumberOfAPIs(2)`，然后每个 API 是
    `API(4) | SlotNumber(2) | ModuleIdentNumber(4) | ModuleProperties(2) |
    NumberOfSubmodules(2) | 子模块…`；每个子模块是
    `SubslotNumber(2) | SubmoduleIdentNumber(4) | SubmoduleProperties(2) |
    DataDescription(2) | SubmoduleDataLength(2) | LengthIOCS(1) |
    LengthIOPS(1)`。

    ⚠️ **一个子模块可以有多条 DataDescription** —— `SubmoduleProperties`
    的低两位（Type）决定条数：**3 = 输入+输出 → 必须写两条**
    （第一条 Input、第二条 Output）。少写一条，tshark 那边立刻
    `[Malformed Packet: PNIO (Device Interface)]`，所以本构造器在
    `Type == 3` 而条数不足 2 时**直接报错**。

    `apis` 的每一项是 `(API 号, 槽号, 模块标识号, 模块属性, 子模块列表)`；
    子模块列表的元素是 `(子槽号, 子模块标识号, 子模块属性, 数据描述列表)`；
    数据描述列表的元素是 `(数据描述, 子模块数据长度, IOCS 长度, IOPS 长度)`
    四元组。

    `DataDescription`：**1 = Input、2 = Output**（大端）。

    依据：Scapy `pnio_rpc.py:1105-1114` 的形状 + **tshark 4.4.14 实测**
    （逐字段对拍，零 expert 告警；Type=3 的两条 DataDescription 由
    tshark 的 `dissect_ExpectedSubmoduleBlockReq_block` 逐位实测钉死）。
    """
    api_bytes = b""
    api_count = 0
    for api in apis:
        api_number, slot, module_ident, module_properties, submodules = api
        _check_u32("API 号", api_number)
        _check_u16("槽号", slot)
        _check_u32("模块标识号", module_ident)
        _check_u16("模块属性", module_properties)
        _check_u16("子模块数", len(submodules))
        api_bytes += struct.pack(">IHI", api_number, slot, module_ident)
        api_bytes += struct.pack(">H", module_properties)
        api_bytes += struct.pack(">H", len(submodules))
        for sub in submodules:
            subslot, ident, properties, data_descriptions = sub
            _check_u16("子槽号", subslot)
            _check_u32("子模块标识号", ident)
            _check_u16("子模块属性", properties)
            _check_u16("数据描述条数", len(data_descriptions))
            expected = 2 if properties & SUBMODULE_PROPERTIES_TYPE_MASK == (
                SUBMODULE_PROPERTIES_TYPE_INPUT_AND_OUTPUT
            ) else 1
            if len(data_descriptions) < expected:
                raise ValueError(
                    f"子模块属性 0x{properties:04x}（Type = "
                    f"{properties & SUBMODULE_PROPERTIES_TYPE_MASK}）要求 {expected} 条 "
                    f"DataDescription，实际给了 {len(data_descriptions)} 条"
                )
            api_bytes += struct.pack(">HIH", subslot, ident, properties)
            for dd in data_descriptions:
                data_description, data_length, length_iocs, length_iops = dd
                _check_u16("数据描述", data_description)
                _check_u16("子模块数据长度", data_length)
                _check_u8("IOCS 长度", length_iocs)
                _check_u8("IOPS 长度", length_iops)
                api_bytes += struct.pack(">HH", data_description, data_length)
                api_bytes += bytes((length_iocs, length_iops))
        api_count += 1

    _check_u16("API 数", api_count)
    body = struct.pack(">H", api_count) + api_bytes
    return build_rpc_block(
        block_type=BLOCK_TYPE_EXPECTED_SUBMODULE_BLOCK_REQ,
        block_version=BLOCK_VERSION_1_0,
        body=body,
    )


def build_alarm_cr_block(
    *,
    alarm_cr_type: int = 1,
    lt: int = CM_UDPRT_PORT,
    alarm_cr_properties: int = 0,
    rta_timeout_factor: int = 1,
    rta_retries: int = 3,
    local_alarm_reference: int = 3,
    max_alarm_data_length: int = 0x00C8,
    tag_header_high: int = 0xC000,
    tag_header_low: int = 0xA000,
) -> bytes:
    """AlarmCRBlockReq（块类型 0x0103）—— 建立报警 CR 时用。

    体布局（**全大端**）：`AlarmCRType(2) | LT(2) | AlarmCRProperties(4) |
    RTATimeoutFactor(2) | RTARetries(2) | LocalAlarmReference(2) |
    MaxAlarmDataLength(2) | AlarmCRTagHeaderHigh(2) | AlarmCRTagHeaderLow(2)`。

    `AlarmCRProperties` 是 32 位位域：**bit1 = Transport**（0 = RTA_CLASS_1、
    1 = RTA_CLASS_UDP）、**bit0 = priority**（0 = 用用户优先级、1 = 只用低
    优先级），其余保留（tshark 实测的位序）。

    依据：Scapy `pnio_rpc.py:1133-1151` 的形状 + **tshark 4.4.14 实测**
    （逐字段对拍，零 expert 告警）。
    """
    _check_u16("AlarmCR 类型", alarm_cr_type)
    _check_u16("LT", lt)
    _check_u32("AlarmCR 属性", alarm_cr_properties)
    _check_u16("RTA 超时因子", rta_timeout_factor)
    _check_u16("RTA 重试次数", rta_retries)
    _check_u16("本地报警引用号", local_alarm_reference)
    _check_u16("最大报警数据长度", max_alarm_data_length)
    _check_u16("报警标签头高", tag_header_high)
    _check_u16("报警标签头低", tag_header_low)
    body = (
        struct.pack(">HH", alarm_cr_type, lt)
        + struct.pack(">I", alarm_cr_properties)
        + struct.pack(">HHHH", rta_timeout_factor, rta_retries, local_alarm_reference,
                      max_alarm_data_length)
        + struct.pack(">HH", tag_header_high, tag_header_low)
    )
    return build_rpc_block(
        block_type=BLOCK_TYPE_ALARM_CR_BLOCK_REQ, block_version=BLOCK_VERSION_1_0,
        body=body,
    )
