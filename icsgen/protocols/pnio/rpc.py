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

**Scapy 的 `DceRpc4` 头布局与 tshark 一致 —— 但**字节序由 DREP 决定，不是一句「全大端」能盖住的**。

  · Scapy 的 `DceRpc4` 头是 80 字节，字段顺序与 tshark 解出的
    `Object UUID / Interface / Activity / Server boot time / Interface Ver /
    Sequence num / Opnum / Interface Hint / Activity Hint / Fragment len /
    Fragment num / Auth proto / Serial Low` **逐项对得上**；
  · ✅ **DCE/RPC 层头字段与 NDR 参数封装的字节序由 DREP 决定**（P5 Task 1
    实测，覆盖 P4 的错误断言）：
      - **DREP `00 00 00`**（本仓默认，Wireshark 显示 `Order: Big-endian`）
        → 头 u16/u32（`opnum` / `fragment_length` / `sequence_number` …）与
        NDR 五字段全部**大端**，UUID 走 **RFC 4122 纯大端**；
      - **DREP `10 00 00`**（真设备常见，Wireshark 显示 `Order:
        Little-endian`）→ 头 u16/u32 与 NDR 五字段全部**小端**，UUID 走
        **RFC 4122 混合端序**（GUID 布局：前 4B LE + 中 2+2B LE + 后 8B BE）。
      - ⚠️ Wireshark 用 **DREP 首字节的 bit 4 (`0x10`)** 判端序（与
        DCE/RPC C701 §14.2.1 规范里的「bit 0 = integer representation」不同），
        本仓以 tshark 为准。
  · ✅ **PROFINET 读写块（pn_io.*）**（`block_type / block_length / seq /
    api / slot / subslot / index / record_data_length`）**恒为大端**，
    与 DREP 无关 —— P5-F1 实测：真设备 LE-DREP 帧上的块字节按 BE 解读，
    tshark 的 `pn_io` 子树完全对得上（`BlockType: 0x0009 / Index: 0xf840 /
    RecordDataLength: 0x00008000`）。这是本仓「三层块一律 `>` pack」能同时
    吃下 BE-DREP 与 LE-DREP 真样本的原因。
  · 本仓 `build_dce_rpc_stub` 的 **`drep` 参数**（默认 `"big"`）保留 P4 的
    默认字节 —— 大端 DREP + BE 头 + RFC 4122 顺序 UUID，与既有 84 变体的
    黄金快照逐字节相同；`drep="little"` 是 P5 Task 1 新增的**可选**分支，
    产出真设备常见的 LE-DREP + 混合端序 UUID 帧。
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

**这两处只有规范依据，没有 PROFINET 专属字段可以正面对拍 —— 但 P5 Task 1/3
后已能走通用 DCE/RPC 层字段间接观察（见下）。** 本模块不额外造字节：stub
体的开头就是 NDR 参数封装（tshark 实测如此，见上）。

✅ **P5 Task 3 状态更新（2026-11-13）：从「单重校验」升级为「跨协议间接观察」。**
既然这两个字段本就坐在 DCE/RPC 头的通用槽上，tshark 的**通用 DCE/RPC dissector**
就能读到它们（虽然不是通过 PROFINET 专属字段）：

  · `IOObjectID` → tshark 的 `dcerpc.obj_id`（object UUID 槽）；
  · `SequenceNumber` → tshark 的 `dcerpc.dg_seqnum`（sequence number 槽）。

`tests/test_pnio_parser_consistency.py` 已把这两个通用字段纳入逐帧 diff（catalog
9 RPC op × 变体的 54 帧全部命中）：两侧同时有值就必须相等。这仍**不是**
「PROFINET 直接观察」（工具不知道这个 UUID 在 IOConnect 语义下叫 IOObjectID），
而是「我们塑进的通用槽 ↔ tshark 读同一通用槽」的跨协议交叉。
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

#: NDR 响应的 `status` 四字节取值（tshark 把这一个 u32 拆成四个字段看，
#: 数值表随协议文档发布，`-G values` 可直接查）：
#: - `pn_io.error_code`（最高字节）：0x00 = OK、0x81 = PNIO、0xcf = RTA error；
#: - `pn_io.error_decode`：0x80 = PNIORW、0x81 = PNIO；
#: - `pn_io.error_code1`：0xb0-0xb8 = access 族、Connect 的 Faulty ARBlockReq
#:   = 1、Release 的 Faulty ReleaseBlock = 0x28、Control 的
#:   Faulty ControlBlockConnect = 0x14；
#: - `pn_io.error_code2`：按服务而变的细节号（Connect 块表里 4 =
#:   Error in Parameter ARType）。
#:
#: ⚠️ **四字节次序是探针实测出来的，不是推的**（`.scratch/probe_rpc_err2.py`）：
#: 只有按 `error_code | error_decode | error_code1 | error_code2` 大端拼成一个
#: u32，tshark 才会把错误完整命名成 `Error: "PNIO", "PNIORW",
#: "access: invalid index"`；摆错位置（例如 0x8001B000）就只剩三个未命名的
#: `(0x80) (0x1) (0xb0)`。另外 0xcf（RTA error）会让 tshark 出 Expert Info，
#: 本仓不用它。
STATUS_OK = 0x00000000


def ndr_status(error_code: int, error_decode: int, code1: int, code2: int) -> int:
    """按 tshark 的四字段次序拼 NDR status —— 上面的注释就是拼法本身。

    单独放一个函数是因为这四字节的次序极易写反，写反不报错、只是 tshark
    解不出名字；调用处用它能把「哪个字节是哪一维」写在参数名上。
    """
    value = 0
    for part in (error_code, error_decode, code1, code2):
        if not 0 <= int(part) <= 0xFF:
            raise ValueError(f"NDR status 的每一字节都要在 0-255，收到 {part}")
        value = (value << 8) | int(part)
    return value


#: `PNIORW` 访问类错误：记录索引、槽位、状态冲突、拒绝访问
STATUS_ACCESS_INVALID_INDEX = ndr_status(0x81, 0x80, 0xB0, 0x00)
STATUS_ACCESS_INVALID_SLOT = ndr_status(0x81, 0x80, 0xB2, 0x00)
STATUS_ACCESS_STATE_CONFLICT = ndr_status(0x81, 0x80, 0xB5, 0x00)
STATUS_ACCESS_DENIED = ndr_status(0x81, 0x80, 0xB6, 0x00)
#: `PNIO` 服务类错误：按出错的那个块来报（同一张 error_code2 表按服务分族）
STATUS_CONNECT_FAULTY_AR = ndr_status(0x81, 0x81, 0x01, 0x04)
STATUS_RELEASE_FAULTY_AR = ndr_status(0x81, 0x81, 0x28, 0x00)
STATUS_CONTROL_FAULTY_BLOCK = ndr_status(0x81, 0x81, 0x14, 0x00)
#: 未知 opnum：规范上没有专门的「接口/操作不存在」组合，用 Read 族的
#: `access: invalid index` 表达「这条记录/这个操作我这儿不存在」
STATUS_SERVICE_UNSUPPORTED = STATUS_ACCESS_INVALID_INDEX

#: 上面那几个组合在 tshark `pn_io.Info` 里的原文（实测
#: `.scratch/probe_rpc_err2.py`，零 expert 的那几条）。只用来把产物里的
#: 数字翻成人能读的句子，不参与编帧。
STATUS_NAMES = {
    STATUS_OK: "OK",
    STATUS_ACCESS_INVALID_INDEX: 'Error: "PNIO", "PNIORW", "access: invalid index"',
    STATUS_ACCESS_INVALID_SLOT: 'Error: "PNIO", "PNIORW", "access: invalid slot/subslot"',
    STATUS_ACCESS_STATE_CONFLICT: 'Error: "PNIO", "PNIORW", "access: state conflict"',
    STATUS_ACCESS_DENIED: 'Error: "PNIO", "PNIORW", "access denied"',
    STATUS_CONNECT_FAULTY_AR: 'Error: "PNIO", "PNIO", "Connect: Faulty ARBlockReq",'
    ' "Error in Parameter ARType"',
    STATUS_RELEASE_FAULTY_AR: 'Error: "PNIO", "PNIO", "Release: Faulty ReleaseBlock"',
    STATUS_CONTROL_FAULTY_BLOCK: 'Error: "PNIO", "PNIO", "IODControl: Faulty ControlBlockConnect"',
}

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

#: RPC 头 interface 槽的 UUID —— 参数服务器接口（`ps_*` 操作打给参数服务器时用）
#: 出处：Scapy `pnio_rpc.py:319-320` 的 `UUID_IO_ParameterServerInterface`。
UUID_IO_PARAMETER_SERVER_INTERFACE = bytes.fromhex("dea000046c9711d1827100a02442df7d")

#: `pfc_flags` —— first_frag | last_frag | object。
#: ⚠️ 不能是 0：UDP 34964 靠启发式认帧，0 会被 WireGuard 的启发式抢走。
PFC_FLAGS = 0x83

#: DREP 首字节（3 字节 DREP 的最高位，位于帧内 offset 4）。
#: - `DREP_BIG = 0x00` → tshark 显示 `Order: Big-endian`，头字段与 NDR 走大端、
#:   UUID 走 RFC 4122 纯大端。本仓默认。
#: - `DREP_LITTLE = 0x10` → tshark 显示 `Order: Little-endian`，头字段与 NDR
#:   走小端、UUID 走 GUID 混合端序。真设备常见。
#: ⚠ Wireshark 用 bit 4 (0x10) 判端序（与 DCE/RPC C701 规范的 bit 0 不同）。
DREP_BIG = 0x00
DREP_LITTLE = 0x10
#: DREP 首字节的端序掩码：置位 → 小端。
DREP_ENDIAN_MASK = 0x10

#: 块版本 —— PROFINET 的 RPC 块版本是 **1.0**。
#: ⚠️ 0.0 会让 tshark 报 `Block version 0.0 not implemented yet!`。
BLOCK_VERSION_1_0 = 0x0100

#: 块类型
BLOCK_TYPE_AR_BLOCK_REQ = 0x0101
BLOCK_TYPE_IOCR_BLOCK_REQ = 0x0102
BLOCK_TYPE_ALARM_CR_BLOCK_REQ = 0x0103
BLOCK_TYPE_EXPECTED_SUBMODULE_BLOCK_REQ = 0x0104

#: 读写块的块类型（Scapy `pnio_rpc.py:468/520/629`）。
#: ⚠️ WriteMultiple 与单条 Write **同块类型 0x0008** —— 区别只在 `index`：
#: WriteMultiple 的 `index = 0xE040`（Scapy `pnio_rpc.py:221` 的 "WriteMultiple"），
#: 且体后紧跟若干条 IODWriteReq 块。
BLOCK_TYPE_IOD_WRITE_REQ = 0x0008
BLOCK_TYPE_IOD_READ_REQ = 0x0009

#: WriteMultiple 的 index（`IOD_WRITE_REQ_INDEX[0xe040] = "WriteMultiple"`）
IOD_WRITE_INDEX_MULTIPLE = 0xE040

#: 响应方向的块类型（Scapy 的 `get_response` 把请求块类型 +0x8000）
BLOCK_TYPE_AR_BLOCK_RES = 0x8101
BLOCK_TYPE_IOCR_BLOCK_RES = 0x8102
BLOCK_TYPE_ALARM_CR_BLOCK_RES = 0x8103
BLOCK_TYPE_MODULE_DIFF_BLOCK = 0x8104

#: ControlCommand 的位值（Scapy `pnio_rpc.py:379-386` 的位序：声明顺序 = 高位优先，
#: reserved 占 bit15..7，其后 7 个单比特位从 bit6 到 bit0）。
CONTROL_COMMAND_PRM_BEGIN = 1 << 6            # 0x0040
CONTROL_COMMAND_READY_FOR_RT_CLASS_3 = 1 << 5  # 0x0020
CONTROL_COMMAND_READY_FOR_COMPANION = 1 << 4   # 0x0010
CONTROL_COMMAND_DONE = 1 << 3                  # 0x0008
CONTROL_COMMAND_RELEASE = 1 << 2               # 0x0004
CONTROL_COMMAND_APPLICATION_READY = 1 << 1     # 0x0002
CONTROL_COMMAND_PRM_END = 1 << 0               # 0x0001

#: ControlBlockReq 的基础块类型（Scapy `pnio_rpc.py:63-70`，Plug 变体 +1）。
CONTROL_BLOCK_TYPE_PRM_END = 0x0110
CONTROL_BLOCK_TYPE_PLUG = 0x0111
CONTROL_BLOCK_TYPE_APPLICATION_READY = 0x0112
CONTROL_BLOCK_TYPE_APPLICATION_READY_PLUG = 0x0113
CONTROL_BLOCK_TYPE_RELEASE = 0x0114
CONTROL_BLOCK_TYPE_READY_FOR_COMPANION = 0x0116
CONTROL_BLOCK_TYPE_READY_FOR_RT_CLASS_3 = 0x0117
CONTROL_BLOCK_TYPE_PRM_BEGIN = 0x0118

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
    """任意形式的 UUID → **规范字节**（RFC 4122 的 16 字节形式，= `uuid.UUID.bytes`）。

    ⚠️ 返回的是**规范字节**，不是线上字节 —— 线上字节还得看 DREP：
      · BE-DREP → 直接用规范字节（大端）；
      · LE-DREP → 再过一道 `_uuid_to_bytes_mixed`（GUID 混合端序）。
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


def _uuid_to_bytes_mixed(canonical: bytes) -> bytes:
    """规范 UUID 字节 → **小端 DREP 下的线上字节**（RFC 4122 混合端序 / GUID 布局）。

    布局：`time_low(4 LE) | time_mid(2 LE) | time_hi(2 LE) | clock_seq(2 BE)
    | node(6 BE)`。真设备的 `dea00000-6c97-11d1-…` 在线上就是
    `00 00 a0 de 97 6c d1 11 82 71 …`。
    """
    return (
        canonical[0:4][::-1]
        + canonical[4:6][::-1]
        + canonical[6:8][::-1]
        + canonical[8:16]
    )


def _uuid_from_bytes_mixed(wire: bytes) -> bytes:
    """小端 DREP 线上字节 → 规范 UUID 字节（`_uuid_to_bytes_mixed` 的逆）。"""
    return (
        wire[0:4][::-1]
        + wire[4:6][::-1]
        + wire[6:8][::-1]
        + wire[8:16]
    )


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
    record_data: bytes = b"",
    sequence_number: int = 1,
    drep: str = "big",
    status: int = STATUS_OK,
) -> bytes:
    """PROFINET IO 的 RPC 帧：DCE/RPC v4 connectionless 头 + NDR 参数封装 + 体。

    布局（头字段与 NDR 的字节序由 `drep` 决定；**块序列恒为大端**）：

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

    `drep`（P5 Task 1 新增）取 `"big"`（默认）或 `"little"`：
      · `"big"` → DREP `00 00 00`，头 u16/u32 与 NDR 走大端，UUID 走 RFC 4122
        纯大端 —— **与 P4 的 84 变体黄金快照逐字节相同**；
      · `"little"` → DREP `10 00 00`（真设备常见），头 u16/u32 与 NDR 走小端，
        UUID 走 GUID 混合端序。
    不管 `drep` 取何值，**块序列（`body` / `record_data` 里的 pn_io 块）恒为大端**
    （P5-F1 实测）。

    ⚠️ **P4-14（单重校验）**：IOConnect 的 `IOObjectID` / `SequenceNumber`
    在 Scapy 与 tshark 里都不可见 —— 本层把它们落在 DCE/RPC 头里**真实存在**
    的 object 槽与 sequence number 槽上（见模块 docstring 的登记）。

    `body` 必须是**合法的块序列** —— 不合法直接报错：块个数要填进
    `max_count`，数错了 tshark 那边就是一片乱码。

    `record_data` 是**块序列之后**紧跟的裸数据（Read/Write 的记录数据）——
    它**不是块**，不计入 `max_count`，但计入 `args_len` 与 `fragment_length`。
    这是 Scapy 与 tshark 的一致口径：`IODWriteReq` 的 `recordDataLength` 描述的是
    块**之外**的记录数据（`bind_layers(IODWriteReq, FParametersBlock, …)`），
    而非块内字节。

    `status` 只用于**响应**：NDR 参数封装的第一个 4 字节在请求里是
    `args_max`、在响应里是 `status`（tshark 拆成 ErrorCode / ErrorDecode /
    ErrorCode1 / ErrorCode2 四个单字节字段）。缺省 0 = 无错，所以既有黄金
    快照的字节不变；服务端出错时传上面那几张表里的组合（见
    :data:`STATUS_ACCESS_INVALID_INDEX` 等），**错误码由服务端定**，不是
    客户端能伪装的字节。
    """
    _check_u8("ptype", ptype)
    if ptype not in (PTYPE_REQUEST, PTYPE_RESPONSE):
        raise ValueError(
            f"ptype 非法：{ptype}（PROFINET IO 的 connectionless RPC 只用 "
            f"{PTYPE_REQUEST}（请求）与 {PTYPE_RESPONSE}（响应））"
        )
    _check_u16("opnum", opnum)
    _check_u32("序列号", sequence_number)
    _check_u32("NDR 状态", status)
    if drep not in ("big", "little"):
        raise ValueError(f"drep 非法：{drep!r}（只接受 'big' 或 'little'）")

    obj = UUID_PROFINET_IO if object_id is None else _uuid_to_bytes(object_id, "对象 UUID")
    if interface_id is None:
        ifid = (
            UUID_IO_CONTROLLER_INTERFACE
            if ptype == PTYPE_RESPONSE
            else UUID_IO_DEVICE_INTERFACE
        )
    else:
        ifid = _uuid_to_bytes(interface_id, "接口 UUID")

    little = drep == "little"
    # 头字段与 NDR 的端序前缀；块序列不受影响（恒为 '>'）。
    end = "<" if little else ">"
    # 线上 UUID：LE-DREP 走混合端序，BE-DREP 直接用规范字节。
    to_wire = _uuid_to_bytes_mixed if little else (lambda b: b)

    blocks = _split_blocks(body)
    count = len(blocks)
    args_len = len(body) + len(record_data)
    if ptype == PTYPE_REQUEST:
        ndr = struct.pack(f"{end}IIIII", args_len, args_len, count, 0, count)
    else:
        ndr = struct.pack(f"{end}IIIII", status, args_len, count, 0, count)
    stub = ndr + body + record_data

    # fragment_length = stub 长度（NDR 封装 + 块序列）—— 见模块 docstring 的口径登记
    fragment_length = len(stub)
    _check_u16("分片长度", fragment_length)

    drep0 = DREP_LITTLE if little else DREP_BIG
    header = (
        struct.pack(">BBBB", 4, ptype, PFC_FLAGS, 0x00)
        + bytes((drep0, 0x00, 0x00))  # DREP：端序(bit4) / ASCII / IEEE
        + b"\x00"  # serial high
        + to_wire(obj)
        + to_wire(ifid)
        + b"\x00" * 16  # activity
        + struct.pack(f"{end}III", 0, 1, sequence_number)
        + struct.pack(f"{end}H", opnum)
        + struct.pack(f"{end}HH", 0xFFFF, 0xFFFF)  # interface / activity hint
        + struct.pack(f"{end}HH", fragment_length, 0)  # fragment length / number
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
      · `body`：块序列的原始字节；
      · `drep_mode`：`"big"` 或 `"little"`（由 `data[4]` 的 bit 4 实测得出）。

    **自动分流 DREP**（P5 Task 1）：头字段与 NDR 按 DREP 声明的端序解，
    三个 UUID 字段（`object_id` / `interface_id` / `activity_id`）统一
    返回**规范字符串**（`dea00000-…`）—— BE-DREP 下线上字节就是规范字节，
    LE-DREP 下线上字节走混合端序，解时需先过一道 `_uuid_from_bytes_mixed`。

    不管 DREP 取何值，**块序列（`body` / `record_data` 里的 pn_io 块）恒为大端**
    （P5-F1 实测）—— 所以下面的块遍历循环固定用 `>H`。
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
    # 头字段与 NDR 的端序由 DREP 首字节的 bit 4 决定（tshark 实测）。
    little = bool(drep0 & DREP_ENDIAN_MASK)
    end = "<" if little else ">"
    from_wire = _uuid_from_bytes_mixed if little else (lambda b: b)

    object_id = data[8:24]
    interface_id = data[24:40]
    activity_id = data[40:56]
    server_boot, interface_version, sequence_number = struct.unpack(f"{end}III", data[56:68])
    opnum = struct.unpack(f"{end}H", data[68:70])[0]
    interface_hint, activity_hint = struct.unpack(f"{end}HH", data[70:74])
    fragment_length, fragment_number = struct.unpack(f"{end}HH", data[74:78])
    auth_proto, serial_lo = data[78], data[79]

    if len(data) < RPC_HEADER_LEN + _NDR_HEADER_LEN:
        raise ValueError(
            f"NDR 参数封装不足 {_NDR_HEADER_LEN} 字节："
            f"{len(data) - RPC_HEADER_LEN}"
        )
    first, args_len, max_count, offset, actual_count = struct.unpack(
        f"{end}IIIII", data[RPC_HEADER_LEN : RPC_HEADER_LEN + _NDR_HEADER_LEN]
    )
    body_start = RPC_HEADER_LEN + _NDR_HEADER_LEN
    region = data[body_start : body_start + args_len]
    if len(region) < args_len:
        raise ValueError(
            f"RPC 帧被截断：声明 {args_len} 字节的报文体，实际只剩 {len(region)} 字节"
        )
    # 贪心遍历块序列：能整块解出来的算块，剩下的尾部字节是块之外的
    # `record_data`（Read/Write 的记录数据）。
    consumed = 0
    while consumed + 6 <= len(region):
        block_length = struct.unpack(">H", region[consumed + 2 : consumed + 4])[0]
        if block_length < 2:
            break
        total = 4 + block_length
        if consumed + total > len(region):
            break
        consumed += total
    body = region[:consumed]
    record_data = region[consumed:]

    parsed = {
        "rpc_vers": rpc_vers,
        "ptype": ptype,
        "pfc_flags": pfc_flags,
        "flags2": flags2,
        "drep": bytes((drep0, drep1, drep2)),
        "drep_mode": "little" if little else "big",
        "serial": (serial_hi << 8) | serial_lo,
        "object_id": _uuid_to_str(from_wire(object_id)),
        "interface_id": _uuid_to_str(from_wire(interface_id)),
        "activity_id": _uuid_to_str(from_wire(activity_id)),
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
        "record_data": record_data,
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


# ---------------------------------------------------------------- 读写块


def _io_rw_body(
    *,
    seq_num: int,
    ar_uuid: bytes | str | uuid.UUID,
    api: int,
    slot: int,
    subslot: int,
    index: int,
    record_data_length: int,
) -> bytes:
    """IODWriteReq / IODReadReq 的公共体（两者同形，58 字节）。

    `seqNum(2) | ARUUID(16) | API(4) | SlotNumber(2) | SubslotNumber(2) |
    padding(2) | index(2) | recordDataLength(4) | RWPadding(24)`。

    依据：Scapy `pnio_rpc.py:455-466`（IODWriteReq）与 `:508-518`
    （IODReadReq）的字段声明 —— 两者的体布局完全一致。
    """
    _check_u16("序号", seq_num)
    _check_u32("API", api)
    _check_u16("槽号", slot)
    _check_u16("子槽号", subslot)
    _check_u16("index", index)
    _check_u32("记录数据长度", record_data_length)
    return (
        struct.pack(">H", seq_num)
        + _uuid_to_bytes(ar_uuid, "AR UUID")
        + struct.pack(">IHH", api, slot, subslot)
        + b"\x00\x00"  # padding
        + struct.pack(">HI", index, record_data_length)
        + b"\x00" * 24  # RWPadding
    )


def build_iocd_read_block(
    *,
    seq_num: int = 0,
    ar_uuid: bytes | str | uuid.UUID = b"\x00" * 16,
    api: int = 0,
    slot: int = 0,
    subslot: int = 0,
    index: int = 0,
    record_data_length: int = 0,
) -> bytes:
    """IODReadReq（块类型 0x0009）—— 读记录时用。

    体见 `_io_rw_body`。`record_data_length` 在**读请求**里通常为 0
    （要读多少由服务端决定）。

    依据：Scapy `pnio_rpc.py:506-520`。
    """
    body = _io_rw_body(
        seq_num=seq_num, ar_uuid=ar_uuid, api=api, slot=slot, subslot=subslot,
        index=index, record_data_length=record_data_length,
    )
    return build_rpc_block(
        block_type=BLOCK_TYPE_IOD_READ_REQ, block_version=BLOCK_VERSION_1_0, body=body
    )


def build_iocd_write_block(
    *,
    seq_num: int = 0,
    ar_uuid: bytes | str | uuid.UUID = b"\x00" * 16,
    api: int = 0,
    slot: int = 0,
    subslot: int = 0,
    index: int = 0,
    record_data_length: int = 0,
) -> bytes:
    """IODWriteReq（块类型 0x0008）—— 写记录时用。

    体见 `_io_rw_body`。`record_data_length` 描述的是**块之外**紧跟的记录数据
    长度（记录数据本身由 `build_dce_rpc_stub` 的 `record_data` 参数携带，
    不在块体内）。

    依据：Scapy `pnio_rpc.py:453-468`。
    """
    body = _io_rw_body(
        seq_num=seq_num, ar_uuid=ar_uuid, api=api, slot=slot, subslot=subslot,
        index=index, record_data_length=record_data_length,
    )
    return build_rpc_block(
        block_type=BLOCK_TYPE_IOD_WRITE_REQ, block_version=BLOCK_VERSION_1_0, body=body
    )


def build_iocd_write_multiple_block(
    *,
    records: Sequence[bytes],
    seq_num: int = 0,
    ar_uuid: bytes | str | uuid.UUID = b"\x00" * 16,
) -> bytes:
    """IODWriteMultipleReq（块类型 0x0008、index = 0xE040）—— 一次写多条记录。

    外层块与单条 IODWriteReq 同形（体 58 字节），只是 `index = 0xE040`、
    `recordDataLength` = 内层各 IODWriteReq 块的总长，且**内层块紧跟在外层块之后**。

    ⚠️ `block_length` 恒为 **60**（外层体的版本(2) + 58）—— 内层块**不计入**外层
    块的 `block_length`（Scapy `pnio_rpc.py:635-654`：`block_length` 永远是 60，
    `recordDataLength` 才是内层块的长度）。因此解析时外层块之后就是内层块序列。

    内层块按 4 字节对齐拼接（Scapy 的 `PadFieldWithLen(…, 4)`），末尾填充去掉、
    `recordDataLength` 相应回退 —— 与 Scapy 的 `post_build` 一致。`records` 为空
    时报错（至少一条）。

    依据：Scapy `pnio_rpc.py:611-654`。
    """
    if len(records) < 1:
        raise ValueError("WriteMultiple 至少需要一条内层写块")
    # 4 字节对齐拼接，去掉最后一条的末尾填充
    payload = b""
    for block in records:
        payload += block
        pad = (-len(payload)) % 4
        payload += b"\x00" * pad
    trailing_pad = (-len(records[-1])) % 4
    if trailing_pad:
        payload = payload[:-trailing_pad]
    record_data_length = len(payload)
    body = _io_rw_body(
        seq_num=seq_num, ar_uuid=ar_uuid, api=0xFFFFFFFF, slot=0xFFFF,
        subslot=0xFFFF, index=IOD_WRITE_INDEX_MULTIPLE,
        record_data_length=record_data_length,
    )
    outer = build_rpc_block(
        block_type=BLOCK_TYPE_IOD_WRITE_REQ, block_version=BLOCK_VERSION_1_0, body=body
    )
    return outer + payload


# ---------------------------------------------------------------- 控制块


def _control_block_type(control_command: int, alarm_sequence_number: int) -> int:
    """按 ControlCommand 的位与 AlarmSequenceNumber 定块类型。

    优先级与判定照 Scapy `pnio_rpc.py:392-410` 的 `post_build`：只有 PrmEnd 与
    ApplicationReady 在 `AlarmSequenceNumber > 0` 时才升为 Plug 变体（0x0111/0x0113）。
    """
    if control_command & CONTROL_COMMAND_PRM_BEGIN:
        return CONTROL_BLOCK_TYPE_PRM_BEGIN
    if control_command & CONTROL_COMMAND_READY_FOR_RT_CLASS_3:
        return CONTROL_BLOCK_TYPE_READY_FOR_RT_CLASS_3
    if control_command & CONTROL_COMMAND_READY_FOR_COMPANION:
        return CONTROL_BLOCK_TYPE_READY_FOR_COMPANION
    if control_command & CONTROL_COMMAND_RELEASE:
        return CONTROL_BLOCK_TYPE_RELEASE
    if control_command & CONTROL_COMMAND_APPLICATION_READY:
        return (
            CONTROL_BLOCK_TYPE_APPLICATION_READY_PLUG
            if alarm_sequence_number > 0
            else CONTROL_BLOCK_TYPE_APPLICATION_READY
        )
    if control_command & CONTROL_COMMAND_PRM_END:
        return (
            CONTROL_BLOCK_TYPE_PLUG
            if alarm_sequence_number > 0
            else CONTROL_BLOCK_TYPE_PRM_END
        )
    raise ValueError(
        f"ControlCommand 无法定块类型：0x{control_command:04x}（至少要带一个已知命令位）"
    )


def build_iocd_control_block(
    *,
    control_command: int = CONTROL_COMMAND_PRM_END,
    ar_uuid: bytes | str | uuid.UUID = b"\x00" * 16,
    session_key: int = 0,
    alarm_sequence_number: int = 0,
    control_block_properties: int = 0,
) -> bytes:
    """IODControlReq（块类型 0x0110~0x0118）—— 连接建立期的状态迁移。

    体布局（**全大端**，26 字节）：`padding(2) | ARUUID(16) | SessionKey(2) |
    AlarmSequenceNumber(2) | ControlCommand(2) | ControlBlockProperties(2)`。

    `ControlCommand` 是 16 位位域（位序见常量表与 Scapy `pnio_rpc.py:379-386`）。
    **块类型由命令位与 `AlarmSequenceNumber` 共同决定**（`_control_block_type`）：
    只有 PrmEnd / ApplicationReady 在带 AlarmSequenceNumber(>0) 时升为 Plug 变体。

    依据：Scapy `pnio_rpc.py:370-411` 的 `IODControlReq` + `post_build`。
    """
    _check_u16("Session Key", session_key)
    _check_u16("报警序号", alarm_sequence_number)
    _check_u16("控制命令", control_command)
    _check_u16("控制块属性", control_block_properties)
    block_type = _control_block_type(control_command, alarm_sequence_number)
    body = (
        b"\x00\x00"  # padding
        + _uuid_to_bytes(ar_uuid, "AR UUID")
        + struct.pack(
            ">HHH", session_key, alarm_sequence_number, control_command
        )
        + struct.pack(">H", control_block_properties)
    )
    return build_rpc_block(
        block_type=block_type, block_version=BLOCK_VERSION_1_0, body=body
    )


# ---------------------------------------------------------------- 响应方向的块


def build_ar_block_res(
    *,
    ar_uuid: bytes | str | uuid.UUID = b"\x00" * 16,
    session_key: int = 0,
    cm_responder_mac: bytes = b"\x00" * 6,
    udprt_port: int = CM_UDPRT_PORT,
    ar_type: int = 1,
) -> bytes:
    """ARBlockRes（块类型 0x8101）—— Connect 响应里的 AR 块。

    体布局（**全大端**，28 字节）：`ARType(2) | ARUUID(16) | SessionKey(2) |
    CMResponderMacAdd(6) | CMResponderUDPRTPort(2)`。

    依据：Scapy `pnio_rpc.py:821-832`。
    """
    _check_u16("AR 类型", ar_type)
    _check_u16("Session Key", session_key)
    _check_u16("UDPRT 端口", udprt_port)
    if len(cm_responder_mac) != 6:
        raise ValueError(
            f"CMResponderMacAdd 长度非法：{len(cm_responder_mac)} 字节（MAC 是 6 字节）"
        )
    body = (
        struct.pack(">H", ar_type)
        + _uuid_to_bytes(ar_uuid, "AR UUID")
        + struct.pack(">H", session_key)
        + cm_responder_mac
        + struct.pack(">H", udprt_port)
    )
    return build_rpc_block(
        block_type=BLOCK_TYPE_AR_BLOCK_RES, block_version=BLOCK_VERSION_1_0, body=body
    )


def build_iocr_block_res(
    *,
    iocr_type: int = IOCR_TYPE_INPUT,
    iocr_reference: int = 1,
    frame_id: int = 0x8000,
) -> bytes:
    """IOCRBlockRes（块类型 0x8102）—— Connect 响应里的 IOCR 块。

    体布局（**全大端**，6 字节）：`IOCRType(2) | IOCRReference(2) | FrameID(2)`。

    依据：Scapy `pnio_rpc.py:913-922`。
    """
    _check_u16("IOCR 类型", iocr_type)
    _check_u16("IOCR 引用号", iocr_reference)
    _check_u16("Frame ID", frame_id)
    body = struct.pack(">HHH", iocr_type, iocr_reference, frame_id)
    return build_rpc_block(
        block_type=BLOCK_TYPE_IOCR_BLOCK_RES, block_version=BLOCK_VERSION_1_0, body=body
    )


def build_alarm_cr_block_res(
    *,
    alarm_cr_type: int = 1,
    local_alarm_reference: int = 0,
    max_alarm_data_length: int = 0,
) -> bytes:
    """AlarmCRBlockRes（块类型 0x8103）—— Connect 响应里的报警 CR 块。

    体布局（**全大端**，6 字节）：`AlarmCRType(2) | LocalAlarmReference(2) |
    MaxAlarmDataLength(2)`。

    依据：Scapy `pnio_rpc.py:1172-1180`。
    """
    _check_u16("AlarmCR 类型", alarm_cr_type)
    _check_u16("本地报警引用号", local_alarm_reference)
    _check_u16("最大报警数据长度", max_alarm_data_length)
    body = struct.pack(">HHH", alarm_cr_type, local_alarm_reference, max_alarm_data_length)
    return build_rpc_block(
        block_type=BLOCK_TYPE_ALARM_CR_BLOCK_RES, block_version=BLOCK_VERSION_1_0,
        body=body,
    )


def build_module_diff_block(*, apis: Iterable[Sequence]) -> bytes:
    """ModuleDiffBlock（块类型 0x8104）—— 期望/实际子模块结构差异的应答。

    体布局（**全大端**）：`NumberOfAPIs(2)`，每个 API 是
    `API(4) | NumberOfModules(2)`，每个模块是
    `SlotNumber(2) | ModuleIdentNumber(4) | ModuleState(2) | NumberOfSubmodules(2)`，
    每个子模块是 `SubslotNumber(2) | SubmoduleIdentNumber(4) | SubmoduleState(2)`。

    ⚠️ **单重校验**：Scapy 只有块类型名（`pnio_rpc.py:144` 的 "ModuleDiffBlock"）
    **没有对应的类**，本机也没有真机抓包样本 —— 本布局按规范（IEC 61158-6-10 的
    ModuleDiffBlock）实现，仅由本仓的字节级断言钉死。

    `apis` 的每一项是 `(API 号, 模块列表)`；模块列表元素是
    `(槽号, 模块标识号, 模块状态, 子模块列表)`；子模块列表元素是
    `(子槽号, 子模块标识号, 子模块状态)` 三元组。
    """
    api_bytes = b""
    api_count = 0
    for api in apis:
        api_number, modules = api
        _check_u32("API 号", api_number)
        _check_u16("模块数", len(modules))
        api_bytes += struct.pack(">I", api_number)
        api_bytes += struct.pack(">H", len(modules))
        for module in modules:
            slot, module_ident, module_state, submodules = module
            _check_u16("槽号", slot)
            _check_u32("模块标识号", module_ident)
            _check_u16("模块状态", module_state)
            _check_u16("子模块数", len(submodules))
            api_bytes += struct.pack(">HIH", slot, module_ident, module_state)
            api_bytes += struct.pack(">H", len(submodules))
            for sub in submodules:
                subslot, sub_ident, sub_state = sub
                _check_u16("子槽号", subslot)
                _check_u32("子模块标识号", sub_ident)
                _check_u16("子模块状态", sub_state)
                api_bytes += struct.pack(">H", subslot)
                api_bytes += struct.pack(">I", sub_ident)
                api_bytes += struct.pack(">H", sub_state)
        api_count += 1

    _check_u16("API 数", api_count)
    body = struct.pack(">H", api_count) + api_bytes
    return build_rpc_block(
        block_type=BLOCK_TYPE_MODULE_DIFF_BLOCK, block_version=BLOCK_VERSION_1_0,
        body=body,
    )


# ---------------------------------------------------------------- F 参数记录


def build_f_parameter_record(
    *,
    block_id: int = 0,
    source_address: int = 0,
    dest_address: int = 0,
    wd_time: int = 0,
    wd_time_2: int = 0,
    ipar_crc: int = 0,
    par_crc: int = 0,
    f_sil: int = 2,
    f_crc_length: int = 0,
    f_crc_seed: int = 0,
    f_check_ipar: int = 0,
    f_check_seqnr: int = 0,
    f_par_version: int = 1,
    f_passivation: int = 0,
) -> bytes:
    """F-Parameters 记录（安全参数）—— 作为 IODWriteReq 的 `record_data` 携带。

    布局（**全大端**）：`F_Prm_Flag1(1) | F_Prm_Flag2(1) | F_Source_Add(2) |
    F_Dest_Add(2) | F_WD_Time(2) | [F_WD_Time_2(2)] | [F_iPar_CRC(4)] |
    F_Par_CRC(2)`。两个条件字段由 `F_Block_ID` 决定（Scapy `pnio_rpc.py:582-587`）：

      · `F_WD_Time_2` —— 当 `block_id & 0b110 == 0b010`（即 block_id ∈ {2, 3}）；
      · `F_iPar_CRC` —— 当 `block_id & 0b101 == 0b001`（即 block_id ∈ {1, 3}）。

    所以记录长度随 block_id 变化：0→10、1→14、2→12、3→16 字节。

    `F_Prm_Flag1` 位序（高位优先）：`reserved(1) | F_CRC_Seed(1) |
    F_CRC_Length(2) | F_SIL(2) | F_Check_iPar(1) | F_Check_SeqNr(1)`；
    `F_Prm_Flag2`：`F_Par_Version(2) | F_Block_ID(3) | reserved(2) |
    F_Passivation(1)`。

    依据：Scapy `pnio_rpc.py:559-598` 的 `FParametersBlock`（缺省值 F_SIL=2、
    F_Par_Version=1 照抄 Scapy）。
    """
    if not 0 <= block_id <= 0x07:
        raise ValueError(f"F_Block_ID 越界：{block_id}（3 位，取值 0..7）")
    flag1 = (
        (f_crc_seed & 0x01) << 6
        | (f_crc_length & 0x03) << 4
        | (f_sil & 0x03) << 2
        | (f_check_ipar & 0x01) << 1
        | (f_check_seqnr & 0x01)
    )
    flag2 = (
        (f_par_version & 0x03) << 6
        | (block_id & 0x07) << 3
        | (f_passivation & 0x01)
    )
    record = bytes((flag1, flag2))
    record += struct.pack(">HHH", source_address, dest_address, wd_time)
    if block_id & 0b110 == 0b010:
        record += struct.pack(">H", wd_time_2)
    if block_id & 0b101 == 0b001:
        record += struct.pack(">I", ipar_crc)
    record += struct.pack(">H", par_crc)
    return record
