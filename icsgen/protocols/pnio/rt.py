"""PROFINET IO 的 RT 层 —— RT 帧（frameID + RTCPDU）。

PROFINET IO 跑在**以太网二层**上（EtherType 0x8892），不是 TCP 流。本模块只管
RT 层：Ethernet 头之后的那 2 字节 frameID 与其后的 RTCPDU（循环数据）。

事实依据（2026-11-13 实测，设计规格 §1.3）：

  · Scapy `scapy/contrib/pnio.py:22-37` 的 `PNIO_FRAME_IDS` —— 各 FrameID 的名字；
  · `:40-58` 的 `i2s_frameid` —— 0x0100–0x0FFF → RT_CLASS_3、0x8000–0xBFFF →
    RT_CLASS_1、0xC000–0xFBFF → RT_CLASS_UDP、0xFF80–0xFF8F → Fragmentation；
  · `:61-83` 的 `s2i_frameid` —— 反查；
  · `:90-114` 的 `ProfinetIO` —— 只有 frameID 一个字段，按 frameID 分派载荷；
  · `:117-118` —— `bind_layers(Ether, ProfinetIO, type=0x8892)`；
  · `:128-153` 的 `PNIORealTime_IOxS` —— 1 字节的 IOxS；
  · `:168-278` 的 `PNIORealTimeCyclicPDU` —— data → padding → cycleCounter →
    dataStatus → transferStatus。

⚠️ **Scapy 的 `pnio.py` 里没有数值型的 `RT_CLASS_*` 常量**（`i2s_frameid` 只给
字符串）—— 唯一的数值枚举在 `pnio_rpc.py:262-267`。本模块自己定义这套常量
（裁定 P4-7）。

⚠️ **没有 RT_CLASS_2 这个 FrameID 类别** —— 别编一个别名出来：Scapy 的
`i2s_frameid` 里 0x4000–0x7FFF **无归属**（tshark 4.4.14 把 0x1000–0x7FFF 标成
`Reserved ID`），而 `pnio_rpc.py` 里的 `RT_CLASS_2` 是 **IOCR 的属性码 2**，
不是 FrameID —— 与本模块无关。

## 线上字节布局（**实测钉死**）

    frameID(2, 大端) | IOxS(1) | 循环数据(N) | CycleCounter(2, 大端) |
    DataStatus(1) | TransferStatus(1)

⚠️ **RT 头在帧尾，不在帧首** —— 循环数据排在 RT 头**前面**。这与「协议里
CycleCounter 在前」的直觉相反，是本层最容易写错的地方。

## F1 的核实结论（Scapy 能不能当字节 oracle）

**能**（RT 层）。核实办法与实测证据（tshark 4.4.14）：

  · Scapy 自建 `PNIORealTimeCyclicPDU(data=[...], cycleCounter=0x1234,
    dataStatus=0x35, transferStatus=0)` → 字节 `de ad be ef 12 34 35 00`；
  · 同一帧写成 pcap（Ether/0x8892）交给 tshark → `pn_rt.cycle_counter` = 4660
    （= 0x1234）、`pn_rt.ds` = 0x35、`pn_rt.transfer_status` = 0x00、
    C_SDU 长度 = 4 字节；
  · 反向手构（把 `12 34 35 00` 放到数据区**前面**）→ tshark 解出
    cycle_counter = 0xDEAD、ds = 0xBE、transfer_status = 0xEF —— 证明 tshark
    的 RT 头取的是**帧尾 4 字节**；
  · RT_CLASS_1（0x8000）与 RT_CLASS_3（0x0100）两种 frameID 实测一致。

即：Scapy 的字段声明顺序（data 在前）与线上顺序一致，**Scapy 在 RT 层可以当
字节 oracle** —— 本模块的黄金字节就是与它逐字节对拍出来的。

⚠️ 但**一致的范围是「去掉 IOxS 字节后的 RTCPDU」**，不是整帧：Scapy 的
`PNIORealTimeCyclicPDU` 没有 IOxS 字段，而 IOxS 那 1 字节的位序与 Scapy 的
注释相反（见 F2）—— 对不上。整帧是 `frameID(2) | RTCPDU`。

## F2 的核实结论（IOxS 在不在、在哪儿）

**不在 RTCPDU 头里**。tshark 的 `pn_rt` 只解出 frame_id / cycle_counter / ds /
transfer_status 四项，外加一段不透明的「PROFINET IO Cyclic Service Data
Unit」—— **没有任何 IOxS 字段**。Scapy 的 `PNIORealTime_IOxS`（`:128-153`）也
**不是** `PNIORealTimeCyclicPDU` 的字段：它是 `data` 这个 PacketListField 里
的一个 1 字节元素 —— 即 **IOxS 属于循环数据区，位于其最前面**。

⚠️ **Scapy 的 IOxS 位序与它自己的注释相反**：注释（引 IEC 61158-6-10 表
179/180/181）说 bit0=dataState、bit1-2=instance、bit3-6=reserved、
bit7=extension，但 Scapy 的 `BitField` 把**第一个声明的字段放在最高位** ——
实测 `PNIORealTime_IOxS(dataState=1)` 序列化出 `0x80` 而不是 `0x01`。本模块
按 IEC 的位序实现（bit0=dataState）。

⚠️ **PROFINET 全链路是大端**（frameID 与 CycleCounter 都是 2 字节大端）。

## Wireshark 的最小帧长（tshark 4.4.14 实测）

`pn_rt` 解析器**本身** 7 字节（frameID(2) + C_SDU ≥ 1 + RT 头(4)）就能解出
frame_id / cycle_counter / ds / transfer_status 四个字段 —— 但**「零 expert
告警」要 8 字节**：C_SDU 只有 1 字节时，tshark 会把这 1 字节继续交给下一层
解析器（RTC3 → `PNIO`、RTC1 → `ICBAAccoServ`），那两层会抛异常 → `Malformed
Packet`。实测（手搓 pcap，不用 Scapy 封装）：

  · RTC3（0x0100）7 字节 → Malformed，8 字节 → 零告警；
  · RTC1（0x8000）7 字节 → Malformed，8 字节 → 零告警。

本模块的构造器不拦这种退化帧（结构上它合法 —— 7 字节是本模块能解析的最短
帧），但生成的流量要过「零 expert 告警」的话，过程数据至少给 1 字节。
"""

from __future__ import annotations

import struct

#: EtherType —— PROFINET IO 在以太网二层上的类型
ETHER_TYPE_PROFINET = 0x8892

#: RT_CLASS_1 的 FrameID 起点（0x8000–0xBFFF）
RT_CLASS_1 = 0x8000

#: RT_CLASS_3 的 FrameID 起点（0x0100–0x0FFF）
RT_CLASS_3 = 0x0100

#: RT_CLASS_UDP 的 FrameID 起点（0xC000–0xFBFF）
RT_CLASS_UDP = 0xC000

#: 分片帧的 FrameID 起点（0xFF80–0xFF8F）
FRAGMENTATION_FRAME_ID = 0xFF80

#: DCP 层的 FrameID（Scapy `pnio_dcp.py:37-39` 与 `pnio.py:22-37`）
DCP_GET_SET = 0xFEFD
DCP_IDENTIFY_REQUEST = 0xFEFE
DCP_IDENTIFY_RESPONSE = 0xFEFF
DCP_HELLO_REQUEST = 0xFEFC

#: 报警帧的 FrameID（高优先级 / 低优先级）
ALARM_HIGH = 0xFC01
ALARM_LOW = 0xFE01

#: PTCP 的 FrameID（时钟同步；Scapy `pnio.py:22-37`）
PTCP_ANNOUNCE = 0xFF00
PTCP_SYNC = 0x0080
PTCP_SYNC_FOLLOWUP = 0x0020
PTCP_FOLLOW_UP = 0xFF20
PTCP_DELAY_REQ = 0xFF40
PTCP_DELAY_RES = 0xFF43
PTCP_DELAY_RES_FOLLOWUP = 0xFF41
PTCP_DELAY_FU_RES = 0xFF42

#: frameID 字段长度（字节）—— 2 字节大端
FRAME_ID_LEN = 2

#: RT 头长度（字节）—— CycleCounter(2) + DataStatus(1) + TransferStatus(1)，
#: 位于 RTCPDU 的**末尾**
RT_HEADER_LEN = 4

#: IOxS 长度（字节）—— 位于循环数据区的最前面
IOXS_LEN = 1

#: IOxS 的位掩码（IEC 61158-6-10 表 179/180/181）
IOXS_DATA_STATE_BIT = 0x01
IOXS_INSTANCE_SHIFT = 1
IOXS_INSTANCE_MASK = 0x06
IOXS_RESERVED_MASK = 0x78
IOXS_EXTENSION_BIT = 0x80

#: PTCP 的全部 FrameID（Scapy `pnio.py:22-37` 的 `PNIO_FRAME_IDS` 里 PTCP 那几项）
_PTCP_FRAME_IDS = frozenset(
    {
        PTCP_SYNC_FOLLOWUP,
        PTCP_SYNC,
        PTCP_ANNOUNCE,
        PTCP_FOLLOW_UP,
        PTCP_DELAY_REQ,
        PTCP_DELAY_RES,
        PTCP_DELAY_RES_FOLLOWUP,
        PTCP_DELAY_FU_RES,
    }
)

#: DCP 的全部 FrameID
_DCP_FRAME_IDS = frozenset(
    {
        DCP_GET_SET,
        DCP_IDENTIFY_REQUEST,
        DCP_IDENTIFY_RESPONSE,
        DCP_HELLO_REQUEST,
    }
)

# ---------------------------------------------------------------- 分片（FRAG_PDU）
# 线上布局（tshark 4.4.14 packet-pn-rt.c:542-620 `dissect_FRAG_PDU_heur`）：
#   frameID(2, 大端) | FragDataLength(1) | FragStatus(1) | 数据(N)
# ⚠️ FragStatus 单字节：bit7=more_follows、bit6=error、bit0-5=fragment number。
# tshark 的 FragDataLength 与 `剩余字节 / 8` 比较，且**无 expert_add_info** ——
# 分片层是「只有 tshark、无可对拍第二实现」的那一类（规格 §5.1），零告警即可。
FRAG_STATUS_MORE_FOLLOWS_BIT = 0x80
FRAG_STATUS_ERROR_BIT = 0x40
FRAG_STATUS_NUMBER_MASK = 0x3F

# ---------------------------------------------------------------- 报警（PN-RTA）
# 线上布局（tshark 4.4.14 packet-dcerpc-pn-io.c:17630-17724 `dissect_PNIO_RTA`）：
#   frameID(2) | DstEP(2) | SrcEP(2) | PDUType(1) | AddFlags(1) |
#   SendSeqNum(2) | AckSeqNum(2) | VarPartLen(2) [= RTA 头 12 字节] |
#   [Data-RTA 才有] AlarmNotification 块
# PDUType 字节 = (版本<<4)|类型；类型 1=Data-RTA、2=NACK、3=ACK、4=ERR。
# ACK/NACK 无附加数据 → 零告警；Data-RTA 需一个合法的 AlarmNotification 块。
RTA_PDU_VERSION = 0x01
RTA_PDU_TYPE_DATA = 0x01
RTA_PDU_TYPE_NACK = 0x02
RTA_PDU_TYPE_ACK = 0x03
RTA_PDU_TYPE_ERR = 0x04
RTA_HEADER_LEN = 12
#: AlarmNotification 块（type 0x0001 高 / 0x0002 低，版本 1.0）：
#: blockType(2)|blockLength(2)|verHigh(1)|verLow(1)|body(20)，blockLength=22。
ALARM_NOTIF_BLOCK_LEN = 22
ALARM_NOTIF_BLOCK_TYPE_HIGH = 0x0001
ALARM_NOTIF_BLOCK_TYPE_LOW = 0x0002
ALARM_NOTIFICATION_BODY_LEN = 20

# ---------------------------------------------------------------- PTCP
# 线上布局（tshark 4.4.14 packet-pn-ptcp.c:580-758）：
#   frameID(2) | header(20) | TLV 块...
# header 20 字节内 SequenceID 恒在偏移 12（2 字节大端），其余为保留/填充；
# TLV 块循环到 End 块（type=0x0000,length=0x0000，4 字节）才终止 —— 缺它 tshark
# 会越界读下一块 → Malformed。故 PTCP 帧最小 = frameID(2)+header(20)+End(4)=26。
PTCP_HEADER_LEN = 20
PTCP_SEQ_ID_OFFSET = 12
PTCP_END_BLOCK = b"\x00\x00\x00\x00"


def _check_int(name: str, value: int) -> None:
    """字段必须是整数 —— 类型不对抛 TypeError，不许漏出 struct.error。

    与 `icsgen/protocols/s7/s7.py` 的 `_check_int` 同口径：类型错是 TypeError，
    取值越界是 ValueError；`bool` 是 `int` 的子类但不是合法的协议字段值，拒掉。
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(
            f"{name}必须是整数，收到 {value!r}（{type(value).__name__}）"
        )


def _check_u16(name: str, value: int) -> None:
    """2 字节字段的取值域 —— 越界要报 ValueError，不能漏出 struct.error。"""
    _check_int(name, value)
    if not 0 <= value <= 0xFFFF:
        raise ValueError(f"{name}越界：{value}（取值 0..65535）")


def _check_u8(name: str, value: int) -> None:
    """1 字节字段的取值域 —— 同上。"""
    _check_int(name, value)
    if not 0 <= value <= 0xFF:
        raise ValueError(f"{name}越界：{value}（取值 0..255）")


def _check_u32(name: str, value: int) -> None:
    """4 字节字段的取值域 —— 同上。"""
    _check_int(name, value)
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"{name}越界：{value}（取值 0..4294967295）")


def _check_bytes(name: str, value: bytes) -> bytes:
    """数据本体必须是字节串 —— 类型不对抛 TypeError。"""
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError(
            f"{name}必须是字节串，收到 {value!r}（{type(value).__name__}）"
        )
    return bytes(value)


def _check_bool(name: str, value: bool) -> None:
    """标志位必须是布尔 —— 整数/字符串都不许（否则 `2` 会被当真值接受）。"""
    if not isinstance(value, bool):
        raise TypeError(
            f"{name}必须是布尔，收到 {value!r}（{type(value).__name__}）"
        )


def build_ioxs(
    *, data_state: int = 1, instance: int = 0, reserved: int = 0, extension: bool = False
) -> int:
    """按 IEC 61158-6-10 的位表拼一个 IOxS 字节。

    bit0=dataState、bit1-2=instance、bit3-6=reserved、bit7=extension。

    ⚠️ **位序与 Scapy 相反** —— Scapy 的 `PNIORealTime_IOxS` 把第一个声明的
    `BitField` 放在最高位（实测 `dataState=1` → `0x80`），与它自己注释引的
    IEC 表不一致。本模块按 IEC 的位序（见模块 docstring 的 F2 结论）。

    `extension` 是布尔标志 —— 传非布尔要报 TypeError（不许 `2` 被当真值）。
    """
    _check_u8("IOxS.DataState", data_state)
    _check_u8("IOxS.Instance", instance)
    _check_u8("IOxS.reserved", reserved)
    _check_bool("IOxS.Extension", extension)
    if data_state > 1:
        raise ValueError(f"IOxS.DataState 越界：{data_state}（取值 0..1）")
    if instance > 0b11:
        raise ValueError(f"IOxS.Instance 越界：{instance}（取值 0..3）")
    if reserved > 0x0F:
        raise ValueError(f"IOxS.reserved 越界：{reserved}（取值 0..15）")
    value = (data_state & 0x01) | ((instance & 0x03) << IOXS_INSTANCE_SHIFT)
    value |= (reserved & 0x0F) << 3
    if extension:
        value |= IOXS_EXTENSION_BIT
    return value


def frame_id_class(frame_id: int) -> str:
    """FrameID 的类别 —— RT_CLASS_1 / RT_CLASS_3 / RT_CLASS_UDP / FRAGMENTATION
    / DCP / ALARM / PTCP / OTHER。

    区间照 Scapy `pnio.py:40-58` 的 `i2s_frameid`：

      · 0x0100–0x0FFF → RT_CLASS_3
      · 0x8000–0xBFFF → RT_CLASS_1
      · 0xC000–0xFBFF → RT_CLASS_UDP
      · 0xFF80–0xFF8F → FRAGMENTATION

    DCP / 报警 / PTCP 的 FrameID 是散点（0xFCxx–0xFFxx 与 0x0020–0x00xx），
    必须**先**按散点认 —— 它们落在 RT_CLASS_UDP 那段区间里。
    """
    _check_u16("frameID", frame_id)
    if frame_id in (ALARM_HIGH, ALARM_LOW):
        return "ALARM"
    if frame_id in _DCP_FRAME_IDS:
        return "DCP"
    if frame_id in _PTCP_FRAME_IDS:
        return "PTCP"
    if 0x0100 <= frame_id < 0x1000:
        return "RT_CLASS_3"
    if 0x8000 <= frame_id < 0xC000:
        return "RT_CLASS_1"
    if 0xC000 <= frame_id < 0xFC00:
        return "RT_CLASS_UDP"
    if 0xFF80 <= frame_id < 0xFF90:
        return "FRAGMENTATION"
    return "OTHER"


def build_rt_frame(
    *,
    frame_id: int,
    data: bytes,
    cycle_counter: int = 0,
    data_status: int = 0x35,
    transfer_status: int = 0,
    ioxs: int = 0,
) -> bytes:
    """构造一个 RT 帧（Ethernet 头之后的部分）。

    字节布局（tshark 4.4.14 实测，见模块 docstring）：

        frameID(2, 大端) | IOxS(1) | 循环数据(N) | CycleCounter(2, 大端) |
        DataStatus(1) | TransferStatus(1)

    `data_status` 缺省 0x35 —— 与 Scapy `PNIORealTimeCyclicPDU` 的
    `dataStatus` 缺省一致（`pnio.py:185`）。

    `ioxs` 是循环数据区最前面的那 1 字节（IOxS），用 `build_ioxs` 拼。

    ⚠️ **`ioxs` 缺省 0x00 = DataState 为 bad** —— 按 IEC 位表 bit0=0 就是
    「数据状态坏」。要发 good 的数据，必须显式给
    `ioxs=build_ioxs(data_state=1)`（= 0x01）。注意这与 `build_ioxs()` 自己的
    缺省（`data_state=1` = good）**不是**一回事 —— 两者差一个字节。
    """
    _check_u16("frameID", frame_id)
    payload = _check_bytes("循环数据", data)
    _check_u16("CycleCounter", cycle_counter)
    _check_u8("DataStatus", data_status)
    _check_u8("TransferStatus", transfer_status)
    _check_u8("IOxS", ioxs)
    return (
        struct.pack(">H", frame_id)
        + bytes([ioxs])
        + payload
        + struct.pack(">H", cycle_counter)
        + bytes([data_status, transfer_status])
    )


def parse_rt_frame(data: bytes) -> dict:
    """解析一个 RT 帧，**按 frameID 类别分派**到对应的线上布局。

    P5 Task 4 起，本函数不再只对循环数据成立 —— 它先用 `frame_id_class`
    判类别，再分派：

      · `FRAGMENTATION`（0xFF8x）→ `parse_rt_frag_frame`；
      · `ALARM`（0xFC01 / 0xFE01）→ `parse_rt_alarm_frame`；
      · `PTCP`（0xFF0x / 0x00xx 散点）→ `parse_ptcp_frame`；
      · 其余（RTC1 / RTC3 / RT_CLASS_UDP / OTHER / DCP）→ 循环数据读法：
        返回 `frame_id` / `ioxs` / `data` / `cycle_counter` / `data_status` /
        `transfer_status`（RT 头取自**帧尾 4 字节**，实测结论见模块 docstring）。

    每个分支的返回字典都额外带一个 `frame_class` 键（= `frame_id_class`
    的结果），调用方可据此判断该读哪组字段 —— 循环数据分支的既有键**逐字
    节不变**，只是多了 `frame_class`。
    """
    payload = _check_bytes("RT 帧", data)
    if len(payload) < FRAME_ID_LEN:
        raise ValueError(f"RT 帧不足 {FRAME_ID_LEN} 字节：{len(payload)}")
    frame_id = int.from_bytes(payload[:FRAME_ID_LEN], "big")
    cls = frame_id_class(frame_id)
    if cls == "FRAGMENTATION":
        return parse_rt_frag_frame(payload)
    if cls == "ALARM":
        return parse_rt_alarm_frame(payload)
    if cls == "PTCP":
        return parse_ptcp_frame(payload)
    if len(payload) < FRAME_ID_LEN + IOXS_LEN + RT_HEADER_LEN:
        raise ValueError(
            f"RT 帧不足 {FRAME_ID_LEN + IOXS_LEN + RT_HEADER_LEN} 字节：{len(payload)}"
        )
    header_end = len(payload) - RT_HEADER_LEN
    cycle_counter = struct.unpack(">H", payload[header_end : header_end + 2])[0]
    return {
        "frame_id": frame_id,
        "frame_class": cls,
        "ioxs": payload[FRAME_ID_LEN],
        "data": payload[FRAME_ID_LEN + IOXS_LEN : header_end],
        "cycle_counter": cycle_counter,
        "data_status": payload[header_end + 2],
        "transfer_status": payload[header_end + 3],
    }


def parse_rt_frag_frame(data: bytes) -> dict:
    """解析分片帧（FRAG_PDU，frameID 0xFF80–0xFF8F）。

    线上布局（`build_rt_frag_frame` 的逆，tshark `dissect_FRAG_PDU_heur`）：

        frameID(2, 大端) | FragDataLength(1) | FragStatus(1) | 数据(N)

    `FragStatus` 拆位：bit7=`more_follows`、bit6=`error`、bit0-5=
    `fragment_number`。返回 `frame_id` / `frame_class` / `frag_data_length` /
    `more_follows` / `error` / `fragment_number` / `data`。
    """
    payload = _check_bytes("分片帧", data)
    if len(payload) < FRAME_ID_LEN + 2:
        raise ValueError(f"分片帧不足 {FRAME_ID_LEN + 2} 字节：{len(payload)}")
    frame_id, frag_data_length, frag_status = struct.unpack(">HBB", payload[:4])
    return {
        "frame_id": frame_id,
        "frame_class": "FRAGMENTATION",
        "frag_data_length": frag_data_length,
        "more_follows": bool(frag_status & FRAG_STATUS_MORE_FOLLOWS_BIT),
        "error": bool(frag_status & FRAG_STATUS_ERROR_BIT),
        "fragment_number": frag_status & FRAG_STATUS_NUMBER_MASK,
        "data": payload[4:],
    }


def parse_rt_alarm_frame(data: bytes) -> dict:
    """解析报警帧（PN-RTA，frameID 0xFC01 高 / 0xFE01 低）。

    RTA 头 12 字节（`build_rt_alarm_frame` 的逆，帧首 frameID(2) 之后）：

        DstEP(2) | SrcEP(2) | PDUType(1) | AddFlags(1) |
        SendSeqNum(2) | AckSeqNum(2) | VarPartLen(2)

    返回 `frame_id` / `frame_class` / `dst_ep` / `src_ep` / `pdu_version` /
    `pdu_type` / `add_flags` / `send_seq` / `ack_seq` / `var_part_len`；
    Data-RTA（`pdu_type == 1`）再解出 AlarmNotification 块的
    `block_type` / `alarm_type` / `api` / `slot` / `subslot` /
    `module_ident` / `submodule_ident` / `alarm_specifier`（块不足 26 字节则
    跳过块字段，只回头部）。
    """
    payload = _check_bytes("报警帧", data)
    if len(payload) < FRAME_ID_LEN + RTA_HEADER_LEN:
        raise ValueError(
            f"报警帧不足 RTA 头长 {FRAME_ID_LEN + RTA_HEADER_LEN} 字节：{len(payload)}"
        )
    frame_id = struct.unpack(">H", payload[:2])[0]
    dst_ep, src_ep, type_byte, add_flags, send_seq, ack_seq = struct.unpack(
        ">HHBBHH", payload[2:12]
    )
    var_part_len = struct.unpack(">H", payload[12:14])[0]
    out = {
        "frame_id": frame_id,
        "frame_class": "ALARM",
        "dst_ep": dst_ep,
        "src_ep": src_ep,
        "pdu_version": (type_byte >> 4) & 0x0F,
        "pdu_type": type_byte & 0x0F,
        "add_flags": add_flags,
        "send_seq": send_seq,
        "ack_seq": ack_seq,
        "var_part_len": var_part_len,
    }
    block_min = 14 + 6 + ALARM_NOTIFICATION_BODY_LEN
    if out["pdu_type"] == RTA_PDU_TYPE_DATA and len(payload) >= block_min:
        block = payload[14:]
        block_type, block_len, ver_high, ver_low = struct.unpack(">HHBB", block[:6])
        body = block[6:]
        alarm_type, api, slot, subslot = struct.unpack(">HIHH", body[:10])
        module_ident, submodule_ident = struct.unpack(">II", body[10:18])
        alarm_specifier = struct.unpack(">H", body[18:20])[0]
        out.update(
            {
                "block_type": block_type,
                "block_length": block_len,
                "alarm_type": alarm_type,
                "api": api,
                "slot": slot,
                "subslot": subslot,
                "module_ident": module_ident,
                "submodule_ident": submodule_ident,
                "alarm_specifier": alarm_specifier,
            }
        )
    return out


def parse_ptcp_frame(data: bytes) -> dict:
    """解析 PTCP 帧（时钟同步，frameID 0xFF0x / 0x00xx 散点）。

    线上布局（`build_ptcp_frame` 的逆，tshark `packet-pn-ptcp.c`）：

        frameID(2, 大端) | header(20) | TLV 块...

    header 偏移 12 处是 2 字节大端的 `sequence_id`（tshark 的
    `pn_ptcp.sequence_id`，P5-F4 订正：PTCP **有**可读字段）。返回
    `frame_id` / `frame_class` / `sequence_id`；header 之后的 TLV 块由
    上层按需再解（本层只保证到 sequence_id 的字段级交叉）。
    """
    payload = _check_bytes("PTCP 帧", data)
    if len(payload) < FRAME_ID_LEN + PTCP_HEADER_LEN:
        raise ValueError(
            f"PTCP 帧不足 header 长 {FRAME_ID_LEN + PTCP_HEADER_LEN} 字节：{len(payload)}"
        )
    frame_id = struct.unpack(">H", payload[:2])[0]
    seq_off = FRAME_ID_LEN + PTCP_SEQ_ID_OFFSET
    sequence_id = struct.unpack(">H", payload[seq_off : seq_off + 2])[0]
    return {
        "frame_id": frame_id,
        "frame_class": "PTCP",
        "sequence_id": sequence_id,
    }


def build_rt_frag_frame(
    *,
    frame_id: int,
    data: bytes,
    more_follows: bool = False,
    error: bool = False,
    fragment_number: int = 0,
) -> bytes:
    """构造一个分片帧（FRAG_PDU，frameID 0xFF80–0xFF8F）。

    线上布局（tshark 4.4.14 `dissect_FRAG_PDU_heur`）：

        frameID(2, 大端) | FragDataLength(1) | FragStatus(1) | 数据(N)

    `FragStatus` 单字节：bit7=`more_follows`、bit6=`error`、bit0-5=`fragment_number`。
    `FragDataLength` 以 8 字节为单位（= `len(data) // 8`），tshark 只用它判断
    能否组帧，越界也只追加提示文本、不报 expert —— 分片层零 expert。

    `more_follows` / `error` 是布尔标志（非布尔报 TypeError），`fragment_number`
    限 0..63。
    """
    _check_u16("frameID", frame_id)
    payload = _check_bytes("分片数据", data)
    _check_bool("more_follows", more_follows)
    _check_bool("error", error)
    _check_int("fragment_number", fragment_number)
    if not 0 <= fragment_number <= FRAG_STATUS_NUMBER_MASK:
        raise ValueError(
            f"fragment_number 越界：{fragment_number}（取值 0..{FRAG_STATUS_NUMBER_MASK}）"
        )
    frag_status = (
        (FRAG_STATUS_MORE_FOLLOWS_BIT if more_follows else 0)
        | (FRAG_STATUS_ERROR_BIT if error else 0)
        | (fragment_number & FRAG_STATUS_NUMBER_MASK)
    )
    frag_data_length = (len(payload) // 8) & 0xFF
    return struct.pack(">HBB", frame_id, frag_data_length, frag_status) + payload


def build_rt_alarm_frame(
    *,
    frame_id: int,
    dst_ep: int = 0,
    src_ep: int = 0,
    send_seq: int = 0,
    ack_seq: int = 0,
    acknowledge: bool = False,
    nack: bool = False,
    alarm_type: int = 0,
    api: int = 0,
    slot: int = 0,
    subslot: int = 0,
    module_ident: int = 0,
    submodule_ident: int = 0,
    alarm_specifier: int = 0,
) -> bytes:
    """构造一个报警帧（PN-RTA，frameID 0xFC01 高 / 0xFE01 低）。

    RTA 头 12 字节（tshark `dissect_PNIO_RTA`）：

        DstEP(2) | SrcEP(2) | PDUType(1) | AddFlags(1) |
        SendSeqNum(2) | AckSeqNum(2) | VarPartLen(2)

    `PDUType = (版本 1 << 4) | 类型`：`acknowledge=True` → ACK(3)、`nack=True`
    → NACK(2)，两者无附加数据、VarPartLen=0（零告警）；否则 Data-RTA(1)，
    紧跟一个合法的 AlarmNotification 块：

        blockType(2)=0x0001/0x0002 | blockLength(2)=22 | verHigh(1)=1 | verLow(1)=0 |
        AlarmType(2)|API(4)|Slot(2)|Subslot(2)|ModuleIdent(4)|SubmoduleIdent(4)|AlarmSpecifier(2)

    块总长 26 字节（含 type+len+version），VarPartLen 就填这个值。
    """
    _check_u16("frameID", frame_id)
    _check_u16("DstEP", dst_ep)
    _check_u16("SrcEP", src_ep)
    _check_u16("SendSeqNum", send_seq)
    _check_u16("AckSeqNum", ack_seq)
    _check_bool("acknowledge", acknowledge)
    _check_bool("nack", nack)
    _check_u16("AlarmType", alarm_type)
    _check_u32("API", api)
    _check_u16("Slot", slot)
    _check_u16("Subslot", subslot)
    _check_u32("ModuleIdent", module_ident)
    _check_u32("SubmoduleIdent", submodule_ident)
    _check_u16("AlarmSpecifier", alarm_specifier)
    if acknowledge and nack:
        raise ValueError("acknowledge 与 nack 不能同时为真")
    if acknowledge:
        pdu_type = RTA_PDU_TYPE_ACK
    elif nack:
        pdu_type = RTA_PDU_TYPE_NACK
    else:
        pdu_type = RTA_PDU_TYPE_DATA
    type_byte = ((RTA_PDU_VERSION & 0x0F) << 4) | (pdu_type & 0x0F)
    header = struct.pack(">HHBBHH", dst_ep, src_ep, type_byte, 0, send_seq, ack_seq)
    if pdu_type != RTA_PDU_TYPE_DATA:
        # ACK / NACK：无变长部分，VarPartLen = 0
        return struct.pack(">H", frame_id) + header + struct.pack(">H", 0)
    block_type = (
        ALARM_NOTIF_BLOCK_TYPE_HIGH if frame_id == ALARM_HIGH else ALARM_NOTIF_BLOCK_TYPE_LOW
    )
    body = (
        struct.pack(">HIHH", alarm_type, api, slot, subslot)
        + struct.pack(">II", module_ident, submodule_ident)
        + struct.pack(">H", alarm_specifier)
    )
    block = struct.pack(">HHBB", block_type, ALARM_NOTIF_BLOCK_LEN, 1, 0) + body
    return struct.pack(">H", frame_id) + header + struct.pack(">H", len(block)) + block


def build_ptcp_frame(*, frame_id: int, seq_id: int = 0) -> bytes:
    """构造一个 PTCP 帧（时钟同步，frameID 0x0080/0xFF00/0xFF40/0xFF43 等）。

    线上布局（tshark `packet-pn-ptcp.c`）：

        frameID(2, 大端) | header(20) | TLV 块...

    20 字节的 header 里 SequenceID 恒在偏移 12（2 字节大端），其余字节为保留 /
    填充（tshark 不校这些值、无 expert）；header 后必须至少给一个 End 块
    （type=0x0000,length=0x0000，4 字节）来终止 TLV 循环，否则 tshark 越界读
    下一块 → Malformed。`seq_id` 即写入 header 偏移 12 的序列号。
    """
    _check_u16("frameID", frame_id)
    _check_u16("SequenceID", seq_id)
    header = bytearray(PTCP_HEADER_LEN)
    header[PTCP_SEQ_ID_OFFSET : PTCP_SEQ_ID_OFFSET + 2] = struct.pack(">H", seq_id)
    return struct.pack(">H", frame_id) + bytes(header) + PTCP_END_BLOCK
