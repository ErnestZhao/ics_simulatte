# P4-PROFINET 设计规格 —— PROFINET IO

> **For agentic workers:** 本规格冻结 P4 第一个子项目的**接口与指标**。实施细节
> （怎么切任务、怎么写测试）在 `docs/superpowers/plans/2026-11-13-pnio-profinet.md`。
> 母规格是 `docs/superpowers/specs/2026-10-30-ics-traffic-generator-design.md`。

**一句话约束**：P4-PROFINET 是**纯新增协议**，但它与 P1–P3 有两点根本不同 ——
① 它跑在**以太网二层**上（RT/DCP/PTCP 是 EtherType 0x8892 的帧，不是 TCP 流）；
② 它的**交叉校验要分层**：RT 与 RPC 层拿 Scapy 当字节 oracle，DCP 层只能拿
tshark 当 oracle（Scapy 的 DCP 构造器有实测缺陷，见 §1.3）。

---

## 1. 事实依据（本节每一条都实测过，不是记忆）

母规格 §2.2 把 P4 定为「Profinet IO / OPC UA / IEC104」三个协议族、覆盖条目
≥ 140。**本规格是 P4 的第一个子项目**（PROFINET IO），其余两族另立子项目。
按母规格的门槛反推，PROFINET 一族交 **≥ 60 条覆盖条目**，三族累计 ≥ 180，
超过母规格的 140。

### 1.1 版本与工具（本机实测，2026-11-13）

| 来源 | 版本 | 用途 |
|---|---|---|
| **Scapy** | **2.8.0**（`.venv/lib/python3.11/site-packages/scapy/`）| **RT 与 RPC 层**的字节 oracle |
| **TShark** | **4.4.14**（`/usr/bin/tshark`）| **DCP 层**的字节 oracle + **全层**的零 expert 告警验收 |
| 本仓 Python | 3.11.6 | — |

⚠️ ~~**母规格 §4.2 写的是 Scapy 2.7.0，本机实际是 2.8.0** —— 行号引用以 2.8.0 为准。~~
—— **P5 Task 8 已闭合**（2026-11-13）：母规格 §4.1 已订正为 2.8.0，
`pyproject.toml` 已约束 `scapy>=2.8.0`。

### 1.2 PROFINET IO 的四个二层子层、一个 RPC 层与两种传输

```
Ethernet II (EtherType 0x8892) ─┬─ RT 层      frameID(2) + RTCPDU（循环数据）
                                 ├─ DCP 层     frameID 0xFExx + DCP 头(10) + Block 列表（发现/命名）
                                 ├─ PTCP 层    frameID 0x00xx / 0xFFxx（时钟同步）
                                 └─ 报警       frameID 0xFC01 / 0xFE01
UDP 34964 ───────────────────── RPC/CM 层  DCE/RPC v4 connectionless + NDR + AR/IOCR/… 块
```

**端口与绑定**（tshark 实测）：

| 层 | 绑定 | 出处 |
|---|---|---|
| RT（L2）| `ethertype 34962 → pn_rt` | `tshark -G decodes` |
| RT（UDP）| `udp.port 34962 → pn_rt` | `tshark -G decodes` |
| DCP | `pn_rt → pn_dcp`（**启发式**，按 FrameID）| `tshark -G heuristic-decodes` |
| PTCP | `pn_rt → pn_ptcp`（启发式）| 同上 |
| RPC/CM | `pn_rt → pn_io`（启发式）| 同上 |
| 分片 | `pn_rt → pn_frag_pn_rt` | 同上 |

⚠️ **DCP 只走二层 0x8892，不走 UDP 34964**（实测：把 DCP 帧放 UDP 34964 上，
tshark **不解析**）。RPC 则**必须**走 UDP 34964。

### 1.3 Scapy 覆盖度 —— 逐层核实

**RT 层（`scapy/contrib/pnio.py`，386 行）—— 覆盖良好**：

| 元素 | 位置 | 内容 |
|---|---|---|
| `PNIO_FRAME_IDS` | `:22-37` | 0x0020 PTCP-RTSyncPDU-followup、0x0080 PTCP-RTSyncPDU、0xFC01 Alarm High、0xFE01 Alarm Low、0xFEFC DCP-Hello-Req、0xFEFD DCP-Get-Set、0xFEFE DCP-Identify-ReqPDU、0xFEFF DCP-Identify-ResPDU、0xFF00 PTCP-AnnouncePDU 等 |
| `i2s_frameid` | `:40-58` | 0x0100–0x0FFF → RT_CLASS_3；0x8000–0xBFFF → RT_CLASS_1；0xC000–0xFBFF → RT_CLASS_UDP；0xFF80–0xFF8F → FragmentationFrameID（Scapy 源码写的是 `0x8000 <= x < 0xC000` / `0xC000 <= x < 0xFC00` / `0xFF80 <= x < 0xFF90`，与闭区间写法等价；⚠️ **0x1000–0x7FFF 无归属** —— Scapy 与 tshark 一致标 reserved）|
| `ProfinetIO` | `:90-114` | 只有 `frameID` 一个字段；`guess_payload_class` 按 frameID 分派（0xFEFE/0xFEFF/0xFEFD → DCP；0xFE01 → Alarm_Low；0xFC01 → Alarm_High；0x0100–0x0FFF 与 0x8000–0xFBFF → RTCPDU）|
| 绑定 | `:117-118` | `bind_layers(Ether, ProfinetIO, type=0x8892)`；`bind_layers(UDP, ProfinetIO, dport=0x8892)` |
| `PNIORealTime_IOxS` | `:128-153` | 1 字节：bit0 dataState、bit1-2 instance、bit3-6 reserved、bit7 extension（**这是它注释引的 IEC 位表；Scapy 的实际位序相反** —— 见 §1.3.1）|
| `PNIORealTimeCyclicPDU` | `:168-278` | 字段顺序：`data`(PacketListField `:175`) → `padding`(StrFixedLenField `:181`) → `cycleCounter`(ShortField `:184`) → `dataStatus`(FlagsField 8bit，**缺省 0x35** `:185`) → `transferStatus`(ByteField `:195`) |

#### 1.3.1 RT 帧的线上布局（**实测钉死**，2026-11-13）

⚠️ **勘误（2026-11-13 实施中实测）** —— 本节订正了本规格早先「协议是
CycleCounter 在前」的写法。**那个前提是错的**：线上顺序是
**「循环数据在前、RT 头在帧尾」**。

```
frameID(2, 大端) | IOxS(1) | 循环数据(N) | CycleCounter(2, 大端) | DataStatus(1) | TransferStatus(1)
└──────── 帧首 ────────┘                                    └────── 帧尾：RT 头（4 字节）──────┘
```

| 字段 | 宽度 | 位置 | 说明 |
|---|---|---|---|
| `frameID` | 2 | 帧首 | **大端** |
| `IOxS` | **1** | **循环数据区的最前面** | **恒占 1 字节**；按 IEC 61158-6-10 的位表 |
| 循环数据 | N | IOxS 之后 | 过程数据 |
| `CycleCounter` | 2 | **帧尾前 4 字节起** | **大端** |
| `DataStatus` | 1 | 帧尾 | 缺省 0x35（与 Scapy `pnio.py:185` 一致）|
| `TransferStatus` | 1 | **帧尾** | — |

**IOxS 的位表**（IEC 61158-6-10 表 179/180/181）：
bit0 = `dataState`、bit1-2 = `instance`、bit3-6 = `reserved`、bit7 = `extension`。

⚠️ **Scapy 的位序与 IEC 表相反** —— Scapy 的 `BitField` 把**第一个声明的字段放
最高位**（实测 `PNIORealTime_IOxS(dataState=1)` 序列化成 `0x80` 而非 `0x01`）。
**本仓按 IEC 位表实现**。

**帧长的下界**：

- **零 expert 告警要求 RT 帧总长至少 8 字节**（frameID(2) + C_SDU ≥ 2 +
  RT 头(4)）—— 即**过程数据至少给 1 字节**（IOxS 那 1 字节不算过程数据）；
- **RTC3（0x0100）与 RTC1（0x8000）的下界相同** —— 实测两者都是
  **7 字节 → `Malformed Packet (Exception occurred)`、8 字节 → 零 expert 告警**；
- ⚠️ **勘误（2026-11-13 实施中实测）** —— 本节早先写「RTC3 帧总长至少
  8 字节（7 字节会被 tshark 判 Malformed），**RTC1 7 字节即可**」。**后半句
  是错的** —— 实测 **RTC1 的 7 字节帧同样被判 Malformed**。根因：7 字节帧的
  C_SDU 只有 1 字节（就是 IOxS 那 1 字节），tshark 会把这 1 字节继续交给
  下一层解析器（RTC3 → `PNIO`、RTC1 → `ICBAAccoServ`），那两层抛异常 →
  `Malformed Packet`；**与 frameID 的类别无关**。

  实测记录（手搓 pcap，不用 Scapy 封装；`frame.len` 含 14 字节 Ethernet 头）：

  | frameID | RT 帧总长 | tshark 的 expert |
  |---|---|---|
  | 0x0100（RTC3） | 7 | `Malformed Packet (Exception occurred)` |
  | 0x0100（RTC3） | 8 | **零告警** |
  | 0x8000（RTC1） | 7 | `Malformed Packet (Exception occurred)` |
  | 0x8000（RTC1） | 8 | **零告警** |

- ⚠️ **但 `pn_rt` 解析器本身能解 7 字节帧** —— 它照样解出
  `frame_id` / `cycle_counter` / `ds` / `transfer_status` 四个字段（只是整帧
  被标 Malformed）。**「能解出字段」与「零 expert 告警」是两件事**。
- 本仓的构造器不拦这种退化帧（结构上它合法 —— 7 字节是本仓
  `parse_rt_frame` 能解析的最短帧），但生成的流量要过「零 expert 告警」
  的话，过程数据至少给 1 字节。

**Scapy 在 RT 层可当 oracle —— 但比较范围要收窄**：

- **可以**：Scapy 的字段声明顺序（data 在前）= 线上顺序 → **Scapy 在 RT 层
  可以当字节 oracle**；
- **范围**：比较的是**去掉 IOxS 字节之后**的 RTCPDU —— 因为线上多出的那
  1 字节 IOxS 在循环数据区的**最前面**，而 Scapy 把它算作 `data` 里的一个
  元素（`PNIORealTime_IOxS` 不是 `PNIORealTimeCyclicPDU` 的字段）；
- **IOxS 字节不与 Scapy 对拍**（位序相反，见上）。

**依据**：

- Scapy `pnio.py:156-165` 的 `PNIORealTimeCyclicDefaultRawData` ——
  `StrField("data", '', remain=4)`，注释明写「4 is the sum of the size of the
  CycleCounter + DataStatus + TransferStatus **trailing** from
  PNIORealTimeCyclicPDU」（`pnio.py:159-161`）—— **trailing** 即「在尾部」；
- Scapy `pnio.py:128-153` 的 `PNIORealTime_IOxS` 是 `data` 这个
  `PacketListField` 里的一个 1 字节元素 —— 即 **IOxS 属于循环数据区，
  位于其最前面**；
- tshark 的 `pn_rt` **只解出** `frame_id` / `cycle_counter` / `ds` /
  `transfer_status` 四项，外加一段不透明的「PROFINET IO Cyclic Service Data
  Unit」—— **没有任何 IOxS 字段**；
- tshark **双向**实测：Scapy 自建 `PNIORealTimeCyclicPDU(data=[...],
  cycleCounter=0x1234, dataStatus=0x35, transferStatus=0)` → 字节
  `de ad be ef 12 34 35 00`，tshark 解出 `pn_rt.cycle_counter` = 0x1234、
  `pn_rt.ds` = 0x35、`pn_rt.transfer_status` = 0x00；反向手构（把
  `12 34 35 00` 放到数据区**前面**）→ tshark 解出 cycle_counter = 0xDEAD、
  ds = 0xBE、transfer_status = 0xEF —— 证明 tshark 的 RT 头取的是**帧尾 4 字节**；
  RT_CLASS_1（0x8000）与 RT_CLASS_3（0x0100）两种 frameID 实测一致。

⚠️ **Scapy 的 `pnio.py` 里没有数值型的 `RT_CLASS_*` 常量** —— 只有 `i2s_frameid`
里的字符串。唯一的数值枚举在 `pnio_rpc.py:262-267`
（`IOCR_BLOCK_REQ_IOCR_PROPERTIES = {1:RT_CLASS_1, 2:RT_CLASS_2, 3:RT_CLASS_3, 4:RT_CLASS_UDP}`）。
**自研层必须自己定义这套常量。**

> ⚠️ **勘误（2026-11-13 实施中实测）—— 别把 `RT_CLASS_2` 当成 FrameID**
>
> 上面那个 `RT_CLASS_2` 是 **IOCR 属性码**（RPC 侧），**不是 FrameID**：
> Scapy 的 `i2s_frameid` 里**没有** RT_CLASS_2，**0x4000–0x7FFF 无归属**
> （tshark 把 0x1000–0x7FFF 标成 reserved）。所以 RT 层**不得**编一个
> `RT_CLASS_2 = 0x8000` 这样的 FrameID 别名（`0x8000` 已经是 RT_CLASS_1 的
> 起点）。**RT 层的 FrameID 常量只有** `RT_CLASS_1 = 0x8000`、
> `RT_CLASS_3 = 0x0100`、`RT_CLASS_UDP = 0xC000` 与
> `FRAGMENTATION_FRAME_ID = 0xFF80`；`RT_CLASS_2` 这个**名字**只出现在
> **RPC 侧**的 IOCR 属性码表里。

**DCP 层（`scapy/contrib/pnio_dcp.py`，670 行）—— 覆盖良好，但构造器有缺陷**：

| 元素 | 位置 | 内容 |
|---|---|---|
| FrameID | `:37-39` | `DCP_GET_SET=0xFEFD`、`DCP_IDENTIFY_REQUEST=0xFEFE`、`DCP_IDENTIFY_RESPONSE=0xFEFF` |
| 服务类型 | `:41-42` | `DCP_REQUEST=0x00`、`DCP_RESPONSE=0x01` |
| **服务 ID** | **`:44-46`** | **`GET=0x03`、`SET=0x04`、`IDENTIFY=0x05`**（另有 Hello `:48-56`）|
| **DCP 头（10 字节）** | **`:574-582`** | `service_id(1) | service_type(1) | xid(4) | reserved(2) | dcp_data_length(2)` |
| `DCPBaseBlock` | `:177-191` | `option(1) | sub_option(1) | dcp_block_length(2) | block_info(2) | data(变长)` |
| Block 类 | `:196`–`:435` | IPBlock / FullIPBlock / MACBlock / ManufacturerSpecific / NameOfStation / DeviceID / DeviceRole / DeviceOptions / AliasName / DeviceInstance / OEMID / Control / DeviceInitiative |
| 分派器 | `:452-528` | `guess_dcp_block_class` |

**DCP 的两条长度语义（实测 A/B 得出）**：

- **DCP 头是 10 字节**（11 字节头 → tshark 报 `DCPDataLength 0`）；
- **`DCPDataLength = Σ(4 + BlockLength)`**，其中 **BlockLength 包含 2 字节 BlockInfo 与 Value**
  （Scapy 的 `FieldLenField(adjust=+2)` 正是把 BlockInfo 算进去）。

**⚠️ 勘误（2026-11-13 实施中实测）—— Device Role 块的 sub_option 是 0x04**：

- **旧值（作废）**：本规格早先把 `DCP_BLOCK_DEVICE_ROLE` 写成 `(0x02, 0x07)`。
- **新值**：**`(0x02, 0x04)`**；而 **`(0x02, 0x07)` 是 Device Instance**。
- **实测依据**：tshark 4.4.14 实测 —— `option=0x02/sub=0x04` →
  `Suboption: Device Role (4)`；`option=0x02/sub=0x07` →
  `Suboption: Device Instance (7)`。Scapy 的 `DCP_SUBOPTIONS`
  （`pnio_dcp.py:84-103`）**同**：`0x02` 组下 `0x04: "Device Role"`、
  `0x07: "Device Instance"`。
- **本仓常量**：`DCP_BLOCK_DEVICE_ROLE = (0x02, 0x04)`、
  `DCP_BLOCK_DEVICE_INSTANCE = (0x02, 0x07)`。

**⚠️ Scapy 的 DCP 构造器有实测缺陷 —— 只能当 dissector，不能当字节 oracle**：

```
Scapy 自己构的 Identify Response → tshark 解析结果：
  DCPDataLength: 25
  Block: Device/NameOfStation, DCPBlockLength: 9   ← 应为 10
  Padding: 1 byte                                 ← 多出的填充字节跑到块外
  Block: Device/Device ID, DCPBlockLength: 0       ← 应为 6
  parse error [Expert Info (Error/Protocol): parse error]
```

根因两处：`DCPDeviceIDBlock`（`:293-300`）用 `LenField("dcp_block_length", None)`
**没有 `length_of`** → 序列化成 0；`DCPNameOfStationBlock`（`:273-291`）的长度
没把名字补到偶数 → PadField 落在计数之外。

**手构的正确字节（tshark 无任何告警，供本仓的黄金字节）**：

```
feff | 05 01 00000001 0000 0018 | 0202 000a 0000 "device1\0" | 0203 0006 0000 002a 0313
```

tshark 解出：`ServiceID: Identify (5)` / `ServiceType: Response Success (1)` /
`Xid: 0x00000001` / `DCPDataLength: 24` / `Block: Device/NameOfStation,
DCPBlockLength: 10, BlockInfo: Reserved (0), NameOfStation: device1` /
`Block: Device/Device ID, DCPBlockLength: 6, VendorID: 0x002a, DeviceID: 0x0313`。

**RPC/CM 层（`scapy/contrib/pnio_rpc.py`，1554 行）—— 覆盖好，但缺顶层 Connect 结构**：

| 元素 | 位置 | 内容 |
|---|---|---|
| `BLOCK_TYPES_ENUM` | `:29-157` | 块类型码表 |
| `AR_TYPE` / `IOCR_TYPE` | `:247-252` / `:255-260` | AR 与 IOCR 类型 |
| `RPC_INTERFACE_UUID` | `:313-321` | Device=`dea00001-…`、Controller=`dea00002-…`、Supervisor=`dea00003-…` |
| `BlockHeader` / `Block` | `:325-335` / `:338-365` | `block_type(2) + block_length(2) + block_version_high/low(1+1)`；`post_build` 自动填 `block_length = len - 4` |
| `IODControlReq/Res` | `:370-449` | ARUUID + SessionKey + AlarmSequenceNumber + ControlCommand 位域 |
| `IODWriteReq/Res`、`IODReadReq/Res` | `:453-549` | seqNum + ARUUID + API(4) + slotNumber + subslotNumber + index + recordDataLength |
| `FParametersBlock` | `:559-598` | `bind_layers(IODWriteReq, FParametersBlock, index=0x0100)`（`:597`）|
| `IODWriteMultipleReq/Res` | `:611-702` | — |
| `IM0Block`–`IM4Block` | `:706-770` | — |
| `ARBlockReq/Res` | `:776-832` | `CMInitiatorUDPRTPort` 缺省 **0x8892**（`:802`）|
| `IOCRBlockReq/Res` | `:868`–`:922` | — |
| `ExpectedSubmoduleBlockReq/Res` | `:1048-1120` | — |
| `AlarmCRBlockReq/Res` | `:1133-1181` | — |
| `AlarmNotificationPDU` | `:1309-1329` | `_High(0x0001)` / `_Low(0x0002)` |
| `NDRData` | `:1469-1486` | args_length / max_count / offset / actual_count + blocks |
| `PNIOServiceReqPDU` | `:1492-1518` | ptype=0；`object` 缺省 `RandUUID("dea00000-6c97-11d1-8271-******")`；`if_id` = UUID_IO_DeviceInterface；`:1521` 注册到 `DceRpc4Payload` |
| `PNIOServiceResPDU` | `:1524-1551` | ptype=2 |

> ⚠️ **勘误（2026-11-13 实施中实测）—— object 槽的 UUID 末段**
>
> Scapy 的 `object` 缺省是 `RandUUID("dea00000-6c97-11d1-8271-******")` ——
> **末段 6 字节是随机的**，规范并未规定它。**本仓取
> `dea00000-6c97-11d1-8271-00c04e208814`**（RFC 4122 版本的 PROFINET IO 根
> UUID）作为 RPC 头 **object 槽**的 UUID；**interface 槽**取
> `dea00001-6c97-11d1-8271-00a02442df7d`（Device）/
> `dea00002-…`（Controller）。
> ⚠️ **不要把 `UUID_IO_DeviceInterface` 的末段（`00002442df7d`）抄到 object
> 槽上** —— 那是 interface 槽的 UUID，抄过去就是另一个接口了。
> 详见实施计划 Task 6 的同名勘误。

**Scapy 明确缺失的部分（决定自研工作量）**：

| 缺失项 | 证据 |
|---|---|
| **无 IOConnectRequest / IOConnectRelease 类** | 全文无此类 |
| **无 opnum 语义建模** | `opnum` 只是 `DceRpc4` 的普通字段，没有「opnum → 语义」的映射表 |
| **无 PTCP 层类** | `PNIO_FRAME_IDS` 里只有 PTCP 的 frameID 名字，没有 Packet 类 |
| **无报警确认（Alarm Ack）报文** | 只有 `AlarmCRBlockReq/Res`（AR 建立时的报警配置）|
| **RPC 层没有传输层绑定** | `pnio_rpc.py` 里只有 `:597`/`:598` 两处 bind，**从不 bind 到 UDP/TCP** —— 必须自己拼 `scapy.layers.dcerpc.DceRpc4` |

### 1.4 tshark 4.4.14 的 PROFINET 能力

**注册协议**（`tshark -G protocols`）：`pn_dcp`（PROFINET DCP）、`pn_mrp`、
`pn_mrrt`、`pn_ptcp`、`pn_rt`（Real-Time Protocol）、`pn_io`（PROFINET IO），
以及 `pn_io_apdu_status` / `pn_io_controller` / `pn_io_device` /
`pn_io_implicitar` / `pn_io_parameterserver` / `pn_io_supervisor` /
`pn_io_time_aware_status`。

**关键字段**：

| 字段 | 说明 |
|---|---|
| `pn_rt.frame_id` / `pn_rt.cycle_counter` / `pn_rt.ds*` / `pn_rt.transfer_status` | RT 层 |
| `pn_rt.sf.crc16` / `pn_rt.sf.cycle_counter` / `pn_rt.sf.data_length` / `pn_rt.sf.position` | PROFIsafe |
| `pn_rt.frag` / `pn_rt.frag_status.fragment_number` / `pn_rt.frag_status.more_follows` | 分片 |
| `pn_dcp.service_id` / `service_type` / `xid` / `data_length` / `block` / `block_length` / `block_info` / `block_qualifier` / `option` / `suboption_*` / `device_id_high` / `device_id_low` | DCP 层 |
| `pn_io.ar_uuid` / `pn_io.session_key` / `pn_io.opnum` / `pn_io.index` / `pn_io.slot_nr` / `pn_io.subslot_nr` / `pn_io.api` / `pn_io.ar_arnumber` / `pn_io.number_of_iocrs` / `pn_io.number_of_apis` / `pn_io.iocr_properties.rtclass` / `pn_io.iocr_type` / `pn_io.iocr_reference` / `pn_io.ar_properties.state` / `pn_io.ar_type` / `pn_io.ar_configid` / `pn_io.ar_discriminator` / `pn_io.send_seq_num` / `pn_io.ack_seq_num` / `pn_io.seq_number` / `pn_io.alarm_type` | RPC/CM 层 |

⚠️ **tshark 4.4.14 里没有 `io_object_id` 字段**（`tshark -G fields | grep -i object_id`
只有 acn/bgp/llmnr 等无关协议）—— IOObjectID 在两个参照系里都不可见。

**RPC 的 opnum 语义表（实测穷举 0..15 得出）**：

| opnum | tshark 的 Info 文本 |
|---|---|
| 0 | `Connect request, ARBlockReq` |
| 1 | `Release request, ARBlockReq` |
| 2 | `Read request, ARBlockReq` |
| 3 | `Write request, ARBlockReq` |
| 4 | `Control request, ARBlockReq` |
| 5 | `Read Implicit request, ARBlockReq` |
| ≥ 6 | `Unknown operation N request`（PNIO Device Interface）|

⚠️ **RPC 必须用 DCE/RPC v4 connectionless（ptype 0 请求 / 2 响应）** ——
实测 ptype 11/12（connection-oriented）的帧在 UDP 34964 上**不被解析**。

### 1.5 本仓的适配面（逐文件核实）

**天然兼容、无需改**：

| 组件 | 位置 | 结论 |
|---|---|---|
| `ProtocolFrame` | `icsgen/protocols/base.py:25-30` | 只是 `payload: bytes` + metadata，**与传输无关** |
| `ProtocolAdapter` 契约 | `icsgen/protocols/base.py:66-82` | `BuildContext.transport` 是 str，能取 `"l2"`/`"udp"` |
| `TransportSpec` | `icsgen/transport/spec.py:18-45` | **已有 `mac_src` / `mac_dst`** |
| `write_pcap` | `icsgen/transport/pcap.py:15-40` | LINKTYPE_ETHERNET=1 已支持 |
| 数据集产出 | `icsgen/emit/dataset.py:220,236` | 非 serial 走 `LINKTYPE_ETHERNET`，L2/UDP 天然适配 |
| `Scenario.transport` | `icsgen/spec/model.py:66-73` | 自由 dict |
| Web 层 | `icsgen/web/service.py:68,120-131` | 走 registry 的映射表，自动生效 |
| `build_dataset` 的 else 分支 | `icsgen/generator.py:70-84` | 正是 L2 需要的形状 |

**必须改**：

| 文件:行 | 改动 | 理由 |
|---|---|---|
| `icsgen/codec/fields.py:13-22` | `FIELD_SIZES` 加 **`"guid": 16`** | ARUUID 是 16 字节 |
| `icsgen/codec/encoder.py` / `decoder.py` | 加 `guid` 分支 | 见 §1.6 的缺口说明 |
| `icsgen/transport/spec.py:12` | `TRANSPORT_KINDS` 加 **`"l2"`** | 新的链路种类 |
| `icsgen/transport/spec.py:18-45` | `TransportSpec` 加 **`ether_type: int = 0x8892`** | L2 帧需要 EtherType |
| `icsgen/transport/link.py:60-66` | 加 L2 分支（Ether 头，**不带 IP**） | `:66` 那个 raise 现在会挡住 L2 |
| `icsgen/generator.py:52,60` | transport 名由 `spec.kind` 推导 | 现状硬编码 `"tcp"`/`"rtu"`，**UDP 现在也被标成 tcp**（既有 bug）|
| `icsgen/protocols/registry.py:18-19` | `_TRANSPORT_KINDS` 加 `"l2":"l2"`、`"udp":"udp"` | catalog 的传输名 → kind |
| `icsgen/protocols/registry.py:103-107` | `_REGISTRY` 加 `"pnio"` 条目 | 登记协议 |
| `icsgen/spec/catalog.py:19-42`、`:74-81` | `OperationEntry` 加可选 `transports`；`coverage_count()` 按 op 累加 | 见 §5.2 的乘数问题 |
| `icsgen/cli.py:250` | `--transport` 帮助文本补 `"l2"` | UX |

### 1.6 codec 的 `guid` 与一个既有缺陷

**实测**：`Field("x", "bytes", count=16)` **编码**给 16 字节，但**解码**只给 1 字节
（`{'ar_uuid': b'\x00'}`）—— 定长 `bytes` 字段的编解码**不对称**
（`decoder.py:43-48` 的 bytes 数组分支按 `FIELD_SIZES["bytes"] == 1` 逐元素切，
而 `decode()` 的 `count_from` 分支 `:121-130` 才对「变长 bytes」给出连续字节串）。

所以 ARUUID **不能**直接用 `bytes` 类型表达。**本期的裁定**：

- **加 `guid` 类型**（16 字节定长字节串）：编码原样写出并校验长度 16；
  解码切 16 字节返回 `bytes`。属「加能力、不改行为」，与 P3 的 `uint24` 同形。
- **既有 `bytes` 定长字段的解码不对称 —— 本期不顺手修**（那是改既有行为），
  登记进 §9 的「留给后续」。

---

## 2. 裁定表

规格与实测/二手资料有出入的地方，一律以**实测**为准：

| # | 争议点 | 裁定 | 理由 |
|---|---|---|---|
| **P4-1** | 交叉校验用哪个参照系 | **分层**：RT/RPC 用 Scapy 当字节 oracle；**DCP 用 tshark 当 oracle**（字段级断言），Scapy 只当 dissector；PTCP/报警ACK/分片**只有 tshark 单重校验** | Scapy 的 DCP 构造器有实测缺陷（§1.3）；RT/RPC 的 Scapy 构造实测与 tshark 逐字节一致 |
| **P4-2** | DCP 头的长度 | **10 字节** | 实测 11 字节头 → tshark 报 `DCPDataLength 0` |
| **P4-3** | DCP 的 `DCPDataLength` | **Σ(4 + BlockLength)**，BlockLength 含 2 字节 BlockInfo 与 Value | 实测 A/B；与 Scapy 的 `FieldLenField(adjust=+2)` 一致 |
| **P4-4** | DCP 服务 ID | **Get=0x03、Set=0x04、Identify=0x05**（Hello=0x06）| 实测 Scapy 源码与 tshark 一致 |
| **P4-5** | RPC 的传输与 ptype | **UDP 34964 + DCE/RPC v4 connectionless（ptype 0/2）** | 实测 ptype 11/12 不被解析 |
| **P4-6** | RPC 的 opnum 语义 | **0=Connect / 1=Release / 2=Read / 3=Write / 4=Control / 5=Read Implicit** | 实测穷举 0..15 |
| **P4-7** | RT_CLASS 的数值常量 | **自研层自己定义**（1/2/3/4 ↔ RT_CLASS_1/2/3/UDP）| Scapy 只有字符串，无数值表 |
| **P4-8** | ARUUID 的表达 | **codec 加 `guid`（16 字节）**；不用 `bytes`（定长解码不对称，§1.6）| 实测 |
| **P4-9** | 传输支持 | **加 `l2` kind + `ether_type`**；RT/DCP/PTCP 走 l2，RPC 走 udp | PROFINET 的分层事实（§1.2）|
| **P4-10** | 覆盖条目的传输乘数 | **catalog 支持 per-op transports**，`coverage_count()` 按 op 累加 | 否则 84 会算成 168，门槛指标失真 |
| **P4-11** | 服务端 | **自研 IO Device 侧**（DCP Identify 应答 + RPC Connect/Read/Write/Release + RT 循环数据）| 无现成 Python PROFINET 实现可复用；且服务端报文即生成器产物，同一套代码双向自证 |
| **P4-12** | 变异白名单 | **协议专属加载器**（照 P3 的 `s7/mutation.py`），因为各层偏移完全不同 | 内核的四个概念名装不下 PROFINET 的多层字段 |
| **P4-13** | P4 的总体切分 | **拆成三个子项目**：PROFINET IO / OPC UA / IEC104；本规格只管第一个 | 母规格 §2.2 一行容不下三个协议族；P1–P3 每期一族 |
| **P4-18** | Scapy 的 DCP 构造器与 RPC 块与 tshark / 规范不一致时以谁为准 | **一律以 tshark 与规范为准**；Scapy 在 **RT / RPC 层用于逐字节对拍**（⚠️ RT 层**去掉 IOxS 字节后**才逐字节一致，IOxS 字节不与 Scapy 对拍），在 **DCP 层只当 dissector** | 2026-11-13 实施中实测：Scapy 的 DCP 构造器有缺陷（§1.3）、RPC 块有四处与 tshark 不一致（§9 尾巴第 9 条）、IOxS 的位序与 IEC 表相反（§1.3.1）—— **Scapy 不是规范** |

---

## 3. 模块划分

```
icsgen/protocols/pnio/
├── __init__.py
├── rt.py           RT 层的字节层：RT 帧 / RTCPDU / IOxS
├── dcp.py          DCP 层的字节层：DCP 头 + Block 编解码
├── rpc.py          RPC/CM 层的字节层：DCE/RPC 头 + NDR + 块
├── layouts.py      表驱动布局（RT / DCP / RPC 三族）
├── catalog.yaml    30 个操作类型
├── adapter.py      build / build_response / inspect
├── inspect.py      帧反解析（畸形帧「解析失败」，不编造字段）
├── server.py       自研 IO Device 服务端
├── mutation.yaml   各层字段白名单
└── mutation.py     协议专属白名单加载器
```

> ⚠️ **勘误（2026-11-13 实施中实测）** —— 原这里写的是一个
> `framing.py`（「三层的字节层」合一）。**实施时按层拆成了三个模块**：
> `rt.py` / `dcp.py` / `rpc.py`（与实施计划的 Task 4 / 5 / 6 一致）。
> 拆开的理由：三层的字节层各有**独立的交叉校验口径**（RT/RPC 对 Scapy、
> DCP 对 tshark）与**独立的口径差异登记**，混在一个模块里会让 docstring
> 的「事实依据与出处」分不出层次。

**分层职责**（照 P2 的 `icsgen/protocols/enip/` 形状）：

- `rt.py` / `dcp.py` / `rpc.py` —— 每层一个字节级的构造/解析对，模块 docstring
  写明规范出处与 Scapy/tshark 的对照出处；**逐字节断言，不做「解出来相等」
  式断言**。
- `layouts.py` —— 表驱动布局（字段顺序 + 宽度 + 端序 + 缺省值）。
- `adapter.py` —— `build` 按 op 所属层选 l2 或 udp；`build_response` 造对应的
  应答帧；`inspect` 交给 `inspect.py`。
- `inspect.py` —— 畸形帧返回「解析失败」且 **fields 为空**（P2/P3 的口径）。

---

## 4. 操作目录（30 个操作类型 / 84 条覆盖条目）

> ⚠️ **勘误（2026-11-13）**：本节标题与下文的「78」是**旧值（作废）** ——
> 正确的覆盖条目数是 **84**（24 带参 × 3 + 6 无参 × 2 = 72 + 12 = 84，
> 与 §7 指标 3 的判定值一致）。

**变体规则**（沿用 P1–P3）：带参数的操作 **3 变体**（normal / boundary /
exception），无参数的 **2 变体**（normal / exception）。

| # | 操作名 | 层 | 传输 | 带参数 | 覆盖 |
|---|---|---|---|---|---|
| 1 | `pnio.rt3_cyclic_read` | RT_CLASS_3 | l2 | ✅ | 3 |
| 2 | `pnio.rt3_cyclic_write` | RT_CLASS_3 | l2 | ✅ | 3 |
| 3 | `pnio.rt1_cyclic` | RT_CLASS_1 | l2 | ❌ | 2 |
| 4 | `pnio.rt_class_udp` | RT_CLASS_UDP | udp | ❌ | 2 |
| 5 | `pnio.rt3_alarm_high` | 报警 | l2 | ✅ | 3 |
| 6 | `pnio.rt3_alarm_low` | 报警 | l2 | ✅ | 3 |
| 7 | `pnio.rt3_alarm_ack` | 报警 | l2 | ✅ | 3 |
| 8 | `pnio.rt_fragmentation` | 分片 | l2 | ✅ | 3 |
| 9 | `pnio.rt3_frag_follow` | 分片 | l2 | ✅ | 3 |
| 10 | `pnio.dcp_identify_request` | DCP | l2 | ❌ | 2 |
| 11 | `pnio.dcp_identify_response` | DCP | l2 | ✅ | 3 |
| 12 | `pnio.dcp_identify_all` | DCP | l2 | ❌ | 2 |
| 13 | `pnio.dcp_get_request` | DCP | l2 | ✅ | 3 |
| 14 | `pnio.dcp_get_response` | DCP | l2 | ✅ | 3 |
| 15 | `pnio.dcp_set_request` | DCP | l2 | ✅ | 3 |
| 16 | `pnio.dcp_set_response` | DCP | l2 | ❌ | 2 |
| 17 | `pnio.dcp_hello_request` | DCP | l2 | ❌ | 2 |
| 18 | `pnio.ptcp_sync` | PTCP | l2 | ✅ | 3 |
| 19 | `pnio.ptcp_announce` | PTCP | l2 | ✅ | 3 |
| 20 | `pnio.ptcp_delay_req` | PTCP | l2 | ✅ | 3 |
| 21 | `pnio.ptcp_delay_res` | PTCP | l2 | ✅ | 3 |
| 22 | `pnio.cm_connect` | RPC-CM | udp | ✅ | 3 |
| 23 | `pnio.cm_release` | RPC-CM | udp | ✅ | 3 |
| 24 | `pnio.cm_read` | RPC-CM | udp | ✅ | 3 |
| 25 | `pnio.cm_write` | RPC-CM | udp | ✅ | 3 |
| 26 | `pnio.cm_control` | RPC-CM | udp | ✅ | 3 |
| 27 | `pnio.cm_read_implicit` | RPC-CM | udp | ✅ | 3 |
| 28 | `pnio.ps_read_fparameter` | 参数块 | udp | ✅ | 3 |
| 29 | `pnio.ps_write_fparameter` | 参数块 | udp | ✅ | 3 |
| 30 | `pnio.ps_write_multiple` | 参数块 | udp | ✅ | 3 |

**合计：24 带参 × 3 + 6 无参 × 2 = 72 + 12 = 84 条** —— ≥ 60 的门槛余量 24。

（带参 24 个 = RT 的 7 + DCP 的 4 + PTCP 的 4 + RPC 的 6 + 参数块的 3；
无参 6 个 = RT 的 2 + DCP 的 4。）

⚠️ **每个 `default` 都必须有协议依据** —— 不许出现「编出来的」占位缺省值
（P2 的尾巴 T9-3、P3 的同一条口径）。例如 `rt3_cyclic_read` 的 `data_length`
缺省按 RT_CLASS_3 的最小循环数据长度。

> ⚠️ **勘误（2026-11-13 实施中实测）—— RT 类操作不声明 `slot` / `subslot`**
>
> - **旧值（作废）**：本节原写「`rt3_cyclic_read` 的 `slot` 缺省 1、
>   `subslot` 缺省 1」—— **RT 层无处安放这两个参数**。
> - **实测结论**：**PROFINET 的 RT 帧里没有 slot / subslot 字段**（RT 帧的
>   字节布局见 §1.3.1，只有 frameID / IOxS / 循环数据 / RT 头）。
>   slot / subslot 属于 **AR / IOCR 的建立期**，在 **RPC/CM 层的 IOCR 块**里。
> - **裁定**：**RT 类操作不声明 `slot` / `subslot` 参数**；这两个参数**若要出现，
>   只能在 `cm_connect` 那一族**（IOCR 块）。

⚠️ **`per-op transports`**（裁定 P4-10）：catalog 的每个操作要声明自己的传输，
`coverage_count()` 按 op 累加 —— 否则 `transports: [l2, udp]` 会把 84 算成 168。

---

## 5. 交叉校验与服务端

### 5.1 分层交叉校验

| 层 | 字节 oracle | tshark 零 expert 告警 | 服务端互通 |
|---|---|---|---|
| RT | **Scapy** `PNIORealTimeCyclicPDU` ⚠️ **勘误（2026-11-13 实施中实测）**：比较范围是**去掉 IOxS 字节之后**的 RTCPDU —— **IOxS 字节不与 Scapy 对拍**（Scapy 的位序与 IEC 表相反），`PNIORealTime_IOxS` 只用于确认 IOxS 的**存在与位置**，见 §1.3.1 | ✓ | ✓ |
| DCP | **tshark**（字段级断言：service_id / block_length / block_info / 名称值）| ✓ | ✓ |
| PTCP | 无 | ✓ | — |
| 报警 ACK / 分片 | 无 | ✓ | — |
| RPC/CM | **Scapy** `pnio_rpc` 的块类 + `DceRpc4`（⚠️ 块级逐字节一致；NDR 的 `max_count`/`actual_count` 等四处以 tshark 为准，见 §9 尾巴第 9 条）| ✓ | ✓ |

**tshark 交叉校验的三个坑**（实测踩出来的）：

1. **目的端口必须写对**：RT/DCP/PTCP 是二层（EtherType 0x8892）；
   RPC 是 UDP 34964。写错则 tshark 静默不解任何东西。
2. **每个包不同的 src_port + 递增的 seq** —— 同 seq 被判重传，后续包全被丢弃。
3. **tshark 靠启发式把 `pn_rt` 递送给 `pn_dcp`/`pn_io`/`pn_ptcp`** —— FrameID
   必须落在正确的区间，否则不会被递送。

⚠️ **CI 上没有 tshark** → 交叉校验测试在 CI 上 **skip**，并在报告里登记；
CI 里另有一条**不依赖 tshark** 的等价断言（自己解自己的字节）。
**Scapy 是基础依赖** → RT/RPC 的字节级交叉校验在 CI 上照常跑。

### 5.2 服务端（自研 IO Device 侧）

```
icsgen/protocols/pnio/server.py
```

- **DCP**：Identify Request → Response（NameOfStation + DeviceID + DeviceRole）。
- **RPC/CM**：Connect（回 ARUUID / SessionKey / IOCR）→ Read / Write → Release。
- **RT**：RT_CLASS_3 循环数据的收发。
- **区域/角色的换算**（如有）：PROFINET **没有** S7 那种「线上区域码 vs 服务端枚举」的
  双码空间 —— 但**设备身份有两个不同的东西**必须分清：DCP Block 里的
  `DeviceID`（VendorID 2 字节 + DeviceID 2 字节）与 RPC 块里的
  `DeviceIdentification`（含 DeviceID / SubID 等）**不是同一个结构**；
  另外服务端注册的是**本机**的槽位与子槽位，客户端帧里的是**对端**的。
- **互通验收**（沿用 P3 的形态）：「自研编码的写请求 → 我们的服务端 → 读回
  同样的值」。

---

## 6. 变异白名单

PROFINET 各层的字段偏移完全不同（RT 帧在二层、DCP 有自己的块结构、RPC 在
DCE/NDR 里），所以白名单**必须走协议专属加载器**（裁定 P4-12，照 P3 的
`s7/mutation.py`）。

概念按协议自己的字段名声明（帧 ID / DCP 服务 ID / DCP Block / RPC opnum /
槽位号 / 索引 / 长度 …），加载器再**别名**到内核那四个概念名
（`length`/`code`/`address`/`crc`）。

**守卫**：与 P3 同形 —— 「整帧是 PROFINET 帧」的基础守卫（EtherType 0x8892
或 UDP 34964）**加**各字段自己的形态守卫（FrameID 区间 / 服务 ID / opnum /
块类型）。多条全部成立才算成立。

---

## 7. 指标与验收（可自动判定）

| # | 指标 | 判定方式 |
|---|---|---|
| 1 | 全套测试通过 | `python -m pytest -q -W error` |
| 2 | **Modbus / ENIP / S7 产出逐字节不变** | 既有黄金字节快照 + 内核改动范围核对 |
| 3 | 覆盖条目数 ≥ 60 | `icsgen catalog --protocol pnio --count` → 84 |
| 4 | 操作类型数 = 30 | 与 §4 的清单一致 |
| 5 | **每个声明的变体都能构建成功** | 遍历 catalog 的 op × 变体 |
| 6 | **RT/RPC 层与 Scapy 逐字节一致** | 自写对照脚本（⚠️ **勘误（2026-11-13 实施中实测）**：**RT 层**的比较范围是**去掉 IOxS 字节之后**的 RTCPDU —— IOxS 字节不与 Scapy 对拍，见 §1.3.1）|
| 7 | **DCP 层被 tshark 逐字段解对** | `tshark -T fields` 断言 |
| 8 | **全层 tshark 零 expert 告警** | `tshark -Y "_ws.expert"` 为空（CI 上跳过并登记）|
| 9 | **与自研服务端互通** | 自研编码 → 服务端 → 读回同样的值 |
| 10 | 畸形帧不编造字段 | inspector 层的字段集断言 |
| 11 | 变异白名单生效 | 白名单定位 + 逐帧比对 |
| 12 | Web 零改动 | 整个 Web 树不出现 `pnio` 字样 |
| 13 | CI 配置存在并跑通 | `.github/workflows/ci.yml` + `icsgen catalog --protocol pnio --count` |
| 14 | **内核改动限定三处** | `git diff` 核对：`guid` / `l2` / per-op transports |

---

## 8. 非目标

- **不做** PROFIsafe 的完整 CRC 计算（Scapy 有 `PROFIsafe*` 类，可作参照，
  但本期不列入操作目录）；
- **不做** MRP（MRRT）—— tshark 有 `pn_mrp`/`pn_mrrt`，但 PROFINET IO 的
  主数据通道是 RT，留待后续；
- **不做** 完整的 GSDML 解析；
- **不做** P4 的另外两族（OPC UA / IEC104）—— 另立子项目；
- **不改** Web 树；
- **不顺手修** codec 的 `bytes` 定长字段解码不对称（§1.6）—— 登记在 §9。

---

## 9. 留给后续的尾巴（实施时如实登记，不在本期处置）

1. **与真实 PROFINET 设备对拍**：本机没有 PROFINET 抓包样本 → 只能做到
   「与 Scapy 一致」（RT/RPC）+「与 tshark 一致」（DCP）+「与自研服务端互通」
   三重 —— **与真实设备对拍做不了**。
2. **tshark 交叉校验在 CI 上跳过**：CI 的 runner 没有 tshark —— 需要一条
   **不依赖 tshark** 的等价断言兜底（自己解自己的字节）。
3. **IOObjectID 与 SequenceNumber 单重校验**：Scapy 无类、tshark 无字段 →
   按规范（IEC 61158-6-10）实现，无法用工具交叉校验。
4. **DCP Set 的 block_qualifier 语义未逐字节验证**：Scapy 与 tshark 都只有
   1 字节，语义未确证。
5. **PTCP / 报警 ACK / 分片只有 tshark 单重校验**：Scapy 无类。
6. **codec 的 `bytes` 定长字段解码不对称**（§1.6）—— 本期只加 `guid`，
   不改 `bytes` 的既有行为。
7. **内核的变异规则只有四条字段类规则**（length/code/address/crc）——
   PROFINET 的其余概念（帧 ID、DCP 服务 ID、opnum、槽位号…）若无对应规则，
   则是**声明性的**（定位正确、有守卫、有断言，但没有变异规则消费），
   按 Phase 0 的口径登记不改内核。
8. ⚠️ **「RT_CLASS_1 是否也带那 1 字节 IOxS —— 不确定」**（2026-11-13
   实施中实测登记）：**RTC1 的 FrameData 布局与设备相关**（PROFINET 的
   RT_CLASS_1 走 FrameData 帧，布局由 GSD 描述与设备实现决定），而
   **本机没有真实 PROFINET 抓包样本**可证 —— 所以**无法证实** RTC1 的
   FrameData 里是否也带那 1 字节 IOxS。
   - **本仓的处理**：**先按「带」实现**（即 RT_CLASS_1 与 RT_CLASS_3 共用
     同一套 RT 帧布局，IOxS 恒占 1 字节且在循环数据区最前）；
   - **待确认**：**Task 10 的互通校验**时与真实设备/真实抓包对照确认；
     若 RTC1 实际不带，则 Task 10 里对 RT_CLASS_1 的帧构造要按「无 IOxS」
     分支走，并在这里销号。
   - ⚠️ 这是**「按「带」实现」的单重校验** —— 本仓与 tshark 的一致性只能证明
     「RTC3 的布局」，证明不了 RTC1。
9. ⚠️ **Scapy 与 tshark 在 RPC 块上的四处真实差异**（2026-11-13 实施中
   实测登记）—— **本仓一律以 tshark / 规范为准**（裁定 P4-18）：

   | # | 差异点 | Scapy | tshark / 本仓 |
   |---|---|---|---|
   | 1 | NDR 的 `max_count` / `actual_count` | `FieldLenField(length_of="blocks")` 填**字节数** | 填**块个数**（实测：1 个块时 Scapy 填 62，tshark 期望 1）|
   | 2 | `ARProperties` 的 bit29 / bit28 | 当**保留位** | bit29 = `CombinedObjectContainer`、bit28 = `TimeAwareSystem` |
   | 3 | `IOCRProperties` 的 **bit11** | 当**保留位** | **`MediaRedundancy`** —— 是 **bit11**，**不是 bit13** |
   | 4 | `AlarmCRProperties` 的 Priority / Transport | 放在 **bit31 / bit30** | 放在 **bit0 / bit1**（低位）|

   另：**`IOCR_PROPERTIES_RT_CLASS_MASK` 是 `0x0F`**（**4 位**，
   对应 `bit3..bit0`）—— 不是 8 位。

   （除此之外，`ARBlockReq` / `IOCRBlockReq` / `ExpectedSubmoduleBlockReq` /
   `AlarmCRBlockReq` 与 Scapy **逐字节一致**。）
