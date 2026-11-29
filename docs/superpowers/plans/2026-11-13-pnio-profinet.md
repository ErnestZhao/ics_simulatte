# P4-PROFINET 实施计划 —— PROFINET IO

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 交付 PROFINET IO 协议族 —— **30 个操作类型 / 84 条覆盖条目**（门槛 ≥ 60）、
自研的三层报文层（RT / DCP / RPC-CM）、二层与 UDP 两种传输、
分层交叉校验（RT/RPC 对 Scapy、DCP 对 tshark）、以及自研的 IO Device 服务端。

**Architecture:** P4-PROFINET 是**纯新增协议**，但与 P1–P3 有两点根本不同 ——
① 它跑在**以太网二层**上（RT/DCP/PTCP 是 EtherType 0x8892 的帧，不是 TCP 流）；
② 它的**交叉校验要分层**：RT 与 RPC 层拿 Scapy 当字节 oracle，DCP 层只能拿
tshark 当 oracle（Scapy 的 DCP 构造器有实测缺陷，规格 §1.3）。
⚠️ **勘误（2026-11-13 实施中实测）**：RT 层与 Scapy 对拍的范围是
**「去掉 IOxS 字节之后」的 RTCPDU** —— IOxS 那 1 字节**不与 Scapy 对拍**
（Scapy 的位序与 IEC 表相反，见 Task 4）；详见规格 §1.3.1。
本期动三处内核（`guid` 类型 / `l2` 传输 / per-op transports），其余全部落在
`icsgen/protocols/pnio/` 新目录。

**Tech Stack:** Python 3.11+、scapy**2.8.0**（**只用于交叉校验**，RT/RPC 层当字节
oracle、DCP 层当 dissector）、**tshark 4.4.14**（`/usr/bin/tshark`，DCP 层的字节
oracle + 全层零 expert 告警）、pydantic>=2.0、jsonschema>=4.20、typer>=0.9、
pyyaml>=6.0、pytest>=8.0。

**Spec:** `docs/superpowers/specs/2026-11-13-pnio-profinet-design.md`（本期规格）
、母规格 `docs/superpowers/specs/2026-10-30-ics-traffic-generator-design.md`。

---

## Global Constraints

以下约束对**每个任务**都生效：

- **内核改动限定三处**：`guid` 类型（Task 1）、`l2` 传输（Task 2）、per-op
  transports（Task 3）。**其余一律不碰** `icsgen/codec/**`、`icsgen/mutate/**`、
  `icsgen/protocols/variants.py`。若实施中发现还需要别的内核能力，**要记进报告**
  而不是顺手改。
- **Modbus / ENIP / S7 产出逐字节不变**：既有测试全绿 + `tests/test_golden_bytes.py`
  的黄金快照必须通过。**注意 Task 2 会改 `generator.py` 的 transport 名推导** ——
  既有协议里没有用 `udp` 传输的，所以产出不变，但**必须实测确认**。
- **PROFINET 全链路大端**：DCP / RPC / RT 的多字节字段都是网络序。
  测试必须**逐字节断言**，不能只断言「解出来相等」。
- **交叉校验靠 tshark**：产出的帧必须能被 **tshark 4.4.14 的 PROFINET 解析器**
  逐字段解对，且**零 expert 告警**。⚠️ 交叉校验走完整网络栈：
  RT/DCP/PTCP 是**二层**（EtherType 0x8892），RPC 是 **UDP 34964**。
- **Scapy 只当 oracle 与 dissector，不作解析器**：本仓的解析走自研模块。
  ⚠️ **勘误（2026-11-13 实施中实测）**：Scapy 的 DCP **构造器**与 RPC 块有
  若干与 tshark / 规范不一致之处 → **本仓一律以 tshark 与规范为准**
  （裁定 P4-18，规格 §2）；Scapy 在 RT / RPC 层用于**逐字节对拍**
  （RT 层**去掉 IOxS 字节后**），在 DCP 层**只当 dissector**。
- **服务端参照系是自研的 IO Device 侧**：没有现成 Python PROFINET 实现可复用。
- **不许编造缺省值**：catalog 里每个参数的 `default` 都必须能说出「它代表什么」。
  P2 的尾巴 T9-3 与 P3 的同一条口径**不许重演**。
- **纯 Python 依赖**：不引入 npm / 前端构建链。
- **测试从仓库根目录运行**：`.venv/bin/python -m pytest -q -W error`。
- **验收标准可量化、可自动判定**：每条结论由一条断言守住。
- **不修改 git config**：提交身份固定为 `ErnestZhao <zhaoshuai0402@163.com>`。
- **不顺手重构**：发现别处的问题就记下来，在报告里写明，不要顺手改。
- **attribution 禁用**：commit message **不带** `Co-Authored-By` 行。

### 本计划对规格的追加裁定

规格 §2 已给 P4-1…P4-13 十三条裁定，实现时按此执行，不再讨论。**本计划追加三条**
（P4-14…P4-16）+ **实施中追加的一条**（P4-18，见规格 §2）：

| # | 争议点 | 裁定 | 理由 |
|---|---|---|---|
| **P4-14** | RPC 层的 IOConnect 顶层字段（IOObjectID / SequenceNumber）在 Scapy 与 tshark 里**都不可见** | **按规范（IEC 61158-6-10）实现，并在 docstring 里登记为「单重校验」** | 工具里没有参照系，硬造一个「看起来对」的字节比留白更糟 —— 留白能让缺口显形 |
| **P4-15** | DCP 层的字节 oracle | **tshark**（字段级断言），Scapy **只当 dissector**（能解我们的帧即可） | Scapy 的 DCP 构造器有实测缺陷（规格 §1.3）：`DCPDeviceIDBlock` 的 `LenField` 没有 `length_of` → 序列化成 0；`DCPNameOfStationBlock` 的长度没补偶数 → PadField 落在计数之外 |
| **P4-16** | `guid` 的解码形态 | **返回 `bytes` 对象**（16 字节），不是 UUID 字符串 | 线上就是 16 字节；转字符串是解释层的活，不该在 codec 里做 |
| **P4-17** | 服务端的二层部分怎么收帧 | **RPC/CM 用普通 UDP socket（跨平台可测）；DCP 与 RT 的二层收发用 AF_PACKET**（Linux 特有，需 `CAP_NET_RAW`），**无权限时明确报错**并让相关测试 skip | PROFINET 的 DCP/RT 直接跑在以太网上，没有 IP 端口可绑 —— 这是二层协议的固有约束，不是实现取巧 |
| **P4-18** ⚠️**实施中追加（2026-11-13）** | Scapy 的 DCP 构造器与 RPC 块与 tshark / 规范不一致时以谁为准 | **一律以 tshark 与规范为准**；Scapy 在 **RT / RPC 层用于逐字节对拍**（RT 层**去掉 IOxS 字节后**才逐字节一致，IOxS 字节不与 Scapy 对拍），在 **DCP 层只当 dissector** | 实施中实测：Scapy 的 DCP 构造器有缺陷、RPC 块有四处与 tshark 不一致、IOxS 的位序与 IEC 表相反 —— **Scapy 不是规范** |

### 实施前事实核查（P4 的开工清单）

P3 的计划在实施前查出了 **7 处计划缺陷**。P4 开工前**必须**先核实这 6 条 ——
**每条都要给出实测结论**，查不出来的**不许靠猜**：

| # | 要核实的 | 怎么核 | 若结论为「否」怎么办 |
|---|---|---|---|
| **F1** | Scapy 的 `PNIORealTimeCyclicPDU` 的**线上字段顺序**是否与协议一致 ⚠️ **旧前提已作废**（原写「协议是 CycleCounter 在前，Scapy 声明的是 data 在前」—— **实测证明这句是错的**，见下方「勘误（2026-11-13 实施中实测）」F1）| 用 Scapy 构一帧 RT，写 pcap，`tshark -V` 看解出的 cycleCounter 与 dataStatus 在哪几个字节 | **实测结论：Scapy 的字段声明顺序 = 线上顺序**（线上是「循环数据在前、RT 头在帧尾」）→ **Scapy 在 RT 层可以当字节 oracle**（IOxS 那 1 字节除外）|
| **F2** | RT_CLASS_3 帧里 **IOxS 字节是否存在、在哪个位置** | `tshark -V` 解一帧 9 字节的 RTC3，逐字节对 | **实测结论：IOxS 存在**，位于**循环数据区最前面（1 字节）**，**不属于** RTCPDU 头字段；tshark 的 `pn_rt` **没有** IOxS 字段 |
| **F3** | DCP Block 的 `block_length` 是否**含 2 字节 BlockInfo** | 用规格 §1.3 给的手构黄金字节验 tshark 输出 | 若不含 → `DCPDataLength` 的算术要改（规格 §1.3 记的是**含**）|
| **F4** | `scapy.layers.dcerpc.DceRpc4` 的 **connectionless 头布局**与 ptype/flags 取值 | 读 Scapy 源码 + 用 tshark 验一帧 `PNIOServiceReqPDU` | **实测结论：Scapy 的头布局与 tshark 逐项对得上 —— 但只在 DREP 取大端时成立**；另有 `pfc_flags` / `fragment_length` / 块版本 / 响应 NDR 首字段四处约束，见 Task 6 的「勘误（2026-11-13 实施中实测）」|
| **F5** | `icsgen/protocols/registry.py` 的 `_TRANSPORT_KINDS` 与 `icsgen/generator.py` 的 transport 名推导 | 读两个文件 | 照现状改（Task 2 已给出确切行号）|
| **F6** | `icsgen/spec/catalog.py` 的 `coverage_count()` 与 `OperationEntry` | 读文件 | 照现状改（Task 3 已给出确切行号）|

### 勘误（2026-11-13 实施中实测）—— F1 / F2 的结论推翻了原前提

> 本节是 **实施期实测**的订正记录。**原前提写错了**（不是「实测结果与预期不同」，
> 而是「前提本身与线上字节相反」）。**下面标「旧值」的表述一律作废**，
> 以本节的实测结论为准。事实依据：Scapy **2.8.0**（`.venv/lib/python3.11/
> site-packages/scapy/contrib/pnio.py`）+ tshark **4.4.14**（`/usr/bin/tshark`）。

**F1 —— 前提相反：线上顺序是「循环数据在前、RT 头在帧尾」**

- **旧值（作废）**：计划写「协议是 CycleCounter 在前，Scapy 声明的是 data 在前」，
  并预设「若 Scapy 的顺序与协议不符 → Scapy 不能当字节 oracle」。
- **实测结论**：**Scapy 的字段声明顺序 = 线上顺序**。线上字节布局是

      frameID(2, 大端) | IOxS(1) | 循环数据(N) | CycleCounter(2, 大端) |
      DataStatus(1) | TransferStatus(1)

  即**循环数据排在前面，RT 头（CycleCounter / DataStatus / TransferStatus）
  排在帧尾**。⚠️ 「CycleCounter 在前」是**错**的。
- **依据**：
  - Scapy `pnio.py:156-165` 的 `PNIORealTimeCyclicDefaultRawData` ——
    `StrField("data", '', remain=4)`，注释明写「4 is the sum of the size of the
    CycleCounter + DataStatus + TransferStatus **trailing** from
    PNIORealTimeCyclicPDU」（`pnio.py:159-161`）—— **trailing** 即「在尾部」；
  - tshark **双向**实测：Scapy 自建 `PNIORealTimeCyclicPDU(data=[...],
    cycleCounter=0x1234, dataStatus=0x35, transferStatus=0)` → 字节
    `de ad be ef 12 34 35 00`，tshark 解出 `pn_rt.cycle_counter` = 0x1234、
    `pn_rt.ds` = 0x35、`pn_rt.transfer_status` = 0x00；反向手构（把
    `12 34 35 00` 放到数据区**前面**）→ tshark 解出 cycle_counter = 0xDEAD、
    ds = 0xBE、transfer_status = 0xEF —— 证明 tshark 的 RT 头取的是**帧尾 4 字节**；
  - RT_CLASS_1（0x8000）与 RT_CLASS_3（0x0100）两种 frameID 实测一致。
- **裁定**：**Scapy 在 RT 层可以当字节 oracle** —— 本仓 RT 层的黄金字节就是
  与它逐字节对拍出来的。⚠️ **唯一例外是 IOxS 那 1 字节**（见 F2）。

**F2 —— IOxS 存在，在循环数据区的最前面**

- **旧值（作废）**：计划的 F2 预设「若不存在 → RTCPDU 少一个字节」，
  并把 IOxS 当成 RTCPDU 头的字段。
- **实测结论**：**IOxS 存在**，是**循环数据区最前面的 1 字节**，
  **不属于 RTCPDU 头字段**（RTCPDU 头 = CycleCounter + DataStatus +
  TransferStatus，共 4 字节，在**帧尾**）。
- **依据**：
  - tshark 的 `pn_rt` **只解出** `frame_id` / `cycle_counter` / `ds` /
    `transfer_status` 四项，外加一段不透明的「PROFINET IO Cyclic Service Data
    Unit」—— **没有任何 IOxS 字段**；
  - Scapy `pnio.py:128-153` 的 `PNIORealTime_IOxS` 也**不是**
    `PNIORealTimeCyclicPDU` 的字段：它是 `data` 这个 `PacketListField` 里
    的一个 1 字节元素 —— 即 **IOxS 属于循环数据区，位于其最前面**；
  - 佐证：`pnio.py:159-161` 的 `remain=4` 说明「数据区之后固定还剩 4 字节」，
    那 4 字节才是 RT 头。
- ⚠️ **IOxS 的位序与 Scapy 相反**：Scapy 的 `BitField` 把**第一个声明的字段放
  最高位** —— 实测 `PNIORealTime_IOxS(dataState=1)` 序列化成 `0x80` 而非
  `0x01`。**本仓按 IEC 61158-6-10 的位表实现**（bit0 = dataState、
  bit1-2 = instance、bit3-6 = reserved、bit7 = extension）→ **IOxS 字节
  不与 Scapy 对拍**。

---

## 任务清单与依赖

| 任务 | 内容 | 依赖 |
|---|---|---|
| Task 1 | codec 补 `guid`（16 字节定长字节串）| 无 |
| Task 2 | 传输层补 `l2`（ether_type / L2 分支 / transport 名推导 / kind 映射）| 无 |
| Task 3 | catalog 支持 per-op transports | 无 |
| Task 4 | **RT 层**字节层（RT 帧 / RTCPDU / IOxS）⚠️ **勘误（2026-11-13 实施中实测）**：原写「/ 分片」—— **分片已划出**，见 Task 4 的裁定 | 1 |
| Task 5 | **DCP 层**字节层（DCP 头 + Block 编解码）| 1 |
| Task 6 | **RPC/CM 层**字节层（DCE/RPC 头 + NDR + 块）| 1 |
| Task 7 | S7 同形的布局与操作目录（30 op / 84 条）| 4, 5, 6 |
| Task 8 | 适配器 + inspect + 注册表登记 | 2, 3, 7 |
| Task 9 | 端到端：变异白名单、数据集、CLI、CI 断言、分层交叉校验 | 8 |
| Task 10 | 自研 IO Device 服务端 + 互通校验 | 8 |

Task 1 / 2 / 3 之间没有依赖，可并行；Task 4 / 5 / 6 只依赖 Task 1，可并行；
Task 7 依赖三层的字节层；Task 8 依赖目录与传输层；Task 9 是 P3 Task 7 的同形；
Task 10 依赖适配器。

---

### Task 1: codec 补 `guid`

**Files:**
- Modify: `icsgen/codec/fields.py`（`FIELD_SIZES` 加一条）
- Modify: `icsgen/codec/encoder.py`、`icsgen/codec/decoder.py`（各加一个分支）
- Test: `tests/test_codec_extended.py`（追加用例）

**Interfaces:**
- Consumes: 无
- Produces: `Field("ar_uuid", "guid")` 可用 —— 16 字节定长字节串，编码原样写出、
  解码返回 `bytes` 对象（裁定 P4-16）

**背景事实（已实测，规格 §1.6）**：`Field("x", "bytes", count=16)` **编码**给
16 字节，**解码**只给 1 字节 —— 定长 `bytes` 字段的编解码不对称。所以 ARUUID
**不能**用 `bytes` 表达，必须新增 `guid`。

#### Step 1: 写失败测试

⚠️ 本仓 codec 的实际 API 是 `fields` **元组** + `encode(fields, values)`，
**没有** `Layout(name=..., fields=[...])` 形态；`Field` 的第 3 个位置参数是
`count_of`（不是位宽）。下面代码片段给出的是**意图**，实际写法以
`tests/test_codec_extended.py` 的既有形状为准。

```python
def test_guid_round_trips_as_sixteen_bytes():
    """guid 是 16 字节定长字节串 —— PROFINET 的 ARUUID 就是它。"""
    fields = (Field("ar_uuid", "guid"),)
    raw = bytes(range(16))
    assert encode(fields, {"ar_uuid": raw}) == raw
    assert decode(fields, raw)["ar_uuid"] == raw


def test_guid_rejects_a_value_that_is_not_sixteen_bytes():
    """长度不对必须报错 —— 静默补零会造出说不清来源的字节。"""
    fields = (Field("ar_uuid", "guid"),)
    with pytest.raises(CodecError):
        encode(fields, {"ar_uuid": b"\x00" * 15})
```

#### Step 2: 实现

`icsgen/codec/fields.py`：

```python
FIELD_SIZES: dict[str, int] = {
    "uint8": 1,
    "int8": 1,
    "uint16": 2,
    "int16": 2,
    "uint24": 3,
    "uint32": 4,
    "int32": 4,
    "bytes": 1,
    "guid": 16,      # ← 新增：16 字节定长字节串（UUID / ARUUID）
}
```

`icsgen/codec/encoder.py` 的 `_pack_value` —— 放在 `uint24` 分支之后：

```python
    if ftype == "guid":
        # 16 字节定长字节串（UUID / ARUUID）—— 不是整数，原样写出。
        # 长度必须正好 16：短了要报错，不能补零 —— 补出来的字节说不清来源。
        try:
            raw = bytes(value)
        except (TypeError, ValueError) as exc:
            raise CodecError(f"值 {value!r} 无法编码为 {ftype}") from exc
        if len(raw) != size:
            raise CodecError(f"{ftype} 必须是 {size} 字节，收到 {len(raw)} 字节")
        return raw
```

`icsgen/codec/decoder.py` 的 `_unpack_value` —— 放在 `if ftype == "bytes":` 旁边：

```python
    if ftype == "guid":
        return chunk
```

`icsgen/codec/decoder.py` 的 `_unpack_array` —— 让 `array[guid]` 也能解出 bytes
元素（**加能力，不改既有行为**）：

```python
    if element == "bytes":
        items = [...]
    elif element == "guid":
        items = [
            data[offset + index * width : offset + (index + 1) * width]
            for index in range(f.count)
        ]
    else:
        items = [...]
```

#### Step 3: 验证

- `.venv/bin/python -m pytest -q tests/test_codec_extended.py` → 绿；
- 全套 `.venv/bin/python -m pytest -q -W error` → **既有测试必须全绿**（加能力不改行为）。

#### Step 4: 提交

```
git add icsgen/codec/fields.py icsgen/codec/encoder.py icsgen/codec/decoder.py tests/test_codec_extended.py
git commit -m "feat: codec 补 guid —— PROFINET ARUUID 的 16 字节定长字节串"
```

---

### Task 2: 传输层补 `l2`

**Files:**
- Modify: `icsgen/transport/spec.py`（`TRANSPORT_KINDS` 加 `"l2"`；`TransportSpec` 加 `ether_type`）
- Modify: `icsgen/transport/link.py`（`encapsulate` 加 L2 分支）
- Modify: `icsgen/generator.py`（transport 名由 `spec.kind` 推导）
- Modify: `icsgen/protocols/registry.py`（`_TRANSPORT_KINDS` 加 `"l2"` 与 `"udp"`）
- Test: `tests/test_transport_link.py`（追加用例）

**Interfaces:**
- Consumes: 无
- Produces: `TransportSpec(kind="l2", ether_type=0x8892)` 可用；`encapsulate`
  对 `l2` 产出 **Ethernet II 头 + 载荷**（**不带 IP 头**）

**背景事实（已实测）**：PROFINET 的 RT/DCP/PTCP 是二层帧（EtherType 0x8892），
RPC 是 UDP 34964。本仓的 `TransportSpec` **已有** `mac_src`/`mac_dst`；
`icsgen/emit/dataset.py:220,236` 的非 serial 分支已走 `LINKTYPE_ETHERNET`，
所以 pcap 产出链路**不需要改**。

#### Step 1: 写失败测试

```python
def test_an_l2_frame_gets_an_ethernet_header_and_no_ip_header():
    """PROFINET 的 RT/DCP 是二层帧 —— 只有 Ethernet II 头，不能有 IP。"""
    spec = TransportSpec(kind="l2", ether_type=0x8892,
                          mac_src="00:0e:8c:01:02:03", mac_dst="00:0e:8c:04:05:06")
    frame = encapsulate(b"\x01\x00\x03\x00", spec)
    assert frame[:6] == bytes.fromhex("000e8c040506")
    assert frame[6:12] == bytes.fromhex("000e8c010203")
    assert frame[12:14] == bytes.fromhex("8892")
    assert frame[14:] == b"\x01\x00\x03\x00"
```

#### Step 2: 实现

`icsgen/transport/spec.py`：

```python
#: 传输种类：tcp / udp / serial / l2
TRANSPORT_KINDS = ("tcp", "udp", "serial", "l2")

#: 二层帧的缺省 EtherType —— PROFINET IO 的 RT/DCP/PTCP 都是 0x8892。
DEFAULT_ETHER_TYPE = 0x8892
```

`TransportSpec` 加一个字段（**放在 `vlan_id` 之后、`session` 之前**，
避免位置参数错位）：

```python
    ether_type: int = DEFAULT_ETHER_TYPE
```

`icsgen/transport/link.py` 的 `encapsulate` —— 在 `if transport.kind == "tcp":`
**之前**插入：

```python
    if transport.kind == "l2":
        # 二层帧：只有 Ethernet II 头 —— PROFINET 的 RT/DCP/PTCP 直接跑在
        # 以太网上，不带 IP/TCP/UDP 封装。
        ether = Ether(src=transport.mac_src, dst=transport.mac_dst, type=transport.ether_type)
        if transport.vlan_id is not None:
            ether = Ether(src=transport.mac_src, dst=transport.mac_dst, type=0x8100)
            # 内层 EtherType 必须显式带上（type=transport.ether_type）：
            # 载荷是裸字节时 scapy 不会 bind Dot1Q.type，会静默填成 0x0000，
            # 那样 PROFINET 层（0x8892）就彻底失去可解码性（tshark 报
            # Malformed Packet: LLC）。
            ether = ether / Dot1Q(vlan=transport.vlan_id, type=transport.ether_type)
        return bytes(ether / payload)
```

`icsgen/transport/spec.py` 加 kind → 数据集传输名的映射（**artifact 里记录的
transport 名与 catalog 的传输名是两套**，别混）：

```python
#: kind → 数据集里记录的传输名。serial 在数据集里叫 rtu（沿用 P1 的口径）。
KIND_NAMES = {"tcp": "tcp", "udp": "udp", "serial": "rtu", "l2": "l2"}
```

`icsgen/generator.py:52` 与 `:60` —— 两处都是
`transport="rtu" if spec.kind == "serial" else "tcp"`，改成：

```python
transport=KIND_NAMES[spec.kind],
```

（**注意**：这会顺带修掉「UDP 被标成 tcp」的既有 bug。既有协议里**没有**用
`udp` 传输的，所以 Modbus/ENIP/S7 的产出不变 —— 但**必须实测确认**，
见 Step 3。）

`icsgen/protocols/registry.py:18-19`：

```python
_TRANSPORT_KINDS = {"tcp": "tcp", "udp": "udp", "rtu": "serial", "l2": "l2"}
```

`icsgen/cli.py:250` 的 `--transport` 帮助文本（现在写的是「tcp 或 serial」）
补上 `"l2"` 与 `"udp"`。

#### Step 3: 验证

- `.venv/bin/python -m pytest -q tests/test_transport_link.py` → 绿；
- 全套 `.venv/bin/python -m pytest -q -W error` → **既有测试必须全绿**；
- **额外确认**：Modbus/ENIP/S7 的数据集 manifest 里 `transport` 字段仍是
  `tcp`/`rtu`（**不许变成别的**）—— 跑一遍既有的数据集测试即可。

#### Step 4: 提交

```
git add icsgen/transport/spec.py icsgen/transport/link.py icsgen/generator.py icsgen/protocols/registry.py tests/test_transport_link.py
git commit -m "feat: 传输层补 l2 —— PROFINET 的二层帧与 EtherType"
```

---

### Task 3: catalog 支持 per-op transports

**Files:**
- Modify: `icsgen/spec/catalog.py`（`OperationEntry` 加 `transports`；`coverage_count()` 改按 op 累加）
- Test: `tests/test_catalog.py`（追加用例）

**Interfaces:**
- Consumes: 无
- Produces: `OperationEntry.transports: list[str] | None = None`；
  `coverage_count()` 改为 **Σ(op 的变体数 × 该 op 的传输数)**

**背景（已实测）**：现状 `coverage_count()` 是 `Σ(变体数) × len(self.transports)`。
PROFINET 的每个操作**只存在于一种传输上**（RT/DCP/PTCP 在 l2，RPC 在 udp），
若目录写 `transports: [l2, udp]`，84 会被算成 168 —— **门槛指标失真**。

#### Step 1: 写失败测试

```python
def test_coverage_count_uses_each_operation_s_own_transports():
    """操作声明了自己的传输时，按它算 —— 否则 84 会被乘成 168。"""
    catalog = Catalog(
        protocol="pnio",
        transports=("l2", "udp"),
        operations={
            "a": OperationEntry(name="a", layout="x", variants=["normal"], transports=["l2"]),
            "b": OperationEntry(name="b", layout="x", variants=["normal"]),
        },
    )
    # a 声明 l2（1 条）；b 没声明，按目录的两个传输算（2 条）
    assert catalog.coverage_count() == 3
```

#### Step 2: 实现

`icsgen/spec/catalog.py` 的 `OperationEntry` 加一个字段：

```python
    #: 该操作所在的传输。没声明时按目录的全局传输算。
    #: PROFINET 的每个操作只存在于一种传输上（RT/DCP/PTCP 在 l2、RPC 在 udp），
    #: 不声明就会按全局传输数乘一遍，覆盖条目数失真。
    transports: list[str] | None = None
```

`Catalog.coverage_count()`：

```python
    def coverage_count(self) -> int:
        """覆盖条目数 = Σ(每个操作类型的变体数 × 该操作的传输数)。

        这是 §15 丰富度指标的度量口径：一条覆盖条目对应一个
        (操作类型, 变体, 传输) 组合，即一条可生成的流量样本。
        操作没声明自己的传输时，按目录的全局传输算。
        """
        total = 0
        for entry in self.operations.values():
            transports = entry.transports if entry.transports is not None else self.transports
            total += len(entry.variants) * len(transports)
        return total
```

⚠️ **既有行为不变**：Modbus / ENIP / S7 的操作都没声明 `transports` →
走 `self.transports` → 与现状逐字节相同的数。

#### Step 3: 验证

- `.venv/bin/python -m pytest -q tests/test_catalog.py` → 绿；
- 全套 `.venv/bin/python -m pytest -q -W error` → **既有测试必须全绿**；
- `.venv/bin/icsgen catalog --protocol modbus --count` / `--protocol enip --count`
  / `--protocol s7 --count` → **三个数与改动前完全相同**（改动前分别是
  Modbus 与 ENIP 的既有值、S7 的 68）。

#### Step 4: 提交

```
git add icsgen/spec/catalog.py tests/test_catalog.py
git commit -m "feat: catalog 支持 per-op transports —— 覆盖条目数不再按全局传输乘"
```

---

### Task 4: RT 层字节层（RT 帧 / RTCPDU / IOxS）

⚠️ **勘误（2026-11-13 实施中实测）**：原标题是「RT 层字节层（RT 帧 / RTCPDU /
IOxS / 分片）」。**「分片」已划出本任务** —— 分片帧（`rt_fragmentation` /
`rt3_frag_follow`）的布局由 **Task 7 的 catalog 自建**，Task 4 **只提供**
`FRAGMENTATION_FRAME_ID` 常量与 `frame_id_class` 的 `FRAGMENTATION` 分类，
**不给分片帧的构造器**。

**裁定理由**：PROFINET 的分片帧（`rt_fragmentation` / `rt3_frag_follow`）的
载荷布局是 **`pn_rt.frag` / `pn_rt.frag_status.fragment_number` /
`pn_rt.frag_status.more_follows`** 那一族（tshark 有这些字段，Scapy 没有），
且**没有可对拍的第二个实现** —— 只能由 tshark 单重校验。既然没有可对拍的
字节级参照系，把分片帧的构造器放进 Task 4 只会让 Task 4 承担一条
「单重校验」的负担而无收益；而 Task 7 的 catalog 本来就要为每个 op 声明
布局与缺省值。**故裁定：分片帧的布局自建于 Task 7，Task 4 只保留
`FRAGMENTATION_FRAME_ID` 与 `frame_id_class` 的分类能力。**

**Files:**
- Create: `icsgen/protocols/pnio/__init__.py`
- Create: `icsgen/protocols/pnio/rt.py`
- Test: `tests/test_pnio_rt.py`

**Interfaces:**
- Consumes: Task 1 的 `guid`（本层实际不用，但同包）
- Produces:
  - `build_rt_frame(*, frame_id: int, data: bytes, cycle_counter: int = 0,
    data_status: int = 0x35, transfer_status: int = 0, ioxs: int = 0) -> bytes`
  - `parse_rt_frame(data: bytes) -> dict`
  - `build_ioxs(*, data_state: int = 1, instance: int = 0, reserved: int = 0,
    extension: bool = False) -> int`
  - 常量：`ETHER_TYPE_PROFINET = 0x8892`、
    `RT_CLASS_1 = 0x8000`、`RT_CLASS_3 = 0x0100`、
    `RT_CLASS_UDP = 0xC000`、`FRAGMENTATION_FRAME_ID = 0xFF80`、
    `DCP_GET_SET = 0xFEFD`、`DCP_IDENTIFY_REQUEST = 0xFEFE`、
    `DCP_IDENTIFY_RESPONSE = 0xFEFF`、`DCP_HELLO_REQUEST = 0xFEFC`、
    `ALARM_HIGH = 0xFC01`、`ALARM_LOW = 0xFE01`、
    `PTCP_ANNOUNCE = 0xFF00`、`PTCP_SYNC = 0x0080`
  - `frame_id_class(frame_id: int) -> str` —— **8 类**：
    `RT_CLASS_1` / `RT_CLASS_3` / `RT_CLASS_UDP` / `FRAGMENTATION` /
    `DCP` / `ALARM` / `PTCP` / `OTHER`

> ⚠️ **勘误（2026-11-13 实施中实测）—— 本清单删掉了两项**：
>
> ① **删掉 `build_rtc3(*, slot: int = 1, subslot: int = 1, length: int = 0, ...)`**
>    —— **PROFINET 的 RT_CLASS_3 帧里没有 slot / subslot / length 字段**，
>    那个签名的语义不成立。RT 帧里能放循环数据的只有 `frame_id` / `data` /
>    `cycle_counter` / `data_status` / `transfer_status` / `ioxs`，其中
>    `build_rt_frame(frame_id=0x0100, …)` 已覆盖 RTC3 的需要。
>    （slot / subslot 属于 AR / IOCR 的**建立期**，在 RPC/CM 层的 IOCR 块里 ——
>    见 Task 7 的 catalog 缺省要求。）
>
> ② **删掉 `RT_CLASS_2 = 0x8000`** —— 它是**编出来的别名**：Scapy 的
>    `i2s_frameid`（`pnio.py:40-58`）里**没有** RT_CLASS_2，**0x4000–0x7FFF
>    无归属**（tshark 把 0x1000–0x7FFF 标成 reserved）。`RT_CLASS_2` 的真身是
>    `pnio_rpc.py:264` 的 **IOCR 属性码 2**（`IOCR_BLOCK_REQ_IOCR_PROPERTIES`
>    的 `0x2: "RT_CLASS_2"`）—— 那是 **RPC 侧**的东西，不是 FrameID。

**事实依据（规格 §1.3）**：Scapy `pnio.py:22-37` 的 `PNIO_FRAME_IDS`、
`:40-58` 的 `i2s_frameid`（0x0100–0x0FFF → RT_CLASS_3；0x8000–0xBFFF →
RT_CLASS_1；0xC000–0xFBFF → RT_CLASS_UDP；0xFF80–0xFF8F → 分片）、
`:128-153` 的 `PNIORealTime_IOxS`（1 字节：bit0 dataState、bit1-2 instance、
bit3-6 reserved、bit7 extension）、`:168-278` 的 `PNIORealTimeCyclicPDU`。
（Scapy 源码里写的是 `0x8000 <= x < 0xC000` / `0xC000 <= x < 0xFC00` /
`0xFF80 <= x < 0xFF90` —— 与上面的闭区间写法等价。）

⚠️ **F1 与 F2 必须先核实**（见上面的核查清单）：Scapy 声明的字段顺序
（data 在前）与**协议顺序**（⚠️ **旧前提作废**：原写「CycleCounter 在前」——
**实测证明这句是错的**，见下方勘误）是否一致、IOxS 字节是否存在。
**核实办法**：用 Scapy 构一帧 → 写 pcap → `tshark -V` 看它解出的
cycleCounter / dataStatus / transferStatus 分别落在哪几个字节；
再手构一帧按实测结论排布 → tshark 解出的值必须与 Scapy 的一致。

> ⚠️ **勘误（2026-11-13 实施中实测）**：上面那段「核实办法」的**前提写错了**
> （把「CycleCounter 在前」当成了协议顺序）。**实测结论见「实施前事实核查」下的
> 「勘误（2026-11-13 实施中实测）」F1 / F2 两节** —— 线上是**循环数据在前、
> RT 头在帧尾**，IOxS 在循环数据区的最前面。**实现按实测结论写**。

#### Step 1: 写失败测试

```python
def test_an_rt3_frame_starts_with_the_frame_id_and_is_big_endian():
    """RT 帧：frameID(2) 大端 + RTCPDU。"""
    frame = rt.build_rt_frame(frame_id=0x0100, data=b"\x11\x22\x33\x44")
    assert frame[:2] == bytes.fromhex("0100")
    assert len(frame) == 2 + 9
```

（9 = cycleCounter(2) + dataStatus(1) + transferStatus(1) + IOxS(1) + data(4)
—— **这个 9 是对的**，按 F1/F2 的核实结论确认。）

> ⚠️ **勘误（2026-11-13 实施中实测）**：「9」这个数**保留**（对），
> 但要补一句**布局事实**：**RT 头在帧尾**。所以帧的字节顺序是
> `frameID(2) | IOxS(1) | data(4) | RT头(4)`，
> **样例断言里 RT 头取的是 `frame[-4:]`**（不是 `frame[3:7]`）：

```python
def test_the_rt_header_sits_at_the_tail_of_the_frame():
    """RT 头在帧尾 —— 循环数据在前（实测钉死，最容易写错的地方）。"""
    frame = rt.build_rt_frame(
        frame_id=0x0100, data=b"\x11\x22\x33\x44",
        cycle_counter=0x1234, data_status=0x35, transfer_status=0x00,
    )
    assert frame[-4:] == bytes.fromhex("12343500")
    assert frame[2] == 0x00          # IOxS：循环数据区的第 1 字节
    assert frame[3:7] == b"\x11\x22\x33\x44"
```

```python
def test_the_frame_id_class_follows_the_profinet_ranges():
    assert rt.frame_id_class(0x0100) == "RT_CLASS_3"
    assert rt.frame_id_class(0x8000) == "RT_CLASS_1"
    assert rt.frame_id_class(0xC000) == "RT_CLASS_UDP"
    assert rt.frame_id_class(0xFF80) == "FRAGMENTATION"
```

> ⚠️ **勘误（2026-11-13 实施中实测）** —— `frame_id_class` 的返回值说明改为
> **8 类**，并写明 **0x1000–0x7FFF → `OTHER`**（reserved；Scapy 的
> `i2s_frameid` 与 tshark 一致 —— 都没有归属）：

```python
def test_the_reserved_frame_id_range_falls_into_other():
    """0x1000–0x7FFF 无归属 —— Scapy 的 i2s_frameid 与 tshark 都标 reserved。"""
    assert rt.frame_id_class(0x1000) == "OTHER"
    assert rt.frame_id_class(0x7FFF) == "OTHER"
```

`frame_id_class` 的**完整 8 类**：

| 返回值 | 区间 / 取值 |
|---|---|
| `ALARM` | 散点 0xFC01 / 0xFE01 |
| `DCP` | 散点 0xFEFD / 0xFEFE / 0xFEFF / 0xFEFC |
| `PTCP` | 散点 0x0020 / 0x0080 / 0xFF00 / 0xFF20 / 0xFF40 / 0xFF41 / 0xFF42 / 0xFF43 |
| `RT_CLASS_3` | 0x0100–0x0FFF |
| `RT_CLASS_1` | 0x8000–0xBFFF |
| `RT_CLASS_UDP` | 0xC000–0xFBFF |
| `FRAGMENTATION` | 0xFF80–0xFF8F |
| **`OTHER`** | **其余全部** —— 含 **0x1000–0x7FFF**（reserved，无归属）|

⚠️ DCP / 报警 / PTCP 的 FrameID 是**散点**，且落在 RT_CLASS_UDP 那段区间里 ——
必须**先**按散点认。

#### Step 2: 实现

模块 docstring 写明事实依据与出处（规格 §1.3 的行号 + 本机 tshark 4.4.14 的
实测结论），特别是：**Scapy 的 `PNIO_FRAME_IDS` 里只有字符串、没有数值型的
`RT_CLASS_*` 常量** —— 本模块自己定义（裁定 P4-7）。

**交叉校验要求**：本层的黄金字节必须**同时**满足两条 ——

> ⚠️ **勘误（2026-11-13 实施中实测）** —— 两条都要改：
>
> ① **「与 Scapy 的 `PNIORealTimeCyclicPDU` 逐字节一致」要改成**
>    **「RTCPDU 去掉 IOxS 字节后与 Scapy 逐字节一致」** —— 因为线上多出的
>    那 1 字节 IOxS 在循环数据区的**最前面**、而 Scapy 把它算作 `data` 里的
>    一个元素（见 F2）。去掉它之后，两边才是同一段字节。
> ② **补一条**：「**IOxS 字节不与 Scapy 对拍**」—— Scapy 的 `BitField` 把
>    **第一个声明的字段放最高位**（实测 `PNIORealTime_IOxS(dataState=1)`
>    序列化成 `0x80` 而非 `0x01`），与它自己注释引的 IEC 表相反。
>    **本仓按 IEC 位表实现**（bit0=dataState、bit1-2=instance、
>    bit3-6=reserved、bit7=extension）→ IOxS 的黄金字节**只由本仓的
>    `build_ioxs` 与 tshark 的字节级观察定，不与 Scapy 对拍**。
> ③ tshark 解出的 cycleCounter / dataStatus / transferStatus 值正确
>    —— 这条**保留**（IOxS 本来就不在 tshark 的 `pn_rt` 字段表里，
>    所以 tshark 侧只能断言那三项 + 「帧长对得上」）。

#### Step 3: 验证

- `.venv/bin/python -m pytest -q tests/test_pnio_rt.py` → 绿；
- 全套 `.venv/bin/python -m pytest -q -W error` → 全绿；
- **交叉校验脚本**（放 /tmp，不要留在仓库里）：本模块造的帧 →
  pcap（Ether/0x8892）→ `tshark -r` → 逐字段断言 + `_ws.expert` 为空。

#### Step 4: 提交

```
git add icsgen/protocols/pnio/__init__.py icsgen/protocols/pnio/rt.py tests/test_pnio_rt.py
git commit -m "feat: PROFINET 的 RT 层字节层 —— RT 帧与循环数据"
```

---

### Task 5: DCP 层字节层

**Files:**
- Create: `icsgen/protocols/pnio/dcp.py`
- Test: `tests/test_pnio_dcp.py`

**Interfaces:**
- Produces:
  - `build_dcp_header(*, service_id: int, service_type: int, xid: int = 0, data_length: int = 0) -> bytes`（**10 字节**）
  - `parse_dcp_header(data: bytes) -> dict`
  - `build_block(*, option: int, sub_option: int, block_info: int = 0, value: bytes) -> bytes`
  - `parse_block(data: bytes) -> dict`
  - `build_dcp_message(*, service_id: int, service_type: int, xid: int, blocks: bytes = b"") -> bytes`
  - 常量：`DCP_SERVICE_GET = 0x03`、`DCP_SERVICE_SET = 0x04`、
    `DCP_SERVICE_IDENTIFY = 0x05`、`DCP_SERVICE_HELLO = 0x06`、
    `DCP_REQUEST = 0x00`、`DCP_RESPONSE = 0x01`、
    `DCP_BLOCK_DEVICE_NAME_OF_STATION = (0x02, 0x02)`、
    `DCP_BLOCK_DEVICE_ID = (0x02, 0x03)`、
    `DCP_BLOCK_IP_PARAM = (0x01, 0x02)`、
    `DCP_BLOCK_DEVICE_ROLE = (0x02, 0x04)`、
    `DCP_BLOCK_DEVICE_INSTANCE = (0x02, 0x07)`

> ⚠️ **勘误（2026-11-13 实施中实测）** —— `DCP_BLOCK_DEVICE_ROLE` 的值订正：
>
> - **旧值（作废）**：`(0x02, 0x07)`。
> - **新值**：**`(0x02, 0x04)`**。
> - **实测依据**：tshark 4.4.14 实测 —— `option=0x02/sub=0x04` →
>   `Suboption: Device Role (4)`；`option=0x02/sub=0x07` →
>   `Suboption: Device Instance (7)`。Scapy 的 `DCP_SUBOPTIONS`
>   （`pnio_dcp.py:84-103`）**同**：`0x02` 组下 `0x04: "Device Role"`、
>   `0x07: "Device Instance"`。
> - **因此补上**：`DCP_BLOCK_DEVICE_INSTANCE = (0x02, 0x07)`（原先没有这个
>   常量）。

**事实依据（规格 §1.3）**：
- DCP 头 **10 字节**：`service_id(1) | service_type(1) | xid(4) | reserved(2) | dcp_data_length(2)`
  （Scapy `pnio_dcp.py:574-582`；实测 11 字节头 → tshark 报 `DCPDataLength 0`）。
- Block：`option(1) | sub_option(1) | dcp_block_length(2) | block_info(2) | value(变长)`
  （Scapy `:177-191`），**`block_length` 含 2 字节 BlockInfo 与 Value**。
- **`DCPDataLength = Σ(4 + BlockLength)`**。
- 服务 ID：**Get=0x03、Set=0x04、Identify=0x05**（Scapy `:44-46`）。

**黄金字节（规格 §1.3 已实测，tshark 零告警）**：

```
feff | 05 01 00000001 0000 0018 | 0202 000a 0000 "device1\0" | 0203 0006 0000 002a 0313
```

拆开看：`feff` 是 RT frameID（DCP Identify Response），
`05 01 00000001 0000 0018` 是 DCP 头（Identify / Response / xid=1 / reserved /
数据长 24），`0202 000a 0000 "device1\0"` 是 NameOfStation 块
（option=0x02 sub=0x02，长度 10 = 2 字节 BlockInfo + 8 字节名字），
`0203 0006 0000 002a 0313` 是 DeviceID 块（长度 6 = 2 + 4）。

#### Step 1: 写失败测试

```python
def test_the_dcp_identify_response_matches_the_verified_golden_bytes():
    """黄金字节是 tshark 实测零告警的那一帧 —— 逐字节钉死。"""
    message = dcp.build_dcp_message(
        service_id=dcp.DCP_SERVICE_IDENTIFY,
        service_type=dcp.DCP_RESPONSE,
        xid=1,
        blocks=(
            dcp.build_block(option=0x02, sub_option=0x02, value=b"device1\x00")
            + dcp.build_block(option=0x02, sub_option=0x03, value=bytes.fromhex("002a0313"))
        ),
    )
    assert message == bytes.fromhex(
        "05010000000100000018"
        "0202000a00006465766963653100"
        "020300060000002a0313"
    )
```

⚠️ 上面的十六进制是**按规格 §1.3 的黄金字节反推的**，实施时**必须**用
Scapy/tshark 实测确认每个字段（特别是 `dcp_data_length` 是不是 `0018`）
—— **不许直接抄这串常量**。核实办法就写在规格 §1.3。

#### Step 2: 实现

模块 docstring 写明事实依据与出处，**并逐条登记口径差异**：

- Scapy 的 DCP **构造器有缺陷**（裁定 P4-15）→ 本层**不与 Scapy 对拍字节**，
  改与 **tshark 对拍字段**；
- `block_length` **含** 2 字节 BlockInfo；
- DCP 头**没有** 11 字节版本。

#### Step 3: 验证

- `.venv/bin/python -m pytest -q tests/test_pnio_dcp.py` → 绿；
- 全套 `.venv/bin/python -m pytest -q -W error` → 全绿；
- **交叉校验脚本**：本模块造的 DCP 帧 → pcap（Ether/0x8892）→ `tshark -r -V`
  → 断言 `ServiceID` / `ServiceType` / `Xid` / `DCPDataLength` /
  `BlockLength` / `NameOfStation` / `DeviceID` 的值**全部正确**，且
  `_ws.expert` **为空**；
- **反向校验**：用 **Scapy 的 `ProfinetDCP` 解析我们的帧**（当 dissector）——
  确认 Scapy 能认出我们的块结构。

#### Step 4: 提交

```
git add icsgen/protocols/pnio/dcp.py tests/test_pnio_dcp.py
git commit -m "feat: PROFINET 的 DCP 层字节层 —— 头与 Block 编解码"
```

---

### Task 6: RPC/CM 层字节层

**Files:**
- Create: `icsgen/protocols/pnio/rpc.py`
- Test: `tests/test_pnio_rpc.py`

**Interfaces:**
- Produces:
  - `build_dce_rpc_stub(*, opnum: int, ptype: int = 0, object_id: bytes | None = None,
    interface_id: bytes | None = None, body: bytes = b"") -> bytes`
  - `parse_dce_rpc_stub(data: bytes) -> dict`
  - ⚠️ **勘误（2026-11-13 实施中实测）**：下面原写的 `build_block` /
    `parse_block` 是**旧名（作废）** —— RPC 层的块函数**必须带 `rpc_` 前缀**
    （与 DCP 层的 `build_block` / `parse_block` 撞名），实现的实名是
    **`build_rpc_block(*, block_type: int, block_version: int = 0, body: bytes = b"") -> bytes`**
    与 **`parse_rpc_block(data: bytes) -> dict`**；
  - `build_ar_block(*, ...) -> bytes`、`build_iocr_block(*, ...) -> bytes`、
    `build_expected_submodule_block(*, ...) -> bytes`、`build_alarm_cr_block(*, ...) -> bytes`

⚠️ **命名**：DCP 层与 RPC 层各有一个「块」概念，但结构不同（DCP 的是
`option/sub_option/block_length/block_info/value`，RPC 的是
`block_type/block_length/block_version/body`）。RPC 层的函数**必须带 `rpc_`
前缀**（`build_rpc_block` / `parse_rpc_block`），否则与 `dcp.build_block`
混淆。
  - 常量：`RPC_PORT = 34964`、`OPNUM_CONNECT = 0`、`OPNUM_RELEASE = 1`、
    `OPNUM_READ = 2`、`OPNUM_WRITE = 3`、`OPNUM_CONTROL = 4`、
    `OPNUM_READ_IMPLICIT = 5`、`PTYPE_REQUEST = 0`、`PTYPE_RESPONSE = 2`、
    `UUID_IO_DEVICE_INTERFACE`（Scapy `pnio_rpc.py:313-321` 的
    `UUID_IO_DeviceInterface` = `dea00001-6c97-11d1-8271-00a02442df7d`）、
    `UUID_IO_CONTROLLER_INTERFACE`（`dea00002-6c97-11d1-8271-00a02442df7d`）、
    `UUID_PROFINET_IO`（RPC 头 object 槽）= `dea00000-6c97-11d1-8271-00c04e208814`

> ⚠️ **勘误（2026-11-13 实施中实测）** —— `UUID_PROFINET_IO` 的**末段**订正：
>
> - **旧值（作废）**：`dea00000-6c97-11d1-8271-00002442df7d`。
> - **新值**：**`dea00000-6c97-11d1-8271-00c04e208814`**。
> - **依据**：Scapy 的 `PNIOServiceReqPDU.overload_fields`（`pnio_rpc.py:1505`）
>   给的是 `RandUUID("dea00000-6c97-11d1-8271-******")` —— **末段是随机的
>   6 字节**，规范并未规定它；`00002442df7d` 是 `UUID_IO_DeviceInterface` 的
>   末段（`pnio_rpc.py:313-321`），**抄到 object 槽上是错的**。
>   实测以 **`00c04e208814`**（RFC 4122 版本的 PROFINET IO 根 UUID）为 object
>   槽的 UUID，tshark 才把接口认成 `PNIO (Device Interface)`。
> - 本仓常量（`icsgen/protocols/pnio/rpc.py`）：
>   `UUID_PROFINET_IO = bytes.fromhex("dea000006c9711d1827100c04e208814")`、
>   `UUID_IO_DEVICE_INTERFACE = bytes.fromhex("dea000016c9711d1827100a02442df7d")`、
>   `UUID_IO_CONTROLLER_INTERFACE = bytes.fromhex("dea000026c9711d1827100a02442df7d")`。

**事实依据（规格 §1.3 / §1.4）**：
- RPC 走 **UDP 34964 + DCE/RPC v4 connectionless（ptype 0 请求 / 2 响应）**
  （实测 ptype 11/12 不被 tshark 解析）。
- **opnum 语义表**（实测穷举）：0=Connect / 1=Release / 2=Read / 3=Write /
  4=Control / 5=Read Implicit。
- DCE/RPC 的块：`block_type(2) + block_length(2) + block_version_high/low(1+1)`
  （Scapy `pnio_rpc.py:325-365`），`post_build` 自动填 `block_length = len - 4`。
- `PNIOServiceReqPDU`（`:1492-1518`）：ptype=0，`object` 缺省
  `dea00000-6c97-11d1-8271-…`，`if_id` = UUID_IO_DeviceInterface
  （`RPC_INTERFACE_UUID`，`:313-321`）。
- `ARBlockReq/Res`（`:776-832`）、`IOCRBlockReq/Res`（`:868`）、
  `ExpectedSubmoduleBlockReq/Res`（`:1048-1120`）、`AlarmCRBlockReq/Res`（`:1133-1181`）。

⚠️ **P4-14**：IOConnect 的顶层字段（**IOObjectID / SequenceNumber**）在
Scapy 与 tshark 里**都不可见** —— 按规范实现，并在 docstring 里**登记为单重校验**。

> ⚠️ **勘误（2026-11-13 实施中实测）—— F4 的六条实测结论**
>
> 事实依据：Scapy **2.8.0**（`scapy/layers/dcerpc.py` 的 `DceRpc4`、
> `scapy/contrib/pnio_rpc.py`）+ tshark **4.4.14**。
>
> ① **DCE/RPC 头必须用大端 DREP（`00 00 00`）** —— 此时 Scapy 的
>    `DceRpc4` 与 tshark **逐项对得上**：`Object UUID / Interface / Activity /
>    Server boot time / Interface Ver / Sequence num / Opnum / Interface Hint /
>    Activity Hint / Fragment len / Fragment num / Auth proto / Serial Low`。
>    ⚠️ **UUID 的线上字节序由 DREP 决定**（Scapy 的 `EField` 按 DREP 的
>    endianness 在 `UUIDField.FORMAT_BE` 与 `FORMAT_LE` 之间切换）；换成
>    **小端 DREP**（UUID 变成 `0100a0de-…`）时 **tshark 不再切到 `pn_io`**，
>    只剩一个泛泛的 DCE/RPC 帧 → **PROFINET 的 DREP 恒为大端**。
> ② **`pfc_flags` 不能为 0** —— UDP 34964 上没有静态绑定的 dissector，靠
>    **启发式**认帧；`pfc_flags = 0` 时 **WireGuard 的启发式**（首字节 4、
>    其后 3 字节为 0）会先把 UDP 载荷抢走，帧就变成 `WireGuard Protocol`。
>    **本仓取 `0x83`**（first_frag | last_frag | object），非零即可避开。
> ③ **`fragment_length` = NDR 体长 + 12** —— 即「从 `opnum` 起到帧尾」的
>    字节数。填小了 tshark 直接报 `[Malformed Packet: DCERPC]`。
> ④ **块版本必须是 1.0**（`0x0100`）—— `block_version = 0` 时 tshark 报
>    `Block version 0.0 not implemented yet!`（expert 告警）。
> ⑤ **响应方向的 NDR 第一个 4 字节是 `status`，不是 `args_max`** ——
>    tshark 把它拆成 **ErrorCode / ErrorDecode / ErrorCode1 / ErrorCode2**
>    四个字节。请求方向才是 `args_max`。
> ⑥ **opnum 语义表出自 tshark 的 Info 文本**（Scapy **没有**这张表）：

    | opnum | tshark 的 Info 文本 |
    |---|---|
    | 0 | `Connect request, ARBlockReq` |
    | 1 | `Release request, ARBlockReq` |
    | 2 | `Read request, ARBlockReq` |
    | 3 | `Write request, ARBlockReq` |
    | 4 | `Control request, ARBlockReq` |
    | 5 | `Read Implicit request, ARBlockReq` |
    | ≥ 6 | `Unknown operation N request` |

> **另有四处 Scapy 与 tshark 的真实差异**（本仓**以 tshark / 规范为准**）：
> NDR 的 `max_count`/`actual_count`（Scapy 填**字节数**、tshark 要**块个数**）、
> `ARProperties` 的 bit29/bit28、`IOCRProperties` 的 **bit11**（MediaRedundancy
> 是 **bit11**，不是 bit13）、`AlarmCRProperties` 的 Priority/Transport 位
> （Scapy 在 bit31/30，tshark 在 **bit0/bit1**）；且
> `IOCR_PROPERTIES_RT_CLASS_MASK` 是 **0x0F**（**4 位**）。
> 详见规格 §9 的尾巴第 9 条。

#### Step 1: 写失败测试

```python
def test_a_connect_request_carries_the_dce_rpc_stub_and_the_ar_block():
    """Connect 是 opnum 0 —— 承载 ARBlockReq。"""
    frame = rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_CONNECT, body=rpc.build_ar_block(...))
    parsed = rpc.parse_dce_rpc_stub(frame)
    assert parsed["opnum"] == 0
    assert parsed["ptype"] == 0
```

#### Step 2: 实现

模块 docstring 写明事实依据与出处，**并逐条登记口径差异**：

- Scapy 的 `pnio_rpc.py` **从不 bind 到 UDP/TCP** → 必须自己拼
  `scapy.layers.dcerpc.DceRpc4`；
- opnum 的语义表**来自 tshark 实测**，不是 Scapy（Scapy 没有这张表）；
- IOObjectID / SequenceNumber **单重校验**（P4-14）。

#### Step 3: 验证

- `.venv/bin/python -m pytest -q tests/test_pnio_rpc.py` → 绿；
- 全套 `.venv/bin/python -m pytest -q -W error` → 全绿；
- **交叉校验脚本**：本模块造的 RPC 帧 → pcap（UDP 34964）→ `tshark -r -T fields`
  → 断言 `dcerpc.opnum` / `pn_io.ar_uuid` / `pn_io.session_key` /
  `pn_io.number_of_iocrs` 等字段正确，且 `_ws.expert` **为空**；
- **与 Scapy 逐字节对拍**（F4 核实后确认 Scapy 的构造被 tshark 认账才做）：
  本模块的块编码 vs Scapy 的 `ARBlockReq` / `IOCRBlockReq` 逐字节一致。

#### Step 4: 提交

```
git add icsgen/protocols/pnio/rpc.py tests/test_pnio_rpc.py
git commit -m "feat: PROFINET 的 RPC/CM 层字节层 —— DCE/RPC 头与块"
```

---

### Task 7: 布局与操作目录（30 op / 84 条）

**Files:**
- Create: `icsgen/protocols/pnio/layouts.py`
- Create: `icsgen/protocols/pnio/catalog.yaml`
- Test: `tests/test_pnio_catalog.py`

**Interfaces:**
- Consumes: Task 1 / 4 / 5 / 6
- Produces: `LAYOUTS`、`get_layout(name)`；`icsgen/protocols/pnio/catalog.yaml`

**操作清单与覆盖算术**（规格 §4，**逐字照用**）：

24 带参 × 3 + 6 无参 × 2 = **84 条**（门槛 60，余量 24）。

带参的 24 个：`rt3_cyclic_read` / `rt3_cyclic_write` / `rt3_alarm_high` /
`rt3_alarm_low` / `rt3_alarm_ack` / `rt_fragmentation` / `rt3_frag_follow` /
`dcp_identify_response` / `dcp_get_request` / `dcp_get_response` /
`dcp_set_request` / `ptcp_sync` / `ptcp_announce` / `ptcp_delay_req` /
`ptcp_delay_res` / `cm_connect` / `cm_release` / `cm_read` / `cm_write` /
`cm_control` / `cm_read_implicit` / `ps_read_fparameter` /
`ps_write_fparameter` / `ps_write_multiple`

无参的 6 个：`rt1_cyclic` / `rt_class_udp` / `dcp_identify_request` /
`dcp_identify_all` / `dcp_set_response` / `dcp_hello_request`

**每个操作要声明自己的 `transports`**（Task 3 的新字段）：
RT/DCP/PTCP → `["l2"]`；`rt_class_udp` → `["udp"]`；RPC/CM 与参数块 → `["udp"]`。

⚠️ **每个 `default` 都必须有协议依据** —— 例如 `rt3_cyclic_read` 的
`length` 缺省按 RT_CLASS_3 的最小循环数据长度；`cm_connect` 的 `pdu_size`
缺省 480（PROFINET RT_CLASS_3 的协商 PDU 长度）。
**不许**出现「编出来的」占位缺省值。

> ⚠️ **勘误（2026-11-13 实施中实测）—— RT 帧里没有 slot / subslot 字段**
>
> - **旧值（作废）**：本节原写「`rt3_cyclic_read` 的 `slot` 缺省 1、
>   `subslot` 缺省 1」—— **RT 层无处安放这两个参数**。
> - **实测结论**：**PROFINET 的 RT 帧里没有 slot / subslot 字段**。
>   RT 帧的字节布局只有 `frameID | IOxS | 循环数据 | CycleCounter |
>   DataStatus | TransferStatus`（见 Task 4 与规格 §1.3）——
>   **没有 slot、没有 subslot、没有 length 字段**。
>   slot / subslot 属于 **AR / IOCR 的建立期**，在 **RPC/CM 层的 IOCR 块**里
>   （`build_iocr_block` 的 API 列表：IO 数据对象与 IOCS 都是
>   `SlotNumber(2) | SubslotNumber(2) | FrameOffset(2)`）。
> - **裁定**：**RT 类操作（`rt3_cyclic_read` / `rt3_cyclic_write` /
>   `rt1_cyclic` / `rt3_alarm_*` / `rt3_alarm_ack` / `rt_fragmentation` /
>   `rt3_frag_follow`）不声明 `slot` / `subslot` 参数**。
>   这两个参数**若要出现，只能在 `cm_connect` 那一族**（IOCR 块的建立期）。
> - RT 类操作可声明的参数只剩**帧级**的那些：`frame_id` / `data`（循环数据）/
>   `cycle_counter` / `data_status` / `transfer_status` / `ioxs` /
>   `length`（循环数据长度）。

#### Step 1: 写失败测试

```python
def test_catalog_declares_the_thirty_operations():
    assert len(catalog.operations) == 30


def test_coverage_count_reaches_the_p4_threshold():
    """24 带参 × 3 + 6 无参 × 2 = 84 —— 门槛 60，余量 24。"""
    assert catalog.coverage_count() == 84
    assert catalog.coverage_count() >= 60


def test_every_operation_declares_its_own_transports():
    """不声明传输就会被按全局传输数乘一遍 —— 覆盖条目数失真。"""
    for name, entry in catalog.operations.items():
        assert entry.transports, name
```

#### Step 2: 实现

- **布局**：照 `icsgen/protocols/enip/layouts.py` 的形状（`EnipLayout` dataclass
  + `LAYOUTS` 字典 + `get_layout`）；
- **catalog**：照 `icsgen/protocols/enip/catalog.yaml` 的形状
  （`protocol` / `transports` / `operations[]`，每条含 `name` / `summary` /
  `layout` / `func_code` / `code_width` / `variants` / `params` / `transports`）；
- `func_code` 的口径：RT 层放 **frameID**，DCP 层放**服务 ID**，
  RPC 层放 **opnum**；`code_width` 相应为 2（frameID / opnum 都是 2 字节，
  DCP 服务 ID 是 1 字节）；
- **P4 的目录必须支持 per-op transports**（Task 3 已就位）。

#### Step 3: 验证

- `.venv/bin/python -m pytest -q tests/test_pnio_catalog.py` → 绿；
- 全套 `.venv/bin/python -m pytest -q -W error` → 全绿。

⚠️ **`icsgen catalog --protocol pnio --count` 要到 Task 8 注册表登记后才可用**
—— 本任务**只**用 pytest 断言 30 与 84。**别去改 `icsgen/protocols/registry.py`**
（那是 Task 8 的活）。

#### Step 4: 提交

```
git add icsgen/protocols/pnio/layouts.py icsgen/protocols/pnio/catalog.yaml tests/test_pnio_catalog.py
git commit -m "feat: PROFINET 的布局与操作目录 —— 30 个操作类型、84 条覆盖条目"
```

---

### Task 8: 适配器 + inspect + 注册表

**Files:**
- Create: `icsgen/protocols/pnio/adapter.py`
- Create: `icsgen/protocols/pnio/inspect.py`
- Modify: `icsgen/protocols/registry.py`（加 `_pnio_info()` 与登记项）
- Test: `tests/test_pnio_adapter.py`

**Interfaces:**
- Consumes: Task 2, 3, 4, 5, 6, 7
- Produces: `load_pnio_adapter()`；`inspect_frame(layout, payload, ctx, direction)`；
  `get_adapter("pnio")` 返回它；`icsgen catalog --protocol pnio --count` → 84

#### Step 1: 写失败测试

```python
def test_a_truncated_frame_reports_a_parse_failure_without_fabricating_fields():
    """畸形帧的解析结果里**不得有编造的字段**（P2/P3 的口径）。"""
    view = inspect_frame(LAYOUT, b"\x01\x00\x03\x00", BuildContext(), "request")
    assert "解析失败" in view.summary
    assert [f.name for f in view.fields] == []
```

#### Step 2: 实现

- `build` 按 op 所属层选 **l2** 或 **udp**（catalog 的 per-op transports）；
- **二层的帧不含 IP/TCP/UDP 封装** —— 封装由 `link.py` 的 L2 分支做；
- `inspect_frame`：畸形帧返回「解析失败」且 **fields 为空**（P2/P3 的口径）；
- `registry.py`：照 `_enip_info()` 加 `_pnio_info()`，
  **`coverage_threshold` 填 60**（与 84 有 24 条余量）。

#### Step 3: 验证

- `.venv/bin/python -m pytest -q tests/test_pnio_adapter.py` → 绿；
- 全套 `.venv/bin/python -m pytest -q -W error` → 全绿（Modbus/ENIP/S7 逐字节不变）；
- `.venv/bin/icsgen catalog --protocol pnio --count` → **84**。

#### Step 4: 提交

```
git add icsgen/protocols/pnio/adapter.py icsgen/protocols/pnio/inspect.py icsgen/protocols/registry.py tests/test_pnio_adapter.py
git commit -m "feat: PROFINET 的适配器、帧解析与注册表登记"
```

---

### Task 9: 端到端 —— 变异白名单、数据集、CLI、CI 断言、分层交叉校验

**Files:**
- Create: `icsgen/protocols/pnio/mutation.yaml`
- Create: `icsgen/protocols/pnio/mutation.py`（协议专属白名单加载器，照 P3 的 `s7/mutation.py`）
- Create: `scenarios/pnio_demo.yaml`
- Create: `tests/test_pnio_end_to_end.py`
- Modify: `pyproject.toml`（package-data 带上 pnio 的两个 YAML）
- Modify: `README.md`
- Modify: `.github/workflows/ci.yml`（加 `icsgen catalog --protocol pnio --count`）

**Interfaces:**
- Consumes: Task 3, 5, 7, 8
- Produces: `get_whitelist("pnio")`；`icsgen generate scenarios/pnio_demo.yaml --protocol pnio`

#### Step 1: 写失败测试

**分层交叉校验**（本轮的核心断言）：

```python
def test_the_generated_frames_are_parsed_by_the_profinet_dissectors(tmp_path):
    """产出的帧必须能被 tshark 的 PROFINET 解析器解对，且**零 expert 告警**。

    ⚠️ 三个坑（实测踩出来的）：
      · RT/DCP/PTCP 是二层（EtherType 0x8892），RPC 是 UDP 34964 —— 端口写错
        则 tshark 静默不解任何东西；
      · 每个包必须**不同的 src_port** 与**递增的 seq** —— 同 seq 被判重传丢弃；
      · tshark 靠启发式把 pn_rt 递送给 pn_dcp/pn_io —— FrameID 必须落在正确区间。
    """
```

⚠️ **tshark 不在 CI 里怎么办**：CI 的 runner 上**没有** tshark → 这条测试
必须**在缺 tshark 时 `skip`**，并在报告里登记；CI 里另有一条**不依赖 tshark**
的等价断言（自己解自己的字节）。

**分层断言的分工**（规格 §5.1）：

| 层 | 断言方式 |
|---|---|
| RT | 与 **Scapy** 的 `PNIORealTimeCyclicPDU` **逐字节一致**（⚠️ **勘误（2026-11-13 实施中实测）**：比较范围是**去掉 IOxS 字节之后**的 RTCPDU —— IOxS 字节**不与 Scapy 对拍**，见 Task 4）+ tshark 零告警 |
| DCP | **tshark 字段级**断言（service_id / block_length / block_info / 名称值）+ Scapy 能解（当 dissector）|
| RPC | 与 **Scapy** 的 `pnio_rpc` 块类逐字节一致 + tshark 零告警 |
| PTCP / 报警ACK / 分片 | ✅ **P5 Task 4 升级为 tshark 字段级交叉**（分片 `pn_rt.frag*`、报警 `pn_io.alarm_dst/src_endpoint`+`send/ack_seq_num`、PTCP `pn_ptcp.sequence_id`）；字节层仍靠 tshark 零告警（Scapy 无类） |

**变异白名单**：

```python
def test_the_pnio_whitelist_locates_its_fields():
    """白名单按各层声明字段位置 —— RT 的 frameID 在整帧第 2-3 字节（Ether 头之后）。"""
```

⚠️ **PROFINET 的白名单必须走协议专属加载器**（裁定 P4-12）：各层的偏移完全不同
（RT 帧在二层、DCP 有自己的块结构、RPC 在 DCE/NDR 里），内核的四个概念名
（length/code/address/crc）装不下。照 P3 的 `icsgen/protocols/s7/mutation.py`
写一个 `icsgen/protocols/pnio/mutation.py`，并在 `registry.py` 的
`ProtocolInfo.whitelist_loader` 钩子里挂上（P3 已建立该钩子）。

**覆盖条目构建**（规格 §7 指标 5）：遍历 catalog 的 op × 变体，逐个 build +
build_response，断言不抛异常且帧非空。

#### Step 2: 实现

- `mutation.yaml`：概念按 PROFINET 自己的字段名声明（frame_id / dcp_service /
  dcp_block / opnum / slot / index / length …），加载器**别名**到内核那四个概念名；
- **守卫**：基础守卫（「整帧是 PROFINET 帧」：二层 EtherType 0x8892 **或**
  UDP 34964）**加**各字段自己的形态守卫（FrameID 区间 / 服务 ID / opnum /
  块类型）。多条全部成立才算成立；
- `scenarios/pnio_demo.yaml`：4 个操作，各带 normal / boundary / exception 变体；
  ⚠️ **场景的 transport 必须能同时表达 l2 与 udp** —— 若一个场景文件只能有一种
  transport，就把 l2 的操作与 udp 的操作**分成两个场景文件**
  （`pnio_l2_demo.yaml` 与 `pnio_udp_demo.yaml`）；
- `pyproject.toml`：package-data 加 `"icsgen.protocols.pnio" = ["catalog.yaml", "mutation.yaml"]`；
- `README.md`：加 PROFINET 的协议列表与示例（照 ENIP / S7 那段的写法）；
- `.github/workflows/ci.yml`：加一行 `icsgen catalog --protocol pnio --count`。

#### Step 3: 验证

- `.venv/bin/python -m pytest -q tests/test_pnio_end_to_end.py` → 绿；
- 全套 `.venv/bin/python -m pytest -q -W error` → 全绿；
- `.venv/bin/icsgen catalog --protocol pnio --count` → **84**；
- `icsgen generate scenarios/pnio_demo.yaml -o /tmp/ds_pnio --protocol pnio` → 产出数据集；
- `icsgen mutate /tmp/ds_pnio --output /tmp/ds_pnio_mut --rules all --seed 42` → 产出 mutated 层；
- **分层交叉校验脚本**：全部 op × 变体 × 请求/应答 → pcap → `tshark -Y "_ws.expert"`
  → **零条**；并逐层做上表的断言。

#### Step 4: 提交

```
git add icsgen/protocols/pnio/mutation.yaml icsgen/protocols/pnio/mutation.py scenarios/pnio_demo.yaml tests/test_pnio_end_to_end.py pyproject.toml README.md .github/workflows/ci.yml
git commit -m "feat: PROFINET 的端到端 —— 变异白名单、演示场景、分层交叉校验与 CI 断言"
```

---

### Task 10: 自研 IO Device 服务端

**Files:**
- Create: `icsgen/protocols/pnio/server.py`
- Modify: `icsgen/cli.py`（`serve --protocol pnio` 起 PROFINET IO Device 模拟端）
- Test: `tests/test_pnio_server.py`

**Interfaces:**
- Consumes: Task 4, 5, 6, 8
- Produces: `icsgen serve --protocol pnio --port <端口>` 起 IO Device 模拟端；
  `get_adapter("pnio")` 的帧能被我们的服务端读出**同样的值**

#### Step 1: 写失败测试

```python
def test_the_server_reads_back_the_value_our_encoder_wrote(tmp_path):
    """自研编码 → 我们的服务端 → 读回同样的值（P4 版的交叉校验）。"""
```

#### Step 2: 实现

- `server.py`：起一个**自研**的 PROFINET IO Device 侧服务端：
  - **DCP**：Identify Request → Response（NameOfStation + DeviceID）；
  - **RPC/CM**：Connect（回 ARUUID / SessionKey / IOCR）→ Read / Write → Release；
  - **RT**：RT_CLASS_3 循环数据的收发；
- ⚠️ **服务端没有现成的 Python 实现可复用** —— 这是本任务与 P3（snap7 驱动）
  最大的不同。服务端报文即生成器产物，**同一套代码双向自证**。
- ⚠️ **收帧方式按裁定 P4-17 分两种**：
  - **RPC/CM 走普通 UDP socket**（绑 34964）—— 跨平台、可测，**互通的验收
    至少覆盖这一层**；
  - **DCP 与 RT 走二层**（AF_PACKET，需 `CAP_NET_RAW`）—— 无权限时**明确报错**，
    相关测试 **skip** 并登记（本机是 root，多半能跑；CI 上不是）。
- `cli.py`：`serve` 收到 `pnio` 时起 PROFINET 服务端；**未实现服务端实现的协议
  仍要明确报错**（P2 计划缺陷 #27 的口径照搬）。

#### Step 3: 验证

- `.venv/bin/python -m pytest -q tests/test_pnio_server.py` → 绿；
- 全套 `.venv/bin/python -m pytest -q -W error` → 全绿；
- **CLI 冒烟**：`icsgen serve --protocol pnio --port <临时端口>` 起得来、能停掉；
  `icsgen serve --protocol enip` 仍要**明确报错**；
- **互通证据**：贴出「自研编码的写请求 → 我们的服务端 → 读回同样的字节」的
  完整十六进制输出。

#### Step 4: 提交

```
git add icsgen/protocols/pnio/server.py icsgen/cli.py tests/test_pnio_server.py
git commit -m "feat: PROFINET 的 IO Device 服务端 —— 自研的发现、连接管理与循环数据"
```

---

## P4-PROFINET 结项清单

| # | 事项 | 判据 |
|---|---|---|
| 1 | 全套测试通过 | `.venv/bin/python -m pytest -q -W error` |
| 2 | **Modbus / ENIP / S7 产出逐字节不变** | 既有黄金快照 + 三者的 catalog 计数不变 |
| 3 | 覆盖条目 ≥ 60 | `icsgen catalog --protocol pnio --count` → 84 |
| 4 | 操作类型数 = 30 | 与规格 §4 的清单一致 |
| 5 | 每个变体都能构建 | 遍历 op × 变体 |
| 6 | **RT/RPC 与 Scapy 逐字节一致** | 自写对照脚本（⚠️ **勘误（2026-11-13 实施中实测）**：RT 层比较的是**去掉 IOxS 字节之后**的 RTCPDU）|
| 7 | **DCP 被 tshark 逐字段解对** | `tshark -T fields` 断言 |
| 8 | **全层 tshark 零 expert 告警** | 本机实测（CI 上跳过并登记）|
| 9 | **与自研服务端互通** | 自研编码 → 服务端 → 读回同样的值 |
| 10 | 畸形帧不编造字段 | inspector 层的字段集断言 |
| 11 | 变异白名单生效 | 白名单定位 + 逐帧比对 |
| 12 | Web 零改动 | 整个 Web 树不出现 `pnio` 字样 |
| 13 | CI 配置存在并跑通 | `.github/workflows/ci.yml` + `catalog --protocol pnio --count` |
| 14 | **内核只改了三处** | `git diff` 核对 `guid` / `l2` / per-op transports |
| 15 | 独立复评 | 每个任务一轮：规格符合性 / 实现质量两个判定 |

---

## 留给 P4 后续子项目的尾巴（实施时如实登记，不在本计划处置）

1. **与真实 PROFINET 设备对拍**：本机没有 PROFINET 抓包样本 → 只能做到
   「与 Scapy 一致」（RT/RPC）+「与 tshark 一致」（DCP）+「与自研服务端互通」
   三重 —— **第三重（真实设备）做不了**。
   - ⚠️ **状态更新（2026-11-13 收尾）**：**tshark↔inspector 一致性已验证** ——
     `tests/test_pnio_parser_consistency.py` 对 catalog 30 op × 84 变体产生的
     每一帧字节，**同时**喂给我们的 `rt.parse_rt_frame` /
     `dcp.parse_dcp_header` / `rpc.parse_dce_rpc_stub` +
     `_peek_rw_block`，与 tshark 4.4.14 `-T fields` 输出的
     `pn_rt.frame_id/cycle_counter/ds/transfer_status`、
     `pn_dcp.service_id/service_type/xid/data_length`、
     `dcerpc.ver/pkt_type/opnum/dg_frag_len` 与读写块的
     `pn_io.seq_number/api/slot_nr/subslot_nr/index/record_data_length`
     **逐字段 diff**，任一侧有值就必须相等；本文件另包含两个 sanity 门槛
     （映射表里的 our_key 至少被我们解出过一次 / tshark 侧字段名必须在
     `-G fields` 里注册）—— 防止「映射错位→双侧永远缺席→比对假通过」。
   - ⚠️⚠️ **状态再更新（2026-11-13 尾巴 #1 部分闭合）**：**外部真样本已到手 &
     DCP 侧对拍完成** —— `datasets/pcap-samples/{profinet,emrek/Profinet}/`
     下的 6 份 pcap（cloudshark 76038eaa4a3b + Wireshark 用户样本，含 VLAN
     变体）由 `tests/test_pnio_real_captures.py` 直接喂给我们的
     `dcp.parse_dcp_header` 与 tshark 逐字段 diff —— **共 44 帧 / 220
     处字段级一致**（阈值为 15 帧 / 40 字段，实际 3× 以上），涵盖
     `pn_rt.frame_id` + `pn_dcp.service_id/service_type/xid/data_length`；
     VLAN 剥壳、ARP 帧跳过、非 PROFINET EtherType 帧跳过 都已有单独断言。
   - ✅ **尾巴 #1a（RPC 层 LE-DREP 支持）已在 P5 Task 1 闭合**（2026-11-13）。
     真设备的 RPC 帧**用 DREP=`10 00 00 00`（小端）+ RFC 4122 混合端序
     UUID**（具体实例：`profinet.pcap` / `emrek/Profinet/pro.pcap` /
     `pro3.pcap` 共 5 帧）；P5 Task 1 把 `rpc.build_dce_rpc_stub` 加
     `drep="big"|"little"` 参数（默认 `"big"`，P4 黄金快照逐字节不变），
     `rpc.parse_dce_rpc_stub` 按 `data[4] & 0x10` 自动分流端序 + 混合端序
     UUID（`_uuid_to_bytes_mixed` / `_uuid_from_bytes_mixed`），现在能吃下
     这 5 帧真字节。PROFINET 读写块（pn_io.*）**恒为大端**（P5-F1 实测），
     与 DREP 无关。原 `test_real_rpc_captures_reveal_le_drep_parser_gap`
     已删除、替换为 `test_real_rpc_le_drep_captures_now_parse_and_agree_with_tshark`；
     3 份 RPC 样本已并入 `_REAL_CAPTURES` 主对拍（Task 1 时 **44→49 帧 /
     220→252 字段级一致**；P5 收尾时再把 Task 3 的 `dcerpc.dg_seqnum` /
     `dcerpc.obj_id` 两个顶层槽从自造字节扩到**真设备字节**，现为
     **49 帧 / 262 字段级一致**，达标 P5 结项 #9 的 ≥ 260 硬门槛）。
   - **这不等于与设备对拍（对 RTC1 字节布局而言）** —— DCP 侧已反证确认
     我们 ⇄ tshark  ⇄ 真字节三方一致；RTC1 循环帧本样本集里未出现，
     依旧靠尾巴 #9 （IOxS 带否）登记。
   - **未来接入**：更多 pcap 一到 `datasets/pcap-samples/profinet/`，
     `_REAL_CAPTURES` 里加一行即可（`_assert_row_agrees` +
     `_L2_MAP` / `_RPC_MAP` 与 `_our_l2_fields` / `_our_rpc_fields`
     不需重写）。候选来源：GitLab `rockdPro/Profinet-samplecaptures`、
     Wireshark wiki SampleCaptures、DigitalCorpora `ics-*` 系列、
     Brad Duncan Malware-Traffic-Analysis OT 演练包。
2. **tshark 交叉校验在 CI 上跳过**：CI 的 runner 没有 tshark —— 需要一条
   **不依赖 tshark** 的等价断言兜底（自己解自己的字节）。
   - ⚠️ **状态订正（2026-11-13 P5 Task 2）**：已闭合 —— 新增
     `tests/test_pnio_self_consistency.py`（5 测），从 catalog 自身派生的
     `func_code` 取代 tshark 的读值做对照，覆盖 111 帧（rt 37 / dcp 20 /
     rpc 54）；本模块不依赖 tshark，且 `test_the_ci_would_not_skip_this_module`
     会反证 `pytestmark` 不被重新加上 tshark-skip 条件。
3. **IOObjectID 与 SequenceNumber 单重校验**（裁定 P4-14）：Scapy 无类、
   tshark 无字段 → 按规范实现，无法用工具交叉校验。
   - ⚠️ **状态订正（2026-11-13 收尾）**：本条的“SequenceNumber”要拆两层看：
     · **读写块（IOD Read/Write Req）的 SeqNumber** —— tshark 4.4.14
       **实际有字段**：`hf_pn_io_seq_number`（`pn_io.seq_number`）在
       `packet-dcerpc-pn-io.c:18897-18898` 注册，在
       `dissect_ReadWrite_header` 的 `:7823-7830` 会读 —— 本仓的
       `tests/test_pnio_parser_consistency.py` 已把它纳入逐字段 diff，
       **从单重校验升级为 tshark 交叉校验**；
     · **IOConnect 顶层 SequenceNumber / IOObjectID**（本层按 IEC
       塑进 DCE/RPC 桩头的 sequence number / object UUID 槽） ——
       **PROFINET 无专属字段**依旧成立；但通用 DCE/RPC 层的
       `dcerpc.dg_seqnum` 与 `dcerpc.obj_id` 实际可读。
     - ✅ **P5 Task 3 已升级为「跨协议间接观察」**（2026-11-13）：
       `tests/test_pnio_parser_consistency.py` 把 `dcerpc.dg_seqnum →
       sequence_number` / `dcerpc.obj_id → object_id`（UUID 归一为 128-bit
       int）纳入 `_RPC_MAP` 逐帧 diff，catalog 9 RPC op × 变体的 54 帧
       全部命中 —— 两侧同时有值就必须相等。仍非「PROFINET 直接观察」，
       而是通用 DCE/RPC 槽的跨协议交叉。
   - **归因**：本条初始登记写的是“PROFINET 无字段”，实测后应拆为
     “读写块 SeqNumber 已交叉校验 / IOConnect 顶层两个字段仍单重”。
     本仓的字节实现无需改动 —— 它本就在 tshark 能读的位置上。
4. **DCP Set 的 block_qualifier 语义未逐字节验证**：Scapy 与 tshark 都只有
   1 字节，语义未确证。
   - ✅ **P5 Task 5 已用真样本逐字节确证**（2026-11-13）：真设备 DCP Set
     请求（`ChangeIPUsingDCP.pcap` / `emrek/Profinet/pro1.pcap` /
     `pro6.pcap` / `profinet-wireshark-bug.pcap`）里 **tshark 不仅解出那 2
     字节，还解成语义串**：`BlockQualifier: Save the value permanent`（=1）
     / `Use the value temporary`（=0），与规范 §7.3 一致。新测
     `test_dcp_set_block_qualifier_agrees_with_tshark_on_real_frames` 逐块比
     对 `pn_dcp.block_qualifier` 与我们 `parse_dcp_message` 的 `block_info`（
     两者同一字节位置），且断言样本里确实出现 qualifier=1 —— catalog
     `pnio.dcp_set_request` 缺省 1（永久保存）由此拿到真字节支撑。
   - ⚠️ **真样本顺带揭出的解析缺陷（本任务一并修）**：pro6 帧 3 的多块
     Set 里 NameOfStation 值为奇数长（`"%n%n%n "` 7 字节，
     `DCPBlockLength=9`），块尾有 1 个**不计入 block_length、但计入
     dcp_data_length** 的字对齐 pad；旧 `parse_dcp_message` 按 `4 +
     block_length` 走位会错把 pad 当下一块头（报「块被截断」）。修为按
     2 字节字对齐跳过（`size + (size & 1)`）。**仅解析侧，零 golden
     风险**（本仓缺省 NameOfStation 用 `"device1\x00"` 8 字节偶数、不触发
     pad）；另补不依赖 tshark 的回归护栏
     `test_parse_dcp_message_skips_the_word_alignment_pad_of_an_odd_block`。
   - ✅ **独立复评后的补完（重要项，结项 #11）**：上面「仅改解析侧」其实
     引入了 **build ↔ parse 不对称** —— `build_block` 不补 pad，所以本仓
     自造的「奇数长非末尾块」会被**自己的**解析器读成块截断（已复现：
     NameOfStation 值 5 字节 + 后跟 DeviceID 块 → `ValueError: 声明 2046
     字节的值`）。真实触发面是 `server.py` 用户可配的 `device_name`：
     名字长度为**偶数**时（如 `"abcd"`）值就是奇数长。缺省 `"device1"`
     是 7 字符→ 8 字节偶数，恰好侥幸避开。
     **规范 §7.3.2.1 要求块字对齐，错的是 build 侧不是 parse 侧** —— 故
     修法是把 `build_block` 对齐到规范（奇数长 value 补 1 字节 pad，不计入
     `block_length`、计入 `dcp_data_length`），而不是在 parse 侧做回退。
     全部现有生产/测试调用点的 value 均为偶数长 → **golden 逐字节不变**；
     新增两条护栏 `test_build_block_pads_odd_values_so_our_own_parser_reads_them_back`
     （奇数长保真 round-trip）与
     `test_build_block_does_not_pad_even_values`（偶数长不许多字节）。
5. **PTCP / 报警 ACK / 分片只有 tshark 单重校验**：Scapy 无类。
   - ✅ **P5 Task 4 已升级为字段级 tshark 交叉**（2026-11-13）：`rt.parse_rt_frame`
     按 `frame_id_class` 分派到 `parse_rt_frag_frame` / `parse_rt_alarm_frame` /
     `parse_ptcp_frame`；`test_pnio_parser_consistency.py` 的 `_L2_MAP` 加分片
     （`pn_rt.frag_data_length` / `frag_status.more_follows/error/fragment_number`）、
     报警 PN-RTA 头部（`pn_io.alarm_dst_endpoint` / `alarm_src_endpoint` /
     `send_seq_num` / `ack_seq_num`）、PTCP（`pn_ptcp.sequence_id`）字段，新测
     `test_ptcp_alarm_fragmentation_agree_with_tshark_field_by_field` 逐字段对拍。
     ⚠️ **订正 P5-F4**：初判「PTCP 无独立字段」有误 —— tshark 实际有
     `pn_ptcp.sequence_id`，PTCP 不再保持登记。**未交叉项**：Data-RTA 块内
     `alarm_type` / `alarm_specifier`（全零块上 tshark 读数有歧义，实测
     `alarm_specifier` 报 1）仍靠零告警兜底。
6. **codec 的 `bytes` 定长字段解码不对称**（规格 §1.6）：本期只加 `guid`，
   不改 `bytes` 的既有行为。
   - ✅ **P5 Task 6 已修**（2026-11-13）：不对称的确切形态——**裸 `bytes`
     字段完全无视 `count`**（encode 把整个值原样写出、decode 只读 1 字节
     = `FIELD_SIZES["bytes"]`，静默丢字节）。修法：`type="bytes"` 且声明了
     `count` 时，encode 要求**恰好 count 字节**（不多不少，否则 CodecError，
     绝不静默补零/截断）、decode 按 count 整段读回（不足 DecodeError）。
     ✅ **零 golden 风险**：全仓裸 bytes 字段均走 `count_from`（变长、已对称），
     无一用「裸 bytes + 定长 count」，故本修不动任何既有字节路径；
     Modbus/ENIP/S7/pnio 四套 golden 实测未变。新增 `test_codec_extended.py`
     6 个 round-trip / 拒绝测试。
7. **内核的变异规则只有四条字段类规则**（length/code/address/crc）——
   PROFINET 的其余概念（frame_id / dcp_service / opnum / slot / index …）
   若无对应规则，则是**声明性的**（定位正确、有守卫、有断言，但没有变异规则
   消费），按 Phase 0 的口径登记不改内核。
   - ✅ **终态登记（2026-11-13 P5 Task 7，Step 3）**：P5 **决定不改内核**。
     `icsgen/codec/mutation.CONCEPTS` 仍是硬编码四元组；扩容需改内核 + 引擎，
     会牵动 Modbus / ENIP / S7 三方并重跑全部 golden（Global Constraints：
     Phase 0 内核能力缺口只记报告、不顺手改）。边界由新测
     `test_the_declarative_pnio_concepts_are_locked_out_of_kernel_rules`
     （结构性：内核概念恒 4 个、pnio 仅别名 3 个；行为性：四条概念类规则
     跑遍 30 seed 也从不改动 opnum@68 / slot@128 / subslot@130 / dcp_service@2
     所在字节）钉死。**若未来 P6 需要基于这些字段的定向变异，届时再改内核**
     —— 已在 P5 结项尾巴第 3 条继承到 P6。
8. **母规格 §4.2 写 Scapy 2.7.0，本机实际是 2.8.0** —— 行号引用以 2.8.0 为准。
   - ⚠️ **状态订正（2026-11-13 P5 Task 8）**：已闭合 —— 母规格 §4.1 的
     表格行订正为 2.8.0，`pyproject.toml` 约束从 `>=2.6` 提到
     `>=2.8.0`，P4 规格 §1.1 的注文同步标闭。本仓 docstring 里的
     Scapy 行号引用实际已从 2.7.0 漂到 2.8.0，本次 grep 无残留。
9. ⚠️ **「RT_CLASS_1 是否也带那 1 字节 IOxS —— 不确定」**（2026-11-13
   实施中实测登记）：**RTC1 的 FrameData 布局与设备相关**（由 GSD 描述与设备
   实现决定），而**本机没有真实 PROFINET 抓包样本**可证。
   - ⚠️ **P5 Task 5 穷举本地样本（2026-11-13）**：对 `datasets/pcap-samples/`
     下**全部** PROFINET 真样本（profinet/ 与 emrek/Profinet/ 共 7 份）用
     tshark 扫 `pn_rt.frame_id` 分布：全部落在 **DCP 的 0xFE 段**
     （0xFE1E/0xFE1F/0xFEDD）或为 RPC over UDP —— **无一帧 RTC1 循环**
     （`frame_id ∈ 0x8000–0xBFFF`）或 RTC3 循环。故**本地样本无法确证
     RTC1 字节布局**，尾巴 #9 仍为**单重校验**（只能证 RTC3）。
   - **外部候选（rockdPro / Malware-Traffic-Analysis / DigitalCorpora
     / Wireshark wiki）需联网，P5 期间网络不可达** → 本条原样继承 P6（
     P5 结项尾巴第 1 条）：待 RTC1 真样本一到，先按 frame_id_class
     分流（RTC1 无/有 IOxS）再定。
   - **本仓的处理**：**先按「带」实现**（RT_CLASS_1 与 RT_CLASS_3 共用同一套
     RT 帧布局，IOxS 恒占 1 字节且在循环数据区最前）；
   - **待确认**：**Task 10 的互通校验**时与真实设备 / 真实抓包对照确认；
   - ⚠️ 这是**单重校验** —— 本仓与 tshark 的一致性只能证明 RTC3 的布局，
     证明不了 RTC1。
10. ⚠️ **Scapy 与 tshark 在 RPC 块上的四处真实差异**（2026-11-13 实施中
    实测登记，本仓**以 tshark / 规范为准** —— 裁定 P4-18）：NDR 的
    `max_count`/`actual_count`（Scapy 填**字节数**、tshark 要**块个数**）、
    `ARProperties` 的 bit29/bit28、`IOCRProperties` 的 **bit11**
    （MediaRedundancy 是 **bit11**，不是 bit13）、`AlarmCRProperties` 的
    Priority/Transport 位（Scapy 在 bit31/30，tshark 在 **bit0/bit1**）；
    另 `IOCR_PROPERTIES_RT_CLASS_MASK` 是 **0x0F**（4 位）。
    详见规格 §9 的尾巴第 9 条。
