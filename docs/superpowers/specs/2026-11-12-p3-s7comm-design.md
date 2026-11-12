# P3 S7comm 设计规格 —— ISO-on-TCP 上的西门子 S7 通信

> 本规格冻结 P3 的**接口与指标**。实现细节（怎么切任务、怎么写测试）在
> `docs/superpowers/plans/2026-11-12-p3-s7comm.md`。路线与总指标的母规格是
> `docs/superpowers/specs/2026-10-30-ics-traffic-generator-design.md`（P3 = S7comm，
> 覆盖条目下限 **≥ 60**）。

**目标**：让 `icsgen` 能生成、变异、预览 **S7comm over ISO-on-TCP** 的报文，
并提供 `snap7.server` 驱动的 PLC 模拟端。协议族与 P2 的 ENIP/CIP 平行，
但**不自研 TCP 会话层**（那是 P1 的 `tcp-session-flow` 已交付的能力）。

**一句话约束**：P3 是**纯新增协议** —— Phase 0 的内核升级（变体规划下沉、
codec 扩字段类型、变异层查表）在 P2 已经做完并验证过，P3 **一行内核都不许改**。
这是 Phase 0 存在的意义，也是 P3 与 P2 最大的不同。

---

## 1. 事实依据（本节每一条都实测过，不是记忆）

S7 没有 Scapy 层（母规格 §4.2 已定），所以事实来源有两个，且**互相独立**：

| 来源 | 版本 | 用途 |
|---|---|---|
| **Wireshark 的 s7comm 解析器** | tshark **3.6.14**（本机 `/bin/tshark`）| **字节层的权威** —— 手写的帧必须被它逐字段解对，且零 expert 告警 |
| **python-snap7** | **3.5.0**（内网 nexus pypi 镜像可装）| **语义参照** —— 母规格 §4.2 指定的参照系；它的枚举、它的纯 Python 服务端实现就是「真实的 S7 长什么样」|

两处对同一事实给出**同一答案**时，才写进本规格；不一致的进 §3 裁定表。

### 1.1 传输层：TPKT + COTP（ISO-on-TCP，RFC 1006）

**TPKT 头 —— 4 字节，大端**（snap7 `snap7/server/__init__.py` 的 `_build_tpkt`）：

```python
struct.pack(">BBH", 3, 0, length) + payload     # version=3, reserved=0, length=总长
```

`length` 覆盖**整个 TPKT 帧**（含这 4 字节）。

**COTP —— 大端**：

| PDU 类型 | 码 | 头部长度 | 布局 |
|---|---|---|---|
| Connection Request (CR) | `0xE0` | 7 + 变参 | `pdu_len(1) type(1) dst_ref(2) src_ref(2) class_opt(1)` + 变参 |
| Connection Confirm (CC) | `0xD0` | 7 + 变参 | 同上 |
| Data Transfer (DT) | `0xF0` | **3** | `pdu_len(1) type(1) eot_num(1)` + 数据 |
| Disconnect Request (DR) | `0x80` | 3 | 同 DT 的形状 |
| Disconnect Confirm (DC) | `0xC0` | 3 | 同上 |

**EOT 位 = COTP 头第三字节的 bit 7（`0x80`）** —— 该位为 1 表示这是最后一片
（snap7 的 `receive_data()` 靠它重组分片）。

**COTP 变参码**：`0xC0` = PDU 长度、`0xC1` = Calling TSAP、`0xC2` = Called TSAP
（snap7 `ServerISOConnection.COTP_PARAM_*`）。

⚠️ **PDU 长度协商**：COTP CC 里协商的 PDU 长度决定单个 DT 能带多少 S7 数据。
snap7 服务端的默认 `tpdu_size = 0x0A`（= 2^10 = **1024 字节**）。真实 S7 CPU
常见的协商值是 480（`snap7` 客户端的 `Parameter.PDURequest` 缺省也是 480）。

### 1.2 S7 头 —— 大端

```
protid(1) = 0x32 | rosctr(1) | redid(2) | pduref(2) | parlg(2) | datlg(2) [+ errcls(1) errcod(1)]
```

- **`protid` 恒为 `0x32`**（snap7 每处构造都写死 `0x32`）。
- **请求头 10 字节；应答头 12 字节** —— `errcls`/`errcod` 只在应答里出现。
  证据：snap7 的请求构造是 `struct.pack(">BBHHHH", 0x32, ROSCTR, 0, pduref, parlg, datlg)`
  （10 字节），应答构造是 `struct.pack(">BBHHHHBB", ..., errcls, errcod)`（12 字节）。
  tshark 的字段表把 `errcls`/`errcod` 列在 `s7comm.header` 下，但它们只在
  `rosctr` 为 2/3 时有值。
- **`rosctr`（PDU 类型）**：`0x01` Job、`0x02` Ack、`0x03` Ack_Data、`0x07` Userdata
  （snap7 `S7PDUType` 与 tshark `s7comm.header.rosctr` **一致**）。

### 1.3 参数块与数据块

请求参数块：**功能码(1) + 项数(1) + 各请求项**。应答参数块：**功能码(1) + 项数(1)**。

**功能码**（snap7 `S7Function` 与 tshark `s7comm.param.func` **一致**）：

| 码 | 名称 | 码 | 名称 |
|---|---|---|---|
| `0x04` | Read Var | `0x1E` | Upload |
| `0x05` | Write Var | `0x1F` | End Upload |
| `0x1A` | Request Download | `0x28` | PI-Service（PLC Control）|
| `0x1B` | Download Block | `0x29` | PLC Stop |
| `0x1C` | Download Ended | `0xF0` | Setup Communication |

tshark 另列 `0x00` = CPU services。

**请求项（item spec）—— 12 字节**（tshark 字段：`varspec` / `varspec_length` /
`syntaxid` / `transp_size` / `length` / `db` / `area` / `address`）：

```
0x12 | 0x0A | syntaxid(1) | transp_size(1) | length(2) | db(1) | area(1) | address(3)
```

- `0x12` = 变量规格标记；`0x0A` = **后面地址规格的长度 10 字节**；
- `syntaxid` = `0x10`（S7ANY）；
- `length` = 元素**个数**（不是字节数）；
- `address` = **3 字节大端**。

**应答数据项 —— 4 字节头 + 数据**（snap7 的应答构造逐字为证）：

```python
struct.pack(">BBH", 0xFF, 0x04, len(read_data) * 8) + read_data
#          返回码     传输尺寸  长度（按「位」计）
```

- 返回码 `0xFF` = 成功；
- **长度按位计**（`len * 8`），不是按字节；
- **奇数长度的项之间要补一个 `0x00` 填充字节**（最后一项不补）——
  snap7 的应答构造里有显式的 `if i < item_count - 1 and len(read_data) % 2 != 0` 补零。

**返回码**（snap7 `S7_RETURN_CODES`，24 条）：`0x00` Reserved、`0x01` 硬件错误、
`0x03` 不允许访问该对象、`0x05` 地址非法、`0x06` 数据类型不支持、
`0x07` 数据类型不一致、`0x0A` 对象不存在、`0x10` 块类型号非法、
`0x11` 块不存在、`0x12` 块已存在、`0x13` 块受保护、`0x14` 未先下载块就下载、
`0x19` 下载序列错误、`0x1A` 工作存储器不足、`0x1B` 装载存储器不足、
`0x1C` 保持数据不足、`0x1D` 接口错误、`0x1E` 删除块被拒、`0x20` 参数非法、
`0x21` PG 资源错误、`0xFF` 成功。

### 1.4 区域码（area）

snap7 `Area` 与 tshark `s7comm.param.item.area` **一致**：

| 码 | 含义 | 码 | 含义 |
|---|---|---|---|
| `0x81` | PE（过程输入 I）| `0x86` | L（局部数据）|
| `0x82` | PA（过程输出 Q）| `0x1C` | CT（计数器 C）|
| `0x83` | MK（标志位 M）| `0x1D` | TM（定时器 T）|
| `0x84` | **DB（数据块）**| `0x03`/`0x05`/`0x06`/`0x07` | 200 系的系统信息 / 标志 / 模拟量 |
| `0x85` | DI（背景 DB）| `0x1E`/`0x1F` | 200 系的 IEC 计数器 / 定时器 |

⚠️ **服务端侧的 area 是另一套码**：`snap7.server` 的 `register_area` 用
`SrvArea`（PE=0 / PA=1 / MK=2 / CT=3 / TM=4 / **DB=5**），**不是**线上的 `0x84`。
两个码空间**不可混用** —— 这是 P3 服务端最容易踩的坑。

### 1.5 传输尺寸（transport size）

snap7 `S7WordLen` 与 tshark `s7comm.param.item.transp_size` **完全一致**：

| 码 | 名称 | 字节宽度 | 码 | 名称 |
|---|---|---|---|---|
| `0x01` | BIT | 1 bit | `0x0A` | TOD |
| `0x02` | BYTE | 1 | `0x0B` | TIME |
| `0x03` | CHAR | 1 | `0x0C` | S5TIME |
| `0x04` | WORD | 2 | `0x0F` | DATE_AND_TIME |
| `0x05` | INT | 2 | `0x1C` | COUNTER |
| `0x06` | DWORD | 4 | `0x1D` | TIMER |
| `0x07` | DINT | 4 | `0x1E` | IEC TIMER |
| `0x08` | REAL | 4 | `0x1F` | IEC COUNTER |

⚠️ **长度语义随尺寸而变**（snap7 服务端逐档判过）：BIT → 1 字节；
WORD/INT/TIMER/COUNTER → **2 字节**；DWORD/DINT/REAL → **4 字节**；其余 → 1 字节。
请求项里的 `length` 是**元素个数**，**不是字节数**。

### 1.6 USERDATA（rosctr = 0x07）

**组号**（snap7 `S7UserDataGroup`）：`0x01` Programmer、`0x02` Cyclic Data、
`0x03` Block Info、`0x04` SZL、`0x05` Security、`0x07` Clock。

**子功能号**（snap7 `S7UserDataSubfunction`）：

| 组 | 子功能 | 含义 |
|---|---|---|
| `0x03` Block Info | `0x01` / `0x02` / `0x03` | List All / List Blocks Of Type / Block Info |
| `0x04` SZL | `0x01` / `0x02` | Read SZL / System State |
| `0x05` Security | `0x01` / `0x02` | Set Session Password / Clear Session Password |
| `0x07` Clock | `0x01` / `0x02` | Get Clock / Set Clock |

USERDATA 的参数块：`type(1) = 0x00 | redundancy(1) | group(1) | subfunction(1) | seq(1)`，
数据块按组而定。

### 1.7 交叉验证手段（**P3 的 Scapy 交叉校验等价物**）

本机 tshark **3.6.14** 带 s7comm 解析器（`tshark -G protocols` 实测有 `S7COMM`），
但它挂在 **TCP 端口 102** 上 —— 所以交叉验证要走完整网络栈：

```
自研编码 → Scapy 封成 IP/TCP(dport=102) → pcap → tshark -r → 逐字段断言 + 零 expert 告警
```

**2026-11-12 已实测**：手写的三帧（读请求 / 读应答 / 写请求）被 tshark 解成：

| 帧 | protid | rosctr | func | area | db | transp_size | length | address | parlg | datlg | expert |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 读请求 | `0x32` | 1 (Job) | `0x04` | `0x84` (DB) | 1 | 2 (BYTE) | 4 | `0x000000` | 14 | 0 | **无** |
| 读应答 | `0x32` | 3 (Ack_Data) | `0x04` | — | — | — | — | — | 2 | 8 | **无** |
| 写请求 | `0x32` | 1 (Job) | `0x05` | `0x84` (DB) | 1 | 2 (BYTE) | 4 | `0x000000` | 14 | 4 | **无** |

→ **本节的字节布局全部被权威解析器验证过**，且**零 expert 告警**。

⚠️ **本机没有 S7 抓包样本**：`/home/szhao/tns_pcap/` 下 34 个 pcap **没有**一个
含 TCP/102 流量（实测扫描）。所以「与真实设备对拍」这一步在本机**做不了** ——
P3 的验收只能做到「与 Wireshark 解析器一致」+「与 snap7 互通」两重。

### 1.8 snap7 服务端可用性（实测）

`python-snap7 3.5.0` 的 `snap7.server` 是一套**纯 Python 的 ISO-on-TCP 实现**
（`snap7/server/__init__.py` 近 3000 行，含 `ServerISOConnection`），
**服务端与客户端互操作实测通过**：

```
db_read(1,0,4)      → [0, 1, 2, 3]      ✅ 与写入的初始值一致
db_write(1,0,dead)  → 读回 [222, 173]    ✅ 与写入的字节一致
```

⚠️ **两个必须写进计划的坑**（实测踩出来的）：

1. `Server.register_area()` 收的是 **`SrvArea`**（DB=5），**不是**线上的 area 码
   （`0x84`）—— 传 `Area.DB` 直接 `ValueError: Unsupported area: 132`。
2. `Client.connect(address, rack, slot, tcp_port)` 的**第 4 个参数**才是端口，
   第 3 个是 slot —— 写成 `connect(ip, 0, 11102)` 会连到默认端口 102，
   得到 `ConnectionRefused`（看起来像「服务端没起来」，其实是参数错位）。

---

## 2. 与 P2 的对照（读本节就懂 P3 的形状）

| 维度 | P2（ENIP/CIP） | P3（S7comm） |
|---|---|---|
| 传输 | TCP 之上自研 ENIP 封装（24 字节头）| **ISO-on-TCP**：TPKT(4) + COTP(3/7) + S7 头(10/12) |
| **字节序** | **小端**（ENIP 全链路）| **大端**（TPKT/COTP/S7 全链路，网络序）|
| 应用层 | CIP（请求/响应，路径寻址）| S7（**Job/Ack** 模型 + USERDATA）|
| 寻址 | EPATH 路径段（类/实例/属性）| **item spec**（区域码 + DB 号 + 3 字节地址）|
| 交叉校验 | Scapy 的 `ENIPTCP` | **Wireshark 的 s7comm**（§1.7）|
| 服务端 | 自研（母规格 §13.3）| **`snap7.server`**（母规格 §13.3 已定）|
| 操作条目 | 48 个 op / 112 条覆盖 | **≥ 60 条覆盖**（母规格 §15）|

⚠️ **字节序与大端是 P3 最容易错的地方**（P2 是小端）—— 计划里必须像 P2 那样
「**逐字节断言**，不能只断言「解出来相等」」。

---

## 3. 裁定表（本计划按此执行，实现时不再讨论）

规格与实测/二手资料有出入的地方，一律以**实测**为准：

| # | 争议点 | 裁定 | 理由 |
|---|---|---|---|
| **S3-1** | 「传输尺寸」有两套表：经典西门子表（`0x04`=REAL、`0x08`=BOOL）与 Wireshark/snap7 表（`0x04`=WORD、`0x08`=REAL）| **用 Wireshark/snap7 的表**（§1.5）| 两个独立来源一致，且 snap7 与真实 CPU 互通；经典表在公开资料里流传但无法在本机验证 |
| **S3-2** | snap7 服务端写的读应答传输尺寸是 `0x04`，而按 S3-1 的表 `0x04` 是 WORD | **照抄 snap7**（应答数据项用 `0x04`），**请求项**按语义选 §1.5 的尺寸码 | 请求项的传输尺寸是**请求方声明的**，必须语义正确；应答项的传输尺寸是**应答方对数据的描述**，snap7 固定写 `0x04`，照抄即可与 snap7 互通 |
| **S3-3** | 服务端的 area 码（`SrvArea.DB=5`）与线上 area 码（`0x84`）不同 | **两套码分开建模**，服务端侧用 `SrvArea` | 实测：传错直接 `ValueError`（§1.8）|
| **S3-4** | S7 头是 10 字节还是 12 字节 | **请求 10 / 应答 12** | snap7 的两处构造 + tshark 的字段表（§1.2）|
| **S3-5** | 读应答的数据长度按字节还是按位 | **按位**（`len * 8`）| snap7 应答构造逐字为证（§1.3）|
| **S3-6** | `length` 字段是元素个数还是字节数 | **请求项 = 元素个数**；字节数由传输尺寸推导 | snap7 的 `_parse_read_address` 按尺寸换算字节数（§1.5）|
| **S3-7** | 应答数据项之间要不要补齐字节 | **奇数长度的项之间补 `0x00`，最后一项不补** | snap7 应答构造里的显式补零（§1.3）|
| **S3-8** | 协商的 PDU 长度取多少 | **请求里声明 480**（snap7 客户端 `PDURequest` 缺省）；服务端回 **1024**（`tpdu_size=0x0A`）| 两个来源各自的缺省，不强行统一 —— 但**本仓生成的帧**用 480 |
| **S3-9** | 「多守卫」与「掩码」在内核里已实现（P2 落地）| **直接复用**，P3 **不改内核** | Phase 0 的内核升级就是为 P3 准备的 |
| **S3-10** | 白名单概念名沿用 P2 的 `length`/`code`/`address`/`crc`？| **S7 另起一套**：`length`（S7 头 datlg）/ `func`（功能码）/ `area` / `db` / `address`（3 字节地址）/ `return_code` | 概念的**语义**按协议走；内核的 `CONCEPTS` 白名单是**协议无关的**，S7 的概念名在各自的 `mutation.yaml` 里声明即可 |

---

## 4. 模块划分（复用 P0/P2 的内核，一行内核都不改）

```
icsgen/protocols/s7/
├── __init__.py
├── iso.py         — TPKT + COTP（传输层）：build/parse，DT 分片重组
├── s7.py          — S7 头 + 参数块 + 数据块 + USERDATA 的组/子功能
├── item.py        — 地址项（12 字节 item spec）+ 区域码 + 传输尺寸
├── layouts.py     — 布局声明（codec 字段）
├── catalog.yaml   — 操作目录（≥ 60 条覆盖）
├── adapter.py     — 适配器：build / build_response
├── inspect.py     — 帧解析预览（畸形帧显示「解析失败」而非编造值）
└── mutation.yaml  — 变异白名单
```

**内核复用清单**（**全部已存在，P3 只调用**）：

| 内核能力 | 位置 | P3 怎么用 |
|---|---|---|
| 变体规划 | `icsgen/protocols/variants.py` | 直接用（P2 已下沉到协议无关）|
| codec 字段类型 | `icsgen/codec/fields.py` | `uint8` / `uint16` / `uint24`（**S7 地址是 3 字节 —— P2 扩的 `array[T]`/`bitfield` 不够用，见下**）|
| 变异层查表 | `icsgen/codec/mutation.py` | 直接用（多守卫 + 掩码已在 P2 落地）|
| 协议注册表 | `icsgen/protocols/registry.py` | 加 `s7` 一项（与 P2 的 enip 同形）|
| CLI | `icsgen/cli.py` | `--protocol s7` 走已有分支 |

⚠️ **`uint24` 是不是已有类型？** —— S7 地址是 3 字节。**实施前必须核实**
`icsgen/codec/fields.py` 是否有 `uint24`；**没有**的话，加它是**内核变更**，
与「P3 不改内核」冲突 —— **裁定**：若缺 `uint24`，P3 **允许**加这一个类型
（属「加能力、不改行为」，与 Phase 0 的口径一致），并在计划里显式登记。
**这条必须在实施前查清，不能靠猜。**

---

## 5. 操作目录与覆盖条目（≥ 60 的算术）

**变体分配规则**（沿用 P2）：带参数的操作 **3 变体**（normal / boundary /
exception），无参数的 **2 变体**（normal / exception）。

| # | 操作名 | 层 | 功能码 / 组 | 带参数 | 覆盖条目 |
|---|---|---|---|---|---|
| 1 | `s7.read_var` | Job | `0x04` | ✅ | 3 |
| 2 | `s7.write_var` | Job | `0x05` | ✅ | 3 |
| 3 | `s7.read_var_multi` | Job | `0x04` | ✅ | 3 |
| 4 | `s7.write_var_multi` | Job | `0x05` | ✅ | 3 |
| 5 | `s7.request_download` | Job | `0x1A` | ✅ | 3 |
| 6 | `s7.download_block` | Job | `0x1B` | ✅ | 3 |
| 7 | `s7.download_ended` | Job | `0x1C` | ✅ | 3 |
| 8 | `s7.start_upload` | Job | `0x1D` | ✅ | 3 |
| 9 | `s7.upload` | Job | `0x1E` | ✅ | 3 |
| 10 | `s7.end_upload` | Job | `0x1F` | ✅ | 3 |
| 11 | `s7.plc_control` | Job | `0x28` | ✅ | 3 |
| 12 | `s7.plc_stop` | Job | `0x29` | ❌ | 2 |
| 13 | `s7.setup_communication` | Job | `0xF0` | ✅ | 3 |
| 14 | `s7.read_var_userdata` | Userdata | 组 `0x01` | ✅ | 3 |
| 15 | `s7.read_szl` | Userdata | 组 `0x04` / 子 `0x01` | ✅ | 3 |
| 16 | `s7.system_state` | Userdata | 组 `0x04` / 子 `0x02` | ✅ | 3 |
| 17 | `s7.list_blocks` | Userdata | 组 `0x03` / 子 `0x01` | ❌ | 2 |
| 18 | `s7.list_blocks_of_type` | Userdata | 组 `0x03` / 子 `0x02` | ✅ | 3 |
| 19 | `s7.block_info` | Userdata | 组 `0x03` / 子 `0x03` | ✅ | 3 |
| 20 | `s7.set_password` | Userdata | 组 `0x05` / 子 `0x01` | ✅ | 3 |
| 21 | `s7.clear_password` | Userdata | 组 `0x05` / 子 `0x02` | ❌ | 2 |
| 22 | `s7.get_clock` | Userdata | 组 `0x07` / 子 `0x01` | ❌ | 2 |
| 23 | `s7.set_clock` | Userdata | 组 `0x07` / 子 `0x02` | ✅ | 3 |
| 24 | `s7.read_multi_szl` | Userdata | 组 `0x04` / 子 `0x01` | ✅ | 3 |

**合计：24 个操作类型 / 68 条覆盖条目**（20 个带参数 × 3 + 4 个无参数 × 2 =
60 + 8 = **68**）—— **≥ 60 的门槛余量 8 条**。

⚠️ **本清单必须在实施前复核**：每个操作的**参数**（区域码、DB 号、地址、长度、
传输尺寸……）都要有**协议依据**（snap7 的 API 形状 + Wireshark 的字段），
**不许**像 P2 的 `catalog.yaml` 里那样出现**编出来的占位 `default`**（P2 的尾巴
T9-3）。**这是 P3 的硬要求**：每个缺省值都要能说出「它代表什么」。

---

## 6. 变异白名单（S7 的概念）

沿用 P2 的机制（每字段自带锚点 + 守卫；守卫的偏移**相对整帧**）：

| 概念 | 位置 | 宽度 | 说明 |
|---|---|---|---|
| `length` | S7 头 `datlg` 字段 | 2 | 数据长度 |
| `func` | 参数块第 0 字节 | 1 | 功能码 |
| `area` | 地址项的区域码 | 1 | 区域码（DB / M / I / Q …）|
| `db` | 地址项的 DB 号 | 1 | 仅 DB 区有意义 |
| `address` | 地址项的 3 字节地址 | 3 | 区内字节偏移 |
| `return_code` | 应答数据项的第 0 字节 | 1 | 0xFF = 成功 |

**守卫**：S7 报文只在 **TPKT + COTP DT** 的载荷里 → 守卫 = 「整帧第 0 字节是
TPKT 版本 3，且第 5 字节是 COTP DT（`0xF0`）」。**多守卫**能力已在 P2 落地
（内核支持一条字段带多条守卫、全部成立才算成立），P3 **直接用**。

---

## 7. 服务端（snap7）

母规格 §13.3 已定：「`snap7.server`（python-snap7 自带服务端）+ 自研 S7 报文侧校验」。

- **`snap7.server` 负责会话**：COTP 握手、DT 分片重组、S7 请求分发；
  本仓**不重写** ISO-on-TCP 的会话层。
- **本仓负责报文侧校验**：生成的 S7 帧要能被 snap7 的服务端**正确理解** ——
  即「自研编码 → snap7 服务端读出同样的值」，这是 P3 版的交叉校验
  （与 P2 的「自研编码 → Scapy 解出同样的值」同形，但**参照系是真实实现**）。
- `snap7` 是**可选依赖**（`[project.optional-dependencies]` 的 `s7` extra）——
  与 P2 把 scapy 放进基础依赖的做法不同：snap7 拖一个 C 库，只在跑服务端时需要。

---

## 8. 指标与验收（可自动判定）

| # | 指标 | 判定方式 |
|---|---|---|
| 1 | 全套测试通过 | `python -m pytest -q -W error` |
| 2 | **Modbus 产出逐字节不变** | 既有测试 + `tests/test_golden_bytes.py` 黄金快照 |
| 3 | **ENIP 产出逐字节不变** | P2 的黄金字节断言全绿（内核零改动）|
| 4 | 覆盖条目数 ≥ 60 | `icsgen catalog --protocol s7 --count` |
| 5 | 操作类型数 | 与本规格 §5 的清单一致 |
| 6 | **S7 字节序是大端** | 逐字节断言 TPKT/COTP/S7 头的每个字段 |
| 7 | **产出的帧能被 Wireshark 的 s7comm 解析器解对** | tshark `-T fields` 逐字段断言 + **零 expert 告警** |
| 8 | 每个声明的变体都能构建成功 | 遍历 catalog 的 op × 变体，逐个 build + build_response |
| 9 | **与 snap7 服务端互通** | 自研编码的帧被 snap7 读出同样的值 |
| 10 | 畸形帧不编造字段 | inspector 层的字段集断言 |
| 11 | 变异白名单生效 | 白名单定位 + 逐帧比对 |
| 12 | Web 零改动 | 整个 Web 树不出现 `s7` 字样 |
| 13 | CI 配置存在并跑通 | `.github/workflows/ci.yml` |

---

## 9. 非目标

- **不做** S7 的块下载/上传的**完整文件格式**（只做报文层的结构正确）；
- **不做** S7 通信的**加密**（TIA-105 / RFC 2439 的 TLS 变体）；
- **不做** PROFINET（那是 P4）；
- **不做** 与真实 PLC 的对拍（本机没有 S7 抓包样本，§1.7 已记）；
- **不改** 内核（`icsgen/codec/**`、`icsgen/mutate/**`、`icsgen/protocols/variants.py`
  一律不碰）—— 唯一例外是 §4 里那条「若缺 `uint24` 则加它」的待核实项。
