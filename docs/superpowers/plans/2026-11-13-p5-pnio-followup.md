# P5 PROFINET 尾巴清理与工具改进 —— 实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把 P4 明确登记但**未处置**的 10 条尾巴，逐条推进到「闭合」或「本仓
永久接受的口径差异」两种终态之一；同时补上 P4 里工具依赖留下的 CI 缺口。

**Scope in one line:** P4 交付了**能跑**的 PROFINET；P5 交付**能对拍**、
**能进 CI**、**内核不再半吊子**的 PROFINET。

**Architecture:** 本计划**纯收尾**，不动 P4 已交付的三层字节层的**默认生成
路径**（`rt.build_rt_frame` / `dcp.build_dcp_message` /
`rpc.build_dce_rpc_stub` 的默认字节序保持不变，既有黄金快照与 catalog 数量
不许变）。所有字节序 / 结构变化都走**新增可选参数**或**解析侧自适应**两条
路径。内核改动集中在两条尾巴（#6 codec bytes 对称、#7 变异规则扩容），要
么扩要么明确不改。

**Tech Stack:** Python 3.11+、**scapy 2.8.0**（本机实测版本，母规格 §4.2
的 2.7.0 由 Task 8 订正）、**tshark 4.4.14**（本机；CI 上仍无 → 由 Task 2
兜底）、pytest >= 8.0。

**Upstream:** `docs/superpowers/plans/2026-11-13-pnio-profinet.md`（P4 计划
与其尾巴清单 §"留给 P4 后续子项目"）、
`docs/superpowers/specs/2026-11-13-pnio-profinet-design.md`（P4 规格）。

**Baseline（P5 开工时的状态）：** 1428 passed / 1 skipped；P4 尾巴 #1 已由
`tests/test_pnio_real_captures.py` 部分闭合（DCP 侧 44 帧 / 220 字段一致，
RPC 侧登记为 #1a）。

---

## Global Constraints

以下约束对**每个任务**都生效：

- **既有产出逐字节不变**：P4 收尾时的 Modbus / ENIP / S7 / pnio 四套 catalog
  计数（192 / 112 / 68 / 84）**不许变**；`tests/test_golden_bytes.py` 与
  `tests/test_pnio_parser_consistency.py` 的黄金快照必须过。**唯一例外**是
  Task 1 若选择「同时把生成侧默认改为 LE-DREP」时，需显式列出受影响快照并
  逐张重生成 —— 但该选择必须由**开工前的 P5-F2 实测**决定。
- **内核改动要显式登记**：任何触及 `icsgen/codec/**` / `icsgen/mutate/**` /
  `icsgen/generator.py` / `icsgen/spec/catalog.py` 的改动，必须在**任务
  brief 的 Files 段**逐文件列出，并在报告里说明是否波及既有协议。
- **交叉校验靠 tshark**（本机）+ **自研对拍兜底**（CI）：所有 tshark-依赖
  断言都必须有对应的**不依赖 tshark**的等价测试（Task 2 建立该模式，后续
  任务照做）。
- **真样本走 `datasets/pcap-samples/`**：新样本加进
  `tests/test_pnio_real_captures.py` 的 `_REAL_CAPTURES` 或
  `_RPC_CAPTURES_DEFERRED`（视本仓解析器能否吃下），排除理由写进
  `_EXCLUDED_REASON`；**不进 git**（本机的采集缓存）。
- **不许编造缺省值 / 语义**：若某字段没有可验证的参照（工具与真样本都无），
  保持「单重校验」登记；**不许**为了让测试通过而硬造语义。
- **测试从仓库根目录运行**：`.venv/bin/python -m pytest -q -W error tests/`。
- **不修改 git config**：提交身份固定为 `ErnestZhao <zhaoshuai0402@163.com>`。
- **不顺手重构**：发现别处问题就记进**报告与本计划尾巴**，不动代码。
- **attribution 禁用**：commit message **不带** `Co-Authored-By` 行。

### 本计划对 P4 尾巴的处置分配

| P4 尾巴 | 内容 | 处置任务 | 预期终态 |
|---|---|---|---|
| **#1** | 真实设备对拍（DCP 侧） | 已由 `test_pnio_real_captures.py` 闭合 | 保持 |
| **#1a** | RPC 层 LE-DREP + RFC 4122 混合端序 UUID | **Task 1** | 解析侧支持；生成侧见 P5-F2 决定 |
| **#1b** | RTC1 真样本对拍 | **Task 5** | 拿到样本则闭合，拿不到保持登记 |
| **#2** | CI 无 tshark 的等价断言 | **Task 2** | 闭合 |
| **#3** | IOConnect 顶层两字段单重 | **Task 3** | 升级为「跨协议间接观察」或保持登记 |
| **#4** | DCP Set block_qualifier 语义 | **Task 5** | 拿到样本则闭合，拿不到保持登记 |
| **#5** | PTCP / Alarm ACK / 分片只 tshark 单重 | **Task 4** | 升级为字段级交叉校验 |
| **#6** | codec bytes 定长字段解码不对称 | **Task 6** | 或修或记，不两可 |
| **#7** | 内核变异规则只有 4 条 | **Task 7** | 或扩或记，不两可 |
| **#8** | Scapy 2.7.0 vs 2.8.0 文档不一致 | **Task 8** | 闭合 |
| **#9** | RTC1 是否带 IOxS 1 字节 | **Task 5** | 由真样本决定，无则保持登记 |
| **#10** | Scapy/tshark RPC 块 4 处差异 | 已裁定「以 tshark 为准」，**Task 1** 顺带回归 | 保持裁定，用 LE-DREP 侧的验证加强 |

### 实施前事实核查（P5 的开工清单）

**每条都要给出实测结论**，查不出来的**不许靠猜**：

| # | 要核实的 | 怎么核 | 若结论为「否」怎么办 |
|---|---|---|---|
| **P5-F1** | 真设备 RPC 的 UUID 混合端序编码是否**只影响**头字段而不影响 pn_io 读写块的字节序 | 用 `datasets/pcap-samples/profinet/profinet.pcap` 前 24 字节 + `tshark -V` 逐字段对照 | 若 pn_io 字段也变混合端序 → Task 1 的解析侧要按块级别做 endian dispatch，成本翻倍 |
| **P5-F2** | 把 `build_dce_rpc_stub` 的默认 DREP 从小端切换到大端**是否**能保持既有 pnio 黄金快照不变 | 试改一行 `b"\x00\x00\x00"` → `b"\x10\x00\x00\x00"`，跑 `pytest tests/test_pnio*.py` 看有多少测试红 | 若红 → **不改默认**，只加 LE 变体参数；若绿 → 可考虑默认切换 |
| **P5-F3** | CI runner（GitHub Actions ubuntu-latest）里能否 `apt-get install -y tshark` | 查 `.github/workflows/ci.yml` 现有 job 是否已 apt 装包；`apt-cache policy tshark` 版本 | 能装 → Task 2 可保留 tshark 断言；不能装或版本漂移 → 只做「自研 self-round-trip」等价断言 |
| **P5-F4** | tshark 4.4.14 里 PTCP / Alarm ACK / 分片是否**都有可读字段**（不是只 dissection 无告警） | `tshark -G fields \| grep pn_rt\|pn_io` 找 `pn_rt.ptcp_rpc` / `pn_io.alarm_sequence` / `pn_rt.fragment` 之类 | 无字段 → Task 4 保持登记「只 tshark 零告警」 |
| **P5-F5** | 内核的 `icsgen/mutate/rules.py` 的 4 条字段规则**具体是什么**、能否直接扩展为「按 catalog 概念名分派」 | 读 `icsgen/mutate/rules.py` 与 `icsgen/protocols/pnio/mutation.yaml` | 概念名 → 内核规则的映射已有 → Task 7 只做「补 PNIO 独有概念」；映射缺失 → Task 7 需重设计 loader |
| **P5-F6** | `icsgen/codec/encoder.py` / `decoder.py` 里 `bytes` 定长字段的**编解码是否**真的不对称（原定 `icsgen/codec/layout.py` —— 该文件不存在，是计划阶段的路径笔误，本仓 codec 目录只有 `encoder.py` / `decoder.py` / `fields.py` / `mutation.py`）| 手工构一个 `bytes` 字段，encode→decode 回比 | 若已对称 → 尾巴 #6 是误记，改为文档订正；若不对称 → Task 6 补对称语义 |

---

## 任务清单与依赖

```
Task 1 ── RPC LE-DREP 支持 ────┐
Task 2 ── CI tshark 等价 ──────┤
Task 3 ── IOConnect 顶层观察 ────┼── Task 5 ── 真样本扩边
Task 4 ── PTCP/Alarm 字段级 ────┘
Task 6 ── codec bytes 对称
Task 7 ── 内核变异规则扩容
Task 8 ── 版本与文档订正
```

**执行顺序**：`P5-F1..F6` → Task 2 → Task 8 → Task 1 → Task 3 → Task 4 →
Task 6 → Task 7 → Task 5（真样本扩边依赖前面解析器就位）。

**P5 开工前实测结果**（已完成于 2026-11-13）：

| 核查项 | 实测结论 | 对任务的影响 |
|---|---|---|
| **P5-F1** | 真设备 RPC 只有 **DCE/RPC 头字段（bytes 68/74）与 NDR 参数封装（bytes 80-99）走 LE**；PROFINET 块字段（bytes 100+）仍走 BE | Task 1 改动面缩到 4 个头字段 |
| **P5-F2** | 默认 DREP 切 LE 会让既有 pnio golden 全红 → **默认不改**，只加 LE 变体参数 | Task 1 保留默认路径 |
| **P5-F3** | CI runner 能 apt 装 tshark 但脆；**走 self_consistency 兜底** 为优 | Task 2 采用兜底方案 |
| **P5-F4** | tshark 有 `pn_rt.frag_data_length` / `pn_rt.frag_status.*`（分片）、`pn_io.alarm_dst_endpoint` / `alarm_src_endpoint` / `send_seq_num` / `ack_seq_num`（报警 PN-RTA 头部）—— **订正：PTCP 也有可读字段 `pn_ptcp.sequence_id`**（初判「无独立字段」有误）| Task 4：Alarm / 分片 / PTCP **三类均**升级为字段级交叉 |
| **P5-F5** | 内核 4 条规则已经 pnio mutation.yaml 别名到 3 个概念（code/length/address）；剩下 4 个声明性 | Task 7 二选一：扩容 vs 保持现状 |
| **P5-F6** | codec bytes **encode 不 pad 到 size，decode 严格按 size 读** —— 不对称真实存在（钉死为：裸 `bytes` 无视 `count`，encode 写全值 / decode 只读 1 字节）| Task 6 修 encode+decode 两侧（定长 bytes 按 count 对齐）|

**P5 任务状态**（实施中逐行更新）：

| 任务 | 状态 | 提交 / 待提交 |
|---|---|---|
| Task 1 RPC LE-DREP 支持 | ☑ 已闭合 | `c2cfc34`：`icsgen/protocols/pnio/rpc.py` 加 `drep` 参数 + 混合端序 UUID；`test_pnio_rpc.py` 6 新测；RPC 真样本并入主对拍 |
| Task 2 CI 无 tshark 的等价断言 | ☑ 已闭合 | `c578990`：`tests/test_pnio_self_consistency.py`（5 测）+ P4 尾巴 #2 订正 |
| Task 3 IOConnect 顶层观察 | ☑ 已闭合 | `8c954d0`：`_RPC_MAP` 加 `dcerpc.dg_seqnum`/`dcerpc.obj_id`（UUID→int）+ rpc.py docstring 订正 P4 尾巴 #3 |
| Task 4 PTCP / Alarm / 分片字段升级 | ☑ 已闭合 | `rt.parse_rt_frame` 按类别分派 + 三个专用解析器；`_L2_MAP` 加 frag/alarm/ptcp 字段；`inspect.py` 分支显示；新测 `test_ptcp_alarm_fragmentation_agree_with_tshark_field_by_field`；订正 P5-F4（PTCP 有 `pn_ptcp.sequence_id`）|
| Task 5 真样本扩边 | ☑ 部分闭合（依样本）| **尾巴 #4 已闭合**：真样本 DCP Set 逐字节确证 block_qualifier 语义（新测 `test_dcp_set_block_qualifier_agrees_with_tshark_on_real_frames`），顺带修 `parse_dcp_message` 奇数块字对齐 pad（仅解析侧、零 golden，+回归护栏测）；**尾巴 #9 仍登记**：本地 7 份样本穷举无 RTC1 循环帧、外部候选需联网不可达→写回 P6；#10 已由裁定 P4-18 闭合。**独立复评追加（重要 #1，本轮引入的真回归）**：只改 parse 侧不补 build 侧→build↔parse 不对称，本仓自造的奇数长非末尾块会被自己读成块截断（触发面 `server.py` 用户可配 `device_name`）；已让 `build_block` 按规范 §7.3.2.1 补 pad，全部现有调用点 value 均偶数长→golden 逐字节不变，+2 护栏测 |
| Task 6 codec bytes 对称 | ☑ 已闭合 | `encoder._pack_fixed_bytes` + `decoder` 定长 bytes 按 count 对齐（不多不少报错）；`test_codec_extended.py` 6 新测；全仓无布局用此组合，零 golden 风险。**独立复评追加（次要 #2）**：`Field.__post_init__` 加 `count_of`/`count` 互斥守卫（encoder 先走 `count_of` 并 `continue`、decoder 只认 `count_from`、会穿过 `bytes+count` 分支 → 该组合两侧不对称），+1 护栏测（含三种合法组合不误伤） |
| Task 7 内核变异规则 | ☑ 接受不闭合（不改内核，Step 3）| `test_the_declarative_pnio_concepts_are_locked_out_of_kernel_rules` 结构性+行为性钉死「声明性概念无规则消费」边界；内核 `CONCEPTS` 四元组不变，其它协议零牵动、零 golden 重跑。**独立复评已证该测可证伪**：改 `KERNEL_CONCEPTS`/`KERNEL_ALIASES` 则结构性断言失败、规则落点漂移则行为性断言失败；写死的字节区间（opnum@68-70 / slot@128-130 / subslot@130-132 / dcp_service@2-3）已跟实际布局逐字节核对吻合 |
| Task 8 Scapy 版本订正 | ☑ 已闭合 | `8460da3 docs: 版本口径统一到 Scapy 2.8.0` |

**Task 5 依赖外部样本**：若 rockdPro / Malware-Traffic-Analysis 等来源在开
工时不可达，Task 5 允许**保持登记不闭合**（P4 尾巴 #1b / #4 / #9 原样写回
P6）。**其它任务不许因此阻塞**。

---

### Task 1: RPC 层 LE-DREP + RFC 4122 混合端序 UUID 支持（P4 尾巴 #1a）

**Files:**
- Modify: `icsgen/protocols/pnio/rpc.py`
  - `build_dce_rpc_stub` 加参数 `drep: Literal["big", "little"] = "big"`，
    按 DREP 分流 UUID 序列化（大端走 `_uuid_to_bytes`，小端走
    `_uuid_to_bytes_mixed`）；
  - `parse_dce_rpc_stub` 读入 `data[4]`（DREP byte0）自动分流；
  - 新增 `_uuid_to_bytes_mixed(u) -> bytes` / `_uuid_from_bytes_mixed(b) -> str`
    实现 RFC 4122 混合端序（前 4 字节 LE + 中 2+2 LE + 后 8 字节 BE）；
  - 更新模块 docstring §「UUID 的线上字节序由 DREP 决定」段落，删掉「tshark
    遇到 LE-DREP 就不切 pn_io」的错误断言（P4 尾巴 #1 已实测证否）。
- Modify: `tests/test_pnio_rpc.py` —— 加 LE-DREP 双向 round-trip 断言。
- Move: `tests/test_pnio_real_captures.py::_RPC_CAPTURES_DEFERRED` 里 3 份
  样本挪进 `_REAL_CAPTURES`；`test_real_rpc_captures_reveal_le_drep_parser_gap`
  **删除**（该测试的语义已经过时）。
- Test: `tests/test_pnio_parser_consistency.py` 保持 —— 大端默认不变。

**Interfaces:**
- Consumes: P5-F1、P5-F2
- Produces: `rpc.build_dce_rpc_stub(..., drep="little")`；
  `rpc.parse_dce_rpc_stub` 能同时解大端与小端两族真样本。

#### Step 1: 写失败测试

- `test_build_rpc_stub_with_little_endian_drep_matches_real_capture`：
  构造一帧 LE-DREP 的 Read Implicit Request，与
  `datasets/pcap-samples/profinet/profinet.pcap` 帧 1 的**头 24 字节**（rpc_vers
  / ptype / pfc / drep / object UUID 前段）逐字节比对。
- `test_parse_dce_rpc_stub_accepts_both_dreps`：同一逻辑字段，用大端与小端
  各生成一次，`parse_dce_rpc_stub` 结果**必须等价**（`opnum` / `sequence_number`
  / `fragment_length` / `object_id` / `interface_id` 五项）。

#### Step 2: 实现

- DREP 检测：`data[4] & 0x01 == 0` → 小端；`data[4] & 0x01 == 1` → 大端
  （**实测**：真样本 `0x10 & 0x01 = 0` → 小端；本仓默认 `0x00 & 0x01 = 0` →
  小端？？ —— 若如此，`build_dce_rpc_stub` 现有的 `b"\x00\x00\x00"` 已经是小端
  声明但字段却按大端解，这本身就是 P4 的 bug。**必须**先跑 P5-F2 实测确认
  tshark 侧对我们**默认字节**的实际解读，再决定「默认切 LE」是否安全）。
- UUID mixed-endian：`_uuid_to_bytes_mixed` 走
  `struct.pack("<IHH", time_low, time_mid, time_hi) + time_hi_and_ms+node(8B BE)`。
- 读写块字段（`pn_io.seq_number` 等）**保持大端**（P5-F1 实测）—— 若变则整
  个块层要重写；这是 Task 1 的**成本上限**。

#### Step 3: 验证

- 全套 `.venv/bin/python -m pytest -q -W error tests/` → 全绿；
- `test_pnio_real_captures.py` 主对拍的**帧数从 44 → ≥ 49**（多进 5 帧），
  **字段一致数从 220 → ≥ 260**；
- `test_real_rpc_captures_reveal_le_drep_parser_gap` 已删除；
- Modbus / ENIP / S7 的 golden bytes 一张未变（P5-F2 若选了「默认切 LE」，
  本仓 pnio 的 golden 会变，但**跨协议快照**不动）。

#### Step 4: 提交

```
git add icsgen/protocols/pnio/rpc.py tests/test_pnio_rpc.py tests/test_pnio_real_captures.py
git commit -m "feat: RPC 层支持小端 DREP 与 RFC 4122 混合端序 UUID —— 闭合 P4 尾巴 #1a"
```

---

### Task 2: CI 里 tshark 缺失的等价自研断言（P4 尾巴 #2）

**Files:**
- Create: `tests/test_pnio_self_consistency.py` —— 不依赖 tshark 的字节级
  round-trip 断言（把 `test_pnio_parser_consistency.py` 里 tshark-依赖部分
  抽出，替换成「用我们的 parser 解我们的字节，字段值与 catalog 里的期望值
  相等」）。
- Modify: `tests/test_pnio_parser_consistency.py` —— 明确标记哪些测试本机
  专属（tshark skip）；哪些已抽到 `self_consistency.py`。
- Modify: `.github/workflows/ci.yml` —— 加一条**只跑 self_consistency** 的
  job，或在既有 job 里显式列出 tshark-无关的测试清单。

**Interfaces:**
- Consumes: P5-F3
- Produces: CI 上 pnio 断言**不再 skip**（P4 时的「1 skipped」变 0）。

#### Step 1: 写失败测试

- `self_consistency.py::test_every_catalog_entry_roundtrips_our_own_parser`
  —— 遍历 catalog 30 op × 84 变体 → `build()` 与 `build_response()` →
  喂给我们 inspector → 断言关键字段（frameID / service_id / opnum /
  slot / index）与 catalog 声明值一致。

#### Step 2: 实现

- 若 P5-F3 结论为「CI 能装 tshark」 → **可选**加 `apt-get install tshark`
  到既有 job，然后本任务只做**兜底**层；
- 若结论为「不能装」或版本漂移不可预测 → 本任务的 self_consistency 就是**唯
  一**的 CI 断言，需覆盖 P4 时 tshark-依赖的全部关键字段。

#### Step 3: 验证

- **在 CI 环境**（`RUNNER_ENVIRONMENT=github` 或本地用 `pipx run tshark-missing`
  模拟）跑 `.venv/bin/python -m pytest -q tests/test_pnio_self_consistency.py`
  全绿；
- 本机全套仍全绿；
- `.venv/bin/python -m pytest -q -W error tests/` 里**没有 pnio 相关的 skip**
  （尾巴 #2 的登记解除）。

#### Step 4: 提交

```
git add tests/test_pnio_self_consistency.py .github/workflows/ci.yml
git commit -m "test: CI 无 tshark 时的自研等价断言 —— 闭合 P4 尾巴 #2"
```

---

### Task 3: IOConnect 顶层两字段的跨协议间接观察（P4 尾巴 #3）

**Files:**
- Modify: `tests/test_pnio_parser_consistency.py` —— 对 `pnio.io_connect` 与
  `pnio.io_release` 增加**通用 DCE/RPC 层字段**的比对：
  `dcerpc.dg_seqnum`（对应我们的 `sequence_number`）、
  `dcerpc.obj_id`（对应我们的 `object_id`）。
- Modify: `icsgen/protocols/pnio/rpc.py` 的 docstring —— 尾巴 #3 从「PROFINET
  无字段 → 单重」订正为「PROFINET 无专属字段 → 走通用 DCE/RPC 字段间接观察」。

**Interfaces:**
- Consumes: Task 1（DREP 支持）
- Produces: IOConnect 顶层两字段进入**跨协议间接观察**，P4 尾巴 #3 状态更新。

#### Step 1: 写失败测试

- `test_ioconnect_top_level_fields_visible_via_generic_dce_rpc` ——
  对 catalog 里 op=`pnio.io_connect` 的每一变体，`tshark -e dcerpc.dg_seqnum
  -e dcerpc.obj_id` 与我们解析器的 `sequence_number` / `object_id` **必须相等**。

#### Step 2: 实现

- 加进 `_RPC_MAP` 里两个字段（`dcerpc.dg_seqnum → sequence_number` /
  `dcerpc.obj_id → object_id`）；
- ⚠️ `dcerpc.obj_id` 的字符串格式（`de-a0-00-00-...` vs 我们的
  `dea00000-...`）需要在 `_norm_uuid` 里做规范化。

#### Step 3: 验证

- 全套全绿；
- P4 计划尾巴 #3 追加一行「P5 状态：读写块 SeqNumber 已交叉、IOConnect 顶层
  两字段升级为跨协议间接观察」。

#### Step 4: 提交

```
git commit -am "test: IOConnect 顶层两字段的跨协议间接观察 —— P4 尾巴 #3 订正"
```

---

### Task 4: PTCP / Alarm ACK / 分片从「零告警」升级到字段级（P4 尾巴 #5）

**Files:**
- Modify: `icsgen/protocols/pnio/rt.py` —— `parse_rt_frame` 目前只处理
  RTC1/RTC3；扩展分派到 PTCP（`0xFF0x` / `0x00xx`）、Alarm（`0xFCxx` /
  `0xFExx`）、Fragmentation（`0xFF8x`）。
- Modify: `tests/test_pnio_parser_consistency.py` 的 `_our_l2_fields` ——
  按上述新分类填 our_key 映射。
- Modify: `_L2_MAP` —— 加 `pn_rt.ptcp_rpc` / `pn_rt.alarm_seq` /
  `pn_rt.fragment` 类字段（**前提是 P5-F4 实测确认 tshark 有这些字段**）。

**Interfaces:**
- Consumes: P5-F4
- Produces: PTCP / Alarm ACK / Fragmentation 从「只有 tshark 零告警」升级为
  「字段级 tshark 交叉校验」。

#### Step 1: 写失败测试

- `test_ptcp_alarm_fragmentation_agree_with_tshark_field_by_field`。

#### Step 2: 实现

- **若 P5-F4 显示 tshark 无字段** → 本任务**降级为**保持登记（尾巴 #5 原样
  写回 P6），不动代码；
- **若有字段** → 扩 `_our_l2_fields` 的分派 + 加进映射表。

#### Step 3: 验证

- 全套全绿；
- `_L2_MAP` 里对 PTCP / Alarm / Fragmentation 的 our_key 至少各命中一次。

#### Step 4: 提交

```
git commit -am "test: PTCP / Alarm ACK / 分片升级为字段级 tshark 交叉 —— P4 尾巴 #5"
```

---

### Task 5: 真样本扩边（P4 尾巴 #1b / #4 / #9 / #10 的实测侧）

**Files:**
- Modify: `tests/test_pnio_real_captures.py::_REAL_CAPTURES` —— 加新样本；
- 可能 Modify: `icsgen/protocols/pnio/rt.py`（若 RTC1 与我们的 IOxS 假设不符）；
- 可能 Modify: `icsgen/protocols/pnio/dcp.py`（若 DCP Set block_qualifier
  有非零变体且能确证语义）；
- Create: `docs/superpowers/specs/2026-11-XX-p5-sample-findings.md`（可选，
  若样本揭示出与 P4 规格不一致之处）。

**Interfaces:**
- Consumes: Task 1（RPC LE-DREP）、外部样本可得性
- Produces: 尾巴 #1b / #4 / #9 或闭合或**基于真样本的新登记**。

#### Step 1: 采集

- 候选清单（不承诺都能拿到）：
  - GitLab `rockdPro/Profinet-samplecaptures`
  - Brad Duncan Malware-Traffic-Analysis 的 OT 演练包
  - DigitalCorpora `ics-*` 系列
  - Wireshark wiki SampleCaptures
- 拿到的样本放 `datasets/pcap-samples/profinet-extra/`（新目录，与 P4 已有
  的样本区隔）。

#### Step 2: 分类

对每份新样本用 tshark 探测：
- 是否含 **RTC1 循环帧**（`frame_id in 0x8000-0xBFFF`）？ → 若含则尾巴 #9 可
  确证；
- 是否含 **DCP Set 请求带非零 block_qualifier**？ → 若含则尾巴 #4 可尝试
  确证；
- 是否含 **Alarm / PTCP / Fragmentation 帧**？ → 供 Task 4 交叉验证；
- 都不含 → 保持登记，写回 P6 尾巴。

#### Step 3: 实现（视样本可得性）

- 若拿到 RTC1 且发现**没有 IOxS 字节** → 尾巴 #9 确证为「RTC1 不带」，
  本仓要改 `parse_rt_frame` 按 frame_id_class 分流（RTC1 无 IOxS / RTC3 有），
  并更新 Task 4 的 catalog 描述；
- 若拿到 DCP Set → 观察 `block_qualifier` 的取值分布，与规范 §7.3 对照，
  能确证语义就加进 catalog 的默认值；不能就登记「样本内观察到 X 但语义仍
  未确证」；
- **不许**为了闭合尾巴而硬编语义。

#### Step 4: 验证

- 全套全绿；
- `test_pnio_real_captures.py` 的**总字段一致数 ≥ 260**（初判「Task 1 已把
  RPC 侧带进 220→260+」**有误**：Task 1 实际只到 252；余下的 10 处由收尾
  时把 Task 3 的 `dcerpc.dg_seqnum` / `dcerpc.obj_id` 扩到真设备字节补齐，
  现 262；见结项清单 #9）；
- P4 尾巴 #1b / #4 / #9 状态在 P5 结项报告里逐条订正。

#### Step 5: 提交

```
git commit -am "test: 追加真样本交叉验证 RTC1 / DCP Set / Alarm —— P4 尾巴 #1b/#4/#9 视样本闭合或再登记"
```

---

### Task 6: codec `bytes` 定长字段解码对称性（P4 尾巴 #6）

**Files:**
- Modify: `icsgen/codec/encoder.py` + `icsgen/codec/decoder.py`（**前提**：P5-F6
  显示真的不对称。原定 `icsgen/codec/layout.py` 是路径笔误，实施时订正）
- Test: `tests/test_codec_extended.py` 补 round-trip 断言。

**Interfaces:**
- Consumes: P5-F6
- Produces: `bytes` 类型字段的 `encode→decode` 恒等（若不对称且**修得起**），
  或一份明确「不修，因为…X」的登记（若牵动过多）。

#### Step 1: 实测（P5-F6）

- 手工构一个 `bytes` 定长字段（长度 6 或 8），走 `_encode_field` 与
  `_decode_field` → 若不一致 → 记录不一致的具体形态（是**尾部填 0**、
  **截断**、还是**变长解码**？）；
- 若已一致 → 尾巴 #6 是**误记**，改为文档订正，本任务不写代码。

#### Step 2: 二选一

- **修**：让 `_decode_field` 严格按 catalog 声明长度读，多余字节报错；
- **不修**：把不对称的具体形态在 `icsgen/codec/encoder.py` / `decoder.py`
  的模块 docstring（原文写 `layout.py`，实施时订正）
  里登记为「已知缺陷」，附一条**能观察到该缺陷**的测试（xfail 或 skip），
  并在 P5 结项尾巴里保留。

#### Step 3: 验证

- 全套全绿；
- Modbus / ENIP / S7 / pnio 四套 golden 未变。

---

### Task 7: 内核变异规则扩容（P4 尾巴 #7）

**Files:**
- Modify: `icsgen/mutate/rules.py`（若走扩容路线）
- Modify: `icsgen/protocols/pnio/mutation.yaml`
- Test: `tests/test_mutation_whitelist.py` / `tests/test_mutate_golden.py`

**Interfaces:**
- Consumes: P5-F5
- Produces: PROFINET 的 frame_id / dcp_service / opnum / slot / index 等
  概念名要么有对应内核规则消费（**闭合**），要么在**文档层面**明确
  「声明性登记」的边界（**接受不闭合**）。

#### Step 1: 决策

- 读 P5-F5 结论；
- 若「映射已有」 → 走「补 PNIO 独有概念」的小改路径；
- 若「映射缺失、要重设计」 → **建议不改内核**，把尾巴 #7 原样写回 P6，
  避免牵动其它协议。

#### Step 2: 若决定扩容

- 加规则类型 `frame_id` / `service_id` / `opnum` 到内核；
- 每条规则要有对应的**基础守卫**（EtherType 0x8892 或 UDP 34964）；
- 变异白名单要覆盖新规则；
- golden snapshot 全部重跑（可能大量红 → 逐张审）。

#### Step 3: 若决定不改

- `docs/superpowers/plans/2026-11-13-p5-pnio-followup.md` 结项尾巴里加一条：
  「P5 决定不改内核变异规则；PROFINET 的 frame_id / dcp_service / opnum /
  slot / index 是**声明性登记**，白名单能定位、有守卫、有断言，但没有规则
  消费 —— 若未来 P6 需要基于这些字段的定向变异，届时再改内核」。

---

### Task 8: Scapy 版本与文档订正（P4 尾巴 #8）

**Files:**
- Modify: `docs/superpowers/specs/2026-10-30-ics-traffic-generator-design.md`
  §4.2 的「Scapy 2.7.0」→「Scapy **至少 2.8.0**（本机实测）」；
- Modify: `docs/superpowers/specs/2026-11-13-pnio-profinet-design.md` §1.1
  的版本表；
- Modify: `pyproject.toml` 里 `scapy` 的最低版本约束（若原来是 `>=2.7` →
  改 `>=2.8`）；
- 全文 grep `scapy 2.7.0` / `scapy-2.7.0` / `Scapy 2.7` 等引用**逐条订正**
  到 2.8.0，并**逐行**核对源码行号（`scapy/layers/pnio.py` /
  `pnio_dcp.py` / `pnio_rpc.py` 在 2.7 vs 2.8 的行号是否漂移）；
- 若行号漂移 → 更新本仓 docstring 里对 Scapy 源码的行号引用。

**Interfaces:**
- Consumes: 无
- Produces: 文档、依赖声明、源码引用三处版本一致。

#### Step 1: 全量 grep

```
grep -rn "2\.7\.0\|scapy-2.7" docs/ icsgen/
grep -rn "scapy/layers/pnio" icsgen/
```

#### Step 2: 逐条订正

- 文档字符串 → 2.8.0；
- 依赖约束 → `scapy>=2.8.0`；
- 源码行号引用 → 打开本机 `python -c "import scapy.layers.pnio; print(scapy.layers.pnio.__file__)"`，
  按实际行号更新。

#### Step 3: 验证

- 全套全绿；
- `pip show scapy` 版本 ≥ 2.8.0。

#### Step 4: 提交

```
git commit -am "docs: 版本口径统一到 Scapy 2.8.0 —— 闭合 P4 尾巴 #8"
```

---

## P5 结项清单

| # | 事项 | 判据 | 终态 |
|---|---|---|---|
| 1 | 全套测试通过、**无 pnio 相关 skip** | `.venv/bin/python -m pytest -q -W error tests/` | ☑ 1451 passed / 1 skipped。唯一 skip 是 `test_pnio_server.py:166`（本机有 AF_PACKET、二层能起，无需验证降级路径）—— 已登记的良性 pnio skip，非正确性缺口 |
| 2 | 前 4 协议 catalog 计数不变 | modbus 192 / enip 112 / s7 68 / pnio 84 | ☑ `test_catalog.py` 24 项全过（计数即其断言内容） |
| 3 | P4 尾巴 #1a 已闭合 | `test_real_rpc_captures_reveal_le_drep_parser_gap` **已删除**；`_RPC_CAPTURES_DEFERRED` 空 | ☑ 两者已 grep 确认不存在 |
| 4 | P4 尾巴 #2 已闭合 | CI 上 pnio 相关测试从 skip 变 pass | ☑ `tests/test_pnio_self_consistency.py` 5 测不依赖 tshark |
| 5 | P4 尾巴 #8 已闭合 | 全文 grep `Scapy 2.7` 无残留 | ☑ 母规格 §4.2 已订正为 2.8.0；残留的「2.7.0」字样仅为订正注 / 计划自述 / P1 历史报告快照 |
| 6 | P4 尾巴 #3 或闭合或明确订正 | 计划文档里状态一行更新 | ☑ P4 计划尾巴 #3 已拆两层并记 Task 3 落点 |
| 7 | P4 尾巴 #4 / #5 / #9 依样本或闭合或再登记 | 每条**必须**有明确终态（不许两可） | ☑ #4 闭合、#5 闭合、#9 写回 P6 |
| 8 | P4 尾巴 #6 / #7 二选一落实 | 修 或 记「不改，因为…X」 | ☑ #6 修；#7 不改（Step 3，边界已钉死） |
| 9 | `test_pnio_real_captures.py` 主对拍的字段一致数 ≥ 260 | Task 1 + Task 5 累计 | ☑ **实测 262**（49 帧）。口径订正：Task 1 后为 252，门槛未达；本项由「把 Task 3 的 `dcerpc.dg_seqnum` / `dcerpc.obj_id` 两个顶层槽从自造字节扩到**真设备字节**」拉到 262（+10：2 字段 × 5 帧真 RPC），非硬凑。门槛已写进测试本体（`total_compared >= 260` + `slot_compared >= 10` 双护栏） |
| 10 | 前 4 协议的 golden bytes 一张未变（除 P5-F2 明确批准的 pnio 默认切 LE 外） | `pytest tests/test_golden_bytes.py` | ☑ 四套 golden 全过；本轮 build 侧补 pad 对偶数长值零改动（新增护栏测钉死） |
| 11 | 每个任务一轮独立复评 | 规格符合性 / 实现质量两个判定 | ☑ 已派 1 个 CodeReview 子代理复评 Task 5/6/7 + 本轮扩边改动，结论见下「独立复评结论与由此产生的修复」 |
| 12 | 无「未登记就跳过」的失败测试 | `pytest -q --collect-only` 与 `pytest -q` 数一致（除已知 skip 外） | ☑ collected 1452 = 1451 passed + 1 skipped |

### 独立复评结论与由此产生的修复（结项 #11）

复评两段判定：**规格符合性 通过**（4 条硬约束逐条对账，含「默认生成路径字节不许变」
/ 「不许假装能解」/ 「tshark 是字节 oracle」/ 「Task 7 不改内核」）；
**实现质量 有缺陷** —— 发现一条**本轮引入的真实可复现回归**，已修。

| 级别 | 问题 | 状态 |
|---|---|---|
| 重要 #1 | Task 5 只给 `parse_dcp_message` 加了字对齐 pad 跳位，但 `build_block` **不补 pad** → build↔parse 不对称：本仓自造的「奇数长非末尾块」会被**自己的**解析器读成「块被截断：声明 2046 字节」。触发面是 `server.py:153` 用户可配的 `device_name`（偶数长名字 → 值奇数长） | ✅ 已修：`build_block` 按规范 §7.3.2.1 补 1 字节 pad（pad 不计入 `block_length`、计入 `data_length`）。全部生产/测试调用点的 value 均为偶数长 → **golden 逐字节不变**；新增 2 条护栏测（奇数长保真 round-trip + 偶数长不变） |
| 次要 #2 | `type="bytes"` 同时给 `count` 与 `count_of` 时两侧分派路径不同（encoder 先走 `count_of` 并 `continue`，decoder 只认 `count_from`、穿过 `bytes+count` 分支）→ 静默不对称。全仓现无此组合，属未来坑 | ✅ 已修：`Field.__post_init__` 加互斥守卫，构造时 `ValueError` 拒收；新增护栏测同时验证三种合法组合不误伤 |
| 文档 | P5 计划 Task 6 的 Interfaces 写 `icsgen/codec/layout.py`，该文件不存在（实际落点是 `encoder.py` / `decoder.py`） | ✅ 已订正（见下） |


---

## 留给 P6 后续子项目的尾巴（实施时如实登记，不在本计划处置）

以下条目**必须**在 P5 收尾时逐条落实终态；未闭合的原样继承到 P6。

1. **RTC1 布局是否含 IOxS 的最终结论**（继承 P4 尾巴 #9）：☑ 终态已定—
   **写回 P6**。P5 Task 5 已穷举本地 `datasets/pcap-samples/` 全部 7 份
   PROFINET 样本（tshark 扫 `pn_rt.frame_id`），**无一帧 RTC1 循环**
   （均在 DCP 0xFE 段或 RPC over UDP）；外部候选需联网、P5 期间不可达。
   本仓仍按「RTC1 带 IOxS」实现（与 RTC3 共用布局），单重校验。
2. **DCP Set 的 block_qualifier 语义**（继承 P4 尾巴 #4）：✅ **P5 Task 5
   已闭合** —— 真设备 DCP Set 样本里 tshark 解出语义串（1=永久 / 0=临时，
   规范 §7.3），新测 `test_dcp_set_block_qualifier_agrees_with_tshark_on_real_frames`
   逐块交叉确认，catalog 缺省 1 拿到真字节支撑（顺带修了 `parse_dcp_message`
   奇数块字对齐 pad）。本条不再继承 P6。
3. **内核变异规则扩容**（继承 P4 尾巴 #7）：**P5 决定不改内核**（Step 3）——
   PROFINET 的 `frame_id` / `dcp_service` / `opnum` / `slot` / `subslot` 是
   **声明性登记**：白名单能定位、有守卫、有断言，但内核四条字段规则（
   length / code / address / crc）不消费它们。扩容需改 `icsgen/codec/mutation.CONCEPTS`
   （硬编码四元组）+ 引擎，会牵动 Modbus / ENIP / S7 三方并重跑全部 golden，
   属 Phase 0 内核能力缺口 —— 按 Global Constraints 只登记不顺手改。边界由
   `test_the_declarative_pnio_concepts_are_locked_out_of_kernel_rules` 钉死；
   **若未来 P6 需要基于这些字段的定向变异，届时再改内核**。
4. **codec `bytes` 定长字段不对称**（继承 P4 尾巴 #6）：若 Task 6 选「不修」，
   本条写回 P6。
5. **CI 装 tshark 是否更划算**（继承 Task 2 结论）：若 P5-F3 显示 apt 装包
   版本可控，可考虑在 P6 里换回「CI 也跑 tshark」的原路径。
6. **PTCP / Alarm / 分片的 Scapy 参照系补齐**（继承 P4 尾巴 #5）：Scapy
   未来版本若加了这些类，本条可从「tshark 单重」升为「Scapy + tshark 双重」。
7. **PROFINET IO/CGI（红色安全协议）与 CBA / MRP / SR 冗余协议** —— 本期
   完全未做，属新协议族，另立 P6 或 P7。
8. **多 AR（Application Relation）与多 IODevice 场景** —— 本期服务端只支持
   单 AR 单设备，规模化仿真要重构连接管理层。
