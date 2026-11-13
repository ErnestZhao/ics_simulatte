# icsgen —— ICS 工控协议流量生成器

用开源工控模拟工具生成多协议的操作流量数据包，用于协议开发验证与测试。

## 安装

```bash
python -m pip install -e ".[dev,web]"
```

`web` 组是 Web 界面的运行时依赖（fastapi / uvicorn / jinja2），`dev` 组是测试依赖
（pytest / httpx）。只跑命令行、不开 Web 界面时装 `".[dev]"` 即可。

`s7` 组是 S7 **服务端**（`python-snap7`）的运行时依赖 —— 帧的生成与变异**不依赖**
它，只有跑 `icsgen serve --protocol s7` 和与服务端对拍的互通用例才需要：

```bash
python -m pip install -e ".[dev,web,s7]"
```

## 快速开始

```bash
# 校验场景
icsgen validate scenarios/modbus_demo.yaml

# 生成数据集（pcap + bin + hex + manifest）
icsgen generate scenarios/modbus_demo.yaml -o datasets/demo

# 生成变异数据集
icsgen mutate datasets/demo -o datasets/fuzz --rules all --seed 42

# 查看操作类型目录
icsgen catalog --protocol modbus --count
icsgen ops list --protocol modbus

# 生成 EtherNet/IP + CIP 数据集
icsgen generate scenarios/enip_demo.yaml -o datasets/enip --protocol enip

# 查看 ENIP 的操作类型目录
icsgen catalog --protocol enip

# 生成 S7comm（ISO-on-TCP，TCP 102）数据集
icsgen generate scenarios/s7_demo.yaml -o datasets/s7 --protocol s7

# 查看 S7comm 的操作类型目录（24 个操作类型 / 68 条覆盖条目）
icsgen catalog --protocol s7

# 生成 PROFINET IO 数据集（RT / DCP / PTCP 走二层 EtherType 0x8892，
# RPC / CM 走 UDP 34964 —— 一个场景只有一种传输，故按传输拆成两份）
icsgen generate scenarios/pnio_l2_demo.yaml -o datasets/pnio_l2 --protocol pnio
icsgen generate scenarios/pnio_udp_demo.yaml -o datasets/pnio_udp --protocol pnio

# 查看 PROFINET IO 的操作类型目录（30 个操作类型 / 84 条覆盖条目）
icsgen catalog --protocol pnio
```

### 已支持的协议

| 协议 | 传输 | 操作类型 | 覆盖条目 | 备注 |
|---|---|---|---|---|
| Modbus | TCP / RTU | 41 | 192 | 含 PLC 服务端模拟 |
| EtherNet/IP + CIP | TCP | 48 | 112 | |
| S7comm | TCP（ISO-on-TCP，端口 102） | 24 | 68 | 含 PLC 服务端模拟（snap7 驱动）|
| PROFINET IO | 二层（EtherType 0x8892）/ UDP 34964 | 30 | 84 | RT / DCP / PTCP / RPC-CM，全大端 |

## 产物布局

```
datasets/demo/
├── manifest.json              # 每条产物的 sha256、长度、语义元数据与 pcap 位置
├── legit/modbus_tcp/
│   ├── session.pcap           # 该层下的完整会话，可直接用 Wireshark 打开
│   └── frames/<op>#<n>.bin   # 请求帧（纯协议帧，不含 IP/TCP 头）
│   └── frames/<op>#<n>.hex   # 同上，空格分隔十六进制
│   └── frames/<op>#<n>.resp.bin  # 响应帧
├── abnormal/modbus_tcp/...
└── mutated/modbus_tcp/...     # 带 parent_id 与 mutation 溯源
```

- **`.bin` 是纯协议帧**，不含 IP/TCP 头，便于单元测试逐字节断言。
- **`.pcap` 是完整链路帧**，请求与响应成对连续，保留会话连贯性，便于人工分析与规则引擎回放。
- **TCP 会话是完整的一次连接**：pcap 里含三次握手（`S` / `SA` / `A`）与四次挥手
  （`FA` / `A` / `FA` / `A`），序号严格自洽 —— SYN 与 FIN 各占一个序号，数据段按
  载荷长度推进。串口与 UDP 没有握手。`session` 字段只对 `kind: tcp` 有意义。
- **一次操作 = 一个 Artifact**：请求与响应同属一条记录，manifest 记 `pcap_index` 与 `pcap_resp_index`。
- **`legit` / `abnormal` / `mutated` 三层互不污染**，manifest 记录每条产物的 tier。
- **串口传输的 pcap 用 Linux SLL 记录**，帧体是裸 RTU 字节，与 spec §10 一致。

## 变异引擎

变异以**一次操作**为单位：请求帧与响应帧构成一段会话，规则作用于整段会话。

```bash
icsgen mutate datasets/demo -o datasets/fuzz --rules all --seed 42
```

- 单帧规则（`bit_flip`、`truncate`、`func_code_corrupt` 等 10 条）只改请求帧，响应保持设备对合法请求的正常应答。
- 成对规则作用于整段会话：`duplicate_replay` 在会话末尾重放请求帧，`interleave_frames` 把请求与响应逐字节交错、合并成一帧。
- 变异结果按源数据集 manifest 里记录的链路参数重新封装，进入 `mutated` 层的 `session.pcap`，与其它层结构一致。
- 变异层同样是完整的 TCP 连接：会话形态（握手 / 挥手）随源 manifest 的
  `transport.session` 传递，变异层按同样的形态重建。
- 同一 seed 与同一输入必得同一输出；产物记录 `mutation` 溯源（规则名、seed、偏移、原始哈希）。

## 语义层与变体

同一操作的不同语义形态用 `variant` 表达，而不是拆成不同的操作名：

| 变体 | 语义层 | 说明 |
|---|---|---|
| `normal` | `legit` | 规范内正常值 |
| `boundary` | `legit` | 参数取上界等边界值 |
| `exception` | `abnormal` | 协议异常响应 |
| `illegal_fc` | `abnormal` | 非法或保留功能码 |
| `malformed` | `abnormal` | 长度字段与实际内容不符 |

## PLC 服务端模拟

```bash
# 被动应答，模拟被读取的 PLC
icsgen serve --protocol modbus --transport tcp --port 5020 --role plc

# 主动请求，产出成对的请求/响应会话
icsgen serve --protocol modbus --transport tcp --port 5020 --role client

# S7comm 的 PLC 服务端（snap7 驱动，需先装可选依赖：pip install 'icsgen[s7]'）
icsgen serve --protocol s7 --port 102
```

⚠️ **S7comm 的标准端口是 102 —— 那是特权端口**，普通用户绑不上，要 root（或
`setcap`）。上面的 `--port 102` 是「标准端口」的原貌；**免特权的落脚点是 CLI
默认的 5020**（`icsgen serve --protocol s7 --port 5020`），它不是 S7 的标准端口，
只是本机自测时好用的一个高位端口。

S7 服务端只实现 **plc** 角色（被动应答），且只走 **ISO-on-TCP** 一条传输路径 ——
`--transport serial` 会被明确拒绝。

## Web 交互界面

```bash
python -m pip install -e ".[web]"
icsgen web --host 127.0.0.1 --port 8080
```

传输配置里的 `session` 字段控制会话形态：`full`（默认，握手 + 数据 + 挥手）或
`data`（只发数据段）。**页面不暴露这个开关** —— 默认值即 `full`，要改成 `data`
得在场景 YAML 或配置记录的传输配置里显式写。

浏览器打开 `http://127.0.0.1:8080`，走「选协议 → 选操作 → 填参数与交互数量 → 保存配置 → 生成 → 进度 → 预览 → 下载」全链路：

- **选协议与操作**：协议来自注册表，操作类型来自该协议的 catalog（Modbus 当前 41 个操作类型 / 192 条覆盖条目，ENIP 当前 48 个操作类型 / 112 条覆盖条目，S7comm 当前 24 个操作类型 / 68 条覆盖条目），参数表单按 catalog 的参数 schema 在浏览器端动态生成。
- **交互数量**：每条操作可单独设置重复次数，生成的产物条数 == Σ 数量。
- **配置记录**：保存后**不可修改、不可删除**；每条配置**只能生成一次**，二次生成返回 409。
- **进度**：分「构建帧」与「写盘」两个阶段，完成后可预览每条产物的 hex 与协议字段解析结果。
- **下载**：可下载单个 `.bin` 帧文件，也可打包下载整个数据集 `archive.zip`。

Web 层是库之上的薄壳：生成走 `icsgen.generator.build_dataset`，校验走 `icsgen.spec.loader.validate_operations`，网页产出的字节与 CLI 逐字节一致。记录页 `/records` 列出全部配置与生成记录。

账本与生成目录默认落在 `datasets/web`，用 `--output` 可以换位置。

`--host 0.0.0.0` 会**同时**监听 IPv4 与 IPv6 全地址（asyncio 默认关掉双栈，
所以 Web 层自己造监听套接字）；`--host ::` 造的是一只双栈套接字，IPv4 客户端
以映射地址进来。双栈主机上客户端从哪一族进来都接得住。

从别的机器访问时，端口要能被防火墙与**云安全组**放行 —— 安全组不放行的端口
在外部表现为连接超时，网关常报 502。

一个数据目录（`--output`）应当只由**一个**服务进程使用：多个实例指向同一个目录时，
只有拿到目录锁的那个实例会执行启动孤儿恢复；其余实例仍会写账本，但不会把别的
实例正在跑的任务判成孤儿。

## 扩展新的操作类型

操作类型目录（catalog）是唯一事实源，新增操作不修改框架代码：

1. 在 `icsgen/protocols/<协议>/layouts.py` 中声明字段布局
2. 在 `icsgen/protocols/<协议>/catalog.yaml` 中登记操作名、布局引用与参数 schema

协议要在命令行与 Web 界面里出现，还需要三步：

3. 在 `icsgen/protocols/<协议>/catalog.yaml` 之外补一份 `mutation.yaml`，声明该协议的变异字段位置（没有就写 `crc: null` 之类的空声明）。内核的概念名只有 length / code / address / crc 四个，**装不下**「请求侧与应答侧各一个字段」时（例如 S7 的应答头比请求头多两个字节），给 `ProtocolInfo` 另配一个 `whitelist_loader`（见 `icsgen/protocols/s7/mutation.py`）
4. 在 `icsgen/protocols/registry.py` 里登记一条 `ProtocolInfo`
5. 在 `pyproject.toml` 的 `[tool.setuptools.package-data]` 里带上该协议的 YAML

## 后续阶段

P1 已交付 Modbus TCP/RTU，P2 已交付 EtherNet/IP + CIP（48 个操作类型、112 条覆盖条目），
P3 已交付 S7comm（24 个操作类型、68 条覆盖条目，含 snap7 驱动的 PLC 服务端）。
后续按 P4（Profinet / OPC UA / IEC104）推进，核心抽象不变。
