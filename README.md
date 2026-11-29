# icsgen —— ICS 工控协议流量生成器

用开源工控模拟工具生成多协议的操作流量数据包，用于协议开发验证与测试。

## 安装

直接用 pip：

```bash
python -m pip install -e ".[dev,web,live]"
```

`web` 组是 Web 界面的运行时依赖（fastapi / uvicorn / jinja2），`dev` 组是测试依赖
（pytest / httpx）。只跑命令行、不开 Web 界面时装 `".[dev]"` 即可。

`s7` 组是 S7 **服务端**（`python-snap7`）的运行时依赖 —— 帧的生成与变异**不依赖**
它，只有跑 `icsgen serve --protocol s7` 和与服务端对拍的互通用例才需要：

```bash
python -m pip install -e ".[dev,web,s7]"
```

`live` 组是 **live 抓包流水线**要用的外部协议栈（python-snap7 / asyncua /
bacpypes3 / pycomm3）。构造流水线一条都不依赖它们：缺了哪个，只有那个协议的
live 端点在被用到时报错并指名这个 extra，其余协议照常跑。

### 用 install.sh 安装

仓库根备有一个安装脚本，封装上面的 pip 命令：

```bash
./install.sh                       # 默认等价于 pip install -e ".[dev,web,live]"
./install.sh --extras web          # 只装 web 组
./install.sh --extras none         # 不带任何 extras
./install.sh --reinstall           # 覆盖安装（先卸载已装的 icsgen 再重装）
./install.sh --python python3.12   # 指定解释器
./install.sh --help                # 查看全部选项
```

### 覆盖安装 / reinstall

已装过一次之后再 `pip install -e` 时，site-packages 里残留的旧
`__editable__.icsgen-*.pth` 会让 pip 的**构建隔离子进程**在启动阶段就坏掉，
报出类似下面的错（其实不是 pip 自身的问题）：

```
ModuleNotFoundError: No module named 'json'
ModuleNotFoundError: No module named 'traceback'
ERROR: Failed to build ... when checking if build backend supports build_editable
```

**解法是先卸载再装** —— `--reinstall` 就是把这个动作固化下来（先
`pip uninstall -y icsgen` 清掉残留 `.pth`，再带依赖重装）。两种入口都支持：

```bash
./install.sh --reinstall --extras dev,web,live
icsgen install --reinstall --extras dev,web,live
```

也可以直接用 CLI 子命令安装（与 install.sh 等价，默认 `--extras dev,web,live`）：

```bash
icsgen install                    # 可编辑安装
icsgen install --extras web        # 只装 web 组
icsgen install --reinstall         # 覆盖安装，清掉残留 .pth
```

> 注：`--reinstall` 会**连带依赖一起重装**，但不会强行升级依赖树；要重新解析
> 依赖版本时，卸载后跑一次普通 `pip install -e ".[dev,web,live]"` 即可。

## 快速开始

```bash
# 校验场景
icsgen validate scenarios/modbus_demo.yaml

# 生成数据集（pcap + bin + hex + manifest）。默认走 live：要 root、iproute2
# 与该协议的对端依赖；缺任一前置就报错而不退回构造字节，没权限时显式写
# --mode synthetic（详见下节「生成流水线」）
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

操作类型与覆盖条目数以注册表 catalog 为准：

| 协议 | 传输 | 操作类型 | 覆盖条目 | 备注 |
|---|---|---|---|---|
| Modbus | TCP / RTU | 41 | 192 | 含 PLC 服务端模拟（pymodbus）|
| Omron FINS | TCP / UDP | 29 | 152 | Network Command Set |
| HART-IP | TCP / UDP | 23 | 124 | IEC 62764-1 |
| EtherNet/IP + CIP | TCP | 48 | 112 | |
| PROFINET IO | 二层（0x8892）/ UDP 34964 | 30 | 84 | RT / DCP / RPC-CM，含服务端模拟 |
| S7comm | TCP（ISO-on-TCP，端口 102） | 24 | 68 | 含 PLC 服务端模拟（snap7 驱动）|
| EtherCAT | 二层 | 15 | 60 | IEC 61158 Type 12 |
| IEC 60870-5-104 | TCP（端口 2404） | 22 | 60 | 101 规约的 TCP 载体，含自研受控站 |
| DNP3 | TCP | 16 | 45 | IEEE 1815 |
| BACnet/IP | UDP | 16 | 41 | ASHRAE 135 |
| IEEE C37.118 | TCP / UDP | 11 | 32 | Synchrophasor |
| OPC UA Binary | TCP | 10 | 17 | IEC 62541-6 |

Web 界面与服务端模拟都由**注册表驱动**：协议只要在
`icsgen/protocols/registry.py` 登记，前端会自动暴露，无需改 web 层代码。
二层（l2）协议的**数据集生成**（含 live 抓包）已支持，但 `icsgen serve` 的
服务端模拟目前只服务 tcp / serial。

## 生成流水线：live 与 synthetic

`icsgen generate` 有两条产出字节的路径，用 `--mode` 选。默认是 **`live`**
（以 `icsgen.generator.DEFAULT_MODE` 为唯一事实源）：要的就是真通信抓出来
的那份 pcap，构造流水线只服务 `malformed` / `mutated` 与不需要权限的测试
基线 —— 后者必须显式写 `mode=MODE_SYNTHETIC`（API 里写 `"mode": "synthetic"`）。

- **`live`** —— 在 `ip netns` + veth 拓扑里真起服务端与客户端，让协议栈自己
  握手、自己回异常码，再在服务端侧抓包落盘。pcap 里的 ISN、临时端口、
  pure ACK 与包间时间都是真的，对应产物在 manifest 里标 `provenance: live`。
- **`synthetic`** —— 由本仓 codec 直接构造链路头与字节。`malformed` 变体与
  `icsgen mutate` 的产物**永远**是构造的：真实协议栈不会替你造出一个长度
  字段与实际内容自相矛盾的报文。

```bash
icsgen generate scenarios/modbus_demo.yaml -o datasets/demo --mode live

# 换抓包后端、放宽单条交互的抓包窗口
icsgen generate scenarios/modbus_demo.yaml -o datasets/demo \
    --mode live --capture-backend sniffer --live-timeout 10
```

运行前置：root（或 `CAP_NET_ADMIN` + `CAP_NET_RAW`）、`ip` 命令（iproute2）；
默认的 `--capture-backend tcpdump` 还要本机有 `tcpdump`。`--live-timeout` 是单条
交互的抓包窗口上限（秒），驱动后默认等链路静默 250 ms 再收窗口，慢链路
或大帧把它调高。

**live 前置不满足时直接报错退出，不会静默退回构造字节** —— 否则一份假称
自己是抓包的 pcap 比报错难查得多；只要一份能用的数据集就显式写
`--mode synthetic`。

对端来源按协议分级：Modbus / S7 / OPC UA / BACnet / EtherNet/IP 的客户端走
外部真实栈（pymodbus、python-snap7、asyncua、bacpypes3、pycomm3），DNP3 /
FINS / HART-IP / C37.118 / EtherCAT / PROFINET / IEC 60870-5-104 用本仓自研对端，复用同目录下的
codec。串口 RTU 是唯一例外：pty 不是网络设备，抓包看不到线上字节，因此按
真实收发记录线路字节，`provenance` 标 `live-app-tap` 以区别于纯构造。

真实通信用例带 `live` 标记，需要 netns / veth 与抓包权限：本地全量跑 `pytest -q`，
无权限的环境会自动 skip；CI 主跑只用 `-m "not live"` 卡回归，另有一个协议的冒烟。

live 侧的基线按层分文件，一次跑完约五分钟（15 份演示场景各真跑一遍）：

| 文件 | 考什么 |
| --- | --- |
| `tests/test_live_topology.py` | netns / veth 的建与销、异常回滚、地址占位、无权限时报错 |
| `tests/test_live_capture.py` | 两个抓包后端的 BPF 与就绪屏障、静默窗口切分 |
| `tests/test_live_pairing.py` | 窗口里的方向与包角色归位（含 pure ACK） |
| `tests/test_live_runner.py` | 服务端子进程的就绪协议、起不来时的收尸与管道回收 |
| `tests/test_live_protocols.py` | 12 个协议的 15 份演示场景逐份跑闭环：provenance、逐包口径、字节与方向、tshark 交叉校验 |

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
- **选流水线**：工作台的「生成流水线」面板先报 live 能不能跑（`GET /api/live`），
  缺前置时 live 选项直接禁用。模式**属于这一次生成**，不写进配置记录（配置
  落盘后不可改）；被前置拦下的请求返回 422，不会把那份配置唯一一次的生成名额烧掉。
- **交互数量**：每条操作可单独设置重复次数，生成的产物条数 == Σ 数量。
- **配置记录**：保存后**不可修改、不可删除**；每条配置**只能生成一次**，二次生成返回 409。
- **进度**：分「构建帧」与「写盘」两个阶段，完成后可预览每条产物的 hex 与协议字段解析结果。
- **下载**：可下载单个 `.bin` 帧文件，也可打包下载整个数据集 `archive.zip`。

Web 层是库之上的薄壳：生成走 `icsgen.generator.build_dataset`，校验走 `icsgen.spec.loader.validate_operations`，网页产出的字节与 CLI 逐字节一致。记录页 `/records` 列出全部配置与生成记录。

跑 live 时每个生成任务用 `generation_id` 命名自己的 netns 与 veth，因此多个
任务可并发；代价是单条配置从毫秒级升到秒级，进度的 op 粒度回调不变。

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

## 交付阶段

核心抽象（catalog 驱动 + 分层数据集 + 变异引擎）在各阶段保持不变，逐协议接入：

- **P1** Modbus TCP/RTU
- **P2** EtherNet/IP + CIP
- **P3** S7comm（含 snap7 驱动的 PLC 服务端）
- **P4** DNP3 / BACnet/IP / Omron FINS / IEEE C37.118 / HART-IP
- **P5** PROFINET IO（RT / DCP / RPC-CM，含服务端）/ EtherCAT / OPC UA Binary
- **P6** live 抓包流水线：12 个协议的真实对端 + netns/veth 抓包 + 逐包角色配对
- **P7** IEC 60870-5-104（IEC104，TCP 2404，含自研受控站）
