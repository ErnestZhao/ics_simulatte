"""S7 地址项 —— item spec、区域码与传输尺寸。

本模块只管 S7comm **地址项**（变量规格）这一层：请求项的字节布局、区域码表、
传输尺寸表，以及「传输尺寸 + 元素个数」到字节数的换算。报文层在 `s7.py`，
传输层在 `iso.py`。

事实依据：python-snap7 3.5.0（母规格 §4.2 指定的语义参照系）逐处核实如下：

  · `snap7/datatypes.py` 第 112-122 行 —— 请求项打包（**12 字节**布局）；
  · `snap7/datatypes.py` 第 23-31 行 —— `S7Area`（区域码）；
  · `snap7/datatypes.py` 第 34-48 行 —— `S7WordLen`（传输尺寸）；
  · `snap7/datatypes.py` 第 55-73 行 —— `S7DataTypes.WORD_LEN_SIZE`（宽度表）；
  · `snap7/type.py` 第 92-143 行 —— `WordLen` / `Area` 枚举；
  · `snap7/type.py` 第 146-159 行 —— `SrvArea`（**服务端**那套区域码）；
  · `snap7/server/__init__.py` 第 1596-1617 行 —— 服务端解析同一份 12 字节布局；
  · `snap7/server/__init__.py` 第 941-949 行与第 1009-1017 行 —— 服务端把
    传输尺寸换算成字节数（两处一致）；
  · `snap7/s7protocol.py` 第 181-192 行 —— 读请求的参数块拼装；
  · tshark 4.4.14 的 `s7comm.param.item.area` / `s7comm.param.item.transp_size`
    值表（`tshark -G values`）—— snap7 没列的区域码与尺寸从那里来。

⚠️ **S7 全链路是大端**（网络序）—— 与 ENIP 的小端相反，是本项目最容易写错
的地方。

## 请求项（设计规格 §1.3）

    0x12 | 0x0A | syntax_id(1) | transp_size(1) | count(2) | db(2) | area(1) | addr(3)

  · `0x12` = 变量规格标记，`0x0A` = **其后地址规格的长度 10 字节**
    （语法 1 + 尺寸 1 + 个数 2 + DB 2 + 区域 1 + 地址 3 = 10 ✓）；
  · `syntax_id` = `0x10`（S7ANY）；
  · `count` = 元素**个数**（不是字节数）；
  · `addr` = **3 字节大端**。

  字节依据：snap7 `datatypes.py` 第 112-122 行的
  `struct.pack(">BBBBHHB3s", 0x12, 0x0A, 0x10, word_len, count, db_number, area, addr3)`
  —— 服务端 `server/__init__.py` 第 1612-1614 行用同一个格式解。

  ⚠️ **口径差异（相对设计规格 §1.3 的写法）**：请求项是 **12 字节**，`db` 占
  **2 字节**、地址占 **3 字节**。规格里「db(1)、11 字节」那套与「12 字节」
  自相矛盾 —— 以源码为准，本模块只做 12 字节。黄金值：
  `120a10020004000184000000`（DB1、BYTE、4 个）。

  ⚠️ **地址不做「字节地址 × 8」的换算** —— 那是 snap7 `encode_address`
  （`datatypes.py` 第 92-110 行）按传输尺寸做的换算。本模块的 `address` 是
  **线上原值**，换算留给调用方（布局层）。

  ### 三条地址换算规则（供 Task 5/6 的布局与适配器直接引用）

  换算的**责任在知道 transport_size 的那一层**（Task 5/6 的布局与适配器），
  **不在 `item.py`** —— 本模块的 `address` 是**线上原值**，照给的值写。

  | transport_size | 线上地址 = |
  |---|---|
  | BIT (`0x01`) | **位序号**（= 字节地址 × 8 + 位号）—— snap7 的 BIT 分支（`datatypes.py` 第 99-102 行）对单个 start 是恒等变换 |
  | BYTE / CHAR / WORD / INT / DWORD / DINT / REAL | **字节地址 × 8** |
  | TIMER / COUNTER (`0x1C` / `0x1D`) | **元素序号**（不乘 8）|
  | `0x1E` / `0x1F`（IEC TIMER / IEC COUNTER）| 按 snap7 同一个 `else` 分支：**元素序号**（不乘 8）|

  依据：tshark 把 24 位地址一律当**位地址**解（`address.byte` = addr >> 3、
  `address.bit` = addr & 7），snap7 服务端 `server/__init__.py` 第 1619-1625
  行用同一套还原。

  ⚠️ **DB 号照调用方给的值写**：snap7 客户端对非 DB 区域把 DB 号清零
  （`datatypes.py` 第 119 行），但线上码 `0x85`（实例 DB）同样要带 DB 号，
  故本模块不替调用方清零。

## 区域码（设计规格 §1.4）

区域码是**线上码** —— 与 snap7 的 `Area` 枚举、tshark 的
`s7comm.param.item.area` 一致。

  · snap7 `S7Area`（`datatypes.py` 第 23-31 行）只覆盖 6 个：
    `0x81` PE（过程输入 I）、`0x82` PA（过程输出 Q）、`0x83` MK（标志位 M）、
    `0x84` DB（数据块）、`0x1C` CT（计数器 C）、`0x1D` TM（定时器 T）；
  · 其余来自 tshark：`0x85` DI（实例数据块）、`0x86` L（局部数据）、
    `0x01`（数据记录）、`0x80`（直接外围访问 P）、`0x87`（未知 V）、
    `0x03`/`0x05`/`0x06`/`0x07`（200 系的系统信息 / 系统标志 / 模拟量输入 /
    模拟量输出）、`0x1E`/`0x1F`（200 系的 IEC 计数器 / IEC 定时器）。

  ⚠️ **口径差异**：snap7 服务端的 `register_area` 收的是 `SrvArea`
  （`type.py` 第 146-159 行：PE=0 / PA=1 / MK=2 / CT=3 / TM=4 / **DB=5**；
  服务端在 `server/__init__.py` 第 227-234 行把它映射回 `S7Area`），
  **与线上的 `0x84` 不是一回事**。本模块**只管线上码**，两套之间的换算在
  Task 8（服务端）做。

## 传输尺寸（设计规格 §1.5）

snap7 `S7WordLen`（`datatypes.py` 第 34-48 行）与 tshark 的
`s7comm.param.item.transp_size` 一致的部分：

  `0x01` BIT、`0x02` BYTE、`0x03` CHAR、`0x04` WORD、`0x05` INT、
  `0x06` DWORD、`0x07` DINT、`0x08` REAL、`0x1C` COUNTER、`0x1D` TIMER。

snap7 的枚举里没有、来自 tshark 的：`0x0A` TOD、`0x0B` TIME、`0x0C` S5TIME、
`0x0F` DATE_AND_TIME、`0x20` HS COUNTER。

  ⚠️ **口径差异**：snap7 把 `0x1E` / `0x1F` 叫 `COUNTER_200` / `TIMER_200`
  （S7-200 计数器 / 定时器），tshark 把同一对码叫 `IEC TIMER` /
  `IEC COUNTER` —— **两边对调**。本表按 tshark 的叫法（与本仓 tshark 交叉
  校验的用法一致），但两者的字节宽度口径差异见下。

## 字节宽度（设计规格 §1.5）

`byte_length` 的口径 = **snap7 服务端把传输尺寸换算成字节数的那段代码**
（`server/__init__.py` 第 941-949 行、第 1009-1017 行，两处一致）：

  · BIT → **恒 1 字节**（不乘个数）—— 这一口径只对 `count ≤ 8` 成立，
    真实协议是 `ceil(count/8)`（详见 `byte_length` 的 docstring）；
  · WORD / INT / TIMER / COUNTER → 个数 × 2；
  · DWORD / DINT / REAL → 个数 × 4；
  · 其余（CHAR / TOD / TIME / S5TIME / DATE_AND_TIME / IEC TIMER /
    IEC COUNTER / HS COUNTER）→ 个数 × 1。

  ⚠️ **与 snap7 的宽度表 `S7DataTypes.WORD_LEN_SIZE`
  （`datatypes.py` 第 55-68 行）有三处不一致 —— 服务端实际判的为准**：

  | 传输尺寸 | `WORD_LEN_SIZE` | 服务端实际 | 差在哪 |
  |---|---|---|---|
  | BIT (`0x01`) | 1 字节 × 个数 | **恒 1 字节** | 服务端不乘个数 |
  | `0x1E` / `0x1F` | 2 字节 × 个数 | 个数 × 1 | 服务端把它们落到「其余」那档 |
  | TOD / TIME / S5TIME / DATE_AND_TIME | 表里**没有** | 个数 × 1 | 宽度表会 KeyError |

  另：snap7 3.5.0 **没有** `S7WordLen.bits` 这样的位宽表 —— 字节宽度只有
  `WORD_LEN_SIZE` 这一张（`type.py` 的 `WordLen` 枚举只列名字）。

  ⚠️ snap7 **客户端**与**服务端**对 BIT 的个数处理本身就不一致：客户端按
  「一个位一个字节」算（`client.py` 第 856 行「BIT values are returned as one
  byte per bit」），服务端只读 1 字节。本模块按服务端（线上字节数）算。
"""

from __future__ import annotations

from typing import Any

from icsgen.codec.decoder import decode
from icsgen.codec.encoder import encode
from icsgen.codec.fields import Field

#: 请求项长度（字节）—— 0x12 | 0x0A | 语法 | 尺寸 | 个数(2) | DB(2) | 区域 | 地址(3)
ITEM_LEN = 12

#: 变量规格标记 —— 恒为 0x12
ITEM_SPEC_TYPE = 0x12

#: 其后地址规格的长度 —— 恒为 0x0A（10 字节）
ITEM_SPEC_LEN = 0x0A

#: 语法 ID —— S7ANY（snap7 每处构造都写死它）
SYNTAX_ID_S7ANY = 0x10

#: 传输尺寸 —— BIT（服务端按「恒 1 字节」判，与其余尺寸不同）
TRANSPORT_SIZE_BIT = 0x01

#: 区域码（**线上码**）—— snap7 的 `S7Area`（datatypes.py 第 23-31 行）+
#: tshark 的 `s7comm.param.item.area` 值表。
#: ⚠️ 与 snap7 服务端的 `SrvArea`（DB=5 等）不是同一套 —— 换算在 Task 8 做。
AREA_CODES: dict[int, str] = {
    0x01: "Data record",
    0x03: "System info of 200 family",
    0x05: "System flags of 200 family",
    0x06: "Analog inputs of 200 family",
    0x07: "Analog outputs of 200 family",
    0x80: "Direct peripheral access (P)",
    0x81: "Inputs (I)",
    0x82: "Outputs (Q)",
    0x83: "Flags (M)",
    0x84: "Data blocks (DB)",
    0x85: "Instance data blocks (DI)",
    0x86: "Local data (L)",
    0x87: "Unknown yet (V)",
    0x1C: "S7 counters (C)",
    0x1D: "S7 timers (T)",
    0x1E: "IEC counters (200 family)",
    0x1F: "IEC timers (200 family)",
}

#: 传输尺寸 —— snap7 的 `S7WordLen`（datatypes.py 第 34-48 行）+
#: tshark 的 `s7comm.param.item.transp_size` 值表。
#: ⚠️ `0x1E` / `0x1F` 的叫法 snap7 与 tshark **对调**（见模块 docstring）。
TRANSPORT_SIZES: dict[int, str] = {
    0x01: "BIT",
    0x02: "BYTE",
    0x03: "CHAR",
    0x04: "WORD",
    0x05: "INT",
    0x06: "DWORD",
    0x07: "DINT",
    0x08: "REAL",
    0x0A: "TOD",
    0x0B: "TIME",
    0x0C: "S5TIME",
    0x0F: "DATE_AND_TIME",
    0x1C: "COUNTER",
    0x1D: "TIMER",
    0x1E: "IEC TIMER",
    0x1F: "IEC COUNTER",
    0x20: "HS COUNTER",
}

#: 传输尺寸 → 每个元素的字节宽度 —— 口径照 snap7 服务端
#: （`server/__init__.py` 第 941-949 行、第 1009-1017 行）。
#: **已登记但未单列宽度的**尺寸按 1 字节一个元素算（服务端的「其余」那档）——
#: 注意兜底只对**已登记**的尺寸生效：**未知**的尺寸直接报 ValueError
#: （见 `byte_length`），不会落到这档里。
_TRANSPORT_SIZE_WIDTH: dict[int, int] = {
    0x04: 2,  # WORD
    0x05: 2,  # INT
    0x1C: 2,  # COUNTER
    0x1D: 2,  # TIMER
    0x06: 4,  # DWORD
    0x07: 4,  # DINT
    0x08: 4,  # REAL
}

#: 地址项的字段布局 —— 大端（与 ENIP 的小端相反）。
#: `address` 是 3 字节无符号 —— 用 codec 的 `uint24`。
_ITEM_FIELDS: tuple[Field, ...] = (
    Field("spec_type", "uint8"),
    Field("spec_len", "uint8"),
    Field("syntax_id", "uint8"),
    Field("transport_size", "uint8"),
    Field("count", "uint16"),
    Field("db", "uint16"),
    Field("area", "uint8"),
    Field("address", "uint24"),
)


def _check_int(name: str, value: int) -> None:
    """字段必须是整数 —— 类型不对抛 TypeError，不许漏出 struct.error。

    与 `icsgen/protocols/s7/s7.py` 同一惯例：类型错用 TypeError、取值越界
    用 ValueError（调用方 `except (TypeError, ValueError)` 两种都能抓住）。
    `bool` 是 `int` 的子类，但不是合法的协议字段值 —— 拒掉。
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(
            f"{name}必须是整数，收到 {value!r}（{type(value).__name__}）"
        )


def _check_u8(name: str, value: int) -> None:
    """1 字节字段的取值域 —— 越界要报 ValueError，不能漏出 struct.error。"""
    _check_int(name, value)
    if not 0 <= value <= 0xFF:
        raise ValueError(f"{name}越界：{value}（取值 0..255）")


def _check_u16(name: str, value: int) -> None:
    """2 字节字段的取值域 —— 同上。"""
    _check_int(name, value)
    if not 0 <= value <= 0xFFFF:
        raise ValueError(f"{name}越界：{value}（取值 0..65535）")


def build_item(
    *,
    syntax_id: int = SYNTAX_ID_S7ANY,
    transport_size: int,
    count: int,
    db: int,
    area: int,
    address: int,
) -> bytes:
    """构造 S7 请求项（变量规格）—— 恒 12 字节。

    布局：`0x12 | 0x0A | syntax_id | transport_size | count(2) | db(2) |
    area | address(3)`，**全是大端**。

      · `count` 是元素**个数**（不是字节数）；
      · `address` 是**线上原值**（3 字节大端）—— snap7 那种「字节地址 × 8」
        的换算不在这里做，见模块 docstring；
      · `db` 照给的值写（不对非 DB 区域自动清零）。

    区域码与传输尺寸不在表里就报错 —— 免得拼出一个对端不认的地址项。
    `syntax_id` 只收 S7ANY（`0x10`）：别的语法 ID（tshark 列了 0x11、0x12、
    0x13 …）是**另一种地址项格式**，长度字段不是 0x0A，拼出来的东西对端
    解不出 —— 本模块只实现 S7ANY 这一种。
    """
    _check_u8("语法 ID", syntax_id)
    if syntax_id != SYNTAX_ID_S7ANY:
        raise ValueError(
            f"语法 ID 非法：0x{syntax_id:02X}（本模块只实现 S7ANY ——"
            f"0x{SYNTAX_ID_S7ANY:02X}；别的语法 ID 是另一种地址项格式）"
        )
    _check_u8("传输尺寸", transport_size)
    if transport_size not in TRANSPORT_SIZES:
        raise ValueError(
            f"传输尺寸非法：0x{transport_size:02X}（已知："
            + " / ".join(f"0x{k:02X}" for k in TRANSPORT_SIZES)
            + "）"
        )
    _check_u16("元素个数", count)
    _check_u16("DB 号", db)
    _check_u8("区域码", area)
    if area not in AREA_CODES:
        raise ValueError(
            f"区域码非法：0x{area:02X}（已知："
            + " / ".join(f"0x{k:02X}" for k in AREA_CODES)
            + "）"
        )
    _check_int("地址", address)
    if not 0 <= address <= 0xFFFFFF:
        raise ValueError(f"地址越界：{address}（地址是 3 字节，取值 0..16777215）")

    return encode(
        _ITEM_FIELDS,
        {
            "spec_type": ITEM_SPEC_TYPE,
            "spec_len": ITEM_SPEC_LEN,
            "syntax_id": syntax_id,
            "transport_size": transport_size,
            "count": count,
            "db": db,
            "area": area,
            "address": address,
        },
    )


def parse_item(data: bytes) -> dict[str, Any]:
    """解析 S7 请求项（变量规格），返回字段字典。

    返回的键：`spec_type` / `spec_len` / `syntax_id` / `transport_size` /
    `count` / `db` / `area` / `address` / `item_len`。

      · `item_len` 恒为 12 —— 调用方按它切下一项（参数块里可能连着好几项）；
      · 项之后的字节**不在返回值里** —— 只解前 12 字节。

    ⚠️ 区域码与传输尺寸**不**校验是否在表里 —— 解析面对的是对端发来的
    字节，遇到表外的新码应当照实报出来，而不是把整个参数块判成非法。

    ⚠️ `syntax_id` **原样报出**，本模块只解析 S7ANY —— 别的语法 ID（0x11、
    0x12、0x13 …）是**另一种地址项格式**，它们的地址规格长度不是 0x0A，
    故会在 `spec_len` 校验处报错（不会走到「按 S7ANY 解」的路径上）。
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"地址项必须是字节串，收到 {data!r}（{type(data).__name__}）")
    data = bytes(data)
    if len(data) < ITEM_LEN:
        raise ValueError(f"地址项不足 {ITEM_LEN} 字节：{len(data)}")

    values = decode(_ITEM_FIELDS, data[:ITEM_LEN])
    if values["spec_type"] != ITEM_SPEC_TYPE:
        raise ValueError(
            f"变量规格标记非法：0x{values['spec_type']:02X}"
            f"（应为 0x{ITEM_SPEC_TYPE:02X}）"
        )
    if values["spec_len"] != ITEM_SPEC_LEN:
        raise ValueError(
            f"地址规格长度非法：0x{values['spec_len']:02X}"
            f"（应为 0x{ITEM_SPEC_LEN:02X}）"
        )
    values["item_len"] = ITEM_LEN
    return values


def byte_length(transport_size: int, count: int) -> int:
    """按传输尺寸与元素个数算出字节数。

    口径 = **snap7 服务端**把传输尺寸换算成字节数的那段代码
    （`server/__init__.py` 第 941-949 行、第 1009-1017 行）：

      · BIT → 恒 1 字节（**不乘个数**）；
      · WORD / INT / TIMER / COUNTER → 个数 × 2；
      · DWORD / DINT / REAL → 个数 × 4；
      · 其余 → 个数 × 1。

    ⚠️ 与 snap7 客户端的宽度表 `S7DataTypes.WORD_LEN_SIZE` 有三处不一致
    （BIT、`0x1E`/`0x1F`、TOD 等）—— 详见模块 docstring。**以服务端为准。**

    ⚠️ **BIT 这一口径只对 `count ≤ 8` 成立** —— 真实协议是 `ceil(count/8)`
    （16 个位占 2 字节）。tshark 把请求项里 BIT 项的 `count` 当**位数**解读
    （`count=16` 显示为 `BIT 16`，占 2 字节），而 snap7 **服务端**只读 1 字节。
    本模块维持已裁定的 snap7 服务端口径（裁定 S3-6、规格 §1.5），
    **不**改成 `(count + 7) // 8`。
    """
    _check_u8("传输尺寸", transport_size)
    if transport_size not in TRANSPORT_SIZES:
        raise ValueError(
            f"传输尺寸非法：0x{transport_size:02X}（已知："
            + " / ".join(f"0x{k:02X}" for k in TRANSPORT_SIZES)
            + "）"
        )
    _check_int("元素个数", count)
    if count < 0:
        raise ValueError(f"元素个数越界：{count}（不得为负）")
    if transport_size == TRANSPORT_SIZE_BIT:
        return 1
    return _TRANSPORT_SIZE_WIDTH.get(transport_size, 1) * count
