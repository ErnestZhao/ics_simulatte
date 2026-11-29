"""S7 报文层 —— S7 头、参数块、数据块与 USERDATA。

本模块只管 S7comm 的**报文**本身；传输层（TPKT + COTP）在 `iso.py`，
地址项（item spec / 区域码 / 传输尺寸）在 `item.py` —— 本模块只从那里取
**请求项长度**这一个常量（`ITEM_LEN`），地址项本身不在本模块。
本模块**不依赖** `iso`。

事实依据：python-snap7 3.5.0（母规格 §4.2 指定的语义参照系），逐处核实如下：

  · `snap7/s7protocol.py` 第 20-33 行 —— `S7Function` 功能码枚举；
  · `snap7/s7protocol.py` 第 36-42 行 —— `S7PDUType`（rosctr）枚举；
  · `snap7/s7protocol.py` 第 45-74 行 —— `S7UserDataGroup` / `S7UserDataSubfunction`；
  · `snap7/s7protocol.py` 第 78-100 行 —— `S7_RETURN_CODES`（**21 条**）；
  · `snap7/s7protocol.py` 第 155-192 行 —— 读请求构造（请求头 10 字节）；
  · `snap7/s7protocol.py` 第 291-375 行 —— 写请求构造（请求头 10 字节 + 数据项）；
  · `snap7/s7protocol.py` 第 764-833 行 —— USERDATA 请求的参数块构造；
  · `snap7/s7protocol.py` 第 1082-1110 行 —— USERDATA 续传请求（12 字节）；
  · `snap7/s7protocol.py` 第 1636-1641 行 —— USERDATA 应答参数块「必须正好 12 字节」；
  · `snap7/s7protocol.py` 第 1735-1740 行 —— 数据项长度的分档规则（解析侧）；
  · `snap7/server/__init__.py` 第 844-916 行 —— 应答构造（应答头 12 字节）；
  · `snap7/server/__init__.py` 第 922-980 行 —— 多项读应答（项间补零规则）；
  · `snap7/server/__init__.py` 第 1533-1583 行 —— USERDATA 请求参数块解析；
  · `snap7/server/__init__.py` 第 1654-1660 行 —— 数据项长度的分档规则（解析侧）；
  · `snap7/server/__init__.py` 第 2345-2360 行 —— USERDATA 应答参数块（12 字节）。

⚠️ **S7 全链路是大端**（网络序）—— 与 ENIP 的小端相反，是本项目最容易写错
的地方。头里的每个多字节字段都是大端。

## S7 头（设计规格 §1.2）

    protid(1)=0x32 | rosctr(1) | redid(2) | pduref(2) | parlg(2) | datlg(2)
    [+ errcls(1) errcod(1)]

  · `protid` 恒为 `0x32` —— snap7 每处构造都写死它。
  · **请求头 10 字节 / 应答头 12 字节** —— `errcls`/`errcod` 只在应答里出现。
    依据：snap7 的请求构造是 `struct.pack(">BBHHHH", ...)`（10 字节），
    应答构造是 `struct.pack(">BBHHHHBB", ..., errcls, errcod)`（12 字节）。
    `rosctr` 是 `0x07`（Userdata）时也是 10 字节 —— snap7 的
    `parse_response`（第 1547-1555 行）按 USERDATA / 其余两路分别解 10 / 12 字节。
  · `redid` 恒为 0 —— snap7 构造时写死 `0x0000`。

## 参数块与数据块（设计规格 §1.3）

  · 请求参数块：**功能码(1) + 项数(1) + 各请求项**；
  · 应答参数块：**功能码(1) + 项数(1)**。

  · 应答数据项 = **4 字节头 + 数据**：

        struct.pack(">BBH", return_code, transport_size, length) + data
        #            返回码        传输尺寸      长度

    ⚠️ **长度单位随传输尺寸分档**（见 `build_data_item` 的 `length_unit`）：
    snap7 的**两处解析器**用的是同一档 —— 服务端 `server/__init__.py`
    第 1654-1660 行、客户端 `s7protocol.py` 第 1735-1740 行都是
    传输尺寸 ∈ {0x00, 0x03, 0x06, 0x07, 0x09} 按**字节**计长，
    其余（0x04 / 0x05 …）按**位**计长（`len * 8`）。
    写请求构造（`s7protocol.py` 第 369 行）用的是 {0x03, 0x07, 0x09} ——
    那是上面那档的**子集**（差 0x00 与 0x06，而这两个在写请求里压根不出现），
    故按上面那档做交叉校验不会与写请求构造打架。
    ⚠️ **长度为 0 时不判单位**（两种单位算出的长度都是 0）—— snap7 的错误项
    `struct.pack(">BBH", rc, 0x00, 0)` 就靠这条才造得出来。

    ⚠️ **奇数长度的项之间要补一个 `0x00` 填充字节**（最后一项不补）—— 那是
    **应答构造侧**的规则，本模块**不**实现（由 Task 6 的 `build_response` 负责）。

## USERDATA（rosctr = 0x07，设计规格 §1.6）

线上真实存在的参数块**只有一种**：「UC」8 字节形式 —— snap7 的客户端与服务端
只认这一种（`server/__init__.py` 第 1533-1583 行：`len < 8` 直接放弃解析），
tshark 也能正确解出（`Parameter: (Request) ->(Block functions) ->(List blocks)`）。

| 用途 | 长度 | 字节 | 出处 |
|---|---|---|---|
| 请求（首包） | 8 | `00 01 12 04 11 4X sub 00` | `snap7/s7protocol.py` 第 764-833 行 |
| 续传请求（follow-up） | 12 | `00 01 12 08 12 4X sub seq 00 00 0000` | `snap7/s7protocol.py` 第 1082-1110 行 |
| 应答 | 12 | `00 01 12 08 12 8X sub seq ref last errHi errLo` | `snap7/server/__init__.py` 第 2345-2360 行 |

  · 请求与应答由 `build_userdata_uc_parameters()` / `build_userdata_uc_response_parameters()`
    构造；**续传请求的解析留给 Task 8**（它是多包应答的续问，method 也是 0x12、
    type|group 高半字节仍是 0x4，区别只在 type|group 与后续四个字段）。

  ⚠️ snap7 **客户端** `s7protocol.py` 第 1636-1641 行对 USERDATA 应答参数块
  写死「必须**正好 12 字节**」，否则抛 `S7ProtocolError` —— 所以 Task 8 的
  服务端不能只发 8 字节应答。

另有一处**规格书里的写法**，本仓保留但要知道它的真实地位：

  · **经典 5 字节形式**：type(1)=0x00 | redundancy(1) | group(1) | subfunction(1) | seq(1)
     —— 由 `build_userdata_parameters()` 构造。**snap7 会拒绝**（不足 8 字节，
     回错误项 `81 00 00 00`），**tshark 解不出**（解成
     `Parameter: (Indication) ->(Unknown function group: 0x0a)`）。
     它只保留以兼容规格 §1.6 的**字面描述**，**不得用于任何真实链路**。

组号与子功能号的取值两处一致（snap7 `S7UserDataGroup` /
`S7UserDataSubfunction`）—— 见 `USERDATA_GROUPS` / `USERDATA_SUBFUNCTIONS`；
其中 Programmer 与 Cyclic Data 两组**本仓暂不支持**（snap7 的子功能表里
没有它们的子功能号）—— 见 `USERDATA_UNSUPPORTED_GROUPS`。

## 对拍结论

本模块的黄金字节已于 2026-11-12 与 snap7 3.5.0 逐字节对拍：请求头 10 字节、
应答头 12 字节、`build_parameters`、`build_data_item(0x04)`、
UC 8 字节请求参数块与 12 字节应答参数块 —— 组 × 子功能全组合 9 组。
"""

from __future__ import annotations

import struct

#: 请求项长度（字节）—— 变量规格恒为 12 字节：
#: 0x12 | 0x0A | 语法 | 尺寸 | 个数(2) | DB(2) | 区域 | 地址(3)
#: ⚠️ 这个常量**只在 `item.py` 里定义一份**（`ITEM_LEN`）—— 本模块引用它，
#: 不许再抄一份（两处各写一个 12，改一处就与另一处不一致了）。
from .item import ITEM_LEN

#: 协议标识 —— 恒为 0x32
PROTOCOL_ID = 0x32

#: rosctr（PDU 类型）—— snap7 `S7PDUType`
ROSCTR_JOB = 0x01
ROSCTR_ACK = 0x02
ROSCTR_ACK_DATA = 0x03
ROSCTR_USERDATA = 0x07

#: rosctr → 名称
ROSCTR_NAMES = {
    ROSCTR_JOB: "Job",
    ROSCTR_ACK: "Ack",
    ROSCTR_ACK_DATA: "Ack_Data",
    ROSCTR_USERDATA: "Userdata",
}

#: 请求头长度（字节）—— protid + rosctr + redid + pduref + parlg + datlg
HEADER_LEN_REQUEST = 10

#: 应答头长度（字节）—— 请求头 + errcls + errcod
HEADER_LEN_RESPONSE = 12

#: 数据项长度单位 —— 按**位**计（`len(data) * 8`）
LENGTH_UNIT_BIT = "bit"

#: 数据项长度单位 —— 按**字节**计（`len(data)`）
LENGTH_UNIT_BYTE = "byte"

#: 按**字节**计长的传输尺寸 —— snap7 两处解析器一致的那一档：
#: 服务端 `snap7/server/__init__.py` 第 1654-1660 行、客户端
#: `snap7/s7protocol.py` 第 1735-1740 行都是 {0x00, 0x03, 0x06, 0x07, 0x09}。
#: 写请求构造（`s7protocol.py` 第 369 行）用的 {0x03, 0x07, 0x09} 是它的子集 ——
#: 差的那两个（0x00 NULL、0x06 DWORD）在写请求里压根不出现，故按本档做
#: 交叉校验不会与写请求构造打架。
#:
#: ⚠️ **0x03 是 snap7 与 tshark 的分歧点**：snap7 的**两处解析器**把 0x03 当
#: **字节**计长，本表取 snap7 那一档；**tshark 把 0x03 当「位」计长**。
#: 本仓模拟器**不产 0x03 的数据项**（snap7 服务端的读应答恒用 0x04、USERDATA
#: 用 0x09、错误项用 0x00），故不受这个分歧影响；**真要产 0x03 的数据项时
#: 改用 0x04**（WORD），别踩这条分歧。
BYTE_LENGTH_TRANSPORT_SIZES = frozenset({0x00, 0x03, 0x06, 0x07, 0x09})

#: 功能码（snap7 `S7Function`；tshark 的 `s7comm.param.func` 与之一致，
#: 另列 `0x00` = CPU services）
FUNCTIONS = {
    0x00: "CPU services",
    0x04: "Read Var",
    0x05: "Write Var",
    0x1A: "Request Download",
    0x1B: "Download Block",
    0x1C: "Download Ended",
    0x1D: "Start Upload",
    0x1E: "Upload",
    0x1F: "End Upload",
    0x28: "PI-Service",
    0x29: "PLC Stop",
    0xF0: "Setup Communication",
}

#: **变量规格类**功能码 —— 只有这两个功能码的参数块是「请求项列表」
#: （每项恒 12 字节的变量规格，见 `item.py`）。
#:
#: 其余功能码（0x1A Request Download、0x1B Download Block、0x1C Download
#: Ended、0x1D Start Upload、0x1E Upload、0x1F End Upload、0x28 PI-Service
#: 等）的参数块**各有各的格式**，压根不是项列表 —— 对它们做「项长 = 项数 ×
#: 12」的校验会误伤（例如 0x1A 的参数块是 9 字节的文件标识）。
VARIABLE_SPEC_FUNCTIONS = frozenset({0x04, 0x05})

#: 应答数据项的返回码（snap7 `S7_RETURN_CODES`，**21 条**）
RETURN_CODES = {
    0x00: "Reserved",
    0x01: "Hardware error",
    0x03: "Accessing the object not allowed",
    0x05: "Invalid address",
    0x06: "Data type not supported",
    0x07: "Data type inconsistent",
    0x0A: "Object does not exist",
    0x10: "Invalid block type number",
    0x11: "Block not found in storage medium",
    0x12: "Block already exists",
    0x13: "Block is protected",
    0x14: "Block download without proper block first",
    0x19: "Block download sequence error",
    0x1A: "Insufficient working memory",
    0x1B: "Insufficient load memory",
    0x1C: "Not enough work retentive data (instance DBs)",
    0x1D: "Interface error",
    0x1E: "Delete block refused",
    0x20: "Invalid parameter",
    0x21: "PG resource error (max connections reached)",
    0xFF: "Success",
}

#: USERDATA 组号（snap7 `S7UserDataGroup`）
USERDATA_GROUPS = {
    0x01: "Programmer",
    0x02: "Cyclic Data",
    0x03: "Block Info",
    0x04: "SZL",
    0x05: "Security",
    0x07: "Clock",
}

#: **本仓暂不支持**的 USERDATA 组 —— snap7 的 `S7UserDataSubfunction` 里
#: 没有给 Programmer（0x01）与 Cyclic Data（0x02）两组列出任何子功能号，
#: 故这两组造不出合法参数块。表里留着它们是为了与 snap7 的组表对齐，
#: 但必须标出来 —— 不许让人以为能造。
USERDATA_UNSUPPORTED_GROUPS = frozenset({0x01, 0x02})

#: USERDATA 子功能号（snap7 `S7UserDataSubfunction`）—— 组号 → {子功能号: 名称}
USERDATA_SUBFUNCTIONS = {
    0x03: {
        0x01: "List All",
        0x02: "List Blocks Of Type",
        0x03: "Block Info",
    },
    0x04: {
        0x01: "Read SZL",
        0x02: "System State",
    },
    0x05: {
        0x01: "Set Session Password",
        0x02: "Clear Session Password",
    },
    0x07: {
        0x01: "Get Clock",
        0x02: "Set Clock",
    },
}

#: USERDATA「UC」形式的类型头字节 —— 0x12（snap7 写死）
USERDATA_UC_TYPE_HEADER = 0x12

#: USERDATA「UC」形式的方法字节 —— 0x11 请求 / 0x12 应答
USERDATA_UC_METHOD_REQUEST = 0x11
USERDATA_UC_METHOD_RESPONSE = 0x12

#: USERDATA「UC」形式里 type|group 字节的高半字节（请求）
USERDATA_UC_TYPE_REQUEST = 0x4

#: USERDATA「UC」形式里 type|group 字节的高半字节（应答）
USERDATA_UC_TYPE_RESPONSE = 0x8


def _check_int(name: str, value: int) -> None:
    """字段必须是整数 —— 类型不对抛 TypeError，不许漏出 struct.error。

    为什么类型错用 TypeError、取值越界用 ValueError：前者是「传错了东西」，
    后者是「东西不对」；Python 内置（`int`、`struct` 等）也是这个分法，
    本仓 `icsgen/transport/session.py` 的 `_check_isn` 同样以 TypeError
    报类型错。调用方 `except (TypeError, ValueError)` 两种都能抓住。

    `bool` 是 `int` 的子类，但 `True` 不会是合法的协议字段值 —— 与
    `icsgen/transport/session.py` 一致，把 bool 拒掉。
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(
            f"{name}必须是整数，收到 {value!r}（{type(value).__name__}）"
        )


def _check_rosctr(rosctr: int) -> None:
    """rosctr 只能是 1/2/3/7 —— 别的值是拼错的，不许编出去。"""
    _check_int("rosctr", rosctr)
    if rosctr not in ROSCTR_NAMES:
        raise ValueError(
            f"rosctr 非法：{rosctr}（只能是 "
            + " / ".join(f"0x{k:02X}" for k in ROSCTR_NAMES)
            + "）"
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


def _check_bytes(name: str, value: bytes) -> bytes:
    """数据本体必须是字节串 —— 类型不对抛 TypeError。"""
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError(
            f"{name}必须是字节串，收到 {value!r}（{type(value).__name__}）"
        )
    return bytes(value)


def build_header(
    rosctr: int,
    *,
    pduref: int = 1,
    parlg: int = 0,
    datlg: int = 0,
    errcls: int = 0,
    errcod: int = 0,
) -> bytes:
    """构造 S7 头。

    **请求（Job）与 USERDATA 是 10 字节，应答（Ack / Ack_Data）是 12 字节** ——
    `errcls`/`errcod` 只在应答头里存在。给了请求头一个非零错误类/错误码会
    报错：那两个字节在 10 字节的头里**无处安放**，静默丢弃等于造出一份
    说不出错的报文。

    `redid` 恒为 0（snap7 构造时写死 `0x0000`）。
    """
    _check_rosctr(rosctr)
    _check_u16("PDU 引用", pduref)
    _check_u16("参数长度", parlg)
    _check_u16("数据长度", datlg)
    _check_u8("错误类", errcls)
    _check_u8("错误码", errcod)

    is_response = rosctr in (ROSCTR_ACK, ROSCTR_ACK_DATA)
    if not is_response and (errcls or errcod):
        raise ValueError(
            f"rosctr 0x{rosctr:02X} 的头里没有错误类/错误码字段"
            "（只有 Ack / Ack_Data 的 12 字节头才有）"
        )

    if is_response:
        return struct.pack(
            ">BBHHHHBB",
            PROTOCOL_ID,
            rosctr,
            0x0000,
            pduref,
            parlg,
            datlg,
            errcls,
            errcod,
        )
    return struct.pack(">BBHHHH", PROTOCOL_ID, rosctr, 0x0000, pduref, parlg, datlg)


def parse_header(data: bytes) -> dict:
    """解析 S7 头，返回头字段。

    返回的键：`protid` / `rosctr` / `redid` / `pduref` / `parlg` / `datlg` /
    `errcls` / `errcod` / `header_len`。

    头之后的字节**不在返回值里** —— 调用方按 `header_len` 自己切（TCP 流上
    两帧会粘在一起）。

    请求与 USERDATA 的头里没有错误类/错误码两字节 —— 那两个键一律给 0
    （与 snap7 的 `parse_response` 一致）。
    """
    if len(data) < HEADER_LEN_REQUEST:
        raise ValueError(f"S7 头不足 {HEADER_LEN_REQUEST} 字节：{len(data)}")
    protid, rosctr, redid, pduref, parlg, datlg = struct.unpack(">BBHHHH", data[:HEADER_LEN_REQUEST])
    if protid != PROTOCOL_ID:
        raise ValueError(f"protid 非法：0x{protid:02X}（应为 0x{PROTOCOL_ID:02X}）")
    _check_rosctr(rosctr)

    if rosctr in (ROSCTR_ACK, ROSCTR_ACK_DATA):
        if len(data) < HEADER_LEN_RESPONSE:
            raise ValueError(
                f"S7 应答头不足 {HEADER_LEN_RESPONSE} 字节：{len(data)}"
            )
        errcls, errcod = data[10], data[11]
        header_len = HEADER_LEN_RESPONSE
    else:
        errcls, errcod = 0, 0
        header_len = HEADER_LEN_REQUEST

    return {
        "protid": protid,
        "rosctr": rosctr,
        "redid": redid,
        "pduref": pduref,
        "parlg": parlg,
        "datlg": datlg,
        "errcls": errcls,
        "errcod": errcod,
        "header_len": header_len,
    }


def build_parameters(func: int, item_count: int, items: bytes = b"") -> bytes:
    """构造参数块：功能码(1) + 项数(1) + 各请求项。

    ⚠️ **本函数只用于「请求形态」** —— 请求形态必须**传满** `items`
    （项数与项字节数对得上）。

    ⚠️ **应答形态不要调用本函数** —— 应答的参数块只有「功能码 + 项数」两
    字节（项数恒为实际返回的项数，**没有请求项字节**），而本函数的签名
    **分不清请求与应答**：`items` 为空时项长校验被跳过，于是
    `build_parameters(0x04, 1)` 会产出「项数说 1、实际无项」的 2 字节参数块
    —— 这在应答形态下是对的，在请求形态下是错的，签名无法消解这个歧义。
    应答侧请自己拼 `struct.pack(">BB", func, item_count)`（或用 Task 6 的
    应答构造）。

    ⚠️ **变量规格类功能码的请求项恒为 12 字节**（S7 变量规格：0x12 | 0x0A |
    语法 | 尺寸 | 个数(2) | DB(2) | 区域 | 地址(3)）—— 这条校验**只对
    `VARIABLE_SPEC_FUNCTIONS`（0x04 Read Var / 0x05 Write Var）** 生效，
    因为只有它们的参数块是「项列表」；其余功能码（0x1A Request Download
    等）的参数块不是项列表，不做项长校验（详见该常量的注释）。
    """
    _check_int("功能码", func)
    if func not in FUNCTIONS:
        raise ValueError(
            f"功能码非法：0x{func:02X}（已知："
            + " / ".join(f"0x{k:02X}" for k in FUNCTIONS)
            + "）"
        )
    _check_u8("项数", item_count)
    items = _check_bytes("请求项", items)
    if (
        func in VARIABLE_SPEC_FUNCTIONS
        and items
        and len(items) != item_count * ITEM_LEN
    ):
        raise ValueError(
            f"变量规格类功能码 0x{func:02X}（{FUNCTIONS[func]}）的请求项数与"
            f"项字节数不符：项数 {item_count}、项字节 {len(items)}"
            f"（S7 请求项恒为 {ITEM_LEN} 字节）"
        )
    return struct.pack(">BB", func, item_count) + items


def build_data_item(
    return_code: int,
    transport_size: int,
    data: bytes,
    *,
    length_unit: str = LENGTH_UNIT_BIT,
) -> bytes:
    """构造应答数据项：返回码(1) + 传输尺寸(1) + 长度(2) + 数据。

    ⚠️ **长度单位随传输尺寸分档** —— 这一档必须与 snap7 对齐，否则是
    **静默错帧**（不报错、不告警，对端按另一档切片只拿到 1/8 的数据）：

      · `length_unit="byte"`（按字节，`len(data)`）—— 用于传输尺寸
        ∈ {0x00, 0x03, 0x06, 0x07, 0x09}；
      · `length_unit="bit"`（按位，`len(data) * 8`）—— 用于其余传输尺寸
        （0x04 / 0x05 …）。

    那档尺寸集合取自 snap7 的**两处解析器**（服务端
    `snap7/server/__init__.py` 第 1654-1660 行、客户端 `snap7/s7protocol.py`
    第 1735-1740 行）—— 两处一致，都是 {0x00, 0x03, 0x06, 0x07, 0x09}。
    写请求构造（`s7protocol.py` 第 369 行）用的是 {0x03, 0x07, 0x09}，那是
    上面那档的**子集**（差 0x00 与 0x06，而这两个在写请求里压根不出现），
    故按上面那档做校验不会与写请求构造打架。

    声明的单位与传输尺寸对不上时**报 ValueError** —— 不许静默造出错帧。

    ⚠️ **长度为 0 时不做单位交叉校验** —— 长度是 0 时「按位」与「按字节」
    算出来的长度**都是 0**，单位无从体现，报错只会挡住合法报文。典型例子
    是 snap7 的**错误项**：`struct.pack(">BBH", rc, 0x00, 0)` —— 传输尺寸
    0x00 属「按字节计长」那一档，而 0x00 的数据项长度恒为 0，故它必须能
    用默认的 `length_unit='bit'` 构造出来（两种单位产出的字节完全相同）。

    ⚠️ 本函数**不**做项间补零：奇数长度的项之间要补 `0x00`、最后一项不补，
    那是**应答构造侧**的规则（由 Task 6 的 `build_response` 负责）。
    """
    _check_u8("返回码", return_code)
    _check_u8("传输尺寸", transport_size)
    data = _check_bytes("数据", data)
    if length_unit not in (LENGTH_UNIT_BIT, LENGTH_UNIT_BYTE):
        raise ValueError(
            f"长度单位非法：{length_unit!r}（只能是 "
            f"{LENGTH_UNIT_BIT!r} / {LENGTH_UNIT_BYTE!r}）"
        )
    byte_sized = transport_size in BYTE_LENGTH_TRANSPORT_SIZES
    # 长度为 0 时单位无从体现（两种单位算出的长度都是 0）—— 不做交叉校验。
    if data:
        if length_unit == LENGTH_UNIT_BYTE and not byte_sized:
            raise ValueError(
                f"传输尺寸 0x{transport_size:02X} 按 snap7 的规则是按「位」计长，"
                f"不能声明为 {LENGTH_UNIT_BYTE!r}；请显式传 `length_unit='bit'`"
            )
        if length_unit == LENGTH_UNIT_BIT and byte_sized:
            raise ValueError(
                f"传输尺寸 0x{transport_size:02X} 按 snap7 的规则是按「字节」计长，"
                f"不能声明为 {LENGTH_UNIT_BIT!r}；请显式传 `length_unit='byte'`"
            )

    if length_unit == LENGTH_UNIT_BYTE:
        length = len(data)
        max_bytes = 0xFFFF
        unit_name = "字节"
    else:
        length = len(data) * 8
        max_bytes = 0xFFFF // 8
        unit_name = "位"
    if len(data) > max_bytes:
        raise ValueError(
            f"数据项过长：{len(data)} 字节（长度字段只有 2 字节且按{unit_name}计，"
            f"上限 {max_bytes} 字节）"
        )
    return struct.pack(">BBH", return_code, transport_size, length) + data


def _check_userdata(group: int, subfunction: int) -> None:
    """组号与子功能号必须是表里的组合 —— 子功能号在组之间是重复的。"""
    _check_int("USERDATA 组号", group)
    _check_int("USERDATA 子功能号", subfunction)
    if group not in USERDATA_GROUPS:
        raise ValueError(
            f"USERDATA 组号非法：0x{group:02X}（已知："
            + " / ".join(f"0x{k:02X}" for k in USERDATA_GROUPS)
            + "）"
        )
    if group in USERDATA_UNSUPPORTED_GROUPS:
        raise ValueError(
            f"USERDATA 组号 0x{group:02X}（{USERDATA_GROUPS[group]}）本仓暂不支持"
            "—— snap7 的子功能表里没有这一组的子功能号"
        )
    if subfunction not in USERDATA_SUBFUNCTIONS.get(group, {}):
        raise ValueError(
            f"USERDATA 子功能号非法：组 0x{group:02X}（{USERDATA_GROUPS[group]}）"
            f"下没有 0x{subfunction:02X}"
        )


def build_userdata_parameters(
    group: int,
    subfunction: int,
    *,
    seq: int = 0,
    redundancy_id: int = 0,
) -> bytes:
    """构造 USERDATA 的**经典 5 字节**参数块。

    布局：type(1)=0x00 | redundancy(1) | group(1) | subfunction(1) | seq(1)。

    ⚠️ **这不是线上形态** —— snap7 的客户端与服务端只认「UC」8 字节形式
    （见 `build_userdata_uc_parameters`）：不足 8 字节直接放弃解析，tshark 也
    解不出（解成 `Unknown function group`）。本函数只保留以兼容规格 §1.6 的
    **字面描述**，**不得用于任何真实链路**。
    """
    _check_userdata(group, subfunction)
    _check_u8("冗余标识", redundancy_id)
    _check_u8("序列号", seq)
    return struct.pack(">BBBBB", 0x00, redundancy_id, group, subfunction, seq)


def build_userdata_uc_parameters(group: int, subfunction: int, *, data_ref: int = 0) -> bytes:
    """构造 USERDATA 的**「UC」8 字节**参数块 —— snap7 用的那一种。

    布局：0x00 | 0x01 | 0x12 | len | method | type|group | subfunction | data_ref

      · 第 3 字节是类型头 `0x12`；
      · 第 4 字节的长度 = 其后跟着的字节数（请求是 4 字节）；
      · 第 5 字节是方法：请求 `0x11`、应答 `0x12`；
      · 第 6 字节是 type|group —— 高半字节是类型（请求 `0x4`），低半字节是组号；
      · 第 8 字节是 data_ref（初始请求给 0）。

    黄金字节见 snap7 `s7protocol.py` 第 807-817 行（List Blocks Of Type 请求：
    `00 01 12 04 11 43 02 00`）。
    """
    _check_userdata(group, subfunction)
    _check_u8("data_ref", data_ref)
    type_group = (USERDATA_UC_TYPE_REQUEST << 4) | group
    # 长度字节 = 其后跟着的字节数：method + type|group + subfunction + data_ref
    length = 4
    return struct.pack(
        ">BBBBBBBB",
        0x00,
        0x01,
        USERDATA_UC_TYPE_HEADER,
        length,
        USERDATA_UC_METHOD_REQUEST,
        type_group,
        subfunction,
        data_ref,
    )


def build_userdata_uc_response_parameters(
    group: int,
    subfunction: int,
    *,
    seq: int = 0,
    data_ref: int = 0,
    last_data_unit: int = 0,
    error_code: int = 0,
) -> bytes:
    """构造 USERDATA 的**「UC」12 字节应答**参数块 —— snap7 服务端发的那一种。

    布局：`00 | 01 | 12 | 08 | 12 | 8X | sub | seq | ref | last | errHi | errLo`

      · 第 3 字节是类型头 `0x12`，第 4 字节的长度恒为 `0x08`（其后 8 字节）；
      · 第 5 字节是方法 `0x12`（应答）—— 请求是 `0x11`；
      · 第 6 字节是 type|group —— 高半字节 `0x8`（应答），低半字节是组号；
      · 第 7 字节是序列号，第 8 字节是数据单元引用，第 9 字节是末块标志；
      · 末尾两字节是错误码（高字节在前）。

    ⚠️ **必须正好 12 字节** —— snap7 客户端 `s7protocol.py` 第 1636-1641 行
    写死这个长度，少一个字节就抛 `S7ProtocolError`（8 字节的应答参数块必被拒）。

    字节依据：`snap7/server/__init__.py` 第 2345-2360 行。

    📌 同长度的**续传请求**（多包应答的续问，`s7protocol.py` 第 1082-1110 行）
    布局相同，但 method 也是 `0x12`、type|group 高半字节仍是 `0x4`（请求），
    且 data_ref 落在序列号那一字节 —— 它的**解析**留给 Task 8。
    """
    _check_userdata(group, subfunction)
    _check_u8("序列号", seq)
    _check_u8("数据单元引用", data_ref)
    _check_u8("末块标志", last_data_unit)
    _check_u16("错误码", error_code)
    type_group = (USERDATA_UC_TYPE_RESPONSE << 4) | group
    return struct.pack(
        ">BBBBBBBBBBBB",
        0x00,
        0x01,
        USERDATA_UC_TYPE_HEADER,
        0x08,
        USERDATA_UC_METHOD_RESPONSE,
        type_group,
        subfunction,
        seq,
        data_ref,
        last_data_unit,
        (error_code >> 8) & 0xFF,
        error_code & 0xFF,
    )
