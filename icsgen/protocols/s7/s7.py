"""S7 报文层 —— S7 头、参数块、数据块与 USERDATA。

本模块只管 S7comm 的**报文**本身；传输层（TPKT + COTP）在 `iso.py`，
地址项（item spec / 区域码 / 传输尺寸）不在本模块。本模块**不依赖** `iso`。

事实依据：python-snap7 3.5.0（母规格 §4.2 指定的语义参照系），逐处核实如下：

  · `snap7/s7protocol.py` 第 20-33 行 —— `S7Function` 功能码枚举；
  · `snap7/s7protocol.py` 第 36-42 行 —— `S7PDUType`（rosctr）枚举；
  · `snap7/s7protocol.py` 第 45-74 行 —— `S7UserDataGroup` / `S7UserDataSubfunction`；
  · `snap7/s7protocol.py` 第 78-100 行 —— `S7_RETURN_CODES`（**21 条**）；
  · `snap7/s7protocol.py` 第 155-192 行 —— 读请求构造（请求头 10 字节）；
  · `snap7/s7protocol.py` 第 291-375 行 —— 写请求构造（请求头 10 字节 + 数据项）；
  · `snap7/s7protocol.py` 第 764-833 行 —— USERDATA 请求的参数块构造；
  · `snap7/server/__init__.py` 第 844-916 行 —— 应答构造（应答头 12 字节）；
  · `snap7/server/__init__.py` 第 922-980 行 —— 多项读应答（项间补零规则）；
  · `snap7/server/__init__.py` 第 1533-1583 行 —— USERDATA 请求参数块解析。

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

        struct.pack(">BBH", return_code, transport_size, len(data) * 8) + data
        #            返回码        传输尺寸      长度（按「位」计）

    ⚠️ **长度按位计**（`len * 8`），不是按字节 —— 照抄 snap7 服务端的应答
    构造（`server/__init__.py` 第 903 行）。

    ⚠️ **奇数长度的项之间要补一个 `0x00` 填充字节**（最后一项不补）—— 那是
    **应答构造侧**的规则，本模块**不**实现（由 Task 6 的 `build_response` 负责）。

    ⚠️ **USERDATA 的数据项按「字节」计长度**（传输尺寸 `0x09`），不是按位 ——
    见 `build_data_item` 的说明。

## USERDATA（rosctr = 0x07，设计规格 §1.6）

参数块有两种形态，**都是线上真实存在的**，选错就与对端不通：

  1. **经典 5 字节形式**：type(1)=0x00 | redundancy(1) | group(1) | subfunction(1) | seq(1)
     —— 由 `build_userdata_parameters()` 构造。
  2. **「UC」8 字节形式**：0x00 | 0x01 | 0x12 | len | method | type|group | subfunction | data_ref
     —— 由 `build_userdata_uc_parameters()` 构造，**snap7 的客户端与服务端
     只认这一种**（`server/__init__.py` 第 1533-1583 行：`len < 8` 直接放弃解析）。
     真实 CPU 的 SZL / 块信息请求也走这一种。

组号与子功能号的取值两处一致（snap7 `S7UserDataGroup` /
`S7UserDataSubfunction`）—— 见 `USERDATA_GROUPS` / `USERDATA_SUBFUNCTIONS`。
"""

from __future__ import annotations

import struct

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


def _check_rosctr(rosctr: int) -> None:
    """rosctr 只能是 1/2/3/7 —— 别的值是拼错的，不许编出去。"""
    if rosctr not in ROSCTR_NAMES:
        raise ValueError(
            f"rosctr 非法：{rosctr}（只能是 "
            + " / ".join(f"0x{k:02X}" for k in ROSCTR_NAMES)
            + "）"
        )


def _check_u16(name: str, value: int) -> None:
    """2 字节字段的取值域 —— 越界要报 ValueError，不能漏出 struct.error。"""
    if not 0 <= value <= 0xFFFF:
        raise ValueError(f"{name}越界：{value}（取值 0..65535）")


def _check_u8(name: str, value: int) -> None:
    """1 字节字段的取值域 —— 同上。"""
    if not 0 <= value <= 0xFF:
        raise ValueError(f"{name}越界：{value}（取值 0..255）")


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

    应答的参数块只有前两字节（项数恒为实际返回的项数，没有请求项）。
    """
    if func not in FUNCTIONS:
        raise ValueError(
            f"功能码非法：0x{func:02X}（已知："
            + " / ".join(f"0x{k:02X}" for k in FUNCTIONS)
            + "）"
        )
    _check_u8("项数", item_count)
    return struct.pack(">BB", func, item_count) + items


def build_data_item(return_code: int, transport_size: int, data: bytes) -> bytes:
    """构造应答数据项：返回码(1) + 传输尺寸(1) + 长度(2) + 数据。

    ⚠️ **长度按「位」计**（`len(data) * 8`）—— 照 snap7 服务端的应答构造
    （`snap7/server/__init__.py` 第 903 行）。

    ⚠️ 本函数**不**做项间补零：奇数长度的项之间要补 `0x00`、最后一项不补，
    那是**应答构造侧**的规则（由 Task 6 的 `build_response` 负责）。

    ⚠️ **USERDATA 的数据项按「字节」计长度**（传输尺寸 `0x09`）—— 与这里的
    「按位」不同（snap7 服务端 `server/__init__.py` 第 2367 行）。本函数只按位计，
    USERDATA 的数据项要另构造。
    """
    _check_u8("返回码", return_code)
    _check_u8("传输尺寸", transport_size)
    bit_length = len(data) * 8
    if bit_length > 0xFFFF:
        raise ValueError(
            f"数据项过长：{len(data)} 字节（长度字段只有 2 字节且按位计，"
            "上限 8191 字节）"
        )
    return struct.pack(">BBH", return_code, transport_size, bit_length) + data


def _check_userdata(group: int, subfunction: int) -> None:
    """组号与子功能号必须是表里的组合 —— 子功能号在组之间是重复的。"""
    if group not in USERDATA_GROUPS:
        raise ValueError(
            f"USERDATA 组号非法：0x{group:02X}（已知："
            + " / ".join(f"0x{k:02X}" for k in USERDATA_GROUPS)
            + "）"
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

    ⚠️ **snap7 的客户端与服务端只认「UC」8 字节形式**（见
    `build_userdata_uc_parameters`）—— 要与 snap7 互通必须用那一种。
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
