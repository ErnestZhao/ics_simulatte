"""EtherCAT（IEC 61158 Type 12，EtherType 0x88A4）的帧与数据报编解码。

线上层次是 **以太网头（链路层，本模块不管）⊃ 帧头(2) ⊃ 数据报区(N 个数据报)**::

    ┌ 帧头（2 字节，小端 UInt16）────────────────────────────────┐
    │ bits0-10 数据报区总字节数 | bit11 reserved(0) | bits12-15 type(=1) │
    └───────────────────────────────────────────────────────────┘
    ┌ 数据报（重复 0..15 次）────────────────────────────────────┐
    │ Cmd(1) Idx(1) Address(4) Length(2) IRQ(2) Data[Length] WKC(2) │
    └───────────────────────────────────────────────────────────┘

本模块只产 **以太网载荷**（帧头 + 数据报），Ether / 可选 Dot1Q 头由
`icsgen.transport.link` 的 `kind == "l2"` 分支按 `ether_type=0x88A4` 封装。

## 帧头（tshark `ecatf.*`，实测掩码逐字对齐）

· `ecatf.length` 掩码 0x7FF —— **数据报区的总字节数**（不含这 2 字节头本身）；
· `ecatf.reserved` 掩码 0x800（bit11）—— 置 0，实测置非 0 tshark 不报错也不改读
  数，本仓钉 0；
· `ecatf.type` 掩码 0xF000（bits12-15）—— EtherCAT 命令帧恒为 **1**
  （`tshark` 念 `Type: EtherCAT command (0x1)`），本仓钉 1。

## 数据报头（tshark `ecat.subframe.*`，实测掩码逐字对齐）

· `Length`（bits0-10，掩码 0x7FF）—— **本数据报 Data 段的字节数**；
· `Reserved`（bits11-13，掩码 0x3800）—— 置 0；
· `Round trip`（bit14，掩码 0x4000）—— circulating 位，0 = 不绕行；
· `Last indicator`（bit15，掩码 0x8000）—— 名字反直觉：置 **1** 表示「后面还有
  数据报」（more），置 **0** 表示「这是本帧最后一个数据报」—— tshark 在 0 时念
  `Last EtherCAT datagram`，在 1 时念 `Frame is not circulating` 之下的 more 分支。
  本仓 `more` 参数按这个位直译：单数据报帧 more=0。

## 地址（4 字节，随命令语义变，tshark 分派见 :func:`is_logical`）

· **物理 / 广播命令**（APRD…BRW、ARMW、FRMW、NOP）：低 2 字节 = `ecat.adp`
  （slave addr），高 2 字节 = `ecat.ado`（register offset），均小端 ——
  `encode_adp_ado`；
· **逻辑命令**（LRD / LWR / LRW）：4 字节整体 = `ecat.lad`（32 位逻辑地址，
  小端）—— `encode_logical`。

✅ 实测同一 4 字节 `03 02 01 00`：cmd=4 念作 `Adp 0x0203, Ado 0x0001`，cmd=12
念作 `Lad 0x00010203`，其余命令按 adp/ado —— 地址编码本身相同，语义随 cmd 走。

## 命令码表（tshark/Wireshark 口径，ETG.3000 的编号整体小 1，本仓钉 tshark）

0x00 NOP · 0x01 APRD · 0x02 APWR · 0x03 APRW · 0x04 FPRD · 0x05 FPWR · 0x06 FPRW ·
0x07 BRD · 0x08 BWR · 0x09 BRW · 0x0A LRD · 0x0B LWR · 0x0C LRW · 0x0D ARMW ·
0x0E FRMW · ≥0x0F 未知。✅ 实测 0x00..0x0E 全部零 Malformed，0x0F 念
`<UNKNOWN: 15>`（不报错，用于 illegal_fc 变体）。

## 什么会让 tshark 报 Malformed（实测口径）

· **数据报 Length > 实际可读字节** → `[Malformed Packet: ECAT]`
  （`Malformed Packet (Exception occurred)`），整帧不再逐字段解 —— 这是
  `malformed` 变体的落点（:func:`build_datagram` 的 `declared_length` 旋钮）；
· reserved / roundtrip / 未知命令 / 帧头长度与数据报区不符 → **都不报**
  —— ecat dissector 只按每个数据报自己的 Length 数，容错度极高。
"""

from __future__ import annotations

import struct

#: 帧头长度（2 字节小端 UInt16）
FRAME_HEADER_LEN = 2
#: 单个数据报「固定头」长度 = Cmd(1)+Idx(1)+Address(4)+Length(2)+IRQ(2)
DATAGRAM_HEADER_LEN = 10
#: Working Counter 长度
WKC_LEN = 2
#: 帧头里 type 字段的正确取值（bits12-15）—— EtherCAT 命令帧恒为 1
FRAME_TYPE = 1
#: 一帧最多容纳的数据报数（tshark 的 sub1..sub10 之后仍继续解，规范上限 15）
MAX_DATAGRAMS = 15

# ---- 命令码（tshark 口径）----------------------------------------------
CMD_NOP = 0x00
CMD_APRD = 0x01
CMD_APWR = 0x02
CMD_APRW = 0x03
CMD_FPRD = 0x04
CMD_FPWR = 0x05
CMD_FPRW = 0x06
CMD_BRD = 0x07
CMD_BWR = 0x08
CMD_BRW = 0x09
CMD_LRD = 0x0A
CMD_LWR = 0x0B
CMD_LRW = 0x0C
CMD_ARMW = 0x0D
CMD_FRMW = 0x0E

#: 命令码 → 助记符（tshark Info 列的单引号缩写）
COMMAND_NAMES: dict[int, str] = {
    CMD_NOP: "NOP",
    CMD_APRD: "APRD",
    CMD_APWR: "APWR",
    CMD_APRW: "APRW",
    CMD_FPRD: "FPRD",
    CMD_FPWR: "FPWR",
    CMD_FPRW: "FPRW",
    CMD_BRD: "BRD",
    CMD_BWR: "BWR",
    CMD_BRW: "BRW",
    CMD_LRD: "LRD",
    CMD_LWR: "LWR",
    CMD_LRW: "LRW",
    CMD_ARMW: "ARMW",
    CMD_FRMW: "FRMW",
}

#: 命令码 → 全称（tshark `-V` 的 `Cmd: n (…)`）
COMMAND_DESCRIPTIONS: dict[int, str] = {
    CMD_NOP: "No operation",
    CMD_APRD: "Auto Increment Physical Read",
    CMD_APWR: "Auto Increment Physical Write",
    CMD_APRW: "Auto Increment Physical ReadWrite",
    CMD_FPRD: "Configured address Physical Read",
    CMD_FPWR: "Configured address Physical Write",
    CMD_FPRW: "Configured address Physical ReadWrite",
    CMD_BRD: "Broadcast Read",
    CMD_BWR: "Broadcast Write",
    CMD_BRW: "Broadcast ReadWrite",
    CMD_LRD: "Logical Read",
    CMD_LWR: "Logical Write",
    CMD_LRW: "Logical ReadWrite",
    CMD_ARMW: "Auto Increment Physical Read Multiple Write",
    CMD_FRMW: "Configured Address Physical Read Multiple Write",
}

#: 使用 32 位逻辑地址的命令（tshark 解成 `ecat.lad`，其余解 adp/ado）
LOGICAL_COMMANDS = frozenset({CMD_LRD, CMD_LWR, CMD_LRW})

#: Length 字段（bits0-10）掩码
LENGTH_MASK = 0x07FF
#: 数据报头 Reserved 位（bits11-13）掩码
DG_RESERVED_MASK = 0x3800
#: Round trip / circulating 位（bit14）
CIRCULATING_MASK = 0x4000
#: more / Last indicator 位（bit15）：1 = 后面还有数据报
MORE_MASK = 0x8000


def command_name(cmd: int) -> str:
    """命令码 → 助记符，未知码给 `<UNKNOWN: n>`（与 tshark 同措辞）。"""
    return COMMAND_NAMES.get(int(cmd), f"<UNKNOWN: {int(cmd)}>")


def is_logical(cmd: int) -> bool:
    """本命令是否用 32 位逻辑地址寻址（LRD / LWR / LRW）。"""
    return int(cmd) in LOGICAL_COMMANDS


def encode_adp_ado(adp: int, ado: int) -> bytes:
    """物理 / 广播地址：adp(2) + ado(2)，均小端。"""
    return struct.pack("<HH", int(adp) & 0xFFFF, int(ado) & 0xFFFF)


def encode_logical(logical_address: int) -> bytes:
    """逻辑地址：32 位小端。"""
    return struct.pack("<I", int(logical_address) & 0xFFFFFFFF)


def encode_address(
    cmd: int, *, adp: int = 0, ado: int = 0, logical_address: int = 0
) -> bytes:
    """按命令语义编码 4 字节地址：逻辑命令取 logical_address，其余取 adp/ado。"""
    if is_logical(cmd):
        return encode_logical(logical_address)
    return encode_adp_ado(adp, ado)


def length_word(
    data_length: int, *, roundtrip: bool = False, more: bool = False, reserved: int = 0
) -> int:
    """拼数据报头里的 Length 字（小端写出前的整数值）。

    ⚠️ `data_length` 被截到 11 位（掩码 0x7FF）—— 超过 2047 字节的数据报本仓不产
    （以太网单帧装不下）。`more` 置 1 = 「后面还有数据报」，0 = 「本帧最后一个」。
    """
    word = int(data_length) & LENGTH_MASK
    word |= (int(reserved) & 0x7) << 11
    if roundtrip:
        word |= CIRCULATING_MASK
    if more:
        word |= MORE_MASK
    return word


def parse_length_word(word: int) -> dict[str, int]:
    """拆 Length 字，键名对齐 tshark 的 subframe 位（与 :func:`length_word` 互逆）。"""
    value = int(word)
    return {
        "length": value & LENGTH_MASK,
        "reserved": (value & DG_RESERVED_MASK) >> 11,
        "circulating": 1 if value & CIRCULATING_MASK else 0,
        "more": 1 if value & MORE_MASK else 0,
    }


def frame_header_word(datagram_section_length: int, *, reserved: int = 0) -> int:
    """拼 2 字节帧头的整数值：数据报区长度 | reserved(bit11) | type=1(bits12-15)。"""
    word = (int(datagram_section_length) & LENGTH_MASK) | (FRAME_TYPE << 12)
    word |= (int(reserved) & 0x1) << 11
    return word


def build_datagram(
    cmd: int,
    index: int,
    address: bytes,
    data: bytes = b"",
    *,
    irq: int = 0,
    wkc: int = 0,
    roundtrip: bool = False,
    more: bool = False,
    declared_length: int | None = None,
) -> bytes:
    """拼一个数据报：Cmd(1) Idx(1) Address(4) Length(2) IRQ(2) Data WKC(2)。

    `address` 是已编码的 4 字节（见 :func:`encode_address`）。`data` 是线上数据段。
    ⚠️ `declared_length` 是给 `malformed` 变体留的旋钮：默认等于 `len(data)`
    （自洽帧），显式给一个 **大于 `len(data)`** 的值会让 Length 字段谎报数据段
    长度 —— 实测 tshark 因此报 `[Malformed Packet: ECAT]`。生成侧正常路径绝不
    传它。
    """
    addr = bytes(address)
    if len(addr) != 4:
        raise ValueError(f"地址必须是 4 字节，收到 {len(addr)} 字节")
    payload = bytes(data)
    declared = len(payload) if declared_length is None else int(declared_length)
    word = length_word(declared, roundtrip=roundtrip, more=more)
    header = struct.pack("<BB4sHH", int(cmd) & 0xFF, int(index) & 0xFF, addr, word, int(irq) & 0xFFFF)
    return header + payload + struct.pack("<H", int(wkc) & 0xFFFF)


def build_frame(datagrams: list[bytes], *, reserved: int = 0) -> bytes:
    """把若干数据报拼成一帧：2 字节帧头 + 数据报区。

    帧头的长度字段自动写成数据报区的实际总字节数 —— 生成侧保持自洽，tshark
    逐数据报解时不报错。空数据报区（`datagrams == []`）产一帧只有 2 字节头，
    合法（NOP 之外的空帧，tshark 念作无数据报）。
    """
    section = b"".join(bytes(d) for d in datagrams)
    if len(section) > LENGTH_MASK:
        raise ValueError(f"数据报区 {len(section)} 字节超出帧头 11 位长度字段（2047）")
    return struct.pack("<H", frame_header_word(len(section), reserved=reserved)) + section


def parse_datagram(data: bytes) -> dict[str, object]:
    """拆一个数据报，返回逐字段字典（Data 原样留在 `data`）。

    字节不足以放下「固定头 + Length 声明的数据段 + WKC」时抛 ValueError ——
    调用方据此判定畸形帧（与 tshark 的 Malformed 同口径：Length 谎报大于可读
    字节即畸形）。
    """
    raw = bytes(data)
    if len(raw) < DATAGRAM_HEADER_LEN:
        raise ValueError(f"数据报固定头不足 {DATAGRAM_HEADER_LEN} 字节")
    cmd, index, address, word, irq = struct.unpack_from("<BB4sHH", raw, 0)
    bits = parse_length_word(word)
    declared = bits["length"]
    end = DATAGRAM_HEADER_LEN + declared
    if end + WKC_LEN > len(raw):
        raise ValueError(
            f"数据报 Length 谎报：声明数据段 {declared} 字节，可读只剩 {len(raw) - DATAGRAM_HEADER_LEN} 字节"
        )
    data_bytes = raw[DATAGRAM_HEADER_LEN:end]
    (wkc,) = struct.unpack_from("<H", raw, end)
    adp, ado = struct.unpack_from("<HH", address, 0)
    (logical,) = struct.unpack_from("<I", address, 0)
    return {
        "cmd": cmd,
        "name": command_name(cmd),
        "logical": is_logical(cmd),
        "index": index,
        "address": address,
        "adp": adp,
        "ado": ado,
        "logical_address": logical,
        "irq": irq,
        "wkc": wkc,
        "length": declared,
        "data": data_bytes,
        **bits,
    }


def parse_frame(data: bytes) -> dict[str, object]:
    """拆一帧 EtherCAT：帧头 + 逐个数据报。

    与 :func:`parse_datagram` 同口径抛 ValueError（帧头过短、type 不为 1、
    数据报区截断）。返回 `datagrams` 为逐数据报字典的列表，`datagram_count`
    为个数。
    """
    raw = bytes(data)
    if len(raw) < FRAME_HEADER_LEN:
        raise ValueError(f"帧头不足 {FRAME_HEADER_LEN} 字节")
    (word,) = struct.unpack_from("<H", raw, 0)
    section_len = word & LENGTH_MASK
    reserved = (word >> 11) & 0x1
    ftype = (word >> 12) & 0xF
    if ftype != FRAME_TYPE:
        raise ValueError(f"帧头 type 字段不是 EtherCAT 命令帧（实为 {ftype}，应为 {FRAME_TYPE}）")
    section = raw[FRAME_HEADER_LEN : FRAME_HEADER_LEN + section_len]
    if len(section) < section_len:
        raise ValueError(
            f"数据报区截断：帧头声明 {section_len} 字节，实际只有 {len(section)} 字节"
        )
    datagrams: list[dict[str, object]] = []
    pos = 0
    while pos < len(section):
        if datagrams and not datagrams[-1]["more"]:  # type: ignore[operator]
            # 上一个数据报没置 more 位却仍有剩余字节 —— 帧头长度与数据报链不符
            break
        # 先按「固定头 + Length + WKC」算出本数据报的字节跨度
        if pos + DATAGRAM_HEADER_LEN > len(section):
            raise ValueError("数据报固定头越界")
        (_, _, _, word2, _) = struct.unpack_from("<BB4sHH", section, pos)
        declared = word2 & LENGTH_MASK
        span = DATAGRAM_HEADER_LEN + declared + WKC_LEN
        if pos + span > len(section):
            raise ValueError(f"数据报 Length 谎报：声明数据段 {declared} 字节，可读不足")
        datagrams.append(parse_datagram(section[pos : pos + span]))
        pos += span
    return {
        "header_word": word,
        "datagram_section_length": section_len,
        "frame_reserved": reserved,
        "type": ftype,
        "datagram_count": len(datagrams),
        "datagrams": datagrams,
        "trailing": len(raw) - FRAME_HEADER_LEN - section_len,
    }
