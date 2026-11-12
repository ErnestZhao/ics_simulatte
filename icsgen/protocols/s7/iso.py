"""ISO-on-TCP（RFC 1006）传输层：TPKT + COTP。

TPKT 是分帧头，COTP 是 ISO 8073 的连接无关传输协议；S7comm 跑在 COTP 的
DT（Data Transfer）PDU 载荷里。本模块只管这两层 —— S7 报文本身在 s7.py。

事实依据（2026-11-12 实测，设计规格 §1.1）：
  · TPKT 头 4 字节大端：version(1)=3、reserved(1)=0、length(2)，length 覆盖整帧；
  · COTP DT 头 3 字节：pdu_len(1)=2、type(1)=0xF0、eot_num(1)，bit7 是 EOT 位；
  · COTP CR/CC 头 7 字节：pdu_len(1)、type(1)、dst_ref(2)、src_ref(2)、class_opt(1)；
  · COTP PDU 类型：CR=0xE0 / CC=0xD0 / DT=0xF0 / DR=0x80 / DC=0xC0。

来源：python-snap7 3.5.0 的 `snap7/server/__init__.py`（纯 Python 的 ISO-on-TCP
实现）—— 母规格 §4.2 指定的语义参照系。

COTP CR/CC 的变参排布**两边不同**：snap7 客户端的 CR 是
Calling TSAP → Called TSAP → PDU 长度，服务端的 CC 是 PDU 长度 →
Calling TSAP → Called TSAP。ISO 8073 允许变参按码递增排布，解析方也都是
循环读取，两种顺序都能解 —— 本模块按各自参照系对齐。

⚠️ **S7 全链路是大端**（TPKT / COTP / S7 头）—— 与 ENIP 的小端相反，
是本项目最容易写错的地方。
"""

from __future__ import annotations

import struct

#: TPKT 头长度（字节）—— version(1) + reserved(1) + length(2)
TPKT_HEADER_LEN = 4

#: COTP DT 头长度（字节）—— pdu_len(1) + type(1) + eot_num(1)
COTP_DT_HEADER_LEN = 3

#: EOT 位 —— COTP 头第三字节的 bit7，置 1 表示这是最后一片
COTP_EOT = 0x80

#: COTP PDU 类型（ISO 8073）
COTP_TYPE_CR = 0xE0
COTP_TYPE_CC = 0xD0
COTP_TYPE_DT = 0xF0
COTP_TYPE_DR = 0x80
COTP_TYPE_DC = 0xC0

#: COTP 变参码（ISO 8073）
COTP_PARAM_PDU_SIZE = 0xC0
COTP_PARAM_CALLING_TSAP = 0xC1
COTP_PARAM_CALLED_TSAP = 0xC2

#: COTP CR/CC 的固定部分长度（**不含**长度字节本身）
#: —— type(1) + dst_ref(2) + src_ref(2) + class_opt(1)
_COTP_FIXED_LEN = 6

#: COTP 变参总长上限 —— 长度字节（LI）只有 1 字节，固定部分 6 + 变参 ≤ 255
_COTP_PARAMS_MAX = 0xFF - _COTP_FIXED_LEN

#: TPDU 长度的字节数形式：128..8192 的 2 的幂（对应 ISO 8073 的指数 7..13）
_TPDU_BYTES_MIN = 128
_TPDU_BYTES_MAX = 8192


def build_tpkt(payload: bytes) -> bytes:
    """TPKT 帧：4 字节大端头 + 载荷。

    length 字段覆盖**整个帧**（含这 4 字节头）—— 写成「只算载荷」会让
    对端切帧错位。
    """
    length = TPKT_HEADER_LEN + len(payload)
    if length > 0xFFFF:
        raise ValueError(f"TPKT 帧过长：{length} 字节（长度字段只有 2 字节，上限 65535）")
    return struct.pack(">BBH", 3, 0, length) + payload


def build_cotp_dt(data: bytes, *, eot: bool = True) -> bytes:
    """COTP DT PDU：3 字节头 + 数据。

    第三字节的 bit7 是 EOT 位 —— 置 1 表示这是最后一片；分片的中间片用
    `eot=False`。
    """
    return struct.pack(">BBB", 2, COTP_TYPE_DT, COTP_EOT if eot else 0x00) + data


def _pdu_size_exponent(pdu_size: int) -> int:
    """协商的 PDU 长度（**字节数**）→ ISO 8073 的指数形式（2^n 字节）。

    变参里放的是**指数**而不是字节数 —— snap7 的 `tpdu_size` 就是指数
    （0x0A = 2^10 = 1024 字节）。本函数的入参只收**字节数**：必须是
    128..8192 范围内的 2 的幂。指数写法不收 —— 一个参数两套语义会静默
    把错值编成完全不同的 TPDU 长度（`pdu_size=10` 会变成 1024 字节），
    对字节级必须正确的模块来说，静默错值比报错更糟。

    480 **不是**合法的 COTP TPDU 长度 —— 它是 S7 报文层协商的 PDU 长度
    （snap7 的 `Parameter.PDURequest`），属于报文层的事。
    """
    if (
        _TPDU_BYTES_MIN <= pdu_size <= _TPDU_BYTES_MAX
        and pdu_size & (pdu_size - 1) == 0
    ):
        return pdu_size.bit_length() - 1
    raise ValueError(
        f"PDU 长度非法：{pdu_size}（COTP 的 TPDU 长度只能是 128..8192 的 2 的幂；"
        "S7 报文层的 PDU 长度如 480 不在这一层）"
    )


def _tsap_param(code: int, tsap: bytes) -> bytes:
    """TSAP 变参：码(1) + 长度(1) + 值。长度字段只有 1 字节。"""
    if len(tsap) > 0xFF:
        raise ValueError(f"TSAP 过长：{len(tsap)} 字节（长度字段只有 1 字节，上限 255）")
    return struct.pack(">BB", code, len(tsap)) + tsap


def _check_params_len(params: bytes) -> None:
    """变参总长要装进 1 字节的长度字段 —— 越界要报 ValueError，不能漏出 struct.error。

    单个变参各自的长度字段都是 1 字节，合起来仍然可能顶出长度字节。
    """
    if len(params) > _COTP_PARAMS_MAX:
        raise ValueError(
            f"COTP 变参过长：{len(params)} 字节（LI 字段只有 1 字节，"
            f"固定部分 6 字节 + 变参最多 {_COTP_PARAMS_MAX} 字节）"
        )


def _check_ref(name: str, value: int) -> None:
    """引用字段只有 2 字节 —— 越界要报 ValueError，不能漏出 struct.error。"""
    if not 0 <= value <= 0xFFFF:
        raise ValueError(f"{name}越界：{value}（取值 0..65535）")


def build_cotp_cr(
    *,
    dst_ref: int,
    src_ref: int,
    pdu_size: int,
    calling_tsap: bytes,
    called_tsap: bytes,
) -> bytes:
    """COTP Connection Request（0xE0）。

    变参排布照 snap7 客户端 `snap7/connection.py` 的 `_build_cotp_cr`
    （第 293-339 行）：**Calling TSAP → Called TSAP → PDU 长度**。

    `pdu_size` 是 TPDU 长度（**字节数**），必须是 128..8192 范围内的 2 的幂。

    长度字节的值是「固定部分 6 字节 + 变参长度」—— 它不含长度字节本身。
    """
    _check_ref("目的引用", dst_ref)
    _check_ref("源引用", src_ref)
    params = (
        _tsap_param(COTP_PARAM_CALLING_TSAP, calling_tsap)
        + _tsap_param(COTP_PARAM_CALLED_TSAP, called_tsap)
        + struct.pack(">BBB", COTP_PARAM_PDU_SIZE, 1, _pdu_size_exponent(pdu_size))
    )
    _check_params_len(params)
    return (
        struct.pack(
            ">BBHHB",
            _COTP_FIXED_LEN + len(params),
            COTP_TYPE_CR,
            dst_ref,
            src_ref,
            0x00,
        )
        + params
    )


def build_cotp_cc(
    *,
    dst_ref: int,
    src_ref: int,
    pdu_size: int,
    calling_tsap: bytes,
    called_tsap: bytes,
) -> bytes:
    """COTP Connection Confirm（0xD0）。

    变参排布照 snap7 服务端 `snap7/server/__init__.py` 的 `_build_cotp_cc`
    （第 2922-2947 行）：**PDU 长度 → Calling TSAP → Called TSAP** ——
    与客户端构造 CR 的顺序**不同**，本模块两边各自对齐参照系。

    `pdu_size` 是 TPDU 长度（**字节数**），必须是 128..8192 范围内的 2 的幂。
    """
    _check_ref("目的引用", dst_ref)
    _check_ref("源引用", src_ref)
    params = (
        struct.pack(">BBB", COTP_PARAM_PDU_SIZE, 1, _pdu_size_exponent(pdu_size))
        + _tsap_param(COTP_PARAM_CALLING_TSAP, calling_tsap)
        + _tsap_param(COTP_PARAM_CALLED_TSAP, called_tsap)
    )
    _check_params_len(params)
    return (
        struct.pack(
            ">BBHHB",
            _COTP_FIXED_LEN + len(params),
            COTP_TYPE_CC,
            dst_ref,
            src_ref,
            0x00,
        )
        + params
    )


def parse_tpkt(frame: bytes) -> tuple[int, bytes]:
    """解析一个 TPKT 帧，返回（声明的整帧长度, 载荷）。

    声明长度与实际字节数必须一致 —— 不一致要么是帧被截断（对端在说谎），
    要么是后面粘了别的帧，两种都不能靠猜。TCP 流上的调用方应先按长度切帧。
    """
    if len(frame) < TPKT_HEADER_LEN:
        raise ValueError(f"TPKT 帧不足 {TPKT_HEADER_LEN} 字节：{len(frame)}")
    version, _reserved, length = struct.unpack(">BBH", frame[:TPKT_HEADER_LEN])
    if version != 3:
        raise ValueError(f"TPKT 版本非法：{version}（应为 3）")
    if length < TPKT_HEADER_LEN:
        raise ValueError(
            f"TPKT 声明长度非法：{length}（不得小于头长 {TPKT_HEADER_LEN}）"
        )
    if length > len(frame):
        raise ValueError(f"TPKT 帧被截断：声明 {length} 字节，实际 {len(frame)} 字节")
    if length < len(frame):
        raise ValueError(
            f"TPKT 声明长度 {length} 与实际 {len(frame)} 字节不符（后面粘了别的帧？）"
        )
    return length, frame[TPKT_HEADER_LEN:]


def parse_cotp_dt(payload: bytes) -> tuple[bool, bytes]:
    """解析 COTP DT PDU，返回（是否末片, 数据）。

    返回的 bool 是 EOT 位（第三字节的 bit7）—— 它是分片重组的唯一依据。
    """
    if len(payload) < COTP_DT_HEADER_LEN:
        raise ValueError(
            f"COTP DT 载荷不足 {COTP_DT_HEADER_LEN} 字节：{len(payload)}"
        )
    _pdu_len, pdu_type, eot_num = struct.unpack(">BBB", payload[:COTP_DT_HEADER_LEN])
    if pdu_type != COTP_TYPE_DT:
        raise ValueError(f"不是 COTP DT：类型 0x{pdu_type:02X}（应为 0xF0）")
    return (eot_num & COTP_EOT) != 0, payload[COTP_DT_HEADER_LEN:]
