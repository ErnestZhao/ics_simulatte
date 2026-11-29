"""Modbus 帧的组装与解析。

TCP 用 7 字节 MBAP 头（事务 id、协议 id、长度、单元 id），
RTU 用「地址 + PDU + CRC16」结构。
"""

from __future__ import annotations

from typing import Any

from .crc import crc16

#: MBAP 头长度
MBAP_HEADER_LEN = 7


def build_pdu(func_code: int, payload: bytes) -> bytes:
    """功能码 + PDU 数据。"""
    return bytes([func_code]) + payload


def build_mbap(transaction_id: int, unit_id: int, pdu: bytes) -> bytes:
    """组装 Modbus TCP 帧（MBAP 头 + PDU）。"""
    header = (
        transaction_id.to_bytes(2, "big")
        + b"\x00\x00"
        + (len(pdu) + 1).to_bytes(2, "big")
        + bytes([unit_id])
    )
    return header + pdu


def build_rtu(unit_id: int, pdu: bytes) -> bytes:
    """组装 Modbus RTU 帧（地址 + PDU + CRC16）。"""
    body = bytes([unit_id]) + pdu
    return body + crc16(body).to_bytes(2, "little")


def build_exception_pdu(func_code: int, exception_code: int) -> bytes:
    """组装异常响应 PDU：功能码置最高位，后跟异常码。"""
    return bytes([func_code | 0x80, exception_code])


def parse_mbap(data: bytes) -> dict[str, Any]:
    """解析 Modbus TCP 帧。"""
    if len(data) < MBAP_HEADER_LEN:
        raise ValueError(f"Modbus TCP 帧过短：{len(data)} 字节，至少需要 {MBAP_HEADER_LEN} 字节")
    transaction_id = int.from_bytes(data[0:2], "big")
    protocol_id = int.from_bytes(data[2:4], "big")
    length = int.from_bytes(data[4:6], "big")
    unit_id = data[6]
    return {
        "transaction_id": transaction_id,
        "protocol_id": protocol_id,
        "length": length,
        "unit_id": unit_id,
        "pdu": data[MBAP_HEADER_LEN:],
    }


def parse_rtu(data: bytes) -> dict[str, Any]:
    """解析 Modbus RTU 帧，并校验 CRC。"""
    if len(data) < 4:
        raise ValueError(f"Modbus RTU 帧过短：{len(data)} 字节")
    unit_id = data[0]
    body = data[:-2]
    received = int.from_bytes(data[-2:], "little")
    expected = crc16(body)
    if received != expected:
        raise ValueError(f"Modbus RTU 帧 CRC 校验失败：收到 {received:#06x}，期望 {expected:#06x}")
    return {"unit_id": unit_id, "pdu": data[1:-2]}


#: RTU 帧的最大长度：地址 1 + PDU 253 + CRC 2（Modbus ADU 上限）
MAX_RTU_FRAME_LENGTH = 256

#: 按功能码给出的请求帧长度提示。
#: 整数是固定长度（含帧尾 2 字节 CRC）；(基值, 偏移) 表示「基值 + 该偏移处的字节计数」。
_FRAME_LENGTH_HINTS: dict[int, int | tuple[int, int]] = {
    0x01: 8,
    0x02: 8,
    0x03: 8,
    0x04: 8,
    0x05: 8,
    0x06: 8,
    0x07: 4,
    0x08: 8,
    0x0B: 4,
    0x0C: 4,
    0x0F: (9, 6),
    0x10: (9, 6),
    0x11: 4,
    0x14: 12,
    0x15: (5, 2),
    0x16: 10,
    0x17: (13, 10),
    0x18: 6,
    0x2B: 7,
    0x63: 8,
}


def _crc_matches(data: bytes, length: int) -> bool:
    """判断 data 的前 length 字节是不是一帧 CRC 正确的 RTU 帧。"""
    received = int.from_bytes(data[length - 2 : length], "little")
    return crc16(data[: length - 2]) == received


def _scan_frame_length(data: bytes) -> int | None:
    """按 CRC 扫描找出一帧 RTU 的边界。

    RTU 帧尾就是帧体的 CRC16，所以边界能自己认出来 —— 功能码不认识、
    或对端的排布与本项目布局不同时，靠它兜底。
    """
    for length in range(4, min(len(data), MAX_RTU_FRAME_LENGTH) + 1):
        if _crc_matches(data, length):
            return length
    return None


def rtu_frame_length_hint(function: int, data: bytes) -> int | None:
    """按功能码给出 RTU 请求帧的长度提示（含帧尾 2 字节 CRC）。

    提示只是快速定位边界，不保证正确 —— 长度表与对端排布不一致时
    （本项目的 FC0x2B 是 7 字节，规范里是 8 字节），
    `rtu_frame_length` 会退化成按 CRC 扫描找边界。

    功能码不认识，或数据还不够判断时返回 None。
    """
    hint = _FRAME_LENGTH_HINTS.get(function)
    if hint is None:
        return None
    if isinstance(hint, tuple):
        base, offset = hint
        if len(data) <= offset:
            return None
        length = base + data[offset]
    else:
        length = hint
    if length > MAX_RTU_FRAME_LENGTH:
        return None
    return length


def _hinted_frame_length(data: bytes) -> int | None:
    """按长度表找开头那一帧 —— 表对上了就是精确的。

    CRC 对不上就返回 None：帧尾的 CRC16 对不上，那就不是一帧。
    """
    if len(data) < 4:
        return None
    hinted = rtu_frame_length_hint(data[1], data)
    if hinted is not None and 4 <= hinted <= len(data) and _crc_matches(data, hinted):
        return hinted
    return None


def _slide_for_a_known_frame(data: bytes) -> tuple[int, int] | None:
    """按长度表逐字节滑动，找第一帧功能码在表里的帧。

    长度表命中就是精确的 —— 本项目支持的功能码，表全对。
    """
    for start in range(max(0, len(data) - 3)):
        length = _hinted_frame_length(data[start:])
        if length is not None:
            return (start, length)
    return None


def find_rtu_frame(data: bytes) -> tuple[int, int] | None:
    """在缓冲里找出第一帧 RTU 帧，返回 (起始偏移, 长度)。

    RTU 帧尾是帧体的 CRC16 —— **结束边界能自己认出来，起点认不出来**。
    线路噪声顶在前面时（半截握手、截断的帧、上一帧的残渣），真正的帧起点
    在缓冲中间，只能逐字节滑动去找。

    找法分两趟：

    1. **按长度表逐字节滑动** —— 精确。本项目支持的功能码，长度表全对时
       这一趟就命中了，不用猜。
    2. **缓冲开头那一帧按 CRC 扫描** —— 功能码不在表里、或者对端按规范排布
       而本项目布局不同时，靠它兜底。

    两趟的结果**不同时信**：开头那帧是扫描出来的，可能只是巧合 —— 每个候选
    长度蒙对的概率约 1/65536，扫描会一直试到蒙对一个为止。蒙出来的候选会
    切碎后面那帧真的请求（它盖住真帧的头，就等于把真帧切成了两半）。

    开头那帧只有在下面两种情况下才采信：

    - 缓冲里没有别的帧 —— 扫描之外再没找到精确的帧；
    - 开头那帧的**结束位置正好接上后面那帧的起点** —— 两段字节严丝合缝，
      这是「开头确实是一帧」的正向佐证。

    否则采信精确的那一帧。

    扫描**不在每个偏移上都做**：每个候选长度蒙对的概率约 0.0015%（1/65536），
    一次扫描要试几十个候选长度，整次误判率约 0.1%~0.2%。逐偏移扫 512 字节的
    垃圾，误判概率会累积到 86% —— 服务端会给垃圾回一帧应答。功能码认识的帧
    用长度表精确命中，不需要扫描。

    找不到时返回 None —— 数据还不够，或这段字节里没有自证的帧。
    """
    slide = _slide_for_a_known_frame(data)
    if slide is not None and slide[0] == 0:
        # 开头就是精确的一帧 —— 不用再扫。
        return slide
    head = rtu_frame_length(data)
    if head is None:
        return slide
    if slide is None:
        # 缓冲里只有开头那一帧 —— 它可能是功能码不在表里的真帧。
        return (0, head)
    if slide[0] == head:
        # 开头那帧正好接上后面那帧 —— 严丝合缝，它是真的。
        return (0, head)
    # 开头那帧是扫描蒙出来的，且盖住了后面那帧 —— 不信它。
    return slide


def rtu_frame_length(data: bytes) -> int | None:
    """算出一帧 RTU 请求的长度（含帧尾 2 字节 CRC）。

    **只认 CRC 自证的帧** —— 帧尾的 CRC16 对不上，那就不是一帧。
    先查长度表（精确），对不上再按 CRC 扫描找边界（功能码不认识，
    或对端按规范排布而本项目布局不同时）。

    只看 **data 开头那一帧** —— 缓冲里前面那截噪声要跳过的话，
    用 `find_rtu_frame`。

    数据还不够判断时返回 None。
    """
    if len(data) < 4:
        return None
    hinted = _hinted_frame_length(data)
    if hinted is not None:
        return hinted
    return _scan_frame_length(data)
