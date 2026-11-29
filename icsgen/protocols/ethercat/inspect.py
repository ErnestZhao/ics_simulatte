"""EtherCAT 帧的结构预览（内核 FrameView 契约）。

预览拿的是**已构建好的字节**，用 :func:`framing.parse_frame` 反解帧头与逐
个数据报，对齐 tshark 的 `ecat.*` / `ecatf.*` / `ecat.subframe.*` 念法。
⚠️ 它按单帧解，不查同会话别帧、也不做请求—应答配对 —— EtherCAT 在本仓是
单向数据报，没有需要跨帧关联的安全层。

## 与 tshark 的口径

· 命令名用 :data:`framing.COMMAND_DESCRIPTIONS` 的全称（tshark `-V` 的
  `Cmd: n (…)`），未知码念 `<UNKNOWN: n>`；
· 地址分派照 tshark：逻辑命令（LRD/LWR/LRW）念 `Lad`，其余念 `Adp` + `Ado`；
· `more` 位（tshark 叫 Last indicator）在这里按位直译成「后续是否还有数据报」，
  1 = 有后续，0 = 本帧最后一个。
"""

from __future__ import annotations

import struct

from icsgen.codec.fields import Layout

from ..base import FrameField, FrameView
from . import framing


def _datagram_fields(dg: dict[str, object], prefix: str) -> list[FrameField]:
    cmd = int(dg["cmd"])  # type: ignore[arg-type]
    name = str(dg["name"])  # type: ignore[arg-type]
    desc = framing.COMMAND_DESCRIPTIONS.get(cmd, "Unknown command")
    fields: list[FrameField] = [
        FrameField(f"{prefix}命令", f"0x{cmd:02x} {name}（{desc}）"),
        FrameField(f"{prefix}索引", f"0x{int(dg['index']):02x}"),  # type: ignore[arg-type]
    ]
    if dg["logical"]:  # type: ignore[arg-type]
        fields.append(
            FrameField(f"{prefix}逻辑地址", f"0x{int(dg['logical_address']):08x}")  # type: ignore[arg-type]
        )
    else:
        fields.append(FrameField(f"{prefix}从地址(ADP)", f"0x{int(dg['adp']):04x}"))  # type: ignore[arg-type]
        fields.append(FrameField(f"{prefix}偏移地址(ADO)", f"0x{int(dg['ado']):04x}"))  # type: ignore[arg-type]
    fields.extend(
        [
            FrameField(f"{prefix}数据长度", str(int(dg["length"]))),  # type: ignore[arg-type]
            FrameField(f"{prefix}绕行(roundtrip)", str(int(dg["circulating"]))),  # type: ignore[arg-type]
            FrameField(f"{prefix}后续(more)", str(int(dg["more"]))),  # type: ignore[arg-type]
            FrameField(f"{prefix}中断(IRQ)", f"0x{int(dg['irq']):04x}"),  # type: ignore[arg-type]
            FrameField(f"{prefix}工作计数(WKC)", str(int(dg["wkc"]))),  # type: ignore[arg-type]
            FrameField(f"{prefix}数据", bytes(dg["data"]).hex()),  # type: ignore[arg-type]
        ]
    )
    return fields


def _summary(parsed: dict[str, object]) -> str:
    dgs = parsed["datagrams"]  # type: ignore[arg-type]
    if not dgs:
        return "EtherCAT 帧（无数据报）"
    names = ", ".join(str(d["name"]) for d in dgs)  # type: ignore[index]
    return f"EtherCAT 帧（{len(dgs)} 数据报：{names}）"


def inspect_frame(
    layout: Layout, payload: bytes, direction: str, layout_name: str
) -> FrameView:
    """解析一帧 EtherCAT。结构与协议不符时返回只含失败原因的 FrameView。"""
    if len(payload) < framing.FRAME_HEADER_LEN:
        return FrameView(summary=f"解析失败：不足 {framing.FRAME_HEADER_LEN} 字节帧头")
    try:
        parsed = framing.parse_frame(payload)
    except (ValueError, IndexError, KeyError, struct.error) as exc:
        return FrameView(summary=f"解析失败：{exc}")

    fields: list[FrameField] = [
        FrameField("帧类型", f"{int(parsed['type'])}（EtherCAT command）"),  # type: ignore[arg-type]
        FrameField("数据报区长度", str(int(parsed["datagram_section_length"]))),  # type: ignore[arg-type]
        FrameField("数据报数", str(int(parsed["datagram_count"]))),  # type: ignore[arg-type]
    ]

    is_exception = False
    exception_code: int | None = None
    dgs = parsed["datagrams"]  # type: ignore[arg-type]
    for i, dg in enumerate(dgs, 1):
        tag = "" if len(dgs) == 1 else f"#{i} "
        fields.extend(_datagram_fields(dg, tag))
        if dg["name"].startswith("<UNKNOWN"):  # type: ignore[union-attr]
            is_exception = True
            exception_code = int(dg["cmd"])  # type: ignore[arg-type]

    return FrameView(
        summary=_summary(parsed),
        fields=tuple(fields),
        is_exception=is_exception,
        exception_code=exception_code,
    )
