"""PROFINET IO 帧的协议级解析。

按 `layout.layer` 分派：

  · **RT 层**：按 frameID 类别分派（P5 Task 4）—— 循环数据
    `frameID(2) | IOxS(1) | 数据 | RT 头(4)`、分片 `FRAG_PDU`、报警 `PN-RTA`、
    PTCP 时钟同步均走 `rt.parse_rt_frame`（内部按类别转调对应解析器）；
  · **DCP 层**：二层 payload 是 `frameID(2) + DCP 报文` —— 剥掉 2 字节 frameID
    后走 `dcp.parse_dcp_header`；
  · **RPC / CM 与参数块层**：`DCE/RPC v4 头 + NDR + 块序列` —— 走
    `rpc.parse_dce_rpc_stub`。

解析失败（帧被截断、头不足、长度字段撒谎）一律返回只含失败原因的
FrameView —— **字段一个都不给**。畸形帧本就是数据集的一部分，预览不该
因此失败；而编造出来的字段比没有字段更坏（它会让预览看起来解析成功）。
口径与 P2 的 ENIP、P3 的 S7 解析一致。
"""

from __future__ import annotations

import struct

from ..base import BuildContext, FrameField, FrameView
from . import dcp, rpc, rt
from .layouts import LAYER_DCP, LAYER_RPC, LAYER_RT, PnioLayout


def _hex(value: bytes) -> str:
    return value.hex(" ")


def _inspect_rt(payload: bytes) -> FrameView:
    parsed = rt.parse_rt_frame(payload)
    frame_id = parsed["frame_id"]
    cls = parsed.get("frame_class") or rt.frame_id_class(frame_id)
    label = f"PROFINET RT 帧 frameID 0x{frame_id:04X}（{cls}）"
    if cls == "FRAGMENTATION":
        fields = (
            FrameField("frameID", f"0x{frame_id:04X}（FRAGMENTATION）"),
            FrameField("FragDataLength", str(parsed["frag_data_length"])),
            FrameField("MoreFollows", "是" if parsed["more_follows"] else "否"),
            FrameField("Error", "是" if parsed["error"] else "否"),
            FrameField("FragmentNumber", str(parsed["fragment_number"])),
            FrameField("分片数据", _hex(parsed["data"])),
        )
        return FrameView(summary=label, fields=fields)
    if cls == "ALARM":
        kind = {1: "Data-RTA", 2: "NACK", 3: "ACK", 4: "ERR"}.get(
            parsed["pdu_type"], f"类型 {parsed['pdu_type']}"
        )
        fields = [
            FrameField("frameID", f"0x{frame_id:04X}（ALARM）"),
            FrameField("AlarmDstEndpoint", f"0x{parsed['dst_ep']:04X}"),
            FrameField("AlarmSrcEndpoint", f"0x{parsed['src_ep']:04X}"),
            FrameField("PDUType", kind),
            FrameField("SendSeqNum", str(parsed["send_seq"])),
            FrameField("AckSeqNum", str(parsed["ack_seq"])),
        ]
        if parsed["pdu_type"] == rt.RTA_PDU_TYPE_DATA and "alarm_type" in parsed:
            fields += (
                FrameField("AlarmType", f"0x{parsed['alarm_type']:04X}"),
                FrameField("API", str(parsed["api"])),
                FrameField("Slot", str(parsed["slot"])),
                FrameField("Subslot", str(parsed["subslot"])),
            )
        return FrameView(summary=label, fields=tuple(fields))
    if cls == "PTCP":
        fields = (
            FrameField("frameID", f"0x{frame_id:04X}（PTCP）"),
            FrameField("SequenceID", str(parsed["sequence_id"])),
        )
        return FrameView(summary=label, fields=fields)
    fields = (
        FrameField("frameID", f"0x{frame_id:04X}（{cls}）"),
        FrameField("IOxS", f"0x{parsed['ioxs']:02X}"),
        FrameField("CycleCounter", str(parsed["cycle_counter"])),
        FrameField("DataStatus", f"0x{parsed['data_status']:02X}"),
        FrameField("TransferStatus", f"0x{parsed['transfer_status']:02X}"),
        FrameField("循环数据", _hex(parsed["data"])),
    )
    return FrameView(summary=label, fields=fields)


def _inspect_dcp(payload: bytes) -> FrameView:
    if len(payload) < 2:
        raise ValueError(f"DCP 帧不足 frameID 的 2 字节：{len(payload)}")
    frame_id = int.from_bytes(payload[:2], "big")
    header = dcp.parse_dcp_header(payload[2:])
    service_id = header["service_id"]
    fields = (
        FrameField("frameID", f"0x{frame_id:04X}"),
        FrameField("服务 ID", f"0x{service_id:02X}"),
        FrameField("服务类型", "响应" if header["service_type"] == dcp.DCP_RESPONSE else "请求"),
        FrameField("Xid", f"0x{header['xid']:08X}"),
        FrameField("DCP 数据长度", str(header["data_length"])),
    )
    kind = {
        dcp.DCP_SERVICE_GET: "Get",
        dcp.DCP_SERVICE_SET: "Set",
        dcp.DCP_SERVICE_IDENTIFY: "Identify",
        dcp.DCP_SERVICE_HELLO: "Hello",
    }.get(service_id, f"服务 0x{service_id:02X}")
    return FrameView(summary=f"PROFINET DCP {kind} 帧", fields=fields)


def _inspect_rpc(payload: bytes, direction: str) -> FrameView:
    parsed = rpc.parse_dce_rpc_stub(payload)
    opnum = parsed["opnum"]
    blocks = rpc._split_blocks(parsed["body"])
    fields = [
        FrameField("RPC 版本", str(parsed["rpc_vers"])),
        FrameField("P 类型", "响应" if parsed["ptype"] == rpc.PTYPE_RESPONSE else "请求"),
        FrameField("opnum", f"{opnum}（{rpc.OPNUM_NAMES.get(opnum, '未知')}）"),
        FrameField("SequenceNumber", str(parsed["sequence_number"])),
        FrameField("fragment_length", str(parsed["fragment_length"])),
        FrameField("块个数", str(len(blocks))),
    ]
    status = parsed.get("status")
    is_exception = direction == "response" and bool(status)
    summary = f"PROFINET RPC opnum {opnum} 帧"
    if is_exception:
        summary += f"（NDR status 0x{status:08X}）"
    return FrameView(
        summary=summary,
        fields=tuple(fields),
        is_exception=is_exception,
        exception_code=status if is_exception else None,
    )


def inspect_frame(
    layout: PnioLayout, payload: bytes, ctx: BuildContext, direction: str
) -> FrameView:
    """解析一帧 PROFINET 请求或响应。

    `layout` 定位这个操作属于哪一层 —— 帧的实际结构由层决定；解析失败不
    抛错，返回只含失败原因的 FrameView（`fields` 为空）。
    """
    try:
        if layout.layer == LAYER_RT:
            return _inspect_rt(payload)
        if layout.layer == LAYER_DCP:
            return _inspect_dcp(payload)
        return _inspect_rpc(payload, direction)
    except (ValueError, struct.error) as exc:
        return FrameView(summary=f"解析失败：{exc}")
