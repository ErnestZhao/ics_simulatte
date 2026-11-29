"""PROFINET IO 协议适配器。

把一次操作变成协议帧。PROFINET 的字节层是 `struct` 直建的（`rt.py` /
`dcp.py` / `rpc.py`），不像 Modbus / S7 / ENIP 那样由 `codec.Layout` 驱动，
所以本适配器**不走 `plan_variant`**：参数取值由 catalog 的缺省 + 场景参数
算出，边界变体把带 `maximum` 的参数顶到上界，异常变体在帧里置一个异常
标志（与 `s7.adapter._param_values` 同口径）。

## 按层分派（`layouts.PnioLayout.layer`）

  · **RT 层**（循环 / 报警 / 分片 / PTCP，二层 EtherType 0x8892）：
    `frameID(2) | IOxS(1) | 数据 | RT 头(4)` —— 一律走 `rt.build_rt_frame`，
    产出以 frameID 大端开头，`link.py` 的 l2 分支再套 Ether(0x8892)；
  · **DCP 层**（二层 0xFEFD/0xFEFE/0xFEFF/0xFEFC）：`frameID(2) + DCP 报文`；
  · **RPC / CM 与参数块层**（UDP 34964）：`DCE/RPC v4 头 + NDR + 块序列`，
    body 按 opnum 选块（Connect → AR + IOCR + ExpectedSubmodule + AlarmCR，
    Read/Write → IOD 读写块，Control → IODControlReq，WriteMultiple →
    IODWriteMultipleReq）。

⚠️ 二层的帧**不含 Ether/IP/UDP 封装** —— 封装由 `link.py` 按 transport 做。

## 响应

只有 RPC / CM 与参数块层有设备侧应答（回 AR/IOCR/AlarmCR 的 Res 块）；
RT / PTCP 是单向循环数据、DCP 的请求与响应是**两个独立操作**
（`dcp_get_request` ↔ `dcp_get_response`），故这些操作的 `build_response`
返回 None（适配器契约允许）。

⚠️ **报警 / 分片 / PTCP 的字节结构在 Task 8 只做「自洽」**：本适配器用
`rt.build_rt_frame` 的形态产出、也用 `parse_rt_frame` 回解，保证 round-trip
与「每变体不抛异常」；它们真正的线上布局（tshark 的 pn_alarm / pn_rt.frag /
pn_ptcp）与零 expert 告警在 **Task 9 用 tshark 单重校验时精修**（规格 §5.1：
这三类只有 tshark、无可对拍的第二个实现）。RT 循环 / DCP / RPC 三层的字节
已与 Scapy / tshark 对拍（Task 4 / 5 / 6）。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ...spec.catalog import Catalog, OperationEntry, load_catalog
from ...spec.model import Operation, Variant
from ..base import BuildContext, FrameView, OperationSpec, ProtocolFrame
from . import dcp, rpc, rt
from .inspect import inspect_frame
from .layouts import LAYER_DCP, LAYER_RPC, LAYER_RT, PnioLayout, get_layout

#: catalog 文件位置
CATALOG_PATH = Path(__file__).resolve().parent / "catalog.yaml"

#: DCP 各服务对应的二层 frameID（规格 §1.3 与 rt.py 的 DCP frameID）
_DCP_FRAME_IDS = {
    dcp.DCP_SERVICE_GET: rt.DCP_GET_SET,
    dcp.DCP_SERVICE_SET: rt.DCP_GET_SET,
    dcp.DCP_SERVICE_HELLO: rt.DCP_HELLO_REQUEST,
}

#: 循环数据缺省的 IOxS —— dataState = good（IEC 位表 bit0=1）
_IOXS_GOOD = rt.build_ioxs(data_state=1)

#: RPC 建帧时写入块里的 AR UUID —— Task 8 用全零占位（无真实 AR），
#: AR UUID 的实际赋值是 Task 10 服务端建连时的事。
_CONNECT_AR_UUID = b"\x00" * 16

#: 读写块（IODReadReq / IODWriteReq）里的 AR UUID —— 必须**非零**。
#: tshark 的 `dissect_IODWriteReqHeader_block` 在 AR 为 NIL 时会多读
#: 16 字节 TargetARUUID（期望体 74 字节），与 Scapy `IODWriteReq` 固定的
#: 58 字节布局不符 → Malformed。给一个非零 AR 后，读写都走「padding(24)」
#: 分支（体 58 字节），Scapy 与 tshark 同时自洽。PROFINET 常见 AR 以
#: `01 09`（厂商相关）开头。
_RW_AR_UUID = bytes.fromhex("01090000000000000000000000000000")


class PnioAdapter:
    """PROFINET IO 协议适配器。"""

    name = "pnio"

    def __init__(self, catalog: Catalog) -> None:
        self.catalog = catalog
        self.operations = {
            name: OperationSpec(
                name=name,
                summary=entry.summary,
                layout=entry.layout,
                variants=tuple(entry.variants),
                params_schema=entry.params,
            )
            for name, entry in catalog.operations.items()
        }

    # ------------------------------------------------------------------ build

    def build(self, op: Operation, ctx: BuildContext) -> ProtocolFrame:
        """把一次操作构建成请求帧（协议层字节，不含链路封装）。"""
        entry = self.catalog.get(op.op)
        layout = get_layout(entry.layout)
        params = self._param_values(entry, op)
        if layout.layer == LAYER_RT:
            payload = self._build_rt(layout, params, exception=op.variant is Variant.EXCEPTION)
        elif layout.layer == LAYER_DCP:
            payload = self._build_dcp_request(layout, params)
        else:
            payload = self._build_rpc_request(layout, params)
        metadata: dict[str, Any] = {
            "layer": layout.layer,
            "func_code": entry.func_code,
            "transport": ctx.transport,
            "is_exception": op.variant is Variant.EXCEPTION,
        }
        return ProtocolFrame(payload=payload, metadata=metadata)

    def build_response(self, op: Operation, ctx: BuildContext) -> ProtocolFrame | None:
        """把一次操作构建成响应帧。

        只有 RPC / 参数块层有设备侧应答；RT / PTCP / DCP 请求无对应响应
        （DCP 的响应是独立操作）。畸形变体无响应。
        """
        if op.variant is Variant.MALFORMED:
            return None
        entry = self.catalog.get(op.op)
        layout = get_layout(entry.layout)
        if layout.layer != LAYER_RPC:
            return None
        params = self._param_values(entry, op)
        payload = self._build_rpc_response(layout, params)
        metadata: dict[str, Any] = {
            "layer": layout.layer,
            "func_code": entry.func_code,
            "transport": ctx.transport,
            "is_exception": op.variant is Variant.EXCEPTION,
        }
        return ProtocolFrame(payload=payload, metadata=metadata)

    def effective_params(self, op: Operation) -> dict[str, Any]:
        """catalog 缺省值与场景参数合并后的取值（不含 boundary 变体的顶上界）。

        live 端点要靠这份取值判断「这次操作有没有可顶成异常应答的参数」，
        口径与 :meth:`icsgen.protocols.s7.adapter.S7Adapter.effective_params`
        一致 —— 变体的顶界由端点自己的触发表负责，不是这里。
        """
        return {**self._param_defaults(self.catalog.get(op.op)), **op.params}

    def inspect(self, op: str, payload: bytes, ctx: BuildContext, direction: str) -> FrameView:
        """解析一帧请求或响应，按操作名定位布局。"""
        entry = self.catalog.get(op)
        layout = get_layout(entry.layout)
        return inspect_frame(layout, payload, ctx, direction)

    # -------------------------------------------------------------- RT 层

    def _build_rt(self, layout: PnioLayout, params: dict[str, Any], *, exception: bool) -> bytes:
        frame_id = layout.frame_id
        builder = layout.builder
        length = int(params.get("length", 1))
        cycle = int(params.get("cycle_counter", 0) or params.get("cycle", 0))
        seq = int(params.get("sequence_number", 0))
        data_status = 0x38 if exception else 0x35
        # 分片帧（自建 pn_rt.frag）：frameID | FragDataLength | FragStatus | data
        if builder.startswith("自建 pn_rt.frag"):
            first = frame_id == rt.FRAGMENTATION_FRAME_ID
            # 分片本就承载大块数据：载荷兜底 ≥ 3 字节 —— 既让整帧 ≥ 7 字节
            # （`parse_rt_frame` 的结构下限，保证 inspect 自解不判失败），又落在
            # tshark 分片解析器的零 expert 区间（实测整帧 ≥ 6 字节即零告警）。
            return rt.build_rt_frag_frame(
                frame_id=frame_id,
                data=b"\x00" * max(length, 3),
                more_follows=first,
                fragment_number=0 if first else 1,
            )
        # PTCP（自建 pn_ptcp）：frameID | header(20) | End 块
        if builder == "自建 pn_ptcp":
            return rt.build_ptcp_frame(frame_id=frame_id, seq_id=cycle)
        # 报警 Data-RTA（自建 pn_rt.alarm）/ 报警应答 ACK（自建 pn_rt.alarm_ack）
        if builder == "自建 pn_rt.alarm":
            return rt.build_rt_alarm_frame(
                frame_id=frame_id,
                send_seq=seq,
                slot=int(params.get("slot", 0)),
                subslot=int(params.get("subslot", 0)),
            )
        if builder == "自建 pn_rt.alarm_ack":
            return rt.build_rt_alarm_frame(frame_id=frame_id, send_seq=seq, acknowledge=True)
        # 循环数据：frameID | IOxS | data | RT 头(4)
        data = b"\x00" * max(length, 1)
        return rt.build_rt_frame(
            frame_id=frame_id,
            data=data,
            cycle_counter=cycle,
            data_status=data_status,
            ioxs=_IOXS_GOOD,
        )

    # -------------------------------------------------------------- DCP 层

    def _build_dcp_request(self, layout: PnioLayout, params: dict[str, Any]) -> bytes:
        service_id = layout.service_id
        frame_id = self._dcp_frame_id(layout, service_id)
        xid = int(params.get("xid", 0))
        if service_id == dcp.DCP_SERVICE_GET:
            body = dcp.build_dcp_get_body(
                option=int(params.get("option", 0xFF)),
                sub_option=int(params.get("sub_option", 0xFF)),
                response_delay=int(params.get("response_delay", 0)),
            )
            message = dcp.build_dcp_header(
                service_id=service_id, service_type=layout.service_type, xid=xid,
                data_length=len(body),
            ) + body
        elif service_id == dcp.DCP_SERVICE_IDENTIFY:
            if layout.service_type == dcp.DCP_REQUEST:
                # Identify 请求 / 全选：报文体恒 0xFF/0xFF + response_delay
                body = dcp.build_dcp_get_body(option=0xFF, sub_option=0xFF)
                message = dcp.build_dcp_header(
                    service_id=service_id, service_type=layout.service_type, xid=xid,
                    data_length=len(body),
                ) + body
            else:
                block = dcp.build_block(
                    option=dcp.DCP_BLOCK_DEVICE_NAME_OF_STATION[0],
                    sub_option=dcp.DCP_BLOCK_DEVICE_NAME_OF_STATION[1],
                    value=b"device1\x00",
                )
                message = dcp.build_dcp_message(
                    service_id=service_id, service_type=layout.service_type,
                    xid=xid, blocks=block,
                )
        elif service_id == dcp.DCP_SERVICE_SET:
            if layout.service_type == dcp.DCP_REQUEST:
                block = dcp.build_block(
                    option=dcp.DCP_BLOCK_DEVICE_NAME_OF_STATION[0],
                    sub_option=dcp.DCP_BLOCK_DEVICE_NAME_OF_STATION[1],
                    block_info=int(params.get("block_qualifier", 1)),
                    value=b"device1\x00",
                )
            else:
                block = b""
            message = dcp.build_dcp_message(
                service_id=service_id, service_type=layout.service_type, xid=xid, blocks=block,
            )
        else:  # Hello
            message = dcp.build_dcp_message(
                service_id=service_id, service_type=layout.service_type, xid=xid,
            )
        return _be16(frame_id) + message

    @staticmethod
    def _dcp_frame_id(layout: PnioLayout, service_id: int) -> int:
        if service_id == dcp.DCP_SERVICE_IDENTIFY:
            return (
                rt.DCP_IDENTIFY_RESPONSE
                if layout.service_type == dcp.DCP_RESPONSE
                else rt.DCP_IDENTIFY_REQUEST
            )
        return _DCP_FRAME_IDS[service_id]

    # -------------------------------------------------------------- RPC 层

    def _build_rpc_request(self, layout: PnioLayout, params: dict[str, Any]) -> bytes:
        opnum = layout.opnum
        body, record_data = self._rpc_request_body(layout, params)
        return rpc.build_dce_rpc_stub(
            opnum=opnum,
            ptype=rpc.PTYPE_REQUEST,
            interface_id=layout.interface_uuid,
            body=body,
            record_data=record_data,
        )

    def _rpc_request_body(
        self, layout: PnioLayout, params: dict[str, Any]
    ) -> tuple[bytes, bytes]:
        opnum = layout.opnum
        if opnum == rpc.OPNUM_CONNECT:
            ar = rpc.build_ar_block(
                ar_uuid=_CONNECT_AR_UUID, session_key=int(params.get("session_key", 0)),
                ar_type=int(params.get("ar_type", 1)),
            )
            iocr = rpc.build_iocr_block()
            expected = rpc.build_expected_submodule_block()
            alarm = rpc.build_alarm_cr_block()
            return ar + iocr + expected + alarm, b""
        if opnum == rpc.OPNUM_RELEASE:
            ar = rpc.build_ar_block(
                ar_uuid=_CONNECT_AR_UUID, session_key=int(params.get("session_key", 0))
            )
            return ar, b""
        if opnum == rpc.OPNUM_CONTROL:
            control = rpc.build_iocd_control_block(
                control_command=int(params.get("control_command", rpc.CONTROL_COMMAND_PRM_END)),
                alarm_sequence_number=int(params.get("alarm_sequence_number", 0)),
            )
            return control, b""
        if opnum in (rpc.OPNUM_READ, rpc.OPNUM_READ_IMPLICIT):
            read = rpc.build_iocd_read_block(
                ar_uuid=_RW_AR_UUID,
                api=int(params.get("api", 0)), slot=int(params.get("slot", 0)),
                subslot=int(params.get("subslot", 0)), index=int(params.get("index", 0)),
            )
            return read, b""
        if opnum == rpc.OPNUM_WRITE:
            if "index" in params and int(params.get("index", 0)) == rpc.IOD_WRITE_INDEX_MULTIPLE:
                inner = rpc.build_iocd_write_block(
                    ar_uuid=_RW_AR_UUID, api=0, slot=0, subslot=0, index=0
                )
                multi = rpc.build_iocd_write_multiple_block(records=[inner])
                return multi, b""
            write = rpc.build_iocd_write_block(
                ar_uuid=_RW_AR_UUID,
                api=int(params.get("api", 0)), slot=int(params.get("slot", 0)),
                subslot=int(params.get("subslot", 0)), index=int(params.get("index", 0)),
            )
            return write, b""
        raise ValueError(f"未支持的 RPC opnum：{opnum}")

    def _build_rpc_response(self, layout: PnioLayout, params: dict[str, Any]) -> bytes:
        opnum = layout.opnum
        ar_res = rpc.build_ar_block_res(ar_uuid=_CONNECT_AR_UUID)
        if opnum == rpc.OPNUM_CONNECT:
            body = (
                ar_res
                + rpc.build_iocr_block_res()
                + rpc.build_alarm_cr_block_res()
                + rpc.build_module_diff_block(apis=[])
            )
        else:
            body = ar_res
        return rpc.build_dce_rpc_stub(
            opnum=opnum,
            ptype=rpc.PTYPE_RESPONSE,
            interface_id=rpc.UUID_IO_CONTROLLER_INTERFACE,
            body=body,
        )

    # -------------------------------------------------------------- 取值

    @staticmethod
    def _param_defaults(entry: OperationEntry) -> dict[str, Any]:
        """catalog 声明的缺省值（不带场景参数、也不顶变体上界）。"""
        return {
            name: spec["default"]
            for name, spec in entry.params.items()
            if isinstance(spec, dict) and "default" in spec
        }

    @staticmethod
    def _param_values(entry: OperationEntry, op: Operation) -> dict[str, Any]:
        """catalog 缺省 + 场景参数；边界变体把所有带 maximum 的参数顶到上界。"""
        values: dict[str, Any] = PnioAdapter._param_defaults(entry)
        values.update(op.params)
        if op.variant is Variant.BOUNDARY:
            for name, spec in entry.params.items():
                if isinstance(spec, dict) and "maximum" in spec:
                    values[name] = int(spec["maximum"])
        return values


def _be16(value: int) -> bytes:
    return int(value).to_bytes(2, "big")


def load_pnio_adapter() -> PnioAdapter:
    """加载内置 catalog 并构造适配器。"""
    return PnioAdapter(load_catalog(CATALOG_PATH))
