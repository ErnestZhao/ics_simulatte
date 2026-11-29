"""PROFINET IO 的布局目录。

布局描述的是**一个操作类型属于哪一层、走哪种传输、`func_code` 取自哪个字段**。
PROFINET 的字节层是 `struct` 直建的（`rt.py` / `dcp.py` / `rpc.py`），不像
Modbus / S7 / ENIP 那样由 `codec.Layout` 的字段声明驱动 —— 所以这里的
`PnioLayout` 记录的是**分派所需的中性元数据**，而不是可编码的字段表：

  · `layer`：字节层 —— `rt`（含报警 / 分片 / PTCP 走同一二层通道）/ `dcp` / `rpc`；
  · `transport`：`l2`（二层 EtherType 0x8892）或 `udp`（34964）；
  · `func_code`：口径随层而变（计划 Task 7 Step 2）——
      RT / PTCP / 报警 / 分片层放 **frameID**（`code_width` 2），
      DCP 层放 **服务 ID**（`code_width` 1），
      RPC / CM 与参数块层放 **opnum**（`code_width` 2）；
  · `service_id` / `service_type`：DCP 层的服务 ID 与请求 / 响应方向；
  · `opnum` / `interface_uuid`：RPC 层的 opnum 与所寻址的接口 UUID；
  · `builder`：`rt` / `dcp` / `rpc` 里负责造这层字节的函数名（Task 8 的适配器据此分派）。

⚠️ 这里**不重复定义任何字节** —— 数值一律引用各层模块里的常量（唯一事实源），
`func_code` 直接取那些常量，避免「布局抄一份、层里又一份」的两说。

`code_width` 不落在 `PnioLayout` 上：它完全由 `layer` 决定（DCP 是 1、其余 2），
由 catalog 逐条声明；这里再存一份就成了第三个抄本。
"""

from __future__ import annotations

from dataclasses import dataclass

from . import dcp, rpc, rt

#: PROFINET 的字节层名（决定 `func_code` 的口径与 `code_width`）。
LAYER_RT = "rt"
LAYER_DCP = "dcp"
LAYER_RPC = "rpc"


@dataclass(frozen=True)
class PnioLayout:
    """一个 PROFINET 操作类型的分派元数据。"""

    layer: str
    transport: str
    #: RT / PTCP / 报警 / 分片层的 frameID（func_code 取自它）
    frame_id: int | None = None
    #: DCP 层的服务 ID（func_code 取自它）与请求 / 响应方向
    service_id: int | None = None
    service_type: int | None = None
    #: RPC / CM 与参数块层的 opnum（func_code 取自它）与所寻址接口 UUID
    opnum: int | None = None
    interface_uuid: bytes | None = None
    #: 负责造这层字节的函数名（`rt.` / `dcp.` / `rpc.` 前缀）
    builder: str = ""

    @property
    def func_code(self) -> int:
        """该布局的 `func_code` —— 层内的那个「服务码」。"""
        if self.layer == LAYER_RT:
            assert self.frame_id is not None, "RT 布局必须有 frame_id"
            return self.frame_id
        if self.layer == LAYER_DCP:
            assert self.service_id is not None, "DCP 布局必须有 service_id"
            return self.service_id
        assert self.opnum is not None, "RPC 布局必须有 opnum"
        return self.opnum


def _rt(frame_id: int, builder: str = "rt.build_rt_frame") -> PnioLayout:
    return PnioLayout(layer=LAYER_RT, transport="l2", frame_id=frame_id, builder=builder)


def _dcp(service_id: int, service_type: int) -> PnioLayout:
    return PnioLayout(
        layer=LAYER_DCP,
        transport="l2",
        service_id=service_id,
        service_type=service_type,
        builder="dcp.build_dcp_message",
    )


def _rpc(opnum: int, interface_uuid: bytes = rpc.UUID_IO_DEVICE_INTERFACE) -> PnioLayout:
    return PnioLayout(
        layer=LAYER_RPC,
        transport="udp",
        opnum=opnum,
        interface_uuid=interface_uuid,
        builder="rpc.build_dce_rpc_stub",
    )


LAYOUTS: dict[str, PnioLayout] = {
    # ================================================================ RT 层（l2，func_code = frameID）
    "rt3_cyclic_read": _rt(rt.RT_CLASS_3),
    "rt3_cyclic_write": _rt(rt.RT_CLASS_3),
    "rt1_cyclic": _rt(rt.RT_CLASS_1),
    # RT_CLASS_UDP 走三层 UDP —— 传输是 udp，但字节仍是 RT（frameID 0xC000–0xFBFF）
    "rt_class_udp": PnioLayout(
        layer=LAYER_RT, transport="udp", frame_id=rt.RT_CLASS_UDP, builder="rt.build_rt_frame"
    ),
    "rt3_alarm_high": _rt(rt.ALARM_HIGH, builder="自建 pn_rt.alarm"),
    "rt3_alarm_low": _rt(rt.ALARM_LOW, builder="自建 pn_rt.alarm"),
    "rt3_alarm_ack": _rt(rt.ALARM_LOW, builder="自建 pn_rt.alarm_ack"),
    # 分片帧（Task 4 只给常量与分类，布局自建于此）：首片 + 后续片
    "rt_fragmentation": _rt(rt.FRAGMENTATION_FRAME_ID, builder="自建 pn_rt.frag"),
    "rt3_frag_follow": _rt(
        rt.FRAGMENTATION_FRAME_ID + 1, builder="自建 pn_rt.frag 后续片"
    ),
    # ================================================================ DCP 层（l2，func_code = 服务 ID）
    "dcp_identify_request": _dcp(dcp.DCP_SERVICE_IDENTIFY, dcp.DCP_REQUEST),
    "dcp_identify_response": _dcp(dcp.DCP_SERVICE_IDENTIFY, dcp.DCP_RESPONSE),
    "dcp_identify_all": _dcp(dcp.DCP_SERVICE_IDENTIFY, dcp.DCP_REQUEST),
    "dcp_get_request": _dcp(dcp.DCP_SERVICE_GET, dcp.DCP_REQUEST),
    "dcp_get_response": _dcp(dcp.DCP_SERVICE_GET, dcp.DCP_RESPONSE),
    "dcp_set_request": _dcp(dcp.DCP_SERVICE_SET, dcp.DCP_REQUEST),
    "dcp_set_response": _dcp(dcp.DCP_SERVICE_SET, dcp.DCP_RESPONSE),
    "dcp_hello_request": _dcp(dcp.DCP_SERVICE_HELLO, dcp.DCP_REQUEST),
    # ================================================================ PTCP 层（l2，func_code = frameID）
    # PTCP 与 RT 共用二层通道（EtherType 0x8892），frameID 落在 0x00xx / 0xFFxx
    "ptcp_sync": _rt(rt.PTCP_SYNC, builder="自建 pn_ptcp"),
    "ptcp_announce": _rt(rt.PTCP_ANNOUNCE, builder="自建 pn_ptcp"),
    "ptcp_delay_req": _rt(rt.PTCP_DELAY_REQ, builder="自建 pn_ptcp"),
    "ptcp_delay_res": _rt(rt.PTCP_DELAY_RES, builder="自建 pn_ptcp"),
    # ================================================================ RPC / CM 层（udp 34964，func_code = opnum）
    "cm_connect": _rpc(rpc.OPNUM_CONNECT),
    "cm_release": _rpc(rpc.OPNUM_RELEASE),
    "cm_read": _rpc(rpc.OPNUM_READ),
    "cm_write": _rpc(rpc.OPNUM_WRITE),
    "cm_control": _rpc(rpc.OPNUM_CONTROL),
    "cm_read_implicit": _rpc(rpc.OPNUM_READ_IMPLICIT),
    # ================================================================ 参数服务器（udp，IO Parameter Server 接口）
    "ps_read_fparameter": _rpc(rpc.OPNUM_READ, rpc.UUID_IO_PARAMETER_SERVER_INTERFACE),
    "ps_write_fparameter": _rpc(rpc.OPNUM_WRITE, rpc.UUID_IO_PARAMETER_SERVER_INTERFACE),
    "ps_write_multiple": _rpc(rpc.OPNUM_WRITE, rpc.UUID_IO_PARAMETER_SERVER_INTERFACE),
}


def get_layout(name: str) -> PnioLayout:
    """按名称取布局，不存在时抛 KeyError（带可用布局列表）。"""
    try:
        return LAYOUTS[name]
    except KeyError as exc:
        raise KeyError(f"不存在 PROFINET 布局 {name!r}，可用布局：{sorted(LAYOUTS)}") from exc
