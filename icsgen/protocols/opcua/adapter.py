"""OPC UA Binary（IEC 62541-6）协议适配器。

把一次操作变成一条 OPC UA 消息。层次是 **消息头(8) ⊃ 安全层 ⊃ 服务体**：
骨架与类型编码在 `framing`，标量旋钮来自 `layouts` + `catalog.yaml`。

## 与内核布局的关系

`layouts` 只声明能被 boundary 顶格的标量（UInt32/UInt16/UInt8），字节由
`framing` 按 kwargs 拼 —— 适配器把 `plan.request_values`（布局字段）与
`params`（字符串/浮点直传参数）一起喂给对应的 `framing.build_*` 函数。

## 会话级旋钮的取值

安全信道号 / 令牌号 / 序列号 / 请求号是**跨帧一致**的东西，不是逐操作参数。
本仓的每条操作在数据集里是一条独立消息（生成器不做多帧握手编排），故取
一组固定且自洽的值：OPN 请求信道号 0（信道尚未建立），其余帧信道号
:data:`DEFAULT_SECURE_CHANNEL_ID`、令牌号 :data:`DEFAULT_TOKEN_ID`；请求号
取 ``ctx.transaction_id`` 的低 32 位（同事务的请求/应答同号，tshark 据此配对）。

## 两条错误通道

  · **exception 变体**（get_endpoints / read / write）→ 请求照常，**应答的
    ServiceResult 换成非 Good 状态码**（按操作查 :data:`EXCEPTION_RESULTS`）。
    `build` 产正常请求，`build_response` 见 `plan.is_exception` 换状态码；
  · **error 操作** → 整条消息就是 ERR（传输层错误），本身就是异常，
    `build_response` 返回 None。

## 单向操作：`build_response` 返回 None

`opcua.error`（ERR 是错误本身，没人再回它）与 `opcua.close_secure_channel`
（客户端拆链，服务端直接关 TCP 不再回帧）没有应答。场景里这两条写
`expect_response: false`。

⚠️ **tshark 需要完整会话才深解 MSG**：孤立一帧 MSG 会报 Malformed（见
`framing` 模块文档）。端到端对拍测试因此把操作排成 HEL→ACK→OPN→OPN resp→
MSG 的完整流再喂 tshark；单帧预览（`inspect`）不受此限，本模块自己解。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ...spec.catalog import Catalog, OperationEntry, load_catalog
from ..base import BuildContext, FrameView, OperationSpec, ProtocolFrame
from ..variants import VariantPlan, plan_variant
from . import framing
from .inspect import inspect_frame
from .layouts import get_layout

#: catalog 文件位置
CATALOG_PATH = Path(__file__).resolve().parent / "catalog.yaml"

#: 本仓固定使用的安全信道号与令牌号（OPN 请求除外，它必须是 0）
DEFAULT_SECURE_CHANNEL_ID = 0x1234
DEFAULT_TOKEN_ID = 1

#: 无应答的操作（见模块 docstring 的「单向操作」）
UNSOLICITED_OPERATIONS = frozenset({"opcua.error", "opcua.close_secure_channel"})

#: exception 变体应答的 ServiceResult（非 Good 状态码），键是操作名
EXCEPTION_RESULTS: dict[str, int] = {
    "opcua.get_endpoints": 0x80010000,  # Bad_ServerNotConnected
    "opcua.read": 0x803B0000,           # Bad_NodeIdUnknown
    "opcua.write": 0x80350000,          # Bad_WriteNotSupported
}

#: ERR 操作的缺省状态码（catalog 已给，这里兜底）
DEFAULT_ERROR_STATUS = 0x80000000

#: 布局名 → 消息类别（build/build_response 的分派键）
_MSG_KIND: dict[str, str] = {
    "hello": "hello",
    "error": "error",
    "open_secure_channel": "opn",
    "close_secure_channel": "clo",
    "get_endpoints": "msg",
    "create_session": "msg",
    "activate_session": "msg",
    "close_session": "msg",
    "read": "msg",
    "write": "msg",
}


@dataclass(frozen=True)
class _Planned:
    """一次操作的构建方案：有效参数、变体计划与布局取值。"""

    kind: str
    layout_name: str
    values: dict[str, Any]
    params: dict[str, Any]
    plan: VariantPlan

    @property
    def is_exception(self) -> bool:
        return self.plan.is_exception


class OpcuaAdapter:
    """OPC UA 协议适配器。"""

    name = "opcua"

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

    def build(self, op, ctx: BuildContext) -> ProtocolFrame:
        """把一次操作构建成客户端（或错误方）发出的消息。"""
        entry = self.catalog.get(op.op)
        planned = self._plan(op, entry)
        payload = self._build_request(planned, ctx)
        return ProtocolFrame(payload=payload, metadata=self._metadata(planned, ctx, "request"))

    def build_response(self, op, ctx: BuildContext) -> ProtocolFrame | None:
        """构建服务端回的那一帧；单向操作返回 None。"""
        entry = self.catalog.get(op.op)
        if op.op in UNSOLICITED_OPERATIONS:
            return None
        planned = self._plan(op, entry)
        payload = self._build_response(planned, ctx)
        return ProtocolFrame(payload=payload, metadata=self._metadata(planned, ctx, "response"))

    def inspect(self, op: str, payload: bytes, ctx: BuildContext, direction: str) -> FrameView:
        """解析一条消息，布局按操作名定位。"""
        entry = self.catalog.get(op)
        return inspect_frame(get_layout(entry.layout), payload, direction, entry.layout)

    # ---- 请求侧 ----

    def _build_request(self, planned: _Planned, ctx: BuildContext) -> bytes:
        v = planned.values
        p = planned.params
        kind = planned.kind
        rid = self._request_id(ctx)
        if kind == "hello":
            return framing.build_hello(
                version=int(v["version"]),
                recv_buf=int(v["receive_buffer"]),
                send_buf=int(v["send_buffer"]),
                max_msg=int(v["max_message"]),
                max_chunk=int(v["max_chunk"]),
                endpoint_url=str(p.get("endpoint_url", "opc.tcp://localhost:4840")),
            )
        if kind == "error":
            return framing.build_error(
                status_code=int(v["status_code"]) & 0xFFFFFFFF,
                reason=p.get("reason"),
            )
        if kind == "opn":
            return framing.build_open_secure_channel(
                request_id=rid, sequence_number=1, secure_channel_id=0,
                client_protocol_version=int(v["client_protocol_version"]),
                security_mode=int(v["security_mode"]),
                token_request_type=int(v["request_type"]),
                requested_lifetime=int(v["lifetime"]),
            )
        if kind == "clo":
            return framing.build_close_secure_channel(
                secure_channel_id=DEFAULT_SECURE_CHANNEL_ID,
                sequence_number=10, request_id=rid,
            )
        # MSG 服务
        svc = int(planned.plan.func_code)
        body = self._request_body(planned, svc)
        return framing.build_msg_request(
            service_type_id=svc,
            secure_channel_id=DEFAULT_SECURE_CHANNEL_ID,
            token_id=DEFAULT_TOKEN_ID, sequence_number=3, request_id=rid,
            request_handle=rid, body=body,
        )

    def _request_body(self, planned: _Planned, svc: int) -> bytes:
        v = planned.values
        p = planned.params
        if svc == framing.SVC_GET_ENDPOINTS_REQ:
            ep = p.get("endpoint_url")
            return framing.get_endpoints_body(endpoint_url=ep or None)
        if svc == framing.SVC_CREATE_SESSION_REQ:
            return framing.create_session_body(
                session_name=str(p.get("session_name", "icsgen-session")),
                requested_timeout=float(p.get("requested_session_timeout", 600000.0)),
                max_requests=int(v["max_response_message_size"]),
            )
        if svc == framing.SVC_ACTIVATE_SESSION_REQ:
            return framing.activate_session_body()
        if svc == framing.SVC_CLOSE_SESSION_REQ:
            return framing.close_session_body(delete_subscriptions=bool(int(v["delete_subscriptions"])))
        if svc == framing.SVC_READ_REQ:
            node = {"namespace": int(v["node_namespace"]),
                    "identifier": int(v["node_identifier"]),
                    "attribute_id": int(v["attribute_id"])}
            return framing.read_body(
                max_age=float(p.get("maximum_age", 0.0)),
                timestamps_to_return=int(v["timestamps_to_return"]),
                nodes=[node],
            )
        if svc == framing.SVC_WRITE_REQ:
            node = {"namespace": int(v["node_namespace"]),
                    "identifier": int(v["node_identifier"]),
                    "attribute_id": int(v["attribute_id"]),
                    "value_type": 11, "value": float(p.get("value", 0.0))}
            return framing.write_body(nodes=[node])
        return b""

    # ---- 应答侧 ----

    def _build_response(self, planned: _Planned, ctx: BuildContext) -> bytes:
        v = planned.values
        kind = planned.kind
        rid = self._request_id(ctx)
        result = self._service_result(planned)
        if kind == "hello":
            return framing.build_acknowledge(
                version=int(v.get("version", 0)),
                recv_buf=int(v.get("receive_buffer", 65535)),
                send_buf=int(v.get("send_buffer", 65535)),
                max_msg=int(v.get("max_message", 0)),
                max_chunk=int(v.get("max_chunk", 0)),
            )
        if kind == "opn":
            return framing.build_open_secure_channel_response(
                request_id=rid, sequence_number=2,
                secure_channel_id=DEFAULT_SECURE_CHANNEL_ID, token_id=DEFAULT_TOKEN_ID,
                revised_lifetime=int(v.get("revised_lifetime", 3600000)),
            )
        svc = int(planned.plan.func_code)
        body = self._response_body(svc, result)
        return framing.build_msg_response(
            service_type_id=self._response_type_id(svc),
            secure_channel_id=DEFAULT_SECURE_CHANNEL_ID,
            token_id=DEFAULT_TOKEN_ID, sequence_number=4, request_id=rid,
            request_handle=rid, service_result=result, body=body,
        )

    def _response_type_id(self, svc: int) -> int:
        """请求 TypeId → 应答 TypeId（⚠️ 不是简单 +1：ReadRequest=631 而 ReadResponse=634）。"""
        return _RESPONSE_TYPE_ID.get(svc, svc + 1)

    def _response_body(self, svc: int, result: int) -> bytes:
        # 出错应答（ServiceResult 非 Good）：结果数组给空，但 ReadResponse/
        # WriteResponse 有两个数组（Results + DiagnosticInfos），空 body 仍要
        # 带上 DiagnosticInfos 的 null（否则截断 → tshark Malformed）。故复用
        # 正常 body 的 count=0 形态，而不是裸发一个 `0`。
        if result != 0:
            if svc == framing.SVC_READ_REQ:
                return framing.read_response_body(count=0)
            if svc == framing.SVC_WRITE_REQ:
                return framing.write_response_body(count=0)
            if svc == framing.SVC_GET_ENDPOINTS_REQ:
                return framing.get_endpoints_response_body()
            return struct_empty_result(svc)
        if svc == framing.SVC_GET_ENDPOINTS_REQ:
            return framing.get_endpoints_response_body()
        if svc == framing.SVC_CREATE_SESSION_REQ:
            return framing.create_session_response_body()
        if svc == framing.SVC_ACTIVATE_SESSION_REQ:
            return framing.activate_session_response_body()
        if svc == framing.SVC_CLOSE_SESSION_REQ:
            return framing.close_session_response_body()
        if svc == framing.SVC_READ_REQ:
            return framing.read_response_body(count=1)
        if svc == framing.SVC_WRITE_REQ:
            return framing.write_response_body(count=1)
        return b""

    # ---- 内部 ----

    def _plan(self, op, entry: OperationEntry) -> _Planned:
        layout = get_layout(entry.layout)
        defaults: dict[str, Any] = {}
        maxima: dict[str, int] = {}
        for name, spec in entry.params.items():
            if not isinstance(spec, dict):
                continue
            if "default" in spec:
                defaults[name] = spec["default"]
            if "maximum" in spec and spec.get("type") == "integer":
                maxima[name] = int(spec["maximum"])
        params: dict[str, Any] = {**defaults, **op.params}
        plan = plan_variant(
            layout=layout,
            op_name=op.op,
            func_code=int(entry.func_code or 0),
            params=params,
            variant=op.variant,
            maxima=maxima,
            exception_code=EXCEPTION_RESULTS.get(op.op, 0),
        )
        values = dict(plan.request_values)
        return _Planned(
            kind=_MSG_KIND[entry.layout],
            layout_name=entry.layout,
            values=values,
            params=params,
            plan=plan,
        )

    @staticmethod
    def _request_id(ctx: BuildContext) -> int:
        return int(ctx.transaction_id) & 0xFFFFFFFF or 1

    def _service_result(self, planned: _Planned) -> int:
        if planned.is_exception:
            return EXCEPTION_RESULTS.get(planned.plan.metadata.get("op", ""), 0x80000000)
        return 0

    def _metadata(self, planned: _Planned, ctx: BuildContext, direction: str) -> dict[str, Any]:
        md: dict[str, Any] = {
            "func_code": planned.plan.func_code,
            "code_width": 4,
            "message_kind": planned.kind,
            "direction": direction,
            "transport": ctx.transport,
            "is_exception": planned.is_exception and direction == "response",
        }
        if planned.kind in ("opn", "clo", "msg"):
            md["secure_channel_id"] = (
                0 if (planned.kind == "opn" and direction == "request")
                else DEFAULT_SECURE_CHANNEL_ID
            )
        result = self._service_result(planned)
        if result != 0 and direction == "response":
            md["exception_code"] = result
        md.update(planned.plan.metadata)
        return md


#: 请求 TypeId → 应答 TypeId（相邻但差值不固定，逐条列全）
_RESPONSE_TYPE_ID: dict[int, int] = {
    framing.SVC_OPEN_SECURE_CHANNEL_REQ: framing.SVC_OPEN_SECURE_CHANNEL_RESP,
    framing.SVC_CLOSE_SECURE_CHANNEL_REQ: framing.SVC_CLOSE_SECURE_CHANNEL_RESP,
    framing.SVC_GET_ENDPOINTS_REQ: framing.SVC_GET_ENDPOINTS_RESP,
    framing.SVC_CREATE_SESSION_REQ: framing.SVC_CREATE_SESSION_RESP,
    framing.SVC_ACTIVATE_SESSION_REQ: framing.SVC_ACTIVATE_SESSION_RESP,
    framing.SVC_CLOSE_SESSION_REQ: framing.SVC_CLOSE_SESSION_RESP,
    framing.SVC_READ_REQ: framing.SVC_READ_RESP,
    framing.SVC_WRITE_REQ: framing.SVC_WRITE_RESP,
}


def struct_empty_result(svc: int) -> bytes:
    """整体失败应答的结果数组：空数组（count 0）。

    ServiceResult 非 Good 时，逐操作结果数组给空即可 —— 与规范一致，
    tshark 也不再深解结果。
    """
    import struct

    return struct.pack("<i", 0)


def load_opcua_adapter() -> OpcuaAdapter:
    """加载内置 catalog 并构造适配器。"""
    return OpcuaAdapter(load_catalog(CATALOG_PATH))
