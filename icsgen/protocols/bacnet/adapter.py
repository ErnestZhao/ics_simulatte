"""BACnet/IP 协议适配器。

把一次操作变成一帧 BACnet/IP。字节层次是 **BVLC( NPDU( APDU( 服务参数 )))**：
服务参数由 catalog 声明的布局拼出（tagged value 序列），APDU / NPDU / BVLC
三层外壳由形态表 `layouts.SHAPES` 决定、`framing` 落字节。

一次操作产出一对请求/应答（非确认服务与广播分发形式只有请求）。

## 会话标识

BACnet 没有 Modbus 那样的事务号，确认服务靠 **Invoke ID**（1 字节）配对。
本仓取 ``ctx.transaction_id`` 的低 8 位 —— 与 DNP3 取传输序号、Modbus 用
事务号是同一个思路。应答侧必须用同一个 Invoke ID，否则 tshark 的
`bacapp.invokeID` 对不上请求，会话就串不起来。

NPDU 的 Expecting-Reply 位只对确认请求置 1（规范里它就是在说「我要等
一个带同一 Invoke ID 的应答」）；应答侧一律 0。

## 异常与畸形

异常变体回 **Error PDU**：`50 | invoke | 服务码 | 91 错误类 | 91 错误码`，
(类, 码) 按操作取自形态表的 ``errors`` —— 「读一个不存在的属性」与
「口令不对」不是同一个错。链路管理报文没有 APDU，异常形式是一条
**BVLC-Result 带 NAK 结果码**（`shape.bvlc_reject`：注册被拒 0x0030、
读表被拒 0x0020，两个码都有真帧）—— 对 Register-Foreign 来说那就是它
正常应答的那一类报文、只差结果码，而 Read-BDT 的 Ack 载荷是表项、没有
结果码字段可写，靠 `shape.reject_service` 整个换成 BVLC-Result。

⚠️ **非确认服务不产应答**：没有 Invoke ID 就没有可以拒绝的请求，硬造一条
Error PDU 会被 tshark 报成「应答找不到对应的请求」，是一条自造的异常帧。

畸形变体坏的是 **BVLC 长度字段**（第 2-3 字节，大端，含 4 字节头）：
BACnet/IP 的定长分帧全靠它，UDP 载荷本身有长度。与 DNP3 同一口径 ——
把长度改**大**于实际载荷：tshark 的 UDP dissector 按声明长度切片，切不满
就是一条长度 fault，而不是把故障伪装成校验和错（BACnet/IP 的载荷根本没有
CRC 字段，改不了）。改完不需要重算任何校验。
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ...codec.encoder import encode
from ...codec.fields import Layout
from ...spec.catalog import Catalog, OperationEntry, load_catalog
from ...spec.model import Operation, Variant
from ..base import BuildContext, FrameView, OperationSpec, ProtocolFrame
from ..variants import VariantPlan, plan_variant
from . import framing
from .inspect import inspect_frame
from .layouts import (
    APDU_CONFIRMED_REQUEST,
    APDU_NONE,
    RESPONSE_NONE,
    RESPONSE_SIMPLE_ACK,
    RESPONSE_UNCONFIRMED,
    get_layout,
    get_shape,
)

#: catalog 文件位置
CATALOG_PATH = Path(__file__).resolve().parent / "catalog.yaml"


@dataclass(frozen=True)
class _OpPlan:
    """一次操作的取值方案，**请求侧与应答侧分开**。

    两侧布局里有同名字段（readProperty 的 ``obj_tag`` / ``oid`` /
    ``prop_tag`` 在请求与复杂应答里各出现一次），合并成一份字典会让
    应答侧的取值覆盖请求的 —— 而这两侧的字节本来就是两条帧。

    ``floats`` 是 catalog 里声明为 ``number`` 的参数名：内核的字段宽度表
    没有 float32，布局里它们是 4 字节的 ``bytes`` 字段，只有这里知道
    要按 IEEE 754 单精度换算（端序见 ``framing.real_bytes``）。
    """

    layout: Layout
    shape: Any
    plan: VariantPlan
    request: dict[str, Any] = field(default_factory=dict)
    response: dict[str, Any] = field(default_factory=dict)
    floats: frozenset[str] = frozenset()

    def encode_request(self) -> bytes:
        """拼 APDU 之后的请求服务参数。"""
        return encode(self.layout.request, self._bytes_for(self.layout.request, self.request))

    def encode_response(self) -> bytes:
        """拼 APDU 之后的应答服务参数（复杂应答回显对象与属性）。"""
        return encode(self.layout.response, self._bytes_for(self.layout.response, self.response))

    def _bytes_for(
        self, fields: tuple[Any, ...], values: dict[str, Any]
    ) -> dict[str, Any]:
        """按字段顺序挑出取值，并把浮点参数换成 4 字节 IEEE 754。"""
        out: dict[str, Any] = {}
        for f in fields:
            if f.name in values:
                raw = values[f.name]
            elif f.default is not None:
                raw = f.default
            else:
                continue
            if (
                f.name in self.floats
                and isinstance(raw, (int, float))
                and not isinstance(raw, bool)
            ):
                raw = framing.real_bytes(raw)
            out[f.name] = raw
        return out


def _param_defaults(entry: OperationEntry) -> dict[str, Any]:
    """catalog 为这个操作类型声明的缺省值。"""
    return {
        name: spec["default"]
        for name, spec in entry.params.items()
        if isinstance(spec, dict) and "default" in spec
    }


class BacnetAdapter:
    """BACnet/IP 协议适配器。"""

    name = "bacnet"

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

    def build(self, op: Operation, ctx: BuildContext) -> ProtocolFrame:
        """把一次操作构建成请求帧。"""
        planned = self._values(op)
        shape = planned.shape
        params = planned.encode_request()
        invoke_id = ctx.transaction_id & 0xFF
        if shape.apdu == APDU_NONE:
            # 链路管理报文：BVLC 功能码之后直接是管理载荷，没有 NPDU
            payload = framing.build_bvlc(shape.service, params)
        else:
            if shape.apdu == APDU_CONFIRMED_REQUEST:
                apdu = framing.build_confirmed_request(shape.service, params, invoke_id)
            else:
                apdu = framing.build_unconfirmed_request(shape.service, params)
            payload = framing.build_frame(
                apdu,
                bvlc_function=shape.bvlc_function,
                expecting_reply=shape.apdu == APDU_CONFIRMED_REQUEST,
                routed=shape.routed,
            )
        if op.variant is Variant.MALFORMED:
            payload = _corrupt_bvlc_length(payload)
        metadata: dict[str, Any] = {
            "service": shape.service,
            "bvlc_function": shape.bvlc_function,
            "apdu": shape.apdu,
            "invoke_id": invoke_id,
            "transport": ctx.transport,
            "is_exception": planned.plan.is_exception,
        }
        metadata.update(planned.plan.metadata)
        return ProtocolFrame(payload=payload, metadata=metadata)

    def build_response(self, op: Operation, ctx: BuildContext) -> ProtocolFrame | None:
        """把一次操作构建成应答帧。

        畸形帧没有可解析的应答；非确认服务与广播分发形式不配对应答
        （形态表里 ``response`` 为 ``none``）；确认服务的异常变体回 Error PDU。
        """
        planned = self._values(op)
        shape = planned.shape
        if op.variant is Variant.MALFORMED or shape.response == RESPONSE_NONE:
            return None
        invoke_id = ctx.transaction_id & 0xFF
        ack_service = shape.response_service if shape.response_service is not None else shape.service

        if shape.apdu == APDU_NONE:
            # 链路管理应答：BVLC 功能码换成该功能的应答功能码（Register-Foreign
            # 换的是 BVLC-Result），异常变体的区别只在结果码
            # （取值已在 `_values` 里换成 bvlc_reject）
            if planned.plan.is_exception and shape.reject_service is not None:
                # 本功能的应答载荷里没有结果码字段可写非 0（Read-BDT-Ack 是表项）
                # —— 拒绝形式是**另一类**管理报文：BVLC-Result + 2 字节 NAK 码
                ack_service = shape.reject_service
                body = struct.pack(">H", shape.bvlc_reject)
            else:
                body = planned.encode_response()
            payload = framing.build_bvlc(ack_service, body)
        else:
            if planned.plan.is_exception:
                if shape.apdu != APDU_CONFIRMED_REQUEST:
                    # 非确认请求没有 Invoke ID，也就没有可以拒绝它的应答
                    return None
                apdu = framing.build_error(ack_service, invoke_id, *shape.errors)
            elif shape.response == RESPONSE_SIMPLE_ACK:
                apdu = framing.build_simple_ack(ack_service, invoke_id)
            elif shape.response == RESPONSE_UNCONFIRMED:
                # who-Is 的回话是那台设备的 I-Am —— 另一条非确认请求
                apdu = framing.build_unconfirmed_request(ack_service, planned.encode_response())
            else:
                apdu = framing.build_complex_ack(ack_service, planned.encode_response(), invoke_id)
            bvlc = (
                framing.BVLC_BROADCAST
                if shape.response == RESPONSE_UNCONFIRMED
                else framing.BVLC_UNICAST
            )
            payload = framing.build_frame(apdu, bvlc_function=bvlc, expecting_reply=False)
        metadata: dict[str, Any] = {
            "service": ack_service,
            "apdu": shape.apdu,
            "invoke_id": invoke_id,
            "transport": ctx.transport,
            "is_exception": planned.plan.is_exception,
        }
        return ProtocolFrame(payload=payload, metadata=metadata)

    def inspect(self, op: str, payload: bytes, ctx: BuildContext, direction: str) -> FrameView:
        """解析一帧请求或应答，布局按操作名定位。"""
        entry = self.catalog.get(op)
        layout = get_layout(entry.layout)
        return inspect_frame(layout, payload, ctx, direction)

    def effective_params(self, op: Operation) -> dict[str, Any]:
        """catalog 缺省值与场景参数合并后的取值（不含变体的顶上界）。

        live 端点要用外部协议栈的 API 表达同一次操作，用的就是这份取值。
        让它自己再拼一遍缺省值，就会出现「build 用一套、端点用另一套」。
        """
        return {**_param_defaults(self.catalog.get(op.op)), **op.params}

    # ---- 内部 ----

    def _values(self, op: Operation) -> _OpPlan:
        """解析一次操作：布局、形态、变体方案与请求/应答两侧的取值。"""
        entry: OperationEntry = self.catalog.get(op.op)
        layout = get_layout(entry.layout)
        shape = get_shape(entry.layout)
        defaults = _param_defaults(entry)
        maxima: dict[str, int] = {}
        floats: set[str] = set()
        for name, spec in entry.params.items():
            if not isinstance(spec, dict):
                continue
            if "maximum" in spec:
                maxima[name] = int(spec["maximum"])
            if spec.get("type") == "number":
                floats.add(name)
        params = {**defaults, **op.params}
        # 异常码：APDU 类操作是 Error PDU 的错误码，链路管理报文是结果码
        exception_code = shape.bvlc_reject if shape.apdu == APDU_NONE else shape.errors[1]
        # 浮点的边界由下面自己顶（内核只会按整数把字节顶满，不懂 IEEE 754），
        # 故从交给 plan_variant 的 maxima 里剔掉
        plan = plan_variant(
            layout=layout,
            op_name=op.op,
            func_code=entry.func_code if entry.func_code is not None else shape.service,
            params=params,
            variant=op.variant,
            maxima={k: v for k, v in maxima.items() if k not in floats},
            exception_code=exception_code,
        )

        # 请求侧直接用取值方案：`_build_values` 已按字段名把参数灌进去了
        request = dict(plan.request_values)
        # 应答侧以布局的缺省值为准，只回显场景**显式点到**的参数
        request_names = {f.name for f in layout.request}
        response_names = {f.name for f in layout.response}
        response = dict(plan.response_values)
        response.update({k: v for k, v in op.params.items() if k in response_names})

        if op.variant is Variant.BOUNDARY:
            for name in floats:
                maximum = maxima.get(name)
                if maximum is None:
                    continue
                if name in request:
                    request[name] = maximum
                if name in response_names:
                    response[name] = maximum
            # 只在应答侧出现的参数（Read-BDT 应答的 bdt_port）内核碰不到 ——
            # `_apply_boundary` 只走请求布局，不补就会让边界变体与正常变体
            # 逐字节相同，白占一条覆盖条目
            for name, maximum in maxima.items():
                if name in floats or name in request_names:
                    continue
                if name in response_names:
                    response[name] = maximum

        # 对象标识符：场景里的两个十进制数拼成 32 位线上值。
        # 边界变体只顶实例号 —— 类型号顶到 1023 会得到一个 tshark
        # 认不出名目的对象类型，边界样本反而解不出字段。
        for type_param, instance_param, oid_field in shape.oids:
            object_type = int(params.get(type_param, 0))
            instance = int(params.get(instance_param, 0))
            if op.variant is Variant.BOUNDARY:
                instance = min(
                    maxima.get(instance_param, framing.MAX_OBJECT_INSTANCE),
                    framing.MAX_OBJECT_INSTANCE,
                )
            value = framing.object_identifier(object_type, instance)
            # oid 字段可能只在某一侧出现（iam_oid 只在应答侧，element_oid 只在
            # 应答侧），也可能两侧都有（readProperty 的应答回显同一个对象）
            if oid_field in request_names:
                request[oid_field] = value
            if oid_field in response_names:
                response[oid_field] = value

        if shape.echo_params:
            # 复杂应答回显请求的对象、属性与数组指标 —— 逐字段拿请求的**最终**
            # 取值（在边界顶完、oid 合成完之后），否则会出现「请求问属性 255、
            # 应答答属性 85」这种工具看不出来、人一眼看出不对的配对
            response.update({k: v for k, v in request.items() if k in response_names})

        if plan.is_exception:
            # 链路管理报文的拒绝形式：结果码非 0。它出现在哪一侧取决于
            # 那个操作的应答长什么样 —— Register-Foreign 的应答就是
            # BVLC-Result，改的是它应答侧的 `result`；BVLC-Result 本来就没有
            # 应答，非 0 结果码写在它自己那一条帧里。Read-BDT 两条都不适用
            # （它的应答是表项），走 `shape.reject_service` 另发一条
            if "result" in response_names:
                response["result"] = shape.bvlc_reject
            if "result" in request_names:
                request["result"] = shape.bvlc_reject
        return _OpPlan(
            layout=layout,
            shape=shape,
            plan=plan,
            request=request,
            response=response,
            floats=frozenset(floats),
        )


def _corrupt_bvlc_length(payload: bytes) -> bytes:
    """把 BVLC 长度字段改成大于实际载荷的值（畸形变体）。

    只改长度：BACnet/IP 的载荷没有校验字段可坏，而长度是这一层唯一的
    分帧依据 —— tshark 按它切片，切不出来就是一条纯长度 fault。
    封顶到 0xFFFF（长度字段只有 2 字节），不做掩码回绕：回绕出来的小
    长度会把截断伪装成「帧变短了」，与要暴露的形态不是一回事。
    """
    broken = bytearray(payload)
    declared = struct.unpack(">H", broken[2:4])[0]
    broken[2:4] = struct.pack(">H", min(declared + 8, 0xFFFF))
    return bytes(broken)


def load_bacnet_adapter() -> BacnetAdapter:
    """加载内置 catalog 并构造适配器。"""
    return BacnetAdapter(load_catalog(CATALOG_PATH))
