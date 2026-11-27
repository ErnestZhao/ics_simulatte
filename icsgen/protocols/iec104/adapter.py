"""IEC 60870-5-104 协议适配器。

把一次操作变成协议帧。字节层次是 **APCI ⊃ ASDU**：APCI 那六个字节由
:mod:`.framing` 负责，ASDU 的 typeId 由 catalog 的 ``func_code`` 声明、其余
字段由 :mod:`.layouts` 的布局拼装。

一次操作产出请求与响应两帧；S 帧与畸形帧没有响应。

⚠️ **没有应答的四类帧**：畸形帧、S 帧、``illegal_fc`` 的 U 帧（未定义功能位
组合是无效帧，真设备丢弃或断链，**不会回 con** —— 回了就等于承认那是合法
请求），以及场景写了 ``expect_response: false`` 的条目。前三类由
:meth:`Iec104Adapter.build_response` 自己判出 —— 场景里只需要把 ``illegal_fc``
那几条标成不等应答，不写也不会错。

## 序号

IEC 104 的 N(S)/N(R) 是**每条连接各自递增**的发送/接收计数，不是可以拿来
配对事务的标识。本仓两侧都用 ``ctx.transaction_id`` 的低 15 位当 N(S)（与
DNP3 用同一个传输序号做请求与应答是同一套简化），应答的 N(R) 取「请求的
N(S) + 1」—— 那一项语义上是站得住的：从站确实收到了到那帧为止的信息。
真正的配对靠 TCP 流里的先后顺序，不靠序号。

⚠️ 于是合成路径上的 N(S) 有一个可预见的失真：主站的 N(S) 每操作加一，
从站的 N(S) 也跟着每操作加一，而真设备的应答帧数可能与请求帧数不等
（总查询要回确认 + 一串数据帧 + 终止）。live 路径不受影响 —— 那边两端
各有一个真计数器。

## 异常与畸形

IEC 104 **没有 Modbus 那样的异常功能码**：否定确认是同一 typeId、同一 ASDU
形状，只把传送原因换成「原因 | 0x40」（本仓统一用 47|0x40 = 0x6F，未知信息
对象地址的负确认）。实测真设备的激活确认是**原样回显请求的对象字节**（含
SCO 的选择位、QOS 的 0x80），只把 COT 从 6 换成 7；本仓的异常应答同形，
只把 COT 换成 0x6F —— 于是 :meth:`Iec104Adapter.build_response` 的异常分支
与正常分支只差一个字节，与真设备在链路上的样子一致。

⚠️ 唯一的例外是读命令（C_RD_NA_1）：正向应答必须换成被读数据的类型（回
1/3/13/15），而否定确认按规范是**回显请求那一条 ASDU**，故 typeId 仍是 102。
两边形状不同不是不一致，而是规范本来就分这两种答法。

畸形变体改 **APDU 长度字段**（改小、且不低于 6）：tshark 4.4 对这种帧仍认成
IEC 104，但报一条 ``Invalid Apdulen`` 并置 ``_ws.malformed``；改大则整个
dissector 不上交，等于「这不是 IEC 104」，故排除。U/S 帧的长度恒为 4、减无可
减，不参与畸形变体（见 :func:`.framing.corrupt_length` 的下界钳制）。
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
    ApciFrame,
    EXCEPTION_CAUSE,
    RESPONSE_TYPEIDS,
    apci_of,
    get_layout,
)

#: catalog 文件位置
CATALOG_PATH = Path(__file__).resolve().parent / "catalog.yaml"

#: 异常应答的传送原因（未知信息对象地址 + P/N 位），同时进 metadata
IEC104_EXCEPTION_CODE = EXCEPTION_CAUSE


@dataclass(frozen=True)
class _OpPlan:
    """一次操作的取值方案，**请求侧与应答侧分开**。

    两侧的布局里有同名字段（``cause`` 尤其：请求是 Act(6)、应答是 ActCon(7)），
    合并成一份字典会让应答的原因盖掉请求的，编出来的帧就成了「请求带着激活
    确认」—— 一个 tshark 照样解得干净的静默语义错帧。

    ``floats`` 是 catalog 里声明为 ``number`` 的参数名：内核的字段宽度表没有
    float32，布局里它们是 4 字节的 ``bytes`` 字段，只有这里知道要按 IEEE 754
    小端换算。

    ``response_type_id`` 与请求的 typeId 可以不同（C_RD_NA_1 要按被读数据的
    类型回答），故一并算好。
    """

    layout: Layout
    apci: ApciFrame
    plan: VariantPlan
    request: dict[str, Any] = field(default_factory=dict)
    response: dict[str, Any] = field(default_factory=dict)
    floats: frozenset[str] = frozenset()
    #: 应答的 typeId；只有 C_RD_NA_1 这一族与请求不同（读什么类型就答什么类型）
    response_type_id: int = 0

    @property
    def request_type_id(self) -> int:
        return int(self.plan.func_code)

    def encode_request(self) -> bytes:
        """拼 typeId 之后的请求体。"""
        return encode(self.layout.request, self._bytes_for(self.layout.request, self.request))

    def encode_response(self) -> bytes:
        """拼 typeId 之后的应答体。

        否定确认用的字段表是**请求侧那一份**（理由见
        :func:`_echo_response`）：读命令的请求只有九字节头，拿应答侧的字段表
        去编会多出 ``siq`` / ``value`` 几个字节，就成了「带着假过程值的
        否定确认」。
        """
        fields = self.layout.request if self.plan.is_exception else self.layout.response
        return encode(fields, self._bytes_for(fields, self.response))

    def _bytes_for(self, fields: tuple[Any, ...], values: dict[str, Any]) -> dict[str, Any]:
        """按字段顺序挑出取值，并把浮点参数换成 4 字节小端。"""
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
                raw = struct.pack("<f", float(raw))
            out[f.name] = raw
        return out


class Iec104Adapter:
    """IEC 60870-5-104 协议适配器。"""

    name = "iec104"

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
        """把一次操作构建成主站请求帧。"""
        planned = self._values(op)
        ns = ctx.transaction_id & framing.SEQ_MASK
        if planned.apci.kind == framing.TYPE_U:
            payload = framing.u_frame(self._u_control(op, planned))
        elif planned.apci.kind == framing.TYPE_S:
            payload = framing.s_frame(ns)
        else:
            payload = framing.i_frame(ns, 0, bytes([planned.request_type_id]) + planned.encode_request())
            if op.variant is Variant.MALFORMED:
                payload = framing.corrupt_length(payload)
        metadata: dict[str, Any] = {
            "frame_type": _kind_name(planned.apci.kind),
            "func_code": planned.request_type_id,
            "type_id": planned.request_type_id,
            "ns": ns,
            "nr": 0,
            "transport": ctx.transport,
            "is_exception": planned.plan.is_exception,
        }
        metadata.update(planned.plan.metadata)
        return ProtocolFrame(payload=payload, metadata=metadata)

    def build_response(self, op: Operation, ctx: BuildContext) -> ProtocolFrame | None:
        """把一次操作构建成从站应答帧。

        四类情况没有应答：

        * **畸形帧** —— 长度在撒谎，设备解不出来就不会回话；
        * **S 帧** —— 它自己就是确认，不被确认；
        * **``illegal_fc`` 的 U 帧** —— 未定义的功能位组合是无效帧，真设备要么
          丢弃要么断链，**绝不会回 con**：回了就等于承认这是合法请求，那这个
          变体就与 normal 没区别了。所以这一支与 :mod:`.server` 同口径：只发
          不问，场景条目写 ``expect_response: false``。
        """
        planned = self._values(op)
        if op.variant is Variant.MALFORMED:
            return None
        ns = ctx.transaction_id & framing.SEQ_MASK
        if planned.apci.kind == framing.TYPE_U:
            if planned.apci.response_ctrl is None or op.variant is Variant.ILLEGAL_FC:
                return None
            payload = framing.u_frame(planned.apci.response_ctrl)
            type_id = int(planned.apci.response_ctrl)
        elif planned.apci.kind == framing.TYPE_S:
            return None
        else:
            # 否定确认**回显收到的那一条 ASDU**（规范的 mirroring），typeId 也
            # 一并回显；只有正向应答才把 typeId 换成被读数据的类型。
            # 于是 C_RD_NA_1 的异常应答带着 102 而不是 1 —— 与 :mod:`.server`
            # 的处理一字不差，否则 live 与合成两侧会因「谁的否定确认形状正确」
            # 而对不上。
            type_id = (
                planned.request_type_id if planned.plan.is_exception else planned.response_type_id
            )
            body = bytes([type_id]) + planned.encode_response()
            payload = framing.i_frame(ns, (ns + 1) & framing.SEQ_MASK, body)
        metadata: dict[str, Any] = {
            "frame_type": _kind_name(planned.apci.kind),
            "func_code": type_id,
            "type_id": type_id,
            "ns": ns,
            "nr": (ns + 1) & framing.SEQ_MASK,
            "transport": ctx.transport,
            "is_exception": planned.plan.is_exception,
        }
        if planned.plan.is_exception:
            metadata["exception_code"] = IEC104_EXCEPTION_CODE
        return ProtocolFrame(payload=payload, metadata=metadata)

    def inspect(self, op: str, payload: bytes, ctx: BuildContext, direction: str) -> FrameView:
        """解析一帧请求或应答，布局按操作名定位。"""
        entry = self.catalog.get(op)
        layout = get_layout(entry.layout)
        return inspect_frame(layout, payload, ctx, direction)

    def effective_params(self, op: Operation) -> dict[str, Any]:
        """catalog 缺省值与场景参数合并后的取值（不含变体的顶上界）。

        live 端点要靠这份取值判断「这次操作有没有可顶成否定确认的参数」，
        口径与 :meth:`icsgen.protocols.dnp3.adapter.Dnp3Adapter.effective_params`
        一致 —— 变体的顶界由端点自己的触发表负责，不是这里。
        """
        return {**_param_defaults(self.catalog.get(op.op)), **op.params}

    # ---- 内部 ----

    def _u_control(self, op: Operation, planned: _OpPlan) -> int:
        """U 帧发出去的那个控制字节；``illegal_fc`` 换成未定义的功能位组合。"""
        if op.variant is Variant.ILLEGAL_FC and planned.apci.illegal_ctrl is not None:
            return int(planned.apci.illegal_ctrl)
        return int(planned.apci.request_ctrl)

    def _values(self, op: Operation) -> _OpPlan:
        """解析一次操作：布局、APCI 形状、变体方案与两侧的取值。"""
        entry: OperationEntry = self.catalog.get(op.op)
        layout = get_layout(entry.layout)
        apci = apci_of(entry.layout)
        defaults: dict[str, Any] = _param_defaults(entry)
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
        # 浮点的边界由下面自己顶（内核只会按整数把字节顶满，不懂 IEEE 754），
        # 故从交给 plan_variant 的 maxima 里剔掉
        plan = plan_variant(
            layout=layout,
            op_name=op.op,
            func_code=entry.func_code if entry.func_code is not None else 0,
            params=params,
            variant=op.variant,
            maxima={k: v for k, v in maxima.items() if k not in floats},
            exception_code=IEC104_EXCEPTION_CODE,
        )

        request = dict(plan.request_values)
        if op.variant is Variant.BOUNDARY:
            for name in floats:
                if name in request:
                    request[name] = maxima[name]
        return _OpPlan(
            layout=layout,
            apci=apci,
            plan=plan,
            request=request,
            response=_echo_response(layout, request, plan),
            floats=frozenset(floats),
            response_type_id=RESPONSE_TYPEIDS.get(entry.layout, plan.func_code),
        )


def _echo_response(layout: Layout, request: dict[str, Any], plan: VariantPlan) -> dict[str, Any]:
    """按真设备的回显规则算应答侧的取值。

    实测口径：激活确认与否定确认都**原样回显请求的对象字节**（含限定符的
    选择位），只有传送原因换掉。于是应答侧的取值分三类：

    * 与请求同名的字段（``vsq`` / ``origin`` / ``common_address`` / ``ioa``
      以及限定符与设定点取值）→ 回显请求；
    * 只在应答里出现的字段（读命令应答带的 ``siq`` / ``value`` / ``qds``
      等）→ 用应答布局的缺省值，那正是本仓点表里那一点的值；
    * ``cause`` → **永不回显**，用应答布局自己的缺省值；异常时再换成 0x6F。

    异常分支连**字段表**都用请求侧的那一份：否定确认是回显收到的那条
    ASDU，而读命令的请求只有头、没有取值，把应答侧的取值字段混进去就得
    出一条「未知 IOA、但同时报上一个测量值」的帧 —— 工具照样解得干净，设
    备却不会这么发。
    """
    fields = layout.request if plan.is_exception else layout.response
    out: dict[str, Any] = {}
    for f in fields:
        if f.name != "cause" and f.name in request:
            out[f.name] = request[f.name]
        elif f.default is not None:
            out[f.name] = f.default
    if plan.is_exception:
        out["cause"] = EXCEPTION_CAUSE
    return out


def _param_defaults(entry: OperationEntry) -> dict[str, Any]:
    """catalog 里声明了缺省值的参数。"""
    return {
        name: spec["default"]
        for name, spec in entry.params.items()
        if isinstance(spec, dict) and "default" in spec
    }


def _kind_name(kind: int) -> str:
    """APCI 格式的显示名，进 metadata 用。"""
    return {framing.TYPE_I: "I", framing.TYPE_S: "S", framing.TYPE_U: "U"}.get(kind, "?")


def load_iec104_adapter() -> Iec104Adapter:
    """加载内置 catalog 并构造适配器。"""
    return Iec104Adapter(load_catalog(CATALOG_PATH))
