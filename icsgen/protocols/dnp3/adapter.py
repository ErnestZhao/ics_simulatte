"""DNP3 协议适配器。

把一次操作变成协议帧。字节层次是 **链路层( 传输层( 应用层 ))**：
应用层 = ``功能码 + 对象``，由本模块按 catalog 声明的布局拼出；
传输层与链路层（含两处 CRC）由 `framing` 负责。

一次操作产出请求与响应两帧，响应由从站发往主站。

## 地址与序号

DNP3 没有 Modbus 那样的事务号：链路上靠**源/目的地址**（16 位小端）与
传输序号配对。本仓把主站固定为 100、从站取 ``ctx.unit_id``（生成器传
的是 Modbus 的「未指定」0xFF，故回落成 1，见 :meth:`Dnp3Adapter._dst`），
请求 DIR=1/PRM=1、应答 DIR=0/PRM=0；传输序号取 ``ctx.transaction_id``
的低 4 位，与 Modbus 用事务号配对的思路一致。

## 异常与畸形

DNP3 不用「功能码 | 0x80」表达异常，而是靠应答头里的**内部指示字节
IIN**。异常位有两条口径可选：IEEE 1815 的 IIN2 bit6（0x40，DEVICE_ERROR）
与 bit1（0x02，请求对象未知）—— tshark **只解 bit0..bit5**（0x40 落在它
的位表之外，解出来是一条全「Not set」的空指示），故本仓取 bit1：
异常应答在 tshark 里看得见名目（`Requested Objects Unknown`），并带一条
`IIN Abnormality` 的协议告警 —— 异常帧本来就该被工具认出异常。

畸形变体改的是**链路层长度字段** —— DNP3 的定长分帧完全依赖它。实测
（tshark 4.4）把长度改**大**到超出 TCP 载荷，它的 TCP 预分帧直接不上交
dissector：Protocol 列只剩 TCP，一个 `dnp3.*` 字段都没有；改**小**则仍被
认成 DNP3，但报的是「块 CRC 错」（长度把块 CRC 切掉了）—— 那是把长度
故障伪装成校验和故障，反而混淆了形态。本仓取改大：一个纯长度 fault。
（只改长度不改 CRC —— 反过来说，改完必须重算链路 CRC，否则一帧里就有
两处故障。）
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
from .layouts import get_layout

#: catalog 文件位置
CATALOG_PATH = Path(__file__).resolve().parent / "catalog.yaml"

#: 主站（Master）缺省数据链路地址
MASTER_ADDRESS = 100

#: 从站（Outstation）缺省数据链路地址
OUTSTATION_ADDRESS = 1

#: 异常应答的 IIN2 —— bit1 请求对象未知（IEEE 1815 表 A.13，tshark 解得出来）
IIN_ERROR = 0x02

#: 异常应答的合并错误码（进 metadata，让帧里的 IIN 与它一致）
DNP3_EXCEPTION_CODE = IIN_ERROR


@dataclass(frozen=True)
class _OpPlan:
    """一次操作的取值方案，**请求侧与应答侧分开**。

    两侧的布局里有同名字段（对象头的 group/variation/qfi 在请求与应答里
    是两个不同的对象），合并成一份字典会让应答的对象头盖掉请求的 ——
    编出来的帧就成了「请求带着 g1v1 的限定符 0x18、却装着起止指标」，
    tshark 只能把它解成一个长度对不上的对象。

    ``floats`` 是 catalog 里声明为 ``number`` 的参数名：内核的字段宽度表
    没有 float32，布局里它们是 4 字节的 ``bytes`` 字段，只有这里知道
    要按 IEEE 754 小端换算。
    """

    layout: Layout
    plan: VariantPlan
    request: dict[str, Any] = field(default_factory=dict)
    response: dict[str, Any] = field(default_factory=dict)
    floats: frozenset[str] = frozenset()

    def encode_request(self) -> bytes:
        """拼功能码之后的请求对象。"""
        return encode(self.layout.request, self._bytes_for(self.layout.request, self.request))

    def encode_response(self) -> bytes:
        """拼功能码之后的应答体（IIN + 对象）。"""
        return encode(self.layout.response, self._bytes_for(self.layout.response, self.response))

    def _bytes_for(
        self, fields: tuple[Any, ...], values: dict[str, Any]
    ) -> dict[str, Any]:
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


class Dnp3Adapter:
    """DNP3 协议适配器。"""

    name = "dnp3"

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
        objects = planned.encode_request()
        payload = framing.build_frame(
            bytes([planned.plan.func_code]) + objects,
            dst=self._dst(ctx),
            src=self._src(ctx),
            seq=ctx.transaction_id & framing.SEQ_MASK,
        )
        if op.variant is Variant.MALFORMED:
            payload = _corrupt_length(payload)
        metadata: dict[str, Any] = {
            "func_code": planned.plan.func_code,
            "dst": self._dst(ctx),
            "src": self._src(ctx),
            "transport": ctx.transport,
            "is_exception": planned.plan.is_exception,
        }
        metadata.update(planned.plan.metadata)
        return ProtocolFrame(payload=payload, metadata=metadata)

    def build_response(self, op: Operation, ctx: BuildContext) -> ProtocolFrame | None:
        """把一次操作构建成从站应答帧。

        畸形帧没有可解析的应答，返回 None；异常变体只回 IIN（错误位置位）。
        非请求响应这一支（`dnp3.unsolicited_confirm` 的应答侧）由
        :meth:`_build_unsolicited` 走 UNS 位的专用形式。
        """
        entry = self.catalog.get(op.op)
        planned = self._values(op)
        if op.variant is Variant.MALFORMED:
            return None
        seq = ctx.transaction_id & framing.SEQ_MASK
        if entry.func_code == framing.FUNC_CONFIRM:
            return self._build_unsolicited(planned, ctx, seq)
        if planned.plan.is_exception:
            app = bytes([framing.FUNC_RESPONSE, 0x00, IIN_ERROR])
        else:
            app = bytes([framing.FUNC_RESPONSE]) + planned.encode_response()
        payload = framing.build_response_frame(
            app, dst=self._src(ctx), src=self._dst(ctx), seq=seq
        )
        metadata: dict[str, Any] = {
            "func_code": framing.FUNC_RESPONSE,
            "dst": self._src(ctx),
            "src": self._dst(ctx),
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

        live 端点要靠这份取值判断「这次操作有没有可顶成异常应答的参数」，
        口径与 :meth:`icsgen.protocols.enip.adapter.EnipAdapter.effective_params`
        一致 —— 变体的顶界由端点自己的触发表负责，不是这里。
        """
        return {**_param_defaults(self.catalog.get(op.op)), **op.params}

    # ---- 内部 ----

    def _build_unsolicited(
        self,
        planned: _OpPlan,
        ctx: BuildContext,
        seq: int,
    ) -> ProtocolFrame:
        """从站主动上报（UNS 位置位的 0x82 应答）。

        异常变体与其他操作同口径：只回 IIN 并置错误位 —— 上报本身就带着
        设备指示，不去拼一个正常的数据对象，否则这个操作的异常变体与
        正常变体就没有区别了。
        """
        app_ctrl = framing.FIR | framing.FIN | framing.UNS | seq
        if planned.plan.is_exception:
            app = bytes([app_ctrl, framing.FUNC_UNSOLICITED_RESPONSE, 0x00, IIN_ERROR])
        else:
            app = (
                bytes([app_ctrl, framing.FUNC_UNSOLICITED_RESPONSE])
                + planned.encode_response()
            )
        payload = framing.build_raw_frame(
            app,
            link_ctrl=framing.LINK_FUNC_USER_DATA,
            dst=self._src(ctx),
            src=self._dst(ctx),
            seq=seq,
        )
        return ProtocolFrame(
            payload=payload,
            metadata={
                "func_code": framing.FUNC_UNSOLICITED_RESPONSE,
                "dst": self._src(ctx),
                "src": self._dst(ctx),
                "transport": ctx.transport,
                "unsolicited": True,
                "is_exception": planned.plan.is_exception,
            },
        )

    def _values(self, op: Operation) -> _OpPlan:
        """解析一次操作：布局、变体方案与请求/应答两侧的取值。"""
        entry: OperationEntry = self.catalog.get(op.op)
        layout = get_layout(entry.layout)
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
            exception_code=DNP3_EXCEPTION_CODE,
        )

        # 请求侧直接用取值方案：`_build_values` 已按字段名把参数灌进去了
        request = dict(plan.request_values)
        # 应答侧以取值方案为准，只回显场景**显式点到**的参数（指标、
        # 设定点取值与品质）—— 纯请求侧的对象头与起止指标不外溢
        response_names = {f.name for f in layout.response}
        response = dict(plan.response_values)
        response.update({k: v for k, v in op.params.items() if k in response_names})

        if op.variant is Variant.BOUNDARY:
            for name in floats:
                maximum = maxima[name]
                if name in request:
                    request[name] = maximum
                if name in response_names:
                    response[name] = maximum
        return _OpPlan(
            layout=layout,
            plan=plan,
            request=request,
            response=response,
            floats=frozenset(floats),
        )

    @staticmethod
    def _dst(ctx: BuildContext) -> int:
        """请求的目的地址 = 从站数据链路地址。

        `unit_id` 是 Modbus 的概念，生成器一律传 0xFF（Modbus 的「未指定」）；
        真帧里的从站地址都在 1..1023，故 0xFF 回落成缺省从站地址 1。
        要轮询别的地址就显式传 unit_id。
        """
        unit_id = int(ctx.unit_id)
        return OUTSTATION_ADDRESS if unit_id in (0, 0xFF) else unit_id

    @staticmethod
    def _src(ctx: BuildContext) -> int:
        """请求的源地址 = 主站地址。"""
        return MASTER_ADDRESS


def _param_defaults(entry: OperationEntry) -> dict[str, Any]:
    """catalog 里声明了缺省值的参数。"""
    return {
        name: spec["default"]
        for name, spec in entry.params.items()
        if isinstance(spec, dict) and "default" in spec
    }


def _corrupt_length(payload: bytes) -> bytes:
    """把链路层长度字段改成与帧内容对不上的值（畸形变体）。

    改完要重算链路 CRC —— CRC 覆盖长度字段，不重算的话帧里就有两处
    faults（一个撒谎的长度 + 一个对不上的 CRC），畸形帧反而退化成了
    CRC 错帧。只坏长度，tshark 才会把「长度与内容不符」这个形态单独暴露出来。
    """
    broken = bytearray(payload)
    broken[2] = (broken[2] + 5) % 256
    broken[8:10] = framing.crc16(bytes(broken[0:8])).to_bytes(2, "little")
    return bytes(broken)


def load_dnp3_adapter() -> Dnp3Adapter:
    """加载内置 catalog 并构造适配器。"""
    return Dnp3Adapter(load_catalog(CATALOG_PATH))
