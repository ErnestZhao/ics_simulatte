"""EtherCAT（IEC 61158 Type 12）协议适配器。

把一次操作变成一个 EtherCAT 数据报帧：**帧头(2) ⊃ 数据报**。帧头与数据报的
字节由 :mod:`framing` 按 cmd + 参数拼，标量旋钮来自 `layouts` + `catalog.yaml`。

## 与内核布局的关系

`layouts` 只声明能被 boundary 顶格的整型旋钮（index / adp / ado /
logical_address / wkc / irq），字节由 `framing` 按 kwargs 拼 —— 适配器把
`plan.request_values`（布局字段）与 `params`（data / roundtrip / more 直传参数）
一起喂给 :func:`framing.build_datagram`。

## 三条故障通道

  · **exception 变体** → 数据报照常构造，但 **WKC 归 0**：主站发了读/写、却
    没有任何从站把工作量计数加上，= 该次操作没有设备响应。结构合法、tshark
    不报错，但 WKC 说明「没干活」；metadata 的 `exception_code` 就是 0；
  · **illegal_fc 变体** → 命令码换成 :data:`ILLEGAL_COMMAND`（未知值），tshark
    念 `<UNKNOWN: n>`。⚠️ `plan_variant` 的 ILLEGAL_FC **不改 func_code 取值**
    （它只把 catalog 的 cmd 记进 metadata），所以改写必须在这里做 —— 传进去的
    `plan.func_code` 仍是真命令码，帧里躺的是未知码，两者本就该不同；
  · **malformed 变体** → 给 :func:`framing.build_datagram` 传一个大于实际数据
    段字节的 `declared_length`，让数据报 Length 谎报 —— 实测 tshark 报
    `[Malformed Packet: ECAT]`。

## 单向流：`build_response` 恒返回 None

EtherCAT 的过程数据是「主站发数据报 → 环形网络上的从站就地读写并把 WKC 加
上去 → 帧回到主站」。在**单点抓包**里看到的就是这些带 WKC 的数据报本身 —— 数据
报的 WKC 字段已经是「结果」，再造一条「应答帧」只会重复同一个 idx / 数据，不是
一次独立的协议交互。这与 PROFINET RT 的循环帧、C37.118 的单向流同理，故
`build_response` 恒返回 None，场景每条写 `expect_response: false`。

✅ 实测（tshark 4.4.14，见 `ec-verify`）：normal / boundary / exception /
illegal_fc 四类产物全部零 Malformed，逐字段可解；malformed 变体如期报
`[Malformed Packet: ECAT]`。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ...spec.catalog import Catalog, OperationEntry, load_catalog
from ...spec.model import Operation, Variant
from ..base import BuildContext, FrameView, OperationSpec, ProtocolFrame
from ..variants import VariantPlan, plan_variant
from . import framing
from .inspect import inspect_frame
from .layouts import get_layout

#: catalog 文件位置
CATALOG_PATH = Path(__file__).resolve().parent / "catalog.yaml"

#: illegal_fc 变体写进命令字节的未知码（tshark 念 `<UNKNOWN: 15>`，不报 Malformed）
ILLEGAL_COMMAND = 0x0F

#: exception 变体写进 WKC 的值（0 = 没有从站把工作量计数加上）
EXCEPTION_WKC = 0

#: malformed 变体给 Length 字段加的谎报增量（声明的数据段比实际多出这么多字节，
#: 实测这个量足以让 tshark 越过可读末尾报 Malformed，又不会把数据报撑爆）
MALFORMED_LENGTH_SLACK = 8

#: 不进整型布局、由 params 直传给 framing 的参数
_DIRECT_PARAMS = ("data", "roundtrip", "more")


@dataclass(frozen=True)
class _Planned:
    """一次操作的构建方案：命令码、有效参数、变体计划。"""

    cmd: int
    values: dict[str, Any]
    params: dict[str, Any]
    plan: VariantPlan

    @property
    def is_exception(self) -> bool:
        return self.plan.is_exception


class EthercatAdapter:
    """EtherCAT 协议适配器。"""

    name = "ethercat"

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
        """把一次操作构建成一条 EtherCAT 数据报帧。"""
        entry = self.catalog.get(op.op)
        planned = self._plan(op, entry)
        payload = self._build_frame(planned, op.variant)
        return ProtocolFrame(payload=payload, metadata=self._metadata(planned, ctx, op.variant))

    def build_response(self, op: Operation, ctx: BuildContext) -> ProtocolFrame | None:
        """本协议没有应答帧（见模块 docstring 的「单向流」）。"""
        return None

    def inspect(self, op: str, payload: bytes, ctx: BuildContext, direction: str) -> FrameView:
        """解析一帧，布局按操作名定位。"""
        entry = self.catalog.get(op)
        return inspect_frame(get_layout(entry.layout), payload, direction, entry.layout)

    def effective_params(self, op: Operation) -> dict[str, Any]:
        """catalog 缺省值与场景参数合并后的取值（不含变体的顶上界）。

        live 端点与自研从站都要靠这份取值知道「这次操作真正读写哪些寄存器、
        数据段多长」，好把 WKC 加对 —— 口径与
        :meth:`icsgen.protocols.hartip.adapter.HartipAdapter.effective_params`
        一致：boundary 的顶界由 :meth:`_plan`（端点侧则是触发表）负责，不是这里。
        """
        return {**_param_tables(self.catalog.get(op.op))[0], **op.params}

    # ---- 内部 ----

    def _plan(self, op: Operation, entry: OperationEntry) -> _Planned:
        """解析一次操作：有效参数 → 变体方案 → 落定命令码。"""
        layout = get_layout(entry.layout)
        defaults, maxima = _param_tables(entry)
        params: dict[str, Any] = {**defaults, **op.params}
        plan = plan_variant(
            layout=layout,
            op_name=op.op,
            func_code=int(entry.func_code or 0),
            params=params,
            variant=op.variant,
            maxima=maxima,
            exception_code=EXCEPTION_WKC,
        )
        # 落定上线命令码：illegal_fc 换成未知码，其余用真命令码
        cmd = ILLEGAL_COMMAND if op.variant is Variant.ILLEGAL_FC else int(plan.func_code)
        return _Planned(
            cmd=cmd,
            values=dict(plan.request_values),
            params=params,
            plan=plan,
        )

    def _build_frame(self, planned: _Planned, variant: Variant) -> bytes:
        """按方案拼一帧（帧头 + 单数据报）。"""
        address = framing.encode_address(
            planned.cmd,
            adp=int(planned.values["adp"]),
            ado=int(planned.values["ado"]),
            logical_address=int(planned.values["logical_address"]),
        )
        data = _data_bytes(planned.params.get("data"))
        wkc = int(planned.values["wkc"])
        if planned.is_exception:
            wkc = EXCEPTION_WKC
        declared_length: int | None = None
        if variant is Variant.MALFORMED:
            declared_length = len(data) + MALFORMED_LENGTH_SLACK
        datagram = framing.build_datagram(
            planned.cmd,
            int(planned.values["index"]),
            address,
            data,
            irq=int(planned.values["irq"]),
            wkc=wkc,
            roundtrip=bool(int(planned.params.get("roundtrip", 0) or 0)),
            more=bool(int(planned.params.get("more", 0) or 0)),
            declared_length=declared_length,
        )
        return framing.build_frame([datagram])

    def _metadata(
        self, planned: _Planned, ctx: BuildContext, variant: Variant
    ) -> dict[str, Any]:
        md: dict[str, Any] = {
            "func_code": planned.cmd,
            "code_width": 1,
            "command_name": framing.command_name(planned.cmd),
            "logical": framing.is_logical(planned.cmd),
            "index": int(planned.values["index"]),
            "irq": int(planned.values["irq"]),
            "transport": ctx.transport,
            "is_exception": planned.is_exception,
        }
        if framing.is_logical(planned.cmd):
            md["logical_address"] = int(planned.values["logical_address"])
        else:
            md["adp"] = int(planned.values["adp"])
            md["ado"] = int(planned.values["ado"])
        if planned.is_exception:
            md["exception_code"] = EXCEPTION_WKC
        md.update(planned.plan.metadata)
        return md


def _param_tables(entry: OperationEntry) -> tuple[dict[str, Any], dict[str, int]]:
    """catalog 参数表里读出的两张表：缺省值与整型上界。

    两张表都要从同一份参数声明里取（`_plan` 与 `effective_params` 各用其中
    一张），所以放在一起扫一遍 —— 也让「哪些参数有缺省」这件事只有一处口径。
    """
    defaults: dict[str, Any] = {}
    maxima: dict[str, int] = {}
    for name, spec in entry.params.items():
        if not isinstance(spec, dict):
            continue
        if "default" in spec:
            defaults[name] = spec["default"]
        if "maximum" in spec and spec.get("type") == "integer":
            maxima[name] = int(spec["maximum"])
    return defaults, maxima


def _data_bytes(value: Any) -> bytes:
    """把 data 参数念成字节：十六进制串（缺省串安全降级为空）。"""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if value is None:
        return b""
    text = str(value).strip().replace(" ", "")
    if not text:
        return b""
    try:
        return bytes.fromhex(text)
    except ValueError:
        # 不是合法十六进制串时按 UTF-8 字节直取（不让一个坏参数毁整条生成）
        return str(value).encode("utf-8")


def load_ethercat_adapter() -> EthercatAdapter:
    """加载内置 catalog 并构造适配器。"""
    return EthercatAdapter(load_catalog(CATALOG_PATH))
