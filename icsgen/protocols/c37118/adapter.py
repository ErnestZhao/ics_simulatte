"""IEEE C37.118（Synchrophasor）协议适配器。

把一次操作变成一帧 C37.118。层次是 **公共头(6) ⊃ 时间标签(8) ⊃ 体 ⊃ CRC(2)**：
公共头与时间标签在 `framing`，体按帧型查 `layouts`，操作集合与参数区间来自
`catalog.yaml`。

## 适配器负责的两件内核表达不了的事

  · **形状参数决定布局**：三个计数与 `cfgdatfw` 一旦给了，数组的宽度与个数
    就跟着变，所以布局必须是 `shape_layout(entry.layout, 有效参数)` 而不是
    `get_layout(entry.layout)` —— 用缺省形状的布局去编一份 5 相量的 DATA，
    帧里的字节与 CONFIG 声明的规模对不上，实测 tshark 会整帧不深解（一个
    测量值字段都不导，也不报错）；
  · **参数名与字段名不同名**：`phasor_real` / `conversion_factor` 这些参数
    在帧里是一段数组（`phasor_values` / `phasor_factors`），内核只能按同名字段
    顶边界。适配器把「有效参数」先喂给布局工厂，数组的**缺省值**就带着用户
    要的个数与值，边界与显式参数都由此生效（见 :meth:`_plan`）。

## 帧级旋钮

`idcode` / `soc` / `fracsec` / `timeqal` / `version` 是公共头与时间标签里的
东西，**不是布局字段** —— 内核的取值方案只遍历布局字段，这五个参数会被丢掉，
所以适配器自己留着（`_Planned.head`）并直接传给 :func:`framing.build_frame`。
boundary 顶它们同样有效：顶格值在 `_plan` 里就被并进 `params`，既进布局也进
头部。

## 单向流：`build_response` 恒返回 None

C37.118 没有请求—应答配对（帧里没有事务号，靠 idcode + 时标关联）。命令的
「应答」是另一帧型的帧（PMU 收到 send CFG-2 后发的是 CONFIG-2 帧），那是
**另一个操作**，在场景里表现成紧跟着的一条操作而不是本操作的 response。
场景因此每条都写 `expect_response: false`。

## 两个「出错」通道

  · `data_frame` 的 exception → FLAGS 的 `status` 置 3（PMU error, do not use
    values）并把 `sync` 置 1（时标失锁）。实测这两位是 tshark 上唯一会报
    expert 的数据位（`Data Error flag set` / `PMU not sync flag set`）；
    metadata 的 `exception_code` 就是 status 的 3；
  · 命令操作的 illegal_fc → 命令字改写成 :data:`RESERVED_COMMAND_CODE`。
    ⚠️ `plan_variant` 的 ILLEGAL_FC **不改取值字典**（它只把 catalog 的
    `func_code` 记进 metadata），所以改写必须在这里做 —— 传进去的
    `func_code` 仍是真命令码，metadata 里 `illegal_function_code` 才是
    「用户要的那条命令」，帧里躺的是保留码，两者本就该不同。

⚠️ **boundary 会把 FLAGS 的九位一起顶格**（status/sync/… 都有 `maximum`），
于是一份边界 DATA 帧同时是「PMU 报错 + 失锁 + 触发 + 一分钟内改过配置」。
这不是 bug：每一位的顶格值都是协议合法值，tshark 报的那两条 expert 是**语义
提示**而不是帧结构错误。

⚠️ **边界盖过用户参数，不是反过来**：`_plan` 里 `params = {**params, **maxima}`
在合并之后，内核 `variants._apply_boundary` 也无条件把 `maxima` 里的名字顶到
上界（✅ 实测：`data_frame`/boundary 给 `sync: 0` 仍产出 FLAGS 含 0x2000）。
要「只有正常位的帧」就只能用 normal 变体自己写参数 —— 边界变体的语义本来是
「把所有可顶的标量都顶到上界」，用户参数在这里只是缺省值的覆盖入口。

✅ 实测口径（tshark 4.4.14，逐位验证过 0x0000 / 0x2000 / 0x4000 / 0x8000 /
0xC000 / 0xE000 / 0xF000 / 0xFFFF）：
  · status 非 0 → `Data Error flag set`，sync=1 → `PMU not sync flag set`，
    两条都是 **Note/Response** 级（severity 4194304），不是 Warning；
  · 这两条只在**同会话里有 CONFIG 帧、DATA 被深解**时才出现。孤立一帧 DATA
    （前面没有 CONFIG）tshark 只导 `synphasor.data` 原始字节，一条 expert 都
    不报 —— 所以端到端测试里「零 expert」的断言必须区分这两种放法。
"""

from __future__ import annotations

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
    SHAPE_PARAMS,
    build_data_flags,
    get_layout,
    parse_data_flags,
    shape_layout,
    station_name_bytes,
)

#: catalog 文件位置
CATALOG_PATH = Path(__file__).resolve().parent / "catalog.yaml"

#: 布局名 → 帧型（`synphasor.frtype`，写在 sync 第二字节的高四位）
#:
#: ⚠️ 帧型**只由布局名决定**，不从 `func_code` 取：帧型操作的 func_code 恰好
#: 等于帧型（0/1/2/3），但命令操作的 func_code 是 16 位命令字（1/2/…/8），
#: 两者不是一个数域。tests/test_c37118_catalog.py 逐条钉「帧型操作的
#: func_code == 本表给的帧型」，两种编号不漂移。
_LAYOUT_FRTYPE: dict[str, int] = {
    "data": framing.FT_DATA,
    "header": framing.FT_HEADER,
    "config_1": framing.FT_CONFIG_1,
    "config_2": framing.FT_CONFIG_2,
    "command": framing.FT_COMMAND,
}

#: 帧级旋钮：公共头与时间标签里的参数，不进布局、直接给 build_frame
FRAME_KNOBS: tuple[str, ...] = ("idcode", "soc", "fracsec", "timeqal", "version")

#: DATA 的 FLAGS 位参数名（顺序与 `layouts.DATA_FLAG_BITS` 同源，不另列一份）
FLAG_PARAMS: tuple[str, ...] = tuple(parse_data_flags(0))

#: 异常变体给 FLAGS 加的两位：PMU error + 时标失锁
DATA_EXCEPTION_STATUS = 0x3
DATA_EXCEPTION_SYNC = 0x1

#: illegal_fc 变体写进命令字的保留码（实测 tshark 念 `reserved codes`，不报
#: expert —— C37.118 没有「未知命令」这个概念，保留码就是它的非法码位）
RESERVED_COMMAND_CODE = 0x0007


@dataclass(frozen=True)
class _Planned:
    """一次操作的构建方案：帧型、体字节、头部旋钮与变体计划。

    `params` 是**有效参数**（catalog 缺省 ⊕ 场景参数 ⊕ 边界顶格），布局与
    帧头都从它取 —— 留一份就没有「布局按 A 构造、头部按 B 填」的分叉余地。
    """

    frtype: int
    body: bytes
    head: dict[str, int]
    plan: VariantPlan
    params: dict[str, Any] = field(default_factory=dict)
    layout: Layout | None = None

    @property
    def flags(self) -> int | None:
        """DATA 帧实际写进 FLAGS 的那个字；其他帧型给 None。"""
        return self.body_flags if self.frtype == framing.FT_DATA else None

    @property
    def body_flags(self) -> int:
        return int.from_bytes(self.body[:2], "big")

    @property
    def command(self) -> int | None:
        """命令帧实际写进命令字的那两个字；其他帧型给 None。"""
        if self.frtype != framing.FT_COMMAND or len(self.body) < 2:
            return None
        return int.from_bytes(self.body[:2], "big")


class C37118Adapter:
    """C37.118 协议适配器。"""

    name = "c37118"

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
        """把一次操作构建成一帧 C37.118。"""
        entry = self.catalog.get(op.op)
        planned = self._plan(op, entry)
        payload = framing.build_frame(planned.frtype, planned.body, **planned.head)
        metadata: dict[str, Any] = {
            "func_code": planned.plan.func_code,
            "code_width": entry.code_width,
            "frtype": planned.frtype,
            "frsize": len(payload),
            "transport": ctx.transport,
            "is_exception": planned.plan.is_exception,
            **planned.head,
        }
        if planned.flags is not None:
            metadata["flags"] = planned.flags
        if planned.command is not None:
            metadata["command"] = planned.command
        metadata.update(planned.plan.metadata)
        return ProtocolFrame(payload=payload, metadata=metadata)

    def build_response(self, op: Operation, ctx: BuildContext) -> ProtocolFrame | None:
        """本协议没有应答帧（见模块 docstring 的「单向流」）。"""
        return None

    def inspect(self, op: str, payload: bytes, ctx: BuildContext, direction: str) -> FrameView:
        """解析一帧，布局按操作名定位。

        ⚠️ 预览拿到的是**缺省形状**的布局（`get_layout`），不是构建时那份
        形状化的布局：预览接口只有操作名与字节，没有场景参数。CONFIG 帧不受
        影响（三个计数在帧内，自描述），DATA 帧的形状只能靠猜 —— 猜不准时
        `inspect_frame` 退化成一行原始字节，与 tshark 在「没找到配置帧」时的
        处理同向。
        """
        entry = self.catalog.get(op)
        return inspect_frame(get_layout(entry.layout), payload, direction, entry.layout)

    def effective_params(self, op: Operation) -> dict[str, Any]:
        """catalog 缺省值与场景参数合并后的取值（不含变体的顶上界）。

        设备侧与 live 端点都要靠这份取值知道「这一帧真正的形状与规模」：
        CONFIG 与 DATA 必须按同一份形状构造，否则 tshark 整帧不深解（实测）。
        口径与 :meth:`icsgen.protocols.hartip.adapter.HartipAdapter.effective_params`
        一致 —— 变体的顶界由 :meth:`_plan` 负责，不是这里。
        """
        return {**_param_tables(self.catalog.get(op.op))[0], **op.params}

    # ---- 内部 ----

    def _plan(self, op: Operation, entry: OperationEntry) -> _Planned:
        """解析一次操作：有效参数 → 形状化布局 → 变体方案 → 体字节。"""
        defaults, maxima = _param_tables(entry)
        params: dict[str, Any] = {**defaults, **op.params}
        if op.variant is Variant.BOUNDARY:
            # 形状参数已经在 `maxima` 里被剔掉了（`layouts.SHAPE_PARAMS`），
            # 这里并进来的只有内容值与帧级旋钮的上界
            params = {**params, **maxima}
        layout = shape_layout(entry.layout, params)
        plan = plan_variant(
            layout=layout,
            op_name=op.op,
            func_code=int(entry.func_code or 0),
            params=params,
            variant=op.variant,
            maxima=maxima,
            exception_code=DATA_EXCEPTION_STATUS,
        )
        values = dict(plan.request_values)
        if entry.layout == "command":
            values["command"] = self._command_word(plan, op.variant)
        if entry.layout == "data":
            values["flags"] = _data_flags(params, op.variant)
        if "station_name" in values:
            # 站名参数是字符串，线上是定长 16 字节、空格填充的 NAME 格。
            # ⚠️ 这一步不能省：`variants._build_values` 按同名字段把 params 的
            # 值原样写进取值字典，字符串传给 encoder 的定长 bytes 字段会当场
            # 报 CodecError —— 布局自己的 default 已经是字节串，只有用户显式
            # 给的名字需要这道转换。
            values["station_name"] = station_name_bytes(values["station_name"])
        body = encode(layout.request, values)
        return _Planned(
            frtype=_LAYOUT_FRTYPE[entry.layout],
            body=body,
            head={key: int(params[key]) for key in FRAME_KNOBS},
            plan=plan,
            params=params,
            layout=layout,
        )

    @staticmethod
    def _command_word(plan: VariantPlan, variant: Variant) -> int:
        """命令字：正常/边界用本操作的命令码，illegal_fc 换成保留码。"""
        if variant is Variant.ILLEGAL_FC:
            return RESERVED_COMMAND_CODE
        return int(plan.func_code)


def _param_tables(entry: OperationEntry) -> tuple[dict[str, Any], dict[str, int]]:
    """从 catalog 条目里取出「缺省值表」与「边界上界表」。

    ⚠️ 上界表剔掉 `layouts.SHAPE_PARAMS`：形状参数被顶到上界会让同一场景里
    的 DATA 与 CONFIG 按不同的规模解（tshark 只认 CONFIG 说的那三个数）。
    ✅ 实测错配的后果是「DATA 整帧不深解且不报 expert」而不是「念错」：
    phasor / analog / digital 字段全都消失，边界变体白跑一轮 —— 理由详见
    catalog.yaml 的「形状参数不参与边界」一节。
    """
    defaults: dict[str, Any] = {}
    maxima: dict[str, int] = {}
    for name, spec in entry.params.items():
        if not isinstance(spec, dict):
            continue
        if "default" in spec:
            defaults[name] = spec["default"]
        if "maximum" in spec and name not in SHAPE_PARAMS:
            maxima[name] = int(spec["maximum"])
    return defaults, maxima


def _data_flags(params: dict[str, Any], variant: Variant) -> int:
    """DATA 帧的 FLAGS：九个位参数拼一个字，异常变体再压上「不可信」两位。

    用户给的其它位保留（顶格变体下这些位就是各自的值域上界），只覆盖
    status / sync 两位 —— 它们才是「这份数据不能用」的那条通道。
    """
    bits = {name: int(params.get(name, 0) or 0) for name in FLAG_PARAMS}
    if variant in (Variant.EXCEPTION, Variant.ILLEGAL_FC):
        bits["status"] = DATA_EXCEPTION_STATUS
        bits["sync"] = DATA_EXCEPTION_SYNC
    return build_data_flags(**bits)


def load_c37118_adapter() -> C37118Adapter:
    """加载内置 catalog 并构造适配器。"""
    return C37118Adapter(load_catalog(CATALOG_PATH))
