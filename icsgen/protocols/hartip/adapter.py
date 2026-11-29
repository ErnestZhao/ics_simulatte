"""HART-IP（IEC 62764-1）协议适配器。

把一次操作变成一帧 HART-IP。层次是 **头(8) ⊃ 体 ⊃ 透明段**：头与透明段的
骨架在 `framing`，命令数据（透明段里 command 与 word_count 之后那段）按
`layouts` 逐字段拼装，操作集合与参数区间来自 `catalog.yaml`。

## 会话与两个地址

HART-IP 不需要 FINS/TCP 那种握手包装层，一个 TCP 段就是一条报文，但**逻辑上**
仍要先建会话：Session Initiate → 若干 Pass Through → Keep Alive → Session Close。
一次会话里所有报文共用同一个 2 字节 transaction_id（实测抓包：请求与应答同号），
本仓取 ``ctx.transaction_id`` 的低 16 位。

⚠️ **透明段里的设备地址与头里的事务号是两个不相干的东西**：前者是被转发的
HART 设备地址（1 字节轮询 / 5 字节唯一，由分隔符的 bit7 选边），后者是 IP 侧
的会话配对号。轮询地址只取低 5 位（tshark 就按 `字节 & 0x1F` 念它），参数给的
值装不进这 5 位时回落到 ``ctx.unit_id``，落在 0/0xFF 这类「未指定」值上时给
0x01 —— 与 DNP3 的 unit_id 回落约定同口径。

## 异常与畸形

HART-IP 有两条互不相干的异常通道，本仓按层各用一条：

  · **透明段** → 应答的 ``response_code`` 非零。异常变体与正常变体**只差这一个
    字节**，命令数据的形状照旧（tshark 按 word_count 解数据，不看 response_code，
    截短反而会把后面的字段整体错位读出来）。错误码按命令查表
    （:data:`EXCEPTION_CODES`，取的都是 HART 命令应答里最可能回的那几个）；
  · **会话层** → 整条应答**降级成 Error 报文**（message_type 3，体是 1 字节
    error_code）。这是 HART-IP 表达「这个会话请求做不了」的唯一通道，
    Keep Alive 没有「带错误码的应答」这种形态。错误码按 message_id 查表
    （:data:`SESSION_EXCEPTION_ERRORS`）；
  · **Error 报文自身** → 换用 message_type 15（:data:`framing.TYPE_ERROR_LEGACY`）。
    tshark 与 3 同样按 Error 解，两者语义相同、编码不同，正是同一故障的两种
    线上形态。

畸形帧不来自这里：本目录不声明 ``malformed`` 变体，坏长度 / 坏命令号 / 坏校验和
由变异规则负责（`mutation.yaml` + `mutation.py`）。

## 应答侧的边界值由本模块顶

⚠️ HART-IP 读类命令的请求是**空体**（参数全在应答侧），而内核
`plan_variant` 的 boundary 只顶 `layout.request` 里出现的参数 —— 于是应答侧的
顶格必须由 :meth:`HartipAdapter._response_values` 自己做。这是本协议对内核
唯一的一处补位，写在适配器而不是改内核。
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
from .layouts import get_layout

#: catalog 文件位置
CATALOG_PATH = Path(__file__).resolve().parent / "catalog.yaml"

#: 会话 / 错误层操作在 catalog 里的布局名（其余布局都属透明段）
SESSION_INITIATE_LAYOUT = "session_initiate"
EMPTY_LAYOUT = "empty"
ERROR_LAYOUT = "error_body"

#: 缺省异常响应码：设备忙 / 硬件故障（HART 响应码 1）
DEFAULT_EXCEPTION_CODE = 0x01

#: 按 HART 命令号给的异常响应码（键是 `func_code`，即命令号）
EXCEPTION_CODES: dict[int, int] = {
    0: 0x01,   # 读设备类型：设备忙 / 硬件故障
    1: 0x0A,   # 读主变量：数值已过期（Stale values）
    2: 0x01,   # 读环路电流：设备忙
    3: 0x02,   # 读动态变量：选中的变量非法
    6: 0x03,   # 写轮询地址：参数越界
    7: 0x0E,   # 设突发模式：需要访问密码
    8: 0x02,   # 读分类码：选中的变量非法
    9: 0x02,   # 读连续变量采集参数：选中的变量非法
    12: 0x10,  # 读信息文本：没有这个块 / 记录
    13: 0x01,  # 读设备变量：设备忙
    14: 0x01,  # 读换能器标定：设备忙
    15: 0x01,  # 读量程下限：设备忙
    16: 0x01,  # 读最终组件号：设备忙
    19: 0x0E,  # 写最终组件号：需要访问密码
    20: 0x10,  # 读长 Tag：没有这个记录
    38: 0x01,  # 读配置改变计数：设备忙
    48: 0x01,  # 读设备状态：设备忙（应答只剩一个响应码）
}

#: 会话层异常变体回的 error_code，键是 message_id
SESSION_EXCEPTION_ERRORS: dict[int, int] = {
    framing.ID_SESSION_INITIATE: framing.ERROR_PRIMARY_UNAVAILABLE,
    framing.ID_SESSION_CLOSE: framing.ERROR_SERVICE_UNAVAILABLE,
    framing.ID_KEEP_ALIVE: framing.ERROR_SESSION_CLOSED,
}

#: 会话层缺省异常码：服务不可用
DEFAULT_SESSION_ERROR = framing.ERROR_SERVICE_UNAVAILABLE

#: 错误报文缺省错误码：主站会话不可用
DEFAULT_ERROR_CODE = framing.ERROR_PRIMARY_UNAVAILABLE

#: 设备单向发布、真机不给应答的操作（突发模式的命令 3 在 catalog 里的名字）
UNSOLICITED_OPERATIONS = frozenset(
    {
        "hartip.burst_publish",
        "hartip.session_initiate_error",
        "hartip.pass_through_error",
    }
)

#: 轮询地址在 ``ctx.unit_id`` 也未指定时的回落值（覆盖抓包里的轮询地址）
POLLING_FALLBACK_ADDRESS = 0x01

#: 轮询地址字节里能被 tshark 念出来的部分：它按 ``字节 & 0x1F`` 显示
#: `hart_ip.pt.short_addr`，本仓只生成低 5 位有值的字节 —— 两边就此
#: 同口径（真帧也是如此：覆盖抓包第 35 帧的地址字节就是 0x01）
POLLING_ADDRESS_LIMIT = 0x1F

#: 唯一地址的缺省值：真帧里那台 Rosemount（厂商 0x264E + 设备 ID 0x0000D2）
DEFAULT_UNIQUE_ADDRESS = 0x264E0000D2

#: 事务号位宽（头里 2 字节）
TRANSACTION_MASK = 0xFFFF


@dataclass(frozen=True)
class _OpPlan:
    """一次操作的取值方案。

    请求侧与应答侧分开：读类命令的请求是空体，参数全在应答侧；写类命令
    的应答要**原样回显**写进去的那几个字节（真机就是这么回的）。
    ``params`` 里装着透明段的四个旋钮（address / address_type / preambles /
    expansion_count），它们不是布局字段，内核的取值方案会把它们丢掉，
    所以这里单独留一份。
    """

    layout: Layout
    plan: VariantPlan
    params: dict[str, Any] = field(default_factory=dict)
    request: dict[str, Any] = field(default_factory=dict)
    response: dict[str, Any] = field(default_factory=dict)
    response_code: int = 0x00

    def encode_request(self) -> bytes:
        """拼命令数据的请求侧（读类命令这里是空字节串）。"""
        return encode(self.layout.request, self.request)

    def encode_response(self) -> bytes:
        """拼命令数据的应答侧：response_code 单独给，其余按布局补齐。"""
        values = dict(self.response)
        values["response_code"] = self.response_code
        return encode(self.layout.response, values)


def _kind(entry: OperationEntry) -> str:
    """这一条操作落在哪一层：建会话 / 空体会话报文 / 错误报文 / 透明段。"""
    if entry.layout == SESSION_INITIATE_LAYOUT:
        return "session_initiate"
    if entry.layout == EMPTY_LAYOUT:
        return "session"
    if entry.layout == ERROR_LAYOUT:
        return "error"
    return "pass_through"


def _address(params: dict[str, Any], ctx: BuildContext) -> tuple[int, int]:
    """透明段的设备地址与地址类型。

    `address_type` 决定地址占 1 字节还是 5 字节。⚠️ 同一个 `address` 参数
    在两种类型下不是同一个数：缺省值 0x264E0000D2 是一台 Rosemount 的
    **唯一地址**，截成轮询地址就得到一个无意义的字节（而且低 5 位之外的部
    分 tshark 根本不念）。所以轮询时只接受 ≤ 31 的值，否则回落到
    ``ctx.unit_id``；唯一地址同理，不给时落回那台设备的真地址。

    轮询地址回落到 ``ctx.unit_id`` 时，0 / 0xFF 这类「未指定」值给
    :data:`POLLING_FALLBACK_ADDRESS` —— 与 DNP3 的 unit_id 回落约定同口径。
    """
    address_type = int(params.get("address_type", framing.ADDRESS_UNIQUE))
    raw = int(params.get("address", 0) or 0)
    if address_type != framing.ADDRESS_POLLING:
        return (raw or DEFAULT_UNIQUE_ADDRESS), framing.ADDRESS_UNIQUE
    if 0 < raw <= POLLING_ADDRESS_LIMIT:
        return raw, framing.ADDRESS_POLLING
    unit_id = int(ctx.unit_id)
    if unit_id in (0, 0xFF) or unit_id > POLLING_ADDRESS_LIMIT:
        return POLLING_FALLBACK_ADDRESS, framing.ADDRESS_POLLING
    return unit_id, framing.ADDRESS_POLLING


class HartipAdapter:
    """HART-IP 协议适配器。"""

    name = "hartip"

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
        """把一次操作构建成主站（或发布设备）发出的报文。"""
        entry = self.catalog.get(op.op)
        planned = self._values(op, entry)
        kind = _kind(entry)
        transaction_id = int(ctx.transaction_id) & TRANSACTION_MASK
        if kind == "session_initiate":
            payload = framing.build_session_initiate(
                transaction_id,
                host_type=int(planned.request.get("host_type", framing.HOST_PRIMARY)),
                inactivity_close_timer=int(
                    planned.request.get("inactivity_close_timer", 30000)
                ),
            )
            message_type = framing.TYPE_REQUEST
        elif kind == "session":
            payload = framing.build_session_message(
                int(planned.plan.func_code), transaction_id
            )
            message_type = framing.TYPE_REQUEST
        elif kind == "error":
            message_type = self._error_type(op)
            payload = framing.build_error(
                int(planned.plan.func_code),
                int(planned.request.get("error_code", DEFAULT_ERROR_CODE)),
                transaction_id,
                message_type=message_type,
            )
        else:
            message_type = (
                framing.TYPE_PUBLISH
                if op.op in UNSOLICITED_OPERATIONS
                else framing.TYPE_REQUEST
            )
            payload = self._pass_through(planned, ctx, message_type=message_type)
        metadata: dict[str, Any] = {
            "func_code": planned.plan.func_code,
            "code_width": entry.code_width,
            "message_type": message_type,
            "message_id": int(planned.plan.func_code)
            if kind != "pass_through"
            else framing.ID_PASS_THROUGH,
            "transaction_id": transaction_id,
            "transport": ctx.transport,
            "is_exception": planned.plan.is_exception,
        }
        metadata.update(planned.plan.metadata)
        return ProtocolFrame(payload=payload, metadata=metadata)

    def build_response(self, op: Operation, ctx: BuildContext) -> ProtocolFrame | None:
        """把一次操作构建成网关 / 设备回的那一帧。

        发布与错误报文没有应答（返回 None）；会话层的异常变体降级成 Error
        报文；透明段的异常变体只把 response_code 换成非零值。
        """
        entry = self.catalog.get(op.op)
        if op.op in UNSOLICITED_OPERATIONS:
            return None
        planned = self._values(op, entry)
        kind = _kind(entry)
        transaction_id = int(ctx.transaction_id) & TRANSACTION_MASK
        if kind == "error":  # 防御：上面的早退已覆盖，写在这里让分层完整
            return None
        if kind == "session_initiate":
            if planned.plan.is_exception:
                payload = framing.build_error(
                    int(planned.plan.func_code),
                    self._session_error(entry),
                    transaction_id,
                )
                message_type = framing.TYPE_ERROR
                error_code = self._session_error(entry)
            else:
                payload = framing.build_session_initiate(
                    transaction_id,
                    host_type=int(planned.response.get("host_type", framing.HOST_PRIMARY)),
                    inactivity_close_timer=int(
                        planned.response.get("inactivity_close_timer", 60000)
                    ),
                    message_type=framing.TYPE_RESPONSE,
                )
                message_type = framing.TYPE_RESPONSE
                error_code = None
            return self._response_frame(
                planned, ctx, payload, message_type, transaction_id, error_code
            )
        if kind == "session":
            if planned.plan.is_exception:
                payload = framing.build_error(
                    int(planned.plan.func_code),
                    self._session_error(entry),
                    transaction_id,
                )
                message_type = framing.TYPE_ERROR
                error_code = self._session_error(entry)
            else:
                payload = framing.build_session_message(
                    int(planned.plan.func_code),
                    transaction_id,
                    message_type=framing.TYPE_RESPONSE,
                )
                message_type = framing.TYPE_RESPONSE
                error_code = None
            return self._response_frame(
                planned, ctx, payload, message_type, transaction_id, error_code
            )
        payload = self._pass_through(planned, ctx, message_type=framing.TYPE_RESPONSE)
        return self._response_frame(
            planned,
            ctx,
            payload,
            framing.TYPE_RESPONSE,
            transaction_id,
            planned.response_code if planned.plan.is_exception else None,
            response_code=planned.response_code,
        )

    def _response_frame(
        self,
        planned: _OpPlan,
        ctx: BuildContext,
        payload: bytes,
        message_type: int,
        transaction_id: int,
        error_code: int | None,
        response_code: int | None = None,
    ) -> ProtocolFrame:
        """应答帧的 metadata 组装：四条分支共用同一组键。

        ⚠️ **两个错误键各自只在自己的帧形态里存在**：`response_code` 是透明段
        命令数据的第一个字节，会话层报文（含降级成的 Error 报文）线上没有这个
        字节，就不进 metadata；`exception_code` 只在真的出错时给。早先的写法
        无条件带上 `response_code`，于是 Keep Alive 的异常应答会报出一个帧里
        根本不存在的码（查透明段表得到的 1），下游无法分辨那是响应码还是
        会话错误码。
        """
        metadata: dict[str, Any] = {
            "func_code": planned.plan.func_code,
            "message_type": message_type,
            "transaction_id": transaction_id,
            "transport": ctx.transport,
            "is_exception": planned.plan.is_exception,
        }
        if response_code is not None:
            metadata["response_code"] = response_code
        if error_code is not None:
            metadata["exception_code"] = error_code
        return ProtocolFrame(payload=payload, metadata=metadata)

    def inspect(self, op: str, payload: bytes, ctx: BuildContext, direction: str) -> FrameView:
        """解析一帧请求或应答，布局按操作名定位。"""
        entry = self.catalog.get(op)
        return inspect_frame(get_layout(entry.layout), payload, direction, entry.layout)

    def effective_params(self, op: Operation) -> dict[str, Any]:
        """catalog 缺省值与场景参数合并后的取值（不含变体的顶上界）。

        live 端点要靠这份取值判断「这次操作有没有可顶成异常应答的参数」，
        口径与 :meth:`icsgen.protocols.fins.adapter.FinsAdapter.effective_params`
        一致 —— 变体的顶界由端点自己的触发表负责，不是这里。
        """
        return {**_param_defaults(self.catalog.get(op.op)), **op.params}

    # ---- 内部 ----

    def _values(self, op: Operation, entry: OperationEntry) -> _OpPlan:
        """解析一次操作：布局、变体方案与请求 / 应答两侧的取值。"""
        layout = get_layout(entry.layout)
        kind = _kind(entry)
        defaults = _param_defaults(entry)
        maxima = _param_maxima(entry)
        params = {**defaults, **op.params}
        plan = plan_variant(
            layout=layout,
            op_name=op.op,
            func_code=entry.func_code if entry.func_code is not None else 0,
            params=params,
            variant=op.variant,
            maxima=maxima,
            exception_code=self._metadata_code(entry, kind, params),
        )
        request = dict(plan.request_values)
        response = self._response_values(
            layout,
            plan,
            params,
            maxima,
            op.variant,
            echo=kind == "pass_through",
            explicit=op.params,
        )
        return _OpPlan(
            layout=layout,
            plan=plan,
            params=params,
            request=request,
            response=response,
            response_code=self._response_code(entry, op),
        )

    @staticmethod
    def _response_values(
        layout: Layout,
        plan: VariantPlan,
        params: dict[str, Any],
        maxima: dict[str, int],
        variant: Variant,
        *,
        echo: bool,
        explicit: dict[str, Any],
    ) -> dict[str, Any]:
        """应答侧的取值，逐字段按「回显 → 边界上界 → 显式参数 → 布局缺省」定。

        ⚠️ **边界上界排在显式参数之前**：`params` 里装着 catalog 的缺省值，
        先查 params 会让 boundary 永远拿不到上界。内核的 `_apply_boundary`
        只顶 `layout.request`，应答侧的顶格就在这几行里补上。

        `echo` 只对透明段为真：写类命令的应答原样回显写进去的字节。会话层的
        应答是**网关自己的配置**，故它只认用户**显式**给出的参数（`explicit`），
        catalog 的缺省值归请求侧 —— 实测真帧那对数字是请求 30000 ms、应答
        60000 ms（`hart/hart_ip.pcap` 第 1 / 2 帧）；把缺省值也当显式参数读，
        应答就会被抹成与请求同一个数，布局里那个 60000 永远出不来。
        """
        values = dict(plan.response_values)
        request = plan.request_values
        given = params if echo else explicit
        for spec in layout.response:
            name = spec.name
            if name == "response_code":
                continue  # 由 _OpPlan.response_code 单独给
            if echo and name in request:
                values[name] = request[name]
            elif variant is Variant.BOUNDARY and name in maxima:
                values[name] = maxima[name]
            elif name in given:
                values[name] = given[name]
            elif name not in values:
                values[name] = spec.default if spec.default is not None else 0
        return values

    @staticmethod
    def _response_code(entry: OperationEntry, op: Operation) -> int:
        """命令数据的响应码：正常变体恒 0，异常变体按命令号查表。"""
        if op.variant not in (Variant.EXCEPTION, Variant.ILLEGAL_FC):
            return 0x00
        return EXCEPTION_CODES.get(int(entry.func_code or 0), DEFAULT_EXCEPTION_CODE)

    @staticmethod
    def _session_error(entry: OperationEntry) -> int:
        """会话层异常变体回的 error_code。"""
        return SESSION_EXCEPTION_ERRORS.get(
            int(entry.func_code or 0), DEFAULT_SESSION_ERROR
        )

    @staticmethod
    def _error_type(op: Operation) -> int:
        """错误报文的 message_type：异常变体换用历史编码 15。"""
        if op.variant in (Variant.EXCEPTION, Variant.ILLEGAL_FC):
            return framing.TYPE_ERROR_LEGACY
        return framing.TYPE_ERROR

    def _metadata_code(
        self, entry: OperationEntry, kind: str, params: dict[str, Any]
    ) -> int:
        """写进 metadata 的异常码 —— 两条通道各自的编号，不是同一个数域。"""
        if kind == "pass_through":
            return EXCEPTION_CODES.get(int(entry.func_code or 0), DEFAULT_EXCEPTION_CODE)
        if kind == "error":
            return int(params.get("error_code", DEFAULT_ERROR_CODE))
        return self._session_error(entry)

    def _pass_through(
        self, planned: _OpPlan, ctx: BuildContext, *, message_type: int
    ) -> bytes:
        """拼一条 Pass Through 的体并套上 HART-IP 头。

        帧类型跟着方向走：请求 STX(2)、应答 ACK(6)、发布 BACK(1) —— 这三个值
        是从真帧的分隔符（0x82 / 0x86 / 0x01）反解出来的。
        """
        if message_type == framing.TYPE_REQUEST:
            frame_type = framing.FRAME_TYPE_STX
            data = planned.encode_request()
        else:
            frame_type = (
                framing.FRAME_TYPE_BACK
                if message_type == framing.TYPE_PUBLISH
                else framing.FRAME_TYPE_ACK
            )
            data = planned.encode_response()
        address, address_type = _address(planned.params, ctx)
        body = framing.build_pass_through(
            int(planned.plan.func_code),
            data,
            address=address,
            frame_type=frame_type,
            address_type=address_type,
            preambles=int(planned.params.get("preambles", 0) or 0),
            expansion_bytes=bytes(
                [0x00] * int(planned.params.get("expansion_count", 0) or 0)
            ),
        )
        return framing.build_frame(
            message_type,
            framing.ID_PASS_THROUGH,
            body,
            transaction_id=int(ctx.transaction_id) & TRANSACTION_MASK,
        )


def _param_defaults(entry: OperationEntry) -> dict[str, Any]:
    """catalog 给这个操作的每个参数声明的缺省值。"""
    return {
        name: spec["default"]
        for name, spec in entry.params.items()
        if isinstance(spec, dict) and "default" in spec
    }


def _param_maxima(entry: OperationEntry) -> dict[str, int]:
    """catalog 给这个操作的参数声明的上界（边界变体顶的就是它）。"""
    return {
        name: int(spec["maximum"])
        for name, spec in entry.params.items()
        if isinstance(spec, dict) and "maximum" in spec
    }


def load_hartip_adapter() -> HartipAdapter:
    """加载内置 catalog 并构造适配器。"""
    return HartipAdapter(load_catalog(CATALOG_PATH))
