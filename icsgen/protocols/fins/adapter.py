"""Omron FINS 协议适配器。

把一次操作变成协议帧。字节层次是 **FINS/TCP 包装层( 消息层( 命令数据 ))**：
命令数据 = 服务码之后的参数区，由本模块按 catalog 声明的布局拼出；消息头与
包装层由 `framing` 负责。UDP 载体只有消息层，TCP 载体额外套一层包装层。

## 地址与序号

FINS 没有 Modbus 的事务号：请求与应答靠 **网络号 / 节点号 / 单元号** 三段地址
加一个 1 字节的 SID（服务标识）配对。本仓的口径：

  · UDP（对拍用的 emrek/OMRON/omron.pcap 那批真帧）：目的节点 0x00、
    源节点 0x00、单元号一律 0x00（0 号单元就是 CPU 本体），`unit_id`
    显式给了非 0 非 0xFF 的值时当目的节点号用（与 DNP3 的回落约定一致）；
  · TCP（omron/omron_test.pcap 的真会话）：消息层的节点号取会话实测值
    —— 服务器 0xC8、客户端 0xFB，包装层尾巴里的 client / server 同一对；
  · SID 取 ``ctx.transaction_id`` 的低字节，与 Modbus 用事务号配对的思路一致；
  · 应答的地址域是请求的镜像（目的 ↔ 源），ICF 换成 0xC1。

## 异常与畸形

FINS 的应答**永远**以 2 字节结束码开头，异常就是它非零 —— 没有 Modbus 那种
「功能码 | 0x80」的第二条通道。异常变体按服务查表给结束码（:data:`EXCEPTION_CODES`），
挑的都是该服务在真机上最可能回的错误：内存区访问给「区域码非法」，
参数区给「参数码错误」，运行 / 停止给「模式不对」，访问权给「被别的设备占着」。
⚠️ 结束码非零**不影响**命令数据的形状：tshark 只看服务码决定怎么解后面
的字节，所以异常应答也必须把该服务必须的参数区带全（0x0201 / 0x0306 / 0x0307
只回结束码会被判 Unexpected Length，见 `layouts.py` 的第二条 ⚠️）。本模块
的做法是异常应答与正常应答**只差结束码这一个字段**，其余照旧回显。

畸形变体在本仓不产出（没有任何 catalog 声明 `malformed`），但 FINS 是有这个
通道的：命令数据的长度与服务布局对不上，UDP 与 TCP 下 tshark 都给
`Unexpected Length`。这条通道留给变异规则（`mutation.yaml` 里的 `length`
改包装层长度、`code` 改服务码）使用。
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
from .layouts import Tail, get_layout, get_tails, tail_bytes

#: catalog 文件位置
CATALOG_PATH = Path(__file__).resolve().parent / "catalog.yaml"

#: UDP 载体下的目的节点号（真帧 emrek/OMRON/omron.pcap：DA1 = 0x00）
SERVER_NODE = 0x00
#: UDP 载体下的源节点号（主站，真帧同为 0x00）
MASTER_NODE = 0x00
#: FINS/TCP 会话里的服务器节点号（真帧 omron/omron_test.pcap：0xC8）
TCP_SERVER_NODE = 0xC8
#: FINS/TCP 会话里的客户端节点号（真帧同上：0xFB）
TCP_CLIENT_NODE = 0xFB
#: 单元号：0x00 = CPU 本体
CPU_UNIT = 0x00

#: 纯包装层操作（连接建立 / 断开 / 错误通知）在 catalog 里的布局名
TCP_CONTROL_LAYOUT = "tcp_control"

#: 默认异常结束码：内存区访问失败的「区域码非法」
DEFAULT_EXCEPTION_CODE = 0x1101

#: 按服务码给的异常结束码（值都取自 `omron.response.code` 的有名值）
EXCEPTION_CODES: dict[int, int] = {
    0x0101: 0x1101,  # 内存区读出：区域码非法 / DM 不可用
    0x0102: 0x1101,  # 内存区写入
    0x0103: 0x1101,  # 内存区填充
    0x0105: 0x1103,  # 内存区传送：起始地址落在不可访问区
    0x0201: 0x110C,  # 参数区读出：参数码不对
    0x0202: 0x110C,  # 参数区写入
    0x0220: 0x2401,  # 数据链路表读出：表内容错
    0x0306: 0x1106,  # 程序区读出：程序号不存在
    0x0307: 0x1106,  # 程序区写入
    0x0308: 0x1106,  # 程序区清除
    0x0401: 0x2203,  # 运行：PC 在 PROGRAM 模式
    0x0402: 0x2202,  # 停止：模式不对（已停）
    0x0501: 0x0402,  # 控制器数据读出：机种 / 版本不对
    0x0502: 0x0402,  # 连接数据读出
    0x0601: 0x0303,  # 控制器状态读出：控制器错误导致无法正常应答
    0x0620: 0x0401,  # 循环时间读出：用了未定义的命令
    0x0701: 0x2303,  # 时钟读出：没有时钟
    0x0702: 0x2303,  # 时钟写入
    0x0920: 0x2004,  # 信息读出：查不到该信息
    0x0C01: 0x3001,  # 访问权获取：被别的设备占着
    0x2101: 0x260B,  # 错误清除：错误还在，清不掉
    0x2102: 0x2004,  # 错误日志读出：查不到数据
    0x2205: 0x2006,  # 文件删除：文件不存在
    0x2301: 0x1102,  # 强制置位 / 复位：访问尺寸不对
    0x2302: 0x2201,  # 强制取消：正在执行
    0x2601: 0x2108,  # 名称登记：数据不能改
}

#: 纯包装层操作的异常形态：包装层错误码（`omron.tcp.error_code`）
TCP_EXCEPTION_ERRORS: dict[int, int] = {
    framing.TCP_NODE_ADDRESS_SEND: 0x00000020,  # 连接全被占用
    framing.TCP_CONNECTION_CONFIRM: 0x00000024,  # 客户端与服务器用了同一个节点号
    framing.TCP_FRAME_SEND_ERROR: 0x00000003,  # 命令不支持
}


@dataclass(frozen=True)
class _OpPlan:
    """一次操作的取值方案，**请求侧与应答侧分开**。

    两侧的布局里有同名字段，而且 FINS 的应答**确实要回显**请求的参数区
    （参数码、起始字、词数、程序号）—— 合并成一份字典正是想要的效果，
    但结束码必须单独传，不能被回显覆盖。

    ``request_tail`` / ``response_tail`` 是那两段「长度不在帧里」的数据
    （见 `layouts.py` 的模块 docstring）：编码器只管原样写出，长度在这里算。
    """

    layout: Layout
    plan: VariantPlan
    request: dict[str, Any] = field(default_factory=dict)
    response: dict[str, Any] = field(default_factory=dict)
    end_code: int = 0x0000
    request_tail: Tail | None = None
    response_tail: Tail | None = None

    def encode_request(self) -> bytes:
        """拼服务码之后的请求命令数据。"""
        values = dict(self.request)
        if self.request_tail is not None:
            values[self.request_tail.name] = tail_bytes(self.request_tail, values)
        return encode(self.layout.request, values)

    def encode_response(self) -> bytes:
        """拼应答命令数据：结束码打头，其后是回显与数据。"""
        values = dict(self.response)
        values["end_code"] = self.end_code
        if self.response_tail is not None:
            merged = {**self.request, **values}
            values[self.response_tail.name] = tail_bytes(self.response_tail, merged)
        return encode(self.layout.response, values)


class FinsAdapter:
    """Omron FINS 协议适配器。"""

    name = "fins"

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
        """把一次操作构建成客户端请求帧。"""
        entry = self.catalog.get(op.op)
        planned = self._values(op, entry)
        if entry.layout == TCP_CONTROL_LAYOUT:
            payload = self._build_tcp(planned, ctx)
            command: int | None = planned.plan.func_code
        else:
            message = framing.build_request(
                planned.plan.func_code,
                planned.encode_request(),
                da1=self._da1(ctx),
                da2=self._da2(ctx),
                sa1=self._sa1(ctx),
                sa2=self._sa2(ctx),
                sid=self._sid(ctx),
            )
            payload = self._wrap(message, ctx)
            command = planned.plan.func_code
        metadata: dict[str, Any] = {
            "func_code": command,
            "code_width": entry.code_width,
            "da1": self._da1(ctx),
            "sa1": self._sa1(ctx),
            "sid": self._sid(ctx),
            "transport": ctx.transport,
            "wrapped": ctx.transport == "tcp" and entry.layout != TCP_CONTROL_LAYOUT,
            "is_exception": planned.plan.is_exception,
        }
        metadata.update(planned.plan.metadata)
        return ProtocolFrame(payload=payload, metadata=metadata)

    def build_response(self, op: Operation, ctx: BuildContext) -> ProtocolFrame | None:
        """把一次操作构建成服务器应答帧。

        应答的地址域是请求的镜像、ICF 换成 0xC1、SID 原样回显；
        纯包装层操作的应答形态由服务码决定（0 → 1，6 → 6，3 → 3）。
        """
        entry = self.catalog.get(op.op)
        planned = self._values(op, entry)
        if entry.layout == TCP_CONTROL_LAYOUT:
            payload = self._build_tcp_response(planned, ctx)
            command = planned.plan.func_code
        else:
            message = framing.build_response(
                planned.plan.func_code,
                planned.encode_response(),
                da1=self._sa1(ctx),
                da2=self._sa2(ctx),
                sa1=self._da1(ctx),
                sa2=self._da2(ctx),
                sid=self._sid(ctx),
            )
            payload = self._wrap(message, ctx)
            command = planned.plan.func_code
        metadata: dict[str, Any] = {
            "func_code": command,
            "transport": ctx.transport,
            "is_exception": planned.plan.is_exception,
            "end_code": planned.end_code,
        }
        return ProtocolFrame(payload=payload, metadata=metadata)

    def inspect(self, op: str, payload: bytes, ctx: BuildContext, direction: str) -> FrameView:
        """解析一帧请求或应答，布局按操作名定位。"""
        entry = self.catalog.get(op)
        return inspect_frame(get_layout(entry.layout), payload, direction, entry.layout)

    def effective_params(self, op: Operation) -> dict[str, Any]:
        """catalog 缺省值与场景参数合并后的取值（不含变体的顶上界）。

        live 端点要靠这份取值判断「这次操作有没有可顶成异常应答的参数」，
        口径与 :meth:`icsgen.protocols.dnp3.adapter.Dnp3Adapter.effective_params`
        一致 —— 变体的顶界由端点自己的触发表负责，不是这里。
        """
        return {**_param_defaults(self.catalog.get(op.op)), **op.params}

    # ---- 内部 ----

    def _values(self, op: Operation, entry: OperationEntry) -> _OpPlan:
        """解析一次操作：布局、变体方案与请求 / 应答两侧的取值。"""
        layout = get_layout(entry.layout)
        request_tail, response_tail = get_tails(entry.layout)
        defaults = _param_defaults(entry)
        maxima: dict[str, int] = {}
        for name, spec in entry.params.items():
            if isinstance(spec, dict) and "maximum" in spec:
                maxima[name] = int(spec["maximum"])
        params = {**defaults, **op.params}
        plan = plan_variant(
            layout=layout,
            op_name=op.op,
            func_code=entry.func_code if entry.func_code is not None else 0,
            params=params,
            variant=op.variant,
            maxima=maxima,
            exception_code=self._end_code(entry, op),
        )
        request = dict(plan.request_values)
        # 应答侧：内核给的形态打底，与请求同名的字段一律回显请求的值 ——
        # FINS 的应答真就是这么回的（参数码 / 起始字 / 词数 / 程序号）
        response = dict(plan.response_values)
        for field_spec in layout.response:
            name = field_spec.name
            if name != "end_code" and name in request:
                response[name] = request[name]
        return _OpPlan(
            layout=layout,
            plan=plan,
            request=request,
            response=response,
            end_code=self._end_code(entry, op),
            request_tail=request_tail,
            response_tail=response_tail,
        )

    @staticmethod
    def _end_code(entry: OperationEntry, op: Operation) -> int:
        """应答的结束码：正常变体恒 0x0000，异常变体按服务查表。"""
        if op.variant not in (Variant.EXCEPTION, Variant.ILLEGAL_FC):
            return 0x0000
        return EXCEPTION_CODES.get(int(entry.func_code or 0), DEFAULT_EXCEPTION_CODE)

    def _build_tcp(self, planned: _OpPlan, ctx: BuildContext) -> bytes:
        """纯包装层的请求报文（连接建立 / 断开 / 错误通知）。"""
        command = int(planned.plan.func_code)
        if command == framing.TCP_NODE_ADDRESS_SEND:
            # 建链请求的 client 默认写 0：客户端此时还没有节点号，正是要问服务器要
            return framing.build_tcp_control(
                command, client=int(planned.request.get("client", 0))
            )
        if command == framing.TCP_FRAME_SEND_ERROR:
            return framing.build_tcp_control(
                command, error=int(planned.request.get("error", framing.TCP_ERROR_TOO_LONG))
            )
        return framing.build_tcp_control(
            command,
            client=TCP_CLIENT_NODE,
            server=TCP_SERVER_NODE,
        )

    def _build_tcp_response(self, planned: _OpPlan, ctx: BuildContext) -> bytes:
        """纯包装层的应答报文。

        建链请求（0）的应答是**另一个命令**（1，服务器 → 客户端），带分配好的
        client + server；断开（6）原命令回；错误通知（3）没有应答形态，
        回一条同样带错误码的通知帧（真机上这一条本来就是单向的）。
        """
        command = int(planned.plan.func_code)
        error = self._tcp_error(planned, command)
        if command == framing.TCP_NODE_ADDRESS_SEND:
            return framing.build_tcp_control(
                framing.TCP_NODE_ADDRESS_REPLY,
                error=error,
                client=TCP_CLIENT_NODE,
                server=TCP_SERVER_NODE,
            )
        if command == framing.TCP_FRAME_SEND_ERROR:
            return framing.build_tcp_control(command, error=error)
        return framing.build_tcp_control(
            command, error=error, client=TCP_CLIENT_NODE, server=TCP_SERVER_NODE
        )

    @staticmethod
    def _tcp_error(planned: _OpPlan, command: int) -> int:
        """应答的包装层错误码：异常变体给「这条命令在这个状态下做不了」。"""
        if not planned.plan.is_exception:
            return framing.TCP_ERROR_NORMAL
        return TCP_EXCEPTION_ERRORS.get(command, framing.TCP_ERROR_UNSUPPORTED)

    @staticmethod
    def _wrap(message: bytes, ctx: BuildContext) -> bytes:
        """TCP 载体时套包装层，UDP 载体原样交出裸消息。"""
        if ctx.transport == "tcp":
            return framing.wrap_tcp(message)
        return message

    def _node(self, ctx: BuildContext) -> int:
        """TCP 会话的服务器节点号 / UDP 的目的节点号。"""
        if ctx.transport == "tcp":
            return TCP_SERVER_NODE
        unit_id = int(ctx.unit_id)
        return SERVER_NODE if unit_id in (0, 0xFF) else unit_id

    def _da1(self, ctx: BuildContext) -> int:
        """请求的目的节点号。"""
        return self._node(ctx)

    def _sa1(self, ctx: BuildContext) -> int:
        """请求的源节点号（主站自己）。"""
        return TCP_CLIENT_NODE if ctx.transport == "tcp" else MASTER_NODE

    def _da2(self, ctx: BuildContext) -> int:
        """请求的目的单元号：0 = CPU 本体。"""
        return CPU_UNIT

    def _sa2(self, ctx: BuildContext) -> int:
        """请求的源单元号。"""
        return CPU_UNIT

    @staticmethod
    def _sid(ctx: BuildContext) -> int:
        """服务标识 SID：取事务号低字节，与应答配对。"""
        return int(ctx.transaction_id) & 0xFF


def _param_defaults(entry: OperationEntry) -> dict[str, Any]:
    """catalog 给这个操作的每个参数声明的缺省值。"""
    return {
        name: spec["default"]
        for name, spec in entry.params.items()
        if isinstance(spec, dict) and "default" in spec
    }


def load_fins_adapter() -> FinsAdapter:
    """加载内置 catalog 并构造适配器。"""
    return FinsAdapter(load_catalog(CATALOG_PATH))
