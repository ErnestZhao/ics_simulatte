"""live 对端契约：一个协议要能说清「服务端怎么起」「这次交互怎么发」。

适配器（``icsgen/protocols/<proto>/adapter.py``）只管**字节语义** —— 一个
操作编成什么帧、怎么解析。live 路径需要的是**行为**：真有个进程在监听，
真有个客户端把请求发出去并等到回应。两者不是一回事，所以这一层单独有契
约，每个协议一份实现（``icsgen/live/endpoints/``）。

对端来源按三级降级：

1. **外部真实协议栈**（pymodbus / snap7 / asyncua / bacpypes …）—— client
   与 server 都用它。行为最真，但只能覆盖它 API 表达得出来的操作。
2. **本仓 codec 造请求 + 真实套接字发送 + 服务端应答** —— catalog 里大量
   保留功能码、诊断子功能、包装层报文是外部栈的 API 覆盖不到的，这些由
   ``adapter.build()`` 出字节、经真 socket 发出去，服务端按协议语义应答。
3. **服务端确实不该应答** —— 这类操作归 abnormal 层，由场景写
   ``expect_response: false``，抓到的窗口里就只有请求。

不管走哪一级，落到数据集里的字节都是链路上抓下来的真字节，不是构造的。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Protocol, Sequence

from ..protocols.base import BuildContext, ProtocolAdapter
from ..spec.model import Operation
from ..transport.spec import TransportSpec
from .errors import LiveUnavailableError
from .topology import Topology

#: 就绪行前缀：设备子进程用它告诉控制进程「我在听了」
READY_PREFIX = "ICSGEN-READY"
#: 失败行前缀：服务端起不来时把缘故写在这一行上
ERROR_PREFIX = "ICSGEN-ERROR"


@dataclass(frozen=True)
class DeviceConfig:
    """设备（服务端）子进程需要的全部参数。

    全部走命令行 JSON 传递而不是逐个 argv 选项：字段会随协议增加，拼 argv
    的两侧很容易漂移，一个 JSON 串只有一处格式定义。
    """

    protocol: str
    transport: str
    listen_ip: str
    peer_ip: str
    port: int = 0
    unit_id: int = 1
    #: 协议自定义参数（MAC、EtherType、寄存器初值等）
    options: dict[str, Any] = field(default_factory=dict)

    def encode(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "transport": self.transport,
            "listen_ip": self.listen_ip,
            "peer_ip": self.peer_ip,
            "port": self.port,
            "unit_id": self.unit_id,
            "options": dict(self.options),
        }

    @classmethod
    def decode(cls, text: str) -> "DeviceConfig":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"设备配置不是合法 JSON：{exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("设备配置必须是一个 JSON 对象")
        return cls(**data)

    @classmethod
    def from_topology(
        cls,
        protocol: str,
        topo: Topology,
        spec: TransportSpec,
        *,
        unit_id: int = 1,
        options: Mapping[str, Any] | None = None,
    ) -> "DeviceConfig":
        """从拓扑与传输配置造出来（控制进程侧用）。"""
        return cls(
            protocol=protocol,
            transport=spec.kind,
            listen_ip=topo.device_ip,
            peer_ip=topo.client_ip,
            port=spec.dport,
            unit_id=unit_id,
            options=dict(options or {}),
        )


@dataclass(frozen=True)
class LiveContext:
    """驱动一次交互所需的环境。

    build 是适配器那侧的会话上下文（事务号、seed），topology / spec 用来
    绑定源地址与端口 —— 客户端必须用场景声明的 src_ip 发出，否则抓到的
    会话与 manifest 里的传输参数就不是一回事。

    adapter 是本次生成的协议适配器：端点要用它取「catalog 缺省值 + 场景
    参数」的合并结果（否则得自己再拼一份默认值，两处真相），也要用它在
    二级降级时造请求字节。拿不到时端点必须能自己走通。
    """

    topology: Topology
    spec: TransportSpec
    build: BuildContext
    adapter: ProtocolAdapter | None = None
    #: 本次会话用的是哪一套客户端机制（:meth:`LiveEndpoint.session_slot` 的
    #: 返回值）。一个会话只有一套客户端机制，所以端点在 :meth:`open` 里就
    #: 能据此选定连接方式，不必等第一个操作才知道该用哪一套。
    slot: str = ""
    #: 本会话的第一个操作；会话建立之后的操作都是 None。
    #: 有状态的协议（OPC UA 要先有 HEL 才能发 OPN、开了信道才能读）需要
    #: 在 :meth:`LiveEndpoint.open` 里就把真连接推到第一个操作之前的状态：
    #: 那些前置握手必须发生在抓包窗口之前（否则会被当成本窗口的第一个
    #: request），所以这一步不能留到 :meth:`LiveEndpoint.drive` 里做。单连
    #: 接无前置的协议忽略这一项即可。
    first_op: Operation | None = None


@dataclass(frozen=True)
class DriveResult:
    """一次驱动的结果。

    request 是客户端**实际发出**的应用数据字节；None 表示以抓包为准（外部
    栈的 API 不暴露它编了什么，也不需要暴露 —— 链路上的那份才是事实源）。
    """

    request: bytes | None = None
    note: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


class DeviceServer(Protocol):
    """跑在设备命名空间里的服务端。

    start 必须等到真的在监听了才返回 —— 控制进程一发请求就得有东西接，
    否则抓到的是一个连接被拒的窗口，配对全废。
    """

    def start(self) -> None: ...

    def stop(self) -> None: ...

    def describe(self) -> dict[str, Any]:
        """给就绪行用的信息（实际端口之类）。"""
        ...


class LiveEndpoint(Protocol):
    """一个协议的 live 对端实现。"""

    #: 协议名，与 registry 里的注册名一致
    protocol: str
    #: 这份实现覆盖得了哪些传输（kind 口径：tcp / udp / l2 / serial）
    transports: Sequence[str]

    def explain(
        self, kind: str, expected: bytes | None, observed: bytes | None
    ) -> dict[str, Any]:
        """把「本仓预期与线上抓到的不一样」说清楚。

        ``payload_matches_expected`` 为 false 本身说明不了什么：Modbus 的 MBAP
        事务号由外部栈自己管（PDU 却一字不差），与「真设备因为有状态所以
        回了不一样的数据」，是完全不同的两回事。端点最懂自己协议的帧结构，
        这一层由它说。两个字节串完全相等时不必解释（返回空字典就行）。

        ``expected`` 也可以是 ``None``：catalog 有时候根本不声明这一侧该答成
        什么样（比如把设备那一侧的报文做成了独立操作），于是
        ``*_matches_expected`` 同样是 false。得把「对端答得不一样」与「本仓
        没预期字节」分开记，不然看数据集的人会去查一个不存在的问题；想留话
        就留一条 ``*_expected_missing``，不想留就返回空。
        """
        return {}

    def supports(self, transport: str) -> bool:
        """这个传输能不能真跑起来。不支持时要说清缺什么。"""
        ...

    def bpf(self, op: Operation | None, topo: Topology, spec: TransportSpec) -> str:
        """本次交互的捕获过滤器。

        过滤器只按地址与端口收窄，**不要**按协议内容收窄：真实栈发出来的
        ACK、窗口更新、建立拆除的段都要进窗口，否则抓到的会话不完整。
        """
        ...

    def open(self, ctx: LiveContext) -> None:
        """建立客户端侧的会话（连接、安全通道、注册之类）。

        这一步跑在抓包窗口之前：这里发出去的都是会话前导包，不会变成
        任何一条产物的 request（见 :attr:`LiveContext.first_op`）。
        """
        ...

    def session_slot(self, op: Operation, spec: TransportSpec) -> str:
        """这次交互用哪一套客户端机制，以及因此归到哪个会话里。

        一个会话必须只属于一条真连接：把外部栈的 client 与本仓 codec 的
        裸套接字弄进同一个 pcap，一条会话里就会有两套握手、两个临时端口，
        拿它做样本训模型的人无从判断这是不是一个会话。默认空串表示本端点
        只有一套客户端机制（多数协议只有一套）。返回的槽位名会拼到会话
        目录名上去（``legit/modbus_tcp_codec``）。
        """
        return ""

    def drive(self, op: Operation, ctx: LiveContext) -> DriveResult:
        """发起一次交互并等到应用层回应。

        必须同步返回：返回即表示这一问一答已经走完，抓包窗口这才开始收
        尾，靠静默判定才不会把应答切到下一个窗口里去。
        """
        ...

    def close(self) -> None:
        """收尾会话（关连接、停订阅）。要幂等。"""
        ...

    def make_server(self, config: DeviceConfig) -> DeviceServer:
        """造设备侧服务端（在命名空间里的子进程内调用）。"""
        ...

    def server_ready(self, config: DeviceConfig, described: Mapping[str, Any]) -> dict[str, Any]:
        """服务端就绪后要回报给控制进程的信息（默认为原样回传）。"""
        return dict(described)


def endpoint_slot(endpoint: LiveEndpoint, op: Operation, spec: TransportSpec) -> str:
    """取这次交互的会话槽位。

    用 getattr 而不是直接调：契约里的默认值对结构化类型（Protocol）本来
    就不生效，一个没写这一项的端点仍是合法实现，不该因此报错。
    """
    slot = getattr(endpoint, "session_slot", None)
    if slot is None:
        return ""
    value = slot(op, spec)
    return str(value or "").strip()


def slot_uses_codec(slot: str, codec_slot: str) -> bool:
    """这个会话槽位用的是不是本仓 codec 那套客户端机制。

    只能比前缀：:func:`icsgen.live.runner._slot_instance` 在同一槽位被不连续
    地用到第二段时起一个带轮次号的名字，``codec`` 变成 ``codec2``、真栈的
    空槽位变成 ``r2`` —— 传进来的 ``ctx.slot`` 通常已经不是端点当初返回的
    那个串了，拿 ``==`` 比会把真栈槽位的第二段误判成 codec 段。
    """
    return bool(codec_slot) and slot.startswith(codec_slot)


def endpoint_explain(
    endpoint: LiveEndpoint,
    kind: str,
    expected: bytes | None,
    observed: bytes | None,
) -> dict[str, Any]:
    """要解释就调端点的 ``explain``；没实现就给空。

    只有「抓下来与预期一字不差」才不值得跑这一圈：``expected`` 为 ``None``
    不是「不必解释」，恰恰是最需要解释的一种不等（本仓没有这一侧的预期
    字节），所以照旧往下调，由端点自己决定留不留话。
    """
    if observed is None or expected == observed:
        return {}
    explain = getattr(endpoint, "explain", None)
    if explain is None:
        return {}
    try:
        facts = explain(kind, expected, observed)
    except Exception:  # noqa: BLE001 —— 解释不了不能拖垮整个生成
        return {}
    return dict(facts) if isinstance(facts, Mapping) else {}


def default_bpf(op: Operation | None, topo: Topology, spec: TransportSpec) -> str:
    """按场景地址与端口拼一个捕获过滤器。

    二层传输（PROFINET RT / EtherCAT）没有 IP 与端口可筛，按 EtherType 筛。
    """
    if spec.kind == "l2":
        return f"ether proto 0x{spec.ether_type:04x}"
    host = f"host {topo.src_ip} and host {topo.dst_ip}"
    if spec.kind == "udp":
        return f"udp and port {spec.dport} and {host}"
    return f"tcp and port {spec.dport} and {host}"


def effective_params(ctx: LiveContext, op: Operation) -> dict[str, Any]:
    """catalog 缺省值与场景参数合并后的取值。

    外部栈的 API 要按这份取值才能表达同一次操作；让它自己再拼一遍缺省
    值就会出现「build 用一套、端点用另一套」。适配器还没提供
    ``effective_params``（并非每个协议都加了）时退回场景给的那份：这里要
    的只是一个能发出去的请求，取值不全比发不出去好。
    """
    getter = getattr(ctx.adapter, "effective_params", None)
    if getter is not None:
        try:
            return dict(getter(op))
        except Exception:  # noqa: BLE001 —— 取不到缺省值就退回场景参数
            pass
    return dict(op.params)


#: 协议名 → 端点工厂。工厂必须惰性 import，避免把外部重依赖拖进内核导入链。
_ENDPOINTS: dict[str, Callable[[], LiveEndpoint]] = {}

#: 协议名 → 自带 live 端点的模块。按需 import，导入时自行 register_endpoint。
_ENDPOINT_MODULES = {
    "modbus": "icsgen.live.endpoints.modbus",
    "s7": "icsgen.live.endpoints.s7",
    "opcua": "icsgen.live.endpoints.opcua",
    "bacnet": "icsgen.live.endpoints.bacnet",
    "enip": "icsgen.live.endpoints.enip",
    "pnio": "icsgen.live.endpoints.pnio",
    "dnp3": "icsgen.live.endpoints.dnp3",
    "fins": "icsgen.live.endpoints.fins",
    "hartip": "icsgen.live.endpoints.hartip",
    "iec104": "icsgen.live.endpoints.iec104",
    "c37118": "icsgen.live.endpoints.c37118",
    "ethercat": "icsgen.live.endpoints.ethercat",
}


def register_endpoint(name: str, factory: Callable[[], LiveEndpoint]) -> None:
    """登记一个协议的 live 端点（端点模块导入时调用）。"""
    _ENDPOINTS[name] = factory


def _autoload(name: str) -> None:
    """按需导入端点模块；没这个模块就是没实现。

    先用 ``find_spec`` 探一探再 import：没写这个协议的实现，与实现自身
    的外部依赖装不上，是两回事 —— 后者必须原原本本报出去（静默当成
    没实现会让人去查一个根本不存在的问题）。
    """
    module = _ENDPOINT_MODULES.get(name)
    if module is None or name in _ENDPOINTS:
        return
    import importlib
    from importlib.util import find_spec

    try:
        found = find_spec(module)
    except (ImportError, ValueError):
        found = None
    if found is None:
        return
    importlib.import_module(module)


def get_endpoint(name: str) -> LiveEndpoint | None:
    """取协议的 live 端点；没实现返回 None。"""
    _autoload(name)
    factory = _ENDPOINTS.get(name)
    return factory() if factory is not None else None


def require_endpoint(name: str, transport: str) -> LiveEndpoint:
    """取端点实例，没有或不支持这个传输就报可执行的错。"""
    return require_endpoint_factory(name, transport)()


def require_endpoint_factory(name: str, transport: str) -> Callable[[], LiveEndpoint]:
    """取端点工厂。

    一个会话一个端点实例：live 运行里 legit 与 abnormal 各开一条真连接，
    客户端状态（连接、会话句柄、订阅）不能串用。工厂而不是实例才是这里
    要交付的东西。
    """
    endpoint = get_endpoint(name)
    if endpoint is None:
        raise LiveUnavailableError(
            f"协议 {name!r} 还没有 live 对端实现；这一份数据集请用 "
            "--mode synthetic 生成"
        )
    if not endpoint.supports(transport):
        raise LiveUnavailableError(
            f"协议 {name!r} 的 live 对端不覆盖传输 {transport!r}"
            f"（已覆盖：{list(endpoint.transports)}）；这一份数据集请用 "
            "--mode synthetic 生成"
        )
    factory = _ENDPOINTS.get(name)
    if factory is None:
        # 端点模块导入了却没按这个名字登记 —— 登记表的错，不是环境的错
        raise LiveUnavailableError(f"协议 {name!r} 的 live 端点没有登记到这个名字")
    return factory


def live_protocols() -> list[str]:
    """已经实现 live 端点的协议名（探测过才算）。"""
    names = set(_ENDPOINTS)
    for protocol in _ENDPOINT_MODULES:
        try:
            _autoload(protocol)
        except Exception:  # noqa: BLE001 —— 探测阶段依赖缺失不算错误
            continue
        if protocol in _ENDPOINTS:
            names.add(protocol)
    return sorted(names)
