"""OPC UA Binary（TCP 4840）的 live 对端。

服务端是 **asyncua** 的真协议栈（``asyncua.Server``），地址空间里按 catalog
的缺省口径挂了一个可写的 Double 变量 ``ns=0;i=1000``（初值 42.0）—— 这样
``opcua.read`` / ``opcua.write`` 的 ``normal`` 变体对着的是真存在、真允许写
的节点，应答里的状态码由服务端给出，不是这里编的。

OPC UA 是**有状态**的：HEL 才有 ACK，OPN 才有令牌，CreateSession 之后才能
Activate，读写还要会话是活的。所以这个端点与 modbus / s7 那两份最大的不同
是：**一级降级按协议步骤一步一步驱动**，而不是「一个操作一次请求」。
asyncua 2.1.0 的客户端把这条链拆成了独立的协程（``connect_socket`` /
``send_hello`` / ``open_secure_channel`` / ``create_session`` /
``activate_session`` / ``close_session`` / ``close_secure_channel``），正好与
catalog 的操作一一对应，于是一次操作 = 一个抓包窗口仍然成立：

* ``""``（一级）—— 上面那一步到位的操作用同一个 ``asyncua.Client`` 顺序推
  进；会话被别的槽位切开重开时，前置步骤在 :meth:`OpcuaEndpoint.open` 里
  补齐（那部分字节进的是会话前导，不是本窗口的 request）。
* ``"codec"``（二级）—— 只有三条：``opcua.error``（客户端没有发 ERR 的
  API）、``opcua.hello`` 与 ``opcua.open_secure_channel`` 的 ``boundary``
  变体。前者的帧由本仓 codec 造；后两者的边界要顶的是 HEL 的协议版本与
  缓冲区、OPN 的 security_mode / request_type —— 那些取值 asyncua 的
  客户端不接受配置，只能自己拼帧经真 socket 发出去。

会话因此比 modbus / s7 那两份多：一个异常变体就是一个 tier（abnormal），
tier 一跳就换一个会话，而会话槽位又不连续复用（实测这一份场景 17 个操作
开出 11 段会话）。不合并它们是有意为之：每段都是一个完整的真 OPC UA 会话
（真握手 + HEL/ACK + OPN + CreateSession + Activate + 那一个操作 + 收尾），
前置那几步走 :attr:`LiveContext.first_op` 在抓包窗口之前跑完，落到数据集
里是会话前导包，不会伪装成某个操作的 request。代价是总耗时从秒到十秒量级。

⚠️ 实测出来的边界，不粉饰：

1. **codec 档发不出 MSG**：本仓的帧用的是固定信道号 0x1234 / 令牌号 1
   （见 :mod:`icsgen.protocols.opcua.adapter` 的「会话级旋钮」），而 asyncua
   服务端每次自己分配信道号（实测第 6、7、8 条连接拿到 6 / 7 / 8）。令牌
   号对不上时服务端**一个字节都不回**（实测三条 MSG 全部静默）。所以二级
   降级只承担传输层与非对称安全层的帧。
2. **OPN 的 boundary 帧服务端不理**：``client_protocol_version`` /
   ``request_type`` / ``security_mode`` / ``lifetime`` 同时顶到上界时
   （security_mode=3 而服务端只有 None 策略），实测服务端静默。抓到的窗口
   里就只有请求，``response_missing`` 记在案。
3. **HEL 的 boundary 帧服务端照回 ACK**：asyncua 不校验 protocolVersion，
   也不校验 requestUri（实测填错的 URL 一样回 ACK）。
4. **本仓造的 ``opcua.write`` 服务号与规范不符**（跳出来的既有缺陷，本
   层不改）：:data:`icsgen.protocols.opcua.framing.SVC_WRITE_REQ` 是 688 /
   691，而规范里 688 / 691 是 ``DeleteRawModifiedDetails`` /
   ``DeleteAtTimeDetails`` 的 Binary 编码；WriteRequest / WriteResponse 的
   正确值是 **673 / 676**（asyncua 与 tshark 都用后者）。live 跑出的每个
   write 产物都会记一条 ``request_deviation: 服务 TypeId 不同``。改这两个
   常量会同时动 catalog 的 ``func_code`` 与构造路径的字节（golden 基线），
   所以只登记不修 —— 要修就是单独一件带基线重建的事。
5. **asyncua 的 CloseSecureChannel 用对称头**（信道号 / 令牌号 / 序列号 /
   请求号），本仓造的是非对称头（策略 URI + 证书 + 序列号）。tshark 两边
   都能解成 CloseSecureChannelRequest，但 :func:`~icsgen.protocols.opcua.framing.parse_message`
   只能解非对称头那一份，所以这一条的 ``request_deviation`` 只能退到「整
   帧比」。

异常从哪来：``opcua.read`` 的 exception 变体把 ``node_identifier`` 顶到一个
服务端地址空间里没有的号（:data:`UNKNOWN_NODE`），服务端按规范给**逐项**
BadNodeIdUnknown；``opcua.write`` 同理，但这台服务端回的是
BadUserAccessDenied（它从不用 BadWriteNotSupported 这个码）。
``opcua.get_endpoints`` 顶不出异常 —— 实测 endpoint_url 无论填什么（正确
的、空的、指向别处的）服务端都正常应答，于是这条只能如实记录。
"""

from __future__ import annotations

import socket
from typing import Any, Mapping

from ...protocols.opcua import framing
from ...spec.model import Operation, Variant
from ...transport.spec import TransportSpec
from ..asyncloop import LoopThread
from ..endpoint import (
    DeviceConfig,
    DeviceServer,
    DriveResult,
    LiveContext,
    default_bpf,
    effective_params,
    register_endpoint,
    slot_uses_codec,
)
from ..errors import LiveUnavailableError
from ..topology import Topology

#: 一级降级的会话槽位（asyncua 客户端，按协议步骤推进）
STACK_SLOT = ""
#: 二级降级的会话槽位（本仓 codec + 裸套接字）
CODEC_SLOT = "codec"

#: 裸套接字等应答的上限（秒）。真栈的应答是亚毫秒级的，等满这个数就是
#: 服务端对这个 PDU 不回话（实测 OPN 的边界帧就是这种）
RESPONSE_TIMEOUT = 1.5

#: 一次协程调用的上限（秒）。asyncua 客户端自己的 timeout 是 4s，这里留出
#: 建链、信道、会话三步的余量 —— 超时必须报错而不是把生成器挂住
CALL_TIMEOUT = 12.0

#: catalog 缺省读写的那个节点：服务端把它挂成可写的 Double
WRITABLE_NAMESPACE = 0
WRITABLE_IDENTIFIER = 1000
WRITABLE_VALUE = 42.0

#: 服务端地址空间里没有这个号：读回逐项 BadNodeIdUnknown，写回
#: BadUserAccessDenied —— 都是服务端给的，不是这里编的
UNKNOWN_NODE = 424242

#: 本仓 codec 声明「没有应答」的操作。场景没写 expect_response: false 时
#: 以这份声明为准，否则裸套接字要白等 RESPONSE_TIMEOUT 并记一条假的
#: 「服务端沉默」
UNSOLICITED = frozenset({"opcua.error", "opcua.close_secure_channel"})

# ---- 协议步骤 ----

STEP_HELLO = 10
STEP_CHANNEL = 20
STEP_ENDPOINTS = 25
STEP_SESSION = 30
STEP_ACTIVATE = 40
STEP_SERVICE = 45
STEP_CLOSE_SESSION = 50
STEP_CLOSE_CHANNEL = 60

#: 操作 → 它在协议链上的步骤号。步骤号同时是「会话里必须先跑完哪几步」
_STEPS: dict[str, int] = {
    "opcua.hello": STEP_HELLO,
    "opcua.open_secure_channel": STEP_CHANNEL,
    "opcua.get_endpoints": STEP_ENDPOINTS,
    "opcua.create_session": STEP_SESSION,
    "opcua.activate_session": STEP_ACTIVATE,
    "opcua.read": STEP_SERVICE,
    "opcua.write": STEP_SERVICE,
    "opcua.close_session": STEP_CLOSE_SESSION,
    "opcua.close_secure_channel": STEP_CLOSE_CHANNEL,
}

#: 前置步骤（严格按序，每个都对应一次真请求真应答）。``opcua.get_endpoints``
#: 只需要信道，读写要会话激活 —— 所以顶到 STEP_ENDPOINTS 时只补 10/20，
#: 顶到 STEP_SERVICE 时补到 40
_PREFACE: tuple[tuple[int, str], ...] = (
    (STEP_HELLO, "send_hello"),
    (STEP_CHANNEL, "open_secure_channel"),
    (STEP_SESSION, "create_session"),
    (STEP_ACTIVATE, "activate_session"),
)

#: 只能走二级降级的操作与变体（外部栈的 API 表达不了这些取值）
_CODEC_ONLY: dict[str, tuple[Variant, ...]] = {
    "opcua.error": (Variant.NORMAL,),
    "opcua.hello": (Variant.BOUNDARY,),
    "opcua.open_secure_channel": (Variant.BOUNDARY,),
}


def _import_asyncua() -> Any:
    """惰性导入 asyncua；没装就给一句说得清的缺依赖。"""
    try:
        import asyncua
    except ImportError as exc:
        raise LiveUnavailableError(
            "OPC UA 的 live 路径需要 asyncua，请先安装：pip install 'icsgen[live]'"
        ) from exc
    return asyncua


def _uri(host: str, port: int) -> str:
    return f"opc.tcp://{host}:{port}"


def _node(ua: Any, params: Mapping[str, Any], identifier: str, namespace: str) -> Any:
    return ua.NodeId(
        int(params.get(identifier, WRITABLE_IDENTIFIER)),  # type: ignore[arg-type]
        int(params.get(namespace, WRITABLE_NAMESPACE)),  # type: ignore[arg-type]
    )


def _read_params(ua: Any, params: Mapping[str, Any]) -> Any:
    return ua.ReadParameters(
        NodesToRead=[
            ua.ReadValueId(
                NodeId=_node(ua, params, "node_identifier", "node_namespace"),
                AttributeId=int(params.get("attribute_id", 13)),  # type: ignore[arg-type]
                IndexRange="",
            )
        ],
        MaxAge=float(params.get("maximum_age", 0.0)),  # type: ignore[arg-type]
        TimestampsToReturn=int(params.get("timestamps_to_return", 0)),  # type: ignore[arg-type]
    )


def _write_params(ua: Any, params: Mapping[str, Any]) -> Any:
    value = float(params.get("value", WRITABLE_VALUE))  # type: ignore[arg-type]
    return ua.WriteParameters(
        NodesToWrite=[
            ua.WriteValue(
                NodeId=_node(ua, params, "node_identifier", "node_namespace"),
                AttributeId=int(params.get("attribute_id", 13)),  # type: ignore[arg-type]
                IndexRange="",
                Value=ua.DataValue(ua.Variant(value, ua.VariantType.Double)),
            )
        ]
    )


def _status_of(code: Any) -> dict[str, Any]:
    """一个状态码的客观说法：数值 + asyncua 给的名字。"""
    value = int(getattr(code, "value", code) or 0)
    name = ""
    try:
        from asyncua.ua.status_codes import get_name_and_doc

        name = str(get_name_and_doc(value)[0])
    except Exception:  # noqa: BLE001 —— 名字只是给人看的
        pass
    return {"code": f"0x{value:08X}", "name": name, "good": value == 0}


def _status_names(codes: Any) -> list[dict[str, Any]]:
    return [_status_of(code) for code in codes]


def _read_facts(values: Any) -> dict[str, Any]:
    """读应答里的逐项状态与值（值只留个短表示，别把整份数据集撑大）。"""
    facts = []
    for item in values:
        entry = _status_of(getattr(item, "StatusCode", 0))
        variant = getattr(item, "Value", None)
        entry["value"] = repr(getattr(variant, "Value", variant))[:60]
        facts.append(entry)
    return {"response_items": facts}


class OpcuaDeviceServer(DeviceServer):
    """命名空间里的 asyncua OPC UA 服务端。

    地址空间只挂本次生成要用的那几个节点：``ns=0;i=1000`` 是个**可写**的
    Double，值 42.0 —— 正好是 catalog 里 read / write 的缺省节点与缺省值。
    ``set_writable()`` 是关键：不打开这个位，匿名会话的写会被服务端按
    BadUserAccessDenied 拒掉，``opcua.write`` 的 ``normal`` 变体就没了真
    应答。
    """

    def __init__(self, config: DeviceConfig) -> None:
        self.config = config
        self._loop: LoopThread | None = None
        self._server: Any = None

    def start(self) -> None:
        asyncua = _import_asyncua()

        async def boot() -> Any:
            server = asyncua.Server()
            await server.init()
            server.set_server_name("icsgen-live")
            server.set_endpoint(_uri(self.config.listen_ip, self.config.port))
            folder = server.nodes.objects
            node = await folder.add_variable(
                asyncua.ua.NodeId(WRITABLE_IDENTIFIER, WRITABLE_NAMESPACE),
                "icsgen-tag",
                WRITABLE_VALUE,
            )
            await node.set_writable()
            await server.start()
            return server

        self._loop = LoopThread("icsgen-opcua-server", timeout=CALL_TIMEOUT)
        try:
            self._server = self._loop.submit(boot())
        except Exception as exc:  # noqa: BLE001 —— 起不来就说清是谁起不来
            self._loop.close()
            self._loop = None
            raise RuntimeError(f"asyncua 服务端起不来：{type(exc).__name__}: {exc}") from exc

    def stop(self) -> None:
        if self._server is not None and self._loop is not None:
            try:
                self._loop.submit(self._server.stop())
            except Exception:  # noqa: BLE001 —— 收尾失败不该拖垮整个生成
                pass
        if self._loop is not None:
            self._loop.close()
            self._loop = None
        self._server = None

    def describe(self) -> dict[str, Any]:
        return {
            "backend": "asyncua",
            "endpoint": _uri(self.config.listen_ip, self.config.port),
            "writable_node": f"ns={WRITABLE_NAMESPACE};i={WRITABLE_IDENTIFIER}",
            "node_value": WRITABLE_VALUE,
        }


class _StackClient:
    """一级：asyncua 客户端，按协议步骤推进。请求与应答的字节都由它编。"""

    level = "stack"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self._loop: LoopThread | None = None
        self._client: Any = None
        self._done: set[int] = set()
        self._max = 0

    def connect(self) -> None:
        asyncua = _import_asyncua()
        self._loop = LoopThread("icsgen-opcua-client", timeout=CALL_TIMEOUT)
        self._client = asyncua.Client(
            _uri(self.ctx.topology.dst_ip, self.ctx.spec.dport), timeout=4.0
        )
        # 会话还没开始，先把 TCP 连上：这一步的 SYN/SYN-ACK/ACK 就是本会话
        # 的真握手，落在抓包窗口之前，正好记成会话前导
        self._loop.submit(self._client.connect_socket())

    def preface(self, first_op: Operation | None) -> None:
        """把连接推到第一个操作之前的状态（前置步骤自己也是一问一答）。"""
        if first_op is None:
            return
        step = _STEPS.get(first_op.op)
        if step is None:
            raise LiveUnavailableError(f"操作 {first_op.op!r} 不在 OPC UA 的步骤表里")
        self._advance(step)

    def _advance(self, target: int) -> None:
        for step, name in _PREFACE:
            if step >= target or step in self._done:
                continue
            self._run_step(step, getattr(self._client, name)())

    def _run_step(self, step: int, coro: Any) -> Any:
        try:
            value = self._loop.submit(coro)  # type: ignore[union-attr]
        except LiveUnavailableError:
            raise
        except Exception as exc:  # noqa: BLE001 —— 服务端报错也是真交互
            raise _server_error(step, exc) from exc
        self._done.add(step)
        self._max = max(self._max, step)
        return value

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        step = _STEPS[op.op]
        if step < self._max and step not in self._done:
            raise LiveUnavailableError(
                f"操作 {op.op!r} 的步骤 {step} 排在已跑过的步骤 {self._max} 之后："
                "同一个会话里的操作必须按 OPC UA 的协议顺序排"
            )
        self._advance(step)
        metadata: dict[str, Any] = {"live_level": self.level}
        trigger = _exception_push(op)
        if trigger:
            metadata["exception_trigger"] = trigger
        params = {**effective_params(ctx, op), **(trigger or {}).get("params", {})}
        try:
            value = self._loop.submit(self._call(op, params))
        except LiveUnavailableError:
            raise
        except Exception as exc:  # noqa: BLE001 —— 服务端报错也是真交互，别丢窗口
            return DriveResult(
                note=f"asyncua 客户端报 {type(exc).__name__}: {exc}",
                metadata={**metadata, "stack_error": f"{type(exc).__name__}: {exc}"},
            )
        metadata["stack_response"] = type(value).__name__
        facts = _service_facts(op.op, value)
        metadata.update(facts)
        if step not in self._done:
            self._done.add(step)
            self._max = max(self._max, step)
        # request 给 None：外部栈编了什么不必声明，链路上那份才是事实源
        return DriveResult(note="", metadata=metadata)

    def _call(self, op: Operation, params: Mapping[str, Any]) -> Any:
        ua = _import_asyncua().ua
        uaclient = self._client.uaclient
        name = op.op
        if name == "opcua.hello":
            return self._client.send_hello()
        if name == "opcua.open_secure_channel":
            return self._client.open_secure_channel()
        if name == "opcua.create_session":
            return self._client.create_session()
        if name == "opcua.activate_session":
            return self._client.activate_session()
        if name == "opcua.close_session":
            return self._client.close_session()
        if name == "opcua.close_secure_channel":
            return self._client.close_secure_channel()
        if name == "opcua.get_endpoints":
            return uaclient.get_endpoints(
                ua.GetEndpointsParameters(EndpointUrl=str(params.get("endpoint_url") or ""))
            )
        if name == "opcua.read":
            return uaclient.read(_read_params(ua, params))
        if name == "opcua.write":
            return uaclient.write(_write_params(ua, params))
        raise LiveUnavailableError(f"操作 {name!r} 没有对应的一级降级调用")

    def close(self) -> None:
        if self._client is not None and self._loop is not None:
            client, loop = self._client, self._loop

            async def drop() -> None:
                # 只拆套接字：close_session / close_secure_channel 已经是
                # 独立的操作，收尾时再让它们跑一遍就会多出没人记账的帧
                client.disconnect_socket()

            try:
                loop.submit(drop())
            except Exception:  # noqa: BLE001 —— 收尾失败不该拖垮整个生成
                pass
        self._client = None
        if self._loop is not None:
            self._loop.close()
            self._loop = None


def _server_error(step: int, exc: Exception) -> LiveUnavailableError:
    return LiveUnavailableError(
        f"OPC UA 的第 {step} 步没走通（{type(exc).__name__}: {exc}）；"
        "真服务端报错要留在操作里记账，只有握手步骤失败才是会话级问题"
    )


def _exception_push(op: Operation) -> dict[str, Any] | None:
    """异常变体要顶哪个参数，才能让真服务端**自己**回非 Good 状态码。

    catalog 的 exception 变体只改预期、不改请求取值（见
    :mod:`icsgen.protocols.variants`），真服务端对着它不会报错。读写把
    ``node_identifier`` 换成服务端地址空间里没有的号；顶不出来的操作也必须
    如实记账（``param: None``），否则 manifest 里就看不出这条异常是真触发还
    是压根没触发。

    非异常变体返回 None —— 那不需要记账。
    """
    if op.variant is not Variant.EXCEPTION:
        return None
    if op.op not in ("opcua.read", "opcua.write"):
        if op.op == "opcua.get_endpoints":
            reason = (
                "这个操作没有能顶出异常的参数：实测 endpoint_url 无论填什么"
                "（正确的、空的、指向别处的）服务端都正常应答"
            )
        else:
            reason = "这个操作没有可顶的参数，真服务端对它不会回非 Good 状态码"
        return {"param": None, "reason": reason}
    return {
        "params": {"node_identifier": UNKNOWN_NODE},
        "from": WRITABLE_IDENTIFIER,
        "to": UNKNOWN_NODE,
        "reason": (
            "节点号换成服务端地址空间里没有的，非 Good 状态码由服务端产生"
            "（读回 BadNodeIdUnknown；这台服务端对写给的是 BadUserAccessDenied，"
            "它从不使用 BadWriteNotSupported）"
        ),
    }


def _service_facts(name: str, value: Any) -> dict[str, Any]:
    """把服务端给的语义事实挑出来记账。"""
    if name == "opcua.read":
        return _read_facts(value)
    if name == "opcua.write":
        return {"response_items": _status_names(value)}
    if name == "opcua.get_endpoints":
        return {"endpoint_count": len(value) if isinstance(value, list) else None}
    if name == "opcua.create_session":
        return {"session_id": repr(getattr(value, "SessionId", value))[:60]}
    return {}


class _CodecClient:
    """二级：本仓 codec 造整帧，经真 TCP 连接发出，服务端应答。

    只承担传输层（HEL / ERR）与非对称安全层（OPN）的帧 —— 这三种消息不依
    赖会话状态，服务端会真应答（MSG 依赖信道号与令牌号，本仓的固定值它对
    不上，实测服务端完全沉默，所以不走这条路）。

    一个实例一条连接，抓下来的 pcap 因此是完整的真会话：真握手、真 ACK、
    真临时端口。
    """

    level = "codec"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self._sock: socket.socket | None = None

    def connect(self) -> None:
        try:
            self._sock = socket.create_connection(
                (self.ctx.topology.dst_ip, self.ctx.spec.dport),
                timeout=RESPONSE_TIMEOUT,
                source_address=(self.ctx.topology.src_ip, 0),
            )
        except OSError as exc:
            raise LiveUnavailableError(
                f"连不上 {self.ctx.topology.dst_ip}:{self.ctx.spec.dport}：{exc}"
                "（服务端没在监听，或拓扑里的地址没配到网卡上）"
            ) from exc

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._sock is None:
            raise LiveUnavailableError("裸套接字会话还没建立，先 open()")
        if ctx.adapter is None:
            raise LiveUnavailableError("二级降级需要适配器造请求字节，上下文里没有适配器")
        frame = ctx.adapter.build(op, ctx.build)
        request = bytes(frame.payload)
        self._sock.sendall(request)
        metadata: dict[str, Any] = {"live_level": self.level}
        if not op.expect_response or op.op in UNSOLICITED:
            return DriveResult(request=request, metadata=metadata)
        response, note = _recv_message(self._sock)
        if response is None:
            metadata["server_silent"] = True
            return DriveResult(request=request, note=note, metadata=metadata)
        metadata.update(_message_facts("response", response))
        return DriveResult(request=request, metadata=metadata)

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


def _recv_message(sock: socket.socket) -> tuple[bytes | None, str]:
    """收一条 OPC UA 消息（8 字节头里的总长定 body 长度）。"""
    header = _recv_exact(sock, 8)
    if header is None or len(header) < 8:
        return None, f"服务端在 {RESPONSE_TIMEOUT}s 内没有应答头"
    try:
        parsed = framing.parse_header(header)
    except ValueError as exc:
        # parse_header 只会因「长度不够 / 头不成形」抛 ValueError
        return None, f"应答头不成形：{exc}"
    total = int(parsed["size"])
    body = _recv_exact(sock, total - framing.MSG_HEADER_LEN) \
        if total > framing.MSG_HEADER_LEN else b""
    if body is None or len(body) < max(total - framing.MSG_HEADER_LEN, 0):
        got = framing.MSG_HEADER_LEN + len(body or b"")
        return None, f"应答体不完整（期望 {total} 字节，只收到 {got}）"
    return header + body, ""


def _recv_exact(sock: socket.socket, size: int) -> bytes | None:
    """读满 size 字节；超时或断链返回已读到的部分（可能为 None）。"""
    chunks: list[bytes] = []
    got = 0
    while got < size:
        try:
            chunk = sock.recv(size - got)
        except OSError:
            # 超时（TimeoutError 是它的子类）与断链都当「这一帧等不到」处理
            break
        if not chunk:
            break
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks) if chunks else None


def _message_facts(kind: str, frame: bytes) -> dict[str, Any]:
    """一条消息里的客观事实（类型、服务号、会话级旋钮）。"""
    try:
        parsed = framing.parse_message(frame)
    except Exception as exc:  # noqa: BLE001 —— 解不动就原样记
        return {f"{kind}_message": frame[:32].hex(), f"{kind}_unparsed": str(exc)}
    keys = ("type", "chunk", "size", "service_type_id", "secure_channel_id",
            "security_token_id", "sequence_number", "request_id", "version",
            "endpoint_url", "status_code", "reason")
    return {f"{kind}_message": {k: parsed[k] for k in keys if k in parsed}}


def _deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """一句话讲清预期与线上的区别在哪。"""
    if want.get("type") != got.get("type"):
        return f"消息类型不同：预期 {want.get('type')}，服务端给的是 {got.get('type')}"
    if want.get("service_type_id") != got.get("service_type_id"):
        return (
            f"服务 TypeId 不同：预期 {want.get('service_type_id')}，"
            f"线上是 {got.get('service_type_id')}"
        )
    session = [
        name
        for name in ("secure_channel_id", "security_token_id", "sequence_number", "request_id")
        if want.get(name) != got.get(name) and name in got
    ]
    if set(session) and all(name in session for name in ("secure_channel_id", "security_token_id")):
        return (
            "只有会话级旋钮不同（信道号 / 令牌号 / 序列号 / 请求号）：这些值由"
            "服务端在握手时分配，本仓构造路径用的是固定值"
        )
    if session:
        return f"只有 {', '.join(session)} 不同：编号由外部栈自己发"
    return "消息类型与服务号一致，字节差异在头部长度与字段编码上"


class OpcuaEndpoint:
    """OPC UA Binary 的 live 对端。"""

    protocol = "opcua"
    transports = ("tcp",)

    def __init__(self) -> None:
        self._client: _StackClient | _CodecClient | None = None

    def supports(self, transport: str) -> bool:
        return transport == "tcp"

    def bpf(self, op: Operation | None, topo: Topology, spec: TransportSpec) -> str:
        return default_bpf(op, topo, spec)

    def session_slot(self, op: Operation, spec: TransportSpec) -> str:
        if op.op not in _STEPS:
            return CODEC_SLOT
        if op.variant in _CODEC_ONLY.get(op.op, ()):
            return CODEC_SLOT
        return STACK_SLOT

    def explain(
        self, kind: str, expected: bytes | None, observed: bytes | None
    ) -> dict[str, Any]:
        """把两条 OPC UA 消息的差异拆到头、服务号与会话级旋钮上。

        asyncua 自己管信道号、令牌号、序列号与请求号（本仓构造路径用的是
        catalog 里那组固定值），这几项不一样不代表语义变了。真正的语义偏
        差是消息类型或服务 TypeId 变了，或者应答里的状态码与预期不同。
        """
        if expected is None or observed is None:
            return {}
        try:
            want, got = framing.parse_message(expected), framing.parse_message(observed)
        except Exception:  # noqa: BLE001 —— 有一侧解不动，只能整帧比
            return {f"{kind}_deviation": "有一侧不是可解析的 OPC UA 消息，只能整帧比"}
        facts: dict[str, Any] = {
            f"{kind}_message_matches": want.get("type") == got.get("type")
            and want.get("service_type_id") == got.get("service_type_id")
        }
        header = {
            name: {"expected": want[name], "observed": got[name]}
            for name in ("size", "secure_channel_id", "security_token_id",
                         "sequence_number", "request_id")
            if name in want and name in got and want[name] != got[name]
        }
        if header:
            facts[f"{kind}_header_diff"] = header
        facts[f"{kind}_deviation"] = _deviation(want, got)
        return facts

    def open(self, ctx: LiveContext) -> None:
        client: _StackClient | _CodecClient
        if slot_uses_codec(ctx.slot, CODEC_SLOT):
            client = _CodecClient(ctx)
            client.connect()
        else:
            client = _StackClient(ctx)
            client.connect()
            client.preface(ctx.first_op)
        self._client = client

    def drive(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._client is None:
            raise LiveUnavailableError("OPC UA live 会话还没建立，先 open()")
        wanted = slot_uses_codec(self.session_slot(op, ctx.spec), CODEC_SLOT)
        if wanted is slot_uses_codec(ctx.slot, CODEC_SLOT):
            return self._client.exchange(op, ctx)
        # 同一份端点被拿去驱动它表达不了的操作：宁可报错，也不悄悄换
        # 一套客户端机制把第二条会话混进这个 pcap 里
        if wanted:
            raise LiveUnavailableError(
                f"操作 {op.op!r} 的 {op.variant.value} 变体只能由本仓 codec 造帧"
                f"（asyncua 客户端没有对应的调用或不接受这些取值），但它所在的"
                f"会话用的是 {ctx.slot!r} 槽位：会话里的顺序被打乱了"
            )
        raise LiveUnavailableError(
            f"操作 {op.op!r} 要靠 asyncua 客户端走协议步骤（本仓的固定信道号与"
            f"令牌号在服务端对不上，实测它完全沉默），却被分到 {ctx.slot!r} 槽位"
        )

    def close(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            client.close()

    def make_server(self, config: DeviceConfig) -> DeviceServer:
        return OpcuaDeviceServer(config)


register_endpoint("opcua", OpcuaEndpoint)
