"""DNP3 的 live 对端。

服务端是**自研**的 :class:`icsgen.protocols.dnp3.server.Dnp3OutstationServer`
—— 外部没有可用的纯 Python DNP3 从站（``dnp3-python`` 的 wheel 最高只到
cp310，本机 3.11 装不上，计划第四节据此裁定自研），所以两端都落在计划第四节
的「自研对端复用本仓 codec」那一档：请求字节仍由
:class:`icsgen.protocols.dnp3.adapter.Dnp3Adapter` 编，经**真 TCP 连接**发进命
名空间里的从站，从站按自己的对象字典与功能码受理判定回话。客户端只有一套机
制，因此不需要会话槽位分流（:meth:`Dnp3Endpoint.session_slot` 用契约的默认空
串）。

异常从哪来：``exception`` 变体在这里被翻成「把参数顶到从站对象字典之外」，错
误应答由从站自己按字典算（实测口径见 :data:`_TRIGGERS` 每一项上面那句）：

* 五个点位读取 → 起止指标顶到 200/201（字典只有 1..3 或 1..1）→ IIN2 bit1；
* 四个类轮询 → ``class_variation`` 顶到 5（g60v5 不存在）→ IIN2 bit1，请求侧
  同时多一条 ``Unknown Object\\Variation``；
* 三个开关命令与写设定点 → ``index`` 顶到 200 → IIN2 bit1；
* 冷/热重启与确认**没有可顶的参数**（请求侧布局的对象段是空的），从站照常回
  话 —— 不假造异常，与 :mod:`icsgen.live.endpoints.enip` 同一口径。

这三类越界应答在链路上都是 ``81 00 02``，与
:meth:`icsgen.protocols.dnp3.adapter.Dnp3Adapter.build_response` 的异常分支
**逐字节相同**（应用控制字节、链路地址、CRC 全同形），所以 abnormal 层的
``response_matches_expected`` 为真。

⚠️ catalog 里没有一个操作声明 ``illegal_fc`` 变体（只有 normal / boundary /
exception），所以那一档在 DNP3 上没有活干；从站对没见过的功能码确实会回
``81 00 01``（功能码未实现），但没有操作能走到那条路上。

⚠️ 已知偏差（登记在案，不改从站去凑，:meth:`Dnp3Endpoint.explain` 分层讲）：

1. **正常读取回的是区间里的全部点，合成预期只回一点** —— 布局
   :func:`icsgen.protocols.dnp3.layouts._object` 写死 ``quantity=1``，真从站却会
   把 1..3 里的三个点都报出来。点数受单块预算限制（见
   :mod:`icsgen.protocols.dnp3.server` 开头）：g1/g10 是 3 点、其余 1 点。
   ``start == stop == 1`` 的读取（g30v5 / g40v1 / g22v1）因此**逐字节一致**。
2. **控制应答带真的命令状态** —— 布局缺省 0x01，从站回 ``0x04|动作``（已选中）
   或 ``0x01|动作``（已执行）。对象形式仍是本仓布局的 g10v2：tshark 对响应方向
   的 g11v1 用的是 Binary Output Change 的品质表（``dnp3.al.ctrlstatus`` 压根不
   填），g12v1 更直接判 Malformed（实测），换过去只是丢掉解译。
3. **类轮询应答带 IIN1 的等级位** —— 合成预期是 0x00，从站按被轮询的等级置
   0x02/0x04/0x08。这三位不带协议告警（实测）。
4. **boundary 层会被真从站拒** —— 它属于 legit tier，而
   :func:`icsgen.protocols.variants._apply_boundary` 会把 ``start``/``stop`` 顶到
   65535、``index`` 顶到 255，字典里没有这些点，于是应答是 ``81 00 02`` 并带一
   条 ``IIN Abnormality``。越界由设备判，先例是
   :mod:`icsgen.live.endpoints.enip` 里「设备不实现的服务在 legit 层拿到 0x08」
   那一条；要 legit 层零告警，场景就得把轮询范围写进字典容量内。
"""

from __future__ import annotations

import socket
from dataclasses import asdict, replace
from typing import Any, Mapping

from ...protocols.dnp3 import framing, server
from ...protocols.dnp3.adapter import MASTER_ADDRESS, OUTSTATION_ADDRESS
from ...protocols.dnp3.inspect import FUNCTION_NAMES, IIN2_BITS
from ...spec.model import Operation, Variant
from ...transport.spec import TransportSpec
from ..endpoint import (
    DeviceConfig,
    DeviceServer,
    DriveResult,
    LiveContext,
    default_bpf,
    effective_params,
    register_endpoint,
)
from ..errors import LiveUnavailableError
from ..topology import Topology

#: 真套接字等应答的上限（秒）。同一对 veth 上的 RTT 是微秒量级，等满这个数就
#: 是从站对这一帧不回话，而不是链路慢
RESPONSE_TIMEOUT = 1.5

# ---- 越界取值：字典里最远的点是 3，取一个明显不在其中的 ----
#: 起止指标顶到这里 → 一个点都不命中 → IIN2 bit1（Requested Objects Unknown）
OUT_OF_RANGE_START = 200
#: 与 ``OUT_OF_RANGE_START`` 配对，保持 start <= stop（写反了从站也会按 min/max
#: 处理，但帧形就不像真实请求了）
OUT_OF_RANGE_STOP = 201
#: g60v5 不存在（g60 只有 v1..v4 = class 0..3）→ 同一个 IIN2 bit1
UNKNOWN_CLASS_VARIATION = 5

#: 异常触发：``操作名 → (要顶的参数, 这一句怎么说)``
_READ_TRIGGERS = {
    "start": OUT_OF_RANGE_START,
    "stop": OUT_OF_RANGE_STOP,
}
_CLASS_TRIGGERS = {"class_variation": UNKNOWN_CLASS_VARIATION}
_INDEX_TRIGGERS = {"index": OUT_OF_RANGE_START}

#: ``操作名 → (顶哪几个参数, 缘故)``。没列进来的操作**不假造异常**（见模块开
#: 头），从站实际答成什么样就记什么样。
_TRIGGERS: dict[str, tuple[dict[str, int], str]] = {
    **{
        name: (dict(_READ_TRIGGERS), "起止指标顶到对象字典之外")
        for name in (
            "dnp3.read_binary_input",
            "dnp3.read_binary_output",
            "dnp3.read_analog_input",
            "dnp3.read_analog_output",
            "dnp3.read_counter",
        )
    },
    **{
        name: (dict(_CLASS_TRIGGERS), "轮询等级顶成 g60v5（本从站没有这个变体）")
        for name in (
            "dnp3.read_class0",
            "dnp3.read_class1",
            "dnp3.read_class2",
            "dnp3.read_class3",
        )
    },
    **{
        name: (dict(_INDEX_TRIGGERS), "对象指标顶到对象字典之外")
        for name in (
            "dnp3.select_binary_output",
            "dnp3.operate_binary_output",
            "dnp3.direct_operate_binary_output",
            "dnp3.write_analog_output",
        )
    },
}


# -------------------------------------------------------------- 参数与触发


def _exception_trigger(op: Operation, ctx: LiveContext) -> tuple[Operation, dict[str, Any] | None]:
    """把异常变体的参数顶到从站真会拒绝的取值上。

    返回（要构造的操作，改动说明）。说明里的 ``from`` 取自
    :func:`effective_params`（catalog 缺省值 + 场景参数），这样「原始取值」才是
    构造那一帧真正用到的值，而不是场景没写时的一片空白。
    """
    if op.variant is not Variant.EXCEPTION:
        return op, None
    hit = _TRIGGERS.get(op.op)
    if hit is None:
        return op, {
            "params": {},
            "reason": (
                "这个操作的请求侧没有可顶的参数（重启与确认的对象段是空的），"
                "应答形态以从站实际给出的为准"
            ),
        }
    push, gist = hit
    params = effective_params(ctx, op)
    moved = replace(op, params={**op.params, **push})
    return moved, {
        "params": {name: {"from": params.get(name), "to": value} for name, value in push.items()},
        "reason": f"{gist} → 从站按对象字典回 IIN2 bit1（Requested Objects Unknown），"
        "错误应答由设备产生",
    }


def _codec_frame(ctx: LiveContext, op: Operation) -> bytes:
    """本仓 codec 造出的那一帧请求（异常变体顶过的参数已并进字节）。"""
    if ctx.adapter is None:
        raise LiveUnavailableError("DNP3 的 live 路径需要适配器造请求字节")
    return ctx.adapter.build(op, ctx.build).payload


# ---------------------------------------------------------------- 服务端


class Dnp3LiveServer(DeviceServer):
    """命名空间里的自研 DNP3 从站。

    链路地址取场景的 ``unit_id``（适配器把请求的目的地址也算成同一个值，见
    :meth:`icsgen.protocols.dnp3.adapter.Dnp3Adapter._dst`），对象字典用出厂
    值 —— 容量由单块预算定死，不在这里调。
    """

    def __init__(self, config: DeviceConfig) -> None:
        self.config = config
        unit_id = int(config.unit_id or 0)
        self._server = server.Dnp3OutstationServer(
            host=config.listen_ip or "0.0.0.0",
            port=config.port or server.DEFAULT_PORT,
            address=OUTSTATION_ADDRESS if unit_id in (0, 0xFF) else unit_id,
            master_address=MASTER_ADDRESS,
        )

    def start(self) -> None:
        self._server.start()

    def stop(self) -> None:
        self._server.stop()

    def describe(self) -> dict[str, Any]:
        return {
            "backend": "icsgen 自研",
            "port": self._server.port,
            "link_addresses": list(self._server.address_pair),
            "dictionary": server.describe_dictionary(self._server.data),
        }


# ---------------------------------------------------------------- 客户端


class _MasterClient:
    """主站侧：本仓 codec 造整帧，经真 TCP 连接发出，等从站回话。

    一个实例一条连接，整个会话共用 —— 抓下来的 pcap 因此是一条完整的真会话：
    真握手、真 ACK、真临时端口。
    """

    level = "codec"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self._sock: socket.socket | None = None

    def connect(self) -> None:
        target = (self.ctx.topology.dst_ip, self.ctx.spec.dport)
        try:
            sock = socket.create_connection(
                target,
                timeout=RESPONSE_TIMEOUT,
                source_address=(self.ctx.topology.src_ip, 0),
            )
        except OSError as exc:
            raise LiveUnavailableError(
                f"连不上 {target[0]}:{target[1]}：{exc}"
                "（从站没在监听，或拓扑里的地址没配到网卡上）"
            ) from exc
        # 一问一答的小帧不能被 Nagle 攒着：合并会让窗口配对把两次交互读成一次
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._sock = sock

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._sock is None:
            raise LiveUnavailableError("DNP3 会话还没建立，先 open()")
        target, trigger = _exception_trigger(op, ctx)
        frame = _codec_frame(ctx, target)
        metadata: dict[str, Any] = {"live_level": self.level}
        if trigger:
            metadata["exception_trigger"] = trigger
        self._sock.sendall(frame)
        if not op.expect_response:
            return DriveResult(request=frame, metadata=metadata)
        try:
            response = _recv_frame(self._sock)
        except (OSError, ValueError) as exc:
            # TimeoutError 是 OSError 的子类：等满 RESPONSE_TIMEOUT 就是从站对这
            # 一帧不回话（DirectOperateNoResponse 之类），而不是链路慢
            metadata["server_silent"] = True
            return DriveResult(
                request=frame,
                note=(
                    f"从站在 {RESPONSE_TIMEOUT}s 内没给出可解析的应答："
                    f"{type(exc).__name__}: {exc}"
                ),
                metadata=metadata,
            )
        metadata.update(
            {f"response_{name}": value for name, value in _frame_facts(response).items()}
        )
        return DriveResult(request=frame, metadata=metadata)

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


def _recv_frame(sock: socket.socket) -> bytes:
    """从流里收满一整帧（按链路层长度字段 + 试块数切），半包与粘包都吃得下。"""
    buffer = b""
    while True:
        chunk = sock.recv(65535)
        if not chunk:
            raise ValueError("连接被对端关闭，没有等到应答")
        buffer += chunk
        frames, _rest = framing.slice_frames(buffer)
        if frames:
            return frames[0]


# ---------------------------------------------------------------- 解释


#: 归到应用层的字段；其余的算链路层与传输层
_APP_KEYS = ("function_code", "iin1", "iin2", "objects", "request_objects", "app_unparsed")


def _frame_facts(frame: bytes) -> dict[str, Any]:
    """一帧的客观事实：链路头 + 传输/应用控制 + 功能码 + IIN + 对象段。

    不成形的字节不抛：记一条 ``unparsed`` 就返回。畸形帧是数据集的一部分，解
    释器不能因为读到一帧怪东西就把整次生成抹掉。
    """
    try:
        parsed = framing.parse_frame(frame)
    except ValueError:
        return {"unparsed": frame[:32].hex()}
    func = int(parsed["function_code"])
    body = bytes(parsed["user_data"])
    facts: dict[str, Any] = {
        "dst": int(parsed["dst"]),
        "src": int(parsed["src"]),
        "length": int(parsed["length"]),
        "chunks": int(parsed["chunks"]),
        "transport_ctrl": int(parsed["transport_ctrl"]),
        "app_ctrl": int(parsed["app_ctrl"]),
        "app_seq": int(parsed["app_seq"]),
        "unsolicited": bool(parsed["unsolicited"]),
        "function_code": func,
        "function_name": FUNCTION_NAMES.get(func, f"0x{func:02X}"),
    }
    if func & 0x80:
        # 应答体前两字节是 IIN，之后才是对象（请求侧没有 IIN，直接是对象）
        facts["iin1"] = body[0] if body else None
        facts["iin2"] = body[1] if len(body) > 1 else None
        facts["objects"] = server.dump_objects(body[2:]) if len(body) > 2 else []
    else:
        facts["request_objects"] = _request_object_facts(body)
    return facts


def _request_object_facts(body: bytes) -> list[dict[str, Any]]:
    """请求里的对象段（组 / 变体 / 限定符 / 指标范围）；解不出只记原文。"""
    if not body:
        return []
    try:
        items = server.parse_objects(body)
    except ValueError:
        return [{"raw": body[:32].hex()}]
    return [asdict(item) for item in items]


class Dnp3Endpoint:
    """DNP3 的 live 对端。"""

    protocol = "dnp3"
    transports = ("tcp",)

    def __init__(self) -> None:
        self._client: _MasterClient | None = None

    def supports(self, transport: str) -> bool:
        return transport == "tcp"

    def bpf(self, op: Operation | None, topo: Topology, spec: TransportSpec) -> str:
        return default_bpf(op, topo, spec)

    def open(self, ctx: LiveContext) -> None:
        client = _MasterClient(ctx)
        client.connect()
        self._client = client

    def drive(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._client is None:
            raise LiveUnavailableError("DNP3 的 live 会话还没建立，先 open()")
        return self._client.exchange(op, ctx)

    def close(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            client.close()

    def make_server(self, config: DeviceConfig) -> DeviceServer:
        return Dnp3LiveServer(config)

    def explain(self, kind: str, expected: bytes | None, observed: bytes | None) -> dict[str, Any]:
        """把「本仓预期与线上抓到的不一样」落到 DNP3 的层上。

        差异可能出在四处：链路地址、传输块数、功能码/序号、IIN 与对象。前几处
        不一样说明连「这是同一问一答」都谈不上；只有 IIN 与对象不一样，语义仍
        是从站按字典给的 —— 最常见的一种是从站把整个区间的点都报了（合成预期
        只报一点），那不代表这次交互走歪了。
        """
        if expected is None:
            # 本仓造不出这一侧的字节（畸形帧没有应答，见 build_response）：链路
            # 上那份仍是事实，但「没有预期」本身就得留话
            return {f"{kind}_deviation": "本仓没有这一侧的预期字节，只记录链路上实际抓到的"}
        if observed is None:
            return {}
        want, got = _frame_facts(expected), _frame_facts(observed)
        facts: dict[str, Any] = {
            f"{kind}_observed": dict(got),
            f"{kind}_link_matches": _link_equal(want, got),
            f"{kind}_app_matches": all(want.get(name) == got.get(name) for name in _APP_KEYS),
        }
        facts[f"{kind}_deviation"] = _deviation(want, got)
        return facts


def _link_equal(want: Mapping[str, Any], got: Mapping[str, Any]) -> bool:
    return all(want.get(name) == got.get(name) for name in ("dst", "src", "chunks"))


def _deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """一句话讲清预期与线上的区别在哪一层。"""
    if "unparsed" in want or "unparsed" in got:
        return "有一侧不是本仓认得的 DNP3 帧，只能整帧比"
    if want.get("dst") != got.get("dst") or want.get("src") != got.get("src"):
        return (
            f"链路地址不同：预期 dst={want.get('dst')} src={want.get('src')}，"
            f"线上 dst={got.get('dst')} src={got.get('src')}"
        )
    if want.get("chunks") != got.get("chunks"):
        return (
            f"传输块数不同：预期 {want.get('chunks')} 块，线上 {got.get('chunks')} 块"
            "（应答超出单块预算就会分块，而 tshark 对同一 TCP 段内的多块报文"
            "不做应用层续接）"
        )
    if want.get("function_code") != got.get("function_code"):
        return (
            f"功能码不同：预期 {want.get('function_name')}，线上 {got.get('function_name')}"
        )
    if want.get("app_seq") != got.get("app_seq"):
        return (
            f"应用序号不同：预期 {want.get('app_seq')}，线上 {got.get('app_seq')}"
            "（序号取事务号低 4 位，链路上那一份才是事实）"
        )
    if want.get("iin2") is not None or got.get("iin2") is not None:
        return _response_deviation(want, got)
    if want.get("request_objects") != got.get("request_objects"):
        return (
            f"请求对象不同：预期 {want.get('request_objects')}，"
            f"线上 {got.get('request_objects')}"
        )
    return "请求帧一字不差"


def _response_deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """应答侧的偏差：先看 IIN（拒绝与等级指示都写在这），再看对象与取值。"""
    if want.get("iin1") != got.get("iin1") or want.get("iin2") != got.get("iin2"):
        return (
            f"IIN 不同：预期 0x{int(want.get('iin1') or 0):02X}"
            f" 0x{int(want.get('iin2') or 0):02X}，线上 "
            f"0x{int(got.get('iin1') or 0):02X}"
            f" 0x{int(got.get('iin2') or 0):02X}{_iin_reason(got.get('iin2'))}"
        )
    if want.get("objects") != got.get("objects"):
        return _object_deviation(want, got)
    return "应答一字不差"


def _iin_reason(iin2: Any) -> str:
    """把线上那一位翻成人话（位名与 ``dnp3/inspect.py`` 的表一字不差）。"""
    if not iin2:
        return ""
    names = [name for mask, name in IIN2_BITS if int(iin2) & mask]
    return f"（从站拒绝：{'、'.join(names)}）" if names else ""


def _object_deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """对象段的偏差拆成「点数」与「取值」两种，前者是本仓布局的已知简化。"""
    want_objects = list(want.get("objects") or [])
    got_objects = list(got.get("objects") or [])
    want_groups = [item.get("group") for item in want_objects]
    got_groups = [item.get("group") for item in got_objects]
    if want_groups != got_groups:
        return f"对象组不同：预期 {want_groups}，线上 {got_groups}"
    want_counts = [item.get("count") for item in want_objects]
    got_counts = [item.get("count") for item in got_objects]
    if want_counts != got_counts:
        return (
            f"对象一致而点数不同：预期 {want_counts} 点，线上 {got_counts} 点"
            "（合成布局写死 quantity=1，真从站会把请求区间内的点全报出来）"
        )
    if any("raw" in item for item in got_objects):
        return f"对象段解不出一份完整的点表：线上 {got_objects}"
    return (
        f"点数一致而取值不同：预期 {want_objects}，线上 {got_objects}"
        "（命令状态与设定点回显由从站按这一次的实际执行结果给）"
    )


register_endpoint("dnp3", Dnp3Endpoint)
