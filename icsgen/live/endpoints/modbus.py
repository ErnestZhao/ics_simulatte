"""Modbus TCP 的 live 对端。

服务端是 **pymodbus** 的真协议栈（复用 :class:`icsgen.server.modbus_server.
ModbusPlcServer`，它按 catalog 的口径开了线圈 / 离散输入 / 保持寄存器 / 输入
寄存器四块区）。异常回码、非法功能码回码都由它按规范产生，不是这里编出来的。

客户端侧按计划的三级降级走，**一个会话只用一套**（会话槽位）：

* ``""``（一级）—— pymodbus 客户端 API 能直接表达的操作 × ``normal`` 变体。
  真实协议栈两头都在场，落盘的字节完全是它自己编的。
* ``"codec"``（二级）—— 本仓 codec 造请求、经真套接字发出去。catalog 里有大
  量诊断子功能、文件记录、MEI、保留功能码，pymodbus 的客户端 API 要么没有
  对应方法，要么在本地就把参数拦下（边界变体把 quantity / value 顶到上界
  时它会直接 raise，一个字节都上不了线）。这些操作由本仓按 catalog 布局造
  字节，服务端仍然按协议语义应答。
* 三级 —— 服务端确实不该答的（FC14 读文件记录：实测 pymodbus 收到后保持沉
  默），场景写 ``expect_response: false`` 归入 abnormal 层，抓到的窗口里只有
  请求。

边界之外还有一处诚实的取舍：``exception`` 变体在 catalog 里的请求取值与
``normal`` 相同（变体只改预期响应），真服务端对着它不会回异常。所以这一份
端点把地址参数顶到模拟区之外（:data:`EXCEPTION_TRIGGER_ADDRESS`），让服务端
**真的**回 0x02 —— 异常回码由服务端产生，而不是这里假造。没有地址参数可顶
的操作（FC07 / FC0B / FC0C / FC11 等）顶不了，如实记在 metadata 里。

RTU（串口）不在这里：pty 上没有链路可抓包，见计划第六节的第一条例外。
"""

from __future__ import annotations

import socket
from dataclasses import replace
from typing import Any, Callable, Mapping, Sequence

from ...protocols.modbus.framing import MBAP_HEADER_LEN, parse_mbap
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
    slot_uses_codec,
)
from ..errors import LiveUnavailableError
from ..topology import Topology

#: 一级降级的会话槽位（pymodbus 客户端）
STACK_SLOT = ""
#: 二级降级的会话槽位（本仓 codec + 裸套接字）
CODEC_SLOT = "codec"

#: 本仓的服务端只开 1000 个线圈与寄存器，越到这个地址之外它就按规范回
#: 0x02（非法数据地址）—— 正好是 catalog 异常变体声明的那个码
EXCEPTION_TRIGGER_ADDRESS = 60000

#: 裸套接字等应答的上限（秒）。真栈的应答是亚毫秒级的，等满这个数就是服务端
#: 对这个 PDU 不回话，而不是链路慢
RESPONSE_TIMEOUT = 1.5

#: 异常变体可以拿来顶出区的参数名，按优先级排
_ADDRESS_PARAMS = ("start_addr", "read_addr", "fifo_pointer_address")


class ModbusDeviceServer(DeviceServer):
    """命名空间里的 pymodbus Modbus TCP 服务端。

    pymodbus 是 asyncio 原生的，:class:`ModbusPlcServer` 把它包在一条线程
    里；这一层只负责按 :class:`DeviceConfig` 传参并回报就绪信息。
    """

    def __init__(self, config: DeviceConfig) -> None:
        from ...server.modbus_server import ModbusPlcServer

        self.config = config
        self._server = ModbusPlcServer(
            host=config.listen_ip,
            port=config.port,
            role="plc",
            unit_id=config.unit_id,
        )

    def start(self) -> None:
        self._server.start()

    def stop(self) -> None:
        self._server.stop()

    def describe(self) -> dict[str, Any]:
        return {
            "backend": "pymodbus",
            "address": self._server.address,
            "unit_id": self.config.unit_id,
        }


def _number(params: Mapping[str, Any], name: str, default: int = 0) -> int:
    return int(params.get(name, default))  # type: ignore[arg-type]


def _bits(values: Sequence[Any], count: int) -> list[bool]:
    """按 quantity 对齐出 bool 序列：pymodbus 的写线圈以数组长度定数量。

    catalog 的 quantity 与 values 长度在构造路径上由变体规划对齐，这里必须
    做同样的事，否则发出去的帧与产物里的预期对不上。
    """
    flags = [bool(int(value)) for value in values]
    if len(flags) < count:
        flags.extend([False] * (count - len(flags)))
    return flags[:count]


def _words(values: Sequence[Any], count: int) -> list[int]:
    """同 :func:`_bits`，但保留寄存器值本身。"""
    data = [int(value) & 0xFFFF for value in values]
    if len(data) < count:
        data.extend([0] * (count - len(data)))
    return data[:count]


#: 一级降级表：pymodbus 客户端 API 能直接表达的操作
STACK_CALLS: dict[str, Callable[[Any, Mapping[str, Any], int], Any]] = {
    "modbus.read_coils": lambda c, p, u: c.read_coils(
        _number(p, "start_addr"), count=_number(p, "quantity", 1), device_id=u
    ),
    "modbus.read_discrete_inputs": lambda c, p, u: c.read_discrete_inputs(
        _number(p, "start_addr"), count=_number(p, "quantity", 1), device_id=u
    ),
    "modbus.read_holding_registers": lambda c, p, u: c.read_holding_registers(
        _number(p, "start_addr"), count=_number(p, "quantity", 1), device_id=u
    ),
    "modbus.read_input_registers": lambda c, p, u: c.read_input_registers(
        _number(p, "start_addr"), count=_number(p, "quantity", 1), device_id=u
    ),
    "modbus.write_single_coil": lambda c, p, u: c.write_coil(
        _number(p, "start_addr"), bool(_number(p, "value")), device_id=u
    ),
    "modbus.write_single_register": lambda c, p, u: c.write_register(
        _number(p, "start_addr"), _number(p, "value"), device_id=u
    ),
    "modbus.write_multiple_coils": lambda c, p, u: c.write_coils(
        _number(p, "start_addr"),
        _bits(p.get("values") or [], _number(p, "quantity", 1)),
        device_id=u,
    ),
    "modbus.write_multiple_registers": lambda c, p, u: c.write_registers(
        _number(p, "start_addr"),
        _words(p.get("values") or [], _number(p, "quantity", 1)),
        device_id=u,
    ),
    "modbus.mask_write_register": lambda c, p, u: c.mask_write_register(
        address=_number(p, "start_addr"),
        and_mask=_number(p, "and_mask", 0xFFFF),
        or_mask=_number(p, "or_mask"),
        device_id=u,
    ),
    "modbus.read_exception_status": lambda c, p, u: c.read_exception_status(device_id=u),
    "modbus.read_fifo_queue": lambda c, p, u: c.read_fifo_queue(
        address=_number(p, "fifo_pointer_address"), device_id=u
    ),
    "modbus.report_slave_id": lambda c, p, u: c.report_device_id(device_id=u),
    "modbus.read_device_identification": lambda c, p, u: c.read_device_information(
        read_code=_number(p, "read_device_id_code", 1), object_id=_number(p, "object_id"), device_id=u
    ),
}


class _StackClient:
    """一级：pymodbus 客户端。请求与应答的字节都由它编。"""

    level = "stack"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx

    def connect(self) -> None:
        from pymodbus.client import ModbusTcpClient

        # source_address 不是可选项：绑上场景声明的 src_ip，抓到的会话才是
        # manifest 里那一对地址，而不是内核随便挑的一个出口地址
        client = ModbusTcpClient(
            self.ctx.topology.dst_ip,
            port=self.ctx.spec.dport,
            source_address=(self.ctx.topology.src_ip, 0),
            timeout=3.0,
        )
        if not client.connect():
            raise LiveUnavailableError(
                f"pymodbus 客户端连不上 {self.ctx.topology.dst_ip}:{self.ctx.spec.dport}"
                "（服务端没在监听，或拓扑里的地址没配到网卡上）"
            )
        self._client = client

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        call = STACK_CALLS[op.op]
        response = call(self._client, effective_params(ctx, op), ctx.build.unit_id)
        metadata: dict[str, Any] = {"live_level": self.level}
        code = getattr(response, "exception_code", None)
        # pymodbus 给所有响应都带个 exception_code，正常应答时它是 0 —— 只
        # 有真异常才值得记进 manifest
        if code:
            metadata["exception_code"] = int(code)
        if response is None:
            return DriveResult(
                note="pymodbus 客户端没拿到应答（超时）", metadata=metadata
            )
        metadata["stack_response"] = type(response).__name__
        # request 给 None：外部栈编了什么不必声明，链路上那份才是事实源
        return DriveResult(note="", metadata=metadata)

    def close(self) -> None:
        client = getattr(self, "_client", None)
        if client is not None:
            client.close()
            self._client = None


class _CodecClient:
    """二级：本仓 codec 造请求字节，经真套接字发出，服务端应答。

    一个实例一条连接，整个会话共用 —— 抓下来的 pcap 因此是一条完整的真
    TCP 对话，有真握手、真 ACK、真临时端口。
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
        request, trigger = _request_frame(ctx, op)
        self._sock.sendall(request)
        metadata: dict[str, Any] = {"live_level": self.level}
        if trigger:
            metadata["exception_trigger"] = trigger
        if not op.expect_response:
            return DriveResult(request=request, metadata=metadata)
        response, note = _recv_frame(self._sock)
        if response is None:
            metadata["server_silent"] = True
            return DriveResult(request=request, note=note, metadata=metadata)
        metadata.update(_response_facts(response))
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


def _request_frame(ctx: LiveContext, op: Operation) -> tuple[bytes, dict[str, Any] | None]:
    """这次要发出去的帧，以及为触发异常改了什么参数。

    帧由适配器按 catalog 布局编 —— 与构造路径同一份字节口径；只有
    ``exception`` 变体会把地址参数顶到模拟区之外，让服务端真的回异常码。
    """
    if ctx.adapter is None:
        raise LiveUnavailableError("二级降级需要适配器造请求字节，上下文里没有适配器")
    target, trigger = _exception_trigger(op, ctx)
    frame = ctx.adapter.build(target, ctx.build)
    return frame.payload, trigger


def _exception_trigger(op: Operation, ctx: LiveContext) -> tuple[Operation, dict[str, Any] | None]:
    """把异常变体的地址参数顶出模拟区，让服务端按规范回 0x02。

    返回（要构造的操作，改动说明）。没有地址参数可顶的操作原样返回并说明
    原因 —— 这类操作的「异常」在真实服务端上无从触发，硬编一个回码就又是
    构造了。
    """
    if op.variant is not Variant.EXCEPTION:
        return op, None
    params = effective_params(ctx, op)
    for name in _ADDRESS_PARAMS:
        if name in params:
            moved = replace(op, params={**op.params, name: EXCEPTION_TRIGGER_ADDRESS})
            return moved, {
                "param": name,
                "from": _number(params, name),
                "to": EXCEPTION_TRIGGER_ADDRESS,
                "reason": "把地址顶出模拟区，异常回码由服务端产生",
            }
    return op, {
        "param": None,
        "reason": "这个操作没有地址类参数可顶，真实服务端对它不会回异常",
    }


def _recv_frame(sock: socket.socket) -> tuple[bytes | None, str]:
    """收一帧 MBAP；没等到就说明缘故。"""
    header = _recv_exact(sock, MBAP_HEADER_LEN)
    if header is None or len(header) < MBAP_HEADER_LEN:
        return None, f"服务端在 {RESPONSE_TIMEOUT}s 内没有回应答头"
    try:
        parsed = parse_mbap(header)
    except ValueError as exc:
        return None, f"应答头不成形：{exc}"
    body_len = max(int(parsed["length"]) - 1, 0)
    body = _recv_exact(sock, body_len) if body_len else b""
    if body is None or len(body) < body_len:
        return None, f"应答体不完整（期望 {body_len} 字节）"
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


def _response_facts(frame: bytes) -> dict[str, Any]:
    """应答帧里的客观事实：功能码与异常码（都按抓到的那份读）。"""
    try:
        pdu = parse_mbap(frame)["pdu"]
    except ValueError:
        return {"response_frame": frame.hex()}
    if not pdu:
        return {}
    function = int(pdu[0])
    facts: dict[str, Any] = {"response_function_code": function}
    if function & 0x80 and len(pdu) > 1:
        facts["exception_code"] = int(pdu[1])
    return facts


def _deviation_summary(
    want_pdu: bytes, got_pdu: bytes, pdu_same: bool, header: Mapping[str, Any]
) -> str:
    """一句话讲清预期与线上的区别在哪。"""
    if pdu_same:
        if set(header) == {"transaction_id"}:
            return "只有事务号不同：外部栈自己编号，PDU 一字不差"
        return "PDU 一致，只有 MBAP 头不同" if header else "帧完全一致"
    if want_pdu and got_pdu and int(got_pdu[0]) == (int(want_pdu[0]) | 0x80):
        code = int(got_pdu[1]) if len(got_pdu) > 1 else -1
        return f"服务端回了异常响应（异常码 {code}），与本仓预期的正常应答不同"
    tail = (
        "（只是事务号不同）"
        if set(header) == {"transaction_id"}
        else "，MBAP 头也不同" if header else ""
    )
    return "PDU 与预期不同" + tail


class ModbusTcpEndpoint:
    """Modbus TCP 的 live 对端。"""

    protocol = "modbus"
    transports = ("tcp",)

    def __init__(self) -> None:
        self._client: _StackClient | _CodecClient | None = None

    def supports(self, transport: str) -> bool:
        return transport == "tcp"

    def bpf(self, op: Operation | None, topo: Topology, spec: TransportSpec) -> str:
        return default_bpf(op, topo, spec)

    def session_slot(self, op: Operation, spec: TransportSpec) -> str:
        if op.variant is Variant.NORMAL and op.op in STACK_CALLS:
            return STACK_SLOT
        return CODEC_SLOT

    def explain(
        self, kind: str, expected: bytes | None, observed: bytes | None
    ) -> dict[str, Any]:
        """把 MBAP 帧的差异拆到头上还是拆到 PDU 上。

        外部栈自己管事务号：头不一样而 PDU 一字不差，说明语义仍照着 catalog
        走，只是编号换了个人发。反过来说 PDU 不一样才是真的语义偏差 —— 比如
        边界变体把地址顶到 65535，真设备直接回「非法数据地址」。
        """
        if expected is None or observed is None:
            return {}
        try:
            want, got = parse_mbap(expected), parse_mbap(observed)
        except ValueError:
            return {f"{kind}_deviation": "有一侧不是 MBAP 帧，只能整帧比"}
        header = {
            name: {"expected": want[name], "observed": got[name]}
            for name in ("transaction_id", "protocol_id", "length", "unit_id")
            if want[name] != got[name]
        }
        pdu_same = bytes(want["pdu"]) == bytes(got["pdu"])
        facts: dict[str, Any] = {f"{kind}_pdu_matches": pdu_same}
        if header:
            facts[f"{kind}_header_diff"] = header
        facts[f"{kind}_deviation"] = _deviation_summary(want["pdu"], got["pdu"], pdu_same, header)
        return facts

    def open(self, ctx: LiveContext) -> None:
        client: _StackClient | _CodecClient
        if slot_uses_codec(ctx.slot, CODEC_SLOT):
            client = _CodecClient(ctx)
        else:
            # 槽位名带着 runner 加的轮次号（真栈槽的第二段叫 ``r2``），所以
            # 只认 codec 前缀，其余一律归真栈：比相等会把 r2 误选成 codec
            client = _StackClient(ctx)
        client.connect()
        self._client = client

    def drive(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._client is None:
            raise LiveUnavailableError("Modbus live 会话还没建立，先 open()")
        if isinstance(self._client, _StackClient) and op.op not in STACK_CALLS:
            # 同一份端点被拿去驱动它表达不了的操作：宁可报错，也不悄悄换
            # 一套客户端机制把第二条 TCP 对话混进这个 pcap 里
            raise LiveUnavailableError(
                f"操作 {op.op!r} 不在 pymodbus 客户端的映射表里，"
                f"但它所在的会话用的是 {STACK_SLOT!r} 槽位"
            )
        return self._client.exchange(op, ctx)

    def close(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            client.close()

    def make_server(self, config: DeviceConfig) -> DeviceServer:
        return ModbusDeviceServer(config)


register_endpoint("modbus", ModbusTcpEndpoint)
