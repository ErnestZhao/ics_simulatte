"""S7comm（ISO-on-TCP）的 live 对端。

服务端是 **python-snap7** 的真协议栈（:class:`icsgen.protocols.s7.server.
S7PlcServer`，纯 Python 的 ISO-on-TCP 实现，注册了 DB1 与 I/Q/M/C/T 六块
区）。应答的 PDU 类型、错误类与错误码都由它按规范产生，不是这里编出来的。

客户端侧按计划的三级降级走，**一个会话只用一套**（会话槽位）：

* ``""``（一级）—— snap7 客户端 API 能直接表达的操作 × ``normal`` 变体。
  两头都是真协议栈，落盘的字节完全是它自己编的（自己的 COTP CR、自己的
  PDU 计数、自己的请求项）。
* ``"codec"``（二级）—— 本仓 codec 造整帧、经真 COTP 会话发出去。catalog
  的 24 个操作里，snap7 客户端 API 覆盖不到的那一多半（下载/上传三件套、
  PI 服务、建立通信、口令、时刻、``get_block_info`` 实测在模拟服务端上报
  0x80 的块信息、以及 ``read_var_multi`` 会被外部栈拆成逐条单读）走这条路；
  现成的 :func:`icsgen.protocols.s7.server.open_iso_session` 建会话，发送后
  单独用 :func:`icsgen.protocols.s7.server.recv_response` 只收不发 —— 帧已经
  由这里送上链路，再走 ``exchange`` 会把同一帧发第二遍。
* 三级 —— 服务端确实不该答的，场景写 ``expect_response: false`` 归入
  abnormal 层。

异常从哪来（与 modbus 那一处不同，得说清）：S7 的 ``address`` 顶不出模拟
区 —— catalog 的上界 2097151 与服务端区域大小 2097159 是**刻意对齐**的
（见 :mod:`icsgen.protocols.s7.server` 里 ``AREA_SIZE`` 的注释），越不出去。
这里改用实测有效的三条：把 ``db`` 换成服务端没注册的号、把 ``szl_id`` /
``szl_index`` 顶到 16 位上界、把 ``block_number`` 换成不存在的块。三条的
实测口径写在各个常量上。顶不动的操作（``plc_stop`` / ``list_blocks`` /
``get_clock`` 这一类没有可越界参数的）**不假造异常**，服务端实际答成什么
样就记什么样。

⚠️ 已知偏差（不改外部栈，登记在案）：下载/上传三件套在真服务端上是**有状
态**的 —— 没有前置的 ``request_download`` / ``start_upload``，它就按规范回
``Ack``(0x02) 错误类 0x81。本仓 catalog 把每个操作当独立的一问一答，于是
这几个操作的 ``normal`` 变体在线上拿到的就是错误应答。字节是真字节，偏差
由 :meth:`S7Endpoint.explain` 与 metadata 如实记下。

另一条同样不改：snap7 服务端给出的 **SZL 读成功应答**在 tshark 的 s7comm
解析器里标为 ``Malformed Packet``（实测：一次 ``read_szl`` 的 38 字节数据块
就触发一条 expert Error）。应答字节由 snap7 自己编（
``snap7/server/__init__.py``），不在本仓手里；抓包侧除这一条外无重传、无
Dup ACK，故保留真字节而不修补。
"""

from __future__ import annotations

import socket
from dataclasses import replace
from functools import lru_cache
from typing import Any, Callable, Mapping

from ...protocols.s7 import iso
from ...protocols.s7 import server as s7_server
from ...protocols.s7.item import byte_length
from ...protocols.s7.s7 import (
    HEADER_LEN_REQUEST,
    ROSCTR_ACK,
    ROSCTR_ACK_DATA,
    ROSCTR_NAMES,
    ROSCTR_USERDATA,
    parse_header,
)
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

#: 一级降级的会话槽位（snap7 客户端）
STACK_SLOT = ""
#: 二级降级的会话槽位（本仓 codec + 真 COTP 会话）
CODEC_SLOT = "codec"

#: 裸 COTP 会话等应答的上限（秒）。真栈的应答是亚毫秒级的，等满这个数就是
#: 服务端对这个 PDU 不回话，而不是链路慢
RESPONSE_TIMEOUT = 1.5

#: 服务端只注册了 DB1（``S7PlcServer.DEFAULT_DB_NUMBERS``），读写换到这个号
#: 上它就报错。实测：写回 ``Ack``(0x02) 错误类 0x84 错误码 0x04；读回
#: ``Ack_Data`` 但数据项返回码 0x0A（访问无效）—— 错误的层次不一样，
#: 但两边都是服务端给的异常，不是这里编的
UNREGISTERED_DB = 4242
#: SZL ID 与索引顶到 16 位上界：USERDATA 应答的数据块首字节变 0x81（Failure）
OUT_OF_RANGE_SZL = 0xFFFF
#: 块号换成不存在的块：下载三件套回 ``Ack``(0x02)，块信息回 Failure 块
UNKNOWN_BLOCK_NUMBER = 4242

#: 异常触发的三条候选，按优先级排。每一项是（说明, 必须具备的参数名,
#: 顶过去的取值）—— 必须具备的参数名不齐就说明这个操作不吃这一路触发
_TRIGGERS: tuple[tuple[str, tuple[str, ...], dict[str, int]], ...] = (
    ("DB 号换成服务端没注册的", ("db",), {"db": UNREGISTERED_DB}),
    (
        "SZL ID 与索引顶到 16 位上界",
        ("szl_id", "szl_index"),
        {"szl_id": OUT_OF_RANGE_SZL, "szl_index": OUT_OF_RANGE_SZL},
    ),
    ("块号换成不存在的块", ("block_number",), {"block_number": UNKNOWN_BLOCK_NUMBER}),
)

#: catalog 里读/写变量这一族：区域码与字节数换得出来才谈得上交给外部栈
_AREA_OPS = ("s7.read_var", "s7.write_var")

#: USERDATA 数据块首字节的失败码（snap7 的 S7Error 0x81 = Failure）
USERDATA_FAILURE = 0x81

#: snap7 客户端连接用的机架与槽号 —— 与互通校验的既有口径一致（rack 0 /
#: slot 1 编出的远程 TSAP 是 0x0101，实测本仓服务端接受它）
DEFAULT_RACK = 0
DEFAULT_SLOT = 1


def _import_snap7() -> Any:
    """惰性导入 snap7；没装就给一句说得清的缺依赖。"""
    try:
        import snap7
    except ImportError as exc:
        raise LiveUnavailableError(
            "S7 的 live 路径需要 python-snap7，请先安装：pip install 'icsgen[live]'"
        ) from exc
    return snap7


def _snap_area(value: Any) -> Any | None:
    """catalog 的线上区域码 → ``snap7.Area``，换不出来返回 None。

    ``snap7.Area`` 的取值**就是线上码**（PE=0x81 / PA=0x82 / MK=0x83 /
    DB=0x84 / CT=0x1C / TM=0x1D，python-snap7 3.6.0 实测），所以不需要
    :mod:`icsgen.protocols.s7.areas` 那张 ``SrvArea`` 换算表 —— 那张表是
    给服务端注册内存区用的，两套码不是一回事。
    """
    try:
        snap7 = _import_snap7()
        return snap7.Area(int(value))  # type: ignore[attr-defined]
    except (LiveUnavailableError, TypeError, ValueError):
        return None


def _snap_block(value: Any) -> Any | None:
    """catalog 的块类型码 → ``snap7.Block``；两套码数值相同（DB 都是 65）。"""
    try:
        snap7 = _import_snap7()
        return snap7.Block(int(value))  # type: ignore[attr-defined]
    except (LiveUnavailableError, TypeError, ValueError):
        return None


def _byte_size(params: Mapping[str, Any]) -> int | None:
    """按 catalog 的传输尺寸与个数算字节数 —— 口径与本仓 codec 同一函数。"""
    try:
        size = byte_length(
            int(params.get("transport_size", 0x02)),  # type: ignore[arg-type]
            int(params.get("count", 4)),  # type: ignore[arg-type]
        )
    except (TypeError, ValueError):
        return None
    return size


def _data_bytes(params: Mapping[str, Any], size: int) -> bytes:
    """写变量的数据：catalog 给的是十进制字节数组，长度对齐到请求的字节数。"""
    raw = params.get("data") or [1, 2, 3, 4]
    data = bytes(int(v) & 0xFF for v in raw)  # type: ignore[arg-type]
    if len(data) < size:
        data += bytes(size - len(data))
    return data[:size]


def _szl_id(params: Mapping[str, Any], default: int = 0x0011) -> int:
    return int(params.get("szl_id", default))  # type: ignore[arg-type]


def _szl_index(params: Mapping[str, Any]) -> int:
    return int(params.get("szl_index", 0))  # type: ignore[arg-type]


def _area_of(params: Mapping[str, Any]) -> Any:
    area = _snap_area(params.get("area", 0x84))
    if area is None:
        raise LiveUnavailableError(
            f"区域码 {params.get('area')!r} 换不出 snap7.Area，外部栈表达不了这次读/写"
        )
    return area


def _size_of(params: Mapping[str, Any]) -> int:
    size = _byte_size(params)
    if size is None:
        raise LiveUnavailableError(
            f"传输尺寸 {params.get('transport_size')!r} / 个数 {params.get('count')!r} "
            "算不出字节长度，外部栈表达不了这次读/写"
        )
    return size


#: 一级降级表：snap7 客户端 API 能直接表达的操作 —— (客户端, catalog 取值)
#: 走一次真请求、真应答。没进这张表的操作一律走二级降级。
#:
#: ⚠️ 有意不进的几条（都实测过）：``read_var_multi`` 在 ``use_optimizer = False``
#: 下被 snap7 拆成逐条单读顺序发出（两项读在线上就是两问两答、parlg 从 26
#: 变 14），一个抓包窗口里装不下两次操作，与 pairing 的切分口径冲突；
#: ``get_block_info`` 在模拟服务端上回 0x80（那块区里根本没有可查的块），
#: ``upload`` / ``full_upload`` 报「Invalid start-upload response parameters」
#: （要先有一条 start_upload），``plc_stop`` / ``set_session_password`` 会改
#: 服务端状态、把同会话后面的操作带偏，``setup_communication`` 是 snap7 在
#: connect 里自己做的。
STACK_CALLS: dict[str, Callable[[Any, Mapping[str, Any]], Any]] = {
    "s7.read_var": lambda c, p: c.read_area(
        _area_of(p), int(p.get("db", 1)), int(p.get("address", 0)), _size_of(p)  # type: ignore[arg-type]
    ),
    "s7.write_var": lambda c, p: c.write_area(
        _area_of(p),
        int(p.get("db", 1)),  # type: ignore[arg-type]
        int(p.get("address", 0)),  # type: ignore[arg-type]
        bytearray(_data_bytes(p, _size_of(p))),
    ),
    "s7.read_szl": lambda c, p: c.read_szl(_szl_id(p), _szl_index(p)),
    "s7.read_var_userdata": lambda c, p: c.read_szl(_szl_id(p), _szl_index(p)),
    "s7.read_multi_szl": lambda c, p: c.read_szl(_szl_id(p), _szl_index(p)),
    # system_state 的缺省 SZL ID 是 0x0424（catalog 里就带在参数上）
    "s7.system_state": lambda c, p: c.read_szl(_szl_id(p, 0x0424), _szl_index(p)),
    "s7.list_blocks": lambda c, p: c.list_blocks(),
    "s7.list_blocks_of_type": lambda c, p: c.list_blocks_of_type(_block_of(p), 32),
    "s7.get_clock": lambda c, p: c.get_plc_datetime(),
}


def _block_of(params: Mapping[str, Any]) -> Any:
    block = _snap_block(params.get("block_type", 0x41))
    if block is None:
        raise LiveUnavailableError(
            f"块类型 {params.get('block_type')!r} 换不出 snap7.Block，外部栈表达不了这次查询"
        )
    return block


def stack_expressible(op: Operation, params: Mapping[str, Any]) -> bool:
    """这次操作能不能交给 snap7 客户端的 API。

    判断必须在**选会话槽位**时就做得出来：一个会话只能有一套客户端机制，
    等驱动到一半才发现表达不了，那条真关联就已经废了。
    """
    if op.op not in STACK_CALLS:
        return False
    if op.op in _AREA_OPS and (_snap_area(params.get("area", 0x84)) is None or _byte_size(params) is None):
        return False
    if op.op == "s7.list_blocks_of_type" and _snap_block(params.get("block_type", 0x41)) is None:
        return False
    return True


class S7DeviceServer(DeviceServer):
    """命名空间里的 snap7 S7 PLC 服务端。

    snap7 的服务端自己带线程与监听，:class:`S7PlcServer` 已经把它包好；这一
    层只负责按 :class:`DeviceConfig` 传参并回报就绪信息。
    """

    def __init__(self, config: DeviceConfig) -> None:
        from ...protocols.s7.server import S7PlcServer

        self.config = config
        self._server = S7PlcServer(host=config.listen_ip, port=config.port)

    def start(self) -> None:
        self._server.start()

    def stop(self) -> None:
        self._server.stop()

    def describe(self) -> dict[str, Any]:
        return {
            "backend": "python-snap7",
            "address": self._server.address,
            "area_size": self._server.area_size,
            "db_numbers": list(self._server.db_numbers),
        }


class _StackClient:
    """一级：snap7 客户端。请求与应答的字节都由它编。"""

    level = "stack"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx

    def connect(self) -> None:
        snap7 = _import_snap7()
        client = snap7.Client(log=False)
        # 读优化器会把多个读并进一条并发请求（``_send_receive_parallel``），
        # 一个抓包窗口里就会出现好几问好几答，切分就不再对应一个操作
        client.use_optimizer = False
        try:
            client.connect(
                self.ctx.topology.dst_ip,
                DEFAULT_RACK,
                DEFAULT_SLOT,
                tcp_port=self.ctx.spec.dport,
            )
        except Exception as exc:  # noqa: BLE001 —— 外部栈的报错要换成 live 的说法
            raise LiveUnavailableError(
                f"snap7 客户端连不上 {self.ctx.topology.dst_ip}:{self.ctx.spec.dport}"
                f"（{type(exc).__name__}: {exc}）"
            ) from exc
        self._client = client

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        metadata: dict[str, Any] = {"live_level": self.level}
        try:
            value = STACK_CALLS[op.op](self._client, effective_params(ctx, op))
        except LiveUnavailableError:
            raise
        except Exception as exc:  # noqa: BLE001 —— 服务端报错也是真交互，别丢弃窗口
            # snap7 对错误应答是 raise 而不是返回：包已经在链路上跑了一个
            # 来回了，窗口照收，缘故记下来
            return DriveResult(
                note=f"snap7 客户端报 {type(exc).__name__}: {exc}",
                metadata={**metadata, "stack_error": f"{type(exc).__name__}: {exc}"},
            )
        metadata["stack_response"] = type(value).__name__
        # request 给 None：外部栈编了什么不必声明，链路上那份才是事实源
        return DriveResult(note="", metadata=metadata)

    def close(self) -> None:
        client = getattr(self, "_client", None)
        if client is None:
            return
        self._client = None
        try:
            client.disconnect()
        except Exception:  # noqa: BLE001 —— 收尾失败不该拖垮整个生成
            pass


class _CodecClient:
    """二级：本仓 codec 造整帧，经真 COTP 会话发出，服务端应答。

    一个实例一条 ISO-on-TCP 关联，整个会话共用 —— 抓下来的 pcap 因此是一条
    完整的真会话：真 TCP 握手、真 COTP CR/CC、真 ACK、真临时端口。
    """

    level = "codec"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self._sock: socket.socket | None = None

    def connect(self) -> None:
        try:
            self._sock = s7_server.open_iso_session(
                self.ctx.topology.dst_ip,
                self.ctx.spec.dport,
                timeout=RESPONSE_TIMEOUT,
                source_address=(self.ctx.topology.src_ip, 0),
            )
        except OSError as exc:
            raise LiveUnavailableError(
                f"连不上 {self.ctx.topology.dst_ip}:{self.ctx.spec.dport}：{exc}"
                "（服务端没在监听，或拓扑里的地址没配到网卡上）"
            ) from exc
        except ValueError as exc:
            raise LiveUnavailableError(f"COTP 握手没做成：{exc}") from exc

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._sock is None:
            raise LiveUnavailableError("ISO-on-TCP 会话还没建立，先 open()")
        request, trigger = _request_frame(ctx, op)
        metadata: dict[str, Any] = {"live_level": self.level}
        if trigger:
            metadata["exception_trigger"] = trigger
        self._sock.sendall(request)
        if not op.expect_response:
            return DriveResult(request=request, metadata=metadata)
        try:
            # 只收不发：上面那一行已经把帧送上链路了，再走 ``exchange`` 会把
            # 同一帧发第二遍（实测：一条会话里每问一次线上就有两问两答）
            body = s7_server.recv_response(self._sock)
        except (OSError, ValueError) as exc:
            # TimeoutError 是 OSError 的子类：等满 RESPONSE_TIMEOUT 就是服务端
            # 对这个 PDU 不回话，而不是链路慢
            metadata["server_silent"] = True
            return DriveResult(
                request=request,
                note=(
                    f"服务端在 {RESPONSE_TIMEOUT}s 内没给出可解析的应答："
                    f"{type(exc).__name__}: {exc}"
                ),
                metadata=metadata,
            )
        metadata.update({f"response_{name}": value for name, value in _body_facts(body).items()})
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
    """这次要发出去的整帧，以及为触发异常改了什么参数。"""
    if ctx.adapter is None:
        raise LiveUnavailableError("二级降级需要适配器造请求字节，上下文里没有适配器")
    target, trigger = _exception_trigger(op, ctx)
    frame = ctx.adapter.build(target, ctx.build)
    return frame.payload, trigger


def _exception_trigger(op: Operation, ctx: LiveContext) -> tuple[Operation, dict[str, Any] | None]:
    """把异常变体的参数顶到服务端真会报错的取值上。

    返回（要构造的操作，改动说明）。没有可顶参数的操作原样返回并说明缘故
    —— 硬编一个错误应答就又是构造了。
    """
    if op.variant is not Variant.EXCEPTION:
        return op, None
    params = effective_params(ctx, op)
    for reason, names, push in _TRIGGERS:
        if not all(name in params for name in names):
            continue
        moved = replace(op, params={**op.params, **push})
        return moved, {
            "params": {name: {"from": params[name], "to": value} for name, value in push.items()},
            "reason": f"{reason}，错误应答由服务端产生",
        }
    return op, {
        "params": {},
        "reason": "这个操作没有可顶出模拟区的参数，应答形态以服务端实际给出的为准",
    }


def _split_s7(frame: bytes) -> bytes | None:
    """TPKT( COTP DT( S7 ) ) → S7 报文；不是这个形状返回 None。

    一个 TCP 段里可能粘着不止一帧（真实栈会把小帧合并发出），这里只取第一
    帧 —— 用来解释偏差的那些字段，与预期对应的是最前面那一帧。
    """
    if len(frame) < iso.TPKT_HEADER_LEN + iso.COTP_DT_HEADER_LEN + HEADER_LEN_REQUEST:
        return None
    if frame[0] != 3:
        return None
    declared = int.from_bytes(frame[2:iso.TPKT_HEADER_LEN], "big")
    if declared < iso.TPKT_HEADER_LEN or declared > len(frame):
        return None
    try:
        eot, body = iso.parse_cotp_dt(frame[iso.TPKT_HEADER_LEN:declared])
    except ValueError:
        return None
    return body if eot else None


def _body_facts(body: bytes) -> dict[str, Any]:
    """S7 报文里的客观事实：PDU 类型、编号、两块长度、错误码。"""
    try:
        head = parse_header(body)
    except ValueError:
        return {"unparsed": body[:32].hex()}
    rosctr = int(head["rosctr"])
    facts: dict[str, Any] = {
        "rosctr": rosctr,
        "rosctr_name": ROSCTR_NAMES.get(rosctr, f"0x{rosctr:02X}"),
        "pdu_reference": int(head["pduref"]),
        "param_length": int(head["parlg"]),
        "data_length": int(head["datlg"]),
    }
    if rosctr in (ROSCTR_ACK, ROSCTR_ACK_DATA):
        # 错误类/错误码只在 Job 的应答头里；USERDATA 的错误在数据块首字节
        facts["error_class"] = int(head["errcls"])
        facts["error_code"] = int(head["errcod"])
    elif rosctr == ROSCTR_USERDATA:
        facts["failure"] = _userdata_failed(body, head)
    return facts


def _userdata_failed(body: bytes, head: Mapping[str, int]) -> bool:
    """USERDATA 的失败判据：数据块首字节 0x81（snap7 的 Failure）。"""
    start = HEADER_LEN_REQUEST + int(head["parlg"])
    return start < len(body) and body[start] == USERDATA_FAILURE


def _deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """一句话讲清预期与线上的区别在哪。"""
    if want["rosctr"] != got["rosctr"]:
        tail = ""
        if "error_class" in got and (got["error_class"] or got["error_code"]):
            tail = f"，错误类 0x{got['error_class']:02X} 错误码 0x{got['error_code']:02X}"
        elif got.get("failure"):
            tail = "，数据块首字节 0x81（Failure）"
        return (
            f"PDU 类型不同：预期 {want['rosctr_name']}，"
            f"服务端给的是 {got['rosctr_name']}{tail}"
        )
    if got.get("failure"):
        return "USERDATA 数据块首字节 0x81（Failure）：服务端按规范拒了这个请求"
    if want["param_length"] != got["param_length"] or want["data_length"] != got["data_length"]:
        return (
            f"参数块/数据块长度不同：预期 parlg={want['param_length']} "
            f"datlg={want['data_length']}，线上 parlg={got['param_length']} "
            f"datlg={got['data_length']}"
        )
    if want["pdu_reference"] != got["pdu_reference"]:
        return "只有 PDU 编号不同：外部栈自己计数，报文字节一字不差"
    return "S7 头一致，参数块或数据块的字节与预期不同"


class S7Endpoint:
    """S7comm 的 live 对端。"""

    protocol = "s7"
    transports = ("tcp",)

    def __init__(self) -> None:
        self._client: _StackClient | _CodecClient | None = None

    def supports(self, transport: str) -> bool:
        return transport == "tcp"

    def bpf(self, op: Operation | None, topo: Topology, spec: TransportSpec) -> str:
        return default_bpf(op, topo, spec)

    def session_slot(self, op: Operation, spec: TransportSpec) -> str:
        if op.variant is not Variant.NORMAL or not stack_expressible(op, _slot_params(op)):
            return CODEC_SLOT
        return STACK_SLOT

    def explain(self, kind: str, expected: bytes | None, observed: bytes | None) -> dict[str, Any]:
        """把 TPKT(COTP DT(S7)) 帧的差异拆到头上还是拆到报文上。

        snap7 客户端自己管 PDU 计数与请求项：报文一致而分帧头不一样，说明语
        义仍照着 catalog 走。反过来报文不一样才是真的语义偏差 —— 最常见的一
        种是服务端回了 ``Ack``(0x02) 而不是预期的 ``Ack_Data``(0x03)，那个
        错误类/错误码是真设备给的，不是这里编的。
        """
        if expected is None or observed is None:
            return {}
        want, got = _frame_facts(expected), _frame_facts(observed)
        if want is None or got is None:
            return {f"{kind}_deviation": "有一侧不是 TPKT(COTP DT(S7)) 帧，只能整帧比"}
        same = _split_s7(expected) == _split_s7(observed)
        facts: dict[str, Any] = {
            f"{kind}_s7_matches": same,
            f"{kind}_observed": dict(got),
        }
        facts[f"{kind}_deviation"] = (
            "S7 报文一字不差，只有 TPKT/COTP 分帧头不同" if same else _deviation(want, got)
        )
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
            raise LiveUnavailableError("S7 live 会话还没建立，先 open()")
        if isinstance(self._client, _StackClient) and op.op not in STACK_CALLS:
            # 同一份端点被拿去驱动它表达不了的操作：宁可报错，也不悄悄换
            # 一套客户端机制把第二条 ISO-on-TCP 关联混进这个 pcap 里
            raise LiveUnavailableError(
                f"操作 {op.op!r} 不在 snap7 客户端的映射表里，"
                f"但它所在的会话用的是 {STACK_SLOT!r} 槽位"
            )
        return self._client.exchange(op, ctx)

    def close(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            client.close()

    def make_server(self, config: DeviceConfig) -> DeviceServer:
        return S7DeviceServer(config)


def _frame_facts(frame: bytes) -> dict[str, Any] | None:
    """整帧视角的事实：与 :func:`_body_facts` 同一套键，只是自己拆帧。"""
    body = _split_s7(frame)
    return None if body is None else _body_facts(body)


def _slot_params(op: Operation) -> Mapping[str, Any]:
    """选槽位时看得见的取值：catalog 缺省 + 场景参数。

    ``session_slot`` 只有操作与传输配置可看，拿不到 ``LiveContext``，故从注册
    表里取适配器来合并缺省值 —— 每条操作都要问一次，所以本模块自己缓存一
    份（注册表的 ``get_adapter`` 每次都新建适配器、重读 catalog）。拿不到适
    配器就退回场景参数：判断只看 area / count / transport_size /
    block_type 四个，场景没给时 catalog 的缺省全部可表达，退这一步不会把
    能表达的说成不能。
    """
    getter = getattr(_slot_adapter(), "effective_params", None)
    if getter is None:
        return dict(op.params)
    try:
        return dict(getter(op))
    except Exception:  # noqa: BLE001 —— 取不到缺省值就退回场景参数
        return dict(op.params)


@lru_cache(maxsize=1)
def _slot_adapter() -> Any:
    from ...protocols.registry import get_adapter

    return get_adapter("s7")


register_endpoint("s7", S7Endpoint)
