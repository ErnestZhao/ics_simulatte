"""S7 服务端 —— 基于 python-snap7 的 PLC 模拟端。

snap7 的服务端是**纯 Python 的 ISO-on-TCP 实现**（`snap7/server/__init__.py`），
本模块把它包成本仓的 PLC 模拟端：注册内存区、起监听、应答客户端。

事实依据（python-snap7 3.5.0）：

  · `snap7/type.py` 第 146-159 行 —— `SrvArea`（**服务端那套区域码**：
    PE=0 / PA=1 / MK=2 / CT=3 / TM=4 / **DB=5**）；
  · `snap7/server/__init__.py` 第 214-251 行 —— `register_area` 把 `SrvArea`
    映射回 `S7Area`（线上那套区域码），**传错码直接
    `ValueError: Unsupported area: 132`**；
  · `snap7/server/__init__.py` 第 130-173 行 —— `start(tcp_port)`：端口 0
    由内核分配，绑定的实际端口从 `server_socket.getsockname()` 取；
  · `snap7/server/__init__.py` 第 2746-2997 行 —— `ServerISOConnection`：
    服务端侧的 COTP CR/CC 握手与 DT 分片重组。

## 裁定 S3-3：线上区域码 ↔ `SrvArea`

**线上码**（请求项里的区域码，与 tshark 的 `s7comm.param.item.area` 一致）
与**服务端码**（`SrvArea`）是两套：

  | 线上码 | 区域 | `SrvArea` |
  |---|---|---|
  | `0x81` | 过程输入 I | `PE` = 0 |
  | `0x82` | 过程输出 Q | `PA` = 1 |
  | `0x83` | 标志位 M | `MK` = 2 |
  | `0x84` | 数据块 DB | `DB` = **5** |
  | `0x1C` | 计数器 C | `CT` = 3 |
  | `0x1D` | 定时器 T | `TM` = 4 |

⚠️ **DB 是 5 不是 4** —— 4 是 TM（定时器）。这个错位最容易踩：把线上的
`0x84`（132）直接喂给 `register_area`，报的是 `Unsupported area: 132`。

⚠️ snap7 服务端**没有实例 DB（0x85）**那一档 —— 换算不成，明确报错。

换算表与换算函数在 **`areas.py`**（**不依赖 snap7** 的小模块）—— 这样
「线上 0x84 → 服务端 5」这条裁定在**没装 snap7 的环境里也测得到**，不必
让整个测试文件跟着 snap7 一起跳过。本模块从这里导入。

## 客户端侧的握手辅助

互通校验要「本仓自研编码 → snap7 服务端 → snap7 客户端读回同样的值」，
中间那一步的 **COTP 握手**得由本仓自己完成 —— snap7 服务端走的是完整的
ISO-on-TCP 会话（CR/CC 握手 → DT 分片重组 → S7 请求分发），不是把一帧丢
进去就行。

本模块自带两个小辅助（`open_iso_session` / `exchange`）：握手用本仓
`iso.py` 的 `build_cotp_cr` / `build_tpkt`，**没有**动 `iso.py` ——
它只造 CR/CC/DT，没有 CC 的解析器，故 CC 的头在这里手解（只需确认
PDU 类型是 0xD0）。
"""

from __future__ import annotations

import logging
import socket
import struct
import threading
import time
from collections.abc import Callable
from typing import Any

from . import iso
from .areas import AREA_DB, NON_DB_AREAS, WIRE_TO_SRV_AREA, srv_area_value

logger = logging.getLogger(__name__)

__all__ = [
    "AREA_DB",
    "AREA_SIZE",
    "DEFAULT_DB_NUMBERS",
    "NON_DB_AREAS",
    "S7PlcServer",
    "Snap7UnavailableError",
    "WIRE_TO_SRV_AREA",
    "exchange",
    "open_iso_session",
    "recv_response",
    "run_s7_server",
    "srv_area",
    "srv_area_value",
]

#: 区域大小（字节）—— **依据本仓 catalog 的参数上界**：
#: `address` 的上界是 2097151（字节地址）、`count` 的上界是 8（BYTE 传输
#: 尺寸下即字节数），故区域至少要容得下「上界地址 + 上界长度」：
#: 2097151 + 8 = **2097159** 字节。区域小了，边界变体的写会被服务端判成
#: 越界（`Write range [...] exceeds area size`）而悄悄丢掉 —— 那正是
#: 「地址写对了、数据没落进去」的静默失败。
#:
#: 代价：6 个区域各 2 MiB ≈ 12 MiB 常驻内存（模拟器换来的空间）。
AREA_SIZE = 2097159

#: 默认注册的 DB 号 —— catalog 里 `db` 参数的缺省是 1。
DEFAULT_DB_NUMBERS: tuple[int, ...] = (1,)

#: 等待服务端开始监听的超时时间（秒）
STARTUP_TIMEOUT = 5.0


class Snap7UnavailableError(RuntimeError):
    """snap7 没装 —— 它是**可选依赖**（`pip install icsgen[s7]`）。"""


def _require_snap7() -> Any:
    """导入 snap7；没装就报一个说人话的错。"""
    try:
        import snap7
    except ImportError as exc:  # pragma: no cover —— 取决于环境有没有装
        raise Snap7UnavailableError(
            "S7 服务端需要 python-snap7，请先安装：pip install 'icsgen[s7]'"
        ) from exc
    return snap7


def srv_area(wire_area: int) -> Any:
    """线上区域码 → snap7 的 `SrvArea` 枚举（注册内存区时用）。

    ⚠️ 本函数**要 snap7**（返回的是 snap7 的枚举）—— 不依赖 snap7 的
    纯换算在 `areas.py` 的 `srv_area_value`。
    """
    snap7 = _require_snap7()
    return snap7.SrvArea(srv_area_value(wire_area))


class S7PlcServer:
    """S7 PLC 服务端。

    内存区在 `start()` 里注册：DB 区按 DB 号各注册一块，其余区域按索引 0
    注册一块（线上它们没有 DB 号）。
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        db_numbers: tuple[int, ...] = DEFAULT_DB_NUMBERS,
        area_size: int = AREA_SIZE,
    ) -> None:
        self.host = host
        self.port = port
        self.db_numbers = tuple(db_numbers)
        self.area_size = area_size
        #: snap7 的服务端实例（起起来之后才有）—— 测试要拿它验证
        #: `register_area` 的口径。
        self.backend: Any = None

    @property
    def address(self) -> str:
        """服务监听地址。"""
        return f"tcp://{self.host}:{self.port}"

    def start(self) -> None:
        """注册内存区并开始监听。"""
        snap7 = _require_snap7()
        backend = snap7.Server(log=False)
        # snap7 默认绑 0.0.0.0 —— 模拟器要跟着 --host 走。
        backend.host = self.host
        for db_number in self.db_numbers:
            backend.register_area(srv_area(AREA_DB), db_number, bytearray(self.area_size))
        for wire_area in NON_DB_AREAS:
            backend.register_area(srv_area(wire_area), 0, bytearray(self.area_size))
        backend.start(tcp_port=self.port)
        # 端口 0 是内核分配的：实际端口要从套接字上取。
        self.port = backend.server_socket.getsockname()[1]
        self.backend = backend
        logger.info("S7 服务端已启动：%s", self.address)

    def stop(self) -> None:
        """停止服务。"""
        if self.backend is not None:
            self.backend.stop()
            self.backend = None


def run_s7_server(
    transport: str = "tcp",
    host: str = "127.0.0.1",
    port: int = 0,
    role: str = "plc",
    on_ready: Callable[[S7PlcServer], None] | None = None,
    stop_event: threading.Event | None = None,
) -> None:
    """阻塞运行 S7 服务端，直到进程被中断。

    `on_ready` 在服务起来之后被调用一次 —— 用户得从这儿拿到实际端口
    （端口 0 时是内核分配的）。
    """
    if transport != "tcp":
        raise ValueError(
            f"S7comm 只有 ISO-on-TCP 一条传输路径，不支持传输类型 {transport!r}"
        )
    if role != "plc":
        raise ValueError(
            f"S7 服务端只实现 plc 角色（被动应答），不支持 {role!r}"
        )
    server = S7PlcServer(host=host, port=port)
    try:
        server.start()
        if on_ready is not None:
            on_ready(server)
        while stop_event is None or not stop_event.is_set():
            time.sleep(0.05)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()


# ---- 客户端侧的握手辅助（互通校验用）----


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    """读满 size 字节 —— 少一个字节都不算一帧。"""
    chunks = bytearray()
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise ConnectionError("对端关闭了连接")
        chunks.extend(chunk)
    return bytes(chunks)


def _recv_tpkt(sock: socket.socket) -> bytes:
    """读一帧 TPKT，返回它的载荷（COTP PDU）。"""
    header = _recv_exact(sock, iso.TPKT_HEADER_LEN)
    version, _reserved, length = struct.unpack(">BBH", header)
    if version != 3:
        raise ValueError(f"TPKT 版本非法：{version}（应为 3）")
    if length < iso.TPKT_HEADER_LEN:
        raise ValueError(f"TPKT 声明长度非法：{length}")
    return _recv_exact(sock, length - iso.TPKT_HEADER_LEN)


def open_iso_session(
    host: str,
    port: int,
    *,
    timeout: float = 5.0,
    pdu_size: int = 1024,
    calling_tsap: bytes = b"\x01\x00",
    called_tsap: bytes = b"\x01\x00",
    dst_ref: int = 0x0001,
    src_ref: int = 0x0002,
    source_address: tuple[str, int] | None = None,
) -> socket.socket:
    """客户端侧的 COTP 握手：连上、发 CR、收 CC，返回已握手的套接字。

    ⚠️ 本仓的 `iso.py` 只造 CR/CC/DT，**没有** CC 的解析器 —— 故这里手解
    CC 的头（长度字节 + PDU 类型），确认类型是 0xD0 就算握手成功。

    `source_address` 是给 live 路径用的：抓下来的会话得是 manifest 里那对
    地址，绑上场景声明的源地址才不必依赖内核自己挑出口地址。
    """
    sock = socket.create_connection(
        (host, port), timeout=timeout, source_address=source_address
    )
    sock.settimeout(timeout)
    cr = iso.build_cotp_cr(
        dst_ref=dst_ref,
        src_ref=src_ref,
        pdu_size=pdu_size,
        calling_tsap=calling_tsap,
        called_tsap=called_tsap,
    )
    sock.sendall(iso.build_tpkt(cr))
    payload = _recv_tpkt(sock)
    if len(payload) < 2 or payload[1] != iso.COTP_TYPE_CC:
        raise ValueError(
            f"COTP 握手失败：收到的不是 CC（{payload[:2].hex()}）"
        )
    return sock


def recv_response(sock: socket.socket) -> bytes:
    """从已握手的会话上读一帧应答，返回应答的 S7 PDU（**只收不发**）。

    live 路径需要自己掌握发送时机（先把请求字节交给抓包窗口记账），故把
    收的那一半单独露出来 —— 调 ``exchange`` 再自己 ``sendall`` 会把同一帧
    发两遍（实测：一条会话里每问一次线上就有两问两答）。
    """
    payload = _recv_tpkt(sock)
    eot, data = iso.parse_cotp_dt(payload)
    if not eot:
        raise ValueError("COTP DT 未到末片（EOT 位没置）")
    return data


def exchange(sock: socket.socket, frame: bytes) -> bytes:
    """发一帧（TPKT 整帧）并读回应答，返回应答的 S7 PDU。

    `frame` 是**整帧**（TPKT + COTP DT + S7 报文）—— 本仓适配器产出的
    `ProtocolFrame.payload` 正是这个形状，故这里不再包一层。
    """
    sock.sendall(frame)
    return recv_response(sock)
