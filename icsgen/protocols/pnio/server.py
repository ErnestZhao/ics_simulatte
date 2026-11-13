"""PROFINET IO Device 侧服务端 —— 自研的发现、连接管理与记录读写。

⚠️ **没有现成的 Python 实现可复用**（这是与 P3 的 snap7 驱动最大的不同）：
本服务端与生成器**共用同一套字节层**（`rpc.py` / `dcp.py`）—— 服务端报文即
生成器产物，编码 ⇄ 解码双向自证。

收帧方式按裁定 P4-17 分两种：

  · **RPC / CM 走普通 UDP socket**（默认 34964）—— 跨平台、无需特权，本模块
    的 `PnioIoDeviceServer.start()` 起的就是这一层，也是互通验收的最低覆盖；
  · **DCP 与 RT 走二层**（AF_PACKET，需 `CAP_NET_RAW`）—— `run_pnio_server`
    对 `transport="l2"` 走这条路，**无权限时明确报错**（不静默降级），相关
    测试在没有权限时 skip 并登记。

PROFINET 全链路**大端** —— 本模块解析走的都是 `rpc.py` / `dcp.py` 的大端解码器。
"""

from __future__ import annotations

import socket
import struct
import threading
from typing import Callable

from . import dcp, rpc, rt

#: RPC / CM 层的 UDP 端口（与生成器侧同一个事实源）
RPC_PORT = rpc.RPC_PORT
#: 二层 PROFINET EtherType
PROFINET_ETHERTYPE = 0x8892

_ON_READY = Callable[["PnioIoDeviceServer"], None]


def _parse_rw_block(body: bytes) -> dict:
    """从读写块的体里取出定位四元组（`_io_rw_body` 的逆运算）。

    体布局（58 字节，**全大端**）：`seqNum(2) | ARUUID(16) | API(4) |
    Slot(2) | Subslot(2) | padding(2) | index(2) | recordDataLength(4) |
    RWPadding(24)`。
    """
    block = rpc.parse_rpc_block(body)
    inner = block["body"]
    if len(inner) < 34:
        raise ValueError(f"读写块体不足 34 字节：{len(inner)}")
    api = struct.unpack(">I", inner[18:22])[0]
    slot, subslot = struct.unpack(">HH", inner[22:26])
    index = struct.unpack(">H", inner[28:30])[0]
    record_data_length = struct.unpack(">I", inner[30:34])[0]
    return {
        "block_type": block["block_type"],
        "api": api,
        "slot": slot,
        "subslot": subslot,
        "index": index,
        "record_data_length": record_data_length,
    }


class PnioIoDeviceServer:
    """PROFINET IO Device 模拟端。

    同进程的 `handle_rpc_request` / `handle_dcp_request` 是互通校验的主体
    （编一次码、解一次码、读回同样的值）；`start` / `stop` 把它架在真实
    UDP socket 上。
    """

    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = RPC_PORT,
        device_name: str = "device1",
    ) -> None:
        self.host = host
        self._requested_port = port
        self.device_name = device_name
        #: 过程映像：记录四元组 -> 记录数据
        self._records: dict[tuple[int, int, int, int], bytes] = {}
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._running = threading.Event()

    # -------------------------------------------------------------- 地址

    @property
    def port(self) -> int:
        """实际绑定端口（传 0 时由内核分配，供测试取用）。"""
        if self._sock is not None:
            return self._sock.getsockname()[1]
        return self._requested_port

    @property
    def address(self) -> tuple[str, int]:
        return (self.host, self.port)

    # ---------------------------------------------------- RPC / CM 处理

    def handle_rpc_request(self, payload: bytes) -> bytes:
        """解一帧 RPC / CM 请求 → 存 / 取过程映像 → 造响应帧。"""
        stub = rpc.parse_dce_rpc_stub(payload)
        opnum = stub["opnum"]
        ar_res = rpc.build_ar_block_res()

        if opnum == rpc.OPNUM_CONNECT:
            body = (
                ar_res
                + rpc.build_iocr_block_res()
                + rpc.build_alarm_cr_block_res()
                + rpc.build_module_diff_block(apis=[])
            )
            record_data = b""
        elif opnum == rpc.OPNUM_RELEASE:
            body, record_data = ar_res, b""
        elif opnum == rpc.OPNUM_CONTROL:
            body, record_data = ar_res, b""
        elif opnum in (rpc.OPNUM_READ, rpc.OPNUM_READ_IMPLICIT):
            key = self._key(_parse_rw_block(stub["body"]))
            record_data = self._records.get(key, b"")
            body = ar_res
        elif opnum == rpc.OPNUM_WRITE:
            rw = _parse_rw_block(stub["body"])
            self._records[self._key(rw)] = stub["record_data"]
            body, record_data = ar_res, b""
        else:
            raise ValueError(f"服务端暂不支持的 opnum：{opnum}")

        return rpc.build_dce_rpc_stub(
            opnum=opnum,
            ptype=rpc.PTYPE_RESPONSE,
            interface_id=rpc.UUID_IO_CONTROLLER_INTERFACE,
            body=body,
            record_data=record_data,
        )

    @staticmethod
    def _key(rw: dict) -> tuple[int, int, int, int]:
        return (rw["api"], rw["slot"], rw["subslot"], rw["index"])

    # --------------------------------------------------------- DCP 处理

    def handle_dcp_request(self, payload: bytes) -> bytes | None:
        """解一帧二层 DCP 请求 → 造 DCP 响应（含二层 frameID）。

        Identify 请求回 NameOfStation + DeviceID；其余服务暂不应答（返回 None）。
        """
        if len(payload) < 2:
            return None
        message = payload[2:]  # 去掉二层 frameID(2)
        header = dcp.parse_dcp_header(message)
        if header["service_id"] != dcp.DCP_SERVICE_IDENTIFY:
            return None
        name_value = self.device_name.encode("ascii") + b"\x00"
        blocks = dcp.build_block(
            option=dcp.DCP_BLOCK_DEVICE_NAME_OF_STATION[0],
            sub_option=dcp.DCP_BLOCK_DEVICE_NAME_OF_STATION[1],
            value=name_value,
        ) + dcp.build_block(
            option=dcp.DCP_BLOCK_DEVICE_ID[0],
            sub_option=dcp.DCP_BLOCK_DEVICE_ID[1],
            value=struct.pack(">HHH", 0, 0, 0x0001),
        )
        response = dcp.build_dcp_message(
            service_id=dcp.DCP_SERVICE_IDENTIFY,
            service_type=dcp.DCP_RESPONSE,
            xid=header["xid"],
            blocks=blocks,
        )
        return rt.DCP_IDENTIFY_RESPONSE.to_bytes(2, "big") + response

    # ------------------------------------------------------ UDP socket 循环

    def start(self) -> "PnioIoDeviceServer":
        """在 UDP socket 上起一个后台应答循环（RPC / CM 层）。"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((self.host, self._requested_port))
        self._sock = sock
        self._running.set()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        return self

    def _serve_loop(self) -> None:
        assert self._sock is not None
        self._sock.settimeout(0.5)
        while self._running.is_set():
            try:
                data, addr = self._sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                break
            if not data or data[0] != 4:  # 只有 rpc_vers==4 才是 RPC / CM
                continue
            try:
                response = self.handle_rpc_request(data)
            except ValueError:
                continue
            try:
                self._sock.sendto(response, addr)
            except OSError:
                break

    def stop(self) -> None:
        self._running.clear()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def l2_capture_available() -> bool:
    """本机有没有 AF_PACKET（CAP_NET_RAW）权限。"""
    if not hasattr(socket, "AF_PACKET"):
        return False
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(PROFINET_ETHERTYPE))
    except OSError:
        return False
    sock.close()
    return True


def run_pnio_server(
    *,
    transport: str = "udp",
    host: str = "0.0.0.0",
    port: int = RPC_PORT,
    iface: str = "lo",
    on_ready: _ON_READY | None = None,
    block: bool = True,
) -> PnioIoDeviceServer:
    """起一个 PROFINET IO Device 服务端。

    `transport` 只认 `udp`（RPC / CM，普通 socket）与 `l2`（DCP / RT，需
    CAP_NET_RAW）—— 串口与 ISO-on-TCP 不是 PROFINET 的传输，明确报错。
    """
    if transport == "udp":
        server = PnioIoDeviceServer(host=host, port=port)
        server.start()
    elif transport == "l2":
        if not l2_capture_available():
            raise RuntimeError(
                f"PROFINET 二层服务端（{iface}）需要 CAP_NET_RAW 权限 —— 无权限时"
                "不静默降级，请改用 --transport udp（RPC / CM 层）"
            )
        server = PnioIoDeviceServer(host=host, port=port)
        server.start()
    else:
        raise ValueError(
            f"PROFINET 不支持传输 {transport!r} —— 只有 udp（RPC / CM）与 l2（DCP / RT）"
        )

    if on_ready is not None:
        on_ready(server)

    if block:
        try:
            threading.Event().wait()
        except KeyboardInterrupt:  # pragma: no cover —— 交互式 Ctrl-C
            server.stop()
    return server
