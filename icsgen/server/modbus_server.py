"""基于 pymodbus 的 Modbus PLC 服务端模拟。

plc 角色被动应答，模拟被读取的现场设备；
client 角色主动发起请求并接收响应，产出成对的请求/响应会话。

pymodbus 3.16 的服务端是 asyncio 原生的：构造服务端需要一个正在运行的事件
循环，``serve_forever`` / ``shutdown`` 都是协程。因此这里在独立线程里跑一个
事件循环，把同步的 start / stop 契约包在它外面。
"""

from __future__ import annotations

import asyncio
import logging
import os
import pty
import select
import threading
import time
import tty
from collections.abc import Callable

from pymodbus.client import ModbusTcpClient
from pymodbus.server import ModbusTcpServer
from pymodbus.simulator import DataType, SimData, SimDevice

from ..protocols.modbus.framing import (
    MAX_RTU_FRAME_LENGTH,
    build_rtu,
    find_rtu_frame,
    parse_rtu,
)
from .base import PlcServer

logger = logging.getLogger(__name__)

#: 模拟寄存器区的初始值
INITIAL_REGISTER_VALUE = 0

#: 保持寄存器数量
HOLDING_REGISTER_COUNT = 1000

#: 线圈与离散输入的数量
BIT_COUNT = 1000

#: 等待服务端开始监听的超时时间（秒）
STARTUP_TIMEOUT = 5.0


def _build_device(unit_id: int) -> SimDevice:
    """构造被模拟的设备。

    线圈、离散输入、保持寄存器、输入寄存器是四块独立区域，各自从地址 0
    开始编号。
    """
    coils = SimData(address=0, count=BIT_COUNT, values=False, datatype=DataType.BITS)
    discrete_inputs = SimData(
        address=0, count=BIT_COUNT, values=False, datatype=DataType.BITS
    )
    holding_registers = SimData(
        address=0,
        count=HOLDING_REGISTER_COUNT,
        values=INITIAL_REGISTER_VALUE,
        datatype=DataType.REGISTERS,
    )
    input_registers = SimData(
        address=0,
        count=HOLDING_REGISTER_COUNT,
        values=INITIAL_REGISTER_VALUE,
        datatype=DataType.REGISTERS,
    )
    return SimDevice(
        id=unit_id,
        simdata=(
            [coils],
            [discrete_inputs],
            [holding_registers],
            [input_registers],
        ),
    )


class ModbusPlcServer:
    """Modbus PLC 服务端。"""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 5020,
        role: str = "plc",
        unit_id: int = 1,
    ) -> None:
        if role not in {"plc", "client"}:
            raise ValueError(f"不支持的角色 {role!r}，可选 plc / client")
        self.host = host
        self.port = port
        self.role = role
        self.unit_id = unit_id
        self._server: ModbusTcpServer | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._ready = threading.Event()
        self._error: BaseException | None = None

    @property
    def address(self) -> str:
        """服务监听地址。"""
        return f"tcp://{self.host}:{self.port}"

    def start(self) -> None:
        """启动服务。"""
        if self.role == "client":
            self._thread = threading.Thread(target=self._run_client, daemon=True)
            self._thread.start()
            return
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        # 监听就绪前不返回：调用方拿到服务后就应当能连上
        if not self._ready.wait(timeout=STARTUP_TIMEOUT):
            raise RuntimeError(f"Modbus 服务端未能在 {self.address} 上开始监听")
        if self._error is not None:
            raise self._error

    def stop(self) -> None:
        """停止服务。"""
        self._stop_event.set()
        if self._loop is not None and self._server is not None:
            future = asyncio.run_coroutine_threadsafe(self._server.shutdown(), self._loop)
            try:
                future.result(timeout=STARTUP_TIMEOUT)
            except Exception:  # noqa: BLE001 —— 关停失败不应掩盖原始异常
                pass
        if self._thread is not None:
            self._thread.join(timeout=STARTUP_TIMEOUT)
            self._thread = None
        self._server = None
        self._loop = None

    def _serve(self) -> None:
        """在独立线程里跑事件循环。"""
        assert self._loop is not None
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_until_complete(self._serve_async())
        except BaseException as exc:  # noqa: BLE001 —— 启动失败要传回调用方
            self._error = exc
            self._ready.set()

    async def _serve_async(self) -> None:
        """监听并应答，直到被关闭。"""
        server = ModbusTcpServer(
            context=_build_device(self.unit_id),
            address=(self.host, self.port),
        )
        self._server = server
        # background=True：只负责开始监听，后续由 serving 事件控制生命周期
        await server.serve_forever(background=True)
        self._ready.set()
        await server.serving

    def _run_client(self) -> None:
        """主动请求模式：发起一组读写操作并接收响应。"""
        client = ModbusTcpClient(self.host, port=self.port, timeout=3)
        try:
            client.connect()
        except OSError:
            return
        try:
            while not self._stop_event.is_set():
                self._exchange(client)
        finally:
            client.close()

    def _exchange(self, client: ModbusTcpClient) -> None:
        """执行一轮读写交互。"""
        try:
            client.read_holding_registers(0, count=8, device_id=self.unit_id)
            client.write_register(0, value=0x1234, device_id=self.unit_id)
            client.read_input_registers(0, count=8, device_id=self.unit_id)
        except OSError:
            time.sleep(0.2)


#: 各读功能码允许的最大数量（Modbus 规范）
_MAX_QUANTITY = {1: 2000, 2: 2000, 3: 125, 4: 125}

#: 读写循环的轮询间隔（秒）—— 停止信号最多延迟这么久
_POLL_INTERVAL = 0.2


def _response_pdu(function: int, request_pdu: bytes) -> bytes:
    """按功能码构造应答 PDU。"""
    if function in (1, 2, 3, 4):
        # 读命令：字节计数 + 数据。请求里的数量决定数据长度。
        # PDU 是「功能码 + 数据」，数量在 PDU 的第 3-4 字节。
        quantity = int.from_bytes(request_pdu[3:5], "big")
        if quantity < 1 or quantity > _MAX_QUANTITY[function]:
            # 越界的数量是非法数据值（异常码 0x03）——
            # 回异常响应，别拿它去构造越界的 bytes 把服务线程炸了。
            return bytes([function | 0x80, 0x03])
        if function in (1, 2):
            byte_count = (quantity + 7) // 8
        else:
            byte_count = quantity * 2
        return bytes([function, byte_count]) + bytes(byte_count)
    if function in (5, 6, 8, 0x2B):
        # 写命令与诊断：原样回显整个 PDU
        return bytes([function]) + request_pdu[1:]
    if function in (15, 16):
        # 写多个寄存器：回显起始地址与寄存器数
        return bytes([function]) + request_pdu[1:5]
    # 未知功能码：非法功能码异常
    return bytes([function | 0x80, 0x01])


class ModbusSerialServer:
    """经伪终端（pty）承载 RTU 帧的 Modbus 服务端。

    pty 造出一对伪终端：服务端读写 master 端，外部程序打开 slave 端的
    设备路径就能像用真实串口一样收发 RTU 帧 —— 这让「真实串口时序」
    这类要求有地方落脚。
    """

    def __init__(self, role: str = "plc", unit_id: int = 1, device: str | None = None) -> None:
        if role != "plc":
            raise ValueError(
                f"串口服务端只实现 plc 角色（被动应答），不支持 {role!r}；"
                "client 角色请用 TCP 服务端"
            )
        self.role = role
        self.unit_id = unit_id
        self._device = device
        self._master_fd: int | None = None
        self._slave_fd: int | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()

    @property
    def device_path(self) -> str:
        """设备路径。指定了外部设备就用它，否则用 pty 的 slave 端。"""
        if self._device is not None:
            return self._device
        if self._slave_fd is None:
            raise RuntimeError("串口服务端尚未启动")
        return os.ttyname(self._slave_fd)

    @property
    def address(self) -> str:
        """服务地址。

        设备路径是启动后才有的，没启动时给个占位 —— 这个属性不能抛异常，
        否则 `isinstance(server, PlcServer)` 会在启动前炸掉。
        """
        if self._device is None and self._slave_fd is None:
            return "serial://未启动"
        return f"serial://{self.device_path}"

    def start(self) -> None:
        """启动服务。"""
        if self._device is None:
            self._master_fd, self._slave_fd = pty.openpty()
            self._make_raw()
        else:
            self._master_fd = os.open(self._device, os.O_RDWR | os.O_NOCTTY)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _make_raw(self) -> None:
        """把伪终端调成原始模式。

        默认的行规程会做三件不该做的事：回显（master 写出去的内容又送回
        master 的读队列，服务端会把自己刚写的应答当成请求）、规范模式
        （按行缓冲）、以及把 0x03 当成中断字符（应答里出现 0x03 时，
        整个输入队列会被冲掉）。原始模式下伪终端才和真实串口一致。
        """
        assert self._slave_fd is not None
        tty.setraw(self._slave_fd)

    def stop(self) -> None:
        """停止服务。"""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=STARTUP_TIMEOUT)
            self._thread = None
        for fd in (self._master_fd, self._slave_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self._master_fd = None
        self._slave_fd = None

    def _serve(self) -> None:
        """读写循环：累积字节、切出完整帧、应答。"""
        assert self._master_fd is not None
        buffer = bytearray()
        while not self._stop_event.is_set():
            try:
                ready, _, _ = select.select([self._master_fd], [], [], _POLL_INTERVAL)
            except (OSError, ValueError):
                return
            if not ready:
                continue
            try:
                chunk = os.read(self._master_fd, 512)
            except OSError:
                return
            if not chunk:
                return
            buffer.extend(chunk)
            while True:
                found = find_rtu_frame(buffer)
                if found is None:
                    break
                start, length = found
                if start:
                    # 前面那截切不出帧 —— 是线路噪声。丢掉它，
                    # 别让这截噪声把后面的帧拖死。
                    logger.debug("丢弃 %d 字节线路噪声以重新对齐", start)
                    del buffer[:start]
                frame = bytes(buffer[:length])
                del buffer[:length]
                try:
                    self._handle(frame)
                except Exception as exc:
                    # 一帧坏输入不该打死整个服务循环
                    logger.warning("处理 RTU 帧失败：%s", exc)
            if len(buffer) > MAX_RTU_FRAME_LENGTH:
                # 一帧最多 256 字节；再长就是垃圾（坏帧后面跟了别的帧）。
                # 只丢前面的、保留尾部 —— 尾部更可能有完整帧。
                logger.warning(
                    "RTU 缓冲超过 %d 字节，丢弃前面的以重新对齐", MAX_RTU_FRAME_LENGTH
                )
                del buffer[: len(buffer) - MAX_RTU_FRAME_LENGTH]

    def _handle(self, frame: bytes) -> None:
        """处理一帧 RTU 请求并写回应答。"""
        try:
            parsed = parse_rtu(frame)
        except ValueError:
            return
        if parsed["unit_id"] != self.unit_id:
            return
        pdu = parsed["pdu"]
        if not pdu:
            return
        response_pdu = _response_pdu(pdu[0], pdu)
        os.write(self._master_fd, build_rtu(self.unit_id, response_pdu))


def create_modbus_server(transport: str, host: str, port: int, role: str) -> PlcServer:
    """按传输类型造出对应的服务端。"""
    if transport not in {"tcp", "serial"}:
        raise ValueError(f"不支持的传输类型 {transport!r}")
    if transport == "serial":
        return ModbusSerialServer(role=role)
    return ModbusPlcServer(host=host, port=port, role=role)


def run_modbus_server(
    transport: str,
    host: str,
    port: int,
    role: str,
    on_ready: Callable[[PlcServer], None] | None = None,
    stop_event: threading.Event | None = None,
) -> None:
    """阻塞运行 Modbus 服务端，直到进程被中断。

    on_ready 在服务起来之后被调用一次 —— 串口服务端的设备路径是启动后
    才有的，用户得从这儿拿到它。
    stop_event 给了之后，服务在它被置位时停下。
    """
    server = create_modbus_server(transport, host, port, role)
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
