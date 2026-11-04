"""PLC 服务端模拟。"""

import os
import select
import time

import pytest
from pymodbus.client import ModbusTcpClient

from icsgen.server.base import PlcServer
from icsgen.server.modbus_server import ModbusPlcServer


def test_plc_server_contract():
    assert hasattr(PlcServer, "start")
    assert hasattr(PlcServer, "stop")
    assert hasattr(PlcServer, "address")


def test_plc_server_answers_read_request():
    """PLC 角色应能响应保持寄存器读取请求。"""
    server = ModbusPlcServer(host="127.0.0.1", port=15020, role="plc")
    server.start()
    try:
        client = ModbusTcpClient("127.0.0.1", port=15020, timeout=3)
        client.connect()
        assert client.connected
        result = client.read_holding_registers(0, count=4, device_id=1)
        assert not result.isError()
        assert len(result.registers) == 4
        client.close()
    finally:
        server.stop()


def test_plc_server_address_is_reported():
    server = ModbusPlcServer(host="127.0.0.1", port=15021, role="plc")
    assert "15021" in server.address


def _read_exactly(fd: int, count: int, timeout: float = 2.0) -> bytes:
    """在 fd 上等到凑够 count 字节再返回。

    用 select 而不是阻塞读：没有应答时要能如期返回空，而不是把测试挂死。
    """
    deadline = time.monotonic() + timeout
    chunks = b""
    while len(chunks) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        ready, _, _ = select.select([fd], [], [], remaining)
        if not ready:
            break
        chunk = os.read(fd, count - len(chunks))
        if not chunk:
            break
        chunks += chunk
    return chunks


def _expect_no_response(fd: int, timeout: float = 1.0) -> None:
    """断言一段时间内没有应答。"""
    ready, _, _ = select.select([fd], [], [], timeout)
    assert not ready, "服务端不该应答这一帧"


def _open_device(device_path: str) -> int:
    """打开伪终端设备路径。

    要按读写打开：应答是服务端写过来的，只读或只写都读不到。
    """
    return os.open(device_path, os.O_RDWR | os.O_NOCTTY)


def _rtu_frame(body: bytes) -> bytes:
    """给 RTU 帧体补上 CRC。"""
    from icsgen.protocols.modbus.crc import crc16

    return body + crc16(body).to_bytes(2, "little")


def test_serial_server_creates_a_pty_device():
    """串口服务端造出一个可打开的伪终端设备路径。"""
    from icsgen.server.modbus_server import ModbusSerialServer

    server = ModbusSerialServer(role="plc")
    try:
        server.start()
        assert server.device_path
        assert os.path.exists(server.device_path)
    finally:
        server.stop()


def test_serial_server_address_names_the_device():
    """服务地址形如 serial://<设备路径>。"""
    from icsgen.server.modbus_server import ModbusSerialServer

    server = ModbusSerialServer(role="plc")
    try:
        server.start()
        assert server.address == f"serial://{server.device_path}"
    finally:
        server.stop()


def test_serial_server_answers_a_read_request():
    """经伪终端注入一帧 RTU 请求，服务端在同一路径上应答。"""
    from icsgen.protocols.modbus.framing import parse_rtu
    from icsgen.server.modbus_server import ModbusSerialServer

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        body = bytes([0x01, 0x03, 0x00, 0x00, 0x00, 0x08])   # 读保持寄存器，数量 8
        request = _rtu_frame(body)
        fd = _open_device(server.device_path)
        try:
            os.write(fd, request)
            response = _read_exactly(fd, 21)                 # 地址1 + 功能码1 + 计数1 + 数据16 + CRC2
        finally:
            os.close(fd)
        assert len(response) == 21, response
        assert response[0] == 0x01      # 从站地址
        assert response[1] == 0x03      # 功能码
        assert response[2] == 0x10      # 字节计数：8 个寄存器 = 16 字节
        # 整帧要过 CRC 校验 —— 逐字节对上了才说明应答是完整的 RTU 帧
        assert parse_rtu(response)["pdu"][0] == 0x03
    finally:
        server.stop()


def test_serial_server_rejects_unknown_function_code():
    """未知功能码回异常响应（功能码 | 0x80 + 0x01）。"""
    from icsgen.protocols.modbus.framing import parse_rtu
    from icsgen.server.modbus_server import ModbusSerialServer

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        body = bytes([0x01, 0x63, 0x00, 0x00, 0x00, 0x01])
        request = _rtu_frame(body)
        fd = _open_device(server.device_path)
        try:
            os.write(fd, request)
            response = _read_exactly(fd, 5)                  # 地址1 + 功能码1 + 异常码1 + CRC2
        finally:
            os.close(fd)
        assert len(response) == 5, response
        assert response[1] == 0x63 | 0x80
        assert response[2] == 0x01
        assert parse_rtu(response)["pdu"][0] == 0x63 | 0x80
    finally:
        server.stop()


def test_serial_server_answers_a_variable_length_write():
    """写多个寄存器（功能码 16）的请求长度由字节计数决定。"""
    from icsgen.protocols.modbus.framing import parse_rtu
    from icsgen.server.modbus_server import ModbusSerialServer

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        # 地址1 + 功能码1 + 起始地址2 + 寄存器数2 + 字节计数1 + 数据2 + CRC2
        body = bytes([0x01, 0x10, 0x00, 0x00, 0x00, 0x01, 0x02, 0x12, 0x34])
        request = _rtu_frame(body)
        fd = _open_device(server.device_path)
        try:
            os.write(fd, request)
            response = _read_exactly(fd, 8)                  # 地址1 + 功能码1 + 起始2 + 数量2 + CRC2
        finally:
            os.close(fd)
        assert len(response) == 8, response
        assert response[1] == 0x10
        # 写命令回显起始地址与寄存器数
        assert response[2:6] == bytes([0x00, 0x00, 0x00, 0x01])
        assert parse_rtu(response)["pdu"][0] == 0x10
    finally:
        server.stop()


def test_serial_server_echoes_a_single_register_write():
    """写单个寄存器（功能码 6）的应答原样回显请求。"""
    from icsgen.protocols.modbus.framing import parse_rtu
    from icsgen.server.modbus_server import ModbusSerialServer

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        # 地址1 + 功能码1 + 寄存器号2 + 寄存器值2 + CRC2
        body = bytes([0x01, 0x06, 0x00, 0x05, 0x12, 0x34])
        request = _rtu_frame(body)
        fd = _open_device(server.device_path)
        try:
            os.write(fd, request)
            response = _read_exactly(fd, 8)                  # 地址1 + 回显的 PDU5 + CRC2
        finally:
            os.close(fd)
        assert len(response) == 8, response
        assert response[1] == 0x06
        # 寄存器号与寄存器值原样回来
        assert response[2:6] == bytes([0x00, 0x05, 0x12, 0x34])
        assert parse_rtu(response)["pdu"][0] == 0x06
    finally:
        server.stop()


def test_serial_server_ignores_a_frame_for_another_unit():
    """地址不匹配的请求不应答。"""
    from icsgen.server.modbus_server import ModbusSerialServer

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        body = bytes([0x02, 0x03, 0x00, 0x00, 0x00, 0x08])   # 从站地址是 2
        fd = _open_device(server.device_path)
        try:
            os.write(fd, _rtu_frame(body))
            _expect_no_response(fd)
        finally:
            os.close(fd)
    finally:
        server.stop()


def test_serial_server_ignores_a_frame_with_a_bad_crc():
    """CRC 不对的帧不应答 —— 坏帧不是请求。"""
    from icsgen.server.modbus_server import ModbusSerialServer

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        body = bytes([0x01, 0x03, 0x00, 0x00, 0x00, 0x08])
        request = body + b"\x00\x00"                          # 故意写错的 CRC
        fd = _open_device(server.device_path)
        try:
            os.write(fd, request)
            _expect_no_response(fd)
        finally:
            os.close(fd)
    finally:
        server.stop()


def test_serial_server_uses_an_external_device():
    """指定了外部设备时用它，不自己造 pty。"""
    import pty
    import tty

    from icsgen.server.modbus_server import ModbusSerialServer

    master_fd, slave_fd = pty.openpty()
    try:
        # 外部设备也要原始模式 —— 否则回显与行缓冲会毁掉帧
        tty.setraw(slave_fd)
        device_path = os.ttyname(slave_fd)
        server = ModbusSerialServer(role="plc", unit_id=1, device=device_path)
        try:
            server.start()
            assert server.device_path == device_path
            assert server.address == f"serial://{device_path}"
            body = bytes([0x01, 0x03, 0x00, 0x00, 0x00, 0x08])
            os.write(master_fd, _rtu_frame(body))
            response = _read_exactly(master_fd, 21)
        finally:
            server.stop()
        assert len(response) == 21, response
        assert response[1] == 0x03
    finally:
        os.close(master_fd)
        os.close(slave_fd)


def test_serial_server_rejects_the_client_role():
    """串口服务端只实现 plc 角色 —— 不能静默按 plc 跑。"""
    from icsgen.server.modbus_server import ModbusSerialServer

    with pytest.raises(ValueError, match="plc"):
        ModbusSerialServer(role="client")


def test_serial_transport_creates_a_serial_server():
    """serve --transport serial 要起串口服务端，不是 TCP 服务端。"""
    from icsgen.server.modbus_server import ModbusSerialServer, create_modbus_server

    server = create_modbus_server("serial", "127.0.0.1", 15022, "plc")
    assert isinstance(server, ModbusSerialServer)


def test_tcp_transport_creates_a_tcp_server():
    """serve --transport tcp 仍然起 TCP 服务端。"""
    from icsgen.server.modbus_server import ModbusPlcServer, create_modbus_server

    server = create_modbus_server("tcp", "127.0.0.1", 15023, "plc")
    assert isinstance(server, ModbusPlcServer)


def test_unsupported_transport_is_rejected():
    """不认识的传输类型要报错，不是默默起一个 TCP 服务端。"""
    from icsgen.server.modbus_server import create_modbus_server

    with pytest.raises(ValueError, match="传输类型"):
        create_modbus_server("carrier-pigeon", "127.0.0.1", 15024, "plc")


def test_serial_server_rejects_an_out_of_range_quantity():
    """数量越界要回异常响应，不能把服务端线程炸了。"""
    from icsgen.server.modbus_server import ModbusSerialServer

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        body = bytes([0x01, 0x03, 0x00, 0x00, 0x00, 0xC8])   # 读 200 个寄存器，超上限 125
        fd = _open_device(server.device_path)
        try:
            os.write(fd, _rtu_frame(body))
            response = _read_exactly(fd, 5)                  # 地址1 + 功能码1 + 异常码1 + CRC2
            assert len(response) == 5, response
            assert response[1] == 0x03 | 0x80                # 异常响应
            assert response[2] == 0x03                       # 非法数据值
            # 服务端还活着：下一帧正常请求照样有应答
            os.write(fd, _rtu_frame(bytes([0x01, 0x03, 0x00, 0x00, 0x00, 0x08])))
            follow = _read_exactly(fd, 21)
        finally:
            os.close(fd)
        assert len(follow) == 21, follow
        assert follow[1] == 0x03
    finally:
        server.stop()


def test_serial_server_answers_a_device_identification_request():
    """FC0x2B 请求要能应答，且不能把后面的帧切错。"""
    from icsgen.server.modbus_server import ModbusSerialServer

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        # 本项目布局：地址1 + 功能码1 + MEI1 + 读码1 + 对象标识1 + CRC2 = 7 字节
        identification = _rtu_frame(bytes([0x01, 0x2B, 0x0E, 0x01, 0x00]))
        following = _rtu_frame(bytes([0x01, 0x03, 0x00, 0x00, 0x00, 0x08]))
        fd = _open_device(server.device_path)
        try:
            os.write(fd, identification + following)          # 两帧连在一起写
            response = _read_exactly(fd, 7 + 21)
        finally:
            os.close(fd)
        assert len(response) == 28, response
        assert response[1] == 0x2B                          # 第一帧：读设备标识的应答
        assert response[7 + 1] == 0x03                      # 第二帧：读保持寄存器的应答
    finally:
        server.stop()


def test_serial_server_answers_a_spec_shaped_device_identification_request():
    """对象标识两字节的 FC0x2B 请求也要能应答 —— 长度表与规范不一致时靠 CRC 兜底。"""
    from icsgen.server.modbus_server import ModbusSerialServer

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        # 地址1 + 功能码1 + MEI1 + 读码1 + 对象标识2 + CRC2 = 8 字节
        body = bytes([0x01, 0x2B, 0x0E, 0x01, 0x00, 0x00])
        fd = _open_device(server.device_path)
        try:
            os.write(fd, _rtu_frame(body))
            response = _read_exactly(fd, 8)
        finally:
            os.close(fd)
        assert len(response) == 8, response
        assert response[1] == 0x2B
    finally:
        server.stop()


def test_serial_server_address_is_readable_before_start():
    """没启动时 address 也不能抛异常 —— isinstance 会去读它。"""
    from icsgen.server.base import PlcServer
    from icsgen.server.modbus_server import ModbusSerialServer

    server = ModbusSerialServer(role="plc")
    assert server.address == "serial://未启动"
    assert isinstance(server, PlcServer)


def test_run_modbus_server_reports_the_address_when_ready():
    """服务起来之后要把地址交出去 —— 串口设备路径只有服务端知道。"""
    import threading

    from icsgen.server.modbus_server import run_modbus_server

    stop = threading.Event()
    seen = []

    def on_ready(server):
        seen.append(server.address)
        stop.set()

    # 兜底：就算 on_ready 没被调用，也要在超时后停下 —— 测试不能挂死
    timer = threading.Timer(5.0, stop.set)
    timer.daemon = True
    timer.start()
    try:
        run_modbus_server("serial", "127.0.0.1", 0, "plc", on_ready=on_ready, stop_event=stop)
    finally:
        timer.cancel()

    assert seen and seen[0].startswith("serial:///"), seen


def test_serial_server_survives_a_frame_that_cannot_be_handled(monkeypatch):
    """一帧处理失败不许打死服务循环 —— 后面还得能应答。"""
    import icsgen.server.modbus_server as module
    from icsgen.server.modbus_server import ModbusSerialServer

    original = module._response_pdu

    def boom(function, request_pdu):
        raise RuntimeError("这一帧处理不了")

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        body = bytes([0x01, 0x03, 0x00, 0x00, 0x00, 0x08])
        fd = _open_device(server.device_path)
        try:
            monkeypatch.setattr(module, "_response_pdu", boom)
            os.write(fd, _rtu_frame(body))
            _expect_no_response(fd)
            # 处理函数恢复正常后，同一个服务端要能接着应答
            monkeypatch.setattr(module, "_response_pdu", original)
            os.write(fd, _rtu_frame(body))
            response = _read_exactly(fd, 21)
        finally:
            os.close(fd)
        assert len(response) == 21, response
        assert response[1] == 0x03
    finally:
        server.stop()


def test_serial_server_resyncs_after_a_run_of_garbage():
    """512 字节噪声之后的那一帧照样要应答 —— 不能永远错位。

    噪声先到（单独一笔）→ 服务端把缓冲裁到一帧长重新对齐；
    帧后到 → 滑动在噪声里找到它的起点。
    """
    from icsgen.protocols.modbus.framing import rtu_frame_length
    from icsgen.server.modbus_server import ModbusSerialServer

    garbage = bytes((i * 31 + 11) % 256 for i in range(512))
    # 前提：这段垃圾在**开头**切不出帧边界（rtu_frame_length 只看偏移 0）
    assert rtu_frame_length(garbage) is None

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        fd = _open_device(server.device_path)
        try:
            os.write(fd, garbage)
            time.sleep(0.3)                                    # 等服务端把缓冲丢掉
            os.write(fd, _rtu_frame(bytes([0x01, 0x03, 0x00, 0x00, 0x00, 0x08])))
            response = _read_exactly(fd, 21)
        finally:
            os.close(fd)
        assert len(response) == 21, response
        assert response[1] == 0x03
    finally:
        server.stop()


def _has_a_self_proving_frame(data: bytes) -> bool:
    """缓冲里任意偏移上有没有 CRC 自证的帧。

    独立于被测代码的粗算 —— 测试的前提不能靠被测函数自己证明。
    """
    from icsgen.protocols.modbus.crc import crc16
    from icsgen.protocols.modbus.framing import MAX_RTU_FRAME_LENGTH

    for start in range(max(0, len(data) - 3)):
        for length in range(4, min(len(data) - start, MAX_RTU_FRAME_LENGTH) + 1):
            if crc16(data[start : start + length - 2]) == int.from_bytes(
                data[start + length - 2 : start + length], "little"
            ):
                return True
    return False


@pytest.mark.parametrize("noise_length", [4, 10, 50, 100, 200, 256])
def test_serial_server_answers_a_frame_after_a_run_of_garbage(noise_length):
    """线路噪声之后的那一帧照样要应答 —— 不能被噪声拖死。"""
    from icsgen.server.modbus_server import ModbusSerialServer

    noise = bytes((i * 31 + 11) % 256 for i in range(noise_length))
    # 前提：这串噪声里没有任何一处是 CRC 自证的帧边界
    assert not _has_a_self_proving_frame(noise)

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        frame = _rtu_frame(bytes([0x01, 0x03, 0x00, 0x00, 0x00, 0x08]))
        fd = _open_device(server.device_path)
        try:
            os.write(fd, noise + frame)          # 噪声与帧连着写
            response = _read_exactly(fd, 21)
        finally:
            os.close(fd)
        assert len(response) == 21, response
        assert response[1] == 0x03
    finally:
        server.stop()


def test_serial_server_keeps_a_frame_that_straddles_the_buffer_limit():
    """缓冲超长时只丢前面的 —— 尾部那半截帧要能续上。

    整段丢掉的话，这半截帧就永远接不上了：后面来的字节会被当成新帧的
    开头，整条流从此错位。
    """
    from icsgen.server.modbus_server import ModbusSerialServer

    noise = bytes((i * 31 + 11) % 256 for i in range(300))
    frame = _rtu_frame(bytes([0x01, 0x03, 0x00, 0x00, 0x00, 0x08]))
    half = len(frame) // 2

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        fd = _open_device(server.device_path)
        try:
            os.write(fd, noise + frame[:half])    # 噪声 + 帧的前半截
            time.sleep(0.6)                        # 等服务端把缓冲截到一帧长
            os.write(fd, frame[half:])             # 帧的后半截
            response = _read_exactly(fd, 21)
        finally:
            os.close(fd)
        assert len(response) == 21, response
        assert response[1] == 0x03
    finally:
        server.stop()


def test_serial_server_answers_the_next_frame_after_a_corrupted_frame():
    """坏帧不算帧 —— 得能跳过去找到后面那帧好的。"""
    from icsgen.server.modbus_server import ModbusSerialServer

    corrupted = bytearray(_rtu_frame(bytes([0x01, 0x03, 0x00, 0x00, 0x00, 0x08])))
    corrupted[-1] ^= 0xFF
    following = _rtu_frame(bytes([0x01, 0x03, 0x00, 0x00, 0x00, 0x08]))

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        fd = _open_device(server.device_path)
        try:
            os.write(fd, bytes(corrupted) + following)
            response = _read_exactly(fd, 21)
        finally:
            os.close(fd)
        assert len(response) == 21, response
        assert response[1] == 0x03
    finally:
        server.stop()


def test_run_modbus_server_stops_the_server_when_on_ready_raises(monkeypatch):
    """on_ready 抛异常也得把服务停掉 —— 否则线程与 fd 泄漏。"""
    import icsgen.server.modbus_server as module

    class FakeServer:
        def __init__(self):
            self.stopped = False

        def start(self):
            pass

        def stop(self):
            self.stopped = True

    fake = FakeServer()
    monkeypatch.setattr(module, "create_modbus_server", lambda *args, **kwargs: fake)

    def boom(server):
        raise RuntimeError("回调炸了")

    with pytest.raises(RuntimeError, match="回调炸了"):
        module.run_modbus_server("serial", "127.0.0.1", 0, "plc", on_ready=boom)
    assert fake.stopped is True


@pytest.mark.parametrize(
    ("function", "quantity", "expect_exception"),
    [
        (0x03, 0, True),        # 数量 0 —— 非法数据值
        (0x03, 1, False),       # 合法下界
        (0x03, 125, False),     # FC03 的上限
        (0x03, 126, True),      # 刚过上限
        (0x01, 1, False),       # 合法下界
        (0x01, 2000, False),    # FC01 的上限
        (0x01, 2001, True),     # 刚过上限
    ],
)
def test_serial_server_clamps_the_read_quantity(function, quantity, expect_exception):
    """数量的上下界都要卡住 —— 越界回异常响应，不是崩线程。"""
    from icsgen.server.modbus_server import ModbusSerialServer

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        body = bytes([0x01, function, 0x00, 0x00]) + quantity.to_bytes(2, "big")
        if expect_exception:
            expected = 5                    # 地址 1 + 功能码 1 + 异常码 1 + CRC 2
        else:
            # 正常应答：地址 1 + 功能码 1 + 字节计数 1 + 数据 + CRC 2
            byte_count = quantity * 2 if function in (0x03, 0x04) else (quantity + 7) // 8
            expected = 1 + 1 + 1 + byte_count + 2
        fd = _open_device(server.device_path)
        try:
            os.write(fd, _rtu_frame(body))
            response = _read_exactly(fd, expected)
        finally:
            os.close(fd)
        assert len(response) == expected, response
        if expect_exception:
            assert response[1] == function | 0x80
            assert response[2] == 0x03
        else:
            assert response[1] == function
    finally:
        server.stop()


def test_serial_server_answers_a_head_frame_with_an_unknown_function_code():
    """开头那帧的功能码不在长度表里时，它照样要应答。

    开头那帧必须先判：滑动会跳过它，把它当线路噪声丢掉 ——
    那一帧就静默无应答了，响应顺序也跟请求顺序颠倒。
    """
    from icsgen.server.modbus_server import ModbusSerialServer

    head = _rtu_frame(bytes([0x01, 0x55, 0x11, 0x22]))   # FC 0x55 不在长度表里
    tail = _rtu_frame(bytes([0x01, 0x03, 0x00, 0x00, 0x00, 0x08]))

    server = ModbusSerialServer(role="plc", unit_id=1)
    try:
        server.start()
        fd = _open_device(server.device_path)
        try:
            os.write(fd, head + tail)
            response = _read_exactly(fd, 5)
        finally:
            os.close(fd)
        assert len(response) == 5, response
        assert response[1] == 0x55 | 0x80    # 非法功能码异常
        assert response[2] == 0x01
    finally:
        server.stop()


def test_run_modbus_server_stops_the_server_when_start_raises(monkeypatch):
    """start() 自己抛异常也得把服务停掉 —— 否则 fd 会漏。"""
    import icsgen.server.modbus_server as module

    class FakeServer:
        def __init__(self):
            self.stopped = False

        def start(self):
            raise RuntimeError("pty 建不起来")

        def stop(self):
            self.stopped = True

    fake = FakeServer()
    monkeypatch.setattr(module, "create_modbus_server", lambda *args, **kwargs: fake)

    with pytest.raises(RuntimeError, match="pty 建不起来"):
        module.run_modbus_server("serial", "127.0.0.1", 0, "plc")
    assert fake.stopped is True


def _noise_prefix_that_fakes_a_head_frame():
    """找 2 字节噪声前缀，让开头那 4 字节「CRC 自证」。

    扫描会一直试长度，直到碰上一个 CRC 对上的 —— 碰上了就以为开头是一帧。
    这里故意凑出这么一次碰撞：那 4 字节正好盖住后面那帧的头 2 字节，
    切错了就把真的请求切成了两半。

    凑法：噪声的 CRC 取成后面那帧头两字节的小端值 —— 噪声 2 字节 + 帧头
    2 字节，于是「噪声 + 帧头」这 4 字节的 CRC 恰好自洽。
    """
    from icsgen.protocols.modbus.crc import crc16
    from icsgen.protocols.modbus.framing import rtu_frame_length_hint

    probe = bytes(32)
    for second in range(256):
        if rtu_frame_length_hint(second, probe) is not None:
            continue  # 偏移 0 会被长度表误认成精确的帧
        prefix = bytes([0x00, second])
        value = crc16(prefix)
        if value >> 8 != 0x03:
            continue  # 高字节得是后面那帧的功能码
        address = value & 0xFF
        if rtu_frame_length_hint(address, probe) is not None:
            continue  # 偏移 1 会被长度表误认成精确的帧
        return prefix, address
    raise AssertionError("找不到能伪造开头帧的噪声前缀")


def test_serial_server_answers_the_frame_when_a_head_candidate_overlaps_it():
    """开头那个蒙出来的候选盖住真帧时，要答真帧 —— 不能把它切碎。

    切错了，服务端把真请求劈成两半丢掉 —— 客户端静默收不到应答，
    看起来就像服务端没听见。
    """
    from icsgen.server.modbus_server import ModbusSerialServer

    prefix, address = _noise_prefix_that_fakes_a_head_frame()
    frame = _rtu_frame(bytes([address, 0x03, 0x00, 0x00, 0x00, 0x08]))

    server = ModbusSerialServer(role="plc", unit_id=address)
    try:
        server.start()
        fd = _open_device(server.device_path)
        try:
            os.write(fd, prefix + frame)
            response = _read_exactly(fd, 21)
        finally:
            os.close(fd)
        assert len(response) == 21, response
        assert response[0] == address   # 从站地址
        assert response[1] == 0x03      # 功能码
    finally:
        server.stop()
