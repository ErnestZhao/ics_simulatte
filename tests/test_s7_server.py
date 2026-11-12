"""S7 服务端：snap7 驱动的 PLC 模拟端与互通校验。

本文件的核心是**互通校验**：本仓自研编码（`iso.py` 的 TPKT/COTP + `s7.py`
的报文层 + 适配器）写进 snap7 服务端的内存区，snap7 **客户端**再读回来 ——
两边的字节必须一致。

⚠️ snap7 是**可选依赖**（`pip install icsgen[s7]`）。故本文件**不做模块级的
整体跳过** —— 只有**真正用 snap7 的用例**才 skip：

  · 「线上区域码 ↔ `SrvArea`」的换算表与「不支持的区域要报错」这两条是
    **纯数据断言** —— 它们落在**不依赖 snap7** 的 `icsgen/protocols/s7/areas.py`
    里，故**没有装 snap7 也照常执行**（那两条裁定不该因为「没装可选依赖」
    而测不了）；
  · 用 snap7 起服务端 / 用 snap7 客户端读回的用例才 skip。

两个已实测的坑（写在这里免得下次再踩）：

  · `register_area` 收的是 `SrvArea`（DB = **5**），**不是**线上的 `0x84` ——
    传错直接 `ValueError: Unsupported area: 132`；
  · `Client.connect(address, rack, slot, tcp_port)` 的**第 4 个参数**才是端口 ——
    写成 `connect(ip, 0, 1102)` 会连到默认端口 102，得到 `ConnectionRefused`
    （看着像「服务端没起来」，其实是参数错位）。
"""

from __future__ import annotations

import socket

import pytest

from icsgen.cli import app
from icsgen.protocols.base import BuildContext
from icsgen.protocols.registry import get_adapter
from icsgen.protocols.s7 import areas as s7_areas  # noqa: F401 —— 无条件导入
from icsgen.protocols.s7 import server as s7_server
from icsgen.spec.model import Operation
from typer.testing import CliRunner

try:
    from snap7.client import Client

    HAVE_SNAP7 = True
except ImportError:  # pragma: no cover —— 取决于环境有没有装
    Client = None  # type: ignore[assignment]
    HAVE_SNAP7 = False

#: 只在装了 snap7 时才跑的用例 —— **逐个**标，不是整个文件跳过。
requires_snap7 = pytest.mark.skipif(
    not HAVE_SNAP7,
    reason="snap7 是可选依赖（pip install 'icsgen[s7]'）",
)

#: 线上 DB 区域码
AREA_DB = 0x84

#: catalog 里 `address` 参数的上界（字节地址）
CATALOG_ADDRESS_MAX = 2097151

#: catalog 里 `count` 参数的上界（元素个数，BYTE 传输尺寸下即字节数）
CATALOG_COUNT_MAX = 8


@pytest.fixture()
def plc():
    """起一个 S7 服务端（内核分配的临时端口），测完就停。

    没装 snap7 时在这里跳过 —— **不是**整个文件跳过（那两条纯数据的
    换算断言要照常执行）。
    """
    if not HAVE_SNAP7:  # pragma: no cover —— 取决于环境有没有装
        pytest.skip("snap7 是可选依赖（pip install 'icsgen[s7]'）")
    server = s7_server.S7PlcServer(host="127.0.0.1", port=0)
    server.start()
    try:
        yield server
    finally:
        server.stop()


def _write_frame(**params):
    """用本仓适配器造一帧写请求 —— 整帧（TPKT + COTP DT + S7）都是自研编码。"""
    adapter = get_adapter("s7")
    operation = Operation(op="s7.write_var", params=params)
    return adapter.build(operation, BuildContext()).payload


def _read_with_snap7(host, port, db_number, start, size):
    """用 snap7 客户端读一块数据。"""
    client = Client()
    # ⚠️ 第 4 个参数才是端口 —— 写成 connect(host, 0, port) 会连到 102。
    client.connect(host, 0, 0, port)
    try:
        return bytes(client.db_read(db_number, start, size))
    finally:
        client.disconnect()


# ---- 线上区域码 ↔ snap7 服务端区域码 ----


def test_wire_area_code_maps_to_srv_area():
    """线上码 → SrvArea 的换算（裁定 S3-3）。

    snap7 服务端的 `SrvArea` 是**另一套码**：DB 是 **5**、TM 是 4 ——
    与线上的 0x84 / 0x1D 都不是一回事。

    这条断言落在**不依赖 snap7** 的 `areas.py` 上，故没装 snap7 也照跑。
    """
    assert s7_areas.srv_area_value(AREA_DB) == 5  # DB
    assert s7_areas.srv_area_value(0x81) == 0  # PE 过程输入 I
    assert s7_areas.srv_area_value(0x82) == 1  # PA 过程输出 Q
    assert s7_areas.srv_area_value(0x83) == 2  # MK 标志位 M
    assert s7_areas.srv_area_value(0x1C) == 3  # CT 计数器 C
    assert s7_areas.srv_area_value(0x1D) == 4  # TM 定时器 T


def test_unsupported_wire_area_is_rejected():
    """snap7 服务端没有实例 DB（0x85）那一档 —— 换算不成要明确报错。"""
    with pytest.raises(ValueError) as excinfo:
        s7_areas.srv_area_value(0x85)
    assert "0x85" in str(excinfo.value)


def test_the_area_table_is_not_the_wire_code():
    """换算表不是恒等映射 —— 「线上码 = 服务端码」的误解要留在测试里。"""
    assert s7_areas.AREA_DB == 0x84
    assert s7_areas.WIRE_TO_SRV_AREA[s7_areas.AREA_DB] == 5
    assert s7_areas.WIRE_TO_SRV_AREA != {
        code: code for code in s7_areas.WIRE_TO_SRV_AREA
    }


@requires_snap7
def test_register_area_rejects_a_wire_area_code(plc):
    """把线上的 0x84 直接喂给 `register_area` 会炸 —— 坑要留在测试里。

    snap7 的 `register_area` 收 `SrvArea`（DB = 5）；传 132（0x84）会
    `ValueError: Unsupported area: 132`。
    """
    with pytest.raises(ValueError):
        plc.backend.register_area(AREA_DB, 1, bytearray(16))


# ---- 互通校验 ----


@requires_snap7
def test_snap7_reads_the_value_our_encoder_wrote(plc):
    """自研编码 → snap7 服务端 → snap7 客户端读回**同样的值**。

    本仓的帧（TPKT + COTP DT + S7 报文）经**本仓自己的 ISO 层**完成
    COTP 握手后送进 snap7 服务端；再用 snap7 客户端读回同一块数据。
    """
    payload = bytes([0x11, 0x22, 0x33, 0x44])
    frame = _write_frame(data=list(payload))

    with s7_server.open_iso_session(plc.host, plc.port) as sock:
        response = s7_server.exchange(sock, frame)

    # 应答是 ACK_DATA(0x03)，无错误类/错误码
    assert response[0] == 0x32
    assert response[1] == 0x03
    assert response[10] == 0x00
    assert response[11] == 0x00

    read = _read_with_snap7(plc.host, plc.port, 1, 0, len(payload))
    assert read == payload


@requires_snap7
def test_write_at_the_catalog_address_limit_survives(plc):
    """区域大小要容得下 catalog 声明的地址上界 —— 边界变体的写也要落得住。

    catalog 的 `address` 上界是 2097151 字节、`count` 上界 8 字节，故区域
    至少要 2097159 字节；区域小了这次写就被服务端判「越界」丢掉。
    """
    payload = bytes(range(8))
    frame = _write_frame(address=CATALOG_ADDRESS_MAX, count=8, data=list(payload))

    with s7_server.open_iso_session(plc.host, plc.port) as sock:
        response = s7_server.exchange(sock, frame)

    assert response[1] == 0x03
    read = _read_with_snap7(plc.host, plc.port, 1, CATALOG_ADDRESS_MAX, len(payload))
    assert read == payload


def test_area_size_covers_the_catalog_address_range():
    """区域大小的依据写死在常量里 —— 依据是 catalog 的地址/长度上界。"""
    assert s7_server.AREA_SIZE >= CATALOG_ADDRESS_MAX + CATALOG_COUNT_MAX


@requires_snap7
def test_unwritten_area_reads_back_as_zero(plc):
    """注册过的区域没写过就是全零（而不是「区域不存在」）。"""
    assert _read_with_snap7(plc.host, plc.port, 1, 0, 4) == b"\x00\x00\x00\x00"


# ---- 服务端的生命周期 ----


@requires_snap7
def test_server_binds_an_ephemeral_port_and_releases_it(plc):
    """端口 0 由内核分配；停掉之后端口要能重新绑上（没有残留）。"""
    assert plc.port > 0
    plc.stop()
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", plc.port))
    finally:
        probe.close()


# ---- CLI ----


def test_cli_serve_dispatches_to_the_s7_server(monkeypatch):
    """`serve --protocol s7` 要落到 S7 服务端上。"""
    calls = []

    def fake_run(**kwargs):
        calls.append(kwargs)

    monkeypatch.setattr("icsgen.protocols.s7.server.run_s7_server", fake_run)
    result = CliRunner().invoke(app, ["serve", "--protocol", "s7", "--port", "1102"])
    assert result.exit_code == 0, result.output
    assert calls and calls[0]["port"] == 1102


def test_cli_serve_rejects_a_non_tcp_transport_for_s7(monkeypatch):
    """S7comm 只有 ISO-on-TCP —— 串口要明确报错。"""
    result = CliRunner().invoke(
        app, ["serve", "--protocol", "s7", "--transport", "serial"]
    )
    assert result.exit_code != 0
    assert "Traceback" not in result.output
