"""PROFINET IO Device 服务端：自研的发现 / 连接管理 / 记录读写与互通校验。

本文件的核心是**互通校验**（规格 §7 指标 9）：本仓自研编码写出去的记录，
经**我们自己的服务端**解析、存进过程映像，再被读回来 —— 两边的字节必须一致。

⚠️ **与 P3 最大的不同**：S7 的服务端有现成的 `python-snap7` 可复用，PROFINET
**没有现成的 Python 实现** —— 服务端报文即生成器产物，同一套 `rpc.py` /
`dcp.py` 双向自证（编码 ⇄ 解码）。

收帧方式按裁定 P4-17 分两种：

  · **RPC / CM 走普通 UDP socket**（34964）—— 跨平台、可测，本文件的
    socket 用例真跑这一层；
  · **DCP 与 RT 走二层**（AF_PACKET，需 `CAP_NET_RAW`）—— 本文件的二层用例
    在没权限时 `skip` 并登记（本机多半是 root 能跑，CI 上不是）。
"""

from __future__ import annotations

import socket

import pytest
from typer.testing import CliRunner

from icsgen.cli import app
from icsgen.protocols.base import BuildContext
from icsgen.protocols.pnio import dcp, rpc
from icsgen.protocols.pnio import server as pnio_server
from icsgen.protocols.pnio.adapter import load_pnio_adapter
from icsgen.spec.model import Operation

#: 一条记录的四元组定位键
KEY = (0, 1, 1, 2)  # api, slot, subslot, index
#: 写进去再读回来的值
VALUE = bytes([0x11, 0x22, 0x33, 0x44])


def _write_request(api, slot, subslot, index, value):
    """自研编码的写记录请求（Write 块 + 块外 record_data 携带值）。"""
    write_block = rpc.build_iocd_write_block(
        ar_uuid=rpc_block_ar_uuid(), api=api, slot=slot, subslot=subslot,
        index=index, record_data_length=len(value),
    )
    return rpc.build_dce_rpc_stub(
        opnum=rpc.OPNUM_WRITE, body=write_block, record_data=value,
    )


def _read_request(api, slot, subslot, index):
    """自研编码的读记录请求。"""
    read_block = rpc.build_iocd_read_block(
        ar_uuid=rpc_block_ar_uuid(), api=api, slot=slot, subslot=subslot, index=index,
    )
    return rpc.build_dce_rpc_stub(opnum=rpc.OPNUM_READ, body=read_block)


def rpc_block_ar_uuid():
    """读写块里的 AR UUID —— 用生成器侧同一个非零 AR（见 adapter._RW_AR_UUID）。"""
    from icsgen.protocols.pnio.adapter import _RW_AR_UUID

    return _RW_AR_UUID


# ---- 互通校验（同进程，不碰 socket） ----


def test_the_server_reads_back_the_value_our_encoder_wrote():
    """自研编码 → 服务端存 → 再读 → 读回**同样的字节**（P4 版交叉校验）。"""
    dev = pnio_server.PnioIoDeviceServer()
    api, slot, subslot, index = KEY

    ack = dev.handle_rpc_request(_write_request(api, slot, subslot, index, VALUE))
    stub = rpc.parse_dce_rpc_stub(ack)
    assert stub["rpc_vers"] == 4
    assert stub["ptype"] == rpc.PTYPE_RESPONSE
    assert stub["opnum"] == rpc.OPNUM_WRITE

    response = dev.handle_rpc_request(_read_request(api, slot, subslot, index))
    stub = rpc.parse_dce_rpc_stub(response)
    assert stub["opnum"] == rpc.OPNUM_READ
    assert stub["record_data"] == VALUE


def test_a_read_of_an_unwritten_record_returns_empty():
    """没写过的记录读回来是空 —— 而不是编造一个值。"""
    dev = pnio_server.PnioIoDeviceServer()
    response = dev.handle_rpc_request(_read_request(0, 99, 99, 99))
    assert rpc.parse_dce_rpc_stub(response)["record_data"] == b""


def test_the_connect_response_carries_the_expected_blocks():
    """Connect 应答回 AR / IOCR / AlarmCR Res 与 ModuleDiff —— opnum 仍是 0。"""
    dev = pnio_server.PnioIoDeviceServer()
    connect = load_pnio_adapter().build(
        Operation(op="pnio.cm_connect"), BuildContext()
    ).payload
    response = dev.handle_rpc_request(connect)
    stub = rpc.parse_dce_rpc_stub(response)
    assert stub["ptype"] == rpc.PTYPE_RESPONSE
    assert stub["opnum"] == rpc.OPNUM_CONNECT
    block_types = [b["block_type"] for b in rpc._split_blocks(stub["body"])]
    assert rpc.BLOCK_TYPE_AR_BLOCK_RES in block_types
    assert rpc.BLOCK_TYPE_IOCR_BLOCK_RES in block_types
    assert rpc.BLOCK_TYPE_MODULE_DIFF_BLOCK in block_types


# ---- DCP（同进程，纯字段级） ----


def test_the_dcp_identify_handler_answers_our_request():
    """自研编码的 DCP Identify 请求 → 服务端 → 回 Identify 响应。"""
    dev = pnio_server.PnioIoDeviceServer()
    request = load_pnio_adapter().build(
        Operation(op="pnio.dcp_identify_request"), BuildContext()
    ).payload
    response = dev.handle_dcp_request(request)
    assert response is not None
    # 去掉二层 frameID(2) 后是 DCP 报文
    parsed = dcp.parse_dcp_message(response[2:])
    assert parsed["service_id"] == dcp.DCP_SERVICE_IDENTIFY
    assert parsed["service_type"] == dcp.DCP_RESPONSE


# ---- RPC / CM over UDP socket（互通的最低验收层） ----


@pytest.fixture()
def udp_server():
    dev = pnio_server.PnioIoDeviceServer(host="127.0.0.1", port=0)
    dev.start()
    try:
        yield dev
    finally:
        dev.stop()


def test_the_server_answers_rpc_over_a_real_udp_socket(udp_server):
    """真实 UDP 往返：写一帧、读一帧，读回的值与写进去的一致。"""
    host, port = udp_server.host, udp_server.port
    assert port > 0, "端口 0 应由内核分配"

    def exchange(frame: bytes) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3.0)
            sock.sendto(frame, (host, port))
            data, _ = sock.recvfrom(65535)
        return data

    exchange(_write_request(*KEY, VALUE))
    response = exchange(_read_request(*KEY))
    stub = rpc.parse_dce_rpc_stub(response)
    assert stub["record_data"] == VALUE


# ---- 二层收帧的权限闸门 ----


def test_l2_transport_reports_clearly_without_privilege():
    """二层（AF_PACKET）需 CAP_NET_RAW：无权限时明确报错，而不是静默降级。

    本机若有权限（root）则跳过 —— 不在测试里真跑一个二层收发循环
    （依赖具体网卡、跨 CI 环捣不稳）。裁定 P4-17：二层的互通验收
    不如 UDP 硬，本文件只验「无权限时明确报错」这一降级路径。
    """
    if pnio_server.l2_capture_available():
        pytest.skip("本机有 AF_PACKET 权限 —— 二层能起，无需验证降级路径")
    with pytest.raises(RuntimeError) as excinfo:
        pnio_server.run_pnio_server(transport="l2", iface="lo")
    assert "权限" in str(excinfo.value) or "CAP_NET_RAW" in str(excinfo.value)


# ---- CLI ----


def test_cli_serve_dispatches_to_the_pnio_server(monkeypatch):
    """`serve --protocol pnio` 要落到 PROFINET 服务端上（UDP 34964）。"""
    calls = []

    def fake_run(**kwargs):
        calls.append(kwargs)

    monkeypatch.setattr("icsgen.protocols.pnio.server.run_pnio_server", fake_run)
    result = CliRunner().invoke(
        app, ["serve", "--protocol", "pnio", "--transport", "udp", "--port", "34964"]
    )
    assert result.exit_code == 0, result.output
    assert calls and calls[0]["transport"] == "udp"
    assert calls[0]["port"] == 34964


def test_cli_serve_rejects_an_unsupported_transport_for_pnio():
    """PROFINET 没有串口 / ISO-on-TCP —— 传错传输要明确报错。"""
    result = CliRunner().invoke(
        app, ["serve", "--protocol", "pnio", "--transport", "serial"]
    )
    assert result.exit_code != 0
    assert "Traceback" not in result.output
