"""OPC UA 端到端：变异白名单动态定位、tshark 全会话对拍、数据集与 CLI。

OPC UA 的收口口径与其他变长协议同构，但有两处独有约束决定了测试写法：

· **tshark 只深解完整会话**：孤立一帧 MSG 报 Malformed，因此把操作排成
  HEL→ACK→OPN→OPN resp→MSG… 的完整 TCP 流再喂 tshark，判据是「opcua 帧里
  没有 _ws.malformed / 没有 Warning 级 expert」（TCP 的 SYN 序列提示不算）；
· **变异白名单是子类**：`length` 声明在 mutation.yaml（宽度只有 2 —— 4 字节
  会让内核候选集跑到 2^32 当场卡死），`code`/`address` 在 mutation.py 里按
  消息类型动态定位，`crc` 概念不存在（OPC UA 靠 TCP 完整性）。

⚠️ 封 pcap 源端口用 4 万以上，避免 dissector 按知名源端口误配。
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from scapy.all import IP, TCP, Raw, wrpcap
from typer.testing import CliRunner

from icsgen.cli import app
from icsgen.generator import MODE_SYNTHETIC, build_dataset
from icsgen.mutate.engine import RULE_NAMES, mutate_frames
from icsgen.protocols.base import BuildContext
from icsgen.protocols.opcua import framing
from icsgen.protocols.opcua.adapter import load_opcua_adapter
from icsgen.protocols.opcua.mutation import OpcuaWhitelist
from icsgen.protocols.registry import get_catalog, get_protocol, get_whitelist
from icsgen.spec.loader import load_scenario
from icsgen.spec.model import Operation, Variant

ROOT = Path(__file__).resolve().parents[1]
SCENARIO = ROOT / "scenarios" / "opcua_tcp_demo.yaml"
PORT = 4840


# ---- 会话封装 helper ----


def _write_session(payloads, out: Path, *, sport: int = 51000):
    """把 [(client_to_server, bytes)] 排成一条合法 TCP 会话。"""
    ip_a, ip_b = "10.0.0.1", "10.0.0.2"
    ca, cb = 1000, 5000
    pkts = [
        IP(src=ip_a, dst=ip_b) / TCP(sport=sport, dport=PORT, flags="S", seq=ca),
    ]
    ca += 1
    pkts.append(IP(src=ip_b, dst=ip_a) / TCP(sport=PORT, dport=sport, flags="SA", seq=cb, ack=ca))
    cb += 1
    pkts.append(IP(src=ip_a, dst=ip_b) / TCP(sport=sport, dport=PORT, flags="A", seq=ca, ack=cb))
    for c2s, data in payloads:
        if c2s:
            pkts.append(IP(src=ip_a, dst=ip_b) / TCP(sport=sport, dport=PORT, flags="PA",
                                                       seq=ca, ack=cb) / Raw(load=data))
            ca += len(data)
        else:
            pkts.append(IP(src=ip_b, dst=ip_a) / TCP(sport=PORT, dport=sport, flags="PA",
                                                     seq=cb, ack=ca) / Raw(load=data))
            cb += len(data)
    wrpcap(str(out), pkts)


def _full_session_pcap(tmp_path: Path) -> Path:
    a = load_opcua_adapter()
    ctx = BuildContext(transaction_id=7, transport="tcp")

    def req(op, vn="normal"):
        return a.build(Operation(op=op, variant=Variant(vn)), ctx).payload

    def rsp(op, vn="normal"):
        r = a.build_response(Operation(op=op, variant=Variant(vn)), ctx)
        return r.payload

    payloads = [
        (1, req("opcua.hello")), (0, rsp("opcua.hello")),
        (1, req("opcua.open_secure_channel")), (0, rsp("opcua.open_secure_channel")),
        (1, req("opcua.get_endpoints")), (0, rsp("opcua.get_endpoints")),
        (1, req("opcua.create_session")), (0, rsp("opcua.create_session")),
        (1, req("opcua.activate_session")), (0, rsp("opcua.activate_session")),
        (1, req("opcua.read")), (0, rsp("opcua.read")),
        (1, req("opcua.write")), (0, rsp("opcua.write")),
        (1, req("opcua.close_session")), (0, rsp("opcua.close_session")),
    ]
    out = tmp_path / "opcua_session.pcap"
    _write_session(payloads, out)
    return out


def _tshark(tshark, pcap, fields, display=None):
    cmd = [tshark, "-r", str(pcap), "-d", f"tcp.port=={PORT},opcua", "-T", "fields"]
    for f in fields:
        cmd += ["-e", f]
    if display:
        cmd += ["-Y", display]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    return [line.split("\t") for line in res.stdout.splitlines()]


# ---- 注册表集成 ----


def test_protocol_registered():
    info = get_protocol("opcua")
    assert info.name == "opcua"


def test_catalog_via_registry():
    cat = get_catalog("opcua")
    assert cat.protocol == "opcua"
    assert "opcua.read" in cat.operations


def test_whitelist_is_dynamic_subclass():
    wl = get_whitelist("opcua")
    assert isinstance(wl, OpcuaWhitelist)
    assert wl.protocol == "opcua"


def test_whitelist_declares_only_length():
    # code/address 一旦进 fields 会盖掉动态定位
    wl = get_whitelist("opcua")
    assert "length" in wl.fields
    assert "code" not in wl.fields
    assert "address" not in wl.fields


def test_length_width_is_two_not_four():
    # 宽度 4 会让内核候选集 range(0, 2^32) 跑死
    wl = get_whitelist("opcua")
    _off, width, _endian = wl.fields["length"].offset, wl.fields["length"].width, None
    assert width == 2


# ---- 变异动态定位 ----


def test_locate_length_all_messages():
    wl = get_whitelist("opcua")
    hello = framing.build_hello()
    assert wl.locate("length", hello)[:2] == (4, 2)


def test_locate_address_only_secured():
    wl = get_whitelist("opcua")
    read = framing.build_msg_request(service_type_id=framing.SVC_READ_REQ)
    opn = framing.build_open_secure_channel()
    hello = framing.build_hello()
    assert wl.locate("address", read) == (8, 2, "little")
    assert wl.locate("address", opn) == (8, 2, "little")
    assert wl.locate("address", hello) is None  # HEL 第 8 字节是 Version，不是地址


def test_locate_code_matches_service_typeid():
    wl = get_whitelist("opcua")
    read = framing.build_msg_request(service_type_id=framing.SVC_READ_REQ)
    off, width, _endian = wl.locate("code", read)
    # four-byte NodeId：数值段宽度 2，值 == 631
    assert width == 2
    import struct
    assert struct.unpack_from("<H", read, off)[0] == framing.SVC_READ_REQ


def test_crc_not_applicable():
    wl = get_whitelist("opcua")
    read = framing.build_msg_request(service_type_id=framing.SVC_READ_REQ)
    assert wl.locate("crc", read) is None


def test_all_mutation_rules_terminate():
    # 回归：length/address 宽度收在 2，任何规则都不该跑到 2^32 卡死
    a = load_opcua_adapter()
    ctx = BuildContext(transaction_id=3, transport="tcp")
    wl = get_whitelist("opcua")
    frames = [
        a.build(Operation(op="opcua.hello"), ctx).payload,
        a.build(Operation(op="opcua.open_secure_channel"), ctx).payload,
        a.build(Operation(op="opcua.read"), ctx).payload,
    ]
    for rule in RULE_NAMES:
        mutate_frames(frames, [rule], seed=1, whitelist=wl)  # 不卡死即通过


def test_address_and_code_corrupt_when_secured_first():
    wl = get_whitelist("opcua")
    a = load_opcua_adapter()
    ctx = BuildContext(transaction_id=3, transport="tcp")
    frames = [a.build(Operation(op="opcua.read"), ctx).payload,
              a.build_response(Operation(op="opcua.read"), ctx).payload]
    assert mutate_frames(frames, ["address_corrupt"], seed=2, whitelist=wl)
    assert mutate_frames(frames, ["func_code_corrupt"], seed=2, whitelist=wl)


# ---- tshark 全会话对拍 ----


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_tshark_full_session_zero_malformed(tmp_path):
    tshark = shutil.which("tshark")
    pcap = _full_session_pcap(tmp_path)
    rows = _tshark(tshark, pcap, ["frame.number"], "_ws.malformed && opcua")
    assert rows == [], f"OPC UA 帧仍有 Malformed: {rows}"


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_tshark_no_opcua_warning(tmp_path):
    tshark = shutil.which("tshark")
    pcap = _full_session_pcap(tmp_path)
    rows = _tshark(tshark, pcap,
                   ["_ws.expert.severity", "_ws.expert.message", "_ws.col.Protocol"], "_ws.expert")
    bad = [r for r in rows if len(r) >= 3 and "opcua" in r[2].lower()
           and r[0] in ("warn", "error") ]
    assert bad == [], f"opcua 帧有 warn/error: {bad}"


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_tshark_decodes_service_names(tmp_path):
    tshark = shutil.which("tshark")
    pcap = _full_session_pcap(tmp_path)
    rows = _tshark(tshark, pcap, ["_ws.col.Info"], "opcua")
    info = "\n".join(r[0] for r in rows)
    for want in ("Hello", "Acknowledge", "OpenSecureChannel", "GetEndpointsRequest",
                 "CreateSessionRequest", "CreateSessionResponse", "ActivateSessionRequest",
                 "ReadRequest", "CloseSessionRequest"):
        assert want in info, f"tshark 未念出 {want}：{info}"


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_tshark_read_decodes_dataencoding_qualifiedname(tmp_path):
    # QualifiedName 修复的直接回归：ReadRequest 的 nodesToRead 被深解、无 expert
    tshark = shutil.which("tshark")
    pcap = _full_session_pcap(tmp_path)
    rows = _tshark(tshark, pcap, ["frame.number"], "opcua.servicenodeid.numeric == 631")
    assert rows, "tshark 没认出 ReadRequest(631)"


# ---- 场景与数据集 ----


def test_scenario_loads():
    scen = load_scenario(SCENARIO, get_catalog("opcua"))
    assert scen.name == "opcua_tcp_demo"
    assert len(scen.operations) == 17


@pytest.mark.skipif(shutil.which("tshark") is None, reason="本机没有 tshark")
def test_scenario_generated_dataset_is_clean(tmp_path):
    tshark = shutil.which("tshark")
    scen = load_scenario(SCENARIO, get_catalog("opcua"))
    root = build_dataset(scen, load_opcua_adapter(), tmp_path / scen.name, name=scen.name, mode=MODE_SYNTHETIC)
    pcaps = list(root.rglob("*.pcap"))
    assert pcaps, "数据集没产出 pcap"
    for pcap in pcaps:
        rows = _tshark(tshark, pcap, ["frame.number"], "_ws.malformed && opcua")
        assert rows == [], f"{pcap.name} 有 Malformed: {rows}"


def test_cli_smoke(tmp_path):
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "generate",
            str(SCENARIO),
            "--output",
            str(tmp_path / "ds"),
            "--protocol",
            "opcua",
            "--mode",
            MODE_SYNTHETIC,
        ],
    )
    assert result.exit_code == 0, result.output


def test_cli_catalog_lists_opcua():
    runner = CliRunner()
    result = runner.invoke(app, ["catalog", "--protocol", "opcua"])
    assert result.exit_code == 0, result.output
    assert "opcua" in result.output
    assert "17" in result.output  # 覆盖条目数
