"""命令行界面。"""

import json
import socket

import pytest
from scapy.all import IP
from typer.testing import CliRunner

from icsgen.cli import app
from icsgen.web.app import default_root

runner = CliRunner()


def test_catalog_count_reports_number():
    """--count 输出覆盖条目数，是 §15 丰富度指标的 CI 口径。"""
    result = runner.invoke(app, ["catalog", "--protocol", "modbus", "--count"])
    assert result.exit_code == 0, result.output
    count = int(result.stdout.strip())
    assert count >= 90


def test_ops_list_lists_operation_names():
    result = runner.invoke(app, ["ops", "list", "--protocol", "modbus"])
    assert result.exit_code == 0, result.output
    assert "modbus.read_holding_registers" in result.stdout


def test_ops_list_json_output_is_parseable():
    result = runner.invoke(app, ["ops", "list", "--protocol", "modbus", "--json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert any(item["name"] == "modbus.read_coils" for item in data)


def test_ops_show_prints_summary():
    result = runner.invoke(app, ["ops", "show", "modbus.read_holding_registers"])
    assert result.exit_code == 0, result.output
    assert "读保持寄存器" in result.stdout


def test_validate_rejects_bad_scenario(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: bad\noperations:\n  - op: modbus.not_exists\n", encoding="utf-8")
    result = runner.invoke(app, ["validate", str(bad)])
    assert result.exit_code != 0
    assert "不存在操作" in result.output


def test_generate_writes_dataset(tmp_path):
    scenario = tmp_path / "s.yaml"
    scenario.write_text(
        "name: demo\ntransport:\n  kind: tcp\noperations:\n"
        "  - op: modbus.read_holding_registers\n    params: {quantity: 3}\n",
        encoding="utf-8",
    )
    out = tmp_path / "ds"
    result = runner.invoke(app, ["generate", str(scenario), "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert (out / "manifest.json").exists()


def test_generate_rejects_invalid_session_mode(tmp_path):
    """非法的会话形态要报错退出，而不是崩出一整屏 traceback。"""
    scenario = tmp_path / "s.yaml"
    scenario.write_text(
        "name: demo\ntransport:\n  kind: tcp\n  session: bogus\noperations:\n"
        "  - op: modbus.read_holding_registers\n    params: {quantity: 3}\n",
        encoding="utf-8",
    )
    out = tmp_path / "ds"
    result = runner.invoke(app, ["generate", str(scenario), "-o", str(out)])
    assert result.exit_code == 1, result.output
    assert "不合法" in result.output or "bogus" in result.output
    assert "Traceback" not in result.output


def test_generate_rejects_unknown_transport_kind(tmp_path):
    """非法的传输种类要报错退出，而不是崩出一整屏 traceback。"""
    scenario = tmp_path / "s.yaml"
    scenario.write_text(
        "name: demo\ntransport:\n  kind: carrier-pigeon\noperations:\n"
        "  - op: modbus.read_holding_registers\n    params: {quantity: 3}\n",
        encoding="utf-8",
    )
    out = tmp_path / "ds"
    result = runner.invoke(app, ["generate", str(scenario), "-o", str(out)])
    assert result.exit_code == 1, result.output
    assert "传输配置不合法" in result.output
    assert "carrier-pigeon" in result.output
    assert "Traceback" not in result.output


def test_mutate_creates_mutated_tier(tmp_path):
    scenario = tmp_path / "s.yaml"
    scenario.write_text(
        "name: demo\ntransport:\n  kind: tcp\noperations:\n"
        "  - op: modbus.read_holding_registers\n    params: {quantity: 3}\n",
        encoding="utf-8",
    )
    src = tmp_path / "ds"
    runner.invoke(app, ["generate", str(scenario), "-o", str(src)])
    dst = tmp_path / "fuzz"
    result = runner.invoke(
        app, ["mutate", str(src), "-o", str(dst), "--rules", "all", "--seed", "42"]
    )
    assert result.exit_code == 0, result.output
    assert (dst / "manifest.json").exists()
    manifest = json.loads((dst / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["counts"].get("mutated", 0) > 0


def test_manifest_records_transport_spec(tmp_path):
    """传输层参数写进 manifest，变异数据集据此还原链路封装。"""
    scenario = tmp_path / "s.yaml"
    scenario.write_text(
        "name: demo\ntransport:\n  kind: tcp\n  src_ip: 10.0.0.1\n"
        "  dst_ip: 10.0.0.2\n  dport: 502\noperations:\n"
        "  - op: modbus.read_holding_registers\n    params: {quantity: 3}\n",
        encoding="utf-8",
    )
    out = tmp_path / "ds"
    runner.invoke(app, ["generate", str(scenario), "-o", str(out)])
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["transport"]["kind"] == "tcp"
    assert manifest["transport"]["src_ip"] == "10.0.0.1"
    assert manifest["transport"]["dst_ip"] == "10.0.0.2"
    assert manifest["transport"]["dport"] == 502


def test_mutated_tier_has_session_pcap(tmp_path):
    """变异层与其它层结构一致：也要有 session.pcap。"""
    from scapy.all import rdpcap

    scenario = tmp_path / "s.yaml"
    scenario.write_text(
        "name: demo\ntransport:\n  kind: tcp\n  src_ip: 10.0.0.1\n"
        "  dst_ip: 10.0.0.2\noperations:\n"
        "  - op: modbus.read_holding_registers\n    params: {quantity: 3}\n",
        encoding="utf-8",
    )
    src = tmp_path / "ds"
    runner.invoke(app, ["generate", str(scenario), "-o", str(src)])
    dst = tmp_path / "fuzz"
    result = runner.invoke(
        app, ["mutate", str(src), "-o", str(dst), "--rules", "all", "--seed", "42"]
    )
    assert result.exit_code == 0, result.output
    manifest = json.loads((dst / "manifest.json").read_text(encoding="utf-8"))
    pcap = dst / "mutated" / "modbus_tcp" / "session.pcap"
    assert pcap.exists()
    packets = rdpcap(str(pcap))
    expected = sum(entry["pcap_frame_count"] for entry in manifest["artifacts"])
    # 变异层同样是完整的 TCP 连接：多出握手 3 包与挥手 4 包
    assert len(packets) == expected + 3 + 4
    # 链路参数沿用源数据集
    assert packets[0][IP].src == "10.0.0.1"
    assert packets[0][IP].dst == "10.0.0.2"


def test_mutated_artifact_points_at_its_packet(tmp_path):
    """manifest 里能定位到变异产物所在的包。"""
    from scapy.all import TCP, rdpcap

    scenario = tmp_path / "s.yaml"
    scenario.write_text(
        "name: demo\ntransport:\n  kind: tcp\noperations:\n"
        "  - op: modbus.read_holding_registers\n    params: {quantity: 3}\n",
        encoding="utf-8",
    )
    src = tmp_path / "ds"
    runner.invoke(app, ["generate", str(scenario), "-o", str(src)])
    dst = tmp_path / "fuzz"
    runner.invoke(app, ["mutate", str(src), "-o", str(dst), "--rules", "all", "--seed", "42"])
    manifest = json.loads((dst / "manifest.json").read_text(encoding="utf-8"))
    packets = rdpcap(str(dst / "mutated" / "modbus_tcp" / "session.pcap"))
    frames = dst / "mutated" / "modbus_tcp" / "frames"
    for entry in manifest["artifacts"]:
        assert entry["pcap_file"] == "mutated/modbus_tcp/session.pcap"
        assert entry["mutation"]["rule"]
        assert entry["parent_id"]
        request = (frames / f"{entry['id']}.bin").read_bytes()
        assert bytes(packets[entry["pcap_index"]][TCP].payload) == request
        if "pcap_resp_index" in entry:
            response = (frames / f"{entry['id']}.resp.bin").read_bytes()
            assert bytes(packets[entry["pcap_resp_index"]][TCP].payload) == response


def test_replay_rule_adds_a_third_packet(tmp_path):
    """重放规则在会话末尾追加一帧，产物记录三帧。"""
    from scapy.all import TCP, rdpcap

    scenario = tmp_path / "s.yaml"
    scenario.write_text(
        "name: demo\ntransport:\n  kind: tcp\noperations:\n"
        "  - op: modbus.read_holding_registers\n    params: {quantity: 3}\n",
        encoding="utf-8",
    )
    src = tmp_path / "ds"
    runner.invoke(app, ["generate", str(scenario), "-o", str(src)])
    dst = tmp_path / "fuzz"
    runner.invoke(
        app,
        ["mutate", str(src), "-o", str(dst), "--rules", "duplicate_replay", "--seed", "1"],
    )
    manifest = json.loads((dst / "manifest.json").read_text(encoding="utf-8"))
    entry = manifest["artifacts"][0]
    assert entry["pcap_frame_count"] == 3
    packets = rdpcap(str(dst / "mutated" / "modbus_tcp" / "session.pcap"))
    # 握手 3 包 + 挥手 4 包
    assert len(packets) == 3 + 3 + 4
    # 重放的是原请求帧（前面多了 3 个握手包，索引后移）
    request = (dst / "mutated" / "modbus_tcp" / "frames" / f"{entry['id']}.bin").read_bytes()
    assert bytes(packets[5][TCP].payload) == request
    # 规格 §6：重放类规则产生的追加帧也按同一套序号推进 —— 追加帧由客户端
    # 发出，接在会话末尾，seq 是原请求帧的 seq 加上原请求帧的载荷长度
    request_packet = packets[3][TCP]
    replay_packet = packets[5][TCP]
    assert replay_packet.seq == request_packet.seq + len(bytes(request_packet.payload))
    assert replay_packet.flags == "PA"


def test_mutate_preserves_data_session_mode(tmp_path):
    """会话形态随 manifest 传到变异层：源是 data，变异层也是 data。

    源数据集用 `session: data` 生成，没有握手与挥手；变异层按 manifest 里
    记录的形态重建，因此也不该有握手与挥手。
    """
    from scapy.all import TCP, rdpcap

    scenario = tmp_path / "s.yaml"
    scenario.write_text(
        "name: demo\ntransport:\n  kind: tcp\n  session: data\noperations:\n"
        "  - op: modbus.read_holding_registers\n    params: {quantity: 3}\n",
        encoding="utf-8",
    )
    src = tmp_path / "ds"
    result = runner.invoke(app, ["generate", str(scenario), "-o", str(src)])
    assert result.exit_code == 0, result.output
    dst = tmp_path / "fuzz"
    result = runner.invoke(
        app, ["mutate", str(src), "-o", str(dst), "--rules", "all", "--seed", "42"]
    )
    assert result.exit_code == 0, result.output
    packets = rdpcap(str(dst / "mutated" / "modbus_tcp" / "session.pcap"))
    flags = [p[TCP].flags for p in packets]
    # 变异层同样是 data 形态：全是数据段，没有握手也没有挥手
    assert all(flag == "PA" for flag in flags), flags
    assert len(packets) > 0


def test_serial_dataset_pcap_uses_linux_sll(tmp_path):
    """串口传输的 pcap 以 Linux SLL 记录，帧体是裸协议字节。"""
    scenario = tmp_path / "s.yaml"
    scenario.write_text(
        "name: demo\ntransport:\n  kind: serial\noperations:\n"
        "  - op: modbus.read_holding_registers\n    params: {quantity: 3}\n",
        encoding="utf-8",
    )
    src = tmp_path / "ds"
    runner.invoke(app, ["generate", str(scenario), "-o", str(src)])
    dst = tmp_path / "fuzz"
    runner.invoke(app, ["mutate", str(src), "-o", str(dst), "--rules", "all", "--seed", "42"])
    for pcap in (src / "legit" / "modbus_rtu" / "session.pcap", dst / "mutated" / "modbus_rtu" / "session.pcap"):
        assert pcap.exists()
        # pcap 全局头第 20 字节起是链路类型
        assert int.from_bytes(pcap.read_bytes()[20:24], "little") == 113
    manifest = json.loads((dst / "manifest.json").read_text(encoding="utf-8"))
    entry = manifest["artifacts"][0]
    raw = (dst / "mutated" / "modbus_rtu" / "frames" / f"{entry['id']}.bin").read_bytes()
    data = (dst / "mutated" / "modbus_rtu" / "session.pcap").read_bytes()
    # SLL 头 16 字节之后是裸协议帧
    assert raw in data


def test_mutate_command_writes_full_tcp_session(tmp_path):
    """变异层同样是一次完整的 TCP 连接：握手 → 数据 → 挥手，序号自洽。"""
    from scapy.all import IP, TCP, rdpcap

    from icsgen.generator import build_dataset
    from icsgen.protocols.modbus.adapter import load_modbus_adapter
    from icsgen.spec.model import Operation, Scenario

    source = tmp_path / "src"
    build_dataset(
        Scenario(
            name="demo",
            transport={"kind": "tcp"},
            operations=(
                Operation(op="modbus.read_holding_registers", params={"quantity": 3}),
            ),
        ),
        load_modbus_adapter(),
        source,
        name="demo",
    )
    output = tmp_path / "fuzz"
    result = runner.invoke(
        app, ["mutate", str(source), "-o", str(output), "--rules", "bit_flip"]
    )
    assert result.exit_code == 0, result.output
    packets = rdpcap(str(output / "mutated" / "modbus_tcp" / "session.pcap"))
    flags = [p[TCP].flags for p in packets]
    assert flags[:3] == ["S", "SA", "A"]
    assert flags[-4:] == ["FA", "A", "FA", "A"]
    assert all(flag == "PA" for flag in flags[3:-4])
    # 规格 §7 指标 3–5：序号步长、ack 与 ISN 在变异层同样成立
    client = [p[TCP] for p in packets if p[IP].src == "192.168.1.10"]
    server = [p[TCP] for p in packets if p[IP].src == "192.168.1.20"]
    assert client[0].seq == 0x1000
    assert server[0].seq == 0x2000
    assert server[0].ack == 0x1001
    # 同方向相邻两包的 seq 差 == 前包消耗的序号数：数据段按载荷长度，
    # SYN 与 FIN 各占 1，纯 ACK 不消耗序号（因此相邻两包 seq 可以相同）
    for direction in (client, server):
        entries = [(t.seq, len(bytes(t.payload)), str(t.flags)) for t in direction]
        for (seq, length, packet_flags), (next_seq, _, _) in zip(entries, entries[1:]):
            if length:
                step = length
            elif "S" in packet_flags or "F" in packet_flags:
                step = 1
            else:
                step = 0
            assert next_seq == seq + step
    # 每包 ack == 对端当前序号
    data_client = [t for t in client if t.flags == "PA"]
    data_server = [t for t in server if t.flags == "PA"]
    assert data_client[0].ack == server[0].seq + 1
    assert data_server[0].ack == data_client[0].seq + len(bytes(data_client[0].payload))
    fin_client = [t for t in client if t.flags == "FA"]
    assert fin_client[0].ack == data_server[0].seq + len(bytes(data_server[0].payload))


@pytest.fixture
def fake_protocol(tmp_path, monkeypatch):
    """在注册表里登记一个假协议。

    协议名不能是 modbus —— 只有换成别的协议名，才能分辨「适配器从注册表
    取」与「适配器写死 modbus」：两者的 adapter.name 都是 "modbus"。
    """
    from icsgen.protocols.registry import ProtocolInfo, _REGISTRY, get_catalog

    catalog_path = tmp_path / "fake_catalog.yaml"
    catalog_path.write_text(
        "protocol: demo-fake\n"
        "transports: [tcp]\n"
        "operations:\n"
        "  - name: demo-fake.ping\n"
        "    summary: 假协议的 ping 操作\n"
        "    layout: demo_layout\n"
        "    variants: [normal]\n",
        encoding="utf-8",
    )

    class FakeAdapter:
        name = "demo-fake"
        operations: dict = {}

    adapter = FakeAdapter()
    monkeypatch.setitem(
        _REGISTRY,
        "demo-fake",
        ProtocolInfo(
            name="demo-fake",
            summary="假协议",
            transports=("tcp",),
            catalog_path=catalog_path,
            adapter_factory=lambda: adapter,
        ),
    )
    # catalog 的查找带 lru_cache —— 假协议这一条会留在缓存里，测完清掉。
    get_catalog.cache_clear()
    try:
        yield "demo-fake"
    finally:
        get_catalog.cache_clear()


def test_validate_uses_the_protocol_catalog(fake_protocol, tmp_path):
    """validate 按 --protocol 取操作目录。"""
    scenario = tmp_path / "s.yaml"
    scenario.write_text(
        "name: demo\ntransport:\n  kind: tcp\noperations:\n"
        "  - op: demo-fake.ping\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["validate", str(scenario), "--protocol", fake_protocol])
    assert result.exit_code == 0, result.output


def test_ops_show_uses_the_protocol_catalog(fake_protocol):
    """ops show 按 --protocol 取操作目录。"""
    result = runner.invoke(app, ["ops", "show", "demo-fake.ping", "--protocol", fake_protocol])
    assert result.exit_code == 0, result.output
    assert "假协议的 ping 操作" in result.stdout


def test_generate_uses_the_protocol_adapter(fake_protocol, tmp_path, monkeypatch):
    """generate 的适配器来自注册表，不是直接 import Modbus 的。"""
    seen = []

    def spy(scenario, adapter, root, name=None, on_progress=None):
        seen.append(adapter)
        return root

    monkeypatch.setattr("icsgen.cli.build_dataset", spy)
    scenario = tmp_path / "s.yaml"
    scenario.write_text(
        "name: demo\ntransport:\n  kind: tcp\noperations:\n"
        "  - op: demo-fake.ping\n",
        encoding="utf-8",
    )
    out = tmp_path / "ds"
    result = runner.invoke(
        app, ["generate", str(scenario), "-o", str(out), "--protocol", fake_protocol]
    )
    assert result.exit_code == 0, result.output
    assert [adapter.name for adapter in seen] == ["demo-fake"]


def test_validate_rejects_unknown_protocol(tmp_path):
    """未注册的协议名要被拒绝 —— 不能静默回落到某个协议。"""
    scenario = tmp_path / "s.yaml"
    scenario.write_text("name: demo\noperations: []\n", encoding="utf-8")
    result = runner.invoke(app, ["validate", str(scenario), "--protocol", "nope"])
    assert result.exit_code == 2, result.output
    assert "未注册协议" in result.output


def test_ops_show_rejects_unknown_protocol():
    """未注册的协议名要被拒绝。"""
    result = runner.invoke(
        app, ["ops", "show", "modbus.read_holding_registers", "--protocol", "nope"]
    )
    assert result.exit_code == 2, result.output
    assert "未注册协议" in result.output


def test_generate_rejects_unknown_protocol(tmp_path):
    """未注册的协议名要被拒绝 —— 不能一路走到取适配器时才炸出 traceback。"""
    scenario = tmp_path / "s.yaml"
    scenario.write_text("name: demo\noperations: []\n", encoding="utf-8")
    out = tmp_path / "ds"
    result = runner.invoke(
        app, ["generate", str(scenario), "-o", str(out), "--protocol", "nope"]
    )
    assert result.exit_code == 2, result.output
    assert "未注册协议" in result.output


def test_web_command_is_registered():
    result = CliRunner().invoke(app, ["web", "--help"])
    assert result.exit_code == 0
    assert "监听" in result.output


def test_web_command_hands_app_to_uvicorn(tmp_path, monkeypatch):
    """web 命令必须真的把应用交给 uvicorn —— 只测 --help 检不出空壳实现。"""
    calls = []

    def fake_run(server, sockets=None):
        calls.append((server, sockets))

    monkeypatch.setattr("uvicorn.Server.run", fake_run)
    result = CliRunner().invoke(
        app,
        ["web", "--host", "0.0.0.0", "--port", "0", "--output", str(tmp_path)],
    )
    assert result.exit_code == 0, result.output
    assert len(calls) == 1
    server, sockets = calls[0]
    assert server.config.host == "0.0.0.0"
    # 应用确实是 FastAPI 实例，且账本落在 --output 指的目录
    assert server.config.app.state.store.root == tmp_path
    # 监听套接字两族齐全，IPv4 与 IPv6 客户端都能进来
    assert {sock.family for sock in sockets} == {socket.AF_INET, socket.AF_INET6}


def test_web_command_defaults_to_default_root(monkeypatch):
    """不给 --output 时，账本目录用默认位置。"""
    calls = []
    monkeypatch.setattr(
        "uvicorn.Server.run", lambda server, sockets=None: calls.append(server)
    )
    result = CliRunner().invoke(app, ["web", "--port", "0"])
    assert result.exit_code == 0, result.output
    assert calls[0].config.app.state.store.root == default_root()


def test_serve_command_prints_the_server_address(monkeypatch):
    """serve 要把服务地址打出来 —— 串口设备路径只有服务端自己知道。"""

    class FakeServer:
        address = "serial:///dev/pts/7"

    def fake_run(transport, host, port, role, on_ready=None):
        assert transport == "serial"
        assert on_ready is not None
        on_ready(FakeServer())

    monkeypatch.setattr("icsgen.server.modbus_server.run_modbus_server", fake_run)
    result = runner.invoke(app, ["serve", "--transport", "serial"])
    assert result.exit_code == 0, result.output
    assert "serial:///dev/pts/7" in result.stdout


def test_serve_rejects_a_client_role_on_serial():
    """串口只实现 plc 角色 —— 错误要友好，不能是一屏 traceback。"""
    result = runner.invoke(app, ["serve", "--transport", "serial", "--role", "client"])
    assert result.exit_code == 2, result.output
    assert "plc" in result.output
    assert "Traceback" not in result.output


def test_serve_rejects_a_protocol_without_a_server():
    """serve 收了 --protocol 却只起 Modbus 服务端 —— 别的协议必须明确报错。"""
    result = runner.invoke(app, ["serve", "--protocol", "enip"])
    assert result.exit_code != 0
    assert "暂无服务端实现" in result.output
