"""页面渲染：工作台、记录页与生成详情。"""

import time
from pathlib import Path

from fastapi.testclient import TestClient

import icsgen.web
from icsgen.web.app import create_app


def _client(tmp_path):
    return TestClient(create_app(tmp_path))


def _generate(client, count=1, dataset_name=""):
    payload = {
        "name": "页面配置",
        "dataset_name": dataset_name,
        "protocol": "modbus",
        "transport": {"kind": "tcp"},
        "operations": [
            {
                "op": "modbus.read_holding_registers",
                "variant": "normal",
                "params": {"start_addr": 0, "quantity": 3},
                "count": count,
            }
        ],
    }
    config_id = client.post("/api/configs", json=payload).json()["id"]
    generation_id = client.post(
        "/api/generations", json={"config_id": config_id, "mode": MODE_SYNTHETIC}
    ).json()["generation_id"]
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        detail = client.get(f"/api/generations/{generation_id}").json()
        if detail["status"] != "running":
            break
        time.sleep(0.05)
    return generation_id


def test_workbench_lists_protocol_and_operations(tmp_path):
    client = _client(tmp_path)
    body = client.get("/").text
    assert "modbus" in body
    assert "41 个操作类型" in body
    assert "/static/app.js" in body


def test_workbench_transport_options_come_from_api(tmp_path):
    """传输选项来自 API 给出的传输种类，不能按协议名硬编码（spec §2.2）。"""
    client = _client(tmp_path)
    protocols = {item["name"]: item for item in client.get("/api/protocols").json()}
    kinds = protocols["modbus"]["transports"]
    assert kinds == ["tcp", "serial"]
    body = client.get("/").text
    assert 'data-transports="{}"'.format(",".join(kinds)) in body

    # 脚本必须从 API 给出的属性取传输种类，而不是按协议名硬编码 ——
    # 只断言页面属性的话，脚本里再写一遍协议名分支也照样能过。
    script = (Path(icsgen.web.__file__).parent / "static" / "app.js").read_text(
        encoding="utf-8"
    )
    assert "dataset.transports" in script
    # 脚本里不得出现协议名、传输种类名或十六进制字面量 —— 一律走 API 返回的
    # catalog（spec §7：新增协议时 Web 层不改代码）。这条是「纯 Python 约束下
    # 能给 JS 的最强防护」：JS 没有行为测试，只能钉住它不硬编码协议事实。
    for literal in ("modbus", "serial", "0x"):
        assert literal not in script, literal


def test_records_page_shows_saved_config(tmp_path):
    client = _client(tmp_path)
    payload = {
        "name": "记录里的配置",
        "protocol": "modbus",
        "transport": {"kind": "tcp"},
        "operations": [
            {
                "op": "modbus.read_holding_registers",
                "variant": "normal",
                "params": {"quantity": 3},
                "count": 4,
            }
        ],
    }
    client.post("/api/configs", json=payload)
    body = client.get("/records").text
    assert "记录里的配置" in body
    assert "不可修改" in body


def test_generation_page_offers_archive_but_not_frame_downloads(tmp_path):
    """页面只提供 zip 归档下载，不再提供单帧 .bin / .hex 下载。"""
    client = _client(tmp_path)
    generation_id = _generate(client)
    body = client.get(f"/generations/{generation_id}").text
    assert "modbus.read_holding_registers" in body
    assert "archive.zip" in body
    # 没有任何指帧文件下载路由的链接
    assert "/download/" not in body
    assert ".hex\"" not in body


def test_generation_page_has_pcap_preview(tmp_path):
    """生成成功后页面要带 pcap 预览区与产物行（id 靠 data-artifact 传给 JS）。"""
    client = _client(tmp_path)
    generation_id = _generate(client)
    body = client.get(f"/generations/{generation_id}").text
    assert "pcap 预览" in body
    assert 'id="pcap-sessions"' in body
    # 产物行用 data-artifact 携原始 id（含 #），不靠 href 编码
    assert 'data-artifact="modbus.read_holding_registers#001"' in body


def test_generation_page_shows_dataset_name(tmp_path):
    """数据包命名要在生成页上可见。"""
    client = _client(tmp_path)
    generation_id = _generate(client, dataset_name="压测数据集")
    body = client.get(f"/generations/{generation_id}").text
    assert "数据包" in body
    assert "压测数据集" in body


def test_generation_page_shows_progress_while_running(tmp_path):
    """生成进行中时，页面要显示进度条。"""
    client = _client(tmp_path)
    store = client.app.state.store
    store.append_event(
        {
            "type": "generation_started",
            "generation_id": "gen_running",
            "config_id": "cfg_1",
            "config_name": "进行中的配置",
            "created_at": "t0",
            "output_dir": str(store.generation_dir("gen_running")),
        }
    )
    body = client.get("/generations/gen_running").text
    assert "progress" in body


# ================= live 流水线面板与字节来源 =================

from icsgen.generator import DEFAULT_MODE, MODE_LIVE, MODE_SYNTHETIC  # noqa: E402
from icsgen.live import topology as live_topology  # noqa: E402


def test_workbench_offers_both_pipelines(tmp_path):
    client = _client(tmp_path)
    body = client.get("/").text
    assert "生成流水线" in body
    assert 'id="mode"' in body
    assert f'<option value="{MODE_SYNTHETIC}"' in body
    assert f'<option value="{MODE_LIVE}"' in body
    assert f"跟随默认（{DEFAULT_MODE}）" in body


def test_workbench_disables_live_when_the_probe_fails(tmp_path, monkeypatch):
    """环境不够时 live 选项直接禁用，页面先把话说清。"""
    monkeypatch.setattr(live_topology, "unavailable_reason", lambda: "需要 root 权限")
    client = _client(tmp_path)
    body = client.get("/").text
    assert "live 不可用：需要 root 权限" in body
    assert "构造流水线（synthetic）不受影响" in body
    assert f'<option value="{MODE_LIVE}" disabled>' in body


def test_workbench_lists_real_endpoints_when_live_is_up(tmp_path, monkeypatch):
    monkeypatch.setattr(live_topology, "unavailable_reason", lambda: None)
    monkeypatch.setattr(live_topology, "tcpdump_available", lambda: False)
    client = _client(tmp_path)
    body = client.get("/").text
    assert "live 可用" in body
    assert "modbus" in body
    # 没 tcpdump 时要告知只能改用 sniffer 后端
    assert "只能用 sniffer" in body
    assert f'<option value="{MODE_LIVE}" disabled>' not in body


def test_records_page_lists_the_pipeline(tmp_path):
    client = _client(tmp_path)
    _generate(client)
    body = client.get("/records").text
    assert "流水线" in body
    assert f"<td>{MODE_SYNTHETIC}</td>" in body


def test_records_page_marks_legacy_generations(tmp_path):
    """流水线上线前的旧记录没有 mode，渲染成占位符而不是空列。"""
    client = _client(tmp_path)
    store = client.app.state.store
    store.append_event(
        {
            "type": "generation_started",
            "generation_id": "gen_legacy",
            "config_id": "cfg_1",
            "config_name": "旧配置",
            "created_at": "t0",
            "output_dir": str(store.generation_dir("gen_legacy")),
        }
    )
    body = client.get("/records").text
    assert "gen_legacy" in body
    # 数据包名与流水线都缺：两个连着的占位符，而不是把流水线列留空
    collapsed = "".join(body.split())
    assert "<td>-</td><td>-</td>" in collapsed


def test_generation_page_shows_pipeline_and_provenance(tmp_path):
    client = _client(tmp_path)
    generation_id = _generate(client)
    body = client.get(f"/generations/{generation_id}").text
    assert f"流水线：{MODE_SYNTHETIC}" in body
    assert "字节来源" in body
    assert f"<td>{MODE_SYNTHETIC}</td>" in body


def test_workbench_script_sends_the_selected_pipeline(tmp_path):
    """页面有 #mode 下拉还得真送出去 —— JS 没有行为测试，只能钉源码。"""
    script = (Path(icsgen.web.__file__).parent / "static" / "app.js").read_text(
        encoding="utf-8"
    )
    assert 'getElementById("mode")' in script
    assert "mode: modeSelect" in script
