"""Web 服务层：协议查询、配置保存、生成调度与产物预览。"""

import json
import threading
import time

import pytest

from icsgen.spec.loader import ScenarioError
from icsgen.web.models import ConfigPayload, OperationInput
from icsgen.web.service import (
    AlreadyGenerated,
    MAX_COUNT_PER_OPERATION,
    MAX_TOTAL_COUNT,
    NotFound,
    WebError,
    GenerationService,
    _percent,
    artifact_detail,
    build_scenario,
    generation_detail,
    list_operations,
    list_pcap_sessions,
    list_protocols,
    live_preflight_error,
    live_status,
    preview_pcap,
    resolve_dataset_name,
    resolve_mode,
    save_config,
)
from icsgen.web.store import WebStore


def _payload(count=1, op="modbus.read_holding_registers"):
    return ConfigPayload(
        name="测试配置",
        protocol="modbus",
        transport={"kind": "tcp"},
        operations=[
            OperationInput(op=op, variant="normal", params={"start_addr": 0, "quantity": 3}, count=count)
        ],
    )


def _wait(generation_id, service, timeout=20.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        detail = generation_detail(service.store, service, generation_id)
        if detail["status"] != "running":
            return detail
        time.sleep(0.05)
    raise AssertionError("生成超时")


def test_list_protocols_reports_catalog_stats():
    protocols = {item["name"]: item for item in list_protocols()}
    assert protocols["modbus"]["operation_count"] == 41
    assert protocols["modbus"]["coverage_count"] == 192
    assert protocols["enip"]["operation_count"] == 48
    assert protocols["enip"]["coverage_count"] == 112


def test_list_operations_exposes_params_schema():
    operations = list_operations("modbus")
    assert len(operations) == 41
    entry = next(o for o in operations if o["name"] == "modbus.read_holding_registers")
    assert entry["func_code"] == 3
    assert entry["variants"] == ["normal", "boundary", "exception"]
    assert entry["params"]["quantity"]["maximum"] == 125


def test_list_operations_unknown_protocol_raises():
    with pytest.raises(KeyError):
        list_operations("cip")


def test_save_config_records_selection(tmp_path):
    store = WebStore(tmp_path)
    record = save_config(store, _payload(count=5))
    assert record["id"].startswith("cfg_")
    assert record["operations"][0]["count"] == 5
    assert store.get_config(record["id"])["name"] == "测试配置"


def test_save_config_rejects_unknown_operation(tmp_path):
    store = WebStore(tmp_path)
    with pytest.raises(ScenarioError) as info:
        save_config(store, _payload(op="modbus.nope"))
    assert "不存在操作" in str(info.value)


def test_save_config_rejects_bad_param(tmp_path):
    store = WebStore(tmp_path)
    payload = ConfigPayload(
        name="坏参数",
        protocol="modbus",
        transport={"kind": "tcp"},
        operations=[OperationInput(op="modbus.read_holding_registers", params={"quantity": 9999})],
    )
    with pytest.raises(ScenarioError) as info:
        save_config(store, payload)
    assert "参数校验失败" in str(info.value)


def test_save_config_rejects_count_over_limit(tmp_path):
    store = WebStore(tmp_path)
    with pytest.raises(WebError, match="超过单操作上限"):
        save_config(store, _payload(count=MAX_COUNT_PER_OPERATION + 1))


def test_save_config_rejects_unknown_transport_field(tmp_path):
    """传输配置里的未知字段要在保存时就报错（复审 F-2）。

    报错要发生在写账本之前：配置记录一旦落进只追加的账本就删不掉，
    而且「只能生成一次」的名额会被占掉 —— 用户将无法重试这条配置。
    """
    store = WebStore(tmp_path)
    payload = _payload()
    payload.transport = {"kind": "tcp", "bogus_key": 1}
    with pytest.raises(WebError) as info:
        save_config(store, payload)
    assert "bogus_key" in str(info.value)
    assert "未知字段" in str(info.value)
    # 账本里不能留下这条记录
    assert store.list_configs() == []


def test_save_config_checks_count_before_unknown_operation(tmp_path):
    """数量检查要排在操作存在性检查之前（复审 F-4）。

    数量是表单级的粗粒度检查（用户填错），操作名是下拉选出来的（不会错）。
    """
    store = WebStore(tmp_path)
    with pytest.raises(WebError) as info:
        save_config(store, _payload(count=99999, op="modbus.does_not_exist"))
    message = str(info.value)
    assert "超过单操作上限" in message
    assert "不存在操作" not in message


def test_save_config_rejects_total_over_limit(tmp_path):
    store = WebStore(tmp_path)
    payload = ConfigPayload(
        name="太多",
        protocol="modbus",
        transport={"kind": "tcp"},
        operations=[
            OperationInput(op="modbus.read_holding_registers", count=MAX_COUNT_PER_OPERATION)
            for _ in range(MAX_TOTAL_COUNT // MAX_COUNT_PER_OPERATION + 1)
        ],
    )
    with pytest.raises(WebError, match="超过总量上限"):
        save_config(store, payload)


def test_percent_converts_two_phase_progress():
    """进度换算：构建阶段 0–85，写盘阶段 85，完成 100（spec §10.2）。"""
    assert _percent(0, 10, "building") == 0.0
    assert _percent(5, 10, "building") == 42.5
    assert _percent(10, 10, "building") == 85.0
    assert _percent(10, 10, "writing") == 85.0
    assert _percent(10, 10, "done") == 100.0
    assert _percent(0, 0, "building") == 0.0


def test_build_scenario_expands_count(tmp_path):
    scenario = build_scenario(
        {
            "name": "x",
            "transport": {"kind": "tcp"},
            "operations": [{"op": "modbus.read_holding_registers", "count": 3}],
        }
    )
    assert len(scenario.operations) == 3
    assert all(op.op == "modbus.read_holding_registers" for op in scenario.operations)


def test_generation_produces_artifacts(tmp_path):
    store = WebStore(tmp_path)
    service = GenerationService(store)
    config = save_config(store, _payload(count=3))
    started = service.start(config["id"], MODE_SYNTHETIC)
    detail = _wait(started["generation_id"], service)
    assert detail["status"] == "succeeded"
    assert detail["artifact_count"] == 3
    assert len(detail["artifacts"]) == 3
    assert detail["percent"] == 100.0


def test_generation_packet_count_matches_real_pcap_packets(tmp_path):
    """事件里的包数要是 pcap 里的真实包数，不是「产物自己的帧数」之和。

    TCP 会话含握手 3 包与挥手 4 包：pcap_frame_count 按规格 §6 只数产物
    自己的帧，因此按它求和会少报 7 —— 页面上「包数」显示 2，实际 pcap 里
    有 9 包。
    """
    from scapy.all import rdpcap

    store = WebStore(tmp_path)
    service = GenerationService(store)
    config = save_config(store, _payload(count=1))
    started = service.start(config["id"], MODE_SYNTHETIC)
    detail = _wait(started["generation_id"], service)
    assert detail["status"] == "succeeded"

    generation_dir = store.generation_dir(started["generation_id"])
    real_packets = 0
    for pcap in generation_dir.rglob("session.pcap"):
        real_packets += len(rdpcap(str(pcap)))
    # 一次操作：握手 3 + 数据 2 + 挥手 4
    assert real_packets == 9

    event = next(
        item
        for item in store.list_events()
        if item.get("type") == "generation_succeeded"
    )
    assert event["packet_count"] == real_packets


def test_generation_cannot_run_twice_for_same_config(tmp_path):
    store = WebStore(tmp_path)
    service = GenerationService(store)
    config = save_config(store, _payload())
    started = service.start(config["id"], MODE_SYNTHETIC)
    _wait(started["generation_id"], service)
    with pytest.raises(AlreadyGenerated):
        service.start(config["id"], MODE_SYNTHETIC)


def test_generation_of_unknown_config_raises(tmp_path):
    service = GenerationService(WebStore(tmp_path))
    with pytest.raises(NotFound):
        service.start("cfg_nope")


def test_artifact_detail_decodes_request_and_response(tmp_path):
    store = WebStore(tmp_path)
    service = GenerationService(store)
    config = save_config(store, _payload())
    started = service.start(config["id"], MODE_SYNTHETIC)
    detail = _wait(started["generation_id"], service)
    artifact_id = detail["artifacts"][0]["id"]
    info = artifact_detail(store, started["generation_id"], artifact_id)
    # MBAP 头：事务 id（首条交互为 0）+ 协议 id（恒为 0）
    assert info["request"]["hex"].startswith("00 00 00 00")
    assert info["response"] is not None
    assert info["request"]["view"]["fields"]


def test_artifact_detail_unknown_artifact_raises(tmp_path):
    store = WebStore(tmp_path)
    service = GenerationService(store)
    config = save_config(store, _payload())
    started = service.start(config["id"], MODE_SYNTHETIC)
    _wait(started["generation_id"], service)
    with pytest.raises(NotFound):
        artifact_detail(store, started["generation_id"], "nope")


def test_startup_recovers_orphan_generations(tmp_path):
    """进程重启后，「有 started 无终态」的生成要补一条 failed（spec §10.3）。"""
    store = WebStore(tmp_path)
    store.append_event({
        "type": "generation_started", "generation_id": "gen_1",
        "config_id": "cfg_1", "config_name": "配置", "created_at": "t0",
        "output_dir": str(store.generation_dir("gen_1")),
    })
    GenerationService(store)  # 构造即触发启动恢复
    generation = store.list_generations()[0]
    assert generation["status"] == "failed"
    assert "重启" in generation["error"]


def test_second_instance_does_not_mark_live_generation_failed(tmp_path):
    """另一个服务进程在跑时，本进程不能把它的在跑任务判成孤儿（spec §10.3）。

    flock 的锁按 open file description 算 —— 同一进程里第二次 open 同一个
    锁文件会拿到另一个 description，因此第二个实例同样拿不到锁。这个场景
    在单进程内就能复现，不需要真的起子进程。
    """
    first = GenerationService(WebStore(tmp_path))   # 第一个实例：拿到锁
    store = WebStore(tmp_path)
    store.append_event({
        "type": "generation_started", "generation_id": "gen_live",
        "config_id": "cfg_1", "config_name": "配置", "created_at": "t0",
        "output_dir": str(store.generation_dir("gen_live")),
    })
    second = GenerationService(store)                # 第二个实例：拿不到锁
    assert first.owner_lock.acquired is True
    assert second.owner_lock.acquired is False
    generation = store.list_generations()[0]
    assert generation["status"] == "running"
    assert generation["error"] is None


def test_orphan_recovery_runs_after_owner_releases_the_lock(tmp_path):
    """所有者退出（释放锁）后，新实例要执行启动孤儿恢复（spec §10.3）。"""
    store = WebStore(tmp_path)
    owner = GenerationService(store)
    store.append_event({
        "type": "generation_started", "generation_id": "gen_1",
        "config_id": "cfg_1", "config_name": "配置", "created_at": "t0",
        "output_dir": str(store.generation_dir("gen_1")),
    })
    owner.owner_lock.release()          # 模拟原来的进程退出了
    GenerationService(store)            # 新实例拿到锁 → 执行孤儿恢复
    generation = store.list_generations()[0]
    assert generation["status"] == "failed"
    assert "重启" in generation["error"]


def test_save_config_rejects_unknown_protocol(tmp_path):
    """未注册协议要报 NotFound —— HTTP 层映射成 404（spec §12）。"""
    store = WebStore(tmp_path)
    payload = ConfigPayload(
        name="未知协议",
        protocol="cip",
        transport={"kind": "tcp"},
        operations=[OperationInput(op="modbus.read_holding_registers")],
    )
    with pytest.raises(NotFound, match="未注册协议"):
        save_config(store, payload)


def test_failed_generation_does_not_report_full_progress(tmp_path):
    """失败的生成不能显示 100% 进度（重启后没有内存任务，只能靠事件折叠出的状态）。"""
    store = WebStore(tmp_path)
    store.append_event({
        "type": "generation_started", "generation_id": "gen_1",
        "config_id": "cfg_1", "config_name": "配置", "created_at": "t0",
        "output_dir": str(store.generation_dir("gen_1")),
    })
    service = GenerationService(store)  # 触发孤儿恢复 → 标记为 failed
    detail = generation_detail(store, service, "gen_1")
    assert detail["status"] == "failed"
    assert detail["phase"] == "failed"
    assert detail["percent"] == 0.0


def test_concurrent_start_generates_config_only_once(tmp_path, monkeypatch):
    """并发发起同一个配置的生成，只能成功一次（spec §6.3 / §12 的 409）。

    把「读守卫」这一拍拉长，让竞态必现 —— 不靠线程调度的运气。
    """
    original_lookup = WebStore.generation_for_config

    def slow_lookup(self, config_id):
        # 拉长「读到 None」与「追加 started 事件」之间的窗口：
        # 没有互斥时，8 个线程必然同时读到 None；加了锁则被串行化，
        # 只有第一个读到 None，其余读到已存在的生成。
        #
        # sleep 必须放在「读完」之后而不是之前：放在之前只是把 8 个线程的
        # 读操作对齐到同一时刻，可读→追加之间仍是微秒级窗口 —— 某个线程
        # 若被调度推迟到别人追加之后才去读，就会看到已存在的生成而误判成
        # 「守卫生效」，竞态被漏过去（实测约 3 成漏报）。
        # 放在读完之后，8 个线程必然全部先读到 None，再各自进入追加，
        # 窗口大到必然被撞上（实测 40/40 检出）。
        result = original_lookup(self, config_id)
        time.sleep(0.05)
        return result

    monkeypatch.setattr(WebStore, "generation_for_config", slow_lookup)

    def fake_build_dataset(scenario, adapter, root, name=None, on_progress=None, **options):
        # service 会往下传 mode / tag / 抓包后端，桩一律吞掉：这一条用例考的是
        # 「同一个配置的并发只放行一次」，不是流水线参数。
        (root / "manifest.json").write_text(
            json.dumps({"artifacts": []}), encoding="utf-8"
        )
        if on_progress is not None:
            on_progress(1, 1)
        return root

    monkeypatch.setattr("icsgen.web.service.build_dataset", fake_build_dataset)
    store = WebStore(tmp_path)
    record = save_config(store, _payload(count=1))
    service = GenerationService(store)
    workers = 8
    barrier = threading.Barrier(workers)
    succeeded: list[str] = []
    rejected: list[str] = []

    def worker() -> None:
        barrier.wait()
        try:
            result = service.start(record["id"], MODE_SYNTHETIC)
        except AlreadyGenerated as exc:
            rejected.append(str(exc))
        else:
            succeeded.append(result["generation_id"])

    threads = [threading.Thread(target=worker) for _ in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=20)

    assert len(succeeded) == 1
    assert len(rejected) == workers - 1
    started = [
        event
        for event in store.list_events()
        if event.get("type") == "generation_started"
    ]
    assert len(started) == 1


def test_success_event_is_appended_after_phase_is_done(tmp_path, monkeypatch):
    """账本追加 succeeded 事件的那一刻，内存里的 phase 必须是 done。

    否则页面会显示「状态成功、进度 85%」—— 写盘其实早就完成了。
    """
    store = WebStore(tmp_path)
    service = GenerationService(store)
    config = save_config(store, _payload(count=1))
    observed: list[str] = []
    original_append = WebStore.append_event

    def spy(self, event):
        if event.get("type") == "generation_succeeded":
            observed.append(service.state(event["generation_id"])["phase"])
        return original_append(self, event)

    monkeypatch.setattr(WebStore, "append_event", spy)
    started = service.start(config["id"], MODE_SYNTHETIC)
    _wait(started["generation_id"], service)
    assert observed == ["done"]


def test_failed_generation_reports_zero_percent(tmp_path):
    """失败的生成进度是 0 —— 不能按已完成的交互数报个半截进度。"""
    assert _percent(3, 10, "failed") == 0.0
    assert _percent(0, 0, "failed") == 0.0


def test_list_operations_does_not_expose_cached_params():
    """拿到的 params 是副本 —— 改它不能污染进程内缓存的 catalog（增量 1 的 lru_cache）。"""
    first = list_operations("modbus")
    first[0]["params"]["quantity"]["maximum"] = 999
    second = list_operations("modbus")
    assert second[0]["params"]["quantity"]["maximum"] != 999


def test_save_config_rejects_invalid_session_mode(tmp_path):
    """非法会话形态要在写账本之前报错 —— 记录落盘就删不掉了。"""
    store = WebStore(tmp_path)
    payload = ConfigPayload(
        name="非法形态",
        transport={"kind": "tcp", "session": "bogus"},
        operations=[OperationInput(op="modbus.read_holding_registers", count=1)],
    )
    with pytest.raises(WebError) as excinfo:
        save_config(store, payload)
    assert "bogus" in str(excinfo.value)
    assert store.list_configs() == []


def test_save_config_rejects_unknown_transport_kind(tmp_path):
    """非法传输种类同样要在写账本之前报错。"""
    store = WebStore(tmp_path)
    payload = ConfigPayload(
        name="非法种类",
        transport={"kind": "carrier-pigeon"},
        operations=[OperationInput(op="modbus.read_holding_registers", count=1)],
    )
    with pytest.raises(WebError) as excinfo:
        save_config(store, payload)
    assert "carrier-pigeon" in str(excinfo.value)
    assert store.list_configs() == []


def test_save_config_stores_dataset_name(tmp_path):
    store = WebStore(tmp_path)
    payload = _payload()
    payload.dataset_name = "压测数据集"
    record = save_config(store, payload)
    assert record["dataset_name"] == "压测数据集"


def test_save_config_rejects_dataset_name_with_path(tmp_path):
    """数据包命名含路径分隔符时要拒绝，不能落进只追加账本。"""
    store = WebStore(tmp_path)
    payload = _payload()
    payload.dataset_name = "a/b"
    with pytest.raises(WebError, match="数据包命名"):
        save_config(store, payload)
    assert store.list_configs() == []


def test_resolve_dataset_name_fallback_chain():
    assert resolve_dataset_name({"dataset_name": "x", "name": "y"}, "gen_1") == "x"
    assert resolve_dataset_name({"name": "y"}, "gen_1") == "y"
    assert resolve_dataset_name({}, "gen_1") == "gen_1"


def test_generation_uses_dataset_name_in_manifest(tmp_path):
    store = WebStore(tmp_path)
    service = GenerationService(store)
    payload = _payload(count=1)
    payload.dataset_name = "命名数据集"
    config = save_config(store, payload)
    started = service.start(config["id"], MODE_SYNTHETIC)
    _wait(started["generation_id"], service)
    manifest = json.loads(
        (store.generation_dir(started["generation_id"]) / "manifest.json").read_text(
            encoding="utf-8"
        )
    )
    assert manifest["dataset"] == "命名数据集"
    generation = store.list_generations()[0]
    assert generation["dataset_name"] == "命名数据集"


def test_list_pcap_sessions_and_preview(tmp_path):
    store = WebStore(tmp_path)
    service = GenerationService(store)
    config = save_config(store, _payload(count=1))
    started = service.start(config["id"], MODE_SYNTHETIC)
    _wait(started["generation_id"], service)
    generation_id = started["generation_id"]

    sessions = list_pcap_sessions(store, generation_id)
    assert sessions
    session = sessions[0]["session"]
    preview = preview_pcap(store, generation_id, session)
    assert preview["session"] == session
    # 一次 TCP 交互：握手 3 + 数据 2 + 挥手 4
    assert preview["total"] == 9
    assert preview["packets"][0]["summary"]


def test_preview_pcap_rejects_traversal(tmp_path):
    store = WebStore(tmp_path)
    service = GenerationService(store)
    config = save_config(store, _payload(count=1))
    started = service.start(config["id"], MODE_SYNTHETIC)
    _wait(started["generation_id"], service)
    with pytest.raises(NotFound):
        preview_pcap(store, started["generation_id"], "../../events")


# ================= live 流水线（模式 / 前置探测 / netns 隔离）=================

from icsgen.generator import DEFAULT_MODE, MODE_LIVE, MODE_SYNTHETIC  # noqa: E402
from icsgen.live import endpoint as live_endpoint  # noqa: E402
from icsgen.live import topology as live_topology  # noqa: E402
from icsgen.live.errors import LiveUnavailableError  # noqa: E402


def _scenario_with(variant, kind="tcp"):
    """一条 modbus 操作的场景，变体可指定（malformed 是唯一不走 live 的那档）。"""
    return build_scenario(
        {
            "name": "x",
            "transport": {"kind": kind},
            "operations": [{"op": "modbus.read_holding_registers", "variant": variant}],
        }
    )


def _stub_build(monkeypatch, error=None):
    """把 build_dataset 换成桩：记参数、补一份最小 manifest，不真跑流水线。"""
    calls = []

    def stub(scenario, adapter, root, name=None, on_progress=None, **options):
        calls.append(options)
        if error is not None:
            raise error
        root.mkdir(parents=True, exist_ok=True)
        (root / "manifest.json").write_text(
            json.dumps({"artifacts": [], "sessions": {}}), encoding="utf-8"
        )
        return root

    monkeypatch.setattr("icsgen.web.service.build_dataset", stub)
    return calls


def test_resolve_mode_follows_the_library_default():
    assert resolve_mode(None) == DEFAULT_MODE
    assert resolve_mode("") == DEFAULT_MODE
    assert resolve_mode("   ") == DEFAULT_MODE
    assert resolve_mode(MODE_LIVE) == MODE_LIVE


def test_resolve_mode_rejects_an_unknown_pipeline():
    with pytest.raises(WebError, match="生成模式"):
        resolve_mode("telepathy")


def test_live_status_reports_what_the_probe_found(monkeypatch):
    monkeypatch.setattr(live_topology, "unavailable_reason", lambda: None)
    status = live_status()
    assert status["available"] is True
    assert status["reason"] is None
    assert status["default_mode"] == DEFAULT_MODE
    assert status["modes"] == [MODE_SYNTHETIC, MODE_LIVE]
    assert status["backends"] == list(live_topology.CAPTURE_BACKENDS)
    # 12 个协议都已铺上真实对端：登记表里少一个就是某协议的端点没被导入
    assert len(status["protocols"]) == 12
    assert "modbus" in status["protocols"]


def test_live_status_names_the_blocker(monkeypatch):
    monkeypatch.setattr(
        live_topology, "unavailable_reason", lambda: "建 netns 需要 root"
    )
    status = live_status()
    assert status["available"] is False
    assert status["reason"] == "建 netns 需要 root"


def test_a_malformed_only_scenario_needs_no_topology(monkeypatch):
    """全 malformed 的场景 runner 会整份走构造，不必有 netns 权限。"""
    monkeypatch.setattr(live_topology, "unavailable_reason", lambda: "缺 root")
    assert live_preflight_error(_scenario_with("malformed"), "modbus") is None


def test_preflight_reports_a_missing_topology(monkeypatch):
    monkeypatch.setattr(live_topology, "unavailable_reason", lambda: "缺 root")
    reason = live_preflight_error(_scenario_with("normal"), "modbus")
    assert reason is not None
    assert "无法建立 live 拓扑" in reason and "缺 root" in reason


def test_preflight_reports_a_protocol_without_an_endpoint(monkeypatch):
    def refuse(name, transport):
        raise LiveUnavailableError(f"协议 {name!r} 的 live 对端不覆盖传输 {transport!r}")

    monkeypatch.setattr(live_topology, "unavailable_reason", lambda: None)
    monkeypatch.setattr(live_endpoint, "require_endpoint_factory", refuse)
    reason = live_preflight_error(_scenario_with("normal"), "modbus")
    assert reason is not None
    assert "不覆盖传输" in reason


def test_preflight_passes_for_a_registered_endpoint(monkeypatch):
    monkeypatch.setattr(live_topology, "unavailable_reason", lambda: None)
    assert live_preflight_error(_scenario_with("normal"), "modbus") is None


def test_a_blocked_live_request_does_not_burn_the_config(tmp_path, monkeypatch):
    """配置只能生成一次：注定跑不起来的 live 请求不能把名额占掉。"""
    monkeypatch.setattr(
        live_topology, "unavailable_reason", lambda: "建 netns 需要 root"
    )
    store = WebStore(tmp_path)
    service = GenerationService(store)
    config = save_config(store, _payload())
    with pytest.raises(WebError, match="跑不了 live"):
        service.start(config["id"], MODE_LIVE)
    assert store.list_generations() == []
    # 名额还在：换构造流水线照样能生成
    _stub_build(monkeypatch)
    assert service.start(config["id"], MODE_SYNTHETIC)["status"] == "running"


def test_start_records_the_pipeline(tmp_path, monkeypatch):
    _stub_build(monkeypatch)
    store = WebStore(tmp_path)
    service = GenerationService(store)
    config = save_config(store, _payload())
    started = service.start(config["id"], MODE_SYNTHETIC)
    assert started["mode"] == MODE_SYNTHETIC
    detail = _wait(started["generation_id"], service)
    assert detail["mode"] == MODE_SYNTHETIC
    event = next(
        item
        for item in store.list_events()
        if item.get("type") == "generation_started"
    )
    assert event["mode"] == MODE_SYNTHETIC


def test_an_untouched_request_uses_the_default_pipeline(tmp_path, monkeypatch):
    calls = _stub_build(monkeypatch)
    store = WebStore(tmp_path)
    service = GenerationService(store)
    config = save_config(store, _payload())
    started = service.start(config["id"])
    assert started["mode"] == DEFAULT_MODE
    _wait(started["generation_id"], service)
    assert calls[0]["mode"] == DEFAULT_MODE


def test_live_generation_gets_its_own_netns_tag(tmp_path, monkeypatch):
    """并发生成的 netns 必须隔离：tag 用生成 id，接口名才不撞。"""
    calls = _stub_build(monkeypatch)
    store = WebStore(tmp_path)
    service = GenerationService(store)
    config = save_config(store, _payload())
    monkeypatch.setattr(live_topology, "unavailable_reason", lambda: None)
    started = service.start(config["id"], MODE_LIVE)
    _wait(started["generation_id"], service)
    assert calls[0]["mode"] == MODE_LIVE
    assert calls[0]["tag"] == started["generation_id"]


def test_a_live_failure_is_recorded_instead_of_falling_back(tmp_path, monkeypatch):
    """起跑后才发现跑不下去（netns 撞名之类）要落成失败事件，不悄悄重跑构造。"""
    calls = _stub_build(
        monkeypatch, error=LiveUnavailableError("veth 名字撞上了")
    )
    store = WebStore(tmp_path)
    service = GenerationService(store)
    config = save_config(store, _payload())
    monkeypatch.setattr(live_topology, "unavailable_reason", lambda: None)
    started = service.start(config["id"], MODE_LIVE)
    detail = _wait(started["generation_id"], service)
    assert detail["status"] == "failed"
    assert "veth 名字撞上了" in detail["error"]
    assert len(calls) == 1, "失败后不能自己再补一次构造生成"


def test_artifact_summaries_report_provenance(tmp_path):
    store = WebStore(tmp_path)
    service = GenerationService(store)
    config = save_config(store, _payload())
    started = service.start(config["id"], MODE_SYNTHETIC)
    detail = _wait(started["generation_id"], service)
    assert {item["provenance"] for item in detail["artifacts"]} == {MODE_SYNTHETIC}
