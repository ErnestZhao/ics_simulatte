"""Web 层的服务逻辑：协议查询、配置保存、生成调度、产物读取与预览。

这一层不 import FastAPI —— 业务逻辑可以脱离 HTTP 单独测试。
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
import uuid
from copy import deepcopy
from dataclasses import fields
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..generator import DEFAULT_MODE, MODE_LIVE, MODES, build_dataset
from ..protocols.base import BuildContext
from ..protocols.registry import (
    available_protocols,
    get_adapter,
    get_catalog,
    transport_kind,
)
from ..spec.loader import ScenarioOperationModel, validate_operations
from ..spec.model import Operation, Scenario, Variant
from ..transport.spec import TransportSpec
from .models import ConfigPayload, OperationInput
from .store import RootOwnerLock, WebStore

logger = logging.getLogger(__name__)

#: 单个操作的交互数量上限
MAX_COUNT_PER_OPERATION = 1000
#: 一次生成的总交互数量上限
MAX_TOTAL_COUNT = 5000


class WebError(ValueError):
    """Web 层请求不合法。"""


class NotFound(WebError):
    """目标不存在。"""


class AlreadyGenerated(WebError):
    """该配置已生成过。"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


#: 数据包命名的合法形态：单段安全文件名，不含路径分隔符与上跳。
#: 名字会进 manifest 的 dataset 字段与下载归档的文件名，必须钉死形态。
_DATASET_NAME = re.compile(r"^[\w\u4e00-\u9fff][\w\u4e00-\u9fff. -]{0,63}$")


def resolve_dataset_name(config: dict[str, Any], generation_id: str) -> str:
    """数据集展示名：优先 dataset_name，空则回落配置名，再回落生成 id。"""
    named = (config.get("dataset_name") or "").strip()
    if named:
        return named
    base = (config.get("name") or "").strip()
    return base or generation_id


def _validate_dataset_name(value: str) -> str:
    """校验数据包命名：允许留空；非空时必须是单段安全名字。"""
    value = (value or "").strip()
    if not value:
        return ""
    if not _DATASET_NAME.match(value):
        raise WebError(
            "数据包命名不合法：只能含中英文、数字、下划线、点、空格与连字符，"
            "不能以符号开头，也不能包含 / \\ 等路径字符"
        )
    return value


def resolve_mode(value: str | None) -> str:
    """请求里的生成模式：留空跟随库层默认，越界报请求错误。

    默认值只从 :data:`icsgen.generator.DEFAULT_MODE` 取，不在这一层写死：写死
    了，库层默认翻成 live 的那一刻页面就已经过时。
    """
    mode = (value or "").strip() or DEFAULT_MODE
    if mode not in MODES:
        raise WebError(f"生成模式 {mode!r} 不合法，可用：{list(MODES)}")
    return mode


def live_status() -> dict[str, Any]:
    """live 流水线现在能不能跑、缺什么、哪些协议已有对端。

    探测只做便宜检查（``ip`` 在不在、身份够不够、有没有 tcpdump），真建不
    下去仍由生成时的 :class:`icsgen.live.topology.LiveTopology` 兜住 —— 这里
    回答的是“能不能试着跑”，不是“一定跑得成”。

    ``icsgen.live`` 在函数内延迟 import：页面探测才把外部协议栈拉进来，
    只用构造路径的部署不会为它付导入开销（端点表自己会记忆，重复调用不贵）。
    """
    from ..live import endpoint as live_endpoint
    from ..live import topology as live_topology

    reason = live_topology.unavailable_reason()
    return {
        "available": reason is None,
        "reason": reason,
        "default_mode": DEFAULT_MODE,
        "modes": list(MODES),
        "backends": list(live_topology.CAPTURE_BACKENDS),
        "tcpdump": live_topology.tcpdump_available(),
        "protocols": live_endpoint.live_protocols(),
    }


def live_preflight_error(scenario: Scenario, protocol: str) -> str | None:
    """这份配置能不能起 live；不能就给一句缘故，能就给 ``None``。

    必须在**占掉生成名额之前**问：一份配置只能生成一次，一个注定跑不起来的
    live 请求如果放到后台线程里才炸，这条配置就白废了。

    全是 malformed 的场景不需要 netns 也不需要对端（runner 会整份走构造
    路径），因此不拦。
    """
    from ..generator import is_live_operation, transport_spec
    from ..live import endpoint as live_endpoint
    from ..live import topology as live_topology
    from ..live.errors import LiveError

    if not any(is_live_operation(op) for op in scenario.operations):
        return None
    reason = live_topology.unavailable_reason()
    if reason is not None:
        return f"无法建立 live 拓扑：{reason}"
    try:
        live_endpoint.require_endpoint_factory(protocol, transport_spec(scenario).kind)
    except LiveError as exc:
        return str(exc)
    return None


def list_protocols() -> list[dict[str, Any]]:
    """协议列表：名称、说明、传输、操作类型数与覆盖条目数。"""
    items = []
    for info in available_protocols():
        catalog = get_catalog(info.name)
        items.append(
            {
                "name": info.name,
                "summary": info.summary,
                # 给的是传输种类（tcp/serial），不是 catalog 里的传输名（tcp/rtu）——
                # 页面要回传的就是它，映射只应有一份，在注册表里。
                "transports": [transport_kind(name) for name in info.transports],
                "operation_count": catalog.count(),
                "coverage_count": catalog.coverage_count(),
            }
        )
    return items


def list_operations(protocol: str) -> list[dict[str, Any]]:
    """操作类型列表：名称、说明、功能码、可用变体与参数 schema。"""
    catalog = get_catalog(protocol)
    return [
        {
            "name": entry.name,
            "summary": entry.summary,
            "layout": entry.layout,
            "func_code": entry.func_code,
            "variants": list(entry.variants),
            "params": deepcopy(entry.params),
        }
        for entry in catalog.operations.values()
    ]


def _check_counts(operations: list[OperationInput]) -> None:
    """校验交互数量：单操作与总量各有上限。"""
    total = 0
    for index, item in enumerate(operations):
        if item.count < 1:
            raise WebError(f"第 {index} 条操作的交互数量必须不小于 1")
        if item.count > MAX_COUNT_PER_OPERATION:
            raise WebError(
                f"第 {index} 条操作的交互数量 {item.count} 超过单操作上限 "
                f"{MAX_COUNT_PER_OPERATION}"
            )
        total += item.count
    if total > MAX_TOTAL_COUNT:
        raise WebError(f"交互总数 {total} 超过总量上限 {MAX_TOTAL_COUNT}")


def save_config(store: WebStore, payload: ConfigPayload) -> dict[str, Any]:
    """保存一条配置记录。记录落盘后不可修改、不可删除。"""
    if not payload.operations:
        raise WebError("至少要选择一条操作")
    try:
        catalog = get_catalog(payload.protocol)
    except KeyError as exc:
        # KeyError 的消息里已经带上了可用协议列表（spec §12：提示可用协议列表）
        raise NotFound(str(exc)) from exc
    # 传输配置里出现未知字段时要在保存时就报错：配置记录一旦落进只追加的
    # 账本就删不掉了，而「只能生成一次」的名额也会被占掉 —— 用户将无法重试。
    # 字段集取自库层的 TransportSpec（唯一事实源），不另写一份白名单。
    known_transport_fields = {item.name for item in fields(TransportSpec)}
    unknown = sorted(set(payload.transport) - known_transport_fields)
    if unknown:
        raise WebError(f"传输配置里有未知字段：{'、'.join(unknown)}")
    # 传输配置要能被 TransportSpec 接受：非法取值在写账本之前就得拦住 ——
    # 配置记录一旦落进只追加的账本就删不掉了。取值集合仍只有传输层那一份，
    # 这里只是拿构造器验一遍，不另写白名单。
    try:
        raw = dict(payload.transport)
        kind = raw.pop("kind", "tcp")
        TransportSpec(kind=kind, **raw)
    except (TypeError, ValueError) as exc:
        raise WebError(f"传输配置不合法：{exc}") from exc
    items = []
    for index, item in enumerate(payload.operations):
        try:
            variant = Variant(item.variant)
        except ValueError as exc:
            raise WebError(f"第 {index} 条操作的变体 {item.variant!r} 不合法") from exc
        items.append(
            ScenarioOperationModel(op=item.op, params=item.params, variant=variant)
        )
    # 数量是表单级的粗粒度检查，参数是协议级的细粒度检查：界面上协议与
    # 操作类型是下拉选出来的（不可能填错），唯一可能填错的就是数量 ——
    # 所以数量先查，也省掉一次对全部操作的 schema 校验。
    _check_counts(payload.operations)
    validate_operations(catalog, items, context="提交的操作")
    dataset_name = _validate_dataset_name(payload.dataset_name)
    record = {
        "id": f"cfg_{uuid.uuid4().hex[:12]}",
        "name": payload.name,
        # 数据包命名（可留空）：生成时用作数据集名与归档文件名。
        "dataset_name": dataset_name,
        # 本期没有用户维度，字段位先占住，将来加用户不用改存储格式（spec §17）
        "owner": None,
        "protocol": payload.protocol,
        "transport": payload.transport,
        "operations": [item.model_dump() for item in payload.operations],
        "created_at": _now(),
    }
    return store.save_config(record)


def build_scenario(config: dict[str, Any]) -> Scenario:
    """把一条配置记录展开成场景：每个操作按 count 重复。"""
    operations: list[Operation] = []
    for item in config.get("operations", []):
        operation = Operation(
            op=item["op"],
            params=item.get("params", {}),
            variant=Variant(item.get("variant", "normal")),
        )
        for _ in range(int(item.get("count", 1))):
            operations.append(operation)
    return Scenario(
        name=config.get("name", "web"),
        transport=config.get("transport", {}),
        operations=tuple(operations),
    )


def recover_orphan_generations(store: WebStore) -> int:
    """把「有 started 无终态」的生成标记为失败（spec §10.3 的启动孤儿恢复）。

    进程重启后，之前在跑的任务不会自己结束 —— 账本里会留下只有
    generation_started、没有终态事件的生成。启动时补一条 failed 事件，
    仍然是追加写入，历史行不被修改。

    返回被标记的生成数。
    """
    orphans = [
        generation["id"]
        for generation in store.list_generations()
        if generation.get("status") == "running"
    ]
    for generation_id in orphans:
        store.append_event(
            {
                "type": "generation_failed",
                "generation_id": generation_id,
                "error": "服务重启导致生成中断",
                "finished_at": _now(),
            }
        )
    return len(orphans)


class GenerationService:
    """发起生成任务并跟踪进度。"""

    def __init__(self, store: WebStore) -> None:
        self.store = store
        self._jobs: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        # 启动孤儿恢复只由数据目录的所有者实例执行：另一个进程正在跑时，
        # 把它的在跑任务判成孤儿，会往只追加的账本里写一条永远删不掉的
        # 假失败（spec §10.3 的孤儿恢复只对「本进程重启」成立）。
        self.owner_lock = RootOwnerLock(store.root)
        if self.owner_lock.acquired:
            recover_orphan_generations(store)
        else:
            logger.warning(
                "数据目录 %s 已被另一个服务进程占用，本进程不执行启动孤儿恢复",
                store.root,
            )

    def start(self, config_id: str, mode: str | None = None) -> dict[str, Any]:
        """发起一次生成。同一配置只能生成一次。

        mode 留空跟随库层默认。选 live 时先做前置检查再落 started 事件：
        跑不起来的请求不能把唯一一次生成名额占掉。
        """
        config = self.store.get_config(config_id)
        if config is None:
            raise NotFound(f"配置记录 {config_id!r} 不存在")
        mode = resolve_mode(mode)
        scenario = build_scenario(config)
        # 守卫与「追加 started 事件」必须原子 —— 否则两个并发请求会同时
        # 通过检查，把同一份配置生成两次（spec §6.3 / §12 的 409）。
        with self._lock:
            existing = self.store.generation_for_config(config_id)
            if existing is not None:
                raise AlreadyGenerated(f"该配置已生成过（{existing}），不能重复生成")
            # 前置检查放在锁内、started 之前：409（已生成）比 422（环境不够）
            # 更先说清，而两者都必须比事件更早 —— 账本只追加，写早了收不回。
            if mode == MODE_LIVE:
                reason = live_preflight_error(scenario, config["protocol"])
                if reason is not None:
                    raise WebError(f"这份配置跑不了 live：{reason}")
            generation_id = f"gen_{uuid.uuid4().hex[:12]}"
            output_dir = self.store.generation_dir(generation_id)
            self.store.append_event(
                {
                    "type": "generation_started",
                    "generation_id": generation_id,
                    "config_id": config_id,
                    "config_name": config.get("name"),
                    "dataset_name": resolve_dataset_name(config, generation_id),
                    "mode": mode,
                    "output_dir": str(output_dir),
                    "created_at": _now(),
                }
            )
            job = {
                "generation_id": generation_id,
                "done": 0,
                "total": 0,
                "phase": "building",
                "mode": mode,
                "error": None,
            }
            self._jobs[generation_id] = job
        thread = threading.Thread(
            target=self._run,
            args=(config, scenario, generation_id, output_dir, job, mode),
            daemon=True,
        )
        thread.start()
        return {"generation_id": generation_id, "status": "running", "mode": mode}

    def _run(
        self,
        config: dict[str, Any],
        scenario: Scenario,
        generation_id: str,
        output_dir: Path,
        job: dict[str, Any],
        mode: str,
    ) -> None:
        started = time.monotonic()
        try:
            adapter = get_adapter(config["protocol"])

            def on_progress(done: int, total: int) -> None:
                job["done"] = done
                job["total"] = total
                if done >= total:
                    job["phase"] = "writing"

            build_dataset(
                scenario,
                adapter,
                output_dir,
                name=resolve_dataset_name(config, generation_id),
                on_progress=on_progress,
                mode=mode,
                # 一段生成一个 netns：并发跑多份时，共用同名拓扑会让两份
                # 抓包互相拆走对方的包（接口名是这里唯一的隔离手段）
                tag=generation_id,
            )
            manifest = json.loads(
                (output_dir / "manifest.json").read_text(encoding="utf-8")
            )
            sessions = manifest.get("sessions")
            if sessions is None:
                # 没有会话块的 manifest 来自握手特性之前 —— 那时 pcap 里只有
                # 产物自己的帧，按帧数求和就是真实包数。
                packet_count = sum(
                    entry.get("pcap_frame_count", 0) for entry in manifest["artifacts"]
                )
            else:
                packet_count = sum(sessions.values())
            # 先落内存态，再追加事件：账本一旦出现 generation_succeeded，
            # 内存里的 phase 必须已经是 done —— 否则轮询会看到
            # 「状态成功、进度 85%」这种自相矛盾的组合
            # （写盘其实早就完成了，85% 才是谎报）。
            job["phase"] = "done"
            self.store.append_event(
                {
                    "type": "generation_succeeded",
                    "generation_id": generation_id,
                    "artifact_count": len(manifest["artifacts"]),
                    "packet_count": packet_count,
                    "duration_ms": int((time.monotonic() - started) * 1000),
                    "finished_at": _now(),
                }
            )
        except Exception as exc:  # 生成失败要落成事件，不能让线程静默死掉
            job["error"] = str(exc)
            job["phase"] = "failed"
            self.store.append_event(
                {
                    "type": "generation_failed",
                    "generation_id": generation_id,
                    "error": str(exc),
                    "finished_at": _now(),
                }
            )

    def state(self, generation_id: str) -> dict[str, Any] | None:
        """任务的内存状态；没有记录时返回 None。

        任务结束后条目仍留在内存里，phase 变成 done / failed ——
        调用方靠 phase 区分进行中与已结束。
        """
        with self._lock:
            job = self._jobs.get(generation_id)
            return dict(job) if job else None


def read_manifest(store: WebStore, generation_id: str) -> dict[str, Any] | None:
    """读生成目录的 manifest；数据集尚未写完或不存在时返回 None。"""
    path = store.generation_dir(generation_id) / "manifest.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def _artifact_summaries(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """产物清单：页面上要显示的字段。"""
    return [
        {
            "id": entry["id"],
            "op": entry["op"],
            "variant": entry["variant"],
            "tier": entry["tier"],
            "protocol": entry["protocol"],
            "transport": entry["transport"],
            "len": entry["len"],
            "sha256": entry["sha256"],
            "has_response": "resp_len" in entry,
            # 字节从哪来：live 是真实通信抓下来的，synthetic 是造的。
            # 没这个键的 manifest 来自 provenance 特性之前，当时只有构造。
            "provenance": entry.get("provenance", "synthetic"),
            "pcap_file": entry.get("pcap_file"),
            "pcap_index": entry.get("pcap_index"),
        }
        for entry in manifest["artifacts"]
    ]


def _percent(done: int, total: int, phase: str) -> float:
    """两阶段进度：生成帧占 0–85，写盘占 85–100；失败一律 0。"""
    if phase == "done":
        return 100.0
    if phase == "failed":
        # 失败不是进度 —— 重启后（没有内存任务）也是 0，两条路径必须一致。
        return 0.0
    if total <= 0:
        return 0.0
    if phase == "writing":
        return 85.0
    return round(done / total * 85, 1)


def generation_detail(
    store: WebStore, service: GenerationService, generation_id: str
) -> dict[str, Any]:
    """生成任务的完整状态：事件折叠出的状态 + 内存进度 + 产物清单。"""
    record = next(
        (item for item in store.list_generations() if item["id"] == generation_id), None
    )
    if record is None:
        raise NotFound(f"生成记录 {generation_id!r} 不存在")
    detail = dict(record)
    job = service.state(generation_id)
    if job is not None:
        detail["done"] = job["done"]
        detail["total"] = job["total"]
        detail["phase"] = job["phase"]
    else:
        detail["done"] = 0
        detail["total"] = 0
        # 没有内存任务说明生成已经结束：成功是 done，失败就保持 failed ——
        # 不能一律当 done，那会让失败的生成显示 100% 进度。
        detail["phase"] = "done" if detail["status"] == "succeeded" else detail["status"]
    detail["percent"] = _percent(detail["done"], detail["total"], detail["phase"])
    manifest = read_manifest(store, generation_id)
    detail["artifacts"] = _artifact_summaries(manifest) if manifest else []
    return detail


def _view_dict(view: Any) -> dict[str, Any]:
    return {
        "summary": view.summary,
        "fields": [{"name": field.name, "value": field.value} for field in view.fields],
        "is_exception": view.is_exception,
        "exception_code": view.exception_code,
    }


def artifact_detail(
    store: WebStore, generation_id: str, artifact_id: str
) -> dict[str, Any]:
    """一条产物的请求/响应帧 hex 与协议级解析结果。"""
    manifest = read_manifest(store, generation_id)
    if manifest is None:
        raise NotFound(f"生成记录 {generation_id!r} 的数据集不存在")
    entry = next(
        (item for item in manifest["artifacts"] if item["id"] == artifact_id), None
    )
    if entry is None:
        raise NotFound(f"产物 {artifact_id!r} 不存在")
    frames_dir = (
        store.generation_dir(generation_id)
        / entry["tier"]
        / f"{entry['protocol']}_{entry['transport']}"
        / "frames"
    )
    request_path = frames_dir / f"{artifact_id}.bin"
    if not request_path.exists():
        raise NotFound(f"产物 {artifact_id!r} 的请求帧文件不存在")
    request = request_path.read_bytes()
    response_path = frames_dir / f"{artifact_id}.resp.bin"
    response = response_path.read_bytes() if response_path.exists() else None
    adapter = get_adapter(entry["protocol"])
    ctx = BuildContext(transport=entry["transport"], unit_id=0xFF)
    request_view = adapter.inspect(entry["op"], request, ctx, "request")
    response_view = (
        adapter.inspect(entry["op"], response, ctx, "response") if response else None
    )
    return {
        "id": artifact_id,
        "op": entry["op"],
        "variant": entry["variant"],
        "tier": entry["tier"],
        "request": {"hex": request.hex(" "), "view": _view_dict(request_view)},
        "response": (
            {"hex": response.hex(" "), "view": _view_dict(response_view)}
            if response
            else None
        ),
    }


#: 预览单段会话 pcap 时最多返回的包数（超出部分截断，总数仍报真实值）。
PCAP_PREVIEW_LIMIT = 500


def list_pcap_sessions(store: WebStore, generation_id: str) -> list[dict[str, Any]]:
    """列出一次生成里的会话 pcap（tier/协议_传输 → 包数）。

    以 manifest 的 sessions 块为准（含握手/挥手的真实包数），只保留盘上
    确实存 session.pcap 的会话。
    """
    manifest = read_manifest(store, generation_id)
    if manifest is None:
        raise NotFound(f"生成记录 {generation_id!r} 的数据集不存在")
    base = store.generation_dir(generation_id)
    sessions = manifest.get("sessions") or {}
    out: list[dict[str, Any]] = []
    for key in sorted(sessions):
        pcap = base / key / "session.pcap"
        if not pcap.is_file():
            continue
        protocol, _, transport = key.partition("/")
        out.append(
            {
                "session": key,
                "packet_count": sessions[key],
                "tier": protocol,
                "transport": transport,
            }
        )
    return out


def _pcap_row(packet: Any, index: int) -> dict[str, Any]:
    """把 scapy 包折成一行预览数据。"""
    return {
        "index": index,
        "length": len(packet),
        "summary": packet.summary() or "(空包)",
        "hex": packet.original[:64].hex(" "),
        "truncated": len(packet.original) > 64,
    }


def preview_pcap(
    store: WebStore, generation_id: str, session: str, limit: int = PCAP_PREVIEW_LIMIT
) -> dict[str, Any]:
    """用 scapy 读一段会话 pcap，返回逐包摘要供页面预览。

    session 形如 ``<tier>/<protocol>_<transport>``（即 manifest 的会话键）。
    scapy 只在函数内延迟 import，不依赖它的用例不会被牵连。
    """
    base = store.generation_dir(generation_id).resolve()
    target = (base / session / "session.pcap").resolve()
    if not target.is_relative_to(base) or target.name != "session.pcap":
        raise NotFound(f"会话 {session!r} 的 pcap 不存在")
    if not target.is_file():
        raise NotFound(f"会话 {session!r} 的 pcap 不存在")
    from scapy.all import rdpcap

    packets = rdpcap(str(target))
    total = len(packets)
    shown = [_pcap_row(packet, index) for index, packet in enumerate(packets[:limit])]
    return {
        "session": session,
        "total": total,
        "shown": len(shown),
        "limit": limit,
        "packets": shown,
    }
