"""live 流水线：真起服务端、真发请求、在服务端那一侧抓包。

一次生成的形状：

1. 按场景地址建 netns + veth（:mod:`.topology`），场景声明的 IP / MAC 真配
   到网卡上；
2. 在设备命名空间里起服务端子进程（:mod:`.device`），等它的就绪行；
3. 起抓包后端（:mod:`.capture`），此后链路上的每一个包都带真实时间戳进窗
   口；
4. **串行**驱动场景里的每一条操作：客户端发一轮、等应用层回应、再等链路
   静默，把这段窗口切给它（:mod:`.pairing`）。串行不是省事，是必须 —— 两
   条并发会话的窗口没法切干净；
5. malformed 这类只能构造的操作另开一个会话（``session_suffix``），不混进
   真实栈的 TCP 对话里。

字节级可复现性在这里放弃了：真实栈的 ISN、临时端口、IP ID、ACK 时机都不
受我们控制。这里保证的是**同一场景必得同一 PDU 序列**，链路头与时间戳以
抓到的为准。
"""

from __future__ import annotations

import json
import os
import select
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable, Sequence

from ..emit.dataset import Artifact, DatasetBuilder
from ..protocols.base import BuildContext, ProtocolAdapter
from ..spec.model import Operation, Scenario
from ..transport.session import TcpSession
from ..transport.spec import KIND_NAMES, TransportSpec
from ..generator import (
    add_synthetic_operation,
    finish_synthetic_sessions,
    is_live_operation,
    transport_spec,
)
from .capture import (
    DEFAULT_QUIESCENCE,
    DEFAULT_WINDOW_TIMEOUT,
    CapturedFrame,
    CaptureSource,
    collect_window,
    make_capture,
)
from .endpoint import (
    ERROR_PREFIX,
    READY_PREFIX,
    DeviceConfig,
    LiveContext,
    LiveEndpoint,
    endpoint_explain,
    endpoint_slot,
    require_endpoint_factory,
)
from .errors import CaptureError, InteractionTimeoutError, ServerStartError
from .pairing import (
    PacketView,
    build_live_artifact,
    capture_info,
    classify_window,
    observed_conversations,
)
from .topology import BACKEND_TCPDUMP, LiveTopology, Topology

#: 服务端子进程从起听到回报就绪的等待上限（秒）—— 外部协议栈的导入 +
#: 监听端口都要时间，比抓包窗口宽松得多
DEVICE_READY_TIMEOUT = 20.0

#: Modbus 单元号 / 从站号：与构造路径一致地给一个确定值，让服务端知道该不
#: 该接这条请求
DEFAULT_UNIT_ID = 1

#: 开新一段会话前的排气窗口（秒）。上一段会话迟到的收尾包若留在队列里，
#: 就会顶在本会话的握手前面，落盘的 pcap 因此缺了第一段的前文
SETTLE_WINDOW = 0.12


class DeviceProcess:
    """跑在设备命名空间里的服务端子进程。

    stdout 只用来收就绪行，stderr 由一个线程抽干存着 —— 两边都用管道时，
    不抽 stderr 会把服务端写阻塞在那里。
    """

    def __init__(self, topology: Topology, config: DeviceConfig) -> None:
        self.topology = topology
        self.config = config
        self.described: dict[str, object] = {}
        self._proc: subprocess.Popen[str] | None = None
        self._stderr: deque[str] = deque(maxlen=64)
        self._drain: threading.Thread | None = None

    def command(self) -> list[str]:
        """完整命令行：先把 python 包进命名空间，再传配置。"""
        return self.topology.in_namespace(
            [
                sys.executable,
                "-m",
                "icsgen.live.device",
                "--config",
                self.config.encode(),
            ]
        )

    def start(self, timeout: float = DEVICE_READY_TIMEOUT) -> dict[str, object]:
        if self._proc is not None:
            raise ServerStartError("服务端子进程已经在跑，重复 start 会占住同一个端口")
        try:
            proc = subprocess.Popen(
                self.command(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                text=True,
                bufsize=1,
                env=_child_env(),
            )
        except OSError as exc:
            raise ServerStartError(f"服务端子进程跑不起来：{exc}") from exc
        self._proc = proc
        self._drain = threading.Thread(
            target=self._collect_stderr, args=(proc,), name="icsgen-device-stderr", daemon=True
        )
        self._drain.start()
        deadline = time.monotonic() + timeout
        assert proc.stdout is not None
        while True:
            line = _next_line(proc.stdout, deadline)
            if line is None:  # 读超时或进程结束
                # 起不来的服务端必须当场收掉：留着它，端口就被一个永远不会
                # 应答的进程占住，下一次生成只会撞出一个更莫名其妙的错
                reason = self._failure()
                self.stop()
                raise ServerStartError(
                    f"服务端（{self.config.protocol} / {self.config.transport}）没在 "
                    f"{timeout}s 内报告就绪：{reason}"
                )
            line = line.strip()
            if line.startswith(ERROR_PREFIX):
                detail = line[len(ERROR_PREFIX):].strip() or self._failure()
                self.stop()
                raise ServerStartError(f"服务端起不来：{detail}")
            if not line.startswith(READY_PREFIX):
                continue
            self.described = _ready_payload(line)
            return self.described

    def _collect_stderr(self, proc: "subprocess.Popen[str]") -> None:
        assert proc.stderr is not None
        try:
            for line in proc.stderr:
                text = line.rstrip()
                if text:
                    self._stderr.append(text)
        except (OSError, ValueError):
            # stop() 关管道时这条线程可能还没读到 EOF：静默收工就行。
            # 在线程里抛出去，只会变成一条查不到来源的 unraisable
            pass

    def _failure(self) -> str:
        """进程已经退出了就把 stderr 与退出码带上。"""
        proc = self._proc
        if proc is None:
            return "子进程根本没起来"
        code = proc.poll()
        tail = "；".join(list(self._stderr)[-4:])
        if code is None:
            return f"子进程还在跑但没有就绪行（stderr：{tail or '空'}）"
        return f"子进程退出码 {code}（stderr：{tail or '空'}）"

    def stop(self) -> None:
        proc, drain = self._proc, self._drain
        self._proc = None
        self._drain = None
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10.0)
        if drain is not None:
            drain.join(timeout=2.0)
        if proc is not None:
            # 管道读端要在这里关掉。留着它，子进程退出后这两个 fd 就一直挂
            # 着，等到某次垃圾回收才报一句 ResourceWarning —— 跑
            # filterwarnings = error 的测试里就是一记莫名其妙的失败
            for stream in (proc.stdout, proc.stderr):
                if stream is None:
                    continue
                try:
                    stream.close()
                except OSError:
                    pass


def _child_env() -> dict[str, str]:
    """子进程环境：把本仓所在目录顶到 PYTHONPATH 最前面。

    服务端在命名空间里跑，靠 ``python -m icsgen.live.device`` 导入本仓 ——
    没装到 site-packages 的检出（开发形态）就这样带上路径，否则子进程里
    import 不到，报错还绕了一圈才看得见。
    """
    package_root = str(Path(__file__).resolve().parents[2])
    env = dict(os.environ)
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = f"{package_root}{os.pathsep}{existing}" if existing else package_root
    return env


def _next_line(stream, deadline: float) -> str | None:
    """带截止时间地读一行；超时或 EOF 返回 None。"""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    try:
        ready, _, _ = select.select([stream], [], [], remaining)
    except (OSError, ValueError):
        return None
    if not ready:
        return None
    line = stream.readline()
    return line or None


def _ready_payload(line: str) -> dict[str, object]:
    """解析就绪行的 JSON；不是 JSON 就整包原样带回去。"""
    body = line[len(READY_PREFIX):].strip()
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return {"raw": body}
    server = data.get("server") if isinstance(data, dict) else None
    return dict(server) if isinstance(server, dict) else dict(data)


class _ClientSession:
    """一个会话键上的真实客户端连接，以及它的抓包记账。"""

    def __init__(
        self,
        key: str,
        endpoint: LiveEndpoint,
        capture: CaptureSource,
        builder: DatasetBuilder,
        *,
        topology: Topology,
        spec: TransportSpec,
        quiescence: float,
        timeout: float,
        session_suffix: str = "",
        base: str = "",
    ) -> None:
        self.key = key
        #: 会话键的不加序号形式：连续同一 base 的操作共用一条真连接
        self.base = base or key
        self.endpoint = endpoint
        self.capture = capture
        self.builder = builder
        self.topology = topology
        self.spec = spec
        self.quiescence = quiescence
        self.timeout = timeout
        self.session_suffix = session_suffix
        self.views: list[PacketView] = []

    def open(
        self,
        first_op: Operation | None = None,
        adapter: ProtocolAdapter | None = None,
    ) -> None:
        """建会话并把握手的包记成会话前导。

        先排一次气：上一段会话晚到的包不属于这里，宁可丢掉也不能让它
        成为本会话 pcap 的第一个包 —— 那会让整段会话在验收时看不出头。

        ``first_op`` 一并交给端点：有状态的协议（OPC UA）得在窗口开启之
        前就把连接推到该操作之前的状态，而这些前置字节本身不是这个操作
        的 request。

        ``adapter`` 也一并交给端点：走二级降级的协议（自研对端 + 本仓 codec
        造请求，如 HART-IP / FINS）铺设备状态用的那几帧同样是 codec 造的，
        它们也得取「catalog 缺省值 + 场景参数」这同一份事实源。
        """
        collect_window(self.capture, quiescence=SETTLE_WINDOW, timeout=SETTLE_WINDOW)
        self.endpoint.open(self._context(0, adapter, first_op=first_op))
        pre = collect_window(
            self.capture, quiescence=self.quiescence, timeout=min(self.timeout, 2.0)
        )
        if pre:
            packets, pre_views = classify_window(pre, self.topology, expect_response=False)
            self.views.extend(pre_views)
            self.builder.begin_session(self.key, packets)

    def close(self) -> None:
        """收尾会话并把挥手的包记成会话尾包。"""
        self.endpoint.close()
        post = collect_window(
            self.capture, quiescence=self.quiescence, timeout=min(self.timeout, 2.0)
        )
        if post:
            packets, post_views = classify_window(post, self.topology, expect_response=False)
            self.views.extend(post_views)
            self.builder.end_session(self.key, packets)

    def _context(
        self,
        index: int,
        adapter: ProtocolAdapter | None = None,
        first_op: Operation | None = None,
    ) -> LiveContext:
        return LiveContext(
            topology=self.topology,
            spec=self.spec,
            build=BuildContext(
                transaction_id=index % 0x10000,
                unit_id=DEFAULT_UNIT_ID,
                transport=KIND_NAMES[self.spec.kind],
                seed=index,
            ),
            adapter=adapter,
            slot=self.session_suffix,
            first_op=first_op,
        )

    def drive(
        self,
        adapter: ProtocolAdapter,
        op: Operation,
        index: int,
    ) -> tuple[list[CapturedFrame], dict[str, object]]:
        """发起一次交互并收完整窗口。"""
        ctx = self._context(index, adapter)
        expected, expected_response, expected_meta = _expect(adapter, op, ctx.build)
        try:
            result = self.endpoint.drive(op, ctx)
        except InteractionTimeoutError:
            raise
        except (CaptureError, ServerStartError):
            raise
        except Exception as exc:  # noqa: BLE001 —— 对端的失败要换成 live 的说法
            raise CaptureError(
                f"操作 {op.op!r} 驱动失败：{type(exc).__name__}: {exc}"
            ) from exc
        frames = collect_window(self.capture, quiescence=self.quiescence, timeout=self.timeout)
        if not frames:
            raise InteractionTimeoutError(op.op, self.timeout, _drive_note(result))
        return frames, {
            "expected": expected,
            "expected_response": expected_response,
            "metadata": expected_meta,
            "result": result,
        }


def _drive_note(result: object) -> str:
    """驱动自己报的情况；没报就给一句实在的成因。"""
    return _raw_note(result) or "链路上一个包都没出现，对端大概根本没应答"


def _raw_note(result: object) -> str:
    return str(getattr(result, "note", "") or "").strip()


def _expect(
    adapter: ProtocolAdapter, op: Operation, ctx: BuildContext
) -> tuple[bytes | None, bytes | None, dict[str, object]]:
    """本仓 codec 对这次交互的预期（请求与应答）。

    预期只用来核对与补 metadata，**不是**落盘字节：真实字节与预期不一致
    时留个记号就行。构造器万一编不出这个操作（外部栈能做而 catalog 布局没
    写全的操作），也不能因此放弃这次真实交互。

    不该有应答的操作不拿预期去对照：否则「对端本该静默」会被记成应答缺失。
    """
    try:
        frame = adapter.build(op, ctx)
    except Exception as exc:  # noqa: BLE001 —— 预期缺失不影响真实通信
        return None, None, {"expected_unavailable": f"{type(exc).__name__}: {exc}"}
    expected_response: bytes | None = None
    if op.expect_response:
        try:
            response_frame = adapter.build_response(op, ctx)
        except Exception:  # noqa: BLE001 —— 应答预期同样只是参考
            response_frame = None
        expected_response = response_frame.payload if response_frame is not None else None
    return frame.payload, expected_response, dict(frame.metadata)


def build_dataset_live(
    scenario: Scenario,
    adapter: ProtocolAdapter,
    root: Path,
    *,
    name: str | None = None,
    on_progress: Callable[[int, int], None] | None = None,
    backend: str = BACKEND_TCPDUMP,
    quiescence: float = DEFAULT_QUIESCENCE,
    timeout: float = DEFAULT_WINDOW_TIMEOUT,
    tag: str | None = None,
    unit_id: int = DEFAULT_UNIT_ID,
) -> Path:
    """按场景做 live 生成，返回数据集根路径。

    ``quiescence`` / ``timeout`` 是抓包窗口的静默判定与硬超时；``tag`` 决定
    netns 与接口名，并发生成时各传一个才不撞名。
    """
    spec = transport_spec(scenario)
    transport_name = KIND_NAMES[spec.kind]
    builder = DatasetBuilder(name or scenario.name, root, transport=spec.to_dict())
    live_ops = [op for op in scenario.operations if is_live_operation(op)]
    if not live_ops:
        # 这个场景没有能真跑的操作（全是 malformed）：整份都构造，与构造
        # 流水线一字不差，也无需 netns 权限
        return _all_synthetic(scenario, adapter, builder, spec, transport_name, on_progress)

    endpoint_factory = require_endpoint_factory(adapter.name, spec.kind)
    total = len(scenario.operations)
    active: _ClientSession | None = None
    slots_used: dict[str, int] = {}
    synthetic_sessions: dict[str, TcpSession] = {}
    mixed = any(not is_live_operation(op) for op in scenario.operations)
    views: list[PacketView] = []
    # 只为定过滤器与会话槽位而存在的端点实例：它不开连接也不驱动，每个真
    # 会话各拿一份新实例，免得客户端状态串用
    probe = endpoint_factory()

    live = LiveTopology(spec, tag=tag or (name or scenario.name))
    capture: CaptureSource | None = None
    device: DeviceProcess | None = None
    try:
        topo = live.open().require()
        # 整场抓包共用一个过滤器：窗口是靠静默切分的，不是靠换过滤器。
        # 不过滤的话，ns 里那些与场景无关的组播（MLD / LLDP 之类）会混进
        # 会话与 transport.actual 里去。
        capture = make_capture(backend, topo, bpf=probe.bpf(None, topo, spec))
        capture.start()
        config = DeviceConfig.from_topology(
            adapter.name, topo, spec, unit_id=unit_id, options=_device_options(topo, spec)
        )
        device = DeviceProcess(topo, config)
        server_described = device.start()

        for index, op in enumerate(scenario.operations):
            if is_live_operation(op):
                slot = endpoint_slot(probe, op, spec)
                tier = op.tier.value if op.tier is not None else "legit"
                base = session_prefix(tier, adapter.name, transport_name, slot)
                if active is not None and active.base != base:
                    # 会话串行：同时只开一段真连接。两段会话共用一条链路时，
                    # 前一段晚到的尾包会被切进后一段的 pcap 里去（实测过：
                    # 上一段会话对应答的 ACK 变成了下一段的第一个包）
                    _close_live(active, views)
                    active = None
                if active is None:
                    slot = _slot_instance(base, slot, slots_used)
                    active = _ClientSession(
                        session_prefix(tier, adapter.name, transport_name, slot),
                        endpoint_factory(),
                        capture,
                        builder,
                        topology=topo,
                        spec=spec,
                        quiescence=quiescence,
                        timeout=timeout,
                        session_suffix=slot,
                        base=base,
                    )
                    active.open(op, adapter)
                client = active
                frames, expect = client.drive(adapter, op, index)
                artifact, artifact_views = _artifact(
                    adapter,
                    op,
                    index,
                    transport_name,
                    topo,
                    expect["result"],
                    frames,
                    expect,
                    _capture_state(capture, topo, server_described),
                    client.session_suffix,
                    probe,
                )
                views.extend(artifact_views)
                builder.add_captured(artifact)
            else:
                add_synthetic_operation(
                    builder,
                    adapter,
                    op,
                    index,
                    spec,
                    synthetic_sessions,
                    session_suffix="synthetic" if mixed else "",
                )
            if on_progress is not None:
                on_progress(index + 1, total)

        if active is not None:
            _close_live(active, views)
    finally:
        if device is not None:
            device.stop()
        if capture is not None:
            capture.stop()
        live.close()

    finish_synthetic_sessions(builder, synthetic_sessions, spec)
    builder.transport["mode"] = "live"
    builder.transport["capture"] = _capture_state(capture, topo, server_described)
    builder.transport["actual"] = observed_conversations(views)
    return builder.write()


def _all_synthetic(
    scenario: Scenario,
    adapter: ProtocolAdapter,
    builder: DatasetBuilder,
    spec: TransportSpec,
    transport_name: str,
    on_progress: Callable[[int, int], None] | None,
) -> Path:
    """全是构造操作时的退路：不开拓扑，也不建第二个会话。"""
    builder.transport["mode"] = "synthetic"
    sessions: dict[str, TcpSession] = {}
    total = len(scenario.operations)
    for index, op in enumerate(scenario.operations):
        add_synthetic_operation(builder, adapter, op, index, spec, sessions)
        if on_progress is not None:
            on_progress(index + 1, total)
    finish_synthetic_sessions(builder, sessions, spec)
    return builder.write()


def _close_live(client: _ClientSession, views: list[PacketView]) -> None:
    """收一段 live 会话，并把它的逐包视图并进总账。"""
    client.close()
    views.extend(client.views)


def _slot_instance(base: str, slot: str, used: dict[str, int]) -> str:
    """同一个会话键被又不连续地用到时，给它换一个名字。

    场景里同一槽位的操作不连在一起（legit → abnormal → legit）时，第二段
    必须另开一条真连接：前一段已经收尾，往同一个会话里再插一次握手
    DatasetBuilder 也不接受。目录名分开才能说出这是两条独立的 TCP 对话。
    """
    used[base] = used.get(base, 0) + 1
    round_no = used[base]
    if round_no == 1:
        return slot
    return f"{slot}{round_no}" if slot else f"r{round_no}"


def session_prefix(tier: str, protocol: str, transport: str, slot: str) -> str:
    """会话键：与 :func:`icsgen.emit.dataset.session_key` 同口径。

    这边算的是「该往哪个会话里挂」，那边算的是「这条产物属于哪个会话」，
    两处必须仍得出同一个串 —— 所以对 ``session_suffix`` 的拼接写法要一致，
    改一边就得改另一边。
    """
    suffix = f"_{slot}" if slot else ""
    return f"{tier}/{protocol}_{transport}{suffix}"


def _device_options(topo: Topology, spec: TransportSpec) -> dict[str, object]:
    """服务端要用的链路参数：地址、MAC、EtherType 都按场景声明的来。

    ``device_iface`` 是命名空间**里**那个接口的名字 —— 子进程自己看不全它
    （接口名在两端可以不同），二层服务更只能靠这个名字才能开 AF_PACKET。
    """
    return {
        "mac_src": topo.mac_src,
        "mac_dst": topo.mac_dst,
        "peer_mac": topo.mac_src,
        "ether_type": spec.ether_type,
        "vlan_id": spec.vlan_id,
        "client_ip": topo.client_ip,
        "device_iface": topo.device_iface,
    }


def _capture_state(
    capture: CaptureSource, topo: Topology, server: dict[str, object]
) -> dict[str, object]:
    """组装产物时现取一份抓包描述。

    不能只在起抓包时取一次：``link_type`` 要等后端把 pcap 文件头吐出来才知道，
    而起抓那一瞬间它还是 None —— 写进 manifest 就是个没人能看懂的空值。
    """
    return {
        **capture.describe(),
        "server": server,
        "netns": topo.netns,
        "device_iface": topo.device_iface,
        "client_iface": topo.host_iface,
    }


def _artifact(
    adapter: ProtocolAdapter,
    op: Operation,
    index: int,
    transport_name: str,
    topo: Topology,
    result: object,
    frames: Sequence[CapturedFrame],
    expect: dict[str, object],
    describe: dict[str, object],
    slot: str = "",
    explainer: LiveEndpoint | None = None,
) -> tuple[Artifact, list[PacketView]]:
    """一次交互的窗口 → 一条 live 产物。"""
    expected = getattr(result, "request", None) or expect["expected"]
    artifact, views = build_live_artifact(
        artifact_id=f"{op.op}#{index + 1:03d}",
        protocol=adapter.name,
        transport=transport_name,
        op=op.op,
        variant=op.variant.value,
        tier=op.tier.value if op.tier is not None else "legit",
        frames=frames,
        topology=topo,
        expect_response=op.expect_response,
        expected_payload=expected,
        expected_response=expect.get("expected_response"),
        metadata=expect["metadata"],
        capture=capture_info(
            frames,
            {
                **describe,
                "netns": topo.netns,
                "device_iface": topo.device_iface,
                "client_iface": topo.host_iface,
            },
        ),
        session_suffix=slot,
    )
    note = _raw_note(result)
    if note:
        artifact.metadata["drive_note"] = note
    driven = getattr(result, "metadata", None)
    if isinstance(driven, dict) and driven:
        artifact.metadata.update(driven)
    if explainer is not None:
        # 偏差到底在哪：端点比流水线懂自己协议的帧结构，拿它来把
        # 「matches_expected=false」拆成「只有事务号换了」与「语义确实不同」
        wanted_response = expect.get("expected_response")
        artifact.metadata.update(
            endpoint_explain(explainer, "request", expected, artifact.payload)
        )
        artifact.metadata.update(
            endpoint_explain(
                explainer,
                "response",
                wanted_response if isinstance(wanted_response, bytes) else None,
                artifact.response,
            )
        )
    return artifact, views
