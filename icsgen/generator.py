"""生成流水线：把场景变成分层数据集。

两条流水线，按 mode 路由：

* **synthetic** —— 逐条操作构建请求帧与响应帧 → 封装链路 → 登记为产物 →
  写盘。TCP 会话按会话键（tier/协议_传输）共用一个序号状态机：首个操作前
  是三次握手，最后一个操作后是四次挥手，**构造路径**上同一场景的字节因此
  可复现。
* **live** —— 真起服务端、真发请求、在服务端那一侧的链路上抓包。字节来自
  内核而不是这里，可复现的因此只是 **PDU 序列**而不是整份 pcap（见
  :mod:`icsgen.live.runner`）。

默认模式由 :data:`DEFAULT_MODE` 决定，它是 live：要的是真通信抓出来的
那份 pcap。构造流水线因此退为两类用途 —— malformed / mutated 层的字节，
以及不需要权限就能跑的测试基线；后者必须显式写 ``mode=MODE_SYNTHETIC``，
靠默认值拿到 synthetic 是不存在的。
"""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from .emit.dataset import Artifact, DatasetBuilder, session_key
from .protocols.base import BuildContext, ProtocolAdapter
from .spec.model import Operation, Scenario
from .transport.link import encapsulate
from .transport.session import TcpSession
from .transport.spec import KIND_NAMES, TransportSpec

#: Modbus MBAP 的事务 id 占 2 字节，越界要回绕而不是崩掉
_TRANSACTION_ID_MODULO = 0x10000

#: 生成模式
MODE_SYNTHETIC = "synthetic"
MODE_LIVE = "live"
MODES = (MODE_SYNTHETIC, MODE_LIVE)

#: 默认模式。计划裁定 live 直接替换默认，翻这个常量的时机是「live 测试
#: 基线已经建起来」之后 —— 早翻会让所有没显式写 mode 的既有用例一起去撞
#: netns 权限，那正是计划里登记的风险。基线见 tests/test_live_protocols.py，
#: 构造侧用例现在一律显式要 synthetic。
DEFAULT_MODE = MODE_LIVE

#: live 运行里仍然走构造的变体：畸形帧的意义就是「真栈不会这样发」，
#: 让它经真协议栈发出去既做不到也没意义。变异层本来就是离线派生。
LIVE_VARIANTS = frozenset({"normal", "boundary", "exception", "illegal_fc"})


def transport_spec(scenario: Scenario) -> TransportSpec:
    """场景的传输配置。"""
    raw = dict(scenario.transport)
    kind = raw.pop("kind", "tcp")
    return TransportSpec(kind=kind, **raw)


def is_live_operation(op: Operation) -> bool:
    """这条操作该不该走真实通信。

    路由规则写死在这里而不是散到各协议里去：legit 与协议层异常（异常回码、
    非法功能码）由真实对端产生，malformed 只能构造。
    """
    return op.variant.value in LIVE_VARIANTS


def build_dataset(
    scenario: Scenario,
    adapter: ProtocolAdapter,
    root: Path,
    name: str | None = None,
    on_progress: Callable[[int, int], None] | None = None,
    *,
    mode: str = DEFAULT_MODE,
    **options: object,
) -> Path:
    """按场景生成数据集，返回数据集根路径。

    mode 取 ``"live"`` 时走真实通信 + 服务端抓包，取 ``"synthetic"`` 时逐帧
    构造。on_progress(done, total) 在每条交互完成后调用一次，用于向使用者
    反馈进度；不传则不报告。

    options 转给 live 流水线（backend / quiescence / timeout / tag），构造
    路径忽略它们。
    """
    if mode == MODE_LIVE:
        from .live.runner import build_dataset_live

        return build_dataset_live(
            scenario, adapter, root, name=name, on_progress=on_progress, **options
        )
    if mode != MODE_SYNTHETIC:
        raise ValueError(f"未知的生成模式 {mode!r}，可用：{list(MODES)}")
    return build_dataset_synthetic(scenario, adapter, root, name, on_progress)


def build_dataset_synthetic(
    scenario: Scenario,
    adapter: ProtocolAdapter,
    root: Path,
    name: str | None = None,
    on_progress: Callable[[int, int], None] | None = None,
) -> Path:
    """构造流水线：逐条操作造帧、封链路、写盘。"""
    spec = transport_spec(scenario)
    builder = DatasetBuilder(name or scenario.name, root, transport=spec.to_dict())
    sessions: dict[str, TcpSession] = {}
    total = len(scenario.operations)

    for index, op in enumerate(scenario.operations):
        add_synthetic_operation(builder, adapter, op, index, spec, sessions)
        if on_progress is not None:
            on_progress(index + 1, total)

    finish_synthetic_sessions(builder, sessions, spec)
    return builder.write()


def add_synthetic_operation(
    builder: DatasetBuilder,
    adapter: ProtocolAdapter,
    op: Operation,
    index: int,
    spec: TransportSpec,
    sessions: dict[str, TcpSession],
    *,
    session_suffix: str = "",
) -> Artifact:
    """按构造路径加一条产物，并把它登记的链路字节挂进会话。

    live 流水线也要用它处理 malformed 操作 —— 那些操作进的是另一个会话
    （``session_suffix`` 非空），真实栈的会话与手工序号的会话不挤在一条
    TCP 对话里。
    """
    ctx = BuildContext(
        transaction_id=index % _TRANSACTION_ID_MODULO,
        unit_id=0xFF,
        transport=KIND_NAMES[spec.kind],
        seed=index,
    )
    frame = adapter.build(op, ctx)
    response_frame = adapter.build_response(op, ctx) if op.expect_response else None
    artifact = Artifact(
        id=f"{op.op}#{index + 1:03d}",
        protocol=adapter.name,
        transport=KIND_NAMES[spec.kind],
        op=op.op,
        variant=op.variant.value,
        tier=op.tier.value if op.tier is not None else "legit",
        payload=frame.payload,
        response=response_frame.payload if response_frame is not None else None,
        metadata=frame.metadata,
        session_suffix=session_suffix,
    )
    builder.add(artifact)
    # 请求与响应连续进入同一会话：响应由服务端发回，链路方向相反
    if spec.kind == "tcp":
        key = session_key(artifact)
        session = sessions.get(key)
        if session is None:
            session = TcpSession(spec)
            sessions[key] = session
            if spec.session == "full":
                builder.begin_session(key, session.handshake())
        packets = [session.data(frame.payload, outgoing=True)]
        if response_frame is not None:
            packets.append(session.data(response_frame.payload, outgoing=False))
    else:
        packets = [encapsulate(frame.payload, spec)]
        if response_frame is not None:
            packets.append(encapsulate(response_frame.payload, spec.reversed()))
    builder.add_linked_packets(artifact.id, packets)
    return artifact


def finish_synthetic_sessions(
    builder: DatasetBuilder, sessions: dict[str, TcpSession], spec: TransportSpec
) -> None:
    """给每个构造会话补上四次挥手。"""
    if spec.session != "full":
        return
    for key, session in sessions.items():
        builder.end_session(key, session.teardown())
