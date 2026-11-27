"""分层数据集的组装与 manifest 生成。

产物按 tier（legit/abnormal/mutated）与 transport 双层分目录，
pcap 按 (tier, transport) 聚合为一个文件，保持会话内请求/响应连续。

每条产物带 provenance 说明字节从哪来：live 是真实客户端-服务端通信在
服务端侧链路上抓下来的包，synthetic 是本地构造的帧。两者的包数口径不
同 —— 一次真实交互除了请求与应答，还夹着协议栈自己的 ACK，所以会话里的
「包」不再等于「帧」。
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..transport.link import sll_header
from ..transport.pcap import LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL, write_pcap
from .raw import write_raw

#: 会话内包的角色：客户端发出的请求帧
ROLE_REQUEST = "request"
#: 服务端回送的应答帧
ROLE_RESPONSE = "response"
#: 不含应用数据的纯 ACK / 窗口更新（只有真实抓包里才有）
ROLE_ACK = "ack"
#: 归不进上面三类的包（重复段、乱序、连接管理的边角）
ROLE_OTHER = "other"

#: 产物字节的来源
PROVENANCE_LIVE = "live"
PROVENANCE_SYNTHETIC = "synthetic"
#: 串口（pty）没有网络接口可抓，只能在线路两端如实记录收发字节
PROVENANCE_APP_TAP = "live-app-tap"


@dataclass(frozen=True)
class CapturedPacket:
    """会话里的一个真实包。

    link 是从链路上抓到的原始字节（已含以太网/IP 头，落盘前不再重新封装）；
    timestamp 是抓取时刻的 Unix 时间戳，None 表示本包不是抓来的而是构造的；
    outgoing 是相对客户端的方向，串口链路靠它决定 SLL 头的方向位。
    """

    link: bytes
    role: str = ROLE_OTHER
    outgoing: bool = True
    timestamp: float | None = None


@dataclass(frozen=True)
class Artifact:
    """一条产物记录。

    一次操作 = 一个 Artifact：请求与响应都挂在同一条记录上，
    response 为 None 表示这次操作不应有响应（如畸形帧）。
    extra_frames 是应答之后的追加帧（成对变异规则的重放帧），它们同样
    进入会话 pcap，但不属于请求/应答配对。

    captured 非空时它是本次操作在链路上的**全部**包（含纯 ACK），此时
    会话里的包数以 captured 为准；payload / response 仍分别是首个请求与
    首个应答，好让 Web 展示与变异流水线不必区分两种来源。
    """

    id: str
    protocol: str
    transport: str
    op: str
    variant: str
    tier: str
    payload: bytes
    response: bytes | None = None
    extra_frames: tuple[bytes, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    parent_id: str | None = None
    mutation: dict[str, Any] | None = None
    captured: tuple[CapturedPacket, ...] = ()
    provenance: str = PROVENANCE_SYNTHETIC
    capture: dict[str, Any] | None = None
    #: 会话名的额外后缀。live 运行里少数操作仍走构造（malformed），它们
    #: 的链路头与真实栈的会话对不上，必须另开一个会话 pcap；构造运行里
    #: 恒为空串，目录名因此一字不变。
    session_suffix: str = ""


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def session_key(artifact: Artifact) -> str:
    """会话键：tier/protocol_transport[_suffix]。

    目录路径与 manifest 里的 pcap 索引都从这里派生，避免两处各写一遍
    格式而悄悄漂移。同一层里混了 live 与 synthetic 时（live 运行的
    malformed 操作），靠 suffix 把它们分到不同的 pcap —— 真实栈的会话
    与手工序号的会话不能挤在一条 TCP 对话里。
    """
    suffix = f"_{artifact.session_suffix}" if artifact.session_suffix else ""
    return f"{artifact.tier}/{artifact.protocol}_{artifact.transport}{suffix}"


def frame_roles(artifact: Artifact) -> list[bool]:
    """会话内每**帧**的方向：True 为客户端发出，False 为服务端应答。

    请求在前、应答在后，追加帧（重放）由客户端发出。构造产物用它；
    抓包产物的方向记在 CapturedPacket.outgoing 上，不走这里。
    """
    roles = [True]
    if artifact.response is not None:
        roles.append(False)
    roles.extend([True] * len(artifact.extra_frames))
    return roles


def packet_roles(artifact: Artifact) -> list[str]:
    """会话内每个**包**的角色。

    抓包产物以 captured 为准（一个窗口的包数大于帧数，多出来的是纯 ACK）；
    构造产物由帧序推出来，逐包一帧，没有额外角色。
    """
    if artifact.captured:
        return [packet.role for packet in artifact.captured]
    return [
        ROLE_REQUEST if outgoing else ROLE_RESPONSE for outgoing in frame_roles(artifact)
    ]


def _as_packet(item: bytes | CapturedPacket, role: str, timestamp: float | None) -> CapturedPacket:
    """把挂进来的包统一成 CapturedPacket。

    构造侧交的是裸链路字节，方向由角色定（应答以外的包都是客户端发的）；
    抓包侧交的就是 CapturedPacket，它自带的角色与方向是事实源，不在此覆写。
    """
    if isinstance(item, CapturedPacket):
        return item
    return CapturedPacket(
        link=item,
        role=role,
        outgoing=role != ROLE_RESPONSE,
        timestamp=timestamp,
    )


class DatasetBuilder:
    """收集产物并写出分层数据集。"""

    def __init__(
        self, name: str, root: Path, transport: dict[str, Any] | None = None
    ) -> None:
        self.name = name
        self.root = root
        self.transport = transport
        self.artifacts: list[Artifact] = []
        self._by_id: dict[str, Artifact] = {}
        self._packets: dict[str, list[CapturedPacket]] = {}
        self._positions: dict[str, tuple[str, int]] = {}
        self._response_positions: dict[str, tuple[str, int]] = {}

    def add(self, artifact: Artifact) -> None:
        """登记一条产物。"""
        self.artifacts.append(artifact)
        # 同 id 重复登记时以先登记的为准
        self._by_id.setdefault(artifact.id, artifact)

    def add_linked_packets(
        self,
        artifact_id: str,
        packets: list[bytes | CapturedPacket],
        *,
        timestamps: list[float | None] | None = None,
    ) -> None:
        """把链路字节挂到它所属的 (tier, transport) 会话中。

        artifact_id 形如 ``<op>#<n>``，需与已登记的产物 id 对应。
        包与帧不再一一对应：构造产物一个包就是一帧，角色由帧序推出；
        抓包产物一个窗口里除了请求与应答还有纯 ACK，角色跟着包走。因此
        这里校验的是「包数 == 角色数」而不是「包数 == 帧数」。
        挂载时即记录各自在会话中的包序号，供 manifest 索引。
        """
        artifact = self._by_id.get(artifact_id)
        if artifact is None:
            raise KeyError(f"未登记的产物 id：{artifact_id!r}")
        if not packets:
            raise ValueError(f"产物 {artifact_id!r} 至少要挂一个包")
        roles = packet_roles(artifact)
        if len(packets) != len(roles):
            raise ValueError(
                f"产物 {artifact_id!r} 有 {len(roles)} 个包位，却挂了 {len(packets)} 个包"
            )
        if timestamps is not None and len(timestamps) != len(packets):
            raise ValueError(
                f"产物 {artifact_id!r} 的时间戳个数 {len(timestamps)} 与包数 {len(packets)} 不符"
            )
        stamps = [None] * len(packets) if timestamps is None else list(timestamps)
        key = session_key(artifact)
        session = self._packets.setdefault(key, [])
        first_index = len(session)
        request_index: int | None = None
        response_index: int | None = None
        for offset, (item, role) in enumerate(zip(packets, roles)):
            index = len(session)
            session.append(_as_packet(item, role, stamps[offset]))
            if role == ROLE_REQUEST and request_index is None:
                request_index = index
            if role == ROLE_RESPONSE and response_index is None:
                response_index = index
        # pcap_index 指的是**承载这条产物自己那几字节**的那一包，不是窗口的
        # 第一包：live 的窗口里第一包常常是握手的 ACK 或上一问的尾巴，请求
        # 字节在后面某一包上。构造产物一个包就是一帧，首包即请求包，两条
        # 路径在这里合流。
        self._positions[artifact_id] = (key, request_index if request_index is not None else first_index)
        if response_index is not None and artifact.id not in self._response_positions:
            # 抓包窗口里应答前面可能夹着 ACK，不能笼统地拿 offset==1 当应答
            self._response_positions[artifact_id] = (key, response_index)

    def add_captured(self, artifact: Artifact) -> None:
        """登记一条抓包产物，并把它抓到的包按链路上看到的原序挂进会话。"""
        if not artifact.captured:
            raise ValueError(
                f"产物 {artifact.id!r} 没有抓到的包，构造产物请走 add + add_linked_packets"
            )
        self.add(artifact)
        self.add_linked_packets(artifact.id, list(artifact.captured))

    def begin_session(
        self, key: str, packets: list[bytes | CapturedPacket], *, timestamps: list[float | None] | None = None
    ) -> None:
        """会话的前导包（TCP 握手）。

        必须在该会话的任何产物挂进来之前调用 —— 前导包要占住包序号，
        产物的 pcap_index 由此偏移。
        """
        session = self._packets.setdefault(key, [])
        if session:
            raise ValueError(f"会话 {key!r} 已经有包了，不能再插入前导包")
        session.extend(self._plain(packets, timestamps))

    def end_session(
        self, key: str, packets: list[bytes | CapturedPacket], *, timestamps: list[float | None] | None = None
    ) -> None:
        """会话的收尾包（TCP 挥手）。"""
        if not packets:
            raise ValueError(f"会话 {key!r} 的收尾包不能为空")
        self._packets.setdefault(key, []).extend(self._plain(packets, timestamps))

    @staticmethod
    def _plain(
        packets: list[bytes | CapturedPacket], timestamps: list[float | None] | None
    ) -> list[CapturedPacket]:
        """前导 / 收尾包不属于任何产物，因此没有角色可查，一律记为 other。"""
        stamps = [None] * len(packets) if timestamps is None else list(timestamps)
        if len(stamps) != len(packets):
            raise ValueError("前导/收尾包的时间戳个数与包数不符")
        return [
            _as_packet(item, ROLE_OTHER, stamp) for item, stamp in zip(packets, stamps)
        ]

    def write(self) -> Path:
        """写出数据集目录，返回根路径。"""
        return write_dataset(
            self.name,
            self.root,
            self.artifacts,
            self._packets,
            self._positions,
            self._response_positions,
            self.transport,
        )


def write_dataset(
    name: str,
    root: Path,
    artifacts: list[Artifact],
    packets: dict[str, list[bytes | CapturedPacket]],
    positions: dict[str, tuple[str, int]] | None = None,
    response_positions: dict[str, tuple[str, int]] | None = None,
    transport: dict[str, Any] | None = None,
) -> Path:
    """写出分层数据集与 manifest.json。

    positions 为「产物 id → (会话键, 包序号)」，response_positions 为响应
    帧的同类记录，由 DatasetBuilder 在挂载链路字节时记录，用于在 manifest
    中精确定位每条产物所在的请求包与响应包。

    只有 positions 命中的产物才会带上 ``pcap_file`` / ``pcap_index`` 字段；
    直接调用本函数而不传 positions 时，manifest 里不会有包位置信息。

    packets 里的包可以是裸链路字节（构造侧）也可以是 CapturedPacket（抓包
    侧，带真实时间戳与方向），本函数开头就统一成后者。

    transport 是本次会话的传输层参数，写进 manifest 后，派生数据集（如
    变异数据集）可以据此原样重建链路封装。

    manifest 里的 ``sessions`` 块记录每个会话的真实包数（含握手与挥手），
    与只数产物自身包的 ``pcap_frame_count`` 是两个口径。
    """
    root.mkdir(parents=True, exist_ok=True)
    positions = positions or {}
    response_positions = response_positions or {}
    sessions = {
        key: [_as_packet(item, ROLE_OTHER, None) for item in plist]
        for key, plist in packets.items()
    }

    counts: dict[str, int] = {}
    entries: list[dict[str, Any]] = []

    for artifact in artifacts:
        tier_dir = root / session_key(artifact)
        frames_dir = tier_dir / "frames"
        write_raw(frames_dir, artifact.id, artifact.payload)

        counts[artifact.tier] = counts.get(artifact.tier, 0) + 1
        entry: dict[str, Any] = {
            "id": artifact.id,
            "protocol": artifact.protocol,
            "transport": artifact.transport,
            "op": artifact.op,
            "variant": artifact.variant,
            "tier": artifact.tier,
            "len": len(artifact.payload),
            "sha256": _sha256(artifact.payload),
            "meta": artifact.metadata,
            "provenance": artifact.provenance,
        }
        position = positions.get(artifact.id)
        if position is not None:
            key, index = position
            entry["pcap_file"] = f"{key}/session.pcap"
            entry["pcap_index"] = index
            entry["pcap_frame_count"] = len(packet_roles(artifact))
        if artifact.response is not None:
            write_raw(frames_dir, f"{artifact.id}.resp", artifact.response)
            entry["resp_len"] = len(artifact.response)
            entry["resp_sha256"] = _sha256(artifact.response)
        response_position = response_positions.get(artifact.id)
        if response_position is not None:
            _, index = response_position
            entry["pcap_resp_index"] = index
        for offset, frame in enumerate(artifact.extra_frames, start=2):
            write_raw(frames_dir, f"{artifact.id}.frame{offset}", frame)
        if artifact.parent_id is not None:
            entry["parent_id"] = artifact.parent_id
        if artifact.mutation is not None:
            entry["mutation"] = artifact.mutation
        if artifact.capture is not None:
            entry["capture"] = artifact.capture
        if artifact.captured:
            # 逐包角色：真实一个窗口里夹着 ACK，光靠 pcap_index / pcap_resp_index
            # 说不清这个窗口到底占了哪些包、每个包是什么。
            entry["packet_roles"] = [packet.role for packet in artifact.captured]
        entries.append(entry)

    serial = bool(transport) and transport.get("kind") == "serial"
    for key, plist in sessions.items():
        tier, transport_dir = key.split("/", 1)
        path = root / tier / transport_dir / "session.pcap"
        links = [packet.link for packet in plist]
        stamps = [packet.timestamp for packet in plist]
        if serial:
            # 串口线上没有链路层，帧体是裸协议字节，方向靠每个包自己的
            # outgoing 标在 SLL 头的 pkttype 上。
            write_pcap(
                path,
                [
                    sll_header(outgoing=packet.outgoing) + packet.link
                    for packet in plist
                ],
                link_type=LINKTYPE_LINUX_SLL,
                timestamps=stamps,
            )
        else:
            write_pcap(path, links, link_type=LINKTYPE_ETHERNET, timestamps=stamps)

    manifest: dict[str, Any] = {
        "dataset": name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "protocols": sorted({artifact.protocol for artifact in artifacts}),
        "counts": counts,
        # 每个会话的真实包数：pcap_frame_count 只数产物自己的包，握手与
        # 挥手不算在内，因此「pcap 里有多少包」要单独记。
        "sessions": {key: len(plist) for key, plist in sessions.items()},
        "artifacts": entries,
    }
    if transport is not None:
        manifest["transport"] = transport
    provenances = sorted({artifact.provenance for artifact in artifacts})
    if len(provenances) > 1 or provenances != [PROVENANCE_SYNTHETIC]:
        # 全构造的数据集不记这个块 —— 它是旧 manifest 的默认形态，写下
        # 去只会让比对型测试多余地改动。
        manifest["provenance"] = provenances
    (root / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return root
