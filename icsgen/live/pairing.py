"""把抓到的包切给具体操作，并定下每个包在会话里的角色。

真实一次问答不只有一个请求一个应答：客户端的第三个握手 ACK、服务端的延迟
ACK、窗口更新都会夹在中间，Nagle 还可能把两个小请求并进同一个段。所以
「第 i 个包 == 第 i 帧」这种对应关系在 live 层不成立，必须按**方向 + 有无
应用数据 + TCP 控制位**来判角色：

* 客户端发出、带应用数据、且是本窗口第一个这样的包 → request
* 服务端发出、带应用数据、请求已出现过、且这个操作本该有应答 → response
* 不带应用数据、只有 ACK 位 → ack
* 其余（SYN / SYN-ACK / FIN / RST、重复段、应答之后又来的数据、服务端在
  不应答的操作里主动推的流）→ other

判方向靠场景声明的那两个地址与 MAC —— 拓扑就是把它们真配到网卡上的，所以
抓到的包里的地址与场景地址是同一份，不需要猜。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from scapy.all import Dot1Q, Ether, IP, TCP, UDP

from ..emit.dataset import (
    PROVENANCE_LIVE,
    ROLE_ACK,
    ROLE_OTHER,
    ROLE_REQUEST,
    ROLE_RESPONSE,
    Artifact,
    CapturedPacket,
)
from .capture import CapturedFrame
from .errors import CaptureError
from .topology import Topology

#: 带这些控制位的段不是普通数据包，即使有载荷也不算 request / response
_CONTROL_FLAGS = ("S", "F", "R")


@dataclass(frozen=True)
class PacketView:
    """一个包在配对与记账时关心的全部事实。

    一次解析拿全，后面的角色判定、manifest 的实际会话记录都复用这份视图
    —— 反复 scapy 解析同一帧既慢，又可能在两处得出不一样的结论。
    """

    #: True = 客户端发出，False = 服务端发出，None = 认不出方向
    outgoing: bool | None
    #: 应用数据；二层帧是剥掉以太（与 VLAN）头之后的全部字节
    payload: bytes
    #: TCP 控制位；没有 TCP 层时为空串
    flags: str
    #: 看到的上层：tcp / udp / ip（有 IP 无 TCP/UDP）/ l2
    layer: str
    src_mac: str = ""
    dst_mac: str = ""
    src_ip: str | None = None
    dst_ip: str | None = None
    sport: int | None = None
    dport: int | None = None
    vlan_id: int | None = None

    @property
    def control(self) -> bool:
        return any(flag in self.flags for flag in _CONTROL_FLAGS)

    @property
    def data(self) -> bool:
        """是不是一个带应用数据的段（控制段与纯 ACK 都不算）。"""
        return bool(self.payload) and not self.control

    def conversation(self) -> dict[str, object]:
        """实际观测到的会话端点，供 manifest 的 transport.actual 用。"""
        entry: dict[str, object] = {
            "dir": "out" if self.outgoing else "in" if self.outgoing is False else "?",
            "mac_src": self.src_mac,
            "mac_dst": self.dst_mac,
            "layer": self.layer,
        }
        if self.vlan_id is not None:
            entry["vlan_id"] = self.vlan_id
        if self.src_ip is not None:
            entry["src_ip"] = self.src_ip
            entry["dst_ip"] = self.dst_ip
        if self.sport is not None:
            entry["sport"] = self.sport
            entry["dport"] = self.dport
        else:
            entry["ethertype"] = self.layer
        return entry


def inspect_packet(link: bytes, topology: Topology) -> PacketView:
    """认出一个包的方向、载荷与控制位。

    只用 scapy **读**字段，绝不 `bytes(pkt)` 回写 —— 一旦重新序列化，抓包
    就又变成构造了。
    """
    frame = Ether(link)
    dot1q = frame.getlayer(Dot1Q)
    src_mac, dst_mac = str(frame.src), str(frame.dst)
    net = frame.getlayer(IP)
    transport = frame.getlayer(TCP) or frame.getlayer(UDP)
    if transport is not None:
        layer = "udp" if isinstance(transport, UDP) else "tcp"
    elif net is not None:
        layer = "ip"
    elif dot1q is not None:
        # VLAN 头盖住了真正的 EtherType：报 0x8100 会让 manifest 里的二层
        # 会话看不出是 PROFINET 还是 EtherCAT
        layer = f"0x{int(dot1q.type):04x}"
    else:
        layer = f"0x{frame.type:04x}"
    return PacketView(
        outgoing=_direction(net, src_mac, topology),
        payload=_payload(frame, transport, net),
        flags=str(transport.flags) if transport is not None and hasattr(transport, "flags") else "",
        layer=layer,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=str(net.src) if net is not None else None,
        dst_ip=str(net.dst) if net is not None else None,
        sport=int(transport.sport) if transport is not None else None,
        dport=int(transport.dport) if transport is not None else None,
        vlan_id=int(dot1q.vlan) if dot1q is not None else None,
    )


def _direction(net: object, src_mac: str, topology: Topology) -> bool | None:
    """有 IP 层就按场景地址判方向，否则按场景 MAC 判。"""
    if net is not None:
        if net.src == topology.src_ip:
            return True
        if net.src == topology.dst_ip:
            return False
        return None
    if src_mac == topology.mac_src:
        return True
    if src_mac == topology.mac_dst:
        return False
    return None


def _payload(frame: Ether, transport: object, net: object) -> bytes:
    if transport is not None:
        return bytes(transport.payload)
    if net is not None:
        return b""
    # 二层帧：以太（与可能的 VLAN）头之后全是协议字节
    layer: object = frame
    while isinstance(layer, (Ether, Dot1Q)):
        layer = layer.payload
    return b"" if layer is None else bytes(layer)


def classify_window(
    frames: Sequence[CapturedFrame],
    topology: Topology,
    *,
    expect_response: bool = True,
) -> tuple[list[CapturedPacket], list[PacketView]]:
    """给一个窗口里的每个包定角色。

    返回（带角色的包，逐包视图）—— 后者留给取载荷与记偏差用，不必再把
    同样的字节解析一遍。
    """
    packets: list[CapturedPacket] = []
    views: list[PacketView] = []
    seen_request = False
    seen_response = False
    for frame in frames:
        view = inspect_packet(frame.link, topology)
        views.append(view)
        packets.append(
            CapturedPacket(
                link=frame.link,
                role=_role_of(view, seen_request, seen_response, expect_response),
                # 认不出方向的包按客户端发出记账：串口那侧的方向位只影响
                # SLL 头，而抓包产物本来就不是串口路径
                outgoing=view.outgoing is not False,
                timestamp=frame.timestamp,
            )
        )
        if view.data:
            if view.outgoing and not seen_request:
                seen_request = True
            elif view.outgoing is False and seen_request and not seen_response:
                seen_response = True
    return packets, views


def _role_of(
    view: PacketView, seen_request: bool, seen_response: bool, expect_response: bool
) -> str:
    """定一个包的角色：看方向、有无载荷、以及本窗口此前出现过什么。"""
    if view.outgoing is None or view.control:
        return ROLE_OTHER
    if not view.payload:
        return ROLE_ACK if "A" in view.flags else ROLE_OTHER
    if view.outgoing:
        return ROLE_REQUEST if not seen_request else ROLE_OTHER
    if not seen_request or seen_response or not expect_response:
        return ROLE_OTHER
    return ROLE_RESPONSE


def payload_at(views: Sequence[PacketView], packets: Sequence[CapturedPacket], role: str) -> bytes | None:
    """本窗口里第一个该角色包的应用数据。"""
    for view, packet in zip(views, packets):
        if packet.role == role:
            return view.payload
    return None


def capture_info(
    frames: Sequence[CapturedFrame], describe: dict[str, object]
) -> dict[str, object]:
    """一个窗口的抓包元信息，写进 manifest 的 capture 块。"""
    stamps = [frame.timestamp for frame in frames]
    info: dict[str, object] = dict(describe)
    info["packet_count"] = len(frames)
    info["first_ts"] = min(stamps) if stamps else None
    info["last_ts"] = max(stamps) if stamps else None
    return info


def observed_conversations(views: Sequence[PacketView], *, limit: int = 8) -> list[dict[str, object]]:
    """抓包真正看到的会话（去重后）。

    场景声明的是**期望**，这一份是**观测**：真实栈用的临时端口由内核随机
    分配，只有抓下来才知道是多少。两者都记进 manifest 才谈得上事后核对。
    """
    seen: list[dict[str, object]] = []
    known: set[tuple] = set()
    for view in views:
        if view.outgoing is None:
            # 认不出方向的包不是这个会话的一部分（组播、广播、或是过滤器
            # 漏进来的旁站流量），记进 actual 只会让人误读成场景地址在动
            continue
        key = (view.src_ip, view.dst_ip, view.sport, view.dport, view.src_mac)
        if key in known:
            continue
        known.add(key)
        seen.append(view.conversation())
        if len(seen) >= limit:
            break
    return seen


def build_live_artifact(
    *,
    artifact_id: str,
    protocol: str,
    transport: str,
    op: str,
    variant: str,
    tier: str,
    frames: Sequence[CapturedFrame],
    topology: Topology,
    expect_response: bool = True,
    expected_payload: bytes | None = None,
    expected_response: bytes | None = None,
    metadata: dict[str, object] | None = None,
    capture: dict[str, object] | None = None,
    session_suffix: str = "",
) -> tuple[Artifact, list[PacketView]]:
    """一个抓包窗口 → 一条 live 产物。

    产物里的 payload / response **以抓到的字节为准**：外部真实协议栈编出来
    的 PDU 与本仓 codec 的预期不完全一致时（事务号、保留字段、甚至应答长
    度），改的是记录而不是字节，偏差留在 metadata 里可查。

    ``expected_response`` 同样是预期而不是事实：真实服务端对同一个请求回什
    么由它自己定（该回异常却回了正常应答，就是语义偏差，必须记下来）。
    """
    packets, views = classify_window(frames, topology, expect_response=expect_response)
    payload = payload_at(views, packets, ROLE_REQUEST)
    if payload is None:
        raise CaptureError(
            f"产物 {artifact_id!r} 的抓包窗口里没有客户端发出的应用数据"
            f"（抓到 {len(frames)} 个包，角色 {[p.role for p in packets]}）"
        )
    response = payload_at(views, packets, ROLE_RESPONSE) if expect_response else None
    info = dict(capture or {})
    info["roles"] = [packet.role for packet in packets]
    merged = dict(metadata or {})
    merged["live_capture"] = True
    if expected_payload is not None:
        merged["payload_matches_expected"] = expected_payload == payload
        if expected_payload != payload:
            merged["expected_payload_sha256"] = _sha(expected_payload)
    if expected_response is not None or response is not None:
        # 该有应答却没抓到来，与抓到了但不等于预期，是两类不同的偏差，
        # 分开记账才能看出是「对端不应答」还是「对端应答不一样」
        merged["response_matches_expected"] = expected_response == response
        if response is None and expected_response is not None:
            merged["response_missing"] = True
    artifact = Artifact(
        id=artifact_id,
        protocol=protocol,
        transport=transport,
        op=op,
        variant=variant,
        tier=tier,
        payload=payload,
        response=response,
        metadata=merged,
        captured=tuple(packets),
        provenance=PROVENANCE_LIVE,
        capture=info,
        session_suffix=session_suffix,
    )
    return artifact, views


def _sha(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()
