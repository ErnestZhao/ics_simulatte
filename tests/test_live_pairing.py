"""抓包窗口的配对：逐包角色、方向归位与 live 产物的字节取舍。

这一层全程离线：帧由 scapy 现拼出来喂给分类器，考的是「一个真实窗口里的
纯 ACK、Nagle 合并段、旁站流量各被判成什么」，不需要 netns 与抓包权限。
"""

from __future__ import annotations

import pytest

from icsgen.emit.dataset import (
    PROVENANCE_LIVE,
    ROLE_ACK,
    ROLE_OTHER,
    ROLE_REQUEST,
    ROLE_RESPONSE,
)
from icsgen.live.capture import CapturedFrame
from icsgen.live.errors import CaptureError
from icsgen.live.pairing import (
    build_live_artifact,
    capture_info,
    classify_window,
    inspect_packet,
    observed_conversations,
    payload_at,
)
from icsgen.live.topology import Topology

SRC_IP = "192.168.1.10"
DST_IP = "192.168.1.20"
SRC_MAC = "02:00:00:00:00:01"
DST_MAC = "02:00:00:00:00:02"

#: 客户端的临时端口由内核随机分配，这里固定一个只为看得清
CLIENT_PORT = 40001


def _topology(kind: str = "tcp") -> Topology:
    return Topology(
        netns="icsgen-abc",
        host_iface="ihabc",
        device_iface="idabc",
        src_ip=SRC_IP,
        dst_ip=DST_IP,
        mac_src=SRC_MAC,
        mac_dst=DST_MAC,
        kind=kind,
    )


def _tcp(destination: str, flags: str, payload: bytes = b"", *, src: str = SRC_IP) -> bytes:
    from scapy.all import Ether, IP, Raw, TCP

    peer = DST_IP if src == SRC_IP else SRC_IP
    sport, dport = (CLIENT_PORT, 502) if src == SRC_IP else (502, CLIENT_PORT)
    packet = Ether(src=SRC_MAC if src == SRC_IP else DST_MAC, dst=destination) / IP(
        src=src, dst=peer
    ) / TCP(sport=sport, dport=dport, flags=flags)
    return bytes(packet / Raw(load=payload)) if payload else bytes(packet)


def _client_tcp(flags: str, payload: bytes = b"") -> bytes:
    return _tcp(DST_MAC, flags, payload)


def _server_tcp(flags: str, payload: bytes = b"") -> bytes:
    return _tcp(SRC_MAC, flags, payload, src=DST_IP)


def _udp(source: str, payload: bytes = b"") -> bytes:
    from scapy.all import Ether, IP, Raw, UDP

    from_server = source == DST_IP
    packet = (
        Ether(src=DST_MAC if from_server else SRC_MAC, dst=SRC_MAC if from_server else DST_MAC)
        / IP(src=source, dst=SRC_IP if from_server else DST_IP)
        / UDP(sport=44818, dport=44818)
    )
    return bytes(packet / Raw(load=payload)) if payload else bytes(packet)


def _l2(payload: bytes, *, from_server: bool = False, vlan: int | None = None) -> bytes:
    from scapy.all import Dot1Q, Ether, Raw

    src, dst = (DST_MAC, SRC_MAC) if from_server else (SRC_MAC, DST_MAC)
    if vlan is not None:
        # 上了标签就得让 Dot1Q 自己带 type，否则重新解帧时这一层认不出来
        return bytes(Ether(src=src, dst=dst) / Dot1Q(vlan=vlan, type=0x8892) / Raw(load=payload))
    return bytes(Ether(src=src, dst=dst, type=0x8892) / Raw(load=payload))


def _window(*frames: bytes, start: float = 1.0) -> list[CapturedFrame]:
    """把若干帧排成一个窗口，时间戳逐包 +1 ms。"""
    return [
        CapturedFrame(timestamp=start + index * 0.001, link=link)
        for index, link in enumerate(frames)
    ]


def _roles(frames: list[CapturedFrame], **kwargs) -> list[str]:
    packets, _views = classify_window(frames, _topology(), **kwargs)
    return [packet.role for packet in packets]


# ================= 逐包视图 =================


def test_direction_comes_from_the_scenario_addresses():
    topo = _topology()
    assert inspect_packet(_client_tcp("PA", b"\x01"), topo).outgoing is True
    assert inspect_packet(_server_tcp("PA", b"\x02"), topo).outgoing is False
    # 过滤器漏进来的旁站流量不是这个会话的一部分，宁可不判也不猜
    assert inspect_packet(_tcp(DST_MAC, "PA", b"\x03", src="10.9.9.9"), topo).outgoing is None


def test_layer_two_direction_falls_back_to_the_scenario_macs():
    topo = _topology(kind="l2")
    assert inspect_packet(_l2(b"\x01\x02"), topo).outgoing is True
    assert inspect_packet(_l2(b"\x01\x02", from_server=True), topo).outgoing is False
    from scapy.all import Ether, Raw

    foreign = bytes(Ether(src="02:00:00:00:00:09", dst=SRC_MAC, type=0x8892) / Raw(load=b"\x00"))
    assert inspect_packet(foreign, topo).outgoing is None


def test_layer_names_follow_what_is_actually_on_the_wire():
    topo = _topology()
    assert inspect_packet(_client_tcp("PA", b"\x01"), topo).layer == "tcp"
    assert inspect_packet(_udp(SRC_IP, b"\x01"), topo).layer == "udp"
    assert inspect_packet(_l2(b"\x01\x02"), topo).layer == "0x8892"

    from scapy.all import ARP, Ether

    arp = bytes(Ether(src=SRC_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(psrc=SRC_IP, pdst=DST_IP))
    assert inspect_packet(arp, topo).layer == "0x0806"


def test_payload_is_the_application_data_only():
    view = inspect_packet(_client_tcp("PA", b"\x01\x02\x03"), _topology())
    assert view.payload == b"\x01\x02\x03"
    assert view.data is True and view.control is False
    assert view.sport == CLIENT_PORT and view.dport == 502


def test_a_pure_ack_carries_no_data():
    view = inspect_packet(_server_tcp("A"), _topology())
    assert view.payload == b""
    # 纯 ACK 不是控制段：它是 live 窗口里多出来的那类包，角色要单独判
    assert view.control is False and view.data is False


def test_a_segment_with_syn_or_fin_is_never_data():
    topo = _topology()
    syn = inspect_packet(_client_tcp("S", b"\x01"), topo)
    assert syn.payload == b"\x01"
    # 带载荷却是 SYN（TFO 之类）也不算应用数据，否则角色判定会认错请求
    assert syn.control is True and syn.data is False
    assert inspect_packet(_client_tcp("FA", b"\x02"), topo).control is True


def test_vlan_id_and_l2_payload_are_read_off_the_headers():
    topo = _topology(kind="l2")
    plain = inspect_packet(_l2(b"\x08\x00\x00\x01"), topo)
    assert plain.vlan_id is None and plain.layer == "0x8892"
    assert plain.payload == b"\x08\x00\x00\x01"
    tagged = inspect_packet(_l2(b"\x08\x00\x00\x01", vlan=7), topo)
    # 二层帧的载荷是剥掉以太与 VLAN 头之后的全部协议字节，layer 看的也是内层
    assert tagged.vlan_id == 7 and tagged.layer == "0x8892"
    assert tagged.payload == b"\x08\x00\x00\x01"


def test_conversation_records_the_observed_endpoints():
    topo = _topology()
    out = inspect_packet(_client_tcp("PA", b"\x01"), topo).conversation()
    assert out["dir"] == "out" and out["layer"] == "tcp"
    assert out["src_ip"] == SRC_IP and out["dst_ip"] == DST_IP
    assert out["sport"] == CLIENT_PORT and out["dport"] == 502
    assert out["mac_src"] == SRC_MAC
    inbound = inspect_packet(_server_tcp("PA", b"\x02"), topo).conversation()
    assert inbound["dir"] == "in"
    l2 = inspect_packet(_l2(b"\x01", vlan=7), topo).conversation()
    assert l2["dir"] == "out" and l2["vlan_id"] == 7
    # 没有端口可记时留下 ethertype，免得 actual 里出现空字段
    assert l2["ethertype"] == "0x8892" and "sport" not in l2


def test_a_foreign_packet_has_no_direction_in_its_conversation():
    entry = inspect_packet(_tcp(DST_MAC, "PA", b"\x01", src="10.9.9.9"), _topology()).conversation()
    assert entry["dir"] == "?"


# ================= 窗口切分 =================


def test_a_real_tcp_handshake_window():
    """握手与延迟 ACK 都在窗口里，角色却只有 request / response 两个。"""
    frames = _window(
        _client_tcp("S"),
        _server_tcp("SA"),
        _client_tcp("A"),
        _client_tcp("PA", b"\x01\x00\x00\x00\x00\x01"),
        _server_tcp("A"),
        _server_tcp("PA", b"\x01\x00\x00\x00\x00\x01\x02"),
        _client_tcp("A"),
    )
    assert _roles(frames) == [
        ROLE_OTHER,
        ROLE_OTHER,
        ROLE_ACK,
        ROLE_REQUEST,
        ROLE_ACK,
        ROLE_RESPONSE,
        ROLE_ACK,
    ]


def test_the_nagle_merged_segment_is_not_a_second_request():
    """两个小请求被并进一段时，只有第一段是本次操作的 request。"""
    frames = _window(
        _client_tcp("PA", b"\x01\x02"),
        _server_tcp("PA", b"\xaa"),
        _client_tcp("PA", b"\x03\x04"),
    )
    assert _roles(frames) == [ROLE_REQUEST, ROLE_RESPONSE, ROLE_OTHER]


def test_a_late_response_is_not_a_second_response():
    frames = _window(
        _client_tcp("PA", b"\x01"),
        _server_tcp("PA", b"\x02"),
        _server_tcp("PA", b"\x03"),
    )
    assert _roles(frames) == [ROLE_REQUEST, ROLE_RESPONSE, ROLE_OTHER]


def test_data_before_the_request_is_not_a_response():
    """服务端在请求之前推的数据（主动上报）不能顶掉真正的应答位。"""
    frames = _window(
        _server_tcp("PA", b"\x99"),
        _client_tcp("PA", b"\x01"),
        _server_tcp("PA", b"\x02"),
    )
    assert _roles(frames) == [ROLE_OTHER, ROLE_REQUEST, ROLE_RESPONSE]


def test_unsolicited_server_push_has_no_response_role():
    """不应答的操作里，服务端推的流归 other —— 它不是这次问答的应答。"""
    frames = _window(
        _client_tcp("PA", b"\x01"),
        _server_tcp("PA", b"\x02"),
    )
    assert _roles(frames, expect_response=False) == [ROLE_REQUEST, ROLE_OTHER]


def test_a_udp_window_pairs_the_same_way():
    frames = _window(_udp(SRC_IP, b"\x01"), _udp(DST_IP, b"\x02"))
    assert _roles(frames) == [ROLE_REQUEST, ROLE_RESPONSE]


def test_an_empty_datagram_is_neither_ack_nor_data():
    """UDP 没有 ACK 位可依据，空数据报只能落进 other。"""
    frames = _window(_udp(SRC_IP, b"\x01"), _udp(DST_IP))
    assert _roles(frames) == [ROLE_REQUEST, ROLE_OTHER]


def test_foreign_traffic_never_takes_a_role():
    frames = _window(
        _tcp(DST_MAC, "PA", b"\x01", src="10.9.9.9"),
        _client_tcp("PA", b"\x02"),
        _server_tcp("PA", b"\x03"),
    )
    assert _roles(frames) == [ROLE_OTHER, ROLE_REQUEST, ROLE_RESPONSE]


def test_bytes_and_timestamps_are_carried_through_untouched():
    frames = _window(_client_tcp("PA", b"\x01"), start=17.5)
    packets, _views = classify_window(frames, _topology())
    assert len(packets) == 1
    assert packets[0].link == frames[0].link
    assert packets[0].timestamp == 17.5


def test_a_packet_of_unknown_direction_is_booked_as_outgoing():
    """认不出方向时按客户端发出记账 —— 方向位只影响串口 SLL 头，抓包产物
    本来就不走那条路，宁可留个粗记也不要留空。"""
    frames = _window(_tcp(DST_MAC, "PA", b"\x01", src="10.9.9.9"))
    packets, _views = classify_window(frames, _topology())
    assert packets[0].role == ROLE_OTHER
    assert packets[0].outgoing is True


# ================= 取载荷与窗口元信息 =================


def test_payload_at_returns_the_first_packet_of_that_role():
    frames = _window(
        _client_tcp("PA", b"\x01"),
        _server_tcp("PA", b"\x02"),
        _server_tcp("PA", b"\x03"),
    )
    packets, views = classify_window(frames, _topology())
    assert payload_at(views, packets, ROLE_REQUEST) == b"\x01"
    assert payload_at(views, packets, ROLE_RESPONSE) == b"\x02"


def test_payload_at_returns_none_when_the_role_is_absent():
    frames = _window(_server_tcp("A"))
    packets, views = classify_window(frames, _topology())
    assert payload_at(views, packets, ROLE_REQUEST) is None


def test_capture_info_spans_out_of_order_timestamps():
    frames = [
        CapturedFrame(timestamp=2.0, link=_client_tcp("PA", b"\x01")),
        CapturedFrame(timestamp=1.5, link=_server_tcp("A")),
        CapturedFrame(timestamp=2.25, link=_client_tcp("A")),
    ]
    info = capture_info(frames, {"iface": "ihabc", "backend": "tcpdump"})
    assert info["packet_count"] == 3
    assert info["first_ts"] == 1.5 and info["last_ts"] == 2.25
    # 后端自己的描述一个字都不能被覆盖
    assert info["iface"] == "ihabc" and info["backend"] == "tcpdump"


def test_capture_info_on_an_empty_window():
    assert capture_info([], {}) == {"packet_count": 0, "first_ts": None, "last_ts": None}


def test_observed_conversations_dedupes_and_drops_foreign_traffic():
    frames = _window(
        _client_tcp("S"),
        _client_tcp("PA", b"\x01"),
        _server_tcp("PA", b"\x02"),
        _tcp(DST_MAC, "PA", b"\x03", src="10.9.9.9"),
    )
    _packets, views = classify_window(frames, _topology())
    seen = observed_conversations(views)
    # 同方向同端口的两个包算一条会话；认不出方向的那个不进 actual
    assert len(seen) == 2
    assert {entry["dir"] for entry in seen} == {"out", "in"}


def test_observed_conversations_honours_the_limit():
    from scapy.all import Ether, IP, Raw, TCP

    def segment(dport: int) -> bytes:
        return bytes(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(src=SRC_IP, dst=DST_IP)
            / TCP(sport=CLIENT_PORT, dport=dport, flags="PA")
            / Raw(load=b"\x01")
        )

    views = [inspect_packet(segment(502), _topology()) for _ in range(3)]
    # 同一条会话只记一次，limit 只在真有多条时生效
    assert len(observed_conversations(views)) == 1
    foreign = [
        inspect_packet(_tcp(DST_MAC, "PA", bytes([i]), src=f"10.9.9.{i}"), _topology())
        for i in range(1, 4)
    ]
    assert observed_conversations(foreign, limit=2) == []
    many = [inspect_packet(segment(502 + i), _topology()) for i in range(4)]
    assert len(observed_conversations(many, limit=2)) == 2


# ================= live 产物 =================


def _artifact(frames: list[CapturedFrame], **overrides):
    fields = {
        "artifact_id": "legit/modbus_tcp/0001_read_holding_registers",
        "protocol": "modbus",
        "transport": "tcp",
        "op": "read_holding_registers",
        "variant": "normal",
        "tier": "legit",
        "frames": frames,
        "topology": _topology(),
    }
    fields.update(overrides)
    return build_live_artifact(**fields)


def test_artifact_bytes_come_from_the_capture_not_from_the_expectation():
    """外部栈编出的 PDU 与预期不一致时，改记录不改字节。"""
    frames = _window(_client_tcp("PA", b"\x00\x01\x00\x00\x00\x06\x01\x03"), _server_tcp("PA", b"\xff"))
    artifact, views = _artifact(
        frames, expected_payload=b"\x00\x09\x00\x00\x00\x06\x01\x03", expected_response=b"\x02"
    )
    assert artifact.payload == b"\x00\x01\x00\x00\x00\x06\x01\x03"
    assert artifact.response == b"\xff"
    assert artifact.metadata["payload_matches_expected"] is False
    assert artifact.metadata["response_matches_expected"] is False
    assert len(artifact.metadata["expected_payload_sha256"]) == 64
    assert "response_missing" not in artifact.metadata
    assert views[0].payload == artifact.payload


def test_matching_expectations_leave_no_deviation_record():
    payload = b"\x00\x01\x00\x00\x00\x06\x01\x03"
    response = b"\x00\x01\x00\x00\x00\x03\x01\x02"
    artifact, _views = _artifact(
        _window(_client_tcp("PA", payload), _server_tcp("PA", response)),
        expected_payload=payload,
        expected_response=response,
    )
    assert artifact.metadata["payload_matches_expected"] is True
    assert artifact.metadata["response_matches_expected"] is True
    assert "expected_payload_sha256" not in artifact.metadata


def test_a_missing_response_is_recorded_as_response_missing():
    """「该回却没回」与「回得不对」是两类偏差，得分开记账。"""
    artifact, _views = _artifact(
        _window(_client_tcp("PA", b"\x01"), _server_tcp("A")),
        expected_response=b"\x02",
    )
    assert artifact.response is None
    assert artifact.metadata["response_missing"] is True
    assert artifact.metadata["response_matches_expected"] is False


def test_an_unanswered_operation_records_no_missing_response():
    artifact, _views = _artifact(
        _window(_client_tcp("PA", b"\x01"), _server_tcp("A")),
        expect_response=False,
    )
    assert artifact.response is None
    assert "response_missing" not in artifact.metadata
    assert "response_matches_expected" not in artifact.metadata


def test_artifact_is_marked_live_and_lists_the_roles():
    frames = _window(
        _client_tcp("S"),
        _client_tcp("PA", b"\x01"),
        _server_tcp("A"),
        _server_tcp("PA", b"\x02"),
        _client_tcp("A"),
    )
    artifact, _views = _artifact(
        frames,
        capture=capture_info(frames, {"iface": "ihabc", "backend": "tcpdump"}),
        session_suffix="s1",
    )
    assert artifact.provenance == PROVENANCE_LIVE
    assert artifact.metadata["live_capture"] is True
    assert artifact.captured[0].role == ROLE_OTHER
    assert artifact.capture["iface"] == "ihabc"
    # packet_count 来自抓包后端的口径（capture_info），roles 来自配对
    assert artifact.capture["packet_count"] == 5
    assert artifact.capture["roles"] == [
        ROLE_OTHER,
        ROLE_REQUEST,
        ROLE_ACK,
        ROLE_RESPONSE,
        ROLE_ACK,
    ]
    # 会话后缀决定它挂进哪个 pcap，malformed 的构造产物要能分开
    assert artifact.session_suffix == "s1"


def test_a_window_without_a_request_is_an_error_naming_the_roles():
    with pytest.raises(CaptureError) as info:
        _artifact(_window(_server_tcp("A"), _server_tcp("PA", b"\x01")))
    message = str(info.value)
    assert "没有客户端发出的应用数据" in message
    assert "抓到 2 个包" in message
    assert ROLE_OTHER in message


def test_existing_metadata_survives_the_capture_bookkeeping():
    frames = _window(_client_tcp("PA", b"\x01"), _server_tcp("PA", b"\x02"))
    artifact, _views = _artifact(frames, metadata={"semantic": "keep"})
    assert artifact.metadata["semantic"] == "keep"
    assert artifact.metadata["live_capture"] is True
