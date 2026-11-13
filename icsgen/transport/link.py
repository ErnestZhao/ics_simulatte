"""链路封装：把协议帧包装成 Ethernet / IP / TCP / UDP 字节。

序列化时由 Scapy 填充 IP 与 TCP/UDP 的校验和。

串口传输没有以太网封装，协议帧是裸字节；这类帧在 pcap 里按 Linux
cooked capture 记录，帧体前面加一段 SLL 头。
"""

from __future__ import annotations

import struct

from scapy.all import Dot1Q, Ether, IP, TCP, UDP

from .spec import DEFAULT_SOURCE_PORT, TransportSpec

#: SLL 包类型：本机发出
SLL_PKTTYPE_OUTGOING = 4
#: SLL 包类型：本机接收
SLL_PKTTYPE_HOST = 0
#: SLL 头长度
SLL_HEADER_LEN = 16


def sll_header(outgoing: bool, mac: str = "00:00:00:00:00:00") -> bytes:
    """构造 16 字节 Linux SLL 头。

    串口线上没有链路层，裸协议帧按 Linux cooked capture 记录：SLL 头
    声明链路类型与方向，协议字段留 0 表示上层未知，帧体仍是裸协议字节。
    """
    address = bytes.fromhex(mac.replace(":", ""))[:6].ljust(8, b"\x00")
    return struct.pack(
        ">HHH8sH",
        SLL_PKTTYPE_OUTGOING if outgoing else SLL_PKTTYPE_HOST,
        1,  # ARPHRD_ETHERNET
        6,  # 链路层地址长度
        address,
        0,  # 上层协议未知
    )


def encapsulate(
    payload: bytes,
    transport: TransportSpec,
    *,
    seq: int = 0,
    ack: int = 0,
    flags: str = "PA",
) -> bytes:
    """把协议帧封装为链路字节。

    kind 为 serial 时直接返回原始字节（串口链路无 IP/TCP 封装）；
    kind 为 l2 时只封装 Ethernet II 头（可选带 Dot1Q 标签），不带 IP/TCP/UDP。
    """
    if transport.kind == "serial":
        return payload

    ether = Ether(src=transport.mac_src, dst=transport.mac_dst)
    ip = IP(src=transport.src_ip, dst=transport.dst_ip)
    sport = transport.sport if transport.sport is not None else DEFAULT_SOURCE_PORT

    if transport.kind == "l2":
        # 二层帧：只有 Ethernet II 头 —— PROFINET 的 RT/DCP/PTCP 直接跑在
        # 以太网上，不带 IP/TCP/UDP 封装。
        ether = Ether(src=transport.mac_src, dst=transport.mac_dst, type=transport.ether_type)
        if transport.vlan_id is not None:
            ether = Ether(src=transport.mac_src, dst=transport.mac_dst, type=0x8100)
            # 内层 EtherType 必须显式带上：载荷是裸字节时 scapy 不会 bind
            # Dot1Q.type，漏了会让 PROFINET 层（0x8892）彻底失去可解码性。
            ether = ether / Dot1Q(vlan=transport.vlan_id, type=transport.ether_type)
        return bytes(ether / payload)

    if transport.kind == "tcp":
        layer = TCP(sport=sport, dport=transport.dport, seq=seq, ack=ack, flags=flags)
    elif transport.kind == "udp":
        layer = UDP(sport=sport, dport=transport.dport)
    else:
        raise ValueError(f"不支持的传输类型 {transport.kind!r}")

    if transport.vlan_id is not None:
        ether = Ether(src=transport.mac_src, dst=transport.mac_dst, type=0x8100)
        ip = Dot1Q(vlan=transport.vlan_id) / ip

    return bytes(ether / ip / layer / payload)
