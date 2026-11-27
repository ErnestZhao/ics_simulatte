"""标准 libpcap 文件写出。

自己写文件头与包记录，不依赖 Scapy 的 pcap 写出，以便精确控制字节；
产物可被 Scapy 的 rdpcap 与 Wireshark 正常读取。
"""

from __future__ import annotations

import struct
from pathlib import Path

#: libpcap 文件头的 magic（小端）
PCAP_MAGIC = 0xA1B2C3D4
#: 链路类型：1 = Ethernet
LINKTYPE_ETHERNET = 1
#: 链路类型：113 = Linux cooked capture（SLL），串口传输用
LINKTYPE_LINUX_SLL = 113
#: 单包最大长度
SNAPLEN = 65535


def write_pcap(
    path: Path,
    packets: list[bytes],
    *,
    link_type: int = LINKTYPE_ETHERNET,
    timestamps: list[float | None] | None = None,
) -> None:
    """把若干链路字节写成 pcap 文件。

    timestamps 给了就按真实抓取时刻写包头（抓包数据集的时间间隔才是真的），
    没给或某一项为 None 则写 0 —— 那是构造侧的原有行为，字节完全不变。
    时间戳拆成秒 + 微秒，小数部分四舍五入到微秒后可能满 1e6，要进到秒位。
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if timestamps is not None and len(timestamps) != len(packets):
        raise ValueError(f"时间戳个数 {len(timestamps)} 与包数 {len(packets)} 不符")
    stamps = [None] * len(packets) if timestamps is None else list(timestamps)
    with path.open("wb") as fh:
        fh.write(
            struct.pack(
                "<IHHiIII",
                PCAP_MAGIC,
                2,
                4,
                0,
                0,
                SNAPLEN,
                link_type,
            )
        )
        for packet, stamp in zip(packets, stamps):
            fh.write(struct.pack("<IIII", *_timestamp_fields(stamp), len(packet), len(packet)))
            fh.write(packet)


def _timestamp_fields(stamp: float | None) -> tuple[int, int]:
    """Unix 时间戳 → pcap 包头的 (ts_sec, ts_usec)。None 或负数一律归 0。"""
    if stamp is None or stamp < 0:
        return 0, 0
    sec = int(stamp)
    usec = round((stamp - sec) * 1_000_000)
    if usec >= 1_000_000:  # 四舍五入推到下一秒，进位而不是写越界的微秒
        sec, usec = sec + 1, usec - 1_000_000
    return sec, usec
