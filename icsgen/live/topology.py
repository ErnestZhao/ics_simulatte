"""live 生成的链路拓扑：netns + veth，把场景声明的 IP 与 MAC 真配到网卡上。

为什么非得开网络命名空间：场景里的 ``src_ip`` / ``dst_ip`` 是任意地址
（默认 192.168.1.10 / 192.168.1.20），本机并不存在。两个进程若都在根命名
空间里，内核会把发往本机地址的包从 loopback 走，抓到的就是 127.0.0.1 而
且场景 MAC 完全失效。把设备（服务端）放进独立命名空间、veth 两端分坐两
侧，真实协议栈才会用场景声明的那两个地址与那两个 MAC 收发 —— 抓下来的包
因此带着真实拓扑。

寻址一律用 **/32 地址 + 一条 on-link 路由**指向对端，而不是 /24：跨子网的
场景（src 在 192.168.1.0/24、dst 在 10.0.0.0/8）照样直连，不必假定场景地址
同网段。ARP 在 scope link 路由上正常工作，解析到的正是对端的场景 MAC，
所以以太网头也是真的。

⚠️ 服务端进程必须在命名空间**里面**创建套接字 —— 在根命名空间里 bind
192.168.1.20 会直接 EADDRNOTAVAIL。所以设备侧统一走 :meth:`Topology.in_namespace`
包出来的子进程。
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Sequence

from ..transport.spec import TransportSpec
from .errors import LiveUnavailableError, TopologyError

#: 命名空间名前缀
NETNS_PREFIX = "icsgen"
#: 宿主侧 veth 端名字前缀（客户端在这一侧）
HOST_IFACE_PREFIX = "ih"
#: 命名空间侧 veth 端名字前缀（设备 / 服务端在这一侧）
DEVICE_IFACE_PREFIX = "id"
#: Linux 接口名上限（IFNAMSIZ 含结尾 NUL）
IFACE_MAXLEN = 14

_TAG_RE = re.compile(r"[^a-z0-9]")

#: 抓包后端：在设备命名空间里跑 tcpdump —— 字面意义的「在服务端抓」
BACKEND_TCPDUMP = "tcpdump"
#: 抓包后端：在宿主侧 veth 端用 scapy 抓。veth 是点对点的管道，帧从一侧
#: 转发到另一侧时字节不变，因此这一侧看到的会话与服务端侧完全一致。
BACKEND_SNIFFER = "sniffer"

#: 可选的抓包后端
CAPTURE_BACKENDS = (BACKEND_TCPDUMP, BACKEND_SNIFFER)

#: 根命名空间里已被占住的地址 → 占用者的 tag。命名空间本身是按 tag 隔离的，
#: 但**宿主端**的地址与路由落在根命名空间的全局表里：两场并发生成用同一份
#: 场景地址时，第二场的 ``ip route add`` 会直接 ``File exists``，即使不报错
#: 内核也只会把包从先建好的那条 veth 发出去 —— 送到另一场生成的设备上去了。
_ADDRESS_HOLDERS: dict[str, str] = {}
_ADDRESS_GATE = threading.Condition()
#: 同一份场景地址被别的生成占着时，最多让它排多久（秒）
ADDRESS_WAIT_SECONDS = 120.0


def make_tag(hint: str | None = None) -> str:
    """造一个用于命名空间与接口命名的短标签。

    标签决定资源名，并发生成的两份拓扑必须互不撞名，所以默认走随机串；
    给了 hint（数据集名、generation id）就把它压成小写十六位以内，方便
    出问题时对着名字认是哪一次生成。
    """
    if hint:
        slug = _TAG_RE.sub("", hint.lower())[:10]
        if slug:
            return slug
    return secrets.token_hex(5)


@dataclass(frozen=True)
class Topology:
    """一份建好的拓扑：命名空间、两端接口与场景地址。"""

    netns: str
    host_iface: str
    device_iface: str
    src_ip: str
    dst_ip: str
    mac_src: str
    mac_dst: str
    #: 传输种类，决定要不要配 IP 地址
    kind: str = "tcp"
    #: 场景声明的 VLAN id，None 表示不打标签
    vlan_id: int | None = None
    #: 标签
    tag: str = ""

    def in_namespace(self, argv: Sequence[str]) -> list[str]:
        """把一条命令包进设备命名空间。

        服务端进程与 ns 内抓包都从这里出，避免各处手拼 ``ip netns exec``。
        """
        return ["ip", "netns", "exec", self.netns, *argv]

    @property
    def device_ip(self) -> str:
        """服务端应该 bind 的地址。"""
        return self.dst_ip

    @property
    def client_ip(self) -> str:
        """客户端应该绑定的源地址。"""
        return self.src_ip

    def capture_iface(self, backend: str) -> str:
        """按抓包后端给出该在后端里监听的接口名。"""
        if backend == BACKEND_TCPDUMP:
            return self.device_iface
        if backend == BACKEND_SNIFFER:
            return self.host_iface
        raise ValueError(f"未知的抓包后端 {backend!r}，可用：{list(CAPTURE_BACKENDS)}")

    def capture_prefix(self, backend: str) -> list[str]:
        """抓包命令需要的 argv 前缀（在设备命名空间里抓要包一层 ip netns exec）。"""
        if backend == BACKEND_TCPDUMP:
            return ["ip", "netns", "exec", self.netns]
        if backend == BACKEND_SNIFFER:
            return []
        raise ValueError(f"未知的抓包后端 {backend!r}，可用：{list(CAPTURE_BACKENDS)}")

    def to_dict(self) -> dict[str, object]:
        """给 manifest 记录用的普通字典。"""
        return {
            "netns": self.netns,
            "host_iface": self.host_iface,
            "device_iface": self.device_iface,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "mac_src": self.mac_src,
            "mac_dst": self.mac_dst,
            "kind": self.kind,
            "vlan_id": self.vlan_id,
        }


def unavailable_reason() -> str | None:
    """live 拓扑建不了的缘故；能建时返回 None。

    只做便宜检查（命令在不在、身份够不够）。真的建不下去由
    :func:`LiveTopology.open` 抛 :class:`TopologyError` 兜住 —— 那时报错
    带着 iproute2 的原话，比这里猜的原因有用。
    """
    if shutil.which("ip") is None:
        return "缺少 iproute2 的 ip 命令，装它才能建 netns 与 veth"
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return "建 netns 与 veth 需要 root（或 CAP_NET_ADMIN + CAP_NET_RAW），请用 sudo 运行"
    if not hasattr(socket, "AF_PACKET"):
        return "本平台的套接字库没有 AF_PACKET，无法在二层收发或抓包"
    return None


def require_topology_support() -> None:
    """不满足前置条件就抛出带下一步动作的错误。"""
    reason = unavailable_reason()
    if reason is not None:
        raise LiveUnavailableError(
            f"无法建立 live 拓扑：{reason}；不需要真实通信的产物可用 --mode synthetic"
        )


def tcpdump_available() -> bool:
    """本机有没有 tcpdump（ns 内抓包后端要用）。"""
    return shutil.which("tcpdump") is not None


class LiveTopology:
    """一份拓扑的生命周期：建、用、拆。

    半途失败也要把已建的东西收干净 —— 残留的 netns 会把后续生成的资源名
    全占住，所以 :meth:`close` 幂等，异常路径上也必须调用。
    """

    def __init__(self, spec: TransportSpec, tag: str | None = None) -> None:
        require_topology_support()
        self.tag = make_tag(tag)
        self.spec = spec
        self.topology: Topology | None = None
        self._netns_created = False
        self._host_link_created = False
        self._claimed: tuple[str, ...] = ()

    # ------------------------------------------------------------ 建与拆

    def open(self) -> "LiveTopology":
        """建命名空间、veth 对与地址，返回自己以便链式使用。"""
        if self.topology is not None:
            raise TopologyError("拓扑已经建好，重复 open 会撞上同名的 netns")
        topo = Topology(
            netns=f"{NETNS_PREFIX}-{self.tag}",
            host_iface=f"{HOST_IFACE_PREFIX}{self.tag}",
            device_iface=f"{DEVICE_IFACE_PREFIX}{self.tag}",
            src_ip=self.spec.src_ip,
            dst_ip=self.spec.dst_ip,
            mac_src=self.spec.mac_src,
            mac_dst=self.spec.mac_dst,
            kind=self.spec.kind,
            vlan_id=self.spec.vlan_id,
            tag=self.tag,
        )
        _check_iface_names(topo)
        _reject_unsupported_link(topo)
        self._claim_addresses(topo)
        try:
            self._create_links(topo)
            self._address(topo)
        except TopologyError:
            self.close()
            raise
        self.topology = topo
        return self

    def _create_links(self, topo: Topology) -> None:
        _ip(["netns", "add", topo.netns])
        self._netns_created = True
        # MAC 必须在建链路时就定下：veth 一端移进命名空间后再改地址，
        # 对端可能已经有会话在用了。
        _ip(
            [
                "link",
                "add",
                topo.host_iface,
                "address",
                topo.mac_src,
                "type",
                "veth",
                "peer",
                "name",
                topo.device_iface,
                "address",
                topo.mac_dst,
                "netns",
                topo.netns,
            ]
        )
        self._host_link_created = True
        _run(["ip", "link", "set", topo.host_iface, "up"])
        _ip(["-n", topo.netns, "link", "set", topo.device_iface, "up"])
        # 命名空间里的 lo 默认是 DOWN 的：不少协议栈（以及它们内部的
        # 127.0.0.1 回环依赖）起来就先探 lo，不起会卡在启动里。
        _ip(["-n", topo.netns, "link", "set", "lo", "up"])

    def _address(self, topo: Topology) -> None:
        """按传输种类配地址。

        二层传输（l2）不需要也不该配 IP —— 那些会话根本不经过 IP 层，
        客户端与设备侧都直接经 AF_PACKET 收发以太网帧（VLAN 标签也由它们
        自己打，见 :mod:`icsgen.live.l2`）。
        """
        if topo.kind == "l2":
            return
        # /32 + 一条指向对端的 on-link 路由：不要求场景地址同网段
        _root_link_command(["ip", "addr", "add", f"{topo.src_ip}/32", "dev", topo.host_iface])
        _root_link_command(
            ["ip", "route", "add", f"{topo.dst_ip}/32", "dev", topo.host_iface, "scope", "link"]
        )
        _ip(["-n", topo.netns, "addr", "add", f"{topo.dst_ip}/32", "dev", topo.device_iface])
        _ip(
            [
                "-n",
                topo.netns,
                "route",
                "add",
                f"{topo.src_ip}/32",
                "dev",
                topo.device_iface,
                "scope",
                "link",
            ]
        )
        # 抓包侧要收得到不是发给本机 MAC 的帧（比如设备回给客户端的帧在
        # 宿主端是入向，正常能收到；但 ARP 重播与非单播帧只有混杂模式才留）
        _run(["ip", "link", "set", topo.host_iface, "promisc", "on"])

    def close(self) -> None:
        """拆除拓扑。删命名空间会连带删掉它那一端的 veth，宿主端要单独删。"""
        if self._netns_created:
            _quiet(["ip", "netns", "del", f"{NETNS_PREFIX}-{self.tag}"])
            self._netns_created = False
        if self._host_link_created:
            _quiet(["ip", "link", "del", f"{HOST_IFACE_PREFIX}{self.tag}"])
            self._host_link_created = False
        self.topology = None
        # 地址要等链路真拆了再放行：先把名额交给排队的那场生成，它的
        # ``ip route add`` 会撞上我们还没删掉的那条路由
        self._release_addresses()

    def __enter__(self) -> "LiveTopology":
        return self.open() if self.topology is None else self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()

    # ------------------------------------------------------------- 查询

    @property
    def ready(self) -> bool:
        return self.topology is not None

    def require(self) -> Topology:
        """拿到拓扑，没建好就说清「要先 open」。"""
        if self.topology is None:
            raise TopologyError("拓扑还没建，先调用 open() 或用 with LiveTopology(...)")
        return self.topology

    # ------------------------------------------------------- 根命名空间地址

    def _claim_addresses(self, topo: Topology) -> None:
        """占住这场生成要在根命名空间里用的地址，占不到就排队。"""
        addrs = _root_addresses(topo)
        if not addrs:
            self._claimed = ()
            return
        deadline = time.monotonic() + ADDRESS_WAIT_SECONDS
        with _ADDRESS_GATE:
            while True:
                busy = [addr for addr in addrs if addr in _ADDRESS_HOLDERS]
                if not busy:
                    break
                if time.monotonic() >= deadline:
                    holders = "、".join(
                        f"{addr}←{_ADDRESS_HOLDERS[addr]}" for addr in busy
                    )
                    raise TopologyError(
                        f"场景地址还被另一场 live 生成占着（{holders}）：根命名空间"
                        "里的地址与路由是全局的，同一份地址只能排队；"
                        "并行跑请给场景另配 src_ip / dst_ip，或改用 --mode synthetic"
                    )
                _ADDRESS_GATE.wait(0.2)
            for addr in addrs:
                _ADDRESS_HOLDERS[addr] = topo.tag
            self._claimed = addrs

    def _release_addresses(self) -> None:
        if not self._claimed:
            return
        with _ADDRESS_GATE:
            for addr in self._claimed:
                # 只收自己占的那份：超时报错后重试可能已换了一个占位者
                if _ADDRESS_HOLDERS.get(addr) == self.tag:
                    del _ADDRESS_HOLDERS[addr]
            self._claimed = ()
            _ADDRESS_GATE.notify_all()


def _root_addresses(topo: Topology) -> tuple[str, ...]:
    """这场生成会落在根命名空间里的地址。

    二层传输不配 IP，宿主端只有一个被拉起但无地址的 veth，因此无需占位；
    命名空间里那一侧（dst_ip 的服务端）天然隔离，也不记。
    """
    return () if topo.kind == "l2" else (topo.src_ip, topo.dst_ip)


def claimed_addresses() -> dict[str, str]:
    """当前被占住的根命名空间地址 → tag（排障与测试用）。"""
    with _ADDRESS_GATE:
        return dict(_ADDRESS_HOLDERS)


def _reject_unsupported_link(topo: Topology) -> None:
    """有些传输建不出可抓包的链路 —— 在动任何内核资源之前就说清。

    放在 :meth:`LiveTopology.open` 建链之前，是为了不给失败的请求留下一个
    已建一半的 netns。
    """
    if topo.kind == "serial":
        raise TopologyError(
            "串口传输没有网络链路可抓包：RTU 会话请走 live 的应用层取字节路径"
            "（provenance=live-app-tap），不要给它建拓扑"
        )
    if topo.vlan_id is not None and topo.kind != "l2":
        # 不在 IP 传输上建 802.1Q 子接口：子接口上的帧带标签，而 tcpdump
        # 把 ``ip host …`` 编成不含 VLAN 偏移的 BPF，过滤器会一个包都不
        # 中。宁可现在报错，也不要交出一份声明了 VLAN、抓下来却没标签的
        # 数据集。
        raise TopologyError(
            f"live 拓扑暂不在 {topo.kind} 传输上建 VLAN 子接口（vlan_id="
            f"{topo.vlan_id}）：二层会话的标签由 AF_PACKET 路径自己打；"
            "其余场景请去掉 vlan_id，或改用 --mode synthetic"
        )


def _check_iface_names(topo: Topology) -> None:
    """接口名超长按 iproute2 的说法会在内核里失败，且报错看不出是名字问题。"""
    for name in (topo.host_iface, topo.device_iface):
        if len(name) > IFACE_MAXLEN:
            raise TopologyError(
                f"接口名 {name!r} 长 {len(name)} 字符，超过 Linux 上限 {IFACE_MAXLEN}"
            )


def _ip(args: list[str]) -> str:
    """跑 ``ip`` 并把 stderr 里的缘故带进错误。"""
    return _run(["ip", *args])


def _root_link_command(argv: list[str]) -> str:
    """在根命名空间里配地址 / 路由，把 ``File exists`` 翻成能下手的报错。

    :meth:`LiveTopology._claim_addresses` 那道排队只在本进程内有效，挡不住另一个
    进程（CLI 与 ``icsgen serve`` 各自一份内存）与异常退出留下的残留 veth；
    那两种情况内核只会说 ``File exists``，看不出该去删谁。
    """
    try:
        return _run(argv)
    except TopologyError as exc:
        if "File exists" not in str(exc):
            raise
        raise TopologyError(
            f"{exc}；根命名空间里已经有同一份场景地址：可能是上一个 live 进程异常退出"
            "留下的残留 veth（``ip netns list`` 里找 icsgen-* 删掉），也可能是另一个"
            "进程正在用这份地址（地址占位只在本进程内生效）—— 请清掉残留、给场景"
            "另配 src_ip / dst_ip，或改用 --mode synthetic"
        ) from exc


def _run(argv: list[str]) -> str:
    try:
        done = subprocess.run(argv, capture_output=True, text=True, check=True)
    except subprocess.CalledProcessError as exc:
        raise TopologyError(
            f"{argv[0] if argv[0] != 'ip' else 'ip ' + ' '.join(argv[1:3])} 失败："
            f"{(exc.stderr or exc.stdout or '').strip() or exc}"
        ) from exc
    except OSError as exc:
        raise TopologyError(f"命令 {argv[0]!r} 跑不起来：{exc}") from exc
    return done.stdout


def _quiet(argv: list[str]) -> None:
    """尽力而为地执行 —— 清理路径上的失败不该盖掉原始错误。"""
    try:
        subprocess.run(argv, capture_output=True, text=True, check=False)
    except OSError:
        pass
