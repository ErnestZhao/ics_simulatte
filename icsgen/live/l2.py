"""二层（AF_PACKET）收发：把 0x8892 / 0x88a4 这类帧真发出去、真收回来。

TCP / UDP 的 live 路径只要用普通套接字，链路头由内核负责；**二层没有这一
层可借** —— PROFINET RT/DCP/PTCP 与 EtherCAT 的帧直接跑在以太网上，既不参
与 IP 也没有端口，要真发就只能开 ``AF_PACKET``。这一模块是这条路的唯一原
语，pnio 与 ethercat 共用，免得两处各自去踩同样的坑。

实测过的前提（``.scratch/probe_l2_send.py`` 与 ``probe_pnio_ns_resp.py``）：

* ``socket(AF_PACKET, SOCK_RAW, htons(ethertype))`` + ``bind((iface,
  ethertype))`` 才会只收到这个上层协议的帧；
* ``sendto`` 的地址**首元素必须是接口名**，五元组形式
  ``(iface, protocol, pkttype, hatype, dst_mac)`` —— 首元素传 int 索引报
  ``AF_PACKET address must be a tuple of two to five elements``；
* 发出去的字节一个都不改 —— 抓到的就是这里写的这份；反过来这也意味着
  **60 字节的以太网最小帧长在这儿没人管**，真网卡会把短帧补零到 60，veth 不
  会。我们**不主动补齐**（见 :meth:`L2Channel.send` 的实测说明）。

打不开套接字就是没有 ``CAP_NET_RAW``：必须**明确报错**，不静默退回构造路径
（与 :func:`icsgen.protocols.pnio.server.run_pnio_server` 的口径一致）。
"""

from __future__ import annotations

import select
import socket
import time
from dataclasses import dataclass
from typing import Iterator, Sequence

from scapy.all import Dot1Q, Ether, get_if_hwaddr

from ..transport.link import encapsulate
from ..transport.spec import TransportSpec
from .errors import LiveUnavailableError

#: VLAN 标签帧的外层 EtherType（打了标签的帧，套接字筛的是这一层）
VLAN_ETHERTYPE = 0x8100
#: ``hatype``：ARPHRD_ETHERNET
_HATYPE_ETHERNET = 1
#: ``pkttype``：0 = 按目的 MAC 单播发出（实测有效；宿主侧不需要广播就用不到 3）
_PKTTYPE_UNICAST = 0
#: 以太网最小帧长（不含 FCS）。真网卡会把短帧补零到这个数，veth 不会 ——
#: 而我们**也不自己补**：RT 的 CycleCounter / DataStatus 在帧尾，tshark 按
#: 帧长算数据区长度，补零直接把它们解错（实测：23 字节的 `Len: 3,
#: Cycle: 7` 补到 60 后变成 `Len: 40, Cycle: 0` 且 DataStatus 解成
#: `Invalid,Backup,Problem,Stop`，见 `.scratch/probe_l2_pad.py`）。所以线上
#: 帧短于这个数是 veth 环境的已知偏差，不是可以就地修的字损。
MIN_FRAME_LEN = 60


def l2_supported() -> bool:
    """本机有没有 AF_PACKET（能不能开原始套接字）。"""
    if not hasattr(socket, "AF_PACKET"):
        return False
    try:
        probe = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x8892))
    except OSError:
        return False
    probe.close()
    return True


def require_l2_support(iface: str) -> None:
    """开不了原始套接字就说清缺什么权限，别让人去猜。"""
    if not hasattr(socket, "AF_PACKET"):
        raise LiveUnavailableError(
            f"本平台（{socket.AF_PACKET if hasattr(socket, 'AF_PACKET') else '无 AF_PACKET'}）"
            "没有 AF_PACKET，二层帧发不出去 —— 请改用支持二层的平台，"
            "或换用该协议的其他传输"
        )
    if not l2_supported():
        raise LiveUnavailableError(
            f"二层收发（{iface}）需要 CAP_NET_RAW 权限 —— 无权限时不静默降级，"
            "请用 root 或给进程加上 CAP_NET_RAW+CAP_NET_ADMIN"
        )


@dataclass(frozen=True)
class L2Peer:
    """一个二层帧的地址与载荷。

    ``payload`` 是剥掉以太头（与可能的 VLAN 标签）之后的全部字节 —— 与
    :mod:`icsgen.live.pairing` 给产物的载荷口径一致，两处都用同一个函数
    取，免得一边剥了另一边没剥。
    """

    src_mac: str
    dst_mac: str
    payload: bytes


def split_frame(link: bytes) -> L2Peer | None:
    """认出一个链路帧的源/目的 MAC 与载荷；不是以太网帧返回 None。

    只用 scapy **读**，绝不 ``bytes(pkt)`` 回写：重新序列化就不是线上那份
    字节了（与配对层同一条纪律）。
    """
    if not link:
        return None
    try:
        frame = Ether(link)
    except Exception:  # noqa: BLE001 —— 残缺帧不是二层会话的一部分
        return None
    if frame.getlayer(Ether) is None:
        return None
    layer: object = frame
    while isinstance(layer, (Ether, Dot1Q)):
        layer = layer.payload  # type: ignore[assignment]
    body = b"" if layer is None else bytes(layer)
    return L2Peer(src_mac=str(frame.src), dst_mac=str(frame.dst), payload=body)


def socket_protocol(ether_type: int, vlan_id: int | None = None) -> int:
    """套接字该筛的那个 EtherType：打了 VLAN 标签的就是外层 0x8100。"""
    return VLAN_ETHERTYPE if vlan_id is not None else int(ether_type)


def interface_mac(iface: str) -> str:
    """本机某个接口当前的硬件地址 —— 手写命令行起二层服务端时用。

    live 路径不需要它（场景里的 ``mac_dst`` 就是设备侧该用的地址，而
    AF_PACKET 发出时内核不会改我们写好的源 MAC），但让人手抄一个 MAC
    去服务真实设备太容错了。
    """
    try:
        mac = get_if_hwaddr(iface)
    except Exception as exc:  # noqa: BLE001 —— 接口不存在 / 没有硬件地址
        raise LiveUnavailableError(
            f"取不到 {iface} 的 MAC 地址：{type(exc).__name__}: {exc}"
        ) from exc
    return str(mac).lower()


class L2Channel:
    """一条接口上的二层收发通道：一端是本机 MAC，另一端是对端 MAC。

    客户端与设备侧用的是同一个类，只是把两个 MAC 对调（设备侧的
    ``local_mac`` 就是场景里的 ``mac_dst``）—— 方向由通道自己带着，调用处
    就不必每次手拼以太头，也不会出现「应答发给了自己」。
    """

    def __init__(
        self,
        *,
        iface: str,
        ether_type: int,
        local_mac: str,
        peer_mac: str,
        vlan_id: int | None = None,
    ) -> None:
        self.iface = iface
        self.ether_type = int(ether_type)
        self.local_mac = local_mac
        self.peer_mac = peer_mac
        self.vlan_id = vlan_id
        #: 出站帧的封装配置：载荷交给 :func:`icsgen.transport.link.encapsulate`
        #: 就得到完整的以太帧（含 VLAN 分支），与数据集落盘用的是同一份代码
        self.spec = TransportSpec(
            kind="l2",
            ether_type=self.ether_type,
            mac_src=local_mac,
            mac_dst=peer_mac,
            vlan_id=vlan_id,
        )
        self._sock: socket.socket | None = None

    # ------------------------------------------------------------ 开与关

    def open(self) -> "L2Channel":
        """绑接口开原始套接字；没权限就报明确的错。"""
        require_l2_support(self.iface)
        protocol = socket_protocol(self.ether_type, self.vlan_id)
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(protocol))
            sock.bind((self.iface, protocol))
        except OSError as exc:
            raise LiveUnavailableError(
                f"二层套接字在 {self.iface} 上开不起来（EtherType 0x{self.ether_type:04x}）："
                f"{type(exc).__name__}: {exc}"
            ) from exc
        sock.settimeout(0.2)
        self._sock = sock
        return self

    def close(self) -> None:
        """关通道。要幂等 —— 会话收尾路径上可能重复调用。"""
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def __enter__(self) -> "L2Channel":
        return self.open() if self._sock is None else self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()

    @property
    def opened(self) -> bool:
        return self._sock is not None

    # -------------------------------------------------------------- 收发

    def send(self, payload: bytes, *, dst_mac: str | None = None) -> bytes:
        """把协议载荷封装成帧发出，返回线上那份字节。

        ``dst_mac`` 缺省发给本通道的对端；设备侧应答时就是客户端 MAC。

        短于 :data:`MIN_FRAME_LEN` 的帧**原样发**（DCP 应答只有 26 字节，真
        网卡会补零到 60）：补零会被 tshark 当成 RT 循环数据的一部分，把帧尾
        的 CycleCounter / DataStatus 整段读错，而不补只是帧长短了一点、
        两个方向都能正常解 —— 真实性上宁可选解得对的那一个。
        """
        sock = self._require()
        target = dst_mac or self.peer_mac
        frame = encapsulate(payload, self.spec)
        # 地址五元组：首元素必须是接口名（见模块 docstring 的实测结论）
        sock.sendto(frame, (self.iface, sock.getsockname()[1], _PKTTYPE_UNICAST,
                            _HATYPE_ETHERNET, _mac_bytes(target)))
        return frame

    def recv(self, timeout: float) -> bytes | None:
        """收一个与本机有关的完整链路帧；等满 ``timeout`` 没有帧返回 None。"""
        for _peer, data in self._frames(timeout):
            return data
        return None

    def recv_payload(self, timeout: float) -> bytes | None:
        """只收**对端发来**的帧的载荷；等不到返回 None。

        自己发出去的那一份也会回到本机的 AF_PACKET 视野里（原始套接字既收
        入向帧也收本机出向帧的拷贝），所以按源 MAC 挑，不靠「第几个包」。
        """
        for peer, _data in self._frames(timeout):
            if peer.src_mac == self.peer_mac:
                return peer.payload
        return None

    def recv_request(self, timeout: float) -> L2Peer | None:
        """收一个**发给本机**的帧（不挑源 MAC），返回它的地址与载荷。

        设备侧用这个：客户端的 MAC 可能事先就知道（live 拓扑里场景已经
        声明），也可能是任意一个控制器（`icsgen serve` 在真网卡上答
        DCP）—— 统一成「回给来包那一个」，调用方拿到的
        :attr:`L2Peer.src_mac` 就是应答该发往的地址。
        """
        for peer, _data in self._frames(timeout):
            if peer.dst_mac == self.local_mac:
                return peer
        return None

    def drain(self, quiet: float = 0.05) -> int:
        """排掉套接字上晚到的帧，返回排掉的个数。

        上一段会话晚到的包不属于这一段：二层套接字没有「连接」可以关，只
        有把缓冲里剩下的读干净。``quiet`` 是连续两次空读之间的等待，读空即
        认为链路上已经静默。
        """
        count = 0
        while True:
            got = [data for _peer, data in self._frames(quiet)]
            if not got:
                return count
            count += len(got)

    def _frames(self, timeout: float) -> Iterator[tuple[L2Peer, bytes]]:
        """在 ``timeout`` 这个总预算内陆续交付看到的帧。

        按截止时间而不是「每次 recv 都等满」：跳过一帧再等满一个 timeout，
        累计等待就没有上限了，噪声一大就会把交互超时拖成假死。
        """
        sock = self._require()
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            try:
                ready, _, _ = select.select([sock], [], [], remaining)
            except (OSError, ValueError) as exc:
                raise LiveUnavailableError(f"{self.iface} 上的二层收包断了：{exc}") from exc
            if not ready:
                return
            try:
                data, _addr = sock.recvfrom(65535)
            except TimeoutError:  # pragma: no cover —— select 已经判过可读
                return
            except OSError as exc:
                raise LiveUnavailableError(f"{self.iface} 上的二层收包断了：{exc}") from exc
            peer = split_frame(data)
            if peer is None:
                continue
            if peer.dst_mac != self.local_mac and peer.src_mac != self.local_mac:
                continue  # 既不是发给本机、也不是本机发出的：旁站流量，不进会话
            yield peer, data

    def _require(self) -> socket.socket:
        if self._sock is None:
            raise LiveUnavailableError(f"二层通道 {self.iface} 还没 open()")
        return self._sock


def _mac_bytes(mac: str) -> bytes:
    """``aa:bb:...`` 形式的 MAC → 6 字节；不合法就报出来。"""
    try:
        raw = bytes.fromhex(str(mac).replace(":", "").replace("-", ""))
    except ValueError as exc:
        raise LiveUnavailableError(f"MAC 地址 {mac!r} 不合法：{exc}") from exc
    if len(raw) != 6:
        raise LiveUnavailableError(f"MAC 地址 {mac!r} 不是 6 字节")
    return raw


def describe(channel: L2Channel, frames: Sequence[bytes]) -> dict[str, object]:
    """这一段的二层收发情况（给 manifest 的服务端描述用）。"""
    return {
        "iface": channel.iface,
        "ether_type": f"0x{channel.ether_type:04x}",
        "local_mac": channel.local_mac,
        "peer_mac": channel.peer_mac,
        "vlan_id": channel.vlan_id,
        "frames": len(frames),
    }
