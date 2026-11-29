"""live 抓包：把链路上的帧原样收下来，一个字节都不重新封装。

两个后端：

* **tcpdump**（默认）—— 在设备命名空间里跑 ``stdbuf -o0 tcpdump --immediate-mode
  -l -w -``，字面意义的「在服务端抓」。stdout 是标准 pcap 字节流，本模块
  边收边解析包记录，拿到的就是内核交给 libpcap 的原始帧。
* **sniffer** —— 在宿主侧 veth 端用 scapy 的 ``AsyncSniffer`` 抓。veth 是
  点对点管道，帧从一侧到另一侧不改字节，因此这一侧看到的会话与服务端侧
  完全一致；这个后端不依赖 tcpdump，但要靠 ``pkt.original`` 才拿得到原始
  字节（``bytes(pkt)`` 会经过 scapy 的重新序列化，那是另一种字节）。

两个后端都只交付 ``(真实时间戳, 原始链路字节)``，绝不交付
``bytes(scapy 解析后的包)`` —— 一旦重新序列化，选项填充顺序、保留字段、
校验和位置都可能变，抓包就退化成了另一种构造。
"""

from __future__ import annotations

import logging
import os
import queue
import shlex
import shutil
import struct
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from typing import BinaryIO, Callable, Protocol

from ..transport.pcap import LINKTYPE_ETHERNET, PCAP_MAGIC
from .errors import CaptureError
from .topology import BACKEND_SNIFFER, BACKEND_TCPDUMP, Topology

logger = logging.getLogger(__name__)

#: pcap 文件头长度
GLOBAL_HEADER_LEN = 24
#: pcap 包记录头长度
RECORD_HEADER_LEN = 16
#: pcap magic（0xA1B2C3D4）按**大端**读出来的四种形态。magic 是按本机字节序
#: 写的，因此大端读出 0xA1B2C3D4 说明文件本身就是大端，读出 0xD4C3B2A1
#: 说明它来自小端机器 —— 搞反了会把整个包记录头读成一堆不相干的数。
_MAGIC_USEC_BE = PCAP_MAGIC
_MAGIC_USEC_LE = 0xD4C3B2A1
_MAGIC_NSEC_BE = 0xA1B23C4D
_MAGIC_NSEC_LE = 0x4D3CB2A1

#: 等第一个包的默认硬超时（秒）
DEFAULT_WINDOW_TIMEOUT = 3.0
#: 链路静默多久算本次交互结束（秒）—— 真实 TCP 的延迟 ACK 一般在几十毫秒
#: 量级，250 ms 足够把收尾的 ACK 收进同一个窗口，又不至于让每条操作等太久
DEFAULT_QUIESCENCE = 0.25
#: 等抓包后端真把过滤器装上的上限（秒）
READY_TIMEOUT = 5.0
#: tcpdump 绑好 socket 后往 stderr 打的第一个消息
_TCPDUMP_READY_MARKER = "listening on"


def _unbuffer_prefix() -> list[str]:
    """无缓冲包装：让 tcpdump 的 pcap 流逐包刷出来。

    没有它，窗口切分就是错的：一次交互的最后一个包（客户端对应答的那个
    ACK）会被留在 stdio 缓冲区里，等下一批包把它顶出来才交付。实测这套
    节奏下 ``-l`` 单独用的滞后是中位 21 ms / p90 272 ms / 最大 787 ms，
    正好盖过 250 ms 的静默期，于是这个包被判给了下一段会话；换成
    ``stdbuf -o0`` 之后同一组样本是中位 0.2 ms / 最大 5.3 ms。
    """
    if shutil.which("stdbuf") is None:
        logger.warning("没有 stdbuf，tcpdump 的输出缓冲会让窗口尾部包迟到半拍")
        return []
    return ["stdbuf", "-o0"]


@dataclass(frozen=True)
class CapturedFrame:
    """链路上抓到的一个包：原始字节 + 抓取时刻。"""

    timestamp: float
    link: bytes


class CaptureSource(Protocol):
    """抓包后端的公共契约：起、增量取、停。

    ``poll`` 必须是非阻塞的 —— 一次交互的窗口靠反复 poll 拼出来，
    阻塞在读上就没法实现「静默 250 ms 就收口」。
    """

    backend: str

    def start(self) -> None: ...

    def poll(self) -> list[CapturedFrame]: ...

    def stop(self) -> None: ...

    def describe(self) -> dict[str, object]: ...


def _decode_global_header(block: bytes) -> tuple[str, float, int]:
    """解析 pcap 文件头，返回 (字节序, 时间戳精度, 链路类型)。

    精度只有微秒与纳秒两种，按 magic 认；链路类型必须与数据集落盘时的
    口径一致，否则写出去的 pcap 会贴错头。
    """
    raw_magic = struct.unpack(">I", block[:4])[0]
    if raw_magic == _MAGIC_USEC_BE:
        endian, scale = ">", 1e-6
    elif raw_magic == _MAGIC_USEC_LE:
        endian, scale = "<", 1e-6
    elif raw_magic == _MAGIC_NSEC_BE:
        endian, scale = ">", 1e-9
    elif raw_magic == _MAGIC_NSEC_LE:
        endian, scale = "<", 1e-9
    else:
        raise CaptureError(f"抓包流的 pcap magic 不对：0x{raw_magic:08x}")
    _major, _minor, _thiszone, _sigfigs, _snaplen, network = struct.unpack(
        f"{endian}HHiIII", block[4:]
    )
    return endian, scale, network


def _read_exactly(read: Callable[[int], bytes], size: int) -> bytes | None:
    """从非缓冲的流里读满 size 字节；EOF 时返回 None。"""
    if size == 0:
        return b""
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = read(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class _StreamRecordReader:
    """从字节流里一条一条读出 pcap 包记录。"""

    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream
        self.endian = "<"
        self.scale = 1e-6
        self.link_type = LINKTYPE_ETHERNET
        self._header_done = False

    def read_header(self) -> None:
        block = _read_exactly(self._stream.read, GLOBAL_HEADER_LEN)
        if block is None:
            raise CaptureError("抓包流在文件头之前就结束了，抓包后端可能没起来")
        self.endian, self.scale, self.link_type = _decode_global_header(block)
        self._header_done = True

    def read_record(self) -> CapturedFrame | None:
        """读出一条包记录；流结束返回 None。"""
        if not self._header_done:
            self.read_header()
        head = _read_exactly(self._stream.read, RECORD_HEADER_LEN)
        if head is None:
            return None
        sec, frac, incl_len, _orig_len = struct.unpack(f"{self.endian}IIII", head)
        link = _read_exactly(self._stream.read, incl_len)
        if incl_len and link is None:
            raise CaptureError(f"包记录缺了 {incl_len} 字节载荷，抓包流被截断了")
        return CapturedFrame(timestamp=sec + frac * self.scale, link=link or b"")


class TcpdumpCapture:
    """在设备命名空间里跑 tcpdump，从它的 stdout 增量读包。"""

    backend = BACKEND_TCPDUMP

    def __init__(
        self,
        topology: Topology,
        *,
        bpf: str = "",
        iface: str | None = None,
        snaplen: int = 0,
    ) -> None:
        self.topology = topology
        self.bpf = bpf
        self.iface = iface or topology.capture_iface(BACKEND_TCPDUMP)
        #: -s 0 = 不截断，整个帧都要
        self.snaplen = snaplen
        self.link_type: int | None = None
        self._frames: queue.SimpleQueue[CapturedFrame] = queue.SimpleQueue()
        self._proc: subprocess.Popen[bytes] | None = None
        self._thread: threading.Thread | None = None
        self._error: BaseException | None = None
        self._log_path: str | None = None

    def command(self) -> list[str]:
        """本次抓包的完整命令行（含 ip netns exec 前缀）。

        ``-l`` 与 ``stdbuf -o0`` 是一对保险，缺了任何一个都会把窗口尾部的包
        攒到下一批才交付（见 :func:`_unbuffer_prefix` 里的实测数）。光有
        ``--immediate-mode`` 只管 libpcap 的投递时机，不管 pcap 流的写出缓冲；
        而只给 ``-l`` 时，二进制流里凑巧没有换行符就一直不刷 —— 实测
        「抓完一轮再看文件大小」在早期版本里一直是 0。
        """
        argv = [
            *_unbuffer_prefix(),
            "tcpdump",
            "-l",
            "-i",
            self.iface,
            "-s",
            str(self.snaplen),
            "--immediate-mode",
            "-w",
            "-",
        ]
        if self.bpf:
            argv.extend(shlex.split(self.bpf))
        return self.topology.in_namespace(argv)

    def start(self) -> None:
        if self._proc is not None:
            raise CaptureError("tcpdump 抓包已经在跑，重复 start 会开两路包")
        log = _ErrorLog()
        self._log_path = log.path
        try:
            proc = subprocess.Popen(
                self.command(),
                stdout=subprocess.PIPE,
                stderr=log.handle,
                stdin=subprocess.DEVNULL,
                bufsize=0,
            )
        except OSError as exc:
            log.discard()
            self._log_path = None
            raise CaptureError(f"tcpdump 跑不起来：{exc}") from exc
        log.close_handle()
        self._proc = proc
        self._thread = threading.Thread(
            target=self._pump, args=(proc,), name="icsgen-capture", daemon=True
        )
        self._thread.start()
        self._wait_ready(log)

    def _wait_ready(self, log: _ErrorLog) -> None:
        """等 tcpdump 把过滤器装上再交回控制权。

        ``listening on`` 是 libpcap 绑好抓包 socket 之后打的第一个消息：没等到
        就发第一个包，那个包不会进窗口，本次交互于是缺了请求字节，最后只能被
        判成「对端没应答」（实测 tcpdump 冷启动 30-60 ms，而 ``start()`` 之后
        紧接着就是起服务端、发第一个包）。进程提前退出也照样放行 —— 真正的错
        要连 stderr 一起在 :meth:`stop` 里报才看得全。
        """
        deadline = time.monotonic() + READY_TIMEOUT
        while True:
            if _TCPDUMP_READY_MARKER in log.peek():
                return
            proc = self._proc
            if proc is not None and proc.poll() is not None:
                return
            if time.monotonic() >= deadline:
                logger.warning("等 tcpdump 就绪超时，第一个包有可能落在过滤器之外")
                return
            time.sleep(0.01)

    def _pump(self, proc: "subprocess.Popen[bytes]") -> None:
        """读包线程：文件头 + 逐条包记录，直到 EOF。"""
        stream = proc.stdout
        assert stream is not None
        reader = _StreamRecordReader(stream)
        try:
            reader.read_header()
            self.link_type = reader.link_type
            while True:
                frame = reader.read_record()
                if frame is None:
                    break
                self._frames.put(frame)
        except BaseException as exc:  # noqa: BLE001 —— 线程里的失败要能报回主线程
            self._error = exc
        finally:
            self.link_type = reader.link_type
            # 管道读端必须在这里关掉：留着它，进程退出后这个 fd 就一直挂着，
            # 等到某次垃圾回收才报一句 ResourceWarning（跑 filterwarnings =
            # error 的测试里就是一记莫名其妙的失败）
            try:
                stream.close()
            except OSError:
                pass

    def poll(self) -> list[CapturedFrame]:
        frames: list[CapturedFrame] = []
        while True:
            try:
                frames.append(self._frames.get_nowait())
            except queue.Empty:
                break
        if self._error is not None:
            raise CaptureError(f"读抓包流失败：{self._error}") from self._error
        return frames

    def stop(self) -> None:
        proc, thread = self._proc, self._thread
        self._proc = None
        self._thread = None
        code: int | None = None
        if proc is not None:
            proc.terminate()
            try:
                code = proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                code = proc.wait(timeout=5.0)
        if thread is not None:
            thread.join(timeout=5.0)
        if self._log_path is not None:
            # tcpdump 正常收尾只打统计行；非零退出码时的 stderr 才是排障线索
            _ErrorLog(self._log_path).report(failed=code not in (None, 0, -15))
            self._log_path = None

    def describe(self) -> dict[str, object]:
        return {
            "backend": self.backend,
            "iface": self.iface,
            "netns": self.topology.netns,
            "filter": self.bpf,
            "link_type": self.link_type,
        }


class SnifferCapture:
    """在宿主侧 veth 端用 scapy 异步抓包。"""

    backend = BACKEND_SNIFFER

    def __init__(self, topology: Topology, *, bpf: str = "", iface: str | None = None) -> None:
        self.topology = topology
        self.bpf = bpf
        self.iface = iface or topology.capture_iface(BACKEND_SNIFFER)
        self.link_type: int | None = LINKTYPE_ETHERNET
        self._frames: queue.SimpleQueue[CapturedFrame] = queue.SimpleQueue()
        self._sniffer: object | None = None
        self._error: BaseException | None = None

    def start(self) -> None:
        if self._sniffer is not None:
            raise CaptureError("scapy 抓包已经在跑，重复 start 会开两路包")
        from scapy.sendrecv import AsyncSniffer

        #: scapy 的抓包 socket 是在它自己的线程里建的，建完才叫 started_callback
        ready = threading.Event()
        sniffer = AsyncSniffer(
            iface=self.iface,
            filter=self.bpf or None,
            prn=self._remember,
            store=False,
            started_callback=ready.set,
        )
        try:
            sniffer.start()
        except Exception as exc:
            raise CaptureError(f"在 {self.iface} 上起 scapy 抓包失败：{exc}") from exc
        self._sniffer = sniffer
        # 不等这个回调就发第一个包，跟 tcpdump 后端一样会把请求字节丢在过滤器
        # 之外；scapy 自己不报错，只是那个包根本没被看过一眼。
        if not ready.wait(READY_TIMEOUT):
            logger.warning("等 scapy 抓包就绪超时，第一个包有可能落在过滤器之外")

    def _remember(self, pkt: object) -> None:
        """抓包线程回调：只收原始字节，不让 scapy 重新序列化。"""
        try:
            link = getattr(pkt, "original", None) or bytes(pkt)  # type: ignore[arg-type]
            stamp = float(pkt.time)  # type: ignore[attr-defined]
        except BaseException as exc:  # noqa: BLE001 —— 单包解析失败不该拖垮整路抓取
            self._error = exc
            return
        self._frames.put(CapturedFrame(timestamp=stamp, link=bytes(link)))

    def poll(self) -> list[CapturedFrame]:
        frames: list[CapturedFrame] = []
        while True:
            try:
                frames.append(self._frames.get_nowait())
            except queue.Empty:
                break
        if self._error is not None:
            raise CaptureError(f"scapy 抓包线程出错：{self._error}") from self._error
        return frames

    def stop(self) -> None:
        sniffer, self._sniffer = self._sniffer, None
        if sniffer is None:
            return
        try:
            sniffer.stop()  # type: ignore[attr-defined]
        except Exception as exc:
            raise CaptureError(f"停 scapy 抓包失败：{exc}") from exc

    def describe(self) -> dict[str, object]:
        return {
            "backend": self.backend,
            "iface": self.iface,
            "netns": None,
            "filter": self.bpf,
            "link_type": self.link_type,
        }


#: 名字 → 抓包后端工厂。runner 按 --capture-backend 选一个。
_CAPTURE_FACTORIES: dict[str, Callable[..., CaptureSource]] = {
    BACKEND_TCPDUMP: TcpdumpCapture,
    BACKEND_SNIFFER: SnifferCapture,
}


def make_capture(backend: str, topology: Topology, *, bpf: str = "") -> CaptureSource:
    """按后端名造一个抓包源。"""
    try:
        factory = _CAPTURE_FACTORIES[backend]
    except KeyError as exc:
        raise CaptureError(
            f"未知的抓包后端 {backend!r}，可用：{sorted(_CAPTURE_FACTORIES)}"
        ) from exc
    if backend == BACKEND_TCPDUMP and not tcpdump_in_namespace(topology):
        raise CaptureError(
            "tcpdump 后端要在设备命名空间里跑得通 tcpdump；装它，"
            "或改用 --capture-backend sniffer"
        )
    return factory(topology, bpf=bpf)


def tcpdump_in_namespace(topology: Topology) -> bool:
    """tcpdump 是否可用（命名空间里 exec 得到才算，宿主有不算）。"""
    if shutil.which("tcpdump") is None:
        return False
    done = subprocess.run(
        topology.in_namespace(["sh", "-c", "command -v tcpdump"]),
        capture_output=True,
        text=True,
        check=False,
    )
    return done.returncode == 0


def collect_window(
    source: CaptureSource,
    *,
    quiescence: float = DEFAULT_QUIESCENCE,
    timeout: float = DEFAULT_WINDOW_TIMEOUT,
) -> list[CapturedFrame]:
    """收一个交互窗口：等第一个包，再等到链路静默。

    第一个包之前用 ``timeout`` 做硬超时（等不到就是对端没应答）；第一个包
    之后每来一个包都把静默截止点往后推 ``quiescence``，但总不越过
    ``开始 + timeout`` —— 没有上限的话一条持续推流的会话（C37.118 DATA、
    PROFINET RT）会把窗口拖到无穷。

    收不到任何包时返回空列表：是不是错误由调用方定（前导包窗口本来就允许
    为空，操作窗口为空才是超时）。
    """
    started = time.monotonic()
    hard_deadline = started + timeout
    quiet_deadline: float | None = None
    frames: list[CapturedFrame] = []
    while True:
        now = time.monotonic()
        if now >= hard_deadline:
            break
        if quiet_deadline is not None and now >= quiet_deadline:
            break
        batch = source.poll()
        if batch:
            frames.extend(batch)
            quiet_deadline = time.monotonic() + max(quiescence, 0.0)
            continue
        time.sleep(0.005)
    # 静默判定与收口之间可能又进来几个包，最后一次 poll 兜住它们
    frames.extend(source.poll())
    # 交付顺序不等于线上顺序：晚一步吐出来的包，抓取时刻其实排在前面。
    # 落盘的包序与角色判定都按链路上看到的顺序才讲得通，这里排一次。
    frames.sort(key=lambda frame: frame.timestamp)
    return frames


class _ErrorLog:
    """tcpdump 的 stderr 落一个临时文件，起不来时才有话可说。

    不用 PIPE：stderr 满了会把 tcpdump 堵死，而它的报错恰恰是排障唯一线索。
    """

    def __init__(self, path: str | None = None) -> None:
        if path is None:
            handle, path = tempfile.mkstemp(prefix="icsgen-tcpdump-", suffix=".log")
            os.close(handle)
        self.path = path
        self._handle: BinaryIO | None = None

    @property
    def handle(self) -> BinaryIO:
        if self._handle is None:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
            self._handle = os.fdopen(fd, "wb")
        return self._handle

    def close_handle(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None

    def discard(self) -> None:
        self.close_handle()
        try:
            os.unlink(self.path)
        except OSError:
            pass

    def peek(self) -> str:
        """读一下 stderr 现有内容；文件还没建出来时当它是空的。"""
        return self._text()

    def report(self, failed: bool = False) -> None:
        """删临时日志；只在 tcpdump 非零退出时把内容并进告警。

        tcpdump 平时也要往 stderr 写「listening on …」「dropped privs」「N
        packets captured」，那些不是错误 —— 一律报出来会把日志淹了，还让
        ``filterwarnings = ["error"]`` 下的测试莫名其妙地红。
        """
        text = self._text()
        try:
            os.unlink(self.path)
        except OSError:
            pass
        if failed and text:
            logger.warning("tcpdump 异常退出：%s", text.replace("\n", "；"))

    def _text(self) -> str:
        try:
            with open(self.path, encoding="utf-8", errors="replace") as fh:
                return fh.read().strip()
        except OSError:
            return ""


__all__ = [
    "BACKEND_SNIFFER",
    "BACKEND_TCPDUMP",
    "DEFAULT_QUIESCENCE",
    "DEFAULT_WINDOW_TIMEOUT",
    "CapturedFrame",
    "CaptureSource",
    "SnifferCapture",
    "TcpdumpCapture",
    "collect_window",
    "make_capture",
    "tcpdump_in_namespace",
]
