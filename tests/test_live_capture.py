"""live 抓包后端：pcap 流解析、命令行、窗口切分与过滤器正确性。

不带 ``live`` 标记的用例喂的是现拼的 pcap 字节流、假包源与假时钟，不需要网卡
也不会因为机器忙而抖；带标记的用例分别核对「libpcap 编得过这套 BPF 写法」与
「过滤器真把旁站流量挡在外面」。
"""

from __future__ import annotations

import io
import logging
import os
import shutil
import struct
import subprocess
import types

import pytest

from icsgen.live import capture as live_capture
from icsgen.live.capture import (
    GLOBAL_HEADER_LEN,
    RECORD_HEADER_LEN,
    CapturedFrame,
    SnifferCapture,
    TcpdumpCapture,
    _ErrorLog,
    _read_exactly,
    _StreamRecordReader,
    collect_window,
    make_capture,
    tcpdump_in_namespace,
)
from icsgen.live.endpoint import default_bpf
from icsgen.live.errors import CaptureError
from icsgen.live.topology import (
    BACKEND_SNIFFER,
    BACKEND_TCPDUMP,
    LiveTopology,
    make_tag,
    unavailable_reason,
)
from icsgen.transport.pcap import LINKTYPE_ETHERNET
from icsgen.transport.spec import TransportSpec

_LIVE_BLOCKED = unavailable_reason()
_LIVE_READY = _LIVE_BLOCKED is None


def _topology(kind: str = "tcp"):
    from icsgen.live.topology import Topology

    return Topology(
        netns="icsgen-abc",
        host_iface="ihabc",
        device_iface="idabc",
        src_ip="192.168.1.10",
        dst_ip="192.168.1.20",
        mac_src="02:00:00:00:00:01",
        mac_dst="02:00:00:00:00:02",
        kind=kind,
    )


def _stream(
    records, *, endian: str = "<", nsec: bool = False, link: int = LINKTYPE_ETHERNET
) -> bytes:
    """拼一段 pcap 字节流：一个文件头 + 若干包记录。

    magic 是按**本机字节序**写的，所以字节序与精度合起来有四种形态，这里按
    参数凑出对应的那四个字节。
    """
    scale = 1e-9 if nsec else 1e-6
    raw = 0xA1B23C4D if nsec else 0xA1B2C3D4
    magic = struct.pack(">I", raw) if endian == ">" else struct.pack("<I", raw)
    out = [magic, struct.pack(f"{endian}HHiIII", 2, 4, 0, 0, 262144, link)]
    for stamp, payload in records:
        sec = int(stamp)
        frac = int(round((stamp - sec) / scale))
        out.append(struct.pack(f"{endian}IIII", sec, frac, len(payload), len(payload)))
        out.append(payload)
    return b"".join(out)


class _DripStream:
    """每次只吐几个字节的读句柄，用来考「读满 N 字节」的拼接。"""

    def __init__(self, data: bytes, step: int = 3) -> None:
        self._data = data
        self._step = step
        self._at = 0

    def read(self, size: int) -> bytes:
        chunk = self._data[self._at : self._at + min(size, self._step)]
        self._at += len(chunk)
        return chunk


class _FakeSource:
    """按脚本一批一批交包的假抓包源。"""

    backend = BACKEND_SNIFFER

    def __init__(self, batches=None) -> None:
        self._batches = list(batches or [])
        self.polls = 0

    def start(self) -> None:
        pass

    def poll(self) -> list[CapturedFrame]:
        self.polls += 1
        return self._batches.pop(0) if self._batches else []

    def stop(self) -> None:
        pass

    def describe(self) -> dict[str, object]:
        return {"backend": self.backend}


class _Gush(_FakeSource):
    """一直有包的假源 —— 演的是持续推流的会话。"""

    def poll(self) -> list[CapturedFrame]:
        self.polls += 1
        return [_frame(self.polls / 1000.0)]


class _Clock:
    """假时钟：把窗口切分变成纯逻辑题，不靠真实等待。

    ``monotonic`` 每被问一次就走 ``step`` 秒。真实时间里轮询本身就要耗时间，
    一条持续推流的会话才可能被硬超时截住；只让 ``sleep`` 推进的话，「每一轮
    都交包」的循环一步都不前进，测试会挂死而不是断言失败。
    """

    def __init__(self, start: float = 100.0, step: float = 0.0005) -> None:
        self.now = start
        self.step = step
        self.slept: list[float] = []

    def monotonic(self) -> float:
        self.now += self.step
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def _frame(stamp: float, tag: str = "a") -> CapturedFrame:
    return CapturedFrame(timestamp=stamp, link=tag.encode())


@pytest.fixture
def clock(monkeypatch):
    """把抓包模块的时间换成假时钟。"""
    fake = _Clock()
    monkeypatch.setattr(live_capture, "time", fake)
    return fake


# ================= pcap 流解析 =================


def test_the_header_is_read_before_the_first_record():
    reader = _StreamRecordReader(io.BytesIO(_stream([(1.5, b"\x01\x02")])))
    assert reader._header_done is False
    frame = reader.read_record()
    assert reader._header_done is True
    assert frame is not None and frame.link == b"\x01\x02"
    assert pytest.approx(frame.timestamp, abs=1e-6) == 1.5


@pytest.mark.parametrize(
    "endian,nsec", [(">", False), ("<", False), (">", True), ("<", True)]
)
def test_all_four_pcap_magics_are_understood(endian, nsec):
    """magic 按本机字节序写，大端读出来要么是 A1B2… 要么是 D4C3… 两种。"""
    block = _stream([(1.0, b"")], endian=endian, nsec=nsec)
    got_endian, got_scale, got_link = live_capture._decode_global_header(
        block[:GLOBAL_HEADER_LEN]
    )
    assert got_endian == endian
    assert got_scale == pytest.approx(1e-9 if nsec else 1e-6)
    assert got_link == LINKTYPE_ETHERNET


def test_a_foreign_magic_is_named_in_hex():
    with pytest.raises(CaptureError, match="0xdeadbeef"):
        live_capture._decode_global_header(struct.pack(">I", 0xDEADBEEF) + b"\x00" * 20)


def test_nanosecond_records_are_scaled_back_to_seconds():
    frame = _StreamRecordReader(io.BytesIO(_stream([(7.5, b"\xff\xee")], nsec=True))).read_record()
    assert frame is not None
    assert pytest.approx(frame.timestamp, abs=1e-9) == 7.5
    assert frame.link == b"\xff\xee"


def test_the_link_type_comes_from_the_stream():
    """链路类型要等文件头读出来才知道，写盘时得贴对头。"""
    reader = _StreamRecordReader(io.BytesIO(_stream([], link=113)))
    reader.read_header()
    assert reader.link_type == 113


def test_a_truncated_record_is_blamed_on_the_stream():
    block = _stream([(1.0, b"\x01\x02\x03")])[: GLOBAL_HEADER_LEN + RECORD_HEADER_LEN + 2]
    with pytest.raises(CaptureError, match="抓包流被截断"):
        _StreamRecordReader(io.BytesIO(block)).read_record()


def test_a_stream_that_ends_before_the_header_is_a_dead_backend():
    with pytest.raises(CaptureError, match="抓包后端可能没起来"):
        _StreamRecordReader(io.BytesIO(b"")).read_header()


def test_an_empty_record_is_still_a_frame():
    frame = _StreamRecordReader(io.BytesIO(_stream([(3.0, b"")]))).read_record()
    assert frame is not None and frame.link == b"" and frame.timestamp == 3.0


def test_reading_stops_cleanly_at_the_end_of_the_stream():
    reader = _StreamRecordReader(io.BytesIO(_stream([(1.0, b"\x01")])))
    assert reader.read_record() is not None
    assert reader.read_record() is None


def test_read_exactly_stitches_partial_reads():
    data = b"0123456789"
    assert _read_exactly(_DripStream(data, step=3).read, 10) == data
    assert _read_exactly(_DripStream(data, step=3).read, 11) is None
    assert _read_exactly(_DripStream(data).read, 0) == b""


# ================= tcpdump 命令行 =================


#: 本机没有 stdbuf 时 ``command()`` 会自动退化成裸 tcpdump
_PREFIX = live_capture._unbuffer_prefix()


def test_the_tcpdump_command_refuses_to_buffer():
    """缓冲会把窗口尾部的包压到下一批，实测滞后中位 21 ms / 最大 787 ms。"""
    argv = TcpdumpCapture(_topology(), bpf="tcp and port 502").command()
    body = argv[4:]
    assert body[: len(_PREFIX) + 1] == [*_PREFIX, "tcpdump"]
    assert "-l" in body and "--immediate-mode" in body
    assert body[body.index("-w") + 1] == "-"
    # -s 0：不截断，整帧都要
    assert body[body.index("-s") + 1] == "0"


def test_the_tcpdump_command_runs_inside_the_device_namespace():
    argv = TcpdumpCapture(_topology()).command()
    assert argv[:4] == ["ip", "netns", "exec", "icsgen-abc"]
    assert "idabc" in argv


def test_the_filter_is_appended_as_separate_words():
    argv = TcpdumpCapture(_topology(), bpf="tcp and port 502 and host 192.168.1.10").command()
    assert argv[len(_PREFIX) + 4:] == [
        "tcpdump",
        "-l",
        "-i",
        "idabc",
        "-s",
        "0",
        "--immediate-mode",
        "-w",
        "-",
        "tcp",
        "and",
        "port",
        "502",
        "and",
        "host",
        "192.168.1.10",
    ]


def test_an_empty_filter_adds_no_arguments():
    argv = TcpdumpCapture(_topology()).command()
    assert argv[-1] == "-"


def test_each_backend_listens_on_its_own_side_of_the_veth():
    assert SnifferCapture(_topology()).iface == "ihabc"
    assert TcpdumpCapture(_topology()).iface == "idabc"


def test_starting_twice_is_refused():
    source = TcpdumpCapture(_topology())
    source._proc = object()
    with pytest.raises(CaptureError, match="重复 start"):
        source.start()


def test_a_missing_tcpdump_binary_is_reported_before_any_thread_runs(monkeypatch):
    def explode(*_args, **_kwargs):
        raise OSError("No such file or directory")

    monkeypatch.setattr(live_capture.subprocess, "Popen", explode)
    source = TcpdumpCapture(_topology())
    with pytest.raises(CaptureError, match="tcpdump 跑不起来"):
        source.start()
    # 临时日志也要一并收走，不能在临时目录里堆垃圾
    assert source._log_path is None


def test_a_reader_failure_is_raised_on_the_next_poll():
    source = TcpdumpCapture(_topology())
    source._error = CaptureError("流断了")
    with pytest.raises(CaptureError, match="读抓包流失败"):
        source.poll()


def test_describe_records_the_backend_and_the_filter():
    """link_type 起抓时是 None —— 文件头还没读出来，编不出的值不该写进 manifest。"""
    assert TcpdumpCapture(_topology(), bpf="udp and port 44818").describe() == {
        "backend": BACKEND_TCPDUMP,
        "iface": "idabc",
        "netns": "icsgen-abc",
        "filter": "udp and port 44818",
        "link_type": None,
    }
    assert SnifferCapture(_topology()).describe()["link_type"] == LINKTYPE_ETHERNET


# ================= 起抓之后的就绪等待 =================


class _StillRunning:
    """假 tcpdump 进程：一直活着，就是还不肯把 stderr 写完。"""

    def poll(self) -> int | None:
        return None


class _Exited:
    def poll(self) -> int | None:
        return 1


def test_the_tcpdump_start_waits_for_the_listening_line(tmp_path):
    """``listening on`` 一出现就该放行，不多耗一毫秒。"""
    source = TcpdumpCapture(_topology())
    source._proc = _StillRunning()
    log = _ErrorLog(str(tmp_path / "tcpdump.log"))
    log.handle.write(b"tcpdump: listening on idabc, link-type EN10MB\n")
    log.close_handle()
    source._wait_ready(log)
    log.discard()


def test_a_dead_tcpdump_is_left_to_stop_to_explain(tmp_path, caplog):
    """进程已经退了就不要空转 5 秒：错由 stop() 连 stderr 一起报才看得全。"""
    source = TcpdumpCapture(_topology())
    source._proc = _Exited()
    with caplog.at_level(logging.WARNING):
        source._wait_ready(_ErrorLog(str(tmp_path / "quiet.log")))
    assert caplog.records == []


def test_a_tcpdump_that_never_says_ready_only_warns(tmp_path, monkeypatch, caplog):
    """等不到就绪也不能卡住生成：能不能收到包，窗口切分那头才知道。"""
    monkeypatch.setattr(live_capture, "READY_TIMEOUT", 0.05)
    source = TcpdumpCapture(_topology())
    source._proc = _StillRunning()
    log = _ErrorLog(str(tmp_path / "silent.log"))
    log.close_handle()
    with caplog.at_level(logging.WARNING):
        source._wait_ready(log)
    assert "等 tcpdump 就绪超时" in caplog.text
    log.discard()


class _FakeSniffer:
    """假 AsyncSniffer：记下构造参数，start 时按需叫 started_callback。"""

    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs
        self.stopped = False

    def start(self) -> None:
        callback = self.kwargs.get("started_callback")
        if callback is not None:
            callback()

    def stop(self) -> None:
        self.stopped = True


@pytest.fixture
def sniffer_factory(monkeypatch):
    """把 scapy 的 AsyncSniffer 换成假的，返回造假类的工厂。"""
    import scapy.sendrecv

    created: list[dict] = []

    def build(cls=_FakeSniffer):
        class Recorder(cls):
            def __init__(self, **kwargs) -> None:
                super().__init__(**kwargs)
                created.append(kwargs)

        monkeypatch.setattr(scapy.sendrecv, "AsyncSniffer", Recorder)
        return created

    return build


def test_the_sniffer_start_waits_until_scapy_is_reading(sniffer_factory):
    created = sniffer_factory()
    source = SnifferCapture(_topology(), bpf="tcp and port 502")
    source.start()
    assert created[0]["iface"] == "ihabc"
    assert created[0]["filter"] == "tcp and port 502"
    # store=False + prn 回写：包不能存在 scapy 的内存里，也不能逃过 _remember
    assert created[0]["store"] is False
    assert created[0]["prn"] == source._remember
    # 没有过滤器时交 None，而不是一个空串去让 libpcap 猜
    SnifferCapture(_topology()).start()
    assert created[1]["filter"] is None


def test_a_sniffer_that_never_reports_ready_only_warns(sniffer_factory, monkeypatch, caplog):
    class Deaf(_FakeSniffer):
        def start(self) -> None:
            """就是不叫 started_callback —— scapy 自己不会报错。"""

    created = sniffer_factory(Deaf)
    monkeypatch.setattr(live_capture, "READY_TIMEOUT", 0.05)
    source = SnifferCapture(_topology())
    with caplog.at_level(logging.WARNING):
        source.start()
    assert created and source._sniffer is not None
    assert "等 scapy 抓包就绪超时" in caplog.text


# ================= scapy 后端只收原始字节 =================


def test_the_sniffer_keeps_the_bytes_off_the_wire():
    """``bytes(pkt)`` 会经 scapy 重新序列化，那已经不是链路上的字节了。"""

    class Packet:
        original = b"\x01\x02\x03"
        time = 12.5

        def __bytes__(self) -> bytes:
            return b"\xff\xff\xff"

    source = SnifferCapture(_topology())
    source._remember(Packet())
    frames = source.poll()
    assert [frame.link for frame in frames] == [b"\x01\x02\x03"]
    assert frames[0].timestamp == 12.5


def test_a_packet_that_cannot_be_read_is_reported_on_the_next_poll():
    class Broken:
        original = None
        time = "不是时间戳"

        def __bytes__(self) -> bytes:
            raise ValueError("解不开")

    source = SnifferCapture(_topology())
    source._remember(Broken())
    with pytest.raises(CaptureError, match="scapy 抓包线程出错"):
        source.poll()


def test_stopping_an_unstarted_sniffer_is_silent():
    assert SnifferCapture(_topology()).stop() is None


def test_the_sniffer_refuses_a_second_start():
    source = SnifferCapture(_topology())
    source._sniffer = object()
    with pytest.raises(CaptureError, match="重复 start"):
        source.start()


# ================= 后端选择与探测 =================


def test_an_unknown_backend_names_the_choices():
    with pytest.raises(CaptureError, match="未知的抓包后端"):
        make_capture("wireshark", _topology())


def test_the_tcpdump_backend_needs_the_binary_inside_the_namespace(monkeypatch):
    monkeypatch.setattr(live_capture, "tcpdump_in_namespace", lambda _topo: False)
    with pytest.raises(CaptureError) as info:
        make_capture(BACKEND_TCPDUMP, _topology())
    assert "--capture-backend sniffer" in str(info.value)


def test_the_sniffer_backend_needs_no_extra_binary(monkeypatch):
    monkeypatch.setattr(live_capture, "tcpdump_in_namespace", lambda _topo: False)
    assert make_capture(BACKEND_SNIFFER, _topology()).backend == BACKEND_SNIFFER


def test_the_namespace_probe_ignores_a_host_only_install(monkeypatch):
    # 宿主装了不算：命名空间里 exec 不到就抓不了
    monkeypatch.setattr(live_capture.shutil, "which", lambda _name: "/usr/sbin/tcpdump")
    monkeypatch.setattr(
        live_capture.subprocess, "run", lambda *a, **k: types.SimpleNamespace(returncode=127)
    )
    assert tcpdump_in_namespace(_topology()) is False
    monkeypatch.setattr(
        live_capture.subprocess, "run", lambda *a, **k: types.SimpleNamespace(returncode=0)
    )
    assert tcpdump_in_namespace(_topology()) is True


def test_the_namespace_probe_is_skipped_when_the_host_has_nothing(monkeypatch):
    monkeypatch.setattr(live_capture.shutil, "which", lambda _name: None)
    calls: list = []
    monkeypatch.setattr(live_capture.subprocess, "run", lambda *a, **k: calls.append(a))
    assert tcpdump_in_namespace(_topology()) is False
    assert calls == []


# ================= 窗口切分（假时钟）=================


def test_an_empty_window_is_not_an_error(clock):
    """收不到包要交空列表：前导包窗口本来就可能为空，判不判错由调用方定。"""
    source = _FakeSource()
    assert collect_window(source, quiescence=0.25, timeout=1.0) == []
    # 硬超时到点就收手
    assert pytest.approx(clock.now - 100.0, abs=0.02) == 1.0


def test_the_window_closes_once_the_link_has_been_quiet_long_enough(clock):
    source = _FakeSource([[_frame(1.0), _frame(1.01)], [_frame(1.02)]])
    frames = collect_window(source, quiescence=0.25, timeout=5.0)
    assert [frame.timestamp for frame in frames] == [1.0, 1.01, 1.02]
    # 静默 0.25 s 就收口，远早于硬超时
    assert clock.now - 100.0 < 1.0


def test_each_new_batch_pushes_the_quiet_deadline_forward(clock):
    """延迟 ACK 夹在两个数据包之间时，它必须还留在同一个窗口里。"""

    class Trickle(_FakeSource):
        def poll(self):
            self.polls += 1
            if self.polls in (1, 3, 5):
                return [_frame(self.polls / 100.0)]
            return []

    frames = collect_window(Trickle(), quiescence=0.25, timeout=5.0)
    assert len(frames) == 3


def test_the_final_poll_still_joins_the_window(clock):
    """静默判定与收口之间又进来的包不能丢 —— 那正是本次交互的尾巴。"""
    source = _FakeSource([[_frame(1.0)], [_frame(1.005)]])
    # quiescence=0：第一批之后立刻判定静默，第二个包只能靠收口那次 poll 兜住
    frames = collect_window(source, quiescence=0.0, timeout=5.0)
    assert [frame.timestamp for frame in frames] == [1.0, 1.005]


def test_the_order_delivered_is_the_order_on_the_wire(clock):
    """交付顺序不等于线上顺序：晚吐出来的包，抓取时刻排在前面。"""
    source = _FakeSource([[_frame(2.0, "late"), _frame(1.0, "first")]])
    frames = collect_window(source, quiescence=0.25, timeout=5.0)
    assert [frame.link for frame in frames] == [b"first", b"late"]


def test_a_stream_that_never_stops_is_cut_off_by_the_timeout(clock):
    """持续推流（C37.118 DATA / PROFINET RT）不能把窗口拖到无穷。"""
    frames = collect_window(_Gush(), quiescence=0.25, timeout=1.0)
    assert len(frames) > 1
    assert clock.now - 100.0 <= 1.02


def test_a_quiescence_of_zero_never_hangs_the_loop(clock):
    source = _FakeSource([[_frame(1.0), _frame(1.1)]])
    assert len(collect_window(source, quiescence=0.0, timeout=5.0)) == 2


def test_the_backend_errors_reach_the_caller(clock):
    class Failing(_FakeSource):
        def poll(self):
            raise CaptureError("后端断了")

    with pytest.raises(CaptureError, match="后端断了"):
        collect_window(Failing(), quiescence=0.25, timeout=5.0)


# ================= tcpdump 的 stderr =================


def test_a_clean_exit_leaves_no_log_and_no_warning(tmp_path, caplog):
    log = _ErrorLog(str(tmp_path / "tcpdump.log"))
    log.handle.write(b"tcpdump: listening on idabc\n")
    log.close_handle()
    with caplog.at_level(logging.WARNING):
        log.report(failed=False)
    assert not os.path.exists(log.path)
    assert caplog.records == []


def test_an_unexpected_exit_puts_the_stderr_in_the_warning(tmp_path, caplog):
    log = _ErrorLog(str(tmp_path / "tcpdump.log"))
    log.handle.write(b"tcpdump: eth0: No such device exists\n")
    log.close_handle()
    with caplog.at_level(logging.WARNING):
        log.report(failed=True)
    assert "No such device exists" in caplog.text
    assert not os.path.exists(log.path)


def test_discard_removes_the_file(tmp_path):
    log = _ErrorLog(str(tmp_path / "gone.log"))
    log.close_handle()
    log.discard()
    assert not os.path.exists(log.path)
    # 已经没了也不能报错：清理路径上的失败不该盖掉原始错误
    log.discard()


# ================= 过滤器的写法（BPF）=================


@pytest.mark.parametrize(
    "kind,expected",
    [
        ("tcp", "tcp and port 502 and host 192.168.1.10 and host 192.168.1.20"),
        ("udp", "udp and port 44818 and host 192.168.1.10 and host 192.168.1.20"),
    ],
)
def test_the_default_filter_pins_the_scenario_addresses_and_port(kind, expected):
    spec = TransportSpec(kind=kind, dport=502 if kind == "tcp" else 44818)
    assert default_bpf(None, _topology(kind), spec) == expected


def test_a_layer_two_filter_has_no_address_to_pin():
    """二层会话没有 IP 与端口可筛，只能按 EtherType。"""
    spec = TransportSpec(kind="l2", ether_type=0x88A4)
    assert default_bpf(None, _topology("l2"), spec) == "ether proto 0x88a4"


def test_the_scenario_port_is_used_whatever_the_caller_sets():
    spec = TransportSpec(kind="tcp", dport=20000)
    assert "port 20000" in default_bpf(None, _topology(), spec)


@pytest.mark.skipif(shutil.which("tcpdump") is None, reason="没有 tcpdump")
@pytest.mark.live
@pytest.mark.skipif(not _LIVE_READY, reason=f"本机跑不了抓包：{_LIVE_BLOCKED}")
@pytest.mark.parametrize("kind", ["tcp", "udp", "l2"])
def test_the_generated_filters_compile_in_libpcap(kind):
    """BPF 字符串不能只是看着像 —— 要 libpcap 编得过。"""
    spec = TransportSpec(kind=kind, dport=502 if kind == "tcp" else 44818, ether_type=0x8892)
    expr = default_bpf(None, _topology(kind), spec)
    done = subprocess.run(
        ["tcpdump", "-d", "-i", "any", expr], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, f"{expr}: {done.stderr}"
    assert done.stdout.strip(), "编出来的指令是空的"


@pytest.mark.live
@pytest.mark.skipif(not _LIVE_READY, reason=f"本机建不了 live 拓扑：{_LIVE_BLOCKED}")
def test_the_filter_keeps_foreign_traffic_out_of_the_window():
    """真建一条 veth，发两类包：只有场景端口上的那个进得了窗口。"""
    from scapy.all import Ether, IP, Raw, TCP, UDP, sendp

    spec = TransportSpec(kind="tcp", dport=502)
    holder = LiveTopology(spec, tag=make_tag()).open()
    topo = holder.require()
    source = make_capture(BACKEND_SNIFFER, topo, bpf=default_bpf(None, topo, spec))
    source.start()
    try:
        head = Ether(src=topo.mac_src, dst=topo.mac_dst)
        sendp(
            head / IP(src=topo.src_ip, dst=topo.dst_ip) / UDP(sport=40002, dport=9999) / Raw(load=b"x"),
            iface=topo.host_iface,
            verbose=False,
        )
        sendp(
            head
            / IP(src=topo.src_ip, dst=topo.dst_ip)
            / TCP(sport=40003, dport=502, flags="S")
            / Raw(load=b"y"),
            iface=topo.host_iface,
            verbose=False,
        )
        frames = collect_window(source, quiescence=0.3, timeout=3.0)
    finally:
        source.stop()
        holder.close()

    assert frames, "过滤器一个包都没放进来"
    ports: set[int] = set()
    for frame in frames:
        pkt = Ether(frame.link)
        if pkt.haslayer(TCP):
            ports.add(int(pkt[TCP].dport))
        if pkt.haslayer(UDP):
            ports.add(int(pkt[UDP].dport))
    assert 502 in ports
    assert 9999 not in ports


@pytest.mark.live
@pytest.mark.skipif(not _LIVE_READY, reason=f"本机建不了 live 拓扑：{_LIVE_BLOCKED}")
def test_the_tcpdump_backend_delivers_the_frames_seen_by_the_device():
    """在设备命名空间里抓：服务端侧看到的字节与宿主侧发出去的一字不差。"""
    from scapy.all import Ether, IP, Raw, UDP, sendp

    spec = TransportSpec(kind="udp", dport=47808)
    holder = LiveTopology(spec, tag=make_tag()).open()
    topo = holder.require()
    try:
        if not tcpdump_in_namespace(topo):
            pytest.skip("这台机器上没有可在命名空间里跑的 tcpdump")
        payload = b"\x81\x00\x00\x65icsgen"
        source = TcpdumpCapture(topo, bpf=default_bpf(None, topo, spec))
        source.start()
        try:
            sendp(
                Ether(src=topo.mac_src, dst=topo.mac_dst)
                / IP(src=topo.src_ip, dst=topo.dst_ip)
                / UDP(sport=40004, dport=47808)
                / Raw(load=payload),
                iface=topo.host_iface,
                verbose=False,
            )
            frames = collect_window(source, quiescence=0.3, timeout=3.0)
        finally:
            source.stop()
    finally:
        holder.close()

    assert frames, "命名空间里没抓到宿主发来的包"
    assert source.link_type == LINKTYPE_ETHERNET
    assert any(payload in frame.link for frame in frames)
    # 抓到的必须是链路上的原始字节：以太头用的正是场景声明的那两个 MAC
    assert frames[0].link[:6] == bytes.fromhex(topo.mac_dst.replace(":", ""))
