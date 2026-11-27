"""live 流水线里的服务端子进程：就绪协议、失败收尸与管道回收。

这些用例**不碰 netns 也不需要权限**：它们把 ``Popen`` 换成假进程，考的是
「起不来时有没有当场把子进程收掉」「就绪行的形状对不对」「管道读端关没关」。
最后一条尤其要紧 —— 留着读端不关，fd 要等某次垃圾回收才报一句
ResourceWarning，在跑 ``filterwarnings = error`` 的套件里就是一记查不出
来源的失败（真实一次是：一次 live 生成泄两个 fd）。

真建命名空间、真起服务端的那一路在 ``tests/test_live_protocols.py``。
"""

from __future__ import annotations

import json
import time
import types

import pytest

from icsgen.live import runner as live_runner
from icsgen.live.endpoint import DeviceConfig, ERROR_PREFIX, READY_PREFIX
from icsgen.live.errors import ServerStartError
from icsgen.live.runner import DeviceProcess, _next_line


class _Stream:
    """假管道的读端：够 ``readline`` / 迭代 / ``close`` 三件事。"""

    def __init__(self, lines: tuple[str, ...] = ()) -> None:
        self.lines = list(lines)
        self.closed = False

    def readline(self) -> str:
        return self.lines.pop(0) if self.lines else ""

    def __iter__(self):
        while self.lines:
            yield self.lines.pop(0)

    def close(self) -> None:
        self.closed = True


class _FakeChild:
    """假子进程：记着被 terminate / kill 过几次，管道有没有关掉。"""

    def __init__(
        self,
        *,
        lines: tuple[str, ...] = (),
        err_lines: tuple[str, ...] = (),
        exit_code: int | None = None,
    ) -> None:
        self.stdout = _Stream(lines)
        self.stderr = _Stream(err_lines)
        self.returncode = exit_code
        self.terminations = 0
        self.kills = 0

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.terminations += 1
        if self.returncode is None:
            self.returncode = -15

    def kill(self) -> None:
        self.kills += 1

    def wait(self, timeout: float | None = None) -> int | None:
        del timeout
        return self.returncode


class _Topology:
    """只认 ``in_namespace`` 的假拓扑：命令包没包进命名空间不影响被测逻辑。"""

    def in_namespace(self, argv):
        return ["ip", "netns", "exec", "icsgen-fake", *argv]


def _device(monkeypatch, child: _FakeChild) -> DeviceProcess:
    """造一个 ``DeviceProcess``，把 ``Popen`` 换成给定的假进程。"""
    monkeypatch.setattr(live_runner.subprocess, "Popen", lambda *a, **kw: child)
    # 真实现要 select 一个 fd；这里按行直读，就绪协议本身才是被测对象
    monkeypatch.setattr(
        live_runner, "_next_line", lambda stream, deadline: stream.readline() or None
    )
    config = DeviceConfig(
        protocol="modbus", transport="tcp", listen_ip="10.0.0.2", peer_ip="10.0.0.1", port=502
    )
    return DeviceProcess(_Topology(), config)


# ==================== 就绪协议 ====================


def test_the_ready_line_hands_back_the_server_description(monkeypatch):
    """``ICSGEN-READY`` 里的 server 块就是 start() 的返回值。"""
    described = {"backend": "pymodbus", "unit_id": 1}
    line = f"{READY_PREFIX} {json.dumps({'config': {}, 'server': described})}"
    device = _device(monkeypatch, _FakeChild(lines=(line,)))

    assert device.start() == described
    assert device.described == described


def test_noise_before_the_ready_line_is_skipped(monkeypatch):
    """服务端在就绪行之前打的日志不该被当成就绪。

    空行不能算噪声：``_next_line`` 把 ``readline()`` 读到空字符串当 EOF，
    那就是「子进程再说不出话了」。
    """
    line = f"{READY_PREFIX} {json.dumps({'server': {'backend': 'x'}})}"
    device = _device(monkeypatch, _FakeChild(lines=("正在加载模块……", "\n", line)))

    assert device.start() == {"backend": "x"}


def test_a_ready_line_that_is_not_json_is_kept_verbatim(monkeypatch):
    """外部服务端可能只回一句人话，原样带回去而不是丢掉。"""
    device = _device(monkeypatch, _FakeChild(lines=(f"{READY_PREFIX} 就绪",)))

    assert device.start() == {"raw": "就绪"}


def test_a_second_start_is_refused(monkeypatch):
    """重复 start 会让两个服务端抢同一个端口。"""
    line = f"{READY_PREFIX} {json.dumps({'server': {'backend': 'x'}})}"
    device = _device(monkeypatch, _FakeChild(lines=(line,)))
    device.start()

    with pytest.raises(ServerStartError, match="已经在跑"):
        device.start()


# ==================== 起不来时的收场 ====================


def test_an_error_line_is_reported_verbatim_and_reaps_the_child(monkeypatch):
    """``ICSGEN-ERROR`` 的原话要出现在错误里，子进程当场收掉。"""
    child = _FakeChild(
        lines=(f"{ERROR_PREFIX} 端口 502 已被占用",),
        err_lines=("Traceback ...",),
    )
    device = _device(monkeypatch, child)

    with pytest.raises(ServerStartError, match="端口 502 已被占用"):
        device.start()
    assert child.terminations == 1
    assert child.stdout.closed and child.stderr.closed


def test_a_silent_server_is_cut_off_and_reaped(monkeypatch):
    """没有就绪行时既要说清是哪个协议，也不能把进程留在那儿占端口。"""
    child = _FakeChild()
    device = _device(monkeypatch, child)

    with pytest.raises(ServerStartError) as caught:
        device.start()
    message = str(caught.value)
    assert "modbus" in message and "tcp" in message
    assert "还在跑但没有就绪行" in message
    assert child.terminations == 1
    assert child.stdout.closed and child.stderr.closed


def test_an_exited_child_is_not_terminated_again(monkeypatch):
    """自己已经退了的服务端只补收管道，不该再给它发信号。"""
    child = _FakeChild(exit_code=1)
    device = _device(monkeypatch, child)

    with pytest.raises(ServerStartError, match="退出码 1"):
        device.start()
    assert child.terminations == 0
    assert child.stdout.closed and child.stderr.closed


def test_the_pipes_are_closed_on_an_ordinary_stop(monkeypatch):
    """正常收尾同样要关管道 —— 一次生成泄两个 fd，跑一百次就见底了。"""
    line = f"{READY_PREFIX} {json.dumps({'server': {'backend': 'x'}})}"
    child = _FakeChild(lines=(line,))
    device = _device(monkeypatch, child)
    device.start()

    device.stop()

    assert child.stdout.closed and child.stderr.closed
    assert device._proc is None
    device.stop()  # 收过再收一次不该报错，也不该再碰子进程
    assert child.terminations == 1


def test_stderr_lines_are_kept_for_the_failure_message(monkeypatch):
    """抽 stderr 的线程留下的尾巴，正是「为什么没起来」的唯一线索。"""
    child = _FakeChild(err_lines=("第一行", "", "第二行"))
    device = _device(monkeypatch, child)
    device._drain = None
    device._collect_stderr(child)

    assert list(device._stderr) == ["第一行", "第二行"]


def test_a_closed_pipe_does_not_turn_into_an_unraisable(monkeypatch):
    """抽 stderr 的线程可能正读到一半就被 stop() 关了管道。

    在线程里抛出去的异常没人接，只会由解释器在回收时打一句
    ``Exception ignored``——测试里就是一条莫名其妙的 unraisable 告警。
    """

    class _Broken:
        def __iter__(self):
            raise ValueError("I/O operation on closed file")

    device = _device(monkeypatch, _FakeChild())
    device._collect_stderr(types.SimpleNamespace(stderr=_Broken()))


# ==================== _next_line 的两条便宜分支 ====================


def test_next_line_gives_up_once_the_deadline_has_passed():
    assert _next_line(_Stream(("还会有一行\n",)), 0.0) is None


def test_next_line_gives_up_on_a_stream_without_a_usable_fd():
    class _NoFd:
        def fileno(self):
            raise OSError(9, "bad file descriptor")

    assert _next_line(_NoFd(), time.monotonic() + 60.0) is None
