"""设备（服务端）子进程入口：在设备命名空间里真起一个监听。

用法（由 :mod:`icsgen.live.runner` 拼出来，人不该手敲）::

    ip netns exec icsgen-<tag> python -m icsgen.live.device --config '<json>'

为什么要单独一个进程而不是线程：服务端**必须**在命名空间里创建套接字，
bind 场景声明的那个 dst_ip —— 在根命名空间里 bind 它会直接 EADDRNOTAVAIL。
子进程是最省事的做法，顺带把服务端的状态污染与崩溃都关在进程边界外。

就绪协议只有一行：服务端真的开始监听之后往 stdout 打
``ICSGEN-READY {json}``，控制进程读到它才敢发第一个请求。起不来就打
``ICSGEN-ERROR {缘故}`` 并非零退出 —— 控制进程会把它换成一句说得清的错，
而不是莫名其妙地在抓包窗口里等超时。
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import time
from typing import Sequence

from .endpoint import ERROR_PREFIX, READY_PREFIX, DeviceConfig, require_endpoint


def _emit(stream, prefix: str, payload: dict[str, object]) -> None:
    """打一行带前缀的 JSON，立刻 flush —— 控制进程是按行读的。"""
    stream.write(f"{prefix} {json.dumps(payload, ensure_ascii=False, sort_keys=True)}\n")
    stream.flush()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="icsgen.live.device",
        description="在设备命名空间里起一个协议服务端（由 icsgen 的 live 生成器调用）",
    )
    parser.add_argument(
        "--config",
        help="DeviceConfig 的 JSON；形状见 --show-config",
    )
    parser.add_argument(
        "--show-config",
        action="store_true",
        help="只打印一个示例配置就退出（排障用）",
    )
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=0.0,
        help="空闲多少秒后自动退出；0 表示不自动退（默认）",
    )
    return parser


def serve(config: DeviceConfig, *, idle_timeout: float = 0.0) -> int:
    """起服务端，等到信号或空闲超时，再收掉。返回进程退出码。"""
    endpoint = require_endpoint(config.protocol, config.transport)
    server = endpoint.make_server(config)
    stopped = threading.Event()

    def _on_signal(signum: int, _frame: object) -> None:
        del signum
        stopped.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _on_signal)
        except ValueError:
            # 不在主线程（测试里直接调 serve()）时设不了处理器，靠 stopped 位
            pass
    started = False
    try:
        server.start()
        started = True
        _emit(sys.stdout, READY_PREFIX, {"config": config.to_dict(), "server": server.describe()})
        deadline = time.monotonic() + idle_timeout if idle_timeout > 0 else None
        while not stopped.is_set():
            if deadline is not None and time.monotonic() >= deadline:
                break
            time.sleep(0.05)
    finally:
        if started:
            server.stop()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.show_config:
        sample = DeviceConfig(
            protocol="modbus", transport="tcp", listen_ip="192.168.1.20", peer_ip="192.168.1.10",
            port=502, unit_id=1, options={},
        )
        print(sample.encode())
        return 0
    if not args.config:
        _emit(sys.stderr, ERROR_PREFIX, {"stage": "config", "detail": "缺少 --config"})
        return 2
    try:
        config = DeviceConfig.decode(args.config)
    except ValueError as exc:
        _emit(sys.stderr, ERROR_PREFIX, {"stage": "config", "detail": str(exc)})
        return 2
    try:
        return serve(config, idle_timeout=args.idle_timeout)
    except Exception as exc:  # noqa: BLE001 —— 子进程的失败要变成一行可读的报错
        _emit(
            sys.stderr,
            ERROR_PREFIX,
            {"stage": "serve", "protocol": config.protocol, "detail": f"{type(exc).__name__}: {exc}"},
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
