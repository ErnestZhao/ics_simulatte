"""把一条 asyncio 事件循环装在后台线程里，对外给同步接口。

外部协议栈（asyncua 的客户端与服务端、bacpypes3 的应用对象）全是协程，
而 live 的驱动契约是同步的（见 :meth:`icsgen.live.endpoint.LiveEndpoint.drive`：
返回即表示这一问一答已经走完）。更关键的是这些库的对象都绑在创建它们的那
条循环上 —— 换个循环等于换条连接，抓包窗口里的关联就断了。所以**一个会话
一条常驻循环**，收尾时连同它一起停掉。

放在 live 层而不是某个端点里：端点还要给服务端子进程用（那边也要一条循
环），两处各写一份线程与超时会漂。
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import threading
from typing import Any

from .errors import LiveUnavailableError

#: 一次协程调用的默认上限（秒）。各端点按自己协议的最慢步骤收紧或放宽
DEFAULT_CALL_TIMEOUT = 12.0

#: 收尾时等循环线程退出的上限（秒）
JOIN_TIMEOUT = 5.0


class LoopThread:
    """一条跑在后台线程里的事件循环。

    ``timeout`` 是这台客户端的调用上限，构造时给一次就行 —— 端点里每一个
    协程调用都得受同一个上限约束，在每个调用点重抄一遍反而容易漏。
    """

    def __init__(self, name: str, timeout: float = DEFAULT_CALL_TIMEOUT) -> None:
        self._loop = asyncio.new_event_loop()
        self._timeout = timeout
        self._thread = threading.Thread(target=self._run, name=name, daemon=True)
        self._thread.start()

    @property
    def loop(self) -> asyncio.AbstractEventLoop:
        return self._loop

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def submit(self, coro: Any, timeout: float | None = None) -> Any:
        """在这条循环上跑一个协程，同步等到结果。

        超时不是「算了」：协程取消掉之后换成 :class:`LiveUnavailableError`
        抛出去，调用方拿到的是一句说得清的失败，而不是一个悬挂的 future。
        """
        limit = self._timeout if timeout is None else timeout
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        try:
            return future.result(limit)
        except concurrent.futures.TimeoutError as exc:
            future.cancel()
            raise LiveUnavailableError(f"协程调用在 {limit}s 内没完成") from exc

    def close(self) -> None:
        """停循环并关它；线程没退干净就不关（会踩到还在跑的回调）。"""
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=JOIN_TIMEOUT)
        if not self._thread.is_alive():
            self._loop.close()
