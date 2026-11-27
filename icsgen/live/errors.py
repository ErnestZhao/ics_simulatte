"""live 生成的错误类型。

live 路径的前置条件（root、iproute2、抓包权限、协议对端实现）比构造路径多
得多，而且**每一条都可能不满足**。这些失败必须是说得清、可照着解决的错误，
不能退化成一次 ImportError 或一个静默的降级 —— 悄悄改用构造字节产出的数据集
看起来完全正常，只有 provenance 是假的，那比报错糟糕得多。
"""

from __future__ import annotations


class LiveError(RuntimeError):
    """live 生成失败的基类。"""


class LiveUnavailableError(LiveError):
    """前置条件不满足：权限、命令、依赖或缺对端实现。

    消息里必须带上**下一步该做什么**（装什么、以什么身份跑、换哪个模式）。
    """


class TopologyError(LiveError):
    """netns / veth 拓扑建立或拆除失败。"""


class ServerStartError(LiveError):
    """服务端设备进程起不来，或起来了但没在就绪超时内应答。"""


class CaptureError(LiveError):
    """抓包后端起不来、读到的文件不成形。"""


class InteractionTimeoutError(LiveError):
    """驱动一次交互后，链路在超时内没有出现待抓的包。

    这通常意味着对端实现没按场景语义应答（或根本没应答），而不是网络慢；
    报错要带上是哪个操作，否则用户无从下手。
    """

    def __init__(self, op: str, timeout: float, detail: str = "") -> None:
        hint = f"操作 {op!r} 驱动后 {timeout}s 内链路上没等到包"
        super().__init__(f"{hint}：{detail}" if detail else hint)
        self.op = op
        self.timeout = timeout
