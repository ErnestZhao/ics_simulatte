"""live 生成：真实客户端-服务端通信 + 服务端侧链路抓包。

与构造路径的分工按**语义层**固定下来：

* legit 与协议层异常（异常回码、非法功能码）→ 这里，字节来自真栈真协议
  在真链路上的往来；
* malformed 与 mutated → :mod:`icsgen.generator` 的构造路径（畸形帧的意义
  就是「真栈不会这样发」，变异层本来就是离线以数据集为输入派生的）。

模块划分：

* :mod:`~icsgen.live.topology` —— netns + veth，把场景地址真配到网卡上；
* :mod:`~icsgen.live.capture` —— 抓包后端，交付原始链路帧与真实时间戳；
* :mod:`~icsgen.live.endpoint` —— 每个协议的对端契约与登记表；
* :mod:`~icsgen.live.device`  —— 设备命名空间里的服务端子进程入口；
* :mod:`~icsgen.live.pairing` —— 把抓包窗口切成逐包角色；
* :mod:`~icsgen.live.runner`  —— 上面这些的编排，产出数据集。

前置条件（root 或 CAP_NET_ADMIN+CAP_NET_RAW、iproute2、抓包权限）不满时这
里一律**抛错并给出下一步**，绝不悄悄退回构造字节。
"""

from __future__ import annotations

from .capture import (
    DEFAULT_QUIESCENCE,
    DEFAULT_WINDOW_TIMEOUT,
    CapturedFrame,
    CaptureSource,
    collect_window,
    make_capture,
)
from .endpoint import (
    DeviceConfig,
    DeviceServer,
    DriveResult,
    LiveContext,
    LiveEndpoint,
    get_endpoint,
    live_protocols,
    require_endpoint,
)
from .errors import (
    CaptureError,
    InteractionTimeoutError,
    LiveError,
    LiveUnavailableError,
    ServerStartError,
    TopologyError,
)
from .pairing import build_live_artifact, classify_window, observed_conversations
from .runner import build_dataset_live
from .topology import (
    BACKEND_SNIFFER,
    BACKEND_TCPDUMP,
    CAPTURE_BACKENDS,
    LiveTopology,
    Topology,
    tcpdump_available,
    unavailable_reason,
)

__all__ = [
    "BACKEND_SNIFFER",
    "BACKEND_TCPDUMP",
    "CAPTURE_BACKENDS",
    "DEFAULT_QUIESCENCE",
    "DEFAULT_WINDOW_TIMEOUT",
    "CaptureError",
    "CaptureSource",
    "CapturedFrame",
    "DeviceConfig",
    "DeviceServer",
    "DriveResult",
    "InteractionTimeoutError",
    "LiveContext",
    "LiveEndpoint",
    "LiveError",
    "LiveTopology",
    "LiveUnavailableError",
    "ServerStartError",
    "Topology",
    "TopologyError",
    "build_dataset_live",
    "build_live_artifact",
    "classify_window",
    "collect_window",
    "get_endpoint",
    "live_protocols",
    "make_capture",
    "observed_conversations",
    "require_endpoint",
    "tcpdump_available",
    "unavailable_reason",
]
