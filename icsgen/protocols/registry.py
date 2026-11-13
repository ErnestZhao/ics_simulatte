"""协议注册表：协议名 → catalog 与适配器工厂的唯一映射。

CLI 与 Web 层共用这张表。新增协议只需在这里登记一行，
框架代码与页面都不需要改动。
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Callable

from ..codec.mutation import MutationWhitelist, load_whitelist
from ..spec.catalog import Catalog, load_catalog
from .base import ProtocolAdapter

#: catalog 里的传输名 → TransportSpec.kind
_TRANSPORT_KINDS = {"tcp": "tcp", "udp": "udp", "rtu": "serial", "l2": "l2"}


@dataclass(frozen=True)
class ProtocolInfo:
    """一个协议的注册信息。"""

    name: str
    summary: str
    transports: tuple[str, ...]
    catalog_path: Path
    adapter_factory: Callable[[], ProtocolAdapter]
    coverage_threshold: int = 0  # 0 = 漏填，不是不限
    #: 变异白名单的加载器 —— 缺省用内核的通用加载器。
    #: 协议的白名单语法与内核不同时（概念名不止内核那四个）在这里换掉，
    #: 见 `icsgen/protocols/s7/mutation.py`。
    whitelist_loader: Callable[[Path], MutationWhitelist] | None = None


def _modbus_info() -> ProtocolInfo:
    """Modbus 的注册信息。传输名取自 catalog，避免第二事实源。"""
    from .modbus.adapter import CATALOG_PATH, load_modbus_adapter

    catalog = load_catalog(CATALOG_PATH)
    return ProtocolInfo(
        name=catalog.protocol,
        summary="Modbus TCP / RTU",
        transports=catalog.transports,
        catalog_path=CATALOG_PATH,
        adapter_factory=load_modbus_adapter,
        coverage_threshold=90,
    )


def _enip_info() -> ProtocolInfo:
    """ENIP / CIP 的注册信息。传输名取自 catalog，避免第二事实源。"""
    from .enip.adapter import CATALOG_PATH, load_enip_adapter

    catalog = load_catalog(CATALOG_PATH)
    return ProtocolInfo(
        name=catalog.protocol,
        summary="EtherNet/IP + CIP",
        transports=catalog.transports,
        catalog_path=CATALOG_PATH,
        adapter_factory=load_enip_adapter,
        coverage_threshold=110,
    )


def _s7_info() -> ProtocolInfo:
    """S7comm 的注册信息。传输名取自 catalog，避免第二事实源。

    `coverage_threshold` 是 60 —— catalog 的 24 个操作共 68 条覆盖条目，
    留 8 条余量。

    S7 的变异白名单用自己的加载器 —— 它的字段概念名比内核那四个多
    （请求侧与应答侧的偏移不同，必须分开声明），见 `s7/mutation.py`。
    """
    from .s7.adapter import CATALOG_PATH, load_s7_adapter
    from .s7.mutation import load_s7_whitelist

    catalog = load_catalog(CATALOG_PATH)
    return ProtocolInfo(
        name=catalog.protocol,
        summary="S7comm（ISO-on-TCP）",
        transports=catalog.transports,
        catalog_path=CATALOG_PATH,
        adapter_factory=load_s7_adapter,
        coverage_threshold=60,
        whitelist_loader=load_s7_whitelist,
    )


def _pnio_info() -> ProtocolInfo:
    """PROFINET IO 的注册信息。传输名取自 catalog，避免第二事实源。

    `coverage_threshold` 是 60 —— catalog 的 30 个操作共 84 条覆盖条目
    （24 带参 × 3 + 6 无参 × 2），留 24 条余量。

    PROFINET 跑二层（EtherType 0x8892）与 UDP 34964，两种传输由 catalog
    的 per-op `transports` 区分（裁定 P4-10）。

    PROFINET 的变异白名单用自己的加载器 —— 三条字节层（RT / DCP / RPC-CM）
    布局完全不同、没有共同 magic 字节，概念名比内核那四个多且需逐层守卫
    区分，见 `pnio/mutation.py`（裁定 P4-12）。
    """
    from .pnio.adapter import CATALOG_PATH, load_pnio_adapter
    from .pnio.mutation import load_pnio_whitelist

    catalog = load_catalog(CATALOG_PATH)
    return ProtocolInfo(
        name=catalog.protocol,
        summary="PROFINET IO（RT / DCP / RPC-CM）",
        transports=catalog.transports,
        catalog_path=CATALOG_PATH,
        adapter_factory=load_pnio_adapter,
        coverage_threshold=60,
        whitelist_loader=load_pnio_whitelist,
    )


#: 已注册协议。新增协议在此登记一行即可。
_REGISTRY: dict[str, ProtocolInfo] = {
    "enip": _enip_info(),
    "modbus": _modbus_info(),
    "pnio": _pnio_info(),
    "s7": _s7_info(),
}


def available_protocols() -> list[ProtocolInfo]:
    """全部已注册协议，按名称排序。"""
    return [_REGISTRY[name] for name in sorted(_REGISTRY)]


def get_protocol(name: str) -> ProtocolInfo:
    """按名字取协议信息，未注册时抛 KeyError。"""
    try:
        return _REGISTRY[name]
    except KeyError as exc:
        raise KeyError(f"未注册协议 {name!r}，已注册：{sorted(_REGISTRY)}") from exc


@lru_cache(maxsize=None)
def get_catalog(name: str) -> Catalog:
    """取协议的操作目录。

    同一进程内只解析一次 YAML：Web 层每个请求都要查操作目录，
    每次重新解析会把 YAML 解析开销摊到每一个 HTTP 请求上。
    """
    return load_catalog(get_protocol(name).catalog_path)


def get_adapter(name: str) -> ProtocolAdapter:
    """取协议的适配器实例。"""
    return get_protocol(name).adapter_factory()


@lru_cache(maxsize=None)
def get_whitelist(name: str) -> MutationWhitelist | None:
    """取协议的变异字段白名单；协议没声明则返回 None。

    白名单文件与 catalog 同目录，名字固定为 mutation.yaml。
    协议注册时另给了加载器就用它（白名单语法与内核不同时），
    否则用内核的通用加载器。
    """
    info = get_protocol(name)
    path = info.catalog_path.parent / "mutation.yaml"
    if not path.exists():
        return None
    loader = info.whitelist_loader or load_whitelist
    return loader(path)


def transport_kind(catalog_transport: str) -> str:
    """catalog 里的传输名 → TransportSpec.kind。"""
    try:
        return _TRANSPORT_KINDS[catalog_transport]
    except KeyError as exc:
        raise KeyError(
            f"传输名 {catalog_transport!r} 无对应的链路类型，已知：{sorted(_TRANSPORT_KINDS)}"
        ) from exc
