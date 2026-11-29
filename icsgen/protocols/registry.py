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


def _c37118_info() -> ProtocolInfo:
    """IEEE C37.118 Synchrophasor 的注册信息。传输名取自 catalog，避免第二事实源。

    `coverage_threshold` 是 30 —— catalog 的 11 个操作共 32 条覆盖条目
    （DATA 的 3 个变体 + 另三个帧型操作各 2 个变体，一共 9 条，乘 tcp/udp
    两种载体得 18；七条命令 × 2 个变体 × 只有 tcp，得 14），留 2 条余量。

    C37.118 跑 TCP 4712 与 UDP 4713，两种载体的帧字节**完全同构**（不像
    FINS/TCP 要套包装层），但 tshark 只在端口对上才解 —— 没有 heuristic
    dissector。全部操作都是单向流（帧里没有事务号），`build_response` 恒
    返回 None，场景每条写 `expect_response: false`。

    变异白名单用内核的加载器 —— 公共头定长 14 字节，长度 / 命令字 / IDCODE /
    CRC 四个概念的偏移都不随帧型漂移（命令字靠帧型守卫区分有无），固定偏移
    + 字节守卫装得下，见 `c37118/mutation.yaml`。
    """
    from .c37118.adapter import CATALOG_PATH, load_c37118_adapter

    catalog = load_catalog(CATALOG_PATH)
    return ProtocolInfo(
        name=catalog.protocol,
        summary="IEEE C37.118 Synchrophasor",
        transports=catalog.transports,
        catalog_path=CATALOG_PATH,
        adapter_factory=load_c37118_adapter,
        coverage_threshold=30,
    )


def _opcua_info() -> ProtocolInfo:
    """OPC UA Binary 的注册信息。传输名取自 catalog，避免第二事实源。

    `coverage_threshold` 是 14 —— catalog 的 10 个操作共 17 条覆盖条目
    （hello 2 + error 1 + open_secure_channel 2 + close_secure_channel 1 +
    get_endpoints 2 + create_session 1 + activate_session 1 + close_session 1
    + read 3 + write 3），只有 tcp 一种传输，留 3 条余量。

    OPC UA 跑 TCP 4840（IEC 62541 缺省端口）。本仓只走 SecurityPolicy#None，
    消息是变长自描述编码，帧字节全部由 `framing` 按 kwargs 拼。

    变异白名单用自己的加载器 —— `length` 固定偏移声明，但 `address`
    （SecureChannelId）有无随消息类型变、`code`（服务 TypeId）的偏移随非对称
    安全头长度漂移，固定偏移装不下，见 `opcua/mutation.py`。
    """
    from .opcua.adapter import CATALOG_PATH, load_opcua_adapter
    from .opcua.mutation import load_opcua_whitelist

    catalog = load_catalog(CATALOG_PATH)
    return ProtocolInfo(
        name=catalog.protocol,
        summary="OPC UA Binary（IEC 62541-6）",
        transports=catalog.transports,
        catalog_path=CATALOG_PATH,
        adapter_factory=load_opcua_adapter,
        coverage_threshold=14,
        whitelist_loader=load_opcua_whitelist,
    )


def _dnp3_info() -> ProtocolInfo:
    """DNP3 的注册信息。传输名取自 catalog，避免第二事实源。

    `coverage_threshold` 是 40 —— catalog 的 16 个操作共 45 条覆盖条目
    （13 带参 × 3 + 3 无参 × 2），留 5 条余量。

    DNP3 跑 TCP 20000（IEEE 1815 默认端口），只有 tcp 一种传输。
    变异白名单用内核的加载器 —— 四个概念名都够得着（链路长度、应用
    功能码、目的链路地址、链路 CRC），见 `dnp3/mutation.yaml`。
    """
    from .dnp3.adapter import CATALOG_PATH, load_dnp3_adapter

    catalog = load_catalog(CATALOG_PATH)
    return ProtocolInfo(
        name=catalog.protocol,
        summary="DNP3（IEEE 1815）",
        transports=catalog.transports,
        catalog_path=CATALOG_PATH,
        adapter_factory=load_dnp3_adapter,
        coverage_threshold=40,
    )


def _bacnet_info() -> ProtocolInfo:
    """BACnet/IP 的注册信息。传输名取自 catalog，避免第二事实源。

    `coverage_threshold` 是 36 —— catalog 的 16 个操作共 41 条覆盖条目
    （9 个三变体 + 7 个两变体），留 5 条余量。

    BACnet/IP 跑 UDP 47808（BACNPI 缺省端口）。变异白名单用协议自带的
    加载器 —— 服务码的偏移随帧形态漂移（确认 / 非确认 / 应答 / 无 APDU
    四种），而且地址是 tagged value 不是定长字段，固定偏移的声明装不下，
    见 `bacnet/mutation.py`。
    """
    from .bacnet.adapter import CATALOG_PATH, load_bacnet_adapter
    from .bacnet.mutation import load_bacnet_whitelist

    catalog = load_catalog(CATALOG_PATH)
    return ProtocolInfo(
        name=catalog.protocol,
        summary="BACnet/IP（ASHRAE 135）",
        transports=catalog.transports,
        catalog_path=CATALOG_PATH,
        adapter_factory=load_bacnet_adapter,
        coverage_threshold=36,
        whitelist_loader=load_bacnet_whitelist,
    )


def _fins_info() -> ProtocolInfo:
    """Omron FINS 的注册信息。传输名取自 catalog，避免第二事实源。

    `coverage_threshold` 是 130 —— catalog 的 29 个操作共 152 条覆盖条目
    （21 带参 × 3 变体 × 2 传输 + 5 无参 × 2 × 2 + 3 个纯包装层 × 2 × 1），
    留 22 条余量。

    FINS 跑 UDP 9600 与 TCP 9600，两者的命令数据完全同构，只差一层
    `"FINS" + length + command + error` 的包装层；建链 / 断链 / 错误通知
    只存在于 TCP（per-op `transports: [tcp]`）。

    FINS 的变异白名单用自己的加载器 —— 服务码与目的节点号的偏移随载体
    漂移（裸消息在第 10 / 4 字节，包装层里要再加 16），而纯包装层报文
    根本没有消息层，固定偏移 + 字节守卫装不下这种分岔，见
    `fins/mutation.py`。
    """
    from .fins.adapter import CATALOG_PATH, load_fins_adapter
    from .fins.mutation import load_fins_whitelist

    catalog = load_catalog(CATALOG_PATH)
    return ProtocolInfo(
        name=catalog.protocol,
        summary="Omron FINS（Network Command Set）",
        transports=catalog.transports,
        catalog_path=CATALOG_PATH,
        adapter_factory=load_fins_adapter,
        coverage_threshold=130,
        whitelist_loader=load_fins_whitelist,
    )


def _hartip_info() -> ProtocolInfo:
    """HART-IP 的注册信息。传输名取自 catalog，避免第二事实源。

    `coverage_threshold` 是 110 —— catalog 的 23 个操作共 124 条覆盖条目
    （16 带参 × 3 变体 + 7 个两变体 × 2，再 × tcp/udp 两种传输），留 14 条余量。

    HART-IP 跑 5094（TCP 与 UDP 同端口），两种载体的报文**同构到一字不差**
    —— 它不像 FINS/TCP 要套一层包装层，一个 TCP 段就是一条 HART-IP 报文。

    HART-IP 的变异白名单用自己的加载器 —— 命令号、设备地址与 XOR 校验和
    都在透明段里，位置随前导个数、地址宽度（1 或 5 字节）与扩展字节数一起
    漂移，固定偏移 + 字节守卫装不下这种分岔，见 `hartip/mutation.py`。
    """
    from .hartip.adapter import CATALOG_PATH, load_hartip_adapter
    from .hartip.mutation import load_hartip_whitelist

    catalog = load_catalog(CATALOG_PATH)
    return ProtocolInfo(
        name=catalog.protocol,
        summary="HART-IP（IEC 62764-1）",
        transports=catalog.transports,
        catalog_path=CATALOG_PATH,
        adapter_factory=load_hartip_adapter,
        coverage_threshold=110,
        whitelist_loader=load_hartip_whitelist,
    )


def _iec104_info() -> ProtocolInfo:
    """IEC 60870-5-104 的注册信息。传输名取自 catalog，避免第二事实源。

    `coverage_threshold` 是 50 —— catalog 的 22 个操作共 60 条覆盖条目
    （4 个 APCI 操作 + 18 个带参 ASDU 操作，其中 17 个三变体、GI 两变体、
    S 帧只 normal），留 10 条余量。

    IEC 104 就是「跑在 TCP 上的 5-101 规约」，只有 tcp 一种传输，端口
    2404。⚠️ 本机 tshark 4.4 只有基于端口的 dissector、没有 heuristic，
    换端口就一个 `iec60870_104.*` 字段都导不出（实测）。

    异常不是 Modbus 那样的异常功能码，而是**同一 typeId、只把传送原因换成
    「原因 | 0x40」**的否定确认；本仓统一用 47|P/N = 0x6F。S 帧、畸形帧与
    未定义的 U 帧功能位组合三类没有应答，见 `iec104/adapter.py`。

    变异白名单用内核的加载器 —— 长度 / typeId / 公共地址三个偏移都固定
    （APCI 定长六字节），只有「这帧是不是 I 帧」需要一个位级守卫，见
    `iec104/mutation.yaml`。
    """
    from .iec104.adapter import CATALOG_PATH, load_iec104_adapter

    catalog = load_catalog(CATALOG_PATH)
    return ProtocolInfo(
        name=catalog.protocol,
        summary="IEC 60870-5-104（101 规约的 TCP 载体）",
        transports=catalog.transports,
        catalog_path=CATALOG_PATH,
        adapter_factory=load_iec104_adapter,
        coverage_threshold=50,
    )


def _ethercat_info() -> ProtocolInfo:
    """EtherCAT 的注册信息。传输名取自 catalog，避免第二事实源。

    `coverage_threshold` 是 50 —— catalog 的 15 个命令操作共 60 条覆盖条目
    （NOP 只 1 个变体，FPRD/FPWR/LRW 各 5 个，其余 11 个各 4 个），只有 l2
    一种载体，留 10 条余量。

    EtherCAT 跑二层（EtherType 0x88a4）。数据报的 WKC 字段本身即「结果」，
    单点抓包看到的就是带 WKC 的数据报流，故全部操作是单向流，
    `build_response` 恒返回 None，场景每条写 `expect_response: false`。

    EtherCAT 的变异白名单用内核通用加载器 —— 单数据报帧的所有偏移固定
    （命令@2 / 地址@4 / 数据报 Length@8），一套偏移 + 帧头 type nibble 字节
    守卫就能定位，无需协议自带的加载器，见 `ethercat/mutation.yaml`。
    """
    from .ethercat.adapter import CATALOG_PATH, load_ethercat_adapter

    catalog = load_catalog(CATALOG_PATH)
    return ProtocolInfo(
        name=catalog.protocol,
        summary="EtherCAT（IEC 61158 Type 12）",
        transports=catalog.transports,
        catalog_path=CATALOG_PATH,
        adapter_factory=load_ethercat_adapter,
        coverage_threshold=50,
    )


#: 已注册协议。新增协议在此登记一行即可。
_REGISTRY: dict[str, ProtocolInfo] = {
    "bacnet": _bacnet_info(),
    "c37118": _c37118_info(),
    "dnp3": _dnp3_info(),
    "enip": _enip_info(),
    "ethercat": _ethercat_info(),
    "fins": _fins_info(),
    "hartip": _hartip_info(),
    "iec104": _iec104_info(),
    "modbus": _modbus_info(),
    "opcua": _opcua_info(),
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
