"""BACnet/IP（UDP 47808）的 live 对端。

服务端是 **bacpypes3** 0.1.0 的真协议栈：``BBMDApplication`` 叠上
``DeviceCommunicationControlServices``，device,108 的 ``objectList`` 里挂着
analog-input 1（可写）/ analog-input 2（presentValue **只有 getter**）/
analog-output 101 / binary-value 1 / analog-value 1 五个对象 —— 正好是
catalog 各操作缺省取值指向的那几个对象，所以 ``normal`` 变体对上是真存在、
真允许读写的对象。应答的 APDU 类型、错误类、错误码与 Reject 原因全部由它
按规范产生，不是这里编出来的。

客户端侧按三级降级走，**一个会话只用一套**（会话槽位）：

* ``""``（一级）—— bacpypes3 客户端 API 表达得出来的十``normal`` 操作：三条
  属性读、两条属性写、ReinitializeDevice，以及四条非确认的发现/通告服务。
  两头都是真协议栈，落盘字节完全是它自己编的（自己的 Invoke ID、自己的
  BVLC 功能码、广播走 GlobalBroadcast）。
* ``codec``（二级）—— 本仓 codec 造整帧、经真 UDP 套接字发出去，服务端应答。
  进这一档的是：五条链路管理与广播分发形式（Register-Foreign / Read-BDT /
  BVLC-Result / Distribute-Broadcast / Forwarded-NPDU —— 外部栈的 app 层
  根本没有对应的调用）、全部 ``boundary``、全部 ``exception``，以及
  ``device_communication_control`` 的**所有**变体。
* 三级 —— 服务端确实不该答的（BVLC-Result 自己就是那条回执），场景已写
  ``expect_response: false``，抓到的窗口里只有请求。

⚠️ **DCC 为什么不进一级降级（这条是安全边界，不是能力边界）**：
``do_DeviceCommunicationControlRequest`` 先比 ``device_object._dcc_password``，
不匹配就 ``raise ExecutionError(security, passwordFailure)``（实测：本仓的
定长布局带不了变长口令，服务端**永远**停在这一步，回 4/26 而**不**改自己的
通信状态）；可一旦口令对了，它会调 ``disable_communications()``，而
``appservice`` 在 ``dccEnableDisable == "disable"`` 时**丢弃除 DCC / Reinit /
Who-Is / Who-Has 之外的全部入向请求** —— 同一条会话后面几十次交互就全废了。
把它固定在二级降级 + 设口令，是让服务端不可能被自己生成的流量关掉。实测
顺序（``probe_bacnet10``）：DCC 被拒 → 紧接着的 readProperty 照 ComplexACK。

异常从哪来（逐条实测过，见 :data:`_TRIGGERS`）：把 ``property_id`` 顶到 255
服务端真回 ``property:unknown-property``，把写操作的对象换成只读的
analog-input,2 它真回 ``property:writeAccessDenied``（``write_property_state``
那条回的是 ``Reject invalidTag``，因为它解不出这个属性该是什么类型）。**没有
可顶参数的操作不假造异常**：DCC / Reinit 的异常形态本身就是「不带口令」，
Register-Foreign 与 Read-BDT 的异常形态是应答里的结果码，服务端给什么记什么。

⚠️ 已知偏差（不改外部栈，登记在案，由 :meth:`BacnetEndpoint.explain` 与
metadata 如实记下）：

1. **readPropertyMultiple 一律 ``object:unknown-object``**：本仓布局在
   ``listOfPropertyReferences`` 里给 propertyIdentifier 打了上下文标签 1
   （``19 xx``，照抄 ReadProperty 的写法），而规范与 bacpypes3 用的是
   PropertyReference 里的标签 0（``09 xx``）—— 服务端解不出属性引用，就按
   「这个对象上没有我要的属性」回。改这一处会同时动 golden bytes 与
   catalog 声明的 tshark 对拍依据，所以只登记不修。
2. **ReinitializeDevice 永远是 Reject**：bacpypes3 有
   ``ReinitializeDeviceRequest`` 这个 APDU 类，却没有
   ``do_ReinitializeDeviceRequest`` handler，所以走一级还是二级都是
   ``Reject unrecognized-service(9)``，catalog 声明的 ``services/passwordFailure``
   拿不到。
3. **错误类与 catalog 差一档**：写属性真回 ``property(2)/writeAccessDenied``
   而 catalog 写的是 ``security(4)``；DCC 真回 ``security(4)/passwordFailure``
   而 catalog 写的是 ``services(5)``。错误码是对的，类是外部栈按现行规范给的。
4. **Register-Foreign 的结果码是 0x0000（接受）**，catalog 的异常变体预期
   ``0x0030``；Read-BDT 的应答只有 4 字节（BDT 是空的），catalog 预期一条
   表项。
5. **广播类操作的 I-Am 外层 BVLC 是 0x0a（单播）**，catalog 按抓包语料写的是
   ``0x0b Original-Broadcast-NPDU``：BBMD 把广播回给唯一的对端时走的是单播
   形式。
"""

from __future__ import annotations

import asyncio
import socket
from dataclasses import replace
from functools import lru_cache
from types import SimpleNamespace
from typing import Any, Awaitable, Callable, Mapping

from ...protocols.bacnet import framing
from ...spec.model import Operation, Variant
from ...transport.spec import TransportSpec
from ..asyncloop import LoopThread
from ..endpoint import (
    DeviceConfig,
    DeviceServer,
    DriveResult,
    LiveContext,
    default_bpf,
    effective_params,
    register_endpoint,
    slot_uses_codec,
)
from ..errors import LiveUnavailableError
from ..topology import Topology

#: 一级降级的会话槽位（bacpypes3 客户端）
STACK_SLOT = ""
#: 二级降级的会话槽位（本仓 codec + 裸 UDP 套接字）
CODEC_SLOT = "codec"

#: 裸套接字等应答的上限（秒）。真栈的应答是亚毫秒级的，等满这个数就是
#: 服务端对这个帧不回话，而不是链路慢
RESPONSE_TIMEOUT = 1.5

#: 一次协程调用的上限（秒）。留出 apduTimeout(1s) 与广播服务的等待窗口
CALL_TIMEOUT = 12.0

#: 发现类服务收应答的时间（秒）。库的缺省是 3s，对拍不需要这么久
DISCOVERY_WAIT = 1.0

#: bind 是 create_datagram_endpoint 的 task，不等一下第一个请求会打空
BIND_SETTLE = 0.4

#: 服务端与客户端各自的设备实例号、厂商标识（与 catalog 的缺省取值同源）
DEVICE_INSTANCE = 108
VENDOR_ID = 260
MAX_APDU_LENGTH = 480

#: 服务端 DCC 的口令。本仓 codec 的定长布局带不了变长口令，所以这个口令
#: **永远不会**被对上 —— 这正是把 DCC 固定在二级降级的另一半保险
DCC_PASSWORD = "icsgen"

#: I-Am / I-Have 用得到的常量：对象名与本仓布局里的定长常量一致
I_HAVE_NAME = "PUMP-1"
MODEL_NAME = "icsgen-live"

#: 服务端上那个只读对象：写它真会被告（实测 writeAccessDenied / invalidTag）
READ_ONLY_TYPE = 0
READ_ONLY_INSTANCE = 2

#: 顶到这个属性号，服务端真回 property:unknown-property（实测 2/32）
UNKNOWN_PROPERTY = 255

#: 异常触发候选：每一项是（说明, 必须具备的参数名, 顶过去的取值）。
#: 只列**实测能把服务端顶出异常应答**的改法；没进这张表的操作原样发出去，
#: 服务端给什么形态就记什么形态。
_TRIGGERS: dict[str, tuple[tuple[str, tuple[str, ...], dict[str, int]], ...]] = {
    "bacnet.read_property": (
        ("属性号顶到 255，服务端按规范找不到这个属性", ("property_id",),
         {"property_id": UNKNOWN_PROPERTY}),
    ),
    "bacnet.read_property_array": (
        ("属性号顶到 255（数组下标不动，错的必须是属性）", ("property_id",),
         {"property_id": UNKNOWN_PROPERTY}),
    ),
    "bacnet.read_property_multiple": (
        ("三个属性号都顶到 255", ("property_1", "property_2", "property_3"),
         {"property_1": UNKNOWN_PROPERTY, "property_2": UNKNOWN_PROPERTY,
          "property_3": UNKNOWN_PROPERTY}),
    ),
    "bacnet.write_property_real": (
        ("对象换成服务端上那个只读的模拟量输入", ("object_type", "object_instance"),
         {"object_type": READ_ONLY_TYPE, "object_instance": READ_ONLY_INSTANCE}),
    ),
    "bacnet.write_property_state": (
        ("对象换成服务端上那个只读的模拟量输入", ("object_type", "object_instance"),
         {"object_type": READ_ONLY_TYPE, "object_instance": READ_ONLY_INSTANCE}),
    ),
}

#: 不需要顶参数就能拿到真异常应答的操作，以及缘故（实测口径）
_PASSIVE: dict[str, str] = {
    "bacnet.device_communication_control": (
        "本仓布局带不了口令，服务端先拒口令（实测 security:passwordFailure），"
        "也因此不会真的关停通信"
    ),
    "bacnet.reinitialize_device": (
        "同上；且库没有 ReinitializeDevice 的 handler，实测一律 Reject "
        "unrecognized-service"
    ),
    "bacnet.register_foreign_node": (
        "异常形态是应答里的结果码，由服务端定（实测 0x0000 接受）"
    ),
    "bacnet.read_broadcast_distribution_table": (
        "异常形态同上（实测回一条 4 字节的空 BDT 表）"
    ),
    "bacnet.bvlc_result": "这条本身就是回执，没有对应的应答",
}

#: catalog 的 APDU 类型码 → 名字（解释偏差时用，值取自 framing）
_APDU_NAMES = {
    framing.APDU_CONFIRMED: "确认请求",
    framing.APDU_UNCONFIRMED: "非确认请求",
    framing.APDU_SIMPLE_ACK: "简单应答",
    framing.APDU_COMPLEX_ACK: "复杂应答",
    framing.APDU_SEGMENT_ACK: "分段应答",
    framing.APDU_ERROR: "错误应答",
    framing.APDU_REJECT: "拒绝应答",
}


def _bacpypes() -> SimpleNamespace:
    """惰性导入 bacpypes3 要用到的那些类。

    放在函数里而不是模块顶部：端点模块被 :func:`~icsgen.live.endpoint.get_endpoint`
    探测导入时不能把外部重依赖拖进内核导入链，装不上时要换成一句说得清的
    ``pip install 'icsgen[live]'``。
    """
    try:
        import bacpypes3.apdu as apdu
        import bacpypes3.basetypes as basetypes
        import bacpypes3.ipv4.app as ipv4_app
        import bacpypes3.object as objects
        import bacpypes3.pdu as pdu
        import bacpypes3.primitivedata as primitivedata
        import bacpypes3.service.device as service_device
    except ImportError as exc:
        raise LiveUnavailableError(
            "BACnet 的 live 路径需要 bacpypes3，请先安装：pip install 'icsgen[live]'"
        ) from exc
    return SimpleNamespace(
        # 抛出来的是 BaseException 的子类，接它必须用这个类而不是 Exception
        ErrorRejectAbortNack=apdu.ErrorRejectAbortNack,
        ReinitializeDeviceRequest=apdu.ReinitializeDeviceRequest,
        GlobalBroadcast=pdu.GlobalBroadcast,
        IPv4Address=pdu.IPv4Address,
        ObjectIdentifier=primitivedata.ObjectIdentifier,
        Boolean=primitivedata.Boolean,
        Real=primitivedata.Real,
        PropertyIdentifier=basetypes.PropertyIdentifier,
        BinaryPV=basetypes.BinaryPV,
        EngineeringUnits=basetypes.EngineeringUnits,
        Reliability=basetypes.Reliability,
        StatusFlags=basetypes.StatusFlags,
        DeviceObject=objects.DeviceObject,
        AnalogInputObject=objects.AnalogInputObject,
        AnalogOutputObject=objects.AnalogOutputObject,
        AnalogValueObject=objects.AnalogValueObject,
        BinaryValueObject=objects.BinaryValueObject,
        BBMDApplication=ipv4_app.BBMDApplication,
        NormalApplication=ipv4_app.NormalApplication,
        DeviceCommunicationControlServices=service_device.DeviceCommunicationControlServices,
    )


def _oid(bacpypes: SimpleNamespace, object_type: Any, instance: Any) -> Any:
    """catalog 的两个十进制参数 → ``ObjectIdentifier``。

    ``ObjectIdentifier`` 直接收 32 位线上值，而那个值的位分配与本仓
    :func:`icsgen.protocols.bacnet.framing.object_identifier` 完全一致，所以
    不需要枚举名换算表。库的 ``Enumerated`` 接受表外的整数（实测 999 型也
    建得出来），因此这里不必为取值范围设防 —— 顶不动的参数由服务端判。
    """
    return bacpypes.ObjectIdentifier(
        framing.object_identifier(int(object_type), int(instance))  # type: ignore[arg-type]
    )


def _datagram_server(app: Any) -> Any:
    """取应用底下的 UDP 服务。

    ``BBMDApplication`` 把它挂在 ``app.server``，``NormalApplication`` 挂在
    ``app.normal.server``；改广播目的地址得拿到真家伙，而命名空间里是 /32
    链路，库按子网掩码算出来的广播地址根本发不出去。
    """
    server = getattr(app, "server", None)
    return server if server is not None else app.normal.server


@lru_cache(maxsize=1)
def _server_application() -> type:
    """带 DCC handler 的 BBMD 应用类。

    ``smap`` 这一步不能省：``DeviceCommunicationControlServices`` 的
    ``enable/disable_communications`` 写的是 ``self.smap.dccEnableDisable``
    （老 bacpypes 的名字），而 bacpypes3 的应用里只有 ``asap`` —— 那个属性
    就是 ``appservice`` 上真正生效的开关。
    """
    bacpypes = _bacpypes()

    class ServerApplication(
        bacpypes.DeviceCommunicationControlServices, bacpypes.BBMDApplication
    ):
        def __init__(self, device_object: Any, local_address: Any, **kwargs: Any) -> None:
            super().__init__(device_object, local_address, **kwargs)
            self.smap = self.asap

    return ServerApplication


@lru_cache(maxsize=1)
def _read_only_object() -> type:
    """presentValue 只有 getter 的对象类：服务端真会拒对它的写。

    这不是「假装只读」——库里判断可写性看的就是这个属性有没有 setter，
    没有 setter 时 ``writeProperty`` 走到 ``write_property`` 就直接报
    writeAccessDenied，错误由服务端的属性机制产生。
    """
    bacpypes = _bacpypes()

    class ReadOnlyPresentValue(bacpypes.AnalogInputObject):
        @property
        def presentValue(self) -> Any:  # type: ignore[override]
            return getattr(self, "_pv", bacpypes.Real(50.0))

    return ReadOnlyPresentValue


def _status_flags(bacpypes: SimpleNamespace) -> Any:
    return bacpypes.StatusFlags([False, False, False, False])


def _server_objects(bacpypes: SimpleNamespace) -> list[Any]:
    """服务端的对象清单：与 catalog 各操作的缺省取值一一对上。"""
    units = bacpypes.EngineeringUnits("degreesCelsius")
    reliability = bacpypes.Reliability("noFaultDetected")
    common: dict[str, Any] = {
        "units": units,
        "statusFlags": _status_flags(bacpypes),
        "reliability": reliability,
        "outOfService": bacpypes.Boolean(False),
    }
    return [
        # read_property / read_property_multiple / write_property_real 的靶子
        bacpypes.AnalogInputObject(
            objectIdentifier=("analogInput", 1), objectName="ai-1",
            presentValue=bacpypes.Real(50.0), **common,
        ),
        # 写属性异常变体的靶子：只有 getter
        _read_only_object()(
            objectIdentifier=("analogInput", READ_ONLY_INSTANCE),
            objectName="ai-2-readonly",
            **common,
        ),
        bacpypes.AnalogOutputObject(
            objectIdentifier=("analogOutput", 101), objectName="ao-101",
            presentValue=bacpypes.Real(50.0), **common,
        ),
        # write_property_state 的靶子（枚举值）
        bacpypes.BinaryValueObject(
            objectIdentifier=("binaryValue", 1), objectName="bv-1",
            presentValue=bacpypes.BinaryPV("inactive"),
            statusFlags=common["statusFlags"], reliability=reliability,
            outOfService=bacpypes.Boolean(False),
        ),
        bacpypes.AnalogValueObject(
            objectIdentifier=("analogValue", 1), objectName="av-1",
            presentValue=bacpypes.Real(50.0), **common,
        ),
    ]


def _device_object(bacpypes: SimpleNamespace, name: str) -> Any:
    """建一个 device 对象（客户端与服务端共用这一份口径）。

    ``objectList`` 必须显式给：``app.add_object()`` 只登记对象，**不会**把它
    追加进 device 的 ``objectList``（实测不显式给就读不到数组形式的对象表）。
    """
    return bacpypes.DeviceObject(
        objectIdentifier=("device", DEVICE_INSTANCE),
        objectName=name,
        vendorIdentifier=VENDOR_ID,
        vendorName="icsgen",
        modelName=MODEL_NAME,
        maxApduLengthAccepted=MAX_APDU_LENGTH,
        segmentationSupported="segmentedBoth",
        protocolVersion=1,
        protocolRevision=19,
        objectList=[bacpypes.ObjectIdentifier(f"device,{DEVICE_INSTANCE}")],
    )


async def _boot_server(bacpypes: SimpleNamespace, config: DeviceConfig) -> Any:
    """在设备命名空间里把 bacpypes3 的 BBMD 服务端起来。"""
    objects = _server_objects(bacpypes)
    listing = [("analogInput", 1)] + [tuple(o.objectIdentifier) for o in objects[1:]]
    listing.append(("device", DEVICE_INSTANCE))
    device = _device_object(bacpypes, "icsgen-device")
    device.objectList = [
        bacpypes.ObjectIdentifier("%s,%d" % (kind, index)) for kind, index in listing
    ]
    # 见模块 docstring：这道口令是 DCC 不会真的关停通信的那一半保险
    device._dcc_password = DCC_PASSWORD
    app = _server_application()(
        device, bacpypes.IPv4Address(f"{config.listen_ip}:{config.port}")
    )
    for obj in objects:
        app.add_object(obj)
    # /32 链路上算不出广播地址，直接把广播目的地指到场景声明的客户端；
    # 客户端与自己同号（47808），tshark 的 BACnet/IP dissector 才会两个方向
    # 都按 BACnet 解（它默认只挂 UDP 47808）
    _datagram_server(app).broadcast_address = (config.peer_ip, config.port)
    await asyncio.sleep(BIND_SETTLE)
    return app


async def _boot_client(bacpypes: SimpleNamespace, ctx: LiveContext) -> Any:
    """宿主侧的 bacpypes3 客户端应用。

    ``numberOfApduRetries = 0`` 是刻意的：默认会重试 3 次，一个抓包窗口里就
    出现同一请求的重传帧，验收时看成一问两答、pairing 的切分也被带偏。
    """
    device = _device_object(bacpypes, "icsgen-client")
    device.numberOfApduRetries = 0
    device.apduTimeout = 1000
    # 客户端绑的是 spec.dport（47808）：理由见 _boot_server 里那处注释
    app = bacpypes.NormalApplication(
        device, bacpypes.IPv4Address(f"{ctx.topology.src_ip}:{ctx.spec.dport}")
    )
    _datagram_server(app).broadcast_address = (ctx.topology.dst_ip, ctx.spec.dport)
    await asyncio.sleep(BIND_SETTLE)
    return app


# ---- 一级降级：交给 bacpypes3 客户端 API 的十次调用 ----


async def _stack_read_property(app: Any, target: Any, params: Mapping[str, Any]) -> Any:
    bacpypes = _bacpypes()
    return await app.read_property(
        target,
        _oid(bacpypes, params["object_type"], params["object_instance"]),
        bacpypes.PropertyIdentifier(int(params["property_id"])),  # type: ignore[arg-type]
    )


async def _stack_read_property_array(
    app: Any, target: Any, params: Mapping[str, Any]
) -> Any:
    """数组形式还是 readProperty，只是多带一个 ``array_index``。"""
    bacpypes = _bacpypes()
    return await app.read_property(
        target,
        _oid(bacpypes, params["object_type"], params["object_instance"]),
        bacpypes.PropertyIdentifier(int(params["property_id"])),  # type: ignore[arg-type]
        array_index=int(params["array_index"]),  # type: ignore[arg-type]
    )


async def _stack_read_property_multiple(
    app: Any, target: Any, params: Mapping[str, Any]
) -> Any:
    bacpypes = _bacpypes()
    props = [
        bacpypes.PropertyIdentifier(int(params[name]))  # type: ignore[arg-type]
        for name in ("property_1", "property_2", "property_3")
    ]
    return await app.read_property_multiple(
        target, [(_oid(bacpypes, params["object_type"], params["object_instance"]), props)]
    )


async def _stack_write_property_real(
    app: Any, target: Any, params: Mapping[str, Any]
) -> Any:
    bacpypes = _bacpypes()
    return await app.write_property(
        target,
        _oid(bacpypes, params["object_type"], params["object_instance"]),
        bacpypes.PropertyIdentifier(int(params["property_id"])),  # type: ignore[arg-type]
        bacpypes.Real(float(params["value"])),  # type: ignore[arg-type]
        priority=int(params["priority"]),  # type: ignore[arg-type]
    )


async def _stack_write_property_state(
    app: Any, target: Any, params: Mapping[str, Any]
) -> Any:
    bacpypes = _bacpypes()
    return await app.write_property(
        target,
        _oid(bacpypes, params["object_type"], params["object_instance"]),
        bacpypes.PropertyIdentifier(int(params["property_id"])),  # type: ignore[arg-type]
        bacpypes.BinaryPV(int(params["state"])),  # type: ignore[arg-type]
        priority=int(params["priority"]),  # type: ignore[arg-type]
    )


async def _stack_reinitialize_device(app: Any, target: Any, params: Mapping[str, Any]) -> Any:
    """库里只有 APDU 类、没有 handler，所以这条真发出去会被 Reject。"""
    bacpypes = _bacpypes()
    return await app.request(
        bacpypes.ReinitializeDeviceRequest(
            destination=target,
            reinitializedStateOfDevice=int(params["state"]),  # type: ignore[arg-type]
        )
    )


async def _stack_who_is(app: Any, target: Any, params: Mapping[str, Any]) -> Any:
    """广播形式发给 GlobalBroadcast，实际落地的目的地址是 broadcast_address。"""
    return await app.who_is(
        int(params["low_limit"]),  # type: ignore[arg-type]
        int(params["high_limit"]),  # type: ignore[arg-type]
        address=_bacpypes().GlobalBroadcast(),
        timeout=DISCOVERY_WAIT,
    )


async def _stack_i_am(app: Any, target: Any, params: Mapping[str, Any]) -> Any:
    """库按自己那个 device 对象发 I-Am，无参形式且**不是协程**。

    客户端的 device 对象是按 catalog 的缺省口径建的（device,108 / 480 /
    segmentedBoth / vendor 260），所以发出去的内容与场景声明的一致。
    """
    app.i_am(address=_bacpypes().GlobalBroadcast())
    return None


async def _stack_who_has(app: Any, target: Any, params: Mapping[str, Any]) -> Any:
    bacpypes = _bacpypes()
    return await app.who_has(
        object_identifier=_oid(bacpypes, params["object_type"], params["object_instance"]),
        address=bacpypes.GlobalBroadcast(),
        timeout=DISCOVERY_WAIT,
    )


async def _stack_i_have(app: Any, target: Any, params: Mapping[str, Any]) -> Any:
    bacpypes = _bacpypes()
    app.i_have(
        _oid(bacpypes, params["object_type"], params["object_instance"]),
        I_HAVE_NAME,
        address=bacpypes.GlobalBroadcast(),
    )
    return None


#: 一级降级表。没进这张表的操作（与所有非 ``normal`` 变体）走二级降级。
#:
#: ⚠️ 有意不进的三条：``device_communication_control``（见模块 docstring 的
#: 安全边界）、``register_foreign_node`` / ``read_broadcast_distribution_table``
#: 等五条链路管理形式（bacpypes3 的 app 层没有对应的调用，得自己发 BVLC）。
STACK_CALLS: dict[str, Callable[[Any, Any, Mapping[str, Any]], Awaitable[Any]]] = {
    "bacnet.read_property": _stack_read_property,
    "bacnet.read_property_array": _stack_read_property_array,
    "bacnet.read_property_multiple": _stack_read_property_multiple,
    "bacnet.write_property_real": _stack_write_property_real,
    "bacnet.write_property_state": _stack_write_property_state,
    "bacnet.reinitialize_device": _stack_reinitialize_device,
    "bacnet.who_is": _stack_who_is,
    "bacnet.i_am": _stack_i_am,
    "bacnet.who_has": _stack_who_has,
    "bacnet.i_have": _stack_i_have,
}


def stack_expressible(op: Operation) -> bool:
    """这次操作能不能交给 bacpypes3 客户端的 API。

    判断必须在选择会话槽位时就做得出来（一个会话只能有一套客户端机制）。
    这里只看操作名与变体：库的 ``Enumerated`` 接受表外整数，属性号与对象类
    型顶成什么取值都建得出来，所以没有「参数换不成 API」这一类不兼容。
    """
    return op.variant is Variant.NORMAL and op.op in STACK_CALLS


class BacnetDeviceServer(DeviceServer):
    """命名空间里的 bacpypes3 BBMD 服务端。

    库的整套对象都绑在创建它的那条事件循环上，所以配一条 :class:`LoopThread`
    常驻；子进程主线程只管就绪行与信号（见 :mod:`icsgen.live.device`）。
    """

    def __init__(self, config: DeviceConfig) -> None:
        self.config = config
        self._loop: LoopThread | None = None
        self._app: Any = None

    def start(self) -> None:
        bacpypes = _bacpypes()
        self._loop = LoopThread("icsgen-bacnet-server", timeout=CALL_TIMEOUT)
        try:
            self._app = self._loop.submit(_boot_server(bacpypes, self.config))
        except Exception as exc:  # noqa: BLE001 —— 起不来要说清是谁起不来
            self._stop_loop()
            raise RuntimeError(f"bacpypes3 服务端起不来：{type(exc).__name__}: {exc}") from exc

    def stop(self) -> None:
        app, self._app = self._app, None
        if app is not None and self._loop is not None:
            try:
                self._loop.submit(_shutdown(app))
            except Exception:  # noqa: BLE001 —— 收尾失败不该拖垮整个生成
                pass
        self._stop_loop()

    def _stop_loop(self) -> None:
        if self._loop is not None:
            self._loop.close()
            self._loop = None

    def describe(self) -> dict[str, Any]:
        return {
            "backend": "bacpypes3",
            "address": f"{self.config.listen_ip}:{self.config.port}",
            "device_instance": DEVICE_INSTANCE,
            "dcc_password": bool(DCC_PASSWORD),
            "objects": ["analog-input,1", f"analog-input,{READ_ONLY_INSTANCE}",
                        "analog-output,101", "binary-value,1", "analog-value,1"],
        }


async def _shutdown(app: Any) -> None:
    """在应用自己的循环上关掉它。

    ``BBMDApplication.close()`` 只关自己那条 UDP 服务，``NormalApplication``
    的在 ``normal`` 上 —— 两个入口都摸一下，漏一个就是端口没释放，下一段
    会话绑同一个端口会失败。
    """
    try:
        _datagram_server(app).close()
    except Exception:  # noqa: BLE001 —— 已经关过的不必再管
        pass
    app.close()


class _StackClient:
    """一级：bacpypes3 客户端。请求与应答的字节都由它编。"""

    level = "stack"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self._loop: LoopThread | None = None
        self._app: Any = None
        self._target: Any = None

    def connect(self) -> None:
        bacpypes = _bacpypes()
        self._loop = LoopThread("icsgen-bacnet-client", timeout=CALL_TIMEOUT)
        try:
            self._app = self._loop.submit(_boot_client(bacpypes, self.ctx))
            self._target = bacpypes.IPv4Address(
                f"{self.ctx.topology.dst_ip}:{self.ctx.spec.dport}"
            )
        except Exception as exc:  # noqa: BLE001 —— 建不起来要说清是客户端建不起来
            self.close()
            raise LiveUnavailableError(
                f"bacpypes3 客户端起不来（绑 "
                f"{self.ctx.topology.src_ip}:{self.ctx.spec.dport}）："
                f"{type(exc).__name__}: {exc}"
            ) from exc

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        bacpypes = _bacpypes()
        if self._app is None or self._loop is None:
            raise LiveUnavailableError("BACnet 会话还没建立，先 open()")
        call = STACK_CALLS[op.op]
        metadata: dict[str, Any] = {"live_level": self.level}
        try:
            value = self._loop.submit(call(self._app, self._target, effective_params(ctx, op)))
        except bacpypes.ErrorRejectAbortNack as exc:
            # 服务端的错误/拒绝应答已经在链路上跑了一个来回了：窗口照收，
            # 缘故记下来。⚠️ 这个类是 BaseException 的子类，runner 兜不住，
            # 必须在这里接住。
            metadata.update(_error_facts(exc))
            return DriveResult(
                note=f"服务端按规范拒了这个请求：{exc}",
                metadata=metadata,
            )
        metadata.update(_value_facts(value, op.op))
        # request 给 None：外部栈编了什么不必声明，链路上那份才是事实源
        return DriveResult(note="", metadata=metadata)

    def close(self) -> None:
        app, self._app = self._app, None
        loop, self._loop = self._loop, None
        if app is not None and loop is not None:
            try:
                loop.submit(_shutdown(app))
            except Exception:  # noqa: BLE001 —— 收尾失败不该拖垮整个生成
                pass
        if loop is not None:
            loop.close()


class _CodecClient:
    """二级：本仓 codec 造整帧，经真 UDP 套接字发出，服务端应答。

    一个实例一条 UDP 关联，绑在场景声明的 src_ip:47808 上 —— 与真栈那档同
    一个端口，两段会话换槽位时抓到的仍是同一种设备形态。
    """

    level = "codec"

    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self._sock: socket.socket | None = None

    def connect(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.ctx.topology.src_ip, self.ctx.spec.dport))
        except OSError as exc:
            sock.close()
            raise LiveUnavailableError(
                f"客户端绑不住 {self.ctx.topology.src_ip}:{self.ctx.spec.dport}："
                f"{exc}（上一段会话的端口没释放，或拓扑里的地址没配到网卡上）"
            ) from exc
        sock.settimeout(RESPONSE_TIMEOUT)
        self._sock = sock

    def exchange(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._sock is None:
            raise LiveUnavailableError("BACnet 的 UDP 套接字还没建，先 open()")
        request, trigger = _request_frame(ctx, op)
        metadata: dict[str, Any] = {"live_level": self.level}
        if trigger:
            metadata["exception_trigger"] = trigger
        _drain(self._sock)
        self._sock.sendto(request, (ctx.topology.dst_ip, ctx.spec.dport))
        if not op.expect_response:
            return DriveResult(request=request, metadata=metadata)
        try:
            data = self._sock.recv(4096)
        except OSError as exc:
            # TimeoutError 是 OSError 的子类：等满 RESPONSE_TIMEOUT 就是服务端
            # 对这个帧不回话，而不是链路慢
            metadata["server_silent"] = True
            return DriveResult(
                request=request,
                note=(
                    f"服务端在 {RESPONSE_TIMEOUT}s 内没给出应答："
                    f"{type(exc).__name__}: {exc}"
                ),
                metadata=metadata,
            )
        metadata.update(_frame_facts(data, "response_"))
        return DriveResult(request=request, metadata=metadata)

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is not None:
            sock.close()


def _drain(sock: socket.socket) -> None:
    """丢掉上一条操作晚到的包。

    抓包窗口由 runner 按静默切分，socket 这边却是一次 ``recv`` 取一个：上一
    条操作的第二个包（比如 BBMD 的转发回显）如果留在队列里，就会被当成这一
    条操作的应答记进 metadata。
    """
    sock.setblocking(False)
    try:
        while True:
            try:
                sock.recv(4096)
            except OSError:
                break
    finally:
        sock.setblocking(True)
        sock.settimeout(RESPONSE_TIMEOUT)


def _request_frame(ctx: LiveContext, op: Operation) -> tuple[bytes, dict[str, Any] | None]:
    """这次要发出去的整帧，以及为触发异常改了什么参数。"""
    if ctx.adapter is None:
        raise LiveUnavailableError("二级降级需要适配器造请求字节，上下文里没有适配器")
    target, trigger = _exception_trigger(op, ctx)
    frame = ctx.adapter.build(target, ctx.build)
    return frame.payload, trigger


def _exception_trigger(op: Operation, ctx: LiveContext) -> tuple[Operation, dict[str, Any] | None]:
    """把异常变体的参数顶到服务端真会报错的取值上。

    返回（要构造的操作，改动说明）。没有可顶参数的操作原样返回并说明缘故
    —— 硬编一个错误应答就又是构造了。
    """
    if op.variant is not Variant.EXCEPTION:
        return op, None
    params = effective_params(ctx, op)
    for reason, names, push in _TRIGGERS.get(op.op, ()):
        if not all(name in params for name in names):
            continue
        moved = replace(op, params={**op.params, **push})
        return moved, {
            "params": {name: {"from": params[name], "to": value} for name, value in push.items()},
            "reason": f"{reason}，错误应答由服务端产生",
        }
    return op, {
        "params": {},
        "reason": _PASSIVE.get(op.op, "这个操作没有可顶出异常应答的参数，"
                                     "应答形态以服务端实际给出的为准"),
    }


def _parse(payload: bytes) -> dict[str, Any] | None:
    """本仓解析器眼里的帧；不是 BACnet/IP 返回 None。"""
    try:
        return dict(framing.parse_frame(payload))
    except ValueError:
        return None


def _frame_facts(payload: bytes, prefix: str = "") -> dict[str, Any]:
    """帧里的客观事实：BVLC 功能码、APDU 类型、服务号、错误/拒绝码。"""
    parsed = _parse(payload)
    if parsed is None:
        return {f"{prefix}unparsed": payload[:32].hex()}
    keys = ("bvlc_function", "apdu_type", "service", "invoke_id", "error_class",
            "error_code", "reject_reason", "npdu_control")
    facts: dict[str, Any] = {}
    for key in keys:
        value = parsed.get(key)
        if value in (None, False):
            continue
        facts[f"{prefix}{key}"] = value
    return facts


def _error_facts(exc: BaseException) -> dict[str, Any]:
    """从抛出来的错误/拒绝应答里取服务端给的那两个码。

    键名与二级降级那档同一口径（都叫 ``response_*``）：两边说到的都是
    「线上实际收回来的那一句」，只是取的方式不同。

    ``errorClass`` / ``errorCode`` 是库的 ``Enumerated``，``int()`` 就是线上
    的那个字节值（实测），与 catalog 声明的数值同口径。
    """
    facts: dict[str, Any] = {"stack_error": type(exc).__name__}
    error_class = getattr(exc, "errorClass", None)
    error_code = getattr(exc, "errorCode", None)
    if error_class is not None and error_code is not None:
        facts["response_error_class"] = int(error_class)
        facts["response_error_code"] = int(error_code)
    reason = getattr(exc, "apduAbortRejectReason", None)
    if reason is not None:
        facts["response_reject_reason"] = int(reason)
    service = getattr(exc, "apduService", None)
    if service is not None:
        facts["response_service"] = int(service)
    return facts


#: 非确认服务：库发完就返回 None，这个 None 不是一条应答
_UNCONFIRMED = frozenset({"bacnet.i_am", "bacnet.i_have"})


def _value_facts(value: Any, op_name: str) -> dict[str, Any]:
    """外部栈交回来的东西，写成能进 manifest 的短事实。"""
    if value is None:
        if op_name in _UNCONFIRMED:
            return {"stack_response": "sent-only"}
        # 确认服务的简单应答：库里返回 None，说明服务端只回了 SimpleAck
        return {"stack_response": "SimpleACK"}
    if isinstance(value, list):
        return {
            "stack_response": "list",
            "stack_items": len(value),
            "stack_sample": [repr(item)[:60] for item in value[:3]],
        }
    return {"stack_response": type(value).__name__, "stack_value": repr(value)[:60]}


def _deviation(want: Mapping[str, Any], got: Mapping[str, Any]) -> str:
    """一句话讲清预期与线上的区别在哪。"""
    if want.get("bvlc_function") != got.get("bvlc_function"):
        return (
            f"BVLC 功能码不同：预期 {_bvlc_name(want.get('bvlc_function'))}，"
            f"线上是 {_bvlc_name(got.get('bvlc_function'))}"
        )
    if want.get("apdu_type") != got.get("apdu_type"):
        tail = ""
        if got.get("error_class") is not None:
            tail = f"（错误类 {got['error_class']} 错误码 {got['error_code']}）"
        elif got.get("reject_reason") is not None:
            tail = f"（拒绝原因 {got['reject_reason']}）"
        return (
            f"APDU 类型不同：预期 {_apdu_name(want.get('apdu_type'))}，"
            f"服务端给的是 {_apdu_name(got.get('apdu_type'))}{tail}"
        )
    if want.get("service") != got.get("service"):
        return f"服务号不同：预期 {want.get('service')}，线上 {got.get('service')}"
    if want.get("error_class") != got.get("error_class") or (
        want.get("error_code") != got.get("error_code")
    ):
        return (
            f"错误类/错误码不同：预期 {want.get('error_class')}/{want.get('error_code')}，"
            f"服务端给的是 {got.get('error_class')}/{got.get('error_code')}"
        )
    if want.get("reject_reason") != got.get("reject_reason"):
        return (
            f"拒绝原因不同：预期 {want.get('reject_reason')}，"
            f"服务端给的是 {got.get('reject_reason')}"
        )
    if want.get("invoke_id") != got.get("invoke_id"):
        return "只有 Invoke ID 不同：外部栈自己计数，帧结构一致"
    if want.get("apdu_type") is None and got.get("apdu_type") is None:
        # 链路管理帧（BVLC-Result / Read-BDT-Ack）没有 APDU，差异全在结果码或
        # 表项里 —— 这一类最需要说清的是那个结果码
        return (
            f"同为 BVLC 管理帧，管理载荷不同：预期 "
            f"{bytes(want.get('management_data') or b'').hex()}，线上 "
            f"{bytes(got.get('management_data') or b'').hex() or '（空，服务端这张表里没东西）'}"
        )
    return "BVLC/NPDU/APDU 头一致，服务参数的字节与预期不同"


def _apdu_name(value: Any) -> str:
    if value is None:
        return "无 APDU"
    return f"{_APDU_NAMES.get(value, f'0x{value:02X}')}({value:#04x})"


def _bvlc_name(value: Any) -> str:
    if value is None:
        return "无 BVLC"
    return f"{framing.BVLC_FUNCTIONS.get(value, '未知')}({value:#04x})"


class BacnetEndpoint:
    """BACnet/IP 的 live 对端。"""

    protocol = "bacnet"
    transports = ("udp",)

    def __init__(self) -> None:
        self._client: _StackClient | _CodecClient | None = None

    def supports(self, transport: str) -> bool:
        return transport == "udp"

    def bpf(self, op: Operation | None, topo: Topology, spec: TransportSpec) -> str:
        return default_bpf(op, topo, spec)

    def session_slot(self, op: Operation, spec: TransportSpec) -> str:
        return STACK_SLOT if stack_expressible(op) else CODEC_SLOT

    def explain(self, kind: str, expected: bytes | None, observed: bytes | None) -> dict[str, Any]:
        """把一帧 BACnet/IP 的差异拆到 BVLC / APDU 头 / 服务参数上。

        bacpypes3 自己管 Invoke ID 与 BVLC 功能码（广播形式它还按现行规范编，
        本仓按抓包语料编）：头一致而参数不同才是真的语义偏差。反过来说，
        错误应答的类与码不一样时，那是服务端按规范判的，不是这里编的。
        """
        if expected is None or observed is None:
            return {}
        want, got = _parse(expected), _parse(observed)
        if want is None or got is None:
            return {f"{kind}_deviation": "有一侧不是可解析的 BACnet/IP 帧，只能整帧比"}
        facts: dict[str, Any] = {
            f"{kind}_observed": {
                key: value
                for key, value in got.items()
                if key in ("bvlc_function", "apdu_type", "service", "error_class",
                           "error_code", "reject_reason")
                and value not in (None, False)
            }
        }
        facts[f"{kind}_deviation"] = _deviation(want, got)
        return facts

    def open(self, ctx: LiveContext) -> None:
        client: _StackClient | _CodecClient
        if slot_uses_codec(ctx.slot, CODEC_SLOT):
            client = _CodecClient(ctx)
        else:
            client = _StackClient(ctx)
        client.connect()
        self._client = client

    def drive(self, op: Operation, ctx: LiveContext) -> DriveResult:
        if self._client is None:
            raise LiveUnavailableError("BACnet live 会话还没建立，先 open()")
        if isinstance(self._client, _StackClient) and not stack_expressible(op):
            # 同一份端点被拿去驱动它表达不了的操作：宁可报错，也不悄悄换
            # 一套客户端机制把第二条 UDP 关联混进这个 pcap 里
            raise LiveUnavailableError(
                f"操作 {op.op!r}（{op.variant.value}）不在 bacpypes3 客户端的映射表里，"
                f"但它所在的会话用的是 {STACK_SLOT!r} 槽位"
            )
        return self._client.exchange(op, ctx)

    def close(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            client.close()

    def make_server(self, config: DeviceConfig) -> DeviceServer:
        return BacnetDeviceServer(config)


register_endpoint("bacnet", BacnetEndpoint)
