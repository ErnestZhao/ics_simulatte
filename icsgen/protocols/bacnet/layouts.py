"""BACnet/IP 的字段布局与帧形态表。

布局描述**APDU 头之后**的服务参数（tagged value 序列），形态表 `SHAPES`
描述这些参数被装进哪一种 APDU / BVLC 外壳 —— 服务码、APDU 类型与
BVLC 功能码由适配器按形态表拼装，字节层在 `framing.py`。

## 为什么把标签字节也写成字段

BACnet 的服务参数是「标签 + 长度 + 值」的自描述序列，长度与类型都编码在
标签字节的低 3 位里（见 `framing` 的模块文档）。本仓每个操作的参数都是
**定长形式**（长度 ≤ 4 的非扩展标签），于是标签字节可以逐个声明成常量
字段 —— 变异与预览都能看见它们，与 DNP3 把对象头三字节显式写进布局是
同一个道理。

参数定长是有意的取舍： CHARACTER STRING 之类长度可变的值只在
`i_have` 里出现一次，且名字取布局里的定长缺省值（不作场景参数）——
参数一旦可变，「标签里的长度」与「实际字节数」就成了两处事实。

⚠️ **定长的代价是标签宽度不跟随取值**。真设备写的是**最小宽度**：语料里
102 个 UNSIGNED 样本 100% 满足「值 ≤ 255 用 0x21、值 > 255 用 0x22」，
零例外。本仓把宽度焊在布局里，于是：本仓正常变体的 maxApduLengthAccepted
（480）与 vendor（260）都在 2 字节档，与真帧一致；而 who-Is 的区间上下限
选了 3 字节档（`0b`/`1b`），缺省值 108 因此带零填充 —— 真设备会写 1 字节。
取 3 字节是为了让边界变体能顶到 22 位实例号的上界 4194303（真帧里 3 字节
形式也有先例：`0b015062 1b015062`）。两种宽度 tshark 都照解（VLOR 的长度
由标签说），故这是保真度的取舍而不是错帧 —— 但**别以为本仓发的字节
与真设备逐字节同形**，对拍时这是已知的偏离。

## 对象标识符（oid）

线上是 32 位：高 10 位对象类型、低 22 位实例号。场景里写
`object_type` / `object_instance` 两个参数，由适配器合成成 `oid` 字段
（DNP3 的浮点取值是同一个套路 —— 内核只按字段名取值，不懂协议的位分配）。

⚠️ **对象类型号按本仓抓包与 tshark 的类型表取，不按现行 ASHRAE 135 的
编号**：Wireshark 用的是 1995 年那套（device=8、file=10、
analog-input=0 / analog-output=1 / analog-value=2），现行规范里
device 是 20。写成 20 时 tshark 会把设备对象解成别的类型名，与
`bacnet-services.pcap` 等真帧对不上 —— 本仓的验收口径是逐字节对拍真帧，
故跟随抓包。

## 形态表 SHAPES

一个布局对应一个形态：APDU 种类（确认请求 / 非确认请求 / 无 APDU 的
链路管理报文）、服务码、应答形式（复杂应答 / 简单应答 / 错误应答 /
无应答）、BVLC 功能码，以及 oid 合成与浮点字段的名单。
错误应答的 (错误类, 错误码) 按操作给 —— 「读一个不存在的属性」与
「口令不对」不是同一个错。
"""

from __future__ import annotations

from dataclasses import dataclass

from icsgen.codec.fields import Field, Layout

from . import framing

#: 50.0 的 IEEE 754 单精度字节（最高位字节在前）—— 与
#: `bacnet-services.pcap` 第 3 帧写 analog-output 101 的那四字节逐字节相同
REAL_50 = b"\x42\x48\x00\x00"
#: 21.5 的编码，应答侧与请求侧取值区分得开
REAL_21_5 = b"\x41\xac\x00\x00"

#: analog-value 1（tshark 口径的类型 2）
OID_ANALOG_VALUE_1 = framing.object_identifier(2, 1)
#: analog-output 101（`bacnet-services.pcap` 里被写 50.0 的那个点）
OID_ANALOG_OUTPUT_101 = framing.object_identifier(1, 101)
#: binary-value 1（`bacnet-services.pcap` 里被写枚举值的那个点）
OID_BINARY_VALUE_1 = framing.object_identifier(5, 1)
#: device 108（Alerton 面板的自身标识）
OID_DEVICE_108 = framing.object_identifier(8, 108)
#: device 4194303 = 「本网络全部设备」（Who-Is / I-Have 的广播形式）
OID_DEVICE_ALL = framing.object_identifier(8, framing.MAX_OBJECT_INSTANCE)
#: objectList 数组的第 1 个元素：analog-input 1
OID_ANALOG_INPUT_1 = framing.object_identifier(0, 1)

# ---- 服务码（ASHRAE 135，与本仓抓包里 tshark 的解法一致）----
SERVICE_READ_PROPERTY = 12
SERVICE_READ_PROPERTY_MULTIPLE = 14
SERVICE_WRITE_PROPERTY = 15
SERVICE_DEVICE_COMMUNICATION_CONTROL = 17
SERVICE_REINITIALIZE_DEVICE = 20
SERVICE_I_AM = 0
SERVICE_I_HAVE = 1
SERVICE_WHO_HAS = 7
SERVICE_WHO_IS = 8

# ---- 属性号（BACnetPropertyIdentifier）----
#
# ⚠️ 只取**值类型与应答字节对得上**的那几个：本仓的 RPM 应答给每个属性
# 回一个定长值，两边不一致就是一个解得出、但答非所问的字段。tshark 4.4 探过：
# 它只对 present-value(85) 按 REAL 打印取值，对 object-identifier(75) 按对象
# 标识符打印，对 cov-increment(22) 不打印值也不告警；而 objectName(77) 被它
# 按 CHARACTER STRING 解，喂 REAL 字节就解成一个**空字符串** —— 无告警但答案错。
# 故这里不用 77。
PROPERTY_OBJECT_IDENTIFIER = 75
PROPERTY_OBJECT_LIST = 76
PROPERTY_COV_INCREMENT = 22
PROPERTY_PRESENT_VALUE = 85

# ---- tagged value 的标签字节（编号 << 4 | 类位 | LVT）----
#
# ⚠️ 上下文相关标签的语义**由位置决定**，同一个字节在不同服务里槽位不同
# （0x19 既是 readProperty 的 propertyIdentifier，也是 DCC 的 enable-disable；
# 0x29 既是 propertyArrayIndex，也是 RPM 应答里的属性号）——
# 故这些常量按**编码**命名（TAG_UINT8_1 = 上下文标签 1、长度 1），
# 不按语义命名：同一个字节养出三个语义名只会让人怀疑它们不等。
#: 上下文标签 0，1 字节 —— processIdentifier / duration / state / Who-Is 下限
TAG_UINT8_0 = 0x09
#: 上下文标签 0，3 字节 —— 22 位实例号的上界放得下
TAG_UINT24_0 = 0x0B
#: 上下文标签 0，4 字节 —— objectIdentifier
TAG_OBJECT_ID = 0x0C
#: 上下文标签 1，1 字节 —— propertyIdentifier / DCC 的 enable-disable
TAG_UINT8_1 = 0x19
#: 上下文标签 1，3 字节 —— Who-Is 的上限
TAG_UINT24_1 = 0x1B
#: 上下文标签 1 的开标签 —— READ_ACCESS_SPECIFICATION 列表
TAG_LIST_OPEN = 0x1E
#: 上下文标签 1 的闭标签
TAG_LIST_CLOSE = 0x1F
#: 上下文标签 2，1 字节 —— propertyArrayIndex / RPM 应答的属性号
TAG_UINT8_2 = 0x29
#: 上下文标签 2，4 字节 —— Who-Has 的 objectIdentifier
TAG_UINT32_2 = 0x2C
#: 上下文标签 3 的开标签 —— propertyValue
TAG_VALUE_OPEN = 0x3E
#: 上下文标签 3 的闭标签
TAG_VALUE_CLOSE = 0x3F
#: 上下文标签 4 的开标签 —— RPM 应答的 propertyValue
TAG_RESULT_OPEN = 0x4E
#: 上下文标签 4 的闭标签
TAG_RESULT_CLOSE = 0x4F
#: 上下文标签 4，1 字节 —— 写优先权
TAG_PRIORITY = 0x49

#: 应用标签 2，2 字节 —— UNSIGNED（maxApduLengthAccepted / vendor）
TAG_UNSIGNED_16 = 0x22
#: 应用标签 4，4 字节 —— REAL
TAG_REAL = 0x44
#: 应用标签 7 的扩展长度形式 —— CHARACTER STRING
TAG_STRING_EXTENDED = 0x75
#: 应用标签 9，1 字节 —— ENUMERATED
TAG_ENUMERATED = 0x91
#: 应用标签 12，4 字节 —— BACnetOBJECT_IDENTIFIER
TAG_APP_OBJECT_ID = 0xC4
#: CHARACTER STRING 的首字节：字符集编号 0 = ASCII / UTF-8
STRING_ENCODING_ASCII = 0x00

# ---- 错误类与错误码（BACnetErrorClass / BACnetError）----
# ⚠️ 编号按 tshark 的 `Error Class:` / `Error Code:` 枚举表，不是连续自编的：
# 类是 device 0 / object 1 / property 2 / resources 3 / security 4 / services 5
# / vt 6 / communication 7；码里 password-failure 是 **26** 而不是 0（0 是 other）。
# 抓包里的真帧配对就是这套：readProperty 的错误是 `91 02 91 2a`（property /
# invalid-array-index），deviceCommunicationControl 与 reinitializeDevice 的错误
# 是 `91 05 91 1a`（services / password-failure）—— 本仓同类同族取用。
# write-access-denied(40) 归 security 类：真帧里没有 writeProperty 的错误样本，
# 这一对只能取自规范的枚举（类与码在理论上是独立的，配错了 tshark 也不会报错，
# 所以更需要把依据写成文字而不是“能解就行”）。
ERROR_CLASS_PROPERTY = 2
ERROR_CLASS_SECURITY = 4
ERROR_CLASS_SERVICES = 5
ERROR_UNKNOWN_PROPERTY = 32
ERROR_WRITE_ACCESS_DENIED = 40
ERROR_PASSWORD_FAILURE = 26

#: BVLC 管理报文的应答码。只把「接受」写在这里（布局的缺省值），
#: 各个 NAK 码连同名字都在 `framing.BVLC_RESULTS` —— 那才是 tshark 解得出来的那一张表
BVLC_RESULT_ACCEPTED = framing.BVLC_RESULT_ACCEPTED

#: APDU 形态
APDU_CONFIRMED_REQUEST = "confirmed"
APDU_UNCONFIRMED_REQUEST = "unconfirmed"
APDU_NONE = "none"

#: 应答形态 —— 见下面各常量的说明与 ``Shape.response_service``
RESPONSE_COMPLEX_ACK = "complex_ack"
#: 简单应答：`20 | invoke | 服务码`，没有参数
RESPONSE_SIMPLE_ACK = "simple_ack"
RESPONSE_ERROR = "error"
#: 链路管理报文的应答：同结构的 BVLC，功能码换成该功能的 Ack 功能码
RESPONSE_BVLC = "bvlc"
#: 非确认请求的应答是**另一条非确认请求**（who-Is 的回话是 I-Am）——
#: 确认服务才有 Invoke ID，给非确认请求硬配一个 ComplexACK 会变成
#: 「用 readProperty 的应答形式回显 who-Is 的参数」，tshark 解不出
RESPONSE_UNCONFIRMED = "unconfirmed"
RESPONSE_NONE = "none"


@dataclass(frozen=True)
class Shape:
    """一个布局的帧外壳形态。

    ``oids`` 是「(类型参数名, 实例参数名, oid 字段名)」的合成清单 ——
    适配器据此把场景里的两个十进制数拼成 32 位线上值；
    ``errors`` 是异常变体的 (错误类, 错误码)，``bvlc_reject`` 是链路管理
    报文异常变体的结果码（那些报文没有 APDU，也就没有 Error PDU）。
    REAL 取值不在这里声明：内核的宽度表没有 float32，哪个参数是浮点
    只由 catalog 的 ``type: number`` 决定（适配器据此换算），此处再列
    一份就成了两处事实。

    ``reject_service`` 只给链路管理报文用：异常变体的应答**换用这个 BVLC
    功能码**，载荷固定是 2 字节 ``bvlc_reject``。缺省（None）= 异常应答与
    本功能的正常应答**同构**，只把布局里的 ``result`` 字段写成非 0 ——
    Register-Foreign 就是这个形式（它的应答本来就是 BVLC-Result）；
    Read-BDT 的 Ack（0x03）里根本没有结果码字段可写，真帧的拒绝形式是
    另一条 BVLC-Result 带 NAK 码（`bacnet_test.pcap` 第 22 帧
    `81000006 0020`），故它要给出换过去的功能码。

    ``response_service`` 是应答侧的服务号，缺省（None）沿用请求侧的
    ``service``：复杂/简单/错误应答都回显被应答的那个服务码，而
    who-Is 的应答是 I-Am（非确认服务 0）、Register-Foreign 的应答是
    BVLC-Result（BVLC 0x00）、Read-BDT 的应答是 Read-BDT-Ack（BVLC 0x03）。
    """

    apdu: str = APDU_CONFIRMED_REQUEST
    #: 服务码：APDU 服务或 BVLC 功能码（形态为 ``APDU_NONE`` 时是后者）
    service: int = 0
    response: str = RESPONSE_COMPLEX_ACK
    response_service: int | None = None
    bvlc_function: int = framing.BVLC_UNICAST
    #: 应答侧是否也要带上请求的参数（复杂应答回显对象与属性，简单应答没有参数）
    echo_params: bool = True
    oids: tuple[tuple[str, str, str], ...] = ()
    errors: tuple[int, int] = (ERROR_CLASS_PROPERTY, ERROR_UNKNOWN_PROPERTY)
    #: 缺省值就是 `bvlc_result` 那个操作自己发的码（见下面的逐形覆盖）
    bvlc_reject: int = framing.BVLC_RESULT_WRITE_BDT_NAK
    #: 异常应答改用的 BVLC 功能码，见类文档
    reject_service: int | None = None
    #: 外层 NPDU 用带目标网络说明符的形式（DNET=0xFFFF 全局广播）——
    #: 真帧的 Forwarded-NPDU 与 Distribute-Broadcast 都是这个形式
    routed: bool = False


def _oid(object_type: int, instance: int) -> Field:
    """oid 字段：32 位线上值，缺省由类型与实例合成。"""
    return Field("oid", "uint32", default=framing.object_identifier(object_type, instance))


def _read_property_request(
    object_id: int, property_id: int, *, property_tag: int = TAG_UINT8_1
) -> tuple[Field, ...]:
    """`[0] 对象标识符 + [1] 属性号` —— readProperty 与 writeProperty 的公共前缀。"""
    return (
        Field("obj_tag", "uint8", default=TAG_OBJECT_ID),
        Field("oid", "uint32", default=object_id),
        Field("prop_tag", "uint8", default=property_tag),
        Field("property_id", "uint8", default=property_id),
    )


def _iam_fields(prefix: str = "") -> tuple[Field, ...]:
    """I-Am 的参数：全是应用标签（本仓抓包里非确认服务都不套上下文标签）。

    ``prefix`` 用于 Who-Is 的应答侧 —— 那个布局里请求侧已经有一批同名
    字段，同名字段落在同一侧会让取值字典互相覆盖。
    """
    return (
        Field(f"{prefix}obj_tag", "uint8", default=TAG_APP_OBJECT_ID),
        Field(f"{prefix}oid", "uint32", default=OID_DEVICE_108),
        Field(f"{prefix}maxapdu_tag", "uint8", default=TAG_UNSIGNED_16),
        Field(f"{prefix}max_apdu_length", "uint16", default=480),
        Field(f"{prefix}seg_tag", "uint8", default=TAG_ENUMERATED),
        Field(f"{prefix}segmentation", "uint8", default=0),
        Field(f"{prefix}vendor_tag", "uint8", default=TAG_UNSIGNED_16),
        Field(f"{prefix}vendor", "uint16", default=260),
    )


def _who_is_request() -> tuple[Field, ...]:
    """Who-Is 的参数：设备实例号区间的上下限（22 位，按 3 字节写）。

    缺省是单设备查询（下限=上限=108）—— 本仓抓包里的 who-Is 全部如此
    （`0a3039 1a3039`、`096c 196c`）；「查全部」在真帧里是完全不带参数
    的形式（`10 08`），定长布局不表达可选字段，故本仓不产出。
    3 字节形式在真帧里也有（`0b015062 1b015062`），选它是因为 22 位
    实例号的上界放得下，边界变体能顶到 4194303。
    """
    return (
        Field("low_tag", "uint8", default=TAG_UINT24_0),
        Field("low_limit", "uint24", default=108),
        Field("high_tag", "uint8", default=TAG_UINT24_1),
        Field("high_limit", "uint24", default=108),
    )


#: 读单个属性（readProperty）：应答回显对象与属性，值是 4 字节 REAL
_READ_PROPERTY = Layout(
    request=_read_property_request(OID_ANALOG_VALUE_1, PROPERTY_PRESENT_VALUE),
    response=(
        *_read_property_request(OID_ANALOG_VALUE_1, PROPERTY_PRESENT_VALUE),
        Field("val_open", "uint8", default=TAG_VALUE_OPEN),
        Field("real_tag", "uint8", default=TAG_REAL),
        Field("value", "bytes", count=4, default=REAL_50),
        Field("val_close", "uint8", default=TAG_VALUE_CLOSE),
    ),
)

#: 读数组元素（readProperty + propertyArrayIndex）：应答的元素是对象标识符
_READ_PROPERTY_ARRAY = Layout(
    request=(
        *_read_property_request(OID_DEVICE_108, PROPERTY_OBJECT_LIST),
        Field("index_tag", "uint8", default=TAG_UINT8_2),
        Field("array_index", "uint8", default=1),
    ),
    response=(
        *_read_property_request(OID_DEVICE_108, PROPERTY_OBJECT_LIST),
        Field("index_tag", "uint8", default=TAG_UINT8_2),
        Field("array_index", "uint8", default=1),
        Field("val_open", "uint8", default=TAG_VALUE_OPEN),
        Field("element_tag", "uint8", default=TAG_APP_OBJECT_ID),
        Field("element_oid", "uint32", default=OID_ANALOG_INPUT_1),
        Field("val_close", "uint8", default=TAG_VALUE_CLOSE),
    ),
)

#: 一次读多个属性（readPropertyMultiple）：请求是 READ_ACCESS_SPECIFICATION 列表。
#: 三个属性的应答值槽与属性类型一一对应：对象标识符回 oid、present-value 与
#: cov-increment（规范里也是 REAL）回浮点 —— 见上面属性号那段的 ⚠️。
_READ_PROPERTY_MULTIPLE = Layout(
    request=(
        Field("obj_tag", "uint8", default=TAG_OBJECT_ID),
        Field("oid", "uint32", default=OID_ANALOG_OUTPUT_101),
        Field("list_open", "uint8", default=TAG_LIST_OPEN),
        Field("prop_tag_1", "uint8", default=TAG_UINT8_1),
        Field("property_1", "uint8", default=PROPERTY_OBJECT_IDENTIFIER),
        Field("prop_tag_2", "uint8", default=TAG_UINT8_1),
        Field("property_2", "uint8", default=PROPERTY_PRESENT_VALUE),
        Field("prop_tag_3", "uint8", default=TAG_UINT8_1),
        Field("property_3", "uint8", default=PROPERTY_COV_INCREMENT),
        Field("list_close", "uint8", default=TAG_LIST_CLOSE),
    ),
    response=(
        Field("obj_tag", "uint8", default=TAG_OBJECT_ID),
        Field("oid", "uint32", default=OID_ANALOG_OUTPUT_101),
        Field("list_open", "uint8", default=TAG_LIST_OPEN),
        Field("result_tag_1", "uint8", default=TAG_UINT8_2),
        Field("property_1", "uint8", default=PROPERTY_OBJECT_IDENTIFIER),
        Field("value_open_1", "uint8", default=TAG_RESULT_OPEN),
        Field("value_tag_1", "uint8", default=TAG_APP_OBJECT_ID),
        Field("value_1", "uint32", default=OID_ANALOG_OUTPUT_101),
        Field("value_close_1", "uint8", default=TAG_RESULT_CLOSE),
        Field("result_tag_2", "uint8", default=TAG_UINT8_2),
        Field("property_2", "uint8", default=PROPERTY_PRESENT_VALUE),
        Field("value_open_2", "uint8", default=TAG_RESULT_OPEN),
        Field("value_tag_2", "uint8", default=TAG_REAL),
        Field("value_2", "bytes", count=4, default=REAL_50),
        Field("value_close_2", "uint8", default=TAG_RESULT_CLOSE),
        Field("result_tag_3", "uint8", default=TAG_UINT8_2),
        Field("property_3", "uint8", default=PROPERTY_COV_INCREMENT),
        Field("value_open_3", "uint8", default=TAG_RESULT_OPEN),
        Field("value_tag_3", "uint8", default=TAG_REAL),
        Field("value_3", "bytes", count=4, default=REAL_21_5),
        Field("value_close_3", "uint8", default=TAG_RESULT_CLOSE),
        Field("list_close", "uint8", default=TAG_LIST_CLOSE),
    ),
)

#: 写模拟量（writeProperty，值是 REAL + 优先权）。应答是简单应答，没有参数。
_WRITE_PROPERTY_REAL = Layout(
    request=(
        *_read_property_request(OID_ANALOG_OUTPUT_101, PROPERTY_PRESENT_VALUE),
        Field("val_open", "uint8", default=TAG_VALUE_OPEN),
        Field("real_tag", "uint8", default=TAG_REAL),
        Field("value", "bytes", count=4, default=REAL_50),
        Field("val_close", "uint8", default=TAG_VALUE_CLOSE),
        Field("prio_tag", "uint8", default=TAG_PRIORITY),
        Field("priority", "uint8", default=10),
    ),
)

#: 写枚举（writeProperty 到 binary-value 的 present-value，值 0/1）
_WRITE_PROPERTY_STATE = Layout(
    request=(
        *_read_property_request(OID_BINARY_VALUE_1, PROPERTY_PRESENT_VALUE),
        Field("val_open", "uint8", default=TAG_VALUE_OPEN),
        Field("state_tag", "uint8", default=TAG_ENUMERATED),
        Field("state", "uint8", default=1),
        Field("val_close", "uint8", default=TAG_VALUE_CLOSE),
        Field("prio_tag", "uint8", default=TAG_PRIORITY),
        Field("priority", "uint8", default=10),
    ),
)

#: 设备通信控制：`[0] 关闭时长 + [1] 类型`，不带口令（口令是变长字符串）
_DEVICE_COMMUNICATION_CONTROL = Layout(
    request=(
        Field("duration_tag", "uint8", default=TAG_UINT8_0),
        Field("duration", "uint8", default=60),
        Field("type_tag", "uint8", default=TAG_UINT8_1),
        Field("control_type", "uint8", default=0),
    ),
)

#: 重新初始化设备：`[0] 状态`，不带口令
_REINITIALIZE_DEVICE = Layout(
    request=(
        Field("state_tag", "uint8", default=TAG_UINT8_0),
        Field("state", "uint8", default=0),
    ),
)

#: Who-Is：请求要区间，应答是那个设备的 I-Am（字段名带 iam_ 前缀避免撞名）
_WHO_IS = Layout(
    request=_who_is_request(),
    response=_iam_fields(prefix="iam_"),
)

#: I-Am：设备自报家门，非确认服务没有对应答
_I_AM = Layout(request=_iam_fields())

#: Who-Has：问「哪个设备有这个对象」，应答（I-Have）由任意设备发，本仓不配
_WHO_HAS = Layout(
    request=(
        Field("obj_tag", "uint8", default=TAG_UINT32_2),
        Field("oid", "uint32", default=OID_DEVICE_108),
    ),
)

#: I-Have：设备认领一个对象。对象名是定长缺省值（不作场景参数）
_I_HAVE = Layout(
    request=(
        Field("device_tag", "uint8", default=TAG_APP_OBJECT_ID),
        Field("device_oid", "uint32", default=OID_DEVICE_ALL),
        Field("object_tag", "uint8", default=TAG_APP_OBJECT_ID),
        Field("object_oid", "uint32", default=OID_BINARY_VALUE_1),
        Field("name_tag", "uint8", default=TAG_STRING_EXTENDED),
        Field("name_length", "uint8", count_of="name", adjust=lambda n: n + 1),
        Field("name_encoding", "uint8", default=STRING_ENCODING_ASCII),
        Field("name", "bytes", count=6, default=b"PUMP-1"),
    ),
)

#: 注册外部设备（Register-Foreign-NPDU）：请求带 TTL，应答是**另一条报文**
#: —— BVLC-Result(0x00) 带 2 字节结果码，真帧见 `BACnet-BBMD-on-same-subnet.pcap`
#: 第 1、3 帧（`81050006 ea60` → `81000006 0000`）
_REGISTER_FOREIGN_NODE = Layout(
    request=(Field("ttl", "uint16", default=60000),),
    response=(Field("result", "uint16", default=BVLC_RESULT_ACCEPTED),),
)

#: 附着到网络的形式已剔除：tshark 的 BVLC 值表里没有 Attach-to-Network
#: （那个编号位置是 Read-Broadcast-Distribution-Table），发出去只能被解成
#: 后者 —— 与其造一个工具认不出的名字，不如只发认得出的。

#: 读广播分发表（Read-Broadcast-Distribution-Table）：请求没有载荷，
#: 应答是一条 BDT 表项。
#: ⚠️ 表项的字节序是「地址 4 + 端口 2 + 掩码 4」，**前面没有结果码**：
#: 本仓抓包里没有这个功能的真帧（整个语料一条 0x01/0x03/0x06/0x07/0x08 都没有），
#: 唯一的口径来自 dissector —— craft 三种字节序喂 tshark 4.4，只有这一种
#: 解出 `IP: 192.168.0.1 / Port: 47808 / Mask: ffffff00`，把结果码放前面会让
#: 它把 `0000` 当成地址头、整个表项错位。规范（Clause 20.1.4）本来也没有
#: 结果码：带结果码的是 BVLC-Result，本仓的异常变体就走那条（见形态表的
#: `reject_service`）。
_READ_BDT = Layout(
    request=(),
    response=(
        Field("bdt_ip", "bytes", count=4, default=bytes([192, 168, 0, 1])),
        Field("bdt_port", "uint16", default=47808),
        Field("bdt_mask", "bytes", count=4, default=bytes([255, 255, 255, 0])),
    ),
)

#: 广播分发到远端网络（Distribute-Broadcast）：BVLC 0x09 + 路由 NPDU + who-Is
_DISTRIBUTE_TO_NETWORK = Layout(request=_who_is_request())

#: BVLC-Result（Clause 20.1.6）：只有 2 字节结果码的单方通告报文。
#: 真帧见 `bacnet_test.pcap` 的 `81000006 0000` / `0020` / `0030`。
_BVLC_RESULT = Layout(
    request=(Field("result", "uint16", default=BVLC_RESULT_ACCEPTED),),
)

#: 转发 NPDU（Forwarded-NPDU）：BVLC 0x04，多 6 字节原始广播地址
_FORWARDED = Layout(request=_who_is_request())

#: 形态表：布局名 → 帧外壳。服务码与 catalog 的 func_code 一致，
#: 两处各写一次是有意的 —— catalog 那份给覆盖度统计与 illegal_fc 用，
#: 这份给字节层用（布局名与操作名一一对应，不会错配）。
SHAPES: dict[str, Shape] = {
    "read_property": Shape(
        service=SERVICE_READ_PROPERTY,
        oids=(("object_type", "object_instance", "oid"),),
    ),
    "read_property_array": Shape(
        service=SERVICE_READ_PROPERTY,
        oids=(
            ("object_type", "object_instance", "oid"),
            ("element_type", "element_instance", "element_oid"),
        ),
    ),
    "read_property_multiple": Shape(
        service=SERVICE_READ_PROPERTY_MULTIPLE,
        # value_1 是「属性 75 = objectIdentifier」的应答值，它**就是被问的那个对象**：
        # 取同一个 (类型, 实例) 参数合成，否则边界变体会出现「请求问对象 4194303、
        # 应答说它的标识符是 101」这种工具看不出、人一眼看出不对的配对
        oids=(
            ("object_type", "object_instance", "oid"),
            ("object_type", "object_instance", "value_1"),
        ),
    ),
    "write_property_real": Shape(
        service=SERVICE_WRITE_PROPERTY,
        response=RESPONSE_SIMPLE_ACK,
        bvlc_function=framing.BVLC_UNICAST,
        oids=(("object_type", "object_instance", "oid"),),
        errors=(ERROR_CLASS_SECURITY, ERROR_WRITE_ACCESS_DENIED),
    ),
    "write_property_state": Shape(
        service=SERVICE_WRITE_PROPERTY,
        response=RESPONSE_SIMPLE_ACK,
        oids=(("object_type", "object_instance", "oid"),),
        errors=(ERROR_CLASS_SECURITY, ERROR_WRITE_ACCESS_DENIED),
    ),
    "device_communication_control": Shape(
        service=SERVICE_DEVICE_COMMUNICATION_CONTROL,
        response=RESPONSE_SIMPLE_ACK,
        echo_params=False,
        errors=(ERROR_CLASS_SERVICES, ERROR_PASSWORD_FAILURE),
    ),
    "reinitialize_device": Shape(
        service=SERVICE_REINITIALIZE_DEVICE,
        response=RESPONSE_SIMPLE_ACK,
        echo_params=False,
        errors=(ERROR_CLASS_SERVICES, ERROR_PASSWORD_FAILURE),
    ),
    "who_is": Shape(
        apdu=APDU_UNCONFIRMED_REQUEST,
        service=SERVICE_WHO_IS,
        # 应答是那台设备的 I-Am —— 一条非确认请求，不是 ComplexACK
        response=RESPONSE_UNCONFIRMED,
        response_service=SERVICE_I_AM,
        bvlc_function=framing.BVLC_BROADCAST,
        echo_params=False,
        oids=(("device_type", "device_instance", "iam_oid"),),
    ),
    "i_am": Shape(
        apdu=APDU_UNCONFIRMED_REQUEST,
        service=SERVICE_I_AM,
        response=RESPONSE_NONE,
        bvlc_function=framing.BVLC_BROADCAST,
        oids=(("object_type", "object_instance", "oid"),),
    ),
    "who_has": Shape(
        apdu=APDU_UNCONFIRMED_REQUEST,
        service=SERVICE_WHO_HAS,
        response=RESPONSE_NONE,
        bvlc_function=framing.BVLC_BROADCAST,
        oids=(("object_type", "object_instance", "oid"),),
    ),
    "i_have": Shape(
        apdu=APDU_UNCONFIRMED_REQUEST,
        service=SERVICE_I_HAVE,
        response=RESPONSE_NONE,
        bvlc_function=framing.BVLC_BROADCAST,
        oids=(
            ("device_type", "device_instance", "device_oid"),
            ("object_type", "object_instance", "object_oid"),
        ),
    ),
    "register_foreign_node": Shape(
        apdu=APDU_NONE,
        service=framing.BVLC_REGISTER_FOREIGN,
        response=RESPONSE_BVLC,
        # 应答不是同功能码的 Ack：真帧里 `81050006 ea60` 的回话是 `81000006 0000`；
        # 异常变体同构，只把结果码换成 0x0030（真帧 `81000006 0030`）
        response_service=framing.BVLC_RESULT,
        bvlc_reject=framing.BVLC_RESULT_REGISTER_NAK,
        echo_params=False,
    ),
    "read_broadcast_distribution_table": Shape(
        apdu=APDU_NONE,
        service=framing.BVLC_READ_BDT,
        response=RESPONSE_BVLC,
        response_service=framing.BVLC_READ_BDT_ACK,
        # Ack 的载荷是 BDT 表项、没有结果码字段可写非 0 —— 拒绝换成
        # BVLC-Result 带 0x0020（真帧 `81000006 0020`）
        reject_service=framing.BVLC_RESULT,
        bvlc_reject=framing.BVLC_RESULT_READ_BDT_NAK,
        echo_params=False,
    ),
    "bvlc_result": Shape(
        apdu=APDU_NONE,
        service=framing.BVLC_RESULT,
        response=RESPONSE_NONE,
        echo_params=False,
    ),
    # 外层 BVLC 功能码是它们的区别（0x09 分发 / 0x04 转发），内层都是
    # 一个带路由 NPDU 的 who-Is **非确认请求**
    "distribute_broadcast_to_network": Shape(
        apdu=APDU_UNCONFIRMED_REQUEST,
        service=SERVICE_WHO_IS,
        response=RESPONSE_NONE,
        bvlc_function=framing.BVLC_DISTRIBUTE_BROADCAST,
        routed=True,
    ),
    "forwarded_npdu": Shape(
        apdu=APDU_UNCONFIRMED_REQUEST,
        service=SERVICE_WHO_IS,
        response=RESPONSE_NONE,
        bvlc_function=framing.BVLC_FORWARDED,
        routed=True,
    ),
}

#: 名称 → 布局
LAYOUTS: dict[str, Layout] = {
    "read_property": _READ_PROPERTY,
    "read_property_array": _READ_PROPERTY_ARRAY,
    "read_property_multiple": _READ_PROPERTY_MULTIPLE,
    "write_property_real": _WRITE_PROPERTY_REAL,
    "write_property_state": _WRITE_PROPERTY_STATE,
    "device_communication_control": _DEVICE_COMMUNICATION_CONTROL,
    "reinitialize_device": _REINITIALIZE_DEVICE,
    "who_is": _WHO_IS,
    "i_am": _I_AM,
    "who_has": _WHO_HAS,
    "i_have": _I_HAVE,
    "register_foreign_node": _REGISTER_FOREIGN_NODE,
    "read_broadcast_distribution_table": _READ_BDT,
    "bvlc_result": _BVLC_RESULT,
    "distribute_broadcast_to_network": _DISTRIBUTE_TO_NETWORK,
    "forwarded_npdu": _FORWARDED,
}


def get_layout(name: str) -> Layout:
    """按名称取布局，不存在时抛 KeyError。"""
    try:
        return LAYOUTS[name]
    except KeyError as exc:
        raise KeyError(f"不存在布局 {name!r}，可用布局：{sorted(LAYOUTS)}") from exc


def get_shape(name: str) -> Shape:
    """按布局名取帧形态，不存在时抛 KeyError。"""
    try:
        return SHAPES[name]
    except KeyError as exc:
        raise KeyError(f"不存在形态 {name!r}，可用形态：{sorted(SHAPES)}") from exc
