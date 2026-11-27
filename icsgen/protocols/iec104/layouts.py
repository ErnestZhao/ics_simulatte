"""IEC 60870-5-104 的 ASDU 字段布局。

布局描述 **typeId 之后**的 ASDU 字节（``vsq / cause / origin / 公共地址 /
信息对象地址 / 取值…``）—— ASDU 类型标识符由 catalog 的 ``func_code`` 声明、
由适配器拼在最前面，这与 DNP3 把功能码交给适配器是同一套分工；APCI 那六个
字节由 :mod:`.framing` 负责。

ASDU 头的九字节形状是**逐字节反推真语料 + 探针双向确认**的（本机 tshark
4.4 与 ``datasets/pcap-samples/IEC60870-5-104/`` 三份抓包）::

    typeid(1) | vsq(1) | cause(1) | origin(1) | addr(2 LE) | ioa(3 LE) | 取值…

真语料里的一条总查询请求 ``64 01 06 01 0d 91 00 00 00 14`` 读作 typeId=100、
VSQ=1、COT=6(Act)、源发地址=1、公共地址=0x910D、IOA=0、QOI=20 —— 与这条
布局一字不差。

⚠️ **多字节整数一律小端**（公共地址 2 字节、信息对象地址 3 字节），与
IEC 60870-5-104 的「低位在前」一致；写成大端时 tshark 一声不响，只是把
IOA=10010 读成 1703936 —— 一个数字对不上的**静默错帧**。

⚠️ **内核的 ``FIELD_SIZES`` 没有 float32**，故 IEEE 754 单精度的取值声明成
``bytes``（4 字节定长），由适配器把十进制参数换成字节串（DNP3 的 g30v5 /
g43v5 是同一个套路）。

⚠️ **品质字节（QDS / QNS / QOS / 命令的 Qualifier）一律用 ``uint8`` 而不是
位域**。VSQ 的 SQ 位、SCO 的 S/E 位同理：位语义表留在 :mod:`.inspect` 里按
名字讲，不用位域把每个位拆成字段 —— 拆开后 boundary 变体会把「规范里保留、
真设备从不置位」的那几位也顶满，产出的字节在任何真设备上都不会出现，而
tshark 照样解得干净，工具帮不上忙。

⚠️ **CP56Time2a 是 7 字节**：毫秒(2 LE) + 分(1) + 时(1) + 日(1) + 月(1) +
年(1)。真语料里 2009-08-13 19:23 的那一条是 ``08 00 17 13 0d 08 6d``，本仓
布局按同样的六个字段逐个声明，好让预览与变异都能看见它们；分和时的低位
之外还有副字段（日的 bit5-7 是星期、时的 bit7 是夏令时），本仓不写。
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from icsgen.codec.fields import Field, Layout

from . import framing

#: 公共地址（ASDU 的第 5-6 字节）。真语料里它是 0x910D 之类的站地址，本仓
#: 取 1 —— 单一从站的演示拓扑用不到多地址，且与布局缺省值一致更好对拍。
COMMON_ADDRESS = 1

#: 源发地址（origin 字节）。本仓恒 0 = 「未用到」。真语料里常见 1；探针把
#: 0 与 1 都喂给 tshark，读数只差 ``oa`` 那一个数字，都不报畸形。
ORIGIN = 0

# ---- 传送原因（COT，``iec60870_asdu.causetx`` 值表）----
#
# 名字表逐字来自 ``tshark -G values``；低 6 位是原因、bit6 是 P/N（否定确认）、
# bit7 是测试位。
COT_PERC = 1  # 周期、循环
COT_BACK = 2  # 后台扫描
COT_SPONT = 3  # 自发
COT_INIT = 4  # 初始载入
COT_REQ = 5  # 请求
COT_ACT = 6  # 激活
COT_ACTCON = 7  # 激活确认
COT_DEACT = 8  # 停止激活
COT_DEACTCON = 9  # 停止激活确认
COT_ACTTERM = 10  # 激活终止
COT_INROGEN = 20  # 响应站总查询（全局）
# 21..36 = Inro1..Inro16：从站对「分组 i 总查询」的响应原因。⚠️ 分组总查询的
# **请求**仍是 COT 6(Act) + QOI=组号，Inro* 只出现在从站回的数据帧里 —— 这条
# 对应关系是逐值喂 tshark 量出来的（`iec60870_asdu.causetx` 没有值表导出，
# 只能从解码树的 `CauseTx: Inro1 (21)` 这类文本里抠）。
COT_INRO1 = 21
COT_REQCOGEN = 37  # 要求计数总查询
COT_REQCO1 = 38  # 要求计数（分组 1）
COT_UNKNOWN_TYPEID = 44
COT_UNKNOWN_COT = 45  # tshark 名 UkCauseTx
COT_UNKNOWN_CA = 46  # tshark 名 UkComAdrASDU
COT_UNKNOWN_IOA = 47  # tshark 名 UkIOA

#: P/N 位（否定确认）在 cause 字节里的掩码。实测：0x6F 被 tshark 解成
#: ``causetx`` = 47 并带否定语义，正是「未知 IOA 的负确认」那一条。
COT_NEGATIVE = 0x40

#: 测试位（test）在 cause 字节里的掩码。规范把它与 P/N 并排放在原因号之外，
#: 置位意味着「这条报文只是试验，不许改变过程形象」；从站的确认原样带着这一
#: 位回。本仓的合成帧从不置它（catalog 里没有能表达「测试」的操作）。
COT_TEST = 0x80

#: 异常应答的 cause 字节 —— 未知信息对象地址 + P/N 位。
#: 真设备的 ActCon 是**原样回显请求的对象字节**（含 SCO 的 S 位、QOS 的
#: 0x80），只把 COT 从 6 换成 7；本仓的异常应答同形，只把 COT 换成 0x6F。
EXCEPTION_CAUSE = COT_UNKNOWN_IOA | COT_NEGATIVE


@dataclass(frozen=True)
class ApciFrame:
    """一个布局在 APCI 层的形状，以及它的应答长什么样。

    I 帧（默认）走 ``framing.TYPE_I``，ASDU 的 typeId 由 catalog 的
    ``func_code`` 给出、应答的 typeId 由 :data:`RESPONSE_TYPEIDS` 给出。
    U / S 帧没有 ASDU：``request_ctrl`` 是发出去的那个控制字节，
    ``response_ctrl`` 为 ``None`` 表示这一帧不该有应答（S 帧）。
    ``illegal_ctrl`` 是 ``illegal_fc`` 变体换用的未定义功能位组合。
    """

    kind: int = framing.TYPE_I
    request_ctrl: int = 0
    response_ctrl: int | None = None
    illegal_ctrl: int | None = None


def _head(
    cot: int,
    ioa: int,
    *,
    num: int = 1,
    sq: bool = False,
    origin: int = ORIGIN,
    ca: int = COMMON_ADDRESS,
) -> tuple[Field, ...]:
    """ASDU 头里 typeId 之后的五个字段。

    VSQ 按 ``(SQ << 7) | num`` 拼成一个 ``uint8`` —— 不用位域，理由见模块
    docstring。
    """
    return (
        Field("vsq", "uint8", default=((0x80 if sq else 0x00) | (num & 0x7F))),
        Field("cause", "uint8", default=cot),
        Field("origin", "uint8", default=origin),
        Field("common_address", "uint16", default=ca, endian="little"),
        Field("ioa", "uint24", default=ioa, endian="little"),
    )


def _float_bytes(value: float) -> bytes:
    """IEEE 754 单精度小端 —— 内核没有 float32，只能按字节声明。"""
    return struct.pack("<f", float(value))


# ---- APCI 层的帧（无 ASDU）----

#: 启动数据传输（STARTDT act → con）
_START_DELIVERY = Layout(request=(), response=())
#: 停止数据传输
_STOP_DELIVERY = Layout(request=(), response=())
#: 测试帧
_TEST_FRAME = Layout(request=(), response=())
#: S 帧：确认收到的序号，本身不需要应答
_SEQUENCE_ACK = Layout(request=(), response=())

# ---- 查询与读 ----

#: 总查询（C_IC_NA_1，typeId 100）：QOI 20 = 全局请求。⚠️ 这里的 20 是 QOI
#: 的取值（tshark 解作 ``QOI: Station interrogation (global)``），与传送原因
#: 里的 COT 20 只是数值上的巧合，不是同一个概念，故写字面量而不是复用常量。
_INTERROGATION = Layout(
    request=(*_head(COT_ACT, 0), Field("qoi", "uint8", default=20)),
    response=(*_head(COT_ACTCON, 0), Field("qoi", "uint8", default=20)),
)

#: 分组总查询（还是 typeId 100）：请求侧 COT 6(Act)、QOI = 组号 1..16；
#: 从站的确认是 COT 7，随后**数据帧**才带 COT 21..36（见 :data:`COT_INRO1`）。
_GROUP_INTERROGATION = Layout(
    request=(*_head(COT_ACT, 0), Field("qoi", "uint8", default=1)),
    response=(*_head(COT_ACTCON, 0), Field("qoi", "uint8", default=1)),
)

#: 计数量总查询（C_CI_NA_1，typeId 101）：QCC 0 = 请求累计量
_COUNTER_INTERROGATION = Layout(
    request=(*_head(COT_ACT, 0), Field("qcc", "uint8", default=0)),
    response=(*_head(COT_ACTCON, 0), Field("qcc", "uint8", default=0)),
)

#: 读单点信息（C_RD_NA_1 请求 → M_SP_NA_1 应答）：请求体是空的，
#: 应答带 1 字节的 SIQ（bit0 = 状态，bit7 = 无效）。
_READ_BINARY = Layout(
    request=_head(COT_REQ, 10010),
    response=(*_head(COT_REQ, 10010), Field("siq", "uint8", default=0x00)),
)

#: 读双点信息（→ M_DP_NA_1）：DI 取 1 = 「合/ON」（0/1 为不确定态）
_READ_DOUBLE = Layout(
    request=_head(COT_REQ, 10100),
    response=(*_head(COT_REQ, 10100), Field("di", "uint8", default=0x01)),
)

#: 读测量值（→ M_ME_NC_1 短浮点）：float32 + QDS。
#: ⚠️ 应答选 typeId 13 而不是语义上同样成立的 9（归一化）/11（标度化）——
#: 13 的 5 字节体在本机探针上逐字段解得干净，且与语料里的浮点测量同形。
_READ_MEASUREMENT = Layout(
    request=_head(COT_REQ, 13000),
    response=(
        *_head(COT_REQ, 13000),
        Field("value", "bytes", count=4, default=_float_bytes(17.0)),
        Field("qds", "uint8", default=0x00),
    ),
)

#: 读计数量（→ M_IT_NA_1）：32 位二进制计数 + SE（位缺失）/SQ（单计数量）字节
_READ_COUNTER = Layout(
    request=_head(COT_REQ, 15000),
    response=(
        *_head(COT_REQ, 15000),
        Field("value", "uint32", default=1000, endian="little"),
        Field("sei", "uint8", default=0x00),
    ),
)

# ---- 控制与参数 ----

#: 时钟同步（C_CS_NA_1，typeId 103）：CP56Time2a 七字节，字段逐个声明
_CLOCK_SYNC = Layout(
    request=(
        *_head(COT_ACT, 0),
        Field("millisecond", "uint16", default=8, endian="little"),
        Field("minute", "uint8", default=23),
        Field("hour", "uint8", default=19),
        Field("day", "uint8", default=13),
        Field("month", "uint8", default=8),
        Field("year", "uint8", default=109),
    ),
    response=(
        *_head(COT_ACTCON, 0),
        Field("millisecond", "uint16", default=8, endian="little"),
        Field("minute", "uint8", default=23),
        Field("hour", "uint8", default=19),
        Field("day", "uint8", default=13),
        Field("month", "uint8", default=8),
        Field("year", "uint8", default=109),
    ),
)

#: 进程复位（C_RP_NA_1，typeId 105）：RPI 1..255，0 保留
_RESET_PROCESS = Layout(
    request=(*_head(COT_ACT, 0), Field("rpi", "uint8", default=1)),
    response=(*_head(COT_ACTCON, 0), Field("rpi", "uint8", default=1)),
)

#: 单命令·选择（C_SC_NA_1，typeId 45）：SCO 0x81 = S 位置 1（选择）+ QCS 1（合）
_SINGLE_COMMAND_SELECT = Layout(
    request=(*_head(COT_ACT, 4500), Field("sco", "uint8", default=0x81)),
    response=(*_head(COT_ACTCON, 4500), Field("sco", "uint8", default=0x81)),
)

#: 单命令·执行：与选择只差 SCO 的 S 位（0x01 = 直接执行「合」）。
#: 真设备的 ActCon **原样回显** 0x01，执行完再追加一条 ActTerm(10)。
_SINGLE_COMMAND_EXECUTE = Layout(
    request=(*_head(COT_ACT, 4500), Field("sco", "uint8", default=0x01)),
    response=(*_head(COT_ACTCON, 4500), Field("sco", "uint8", default=0x01)),
)

#: 双命令（C_DC_NA_1，typeId 46）：DCO 0x06 = DCS 2（合）+ QU 1，
#: **S/E 位为 0 → 直接执行**。⚠️ 本机 tshark 把 S/E 放在 **bit7**
#: （``1... .... = S/E: Select``，实测 0xFF 就显这一行），与某些教材写的
#: bit6 不同；本仓一律按工具的位表，否则边界帧的语义与预览对不上。
_DOUBLE_COMMAND = Layout(
    request=(*_head(COT_ACT, 4600), Field("dco", "uint8", default=0x06)),
    response=(*_head(COT_ACTCON, 4600), Field("dco", "uint8", default=0x06)),
)

#: 阶梯命令（C_RC_NA_1，typeId 47）：RCO 0x06 = RCS 2（快增）+ QU 1，同样不带选择位
_REGULATING_COMMAND = Layout(
    request=(*_head(COT_ACT, 4700), Field("rco", "uint8", default=0x06)),
    response=(*_head(COT_ACTCON, 4700), Field("rco", "uint8", default=0x06)),
)

#: 归一化设定点（C_SE_NA_1，typeId 48）：16 位归一化值 + QNS
_SETPOINT_NORMALIZED = Layout(
    request=(
        *_head(COT_ACT, 5000),
        Field("value", "uint16", default=16384, endian="little"),
        Field("qns", "uint8", default=0x80),
    ),
    response=(
        *_head(COT_ACTCON, 5000),
        Field("value", "uint16", default=16384, endian="little"),
        Field("qns", "uint8", default=0x80),
    ),
)

#: 标度化设定点（C_SE_NB_1，typeId 49）：16 位带符号 + QNS
_SETPOINT_SCALED = Layout(
    request=(
        *_head(COT_ACT, 5100),
        Field("value", "int16", default=200, endian="little"),
        Field("qns", "uint8", default=0x80),
    ),
    response=(
        *_head(COT_ACTCON, 5100),
        Field("value", "int16", default=200, endian="little"),
        Field("qns", "uint8", default=0x80),
    ),
)

#: 浮点设定点（C_SE_NC_1，typeId 50）：float32 + QOS。
#: 真语料的 ``32 01 06 00 03 00 9c 13 00 00 00 40 41 80`` 就是 12.0 + 0x80，
#: tshark 把 QOS 拆成 ``QL``（低 7 位）与 ``S/E``（bit7），故 0x80 是一条
#: **选择**而非执行（与真语料里那条 COT 6 的帧一致）。
_SETPOINT_FLOAT = Layout(
    request=(
        *_head(COT_ACT, 5020),
        Field("value", "bytes", count=4, default=_float_bytes(123.0)),
        Field("qos", "uint8", default=0x80),
    ),
    response=(
        *_head(COT_ACTCON, 5020),
        Field("value", "bytes", count=4, default=_float_bytes(123.0)),
        Field("qos", "uint8", default=0x80),
    ),
)

#: 比特串命令（C_BO_NA_1，typeId 51）：32 位比特串，无品质字节
_BITSTRING_COMMAND = Layout(
    request=(*_head(COT_ACT, 5200), Field("value", "uint32", default=0xDEADBEEF, endian="little")),
    response=(
        *_head(COT_ACTCON, 5200),
        Field("value", "uint32", default=0xDEADBEEF, endian="little"),
    ),
)

#: 参数测量值（P_ME_NC_1，typeId 112）：float32 + QDS
_PARAMETER_FLOAT = Layout(
    request=(
        *_head(COT_ACT, 13500),
        Field("value", "bytes", count=4, default=_float_bytes(42.5)),
        Field("qds", "uint8", default=0x00),
    ),
    response=(
        *_head(COT_ACTCON, 13500),
        Field("value", "bytes", count=4, default=_float_bytes(42.5)),
        Field("qds", "uint8", default=0x00),
    ),
)

#: 名称 → 布局
LAYOUTS: dict[str, Layout] = {
    "start_delivery": _START_DELIVERY,
    "stop_delivery": _STOP_DELIVERY,
    "test_frame": _TEST_FRAME,
    "sequence_ack": _SEQUENCE_ACK,
    "interrogation": _INTERROGATION,
    "group_interrogation": _GROUP_INTERROGATION,
    "counter_interrogation": _COUNTER_INTERROGATION,
    "read_binary": _READ_BINARY,
    "read_double": _READ_DOUBLE,
    "read_measurement": _READ_MEASUREMENT,
    "read_counter": _READ_COUNTER,
    "clock_sync": _CLOCK_SYNC,
    "reset_process": _RESET_PROCESS,
    "single_command_select": _SINGLE_COMMAND_SELECT,
    "single_command_execute": _SINGLE_COMMAND_EXECUTE,
    "double_command": _DOUBLE_COMMAND,
    "regulating_command": _REGULATING_COMMAND,
    "setpoint_normalized": _SETPOINT_NORMALIZED,
    "setpoint_scaled": _SETPOINT_SCALED,
    "setpoint_float": _SETPOINT_FLOAT,
    "bitstring_command": _BITSTRING_COMMAND,
    "parameter_float": _PARAMETER_FLOAT,
}

#: 布局名 → APCI 层形状。**不在这张表里的布局都是 I 帧**。
#: ``illegal_ctrl`` 只给三个 U 帧操作：S 帧没有功能位可坏，而 I 帧的「非法
#: 服务码」落在 typeId 上 —— 改 typeId 会连带改变 ASDU 体的解法（tshark 按
#: typeId 决定体长），坏出来的帧说不清是「类型非法」还是「长度不对」。
#: 故 catalog 只给 U 帧操作声明 ``illegal_fc`` 变体。
APCI_FRAMES: dict[str, ApciFrame] = {
    "start_delivery": ApciFrame(
        kind=framing.TYPE_U,
        request_ctrl=framing.U_STARTDT_ACT,
        response_ctrl=framing.U_STARTDT_CON,
        illegal_ctrl=framing.U_UNDEFINED_STARTDT,
    ),
    "stop_delivery": ApciFrame(
        kind=framing.TYPE_U,
        request_ctrl=framing.U_STOPDT_ACT,
        response_ctrl=framing.U_STOPDT_CON,
        illegal_ctrl=framing.U_UNDEFINED_STOPDT,
    ),
    "test_frame": ApciFrame(
        kind=framing.TYPE_U,
        request_ctrl=framing.U_TESTFR_ACT,
        response_ctrl=framing.U_TESTFR_CON,
        illegal_ctrl=framing.U_UNDEFINED_TESTFR,
    ),
    "sequence_ack": ApciFrame(kind=framing.TYPE_S),
}

#: 布局名 → **应答**的 typeId。请求一律是 catalog 声明的 ``func_code``；
#: 只有 C_RD_NA_1（102）这一族会分岔 —— 读命令要什么类型的数据就得用
#: 什么类型回答，请求侧那个 102 只说明「这是读」。
RESPONSE_TYPEIDS: dict[str, int] = {
    "read_binary": 1,  # M_SP_NA_1
    "read_double": 3,  # M_DP_NA_1
    "read_measurement": 13,  # M_ME_NC_1
    "read_counter": 15,  # M_IT_NA_1
}


def apci_of(name: str) -> ApciFrame:
    """布局在 APCI 层的形状；不在 :data:`APCI_FRAMES` 里的都是 I 帧。"""
    return APCI_FRAMES.get(name, ApciFrame(kind=framing.TYPE_I))


def get_layout(name: str) -> Layout:
    """按名称取布局，不存在时抛 KeyError。"""
    try:
        return LAYOUTS[name]
    except KeyError as exc:
        raise KeyError(f"不存在布局 {name!r}，可用布局：{sorted(LAYOUTS)}") from exc
