"""BACnet/IP 的字节层：BVLC + NPDU + APDU 的构造与解析。

一帧 BACnet/IP 的层次是 **链路层(BVLC) → 网络层(NPDU) → 应用层(APDU) →
服务参数(tagged value)**，跑在 UDP 47808（BACNPI 缺省端口）上：

::

    81 | function | length(2) | [origin(6)] | version | control | APDU | 服务参数
    0      1          2-3      (仅 0x04)      4         5       6..

三段各自的规矩（口径全部取自本机抓包与 tshark 4.4 的解码结果）：

· **BVLC**（Clause 20.1）：第 0 字节恒 0x81，第 1 字节是功能码，第 2-3 字节
  是**整帧长度（含 4 字节 BVLC 头，大端）** —— 它必须等于 UDP 载荷长度，
  畸形变体改的就是它。只有链路管理类的功能码（0x00/0x01/0x02/0x03/0x05/
  0x06/0x07/0x08）后面直接跟管理载荷，不带 NPDU。
  ⚠️ **功能码的编号按 tshark 的值表，不按现行 ASHRAE 135 的 Table 20-1**：
  `tshark -V` 对本仓抓包的 8000 余帧打印的是 `0x0a Original-Unicast-NPDU`、
  `0x0b Original-Broadcast-NPDU`、`0x00 BVLC-Result`、`0x02 Read-Broadcast-
  Distribution-Table`、`0x05 Register-Foreign-Device` —— 与现行规范差了一整
  截（规范里单播是 0x00、广播是 0x01）。设备发的就是这套字节，本仓的验收
  口径是逐字节对拍真帧，故跟随它（写成规范值会让 tshark 把单播请求解成一
  条 BVLC-Result，APDU 根本不进 dissector）。见 :data:`BVLC_FUNCTIONS`。
· **NPDU**（Clause 9.5）：`version | control | [DNET DLEN DADR] |
  [SNET SLEN SADR] | [Hop Count]`，方括号按 control 的位取舍（位序取自
  tshark 的逐位解码：0x20 目标说明符、0x08 源说明符、0x04 期望应答）。
  本仓**只发两种**：不分流的 `01 | control`（control 取 0x04 期望应答，
  只在确认请求；或 0x00 —— 与 `bacnet_test.pcap` 的大多数真帧一致），
  以及 `DNET=0xFFFF, DLEN=0` + Hop 0xFF 的全局广播形式 —— **Forwarded-NPDU
  与 Distribute-Broadcast 的真帧就是这个**（`81090012 0120 ffff00ff 1008...`）。
  ⚠️ 抓包里的**多数**帧（`emrek/BacNET` 的 7831 条唯一载荷里约 7300 条）出自
  BACnet 互联网路由器，它们带 `DLEN=1` 的目的地址或源地址说明符 —— 那些形式
  **本仓不发但 :func:`parse_frame` 全解**：路由器发的字节是这套编码的事实依据，
  只认自己发出去的形式会让「对拍」退化成自证（`810a0015010c000d013d0203000c
  0c00000016196f` = 源路由的 readProperty，tshark 解成 analog-input,22
  status-flags）。
· **APDU**（Clause 9.3）：第 0 字节高 4 位是类型、低 4 位是分段标志，其后
  的头部长度随类型而变：确认请求 4 字节（类型 + 最大 APDU + Invoke ID +
  服务码）、非确认请求 2 字节（类型 + 服务码）、简单应答 3 字节、复杂应答
  3 字节（类型 + Invoke ID + 服务码）、错误应答 3 字节头 + 两个枚举。
  ⚠️ **非确认请求没有最大 APDU 之外的头部**，故服务码落在第 7 字节而确认
  请求落在第 9 字节 —— 变异白名单必须按形态分派偏移（见 `mutation.py`）。

## tagged value（Clause 20.2 的 VLOR 编码）

服务参数不是定长字段，而是「标签 + 长度 + 值」的自描述序列。标签字节的
位分配（tshark 逐位解出）::

    bit 8-5 = 标签号   bit 4 = 类（1=上下文相关，0=应用相关）   bit 3-1 = LVT

LVT 的低 3 位既是长度也是类型：0..4 就是字节数；5/6/7 对应用标签表示
「后面 1/2/3 字节才是长度」，对上下文标签表示 **开/闭标签**（构造类型）。
本仓只用长度 ≤ 4 的形式与开/闭标签，长度 > 4 的扩展形式只在字符串里出现。

## 解析器的已知边界（按两套语料实际探过）

拿 :func:`parse_frame` 扫本仓的两套 BACnet 语料：

· `emrek/BacNET`（设备真流量）7833 条唯一载荷 → **7829 条解得出**，
  剩下 4 条：2 条根本不是 BACnet/IP，2 条是下面那类网络层消息。
· **NPDU 控制位 0x80**（NSDU 是网络层消息 I-Am-Router-To-Network、
  Network-Number-Is…，而不是 APDU）：本仓既不产也不解 —— 解它需要另外一整张
  二十多个网络层消息类型的表，而本仓的产出不含任何网络层消息。
  报错信息就是这条边界本身，不伪装成「解不出」。
  （`wireshark-tests/bacnet_coverage.pcap` 里 68 条 NPDU 帧有 64 条是这类 ——
  那个文件是 Wireshark 自己的 dissector 覆盖样本，不是设备流量。）
· DLEN/SLEN 上界取 :data:`MAX_NPDU_ADDRESS` = 7：同一份覆盖样本里有
  DLEN=8/18 与 NPDU 版本号 0x02 的**故意畸形**帧，本仓当错误拦下而不是
  顺着解 —— 把越界长度当合法只会让畸形帧混进自洽测试。
"""

from __future__ import annotations

import struct

#: BVLC 版本/类型字节，恒 0x81
BVLC_VERSION = 0x81

#: BVLC 功能码 —— **按 tshark 的值表编号**（见模块文档的 ⚠️ 说明）。
#:
#: 名字里的 Read-FDT / Delete-FDT-Entry 是 Wireshark 自己的叫法（现行规范里
#: 那几个位置是别的报文），本仓只产出解得出来、且有真帧或零告警依据的那几个。
BVLC_RESULT = 0x00
BVLC_WRITE_BDT = 0x01
BVLC_READ_BDT = 0x02
BVLC_READ_BDT_ACK = 0x03
#: 转发别的子网的广播：BVLC 头与 NPDU 之间多 6 字节「原始广播地址 + 端口」
BVLC_FORWARDED = 0x04
#: 注册外部设备：请求带 2 字节 TTL。**它没有同功能码的 Ack** —— 真帧里 BBMD
#: 的回话是一条 BVLC-Result（0x00）带结果码，见下面的 `BVLC_RESULTS`
BVLC_REGISTER_FOREIGN = 0x05
BVLC_READ_FDT = 0x06
BVLC_READ_FDT_ACK = 0x07
BVLC_DELETE_FDT_ENTRY = 0x08
#: BBMD 把广播分发到别的网络：内层是带路由的 NPDU + 非确认 APDU
BVLC_DISTRIBUTE_BROADCAST = 0x09
#: Original-Unicast-NPDU —— 本仓所有确认服务与非确认单播的外壳
BVLC_UNICAST = 0x0A
#: Original-Broadcast-NPDU —— 设备发现类非确认服务的外壳
BVLC_BROADCAST = 0x0B

#: 后面直接跟 NPDU + APDU 的 BVLC 功能码。其余是链路管理报文。
#: 这个集合不是人定的 —— 它是 tshark 的 dissect_bacnet_ip 的分岔：集合外的
#: 功能码连 APDU 都不解（探过：写成 0x00 时 Protocol 列只剩 BVLC，
#: 一条 `BACnet-APDU` 字段都没有）。
NPDU_FUNCTIONS = frozenset(
    {
        BVLC_FORWARDED,
        BVLC_DISTRIBUTE_BROADCAST,
        BVLC_UNICAST,
        BVLC_BROADCAST,
    }
)

#: 功能码 -> 显示名（tshark `-V` 里 `BVLC Function ...` 那一行的原文）
BVLC_FUNCTIONS: dict[int, str] = {
    BVLC_RESULT: "BVLC-Result",
    BVLC_WRITE_BDT: "Write-Broadcast-Distribution-Table",
    BVLC_READ_BDT: "Read-Broadcast-Distribution-Table",
    BVLC_READ_BDT_ACK: "Read-Broadcast-Distribution-Table-Ack",
    BVLC_FORWARDED: "Forwarded-NPDU",
    BVLC_REGISTER_FOREIGN: "Register-Foreign-Device",
    BVLC_READ_FDT: "Read-Foreign-Device-Table",
    BVLC_READ_FDT_ACK: "Read-Foreign-Device-Table-Ack",
    BVLC_DELETE_FDT_ENTRY: "Delete-Foreign-Device-Table-Entry",
    BVLC_DISTRIBUTE_BROADCAST: "Distribute-Broadcast-To-Network",
    BVLC_UNICAST: "Original-Unicast-NPDU",
    BVLC_BROADCAST: "Original-Broadcast-NPDU",
}

# ---- BVLC-Result 的结果码（Clause 20.1.6）----
# ⚠️ 编号与显示名都取自 tshark 的 `Result:` 值表 —— 0x0000 到 0x0060 逐档
# craft 出来对拍过（0x0070 以后是 `Unknown`）。这套「每个管理功能一个 NAK 码」
# 的划分出自 BACnet/IP 的 1995 版附录，现行 ASHRAE 135 只留了 0 与非 0；
# 本仓按解得出来的那套写，异常变体的码因此能对上名字。
# 真帧依据（`bacnet_test.pcap` 与 `BACnet-BBMD-on-same-subnet.pcap`）：
# `81000006 0000` = 注册成功的应答、`81000006 0020` / `81000006 0030` = 两条 NAK。
BVLC_RESULT_ACCEPTED = 0x0000
BVLC_RESULT_WRITE_BDT_NAK = 0x0010
BVLC_RESULT_READ_BDT_NAK = 0x0020
BVLC_RESULT_REGISTER_NAK = 0x0030

#: 结果码 -> 显示名（tshark `-V` 里 `Result: xxx (0x....)` 的原文）
BVLC_RESULTS: dict[int, str] = {
    BVLC_RESULT_ACCEPTED: "Successful completion",
    BVLC_RESULT_WRITE_BDT_NAK: "Write-Broadcast-Distribution-Table NAK",
    BVLC_RESULT_READ_BDT_NAK: "Read-Broadcast-Distribution-Table NAK",
    BVLC_RESULT_REGISTER_NAK: "Register-Foreign-Device NAK",
    0x0040: "Read-Foreign-Device-Table NAK",
    0x0050: "Delete-Foreign-Device-Table-Entry NAK",
    0x0060: "Distribute-Broadcast-To-Network NAK",
}

#: BVLC 头长度（版本 + 功能码 + 2 字节长度）
BVLC_HEADER = 4

#: Forwarded-NPDU 在 BVLC 头与 NPDU 之间多出的「原始广播地址 + 端口」
ORIGIN_LENGTH = 6

#: BBMD 转发时携带的原始源端口 —— BACNPI 缺省端口
BACNET_PORT = 47808

# ---- NPDU ----
NPDU_VERSION = 0x01
NPDU_HEADER = 2
#: control 的各位（tshark 的 `Control: 0x..` 逐位解码文本）
NPDU_NETWORK_LAYER_MESSAGE = 0x80  #: 置 1 时 NSDU 是网络层消息，不带 APDU
NPDU_DESTINATION = 0x20  #: 后面有 DNET/DLEN/DADR，且末尾多一个 Hop Count
NPDU_SOURCE = 0x08  #: 后面有 SNET/SLEN/SADR
NPDU_EXPECTING_REPLY = 0x04  #: 只在确认请求置 1

#: DADR / SADR 的字节长度上界（规范里 1..7 字节，真帧见过 1）
MAX_NPDU_ADDRESS = 7

#: 路由 NPDU 的网络号上界（2 字节全 1）—— 真帧用它表示「所有设备」
GLOBAL_NETWORK = 0xFFFF
#: 路由 NPDU 的信宿地址长度：0 表示「整个网络」，后面不跟地址字节
ROUTED_DLEN = 0x00
#: 路由 NPDU 的 Hop Count：真帧取 0xFF（不分流的本地报文也是这个值）
DEFAULT_HOP_COUNT = 0xFF

# ---- APDU 类型（高 4 位），名字按 tshark 的 `APDU Type:` 原文 ----
APDU_CONFIRMED = 0x00
APDU_UNCONFIRMED = 0x10
APDU_SIMPLE_ACK = 0x20
APDU_COMPLEX_ACK = 0x30
#: 分段应答的确认（`类型 | Invoke ID | 序列号`）—— 路由器抓包里有，本仓不发
APDU_SEGMENT_ACK = 0x40
APDU_ERROR = 0x50
APDU_REJECT = 0x60

#: APDU 类型 → 该类型的头部长度（不含服务参数）
APDU_HEADERS: dict[int, int] = {
    APDU_CONFIRMED: 4,
    APDU_UNCONFIRMED: 2,
    APDU_SIMPLE_ACK: 3,
    APDU_COMPLEX_ACK: 3,
    APDU_SEGMENT_ACK: 3,
    APDU_ERROR: 3,
    APDU_REJECT: 3,
}

#: 「最大 APDU 尺寸」码：5 = 1476 字节（能装进一个 ISO 8802-3 帧）——
#: 以太网上的 BACnet/IP 设备普遍这么声明（`bacnet_test.pcap` 的真帧即 5）。
MAX_APDU_SIZE = 0x05

#: 分段标志位（低 4 位）。本仓一律发不分段形式。
APDU_FLAG_SEGMENTED_REQUEST = 0x08
APDU_FLAG_MORE_SEGMENTS = 0x04
APDU_FLAG_SA_ACCEPTED = 0x02

# ---- tagged value 的标签字节 ----
#: 上下文相关标签的类位
TAG_CONTEXT = 0x08
#: LVT 的特殊值：开标签（上下文相关标签）
TAG_OPENING = 6
#: LVT 的特殊值：闭标签
TAG_CLOSING = 7
#: 长度超过 4 时用扩展长度：LVT 5/6/7 后跟 1/2/3 字节长度（应用标签）
TAG_EXTENDED = 5

#: 对象类型与实例在 BACnetObjectIdentifier 里的位分配：高 10 位类型、低 22 位实例
OBJECT_TYPE_SHIFT = 22
OBJECT_INSTANCE_MASK = 0x3FFFFF
#: 实例号的上界（22 位全 1，真帧里设备用它表示「本网络全部设备」）
MAX_OBJECT_INSTANCE = OBJECT_INSTANCE_MASK


def tag_byte(number: int, lvt: int, *, application: bool = False) -> int:
    """拼一个标签字节：标签号 4 位 + 类 1 位 + LVT 3 位。"""
    if not 0 <= number <= 14:
        raise ValueError(f"标签号 {number} 超出 0..14，扩展标签本仓不产出")
    if not 0 <= lvt <= 7:
        raise ValueError(f"LVT {lvt} 超出 0..7")
    return (number << 4) | (0 if application else TAG_CONTEXT) | lvt


def context_tag(number: int, length: int) -> bytes:
    """上下文相关标签 + （需要时）扩展长度字节。"""
    if length < 0:
        raise ValueError(f"标签 {number} 的长度 {length} 是负数")
    if length <= 4:
        return bytes([tag_byte(number, length)])
    return _extended(number, length)


def application_tag(number: int, length: int) -> bytes:
    """应用相关标签 + （需要时）扩展长度字节。"""
    if length < 0:
        raise ValueError(f"应用标签 {number} 的长度 {length} 是负数")
    if length <= 4:
        return bytes([tag_byte(number, length, application=True)])
    return _extended(number, length, application=True)


def _extended(number: int, length: int, *, application: bool = False) -> bytes:
    """长度 > 4 的扩展形式：LVT 5/6/7 表示后面跟 1/2/3 字节长度。"""
    for index, lvt in enumerate(range(TAG_EXTENDED, TAG_EXTENDED + 3)):
        width = index + 1
        if length < 1 << (8 * width):
            return bytes([tag_byte(number, lvt, application=application)]) + length.to_bytes(
                width, "big"
            )
    raise ValueError(f"标签 {number} 的长度 {length} 超过 3 字节的编码上限")


def object_identifier(object_type: int, instance: int) -> int:
    """BACnetObjectIdentifier 的 32 位线上值：高 10 位类型、低 22 位实例。"""
    if not 0 <= object_type <= 0x3FF:
        raise ValueError(f"对象类型 {object_type} 超出 10 位上限 1023")
    if not 0 <= instance <= MAX_OBJECT_INSTANCE:
        raise ValueError(f"实例号 {instance} 超出 22 位上限 {MAX_OBJECT_INSTANCE}")
    return (object_type << OBJECT_TYPE_SHIFT) | instance


def split_object_identifier(value: int) -> tuple[int, int]:
    """32 位线上值 → (对象类型, 实例号)。"""
    return value >> OBJECT_TYPE_SHIFT, value & OBJECT_INSTANCE_MASK


def real_bytes(value: float) -> bytes:
    """把十进制取值编成 BACnet Real 的 4 字节（IEEE 754 单精度，**最高位字节在前**）。

    内核的字段宽度表没有 float32，布局里 Real 一律声明成 4 字节 ``bytes``
    —— 由适配器走这个函数换算（与 DNP3 的浮点同一个套路，但**两端序相反**：
    DNP3 的 IEEE 754 是最低位字节在前）。

    ⚠️ 端序在这里不是风格问题。语料里 508 个应用标签 4 的样本按**大端**解释
    有 167 个落在正常工程量级（π、50.0、3530.3），按小端解释只剩 16 个 ——
    设备写的 50.0 就是 `42 48 00 00`（`bacnet-services.pcap` 第 3 帧把
    analog-output 101 写成 50.0，tshark 打 `Present Value (real): 50`）。
    写成小端时帧照样解得出来、tshark 不报任何告警，只是每个数值都变成
    2.59e-41 这一类无意义的极小数 —— 本层最难发现的一类错帧。
    """
    return struct.pack(">f", float(value))


def build_bvlc(function: int, body: bytes = b"") -> bytes:
    """BVLC 头 + 载荷。长度字段含 4 字节头，故是 ``4 + len(body)``。"""
    if not 0 <= function <= 0xFF:
        raise ValueError(f"BVLC 功能码 {function} 非法")
    header = bytes([BVLC_VERSION, function]) + struct.pack(">H", BVLC_HEADER + len(body))
    return header + body


def build_npdu(
    *,
    expecting_reply: bool = False,
    destination_network: int | None = None,
    hop_count: int = DEFAULT_HOP_COUNT,
) -> bytes:
    """NPDU：不分流的两字节形式，或带目标网络说明符的六字节形式。

    ``destination_network`` 非 None 时置 control 的 0x20 位并写出
    `DNET(2) | DLEN(1) | Hop Count(1)`；DLEN 恒 0 = 「整个网络」，
    后面不跟地址字节 —— 真帧的路由形式就是这个（见模块文档）。
    """
    if destination_network is None:
        control = NPDU_EXPECTING_REPLY if expecting_reply else 0x00
        return bytes([NPDU_VERSION, control])
    if not 0 <= destination_network <= GLOBAL_NETWORK:
        raise ValueError(f"目标网络号 {destination_network} 超出 16 位上限 {GLOBAL_NETWORK}")
    if expecting_reply:
        # 路由形式只给广播分发类报文用，它们的内层是非确认服务 ——
        # 两个位同时置 1 在本仓抓包里没出现过，不造没人发过的组合
        raise ValueError("带目标网络说明符的路由 NPDU 不配 Expecting-Reply 位")
    return (
        bytes([NPDU_VERSION, NPDU_DESTINATION])
        + struct.pack(">H", destination_network)
        + bytes([ROUTED_DLEN, hop_count & 0xFF])
    )


def _apdu_head(apdu_type: int, flags: int = 0x00) -> bytes:
    """APDU 的第一个字节：类型 4 位 + 分段标志 4 位。"""
    if apdu_type not in APDU_HEADERS:
        raise ValueError(f"未知 APDU 类型 0x{apdu_type:02X}")
    return bytes([apdu_type | (flags & 0x0F)])


def build_confirmed_request(service: int, params: bytes, invoke_id: int) -> bytes:
    """确认请求：`类型 | 最大分段+最大 APDU | Invoke ID | 服务码 | 参数`。"""
    return _apdu_head(APDU_CONFIRMED) + bytes([MAX_APDU_SIZE, invoke_id & 0xFF, service]) + params


def build_unconfirmed_request(service: int, params: bytes) -> bytes:
    """非确认请求：`类型 | 服务码 | 参数` —— 没有 Invoke ID，不配对应答。"""
    return _apdu_head(APDU_UNCONFIRMED) + bytes([service]) + params


def build_complex_ack(service: int, params: bytes, invoke_id: int) -> bytes:
    """复杂应答：`类型 | Invoke ID | 服务码 | 参数`。"""
    return _apdu_head(APDU_COMPLEX_ACK) + bytes([invoke_id & 0xFF, service]) + params


def build_simple_ack(service: int, invoke_id: int) -> bytes:
    """简单应答：只有类型、Invoke ID 与服务码三个字节（没有参数）。

    ⚠️ 第三个字节在规范里留给「未使用」，真设备写的是**被应答的那个服务码**
    （AutomatedLogic 的抓包：writeProperty 的简单应答里是 `20 02 0f`）——
    tshark 据此把它解成服务名，写 0 反而会被解成「acknowledgeAlarm」。
    本仓随大流：写被应答的服务码。
    """
    return _apdu_head(APDU_SIMPLE_ACK) + bytes([invoke_id & 0xFF, service])


def build_error(service: int, invoke_id: int, error_class: int, error_code: int) -> bytes:
    """错误应答：`类型 | Invoke ID | 服务码 | 错误类 | 错误码`。

    两个错误码都是**应用标签**的 Enumerated（1 字节）—— 真帧的形式（Alerton
    的抓包：`50 da 0c 91 02 91 20` = readProperty 的 unknown-property）。
    规范里它们外面还包一层上下文标签，那种形式本仓不发：真帧没有参照，
    对拍就成了自证。
    """
    return (
        _apdu_head(APDU_ERROR)
        + bytes([invoke_id & 0xFF, service])
        + bytes([tag_byte(9, 1, application=True), error_class & 0xFF])
        + bytes([tag_byte(9, 1, application=True), error_code & 0xFF])
    )


def build_reject(invoke_id: int, reason: int) -> bytes:
    """拒绝应答：`类型 | Invoke ID | 拒绝原因`（没有服务码字段）。"""
    return _apdu_head(APDU_REJECT) + bytes([invoke_id & 0xFF, reason])


def build_frame(
    apdu: bytes,
    *,
    bvlc_function: int = BVLC_UNICAST,
    expecting_reply: bool = True,
    origin_ip: bytes = b"\x0a\x00\x01\x0a",
    origin_port: int = BACNET_PORT,
    routed: bool = False,
) -> bytes:
    """把已拼好的 APDU 套上 NPDU 与 BVLC。

    ``bvlc_function`` 为 ``BVLC_FORWARDED`` 时在 BVLC 头与 NPDU 之间插入
    6 字节的「原始广播地址 + 端口」（BBMD 转发的形式，真帧见过）。
    ``routed`` 置真时 NPDU 用带目标网络说明符的形式（DNET=0xFFFF 全局广播），
    这是真帧的 Forwarded-NPDU 与 Distribute-Broadcast 共用的形式。
    """
    if bvlc_function not in NPDU_FUNCTIONS:
        raise ValueError(
            f"BVLC 功能码 0x{bvlc_function:02X} 不携带 NPDU，"
            f"链路管理报文请用 build_bvlc"
        )
    origin = b""
    if bvlc_function == BVLC_FORWARDED:
        if len(origin_ip) != 4:
            raise ValueError(f"原始广播地址必须是 4 字节 IPv4，收到 {len(origin_ip)} 字节")
        origin = origin_ip + struct.pack(">H", origin_port)
    npdu = build_npdu(
        expecting_reply=expecting_reply,
        destination_network=GLOBAL_NETWORK if routed else None,
    )
    return build_bvlc(bvlc_function, origin + npdu + apdu)


def parse_frame(payload: bytes) -> dict[str, object]:
    """解析一帧 BACnet/IP，返回逐层字段。

    解析失败抛 ``ValueError`` —— 畸形帧与别的协议的帧都走这条路，调用方
    （预览与自洽测试）按消息文本区分形态。
    """
    if len(payload) < BVLC_HEADER or payload[0] != BVLC_VERSION:
        raise ValueError("不是 BACnet 帧（起始字节不是 0x81 或帧比 BVLC 头还短）")
    function = payload[1]
    declared = struct.unpack(">H", payload[2:4])[0]
    if declared != len(payload):
        raise ValueError(f"BVLC 长度字段与帧内容不符：声明 {declared} 字节，实际 {len(payload)} 字节")
    if function not in BVLC_FUNCTIONS:
        raise ValueError(f"未知的 BVLC 功能码 0x{function:02X}")

    parsed: dict[str, object] = {
        "bvlc_version": BVLC_VERSION,
        "bvlc_function": function,
        "bvlc_length": declared,
        "has_npdu": function in NPDU_FUNCTIONS,
        "origin_ip": b"",
        "origin_port": 0,
        "npdu_version": None,
        "npdu_control": None,
        "expecting_reply": False,
        "destination_network": None,
        "destination_address": b"",
        "source_network": None,
        "source_address": b"",
        "hop_count": None,
        "apdu_type": None,
        "apdu_flags": None,
        "max_apdu": None,
        "invoke_id": None,
        "service": None,
        "sequence_number": None,
        "params": b"",
        "body_offset": None,
    }
    if function not in NPDU_FUNCTIONS:
        parsed["management_data"] = payload[BVLC_HEADER:]
        return parsed

    offset = BVLC_HEADER
    if function == BVLC_FORWARDED:
        if len(payload) < offset + ORIGIN_LENGTH + NPDU_HEADER:
            raise ValueError("转发帧在原始广播地址处被截断")
        parsed["origin_ip"] = payload[offset : offset + 4]
        parsed["origin_port"] = struct.unpack(">H", payload[offset + 4 : offset + 6])[0]
        offset += ORIGIN_LENGTH

    if len(payload) < offset + NPDU_HEADER:
        raise ValueError("NPDU 在版本/控制字节处被截断")
    version = payload[offset]
    if version != NPDU_VERSION:
        raise ValueError(f"NPDU 版本号是 0x{version:02X}，不是 1")
    control = payload[offset + 1]
    parsed["npdu_version"] = version
    parsed["npdu_control"] = control
    parsed["expecting_reply"] = bool(control & NPDU_EXPECTING_REPLY)
    offset += NPDU_HEADER
    if control & NPDU_NETWORK_LAYER_MESSAGE:
        # NSDU 是网络层消息（后面跟 2 字节消息类型），根本没有 APDU 可解
        raise ValueError(f"NPDU 控制位 0x{control:02X} 是网络层消息，不带 APDU，本仓不解析")
    routing = bool(control & NPDU_DESTINATION)
    if routing:
        offset, network, address = _read_specifier(payload, offset, "目标")
        parsed["destination_network"] = network
        parsed["destination_address"] = address
    if control & NPDU_SOURCE:
        offset, network, address = _read_specifier(payload, offset, "源")
        parsed["source_network"] = network
        parsed["source_address"] = address
    if routing:
        # Hop Count 是目标说明符的尾字节，位置在 SADR **之后**（真帧里
        # control 0x28 = 目标 + 源 就是这个次序）
        if len(payload) < offset + 1:
            raise ValueError("路由 NPDU 缺 Hop Count")
        parsed["hop_count"] = payload[offset]
        offset += 1

    if offset >= len(payload):
        raise ValueError("NPDU 之后没有 APDU")
    head = payload[offset]
    apdu_type = head & 0xF0
    if apdu_type not in APDU_HEADERS:
        raise ValueError(f"未知的 APDU 类型 0x{head:02X}")
    parsed["apdu_type"] = apdu_type
    parsed["apdu_flags"] = head & 0x0F
    parsed["body_offset"] = offset + APDU_HEADERS[apdu_type]

    if apdu_type == APDU_CONFIRMED:
        if len(payload) < offset + 4:
            raise ValueError("确认请求在 APDU 头之前就被截断")
        parsed["max_apdu"] = payload[offset + 1]
        parsed["invoke_id"] = payload[offset + 2]
        parsed["service"] = payload[offset + 3]
    elif apdu_type == APDU_UNCONFIRMED:
        if len(payload) < offset + 2:
            raise ValueError("非确认请求缺服务码")
        parsed["service"] = payload[offset + 1]
    elif apdu_type == APDU_REJECT:
        if len(payload) < offset + 3:
            raise ValueError("拒绝应答缺拒绝原因")
        parsed["invoke_id"] = payload[offset + 1]
        parsed["reject_reason"] = payload[offset + 2]
    elif apdu_type == APDU_SEGMENT_ACK:
        if len(payload) < offset + 3:
            raise ValueError("分段确认缺序列号")
        parsed["invoke_id"] = payload[offset + 1]
        parsed["sequence_number"] = payload[offset + 2]
    else:
        if len(payload) < offset + 3:
            raise ValueError("应答在 APDU 头之前就被截断")
        parsed["invoke_id"] = payload[offset + 1]
        parsed["service"] = payload[offset + 2]
        if apdu_type == APDU_ERROR:
            parsed["error_class"], parsed["error_code"] = _read_enumerated_pair(payload, offset + 3)

    parsed["params"] = payload[parsed["body_offset"] :]
    return parsed


def _read_enumerated_pair(data: bytes, offset: int) -> tuple[int | None, int | None]:
    """读错误应答里成对的两个 Enumerated（`91 xx 91 yy`）。

    形式对不上时返回 (None, None) —— 预览把「解不出错误码」如实显示成空，
    而不是编一个 0 假装解出来了。
    """
    expected = tag_byte(9, 1, application=True)
    if len(data) < offset + 4:
        return None, None
    if data[offset] != expected or data[offset + 2] != expected:
        return None, None
    return data[offset + 1], data[offset + 3]


def _read_specifier(payload: bytes, offset: int, label: str) -> tuple[int, int, bytes]:
    """读网络说明符：网络号 2 字节 + 地址长度 1 字节 + 地址字节。

    路由器发的帧里 DLEN/SLEN 普遍是 1（ARCNET 的 MAC 地址），返回地址字节
    而不是硬校验它为 0 —— 抓包里有这种形式，解不出来就是解析器的缺陷。
    """
    if len(payload) < offset + 3:
        raise ValueError(f"NPDU 的{label}网络说明符在 NET/LEN 处被截断")
    network = struct.unpack(">H", payload[offset : offset + 2])[0]
    length = payload[offset + 2]
    offset += 3
    if length > MAX_NPDU_ADDRESS:
        raise ValueError(f"NPDU 的{label}网络地址长度 {length} 超出 7 字节上限")
    if len(payload) < offset + length:
        raise ValueError(f"NPDU 的{label}网络地址声称 {length} 字节，帧里没有这么多")
    address = payload[offset : offset + length]
    return offset + length, network, address
