"""IEC 60870-5-104 的受控站（真监听 2404 的从站）。

⚠️ 外部没有可用的纯 Python 104 从站：``libiec104`` 的 Python 绑定要额外装系
统库，``iec104`` 一类的异步实现只覆盖读出/写入的极小子集，且都不在本仓的依
赖清单里（计划第四节据此裁定自研）。于是这一份走「自研对端复用本仓
framing」那一档：APDU 的启动字符、长度、序号都由 :mod:`.framing` 组，本模
块只补 framing 没有的两件事 —— **点表的真状态** 与 **这次请求到底受不受
理**。应答的传送原因、否定确认用哪一个未知码，都由这里算。

## 一帧请求只回一帧应答

真设备在总查询上是「ActCon(7) + 一串 COT 20/21..36 的数据帧 + ActTerm(10)」
三连，计数量总查询还要先确认再报 M_IT_*。本从站**只做一问一答**，理由是操
作系统的而不是协议的：live 端点的客户端是一条常驻连接加「读满一帧就算应
答」（见 :mod:`icsgen.live.endpoints.iec104`），超发出去的那几帧会留在接收
缓冲里，被**下一次操作**当成应答读走 —— 一次超发就把整条会话的配对错位到
结尾。合成路径（:meth:`.adapter.Iec104Adapter.build_response`）同样每操作
只给一帧，两侧同形才谈得上逐字节核对。于是总查询在这里只回那条激活确
认；数据帧那一串与激活终止明确列为不做（下面第 1 条）。

## 无状态：应答内容与请求先后无关

点表只有初值，读命令读的是**输入**那四张表，而命令与设定点写的是另外几
张 —— 两拨地址段互不重叠，所以任何一次应答都不受上一条请求影响。这不是偷
懒：真从站的过程映像确实由「输入采集」与「输出命令」两套对象组成，读命令
（C_RD_NA_1）按规范也读不到输出侧。合成路径里读命令的应答取值 = 布局缺省
值（``siq`` 0x00、``di`` 0x01、测量 17.0、计数量 1000），本从站的点表初值
**逐字照抄那一份**，于是 :data:`icsgen.spec.model.VARIANT_NORMAL` 的每一条
读请求在 live 路径上都能拿到 ``response_matches_expected = true``。

## 受理表与未知码（本从站唯一的四种拒绝）

规范给四种「不受理」各配了一个原因号（``iec60870_asdu.causetx`` 名 Uk*），
每一类都是**回显收到的那条 ASDU、只把 cause 换成对应码 | 0x40**：

===========================  ===================  ==============================
问什么                       回哪个 COT           本仓判据
===========================  ===================  ==============================
typeId 不在受理表            44 | 0x40 = 0x6C     :data:`SERVED_TYPE_IDS` 之外
cause 的原因号与类型不配      45 | 0x40 = 0x65     :data:`REQUEST_CAUSES`，P/N 位
公共地址不是自己              46 | 0x40 = 0x6E     ``address`` 之外的值
信息对象地址不在点表里        47 | 0x40 = 0x6F     各命令与读的 IOA 段之外
===========================  ===================  ==============================

⚠️ **参数取值越界没有专门的否定码**：QOI 不在 1..16/20、QCC 的 RQT 不在
0..5、RPI=0 这些「限定符读得出但值不合理」的情形，规范没有给第五个未知
码，真设备一律回 47|P/N。本仓跟着回 0x6F —— 也正是合成路径
``exception`` 变体的那一个字节（:data:`.layouts.EXCEPTION_CAUSE`）。

## 明确不做的事（与 :mod:`icsgen.protocols.dnp3.server` 同一口径）

1. **不发数据帧与激活终止**：理由见上一节，那是配对模型的约束，不是协议的
   选择。要做得先把 live 客户端改成「按帧队列读」，那属于整套 live 框架的
   改动，不在一个协议包里动。
2. **不强制 STARTDT**：没收到 STARTDT act 也照样应答 I 帧。会话按 tier 切成
   两条真连接，abnormal 那条不带 STARTDT 前导；严格实现会让那一条会话里的
   请求全部被断链，数据集里就只剩「没有应答」这一种信息，与「本从站受理但
   语义不同」区分不开。与 DNP3「不强制 select-before-operate」同为一档宽松。
3. **不做序号窗口、超时与 S 帧**：真设备会在收到半窗口时发 S 帧、超过 t3 发
   TESTFR act。本从站**从不发非请求触发的帧** —— 那是超发的另一种，同样会打
   乱配对。序号只用来算应答的 N(S)/N(R)（见 :mod:`.adapter` 的「序号」一
   节：应答的 N(S) 沿用请求的 N(S)、N(R) = 请求 N(S) + 1，在一问一答里与真
   计数器的走法一致）。
4. **不校验时间同步与设定点的合法域**：CP56Time2a 的日/月/年超范围、归一化值
   出 0..1 区间，真设备多半照收（把它们当 raw 编码存下），本从站原样回显。
   这条宽松的代价是 :data:`icsgen.spec.model.VARIANT_BOUNDARY` 的时钟同步
   在 live 与合成两侧同形 —— 顶满的六个字段被回显，与合成预期一字不差。
5. **公共地址只认一个**：``address`` 之外的 ASDU 走 0x6E，不做广播地址 0xFFFF
   与「所有受控站」的通配语义。
"""

from __future__ import annotations

import contextlib
import socket
import struct
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from . import framing
from .layouts import (
    COMMON_ADDRESS,
    COT_ACT,
    COT_ACTCON,
    COT_NEGATIVE,
    COT_REQ,
    COT_TEST,
    COT_UNKNOWN_CA,
    COT_UNKNOWN_COT,
    COT_UNKNOWN_IOA,
    COT_UNKNOWN_TYPEID,
    ORIGIN,
)

#: IEC 60870-5-104 的缺省 TCP 端口（与 :mod:`icsgen.protocols.registry` 同口径）
DEFAULT_PORT = 2404
#: 一条连接上最多同时服务的对端（与 fins / hartip 同一档）
MAX_CONNECTIONS = 8

#: ASDU 头的长度：typeId + VSQ + COT + 源发地址 + 公共地址(2) + 信息对象地址(3)
ASDU_HEADER_LEN = 9

# ---- 监视方向（从站 → 主站）的类型标识：读命令按被读数据类型回答 ----
TYPE_SINGLE_POINT = 1  # M_SP_NA_1 单点信息
TYPE_DOUBLE_POINT = 3  # M_DP_NA_1 双点信息
TYPE_SHORT_FLOAT = 13  # M_ME_NC_1 短浮点测量值
TYPE_COUNTER = 15  # M_IT_NA_1 计数量

# ---- 控制与参数方向（主站 → 从站）的类型标识：本从站受理的全部十三类 ----
TYPE_SINGLE_COMMAND = 45  # C_SC_NA_1
TYPE_DOUBLE_COMMAND = 46  # C_DC_NA_1
TYPE_REGULATING_COMMAND = 47  # C_RC_NA_1
TYPE_SETPOINT_NORMALIZED = 48  # C_SE_NA_1
TYPE_SETPOINT_SCALED = 49  # C_SE_NB_1
TYPE_SETPOINT_FLOAT = 50  # C_SE_NC_1
TYPE_BITSTRING_COMMAND = 51  # C_BO_NA_1
TYPE_INTERROGATION = 100  # C_IC_NA_1
TYPE_COUNTER_INTERROGATION = 101  # C_CI_NA_1
TYPE_READ = 102  # C_RD_NA_1
TYPE_CLOCK_SYNC = 103  # C_CS_NA_1
TYPE_RESET_PROCESS = 105  # C_RP_NA_1
TYPE_PARAMETER_FLOAT = 112  # P_ME_NC_1

#: 受理表。**只有 catalog 声明了操作的那十三类**；其余 typeId 送进来一律
#: 0x6C（未知类型标识）回显。监视方向那几类（1/3/13/15…）在主站方向没有
#: 意义，真设备也不受理，本从站同样拒绝 —— 拒得干净才能让工具看见「这条
#: 链路不该出现这个类型」。
SERVED_TYPE_IDS = frozenset(
    {
        TYPE_SINGLE_COMMAND,
        TYPE_DOUBLE_COMMAND,
        TYPE_REGULATING_COMMAND,
        TYPE_SETPOINT_NORMALIZED,
        TYPE_SETPOINT_SCALED,
        TYPE_SETPOINT_FLOAT,
        TYPE_BITSTRING_COMMAND,
        TYPE_INTERROGATION,
        TYPE_COUNTER_INTERROGATION,
        TYPE_READ,
        TYPE_CLOCK_SYNC,
        TYPE_RESET_PROCESS,
        TYPE_PARAMETER_FLOAT,
    }
)

#: 每种类型的请求该带哪个传送原因。命令与各类查询是 Act(6)，读命令是 Req(5)。
#: 带 P/N 位或测试位之外的原因号都判「未知传送原因」（0x65）。
REQUEST_CAUSES: dict[int, frozenset[int]] = {
    TYPE_SINGLE_COMMAND: frozenset({COT_ACT}),
    TYPE_DOUBLE_COMMAND: frozenset({COT_ACT}),
    TYPE_REGULATING_COMMAND: frozenset({COT_ACT}),
    TYPE_SETPOINT_NORMALIZED: frozenset({COT_ACT}),
    TYPE_SETPOINT_SCALED: frozenset({COT_ACT}),
    TYPE_SETPOINT_FLOAT: frozenset({COT_ACT}),
    TYPE_BITSTRING_COMMAND: frozenset({COT_ACT}),
    TYPE_PARAMETER_FLOAT: frozenset({COT_ACT}),
    TYPE_INTERROGATION: frozenset({COT_ACT}),
    TYPE_COUNTER_INTERROGATION: frozenset({COT_ACT}),
    TYPE_CLOCK_SYNC: frozenset({COT_ACT}),
    TYPE_RESET_PROCESS: frozenset({COT_ACT}),
    TYPE_READ: frozenset({COT_REQ}),
}

#: 每种类型在 typeId 之后的**精确**体长（单对象、SQ=0 的形状）。
#: ⚠️ 不等就当「这一条我处理不了」拒掉（47|P/N）：本机 tshark 对每一类都用
#: 定宽解，多一个字节报 ``Invalid Apdulen``、少一个字节报 ``ERR Short Asdu``
#: （实测：45 带 2 字节、48 只带 2 字节、15 带 6 字节全被判畸形），所以长度
#: 不配的帧本来就不是一个合法的真帧。真设备对这种帧多是直接断链，本仓宁可
#: 回一条否定确认 —— 断链在数据集里只剩「没有应答」这一种信息。
#: 教科书把 C_BO_NA_1(51) 写成 BITSTRING(4) + QBS(1) = 5 字节，本仓跟工具：
#: 体长 4，写成 5 会被 tshark 判 ``Invalid Apdulen (14 != 13)``（实测）。
REQUEST_BODY_LEN: dict[int, int] = {
    TYPE_SINGLE_COMMAND: 1,
    TYPE_DOUBLE_COMMAND: 1,
    TYPE_REGULATING_COMMAND: 1,
    TYPE_SETPOINT_NORMALIZED: 3,  # FNU(2) + QNS(1)
    TYPE_SETPOINT_SCALED: 3,  # NAS(2) + QNS(1)
    TYPE_SETPOINT_FLOAT: 5,  # IEEE 754(4) + QOS(1)
    TYPE_BITSTRING_COMMAND: 4,  # BITSTRING(4)，本机 tshark 不认 QBS
    TYPE_PARAMETER_FLOAT: 5,  # IEEE 754(4) + QDS(1)
    TYPE_INTERROGATION: 1,  # QOI
    TYPE_COUNTER_INTERROGATION: 1,  # QCC
    TYPE_READ: 0,
    TYPE_CLOCK_SYNC: 7,  # CP56Time2a
    TYPE_RESET_PROCESS: 1,  # RPI
}

#: 选择/执行位（S/E）在限定符字节里的位置。实测本机 tshark 把它解在 **bit7**
#: （``1... .... = S/E: Select``），故 0x80 = 选择、0x00 = 直接执行。
SELECT_BIT = 0x80

#: 分组总查询 1..4 各自覆盖哪张输入表（组名进 :func:`describe_dictionary`）。
#: 这些组只用来给 QOI 定语义与交代地址分段：本从站不发数据帧（模块开头
#: 第 1 条），所以分组归属不影响任何一帧字节。
GROUP_TABLE_NAMES = {1: "binary_input", 2: "double_input", 3: "measurement", 4: "counter"}

#: 分组总查询里**没有点**的组（5..16）。1..4 见 :data:`GROUP_TABLE_NAMES`。
#: 它们仍然受理（真设备的组表由工程配置定，空组不是一种错误），只是本从站
#: 这四个组之外一个点都没有。
EMPTY_GROUPS = frozenset(range(5, 17))

#: QOI 的合法取值：1..16 是分组、20 是全站总查询（``QOI: Station interrogation
#: (global)``）。0 与 17..19、21..255 都没有定义。
VALID_QOI = frozenset(GROUP_TABLE_NAMES) | EMPTY_GROUPS | {20}

#: QCC 的 RQT（低 6 位）合法取值：0 = 所有累计量，1..5 = 分组 1..5；
#: 6..31 保留、32..63 是专用定义，本从站都不受理。
VALID_RQT = frozenset(range(0, 6))

# ---- 信息对象地址分段（互不重叠，见模块 docstring「无状态」一节）----
IOA_BINARY_INPUT = range(10010, 10020)  # 单点输入 10 点
IOA_DOUBLE_INPUT = range(10100, 10110)  # 双点输入 10 点
IOA_MEASUREMENT = range(13000, 13010)  # 短浮点测量 10 点
IOA_COUNTER = range(15000, 15010)  # 计数量 10 点
IOA_SINGLE_COMMAND = range(4500, 4600)  # 单命令
IOA_DOUBLE_COMMAND = range(4600, 4700)  # 双命令
IOA_REGULATING_COMMAND = range(4700, 4800)  # 阶梯命令
IOA_SETPOINT_NORMALIZED = range(5000, 5020)  # 归一化设定点
IOA_SETPOINT_FLOAT = range(5020, 5100)  # 浮点设定点
IOA_SETPOINT_SCALED = range(5100, 5200)  # 标度化设定点
IOA_BITSTRING_COMMAND = range(5200, 5300)  # 比特串命令
IOA_PARAMETER_FLOAT = range(13500, 13600)  # 参数（浮点）


def _ioa_range(table: Mapping[int, Any]) -> tuple[int, int] | None:
    """一张点表的地址区间（空表给 ``None``），进 describe 用。"""
    if not table:
        return None
    return (min(table), max(table))


@dataclass
class StationData:
    """受控站的过程映像。

    输入侧四张表被读命令与总查询语义覆盖，命令侧七张表只记录写进去的限定
    符 —— 两边不重叠，因此本从站无状态（模块开头「无状态」一节）。
    """

    binary_input: dict[int, int] = field(default_factory=dict)  # IOA → SIQ
    double_input: dict[int, int] = field(default_factory=dict)  # IOA → DI
    measurement: dict[int, float] = field(default_factory=dict)  # IOA → 短浮点
    counter: dict[int, int] = field(default_factory=dict)  # IOA → 累计值
    single_command: dict[int, int] = field(default_factory=dict)  # IOA → SCO
    double_command: dict[int, int] = field(default_factory=dict)  # IOA → DCO
    regulating_command: dict[int, int] = field(default_factory=dict)  # IOA → RCS
    setpoint_normalized: dict[int, int] = field(default_factory=dict)  # IOA → FNU
    setpoint_scaled: dict[int, int] = field(default_factory=dict)  # IOA → NAS
    setpoint_float: dict[int, float] = field(default_factory=dict)  # IOA → IEEE
    bitstring_command: dict[int, int] = field(default_factory=dict)  # IOA → BITSTRING
    parameter_float: dict[int, float] = field(default_factory=dict)  # IOA → 参数值
    #: 待执行的选中记录：IOA → 限定符字节（原样存，含 S/E 位）
    selections: dict[int, int] = field(default_factory=dict)
    #: 最后一次时钟同步收到的七个字节（CP56Time2a），没收到过是空
    time_sync: bytes = b""

    @classmethod
    def with_defaults(cls) -> "StationData":
        """出厂点表：初值**逐字照抄布局缺省值**，好让读命令的应答与合成同形。

        ``siq`` 0x00（状态分、无效位为 0）、``di`` 0x01（合/ON，0 与 1 是确
        定态，2/3 是不确定）、测量 17.0 + QDS 0x00、计数量 1000 + SEI 0x00
        —— 都来自 :mod:`.layouts` 里那四个读布局的 response 缺省。
        """
        return cls(
            binary_input={ioa: 0x00 for ioa in IOA_BINARY_INPUT},
            double_input={ioa: 0x01 for ioa in IOA_DOUBLE_INPUT},
            measurement={ioa: 17.0 for ioa in IOA_MEASUREMENT},
            counter={ioa: 1000 for ioa in IOA_COUNTER},
            single_command={ioa: 0x01 for ioa in IOA_SINGLE_COMMAND},
            double_command={ioa: 0x06 for ioa in IOA_DOUBLE_COMMAND},
            regulating_command={ioa: 0x06 for ioa in IOA_REGULATING_COMMAND},
            setpoint_normalized={ioa: 16384 for ioa in IOA_SETPOINT_NORMALIZED},
            setpoint_scaled={ioa: 200 for ioa in IOA_SETPOINT_SCALED},
            setpoint_float={ioa: 123.0 for ioa in IOA_SETPOINT_FLOAT},
            bitstring_command={ioa: 0xDEADBEEF for ioa in IOA_BITSTRING_COMMAND},
            parameter_float={ioa: 42.5 for ioa in IOA_PARAMETER_FLOAT},
        )

    def reset(self) -> None:
        """进程复位（C_RP_NA_1）：写入值与选中记录都回到出厂。"""
        fresh = StationData.with_defaults()
        for name in self.__dataclass_fields__:
            setattr(self, name, getattr(fresh, name))

    def tables(self) -> dict[str, Mapping[int, Any]]:
        """十二张过程映像表（选中记录不算，它是待执行而不是已执行）。"""
        return {
            "binary_input": self.binary_input,
            "double_input": self.double_input,
            "measurement": self.measurement,
            "counter": self.counter,
            "single_command": self.single_command,
            "double_command": self.double_command,
            "regulating_command": self.regulating_command,
            "setpoint_normalized": self.setpoint_normalized,
            "setpoint_scaled": self.setpoint_scaled,
            "setpoint_float": self.setpoint_float,
            "bitstring_command": self.bitstring_command,
            "parameter_float": self.parameter_float,
        }


@dataclass(frozen=True)
class Asdu:
    """拆开的 ASDU 头 + 体，回显与判据都按这一份走。"""

    type_id: int
    vsq: int
    cause: int
    origin: int
    common_address: int
    ioa: int
    body: bytes

    @property
    def reason(self) -> int:
        """传送原因的原因号（去掉 P/N 与测试位）。"""
        return self.cause & ~COT_NEGATIVE & ~COT_TEST

    @property
    def negative(self) -> bool:
        """请求自己就带着 P/N 位 —— 那是应答的方向位，主站不该这么发。"""
        return bool(self.cause & COT_NEGATIVE)

    @property
    def test(self) -> bool:
        return bool(self.cause & COT_TEST)

    @property
    def object_count(self) -> int:
        """VSQ 的 SQ 位与对象个数。"""
        return self.vsq & 0x7F

    @property
    def sequential(self) -> bool:
        """VSQ 的 SQ 位：1 = 后面只在第一个对象给地址。"""
        return bool(self.vsq & 0x80)


def encode_asdu(
    type_id: int,
    vsq: int,
    cause: int,
    origin: int,
    common_address: int,
    ioa: int,
    body: bytes = b"",
) -> bytes:
    """按规范的字节序拼一条 ASDU（typeId 之后紧跟 VSQ、COT、源发地址）。"""
    return (
        bytes([type_id & 0xFF, vsq & 0xFF, cause & 0xFF, origin & 0xFF])
        + (int(common_address) & 0xFFFF).to_bytes(2, "little")
        + (int(ioa) & 0xFFFFFF).to_bytes(3, "little")
        + bytes(body)
    )


def parse_asdu(asdu: bytes) -> Asdu:
    """拆 ASDU 头；不足 :data:`ASDU_HEADER_LEN` 时抛 :class:`ValueError`。

    调用方（:meth:`Iec104SlaveServer.handle_frame`）把它降级成「这一帧答不
    了」：装不下头就没有 IOA 可判，猜一个地址去否定确认等于承认收到了。
    """
    raw = bytes(asdu)
    if len(raw) < ASDU_HEADER_LEN:
        raise ValueError(f"ASDU 只有 {len(raw)} 字节，装不下 {ASDU_HEADER_LEN} 字节的头")
    return Asdu(
        type_id=raw[0],
        vsq=raw[1],
        cause=raw[2],
        origin=raw[3],
        common_address=int.from_bytes(raw[4:6], "little"),
        ioa=int.from_bytes(raw[6:9], "little"),
        body=raw[9:],
    )


@dataclass(frozen=True)
class Decision:
    """一次受理的结果：回哪条 ASDU。

    ``type_id`` 留 0（规范里的保留值）表示这一帧**不该回话**，:meth:`respond`
    据此返回 ``None``。正向应答与否定确认都从这里出一个形状：前者给
    :meth:`answer`（新拼的 ASDU，VSQ 恒 1、COT 由被答内容定），后者给
    :meth:`mirror`（回显收到的那条，只换 COT）。
    """

    type_id: int = 0
    cause: int = COT_ACTCON
    vsq: int = 0x01
    origin: int = ORIGIN
    common_address: int = COMMON_ADDRESS
    ioa: int = 0
    body: bytes = b""
    #: 请求自己带测试位时原样带回去（规范 7.4.1.6）
    test: bool = False

    @property
    def silent(self) -> bool:
        return self.type_id == 0

    @property
    def effective_cause(self) -> int:
        return self.cause | COT_TEST if self.test else self.cause

    def asdu(self) -> bytes:
        return encode_asdu(
            self.type_id, self.vsq, self.effective_cause, self.origin, self.common_address, self.ioa, self.body
        )

    @classmethod
    def mirror(cls, request: Asdu, cause: int) -> "Decision":
        """回显收到的 ASDU、只换传送原因：规范 mirroring 的那一种否定确认。"""
        return cls(
            type_id=request.type_id,
            cause=cause,
            vsq=request.vsq,
            origin=request.origin,
            common_address=request.common_address,
            ioa=request.ioa,
            body=request.body,
            test=request.test,
        )


#: 这一帧不该回话（畸形残段、S 帧、con 方向的 U 帧都归它）
SILENT = Decision()


class Iec104SlaveServer:
    """IEC 60870-5-104 受控站：真 TCP 监听，一问一答。

    与 :class:`icsgen.protocols.dnp3.server.Dnp3OutstationServer` 同一个用法：
    :meth:`handle_frame` 是无监听的纯函数入口（单测与非本仓 codec 的调用方
    都用它），:meth:`start` 才起线程与套接字。
    """

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = DEFAULT_PORT,
        *,
        address: int = COMMON_ADDRESS,
        data: StationData | None = None,
        max_connections: int = MAX_CONNECTIONS,
    ) -> None:
        self.host = host
        self.address = int(address) & 0xFFFF
        self.data = data if data is not None else StationData.with_defaults()
        self.max_connections = int(max_connections)
        self._requested_port = int(port)
        self._port = 0
        self._lock = threading.Lock()
        self._running = threading.Event()
        self._listen: list[socket.socket] = []
        self._threads: list[threading.Thread] = []

    @property
    def port(self) -> int:
        """实际监听端口（传 0 时由内核分配，供测试取用）。"""
        return self._port or self._requested_port

    # ------------------------------------------------------------ 判定

    def decide(self, parsed: Mapping[str, object]) -> Decision:
        """一帧 I 帧的受理结果。

        四道关卡按规范枚举未知码的次序排：类型 → 原因 → 公共地址 → 信息对
        象地址。顺序是有意义的：一条「类型未知 + 地址未知」的请求只回一个未
        知码，真设备先撞上哪个就报哪个，而类型是最先解出来的那个字段。
        """
        try:
            request = parse_asdu(bytes(parsed["asdu"]))  # type: ignore[arg-type]
        except ValueError:
            return SILENT
        if request.type_id not in SERVED_TYPE_IDS:
            return Decision.mirror(request, COT_UNKNOWN_TYPEID | COT_NEGATIVE)
        if request.negative or request.reason not in REQUEST_CAUSES[request.type_id]:
            return Decision.mirror(request, COT_UNKNOWN_COT | COT_NEGATIVE)
        if request.common_address != self.address:
            return Decision.mirror(request, COT_UNKNOWN_CA | COT_NEGATIVE)
        if len(request.body) != REQUEST_BODY_LEN[request.type_id]:
            return Decision.mirror(request, COT_UNKNOWN_IOA | COT_NEGATIVE)
        if request.object_count != 1 or request.sequential:
            # 本从站只有单对象、SQ=0 的操作：多对象请求的体长度与「每点宽」
            # 对不上，与其猜点数不如整条拒掉（与 DNP3「一次带多个对象组」同
            # 一处理由）
            return Decision.mirror(request, COT_UNKNOWN_IOA | COT_NEGATIVE)
        return self._dispatch(request)

    def _dispatch(self, request: Asdu) -> Decision:
        """按类型落到那十三张受理分支上。"""
        handler = self._HANDLERS.get(request.type_id)
        if handler is None:  # 受理表与分支表对不上是编程错误，不是线上异常
            raise AssertionError(f"类型 {request.type_id} 在受理表里却没有应答分支")
        return handler(self, request)

    # ---- 十三类受理 ----

    def _on_interrogation(self, request: Asdu) -> Decision:
        """总查询（C_IC_NA_1）：QOI 只验取值，数据帧不发（模块开头第 1 条）。"""
        qoi = request.body[0]
        if qoi not in VALID_QOI:
            return Decision.mirror(request, COT_UNKNOWN_IOA | COT_NEGATIVE)
        return Decision.mirror(request, COT_ACTCON)

    def _on_counter_interrogation(self, request: Asdu) -> Decision:
        """计数量总查询（C_CI_NA_1）：RQT 只看低 6 位，FRZ 位四种都有定义。"""
        if (request.body[0] & 0x3F) not in VALID_RQT:
            return Decision.mirror(request, COT_UNKNOWN_IOA | COT_NEGATIVE)
        return Decision.mirror(request, COT_ACTCON)

    def _on_read(self, request: Asdu) -> Decision:
        """读一点（C_RD_NA_1）：答哪一类数据由 IOA 落在哪张表决定。"""
        for type_id, table, encode_value in self._read_sources():
            if request.ioa in table:
                return Decision(
                    type_id=type_id,
                    cause=COT_REQ,
                    vsq=0x01,
                    origin=request.origin,
                    common_address=request.common_address,
                    ioa=request.ioa,
                    body=encode_value(table[request.ioa]),
                    test=request.test,
                )
        # 地址不在任何一张输入表里：读命令的否定确认没有专属码，按 47|P/N 回
        return Decision.mirror(request, COT_UNKNOWN_IOA | COT_NEGATIVE)

    def _on_clock_sync(self, request: Asdu) -> Decision:
        """时钟同步：七个字节原样存下并回显，合法域一律不校验（第 4 条）。"""
        self.data.time_sync = request.body[:7]
        return Decision.mirror(request, COT_ACTCON)

    def _on_reset_process(self, request: Asdu) -> Decision:
        """进程复位（C_RP_NA_1）：RPI 0 保留，其余照单全收。"""
        if request.body[0] == 0:
            return Decision.mirror(request, COT_UNKNOWN_IOA | COT_NEGATIVE)
        self.data.reset()
        return Decision.mirror(request, COT_ACTCON)

    def _on_command(self, request: Asdu, table: str, *, qualifier: bool) -> Decision:
        """命令与设定点的公共形状：验地址段 → 记账 → 回显确认。

        ``qualifier`` 为真时按 S/E 位分流（0x80 = 选中、等下一条去掉选择位的
        同地址命令），为假时直接写入 —— 归一化/标度化/浮点设定点的 QNS 与
        QOS 都有选择位（实测 tshark 把它解在 bit7），走 ``qualifier=True``；
        比特串命令（本仓无 QBS）与参数写入（P_ME_NC_1 的 QDS 没有选择语义）
        走 ``qualifier=False``。
        """
        points: Mapping[int, Any] = getattr(self.data, table)
        if request.ioa not in points:
            return Decision.mirror(request, COT_UNKNOWN_IOA | COT_NEGATIVE)
        raw = request.body
        if qualifier and (raw[-1] & SELECT_BIT):
            self.data.selections[request.ioa] = raw[-1]
        else:
            setattr(self.data, table, {**points, request.ioa: _store_value(request.type_id, raw)})
        return Decision.mirror(request, COT_ACTCON)

    def _on_single_command(self, request: Asdu) -> Decision:
        return self._on_command(request, "single_command", qualifier=True)

    def _on_double_command(self, request: Asdu) -> Decision:
        return self._on_command(request, "double_command", qualifier=True)

    def _on_regulating_command(self, request: Asdu) -> Decision:
        return self._on_command(request, "regulating_command", qualifier=True)

    def _on_setpoint_normalized(self, request: Asdu) -> Decision:
        return self._on_command(request, "setpoint_normalized", qualifier=True)

    def _on_setpoint_scaled(self, request: Asdu) -> Decision:
        return self._on_command(request, "setpoint_scaled", qualifier=True)

    def _on_setpoint_float(self, request: Asdu) -> Decision:
        return self._on_command(request, "setpoint_float", qualifier=True)

    def _on_bitstring_command(self, request: Asdu) -> Decision:
        # 本仓的 typeId 51 只有 4 字节的 BITSTRING、没有 QBS（实测见
        # :data:`REQUEST_BODY_LEN`），所以没有可判的选择位，一律直接执行。
        return self._on_command(request, "bitstring_command", qualifier=False)

    def _on_parameter_float(self, request: Asdu) -> Decision:
        return self._on_command(request, "parameter_float", qualifier=False)

    #: 类型 → 应答分支
    _HANDLERS: dict[int, Callable[["Iec104SlaveServer", Asdu], Decision]] = {
        TYPE_INTERROGATION: _on_interrogation,
        TYPE_COUNTER_INTERROGATION: _on_counter_interrogation,
        TYPE_READ: _on_read,
        TYPE_CLOCK_SYNC: _on_clock_sync,
        TYPE_RESET_PROCESS: _on_reset_process,
        TYPE_SINGLE_COMMAND: _on_single_command,
        TYPE_DOUBLE_COMMAND: _on_double_command,
        TYPE_REGULATING_COMMAND: _on_regulating_command,
        TYPE_SETPOINT_NORMALIZED: _on_setpoint_normalized,
        TYPE_SETPOINT_SCALED: _on_setpoint_scaled,
        TYPE_SETPOINT_FLOAT: _on_setpoint_float,
        TYPE_BITSTRING_COMMAND: _on_bitstring_command,
        TYPE_PARAMETER_FLOAT: _on_parameter_float,
    }

    #: 读命令的查找表：命中哪张表就用哪一类 typeId 回答。
    #: 顺序即优先级，四段的地址互不重叠，所以顺序其实不影响结果。
    def _read_sources(
        self,
    ) -> tuple[tuple[int, Mapping[int, Any], Callable[[Any], bytes]], ...]:
        return (
            (TYPE_SINGLE_POINT, self.data.binary_input, lambda v: bytes([int(v) & 0xFF])),
            (TYPE_DOUBLE_POINT, self.data.double_input, lambda v: bytes([int(v) & 0xFF])),
            (TYPE_SHORT_FLOAT, self.data.measurement, lambda v: struct.pack("<fB", float(v), 0x00)),
            (TYPE_COUNTER, self.data.counter, lambda v: int(v).to_bytes(4, "little") + b"\x00"),
        )

    # ------------------------------------------------------------ 成帧

    def respond(self, parsed: Mapping[str, object], decision: Decision) -> bytes | None:
        """裁决 → 一帧应答。序号沿用请求那一条（模块开头第 3 条）。"""
        if decision.silent:
            return None
        ns = int(parsed["ns"] or 0) & framing.SEQ_MASK  # type: ignore[arg-type]
        return framing.i_frame(ns, (ns + 1) & framing.SEQ_MASK, decision.asdu())

    def _on_u_frame(self, function: int) -> bytes | None:
        """U 帧：三个 act 各回自己的 con，其余不回话。

        未定义的功能位组合（0x0F / 0x17 / 0x47）**绝不回 con**：回了就等于承
        认那是合法请求，那 ``illegal_fc`` 变体与 normal 就没区别了（与
        :meth:`.adapter.Iec104Adapter.build_response` 同一裁定）。
        """
        return _U_RESPONSES.get(function)

    def handle_frame(self, frame: bytes) -> bytes | None:
        """一帧请求 → 一帧应答；``None`` = 这一帧本从站不该答。"""
        parsed = framing.parse_frame(frame)
        kind = parsed["type"]
        if kind == framing.TYPE_U:
            reply = self._on_u_frame(int(parsed["function"] or 0))  # type: ignore[arg-type]
            return reply
        if kind == framing.TYPE_S:
            return None  # S 帧自己就是确认，不被确认
        return self.respond(parsed, self.decide(parsed))

    # -------------------------------------------------------- 真监听循环

    def start(self) -> "Iec104SlaveServer":
        """起真 TCP 监听；绑定失败时把已经起来的都收干净再抛。"""
        self._running.set()
        try:
            self._start_tcp()
        except OSError:
            self.stop()
            raise
        return self

    def _start_tcp(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self._requested_port))
        sock.listen(self.max_connections)
        # accept 也要能醒：stop() 清 _running 后得有人从监听上退下来
        sock.settimeout(0.5)
        self._port = sock.getsockname()[1]
        self._listen.append(sock)
        self._spawn(self._accept_loop, sock)

    def _spawn(self, target: Callable[..., None], *args: Any) -> None:
        thread = threading.Thread(target=target, args=args, daemon=True)
        self._threads.append(thread)
        thread.start()

    def _accept_loop(self, sock: socket.socket) -> None:
        while self._running.is_set():
            try:
                conn, _addr = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            conn.settimeout(0.5)
            self._spawn(self._serve_conn, conn)

    def _serve_conn(self, conn: socket.socket) -> None:
        """一条连接上的帧循环：粘包与半包都吃得下。

        连接套接字必须由本线程关掉 —— :meth:`stop` 只关得住监听套接字，已
        accept 的那些留在线程手里，不关就会在回收时报 ResourceWarning
        （``filterwarnings = error`` 下直接变成测试错误）。
        """
        buffer = bytearray()
        with contextlib.closing(conn):
            while self._running.is_set():
                try:
                    chunk = conn.recv(4096)
                except TimeoutError:
                    continue
                except OSError:
                    return
                if not chunk:
                    return
                buffer += chunk
                try:
                    frames = framing.take_frames(buffer)
                except ValueError:
                    # 启动字符对不上号（畸形帧被按声明长度切短后剩下的残段）：
                    # 本从站不猜下一帧从哪儿开始，把这段丢掉重找帧头
                    buffer.clear()
                    continue
                for frame in frames:
                    try:
                        reply = self.handle_frame(frame)
                    except ValueError:
                        continue
                    if reply is None:
                        continue
                    try:
                        with self._lock:
                            conn.sendall(reply)
                    except OSError:
                        return

    def stop(self) -> None:
        self._running.clear()
        for sock in self._listen:
            try:
                sock.close()
            except OSError:
                pass
        self._listen.clear()
        for thread in self._threads:
            thread.join(timeout=1.5)
        self._threads.clear()


#: U 帧 act → con；表里没有的组合（con 方向、未定义位）都不回话
_U_RESPONSES = {
    framing.U_STARTDT_ACT: framing.u_frame(framing.U_STARTDT_CON),
    framing.U_STOPDT_ACT: framing.u_frame(framing.U_STOPDT_CON),
    framing.U_TESTFR_ACT: framing.u_frame(framing.U_TESTFR_CON),
}


def _store_value(type_id: int, body: bytes) -> Any:
    """把请求体存成点表里的那种取值。

    浮点两类（50 与 112）存 ``float``、其余存整数，与 :class:`StationData`
    的表型一致；限定符字节只用来判选择，不进取值。
    """
    if type_id in (TYPE_SETPOINT_FLOAT, TYPE_PARAMETER_FLOAT):
        return struct.unpack("<f", body[:4])[0]
    if type_id == TYPE_SETPOINT_NORMALIZED:
        return int.from_bytes(body[:2], "little")
    if type_id == TYPE_SETPOINT_SCALED:
        return int.from_bytes(body[:2], "little", signed=True)
    if type_id == TYPE_BITSTRING_COMMAND:
        return int.from_bytes(body[:4], "little")
    return int(body[-1] & 0xFF)


def build_asdu(
    type_id: int,
    cause: int,
    ioa: int = 0,
    body: bytes = b"",
    *,
    vsq: int = 0x01,
    origin: int = ORIGIN,
    common_address: int = COMMON_ADDRESS,
) -> bytes:
    """主站侧拼一条 ASDU（给测试与非本仓 codec 的调用方用）。"""
    return encode_asdu(type_id, vsq, cause, origin, common_address, ioa, body)


def build_request(
    type_id: int,
    cause: int,
    ioa: int = 0,
    body: bytes = b"",
    *,
    ns: int = 0,
    nr: int = 0,
    vsq: int = 0x01,
    origin: int = ORIGIN,
    common_address: int = COMMON_ADDRESS,
) -> bytes:
    """主站侧的一帧 I 帧请求；帧形与 :func:`.framing.build_frame` 同一条路。"""
    asdu = build_asdu(
        type_id,
        cause,
        ioa,
        body,
        vsq=vsq,
        origin=origin,
        common_address=common_address,
    )
    return framing.i_frame(ns, nr, asdu)


def describe_dictionary(data: StationData) -> dict[str, Any]:
    """点表的当前状态（给就绪行与排障用，不参与任何判定）。"""
    tables = data.tables()
    return {
        "tables": {name: dict(sorted(table.items())) for name, table in sorted(tables.items())},
        "ranges": {
            name: span for name, span in sorted((n, _ioa_range(t)) for n, t in tables.items()) if span
        },
        "selections": dict(sorted(data.selections.items())),
        "time_sync": data.time_sync.hex(),
        "served_type_ids": sorted(SERVED_TYPE_IDS),
        "groups": dict(sorted(GROUP_TABLE_NAMES.items())),
    }
