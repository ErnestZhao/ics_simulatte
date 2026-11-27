"""自研 EtherCAT 从站（slave）：真 AF_PACKET 二层循环 + ESC 寄存器模型 + 就地改写 WKC。

外部没有可用的纯 Python EtherCAT 从站（SOEM / SoES 是 C 库，pysoem 要有真实网卡与
真实从站才跑得起来），计划第四节据此裁定自研。与另四台自研设备（dnp3 / fins /
hartip / c37118）不一样的是：本仓的 EtherCAT 是**单向数据报**
（:meth:`icsgen.protocols.ethercat.adapter.EthercatAdapter.build_response` 恒 ``None``），
所以这台设备不产「应答帧」，它做的是**在正路过的那一帧上就地改字节** —— 这正是真
ESC 的行为：主站发出的帧穿过从站的 ESC，被寻址到的那一个把数据段换成自己寄存器 /
过程映像的内容、把 WKC 加上自己那一份，帧继续往前跑；单从站的 veth 线路上帧从同一个
口折回主站，于是抓包里看到「出去一份 WKC=1、回来一份 WKC=2」。

**只覆写线上该被覆写的那几个字段，绝不重序列化**：:func:`service` 按偏移改数据段与
WKC（自增寻址的命令还多改 ADP 那两位），帧头与 Cmd/Idx/Length/IRQ 一个字节都不动 ——
重新拼装会牵动 Length 字里的 reserved 位与 more 位，那就不再是线上那份字节了（与
:mod:`icsgen.live.pairing` 「只用 scapy 读、绝不回写」同一条纪律）。:mod:`framing` 的
``parse_frame`` 不返回偏移，所以本模块自带一个 :func:`_walk`：帧头判据照抄它，字段仍
交给 :func:`framing.parse_datagram` 解。

## 为什么 WKC 必须真加（tshark 实测，见 `.scratch/probe_ecat_decode2.py`）

**WKC=0 的数据报，ecat dissector 完全不深解** —— 同一个 ``FPRD ado=0x0130 len=2``，
``Wc 0`` 那一条既不出 ``ecat.data`` 也不出 ``ecat.reg.alstatus``，``Wc 1`` 与 ``Wc 2``
两条都出。所以「从站没干活」不是一句说明，而是线上看得见的形态：例外变体顶出来的
WKC=0 帧，tshark 连数据段都不解。这一条同时决定了验收抓手（异常产物断言「解不出
寄存器」，正常产物断言 ``ecat.reg.alstatus`` 有值）。

## 地址命中判定（决定本机动不动工作量计数）

* **FPRD / FPWR / FPRW / FRMW** —— 配置的站地址寻址：``adp`` 必须等于本机的
  :attr:`SlaveState.station_address`（出厂 ``0x03E9`` = 999 号之后那个数，与演示场景
  里 ``adp: 1001`` 同源），否则这一帧是叫别人的，本机只转发；
* **APRD / APWR / APRW / ARMW** —— 自增物理寻址：帧每过一个从站 ``ADP`` 就减一，
  **减到 0xFFFF 的那一个执行**，所以 ``ADP=0x0000`` 指的正是链路上第一个从站（本机）。
  ``ADP`` 非零是叫更下游的从站：本机照规矩把它减一写回帧里再转发，但不动工作量计数、
  也不读写寄存器 —— 单从站的线路上减完也到不了 0xFFFF（演示场景给 APRD 写的
  ``adp: 1001`` 就是这一档），于是线上看到的是「ADP 变了、WKC 没变」；
* **BRD / BWR / BRW** —— 广播：线路上每个从站都应答，**没有可顶成不应答的参数**；
* **LRD / LWR / LRW** —— 逻辑寻址：整个 32 位范围必须落在某一条 FMMU 映射里，且 AL
  状态得到 SAFEOP / OP（过程数据在那两个状态才流通）。逻辑地址没被映射 → 本机不该
  干活，WKC 不动 —— 这就是逻辑命令的异常杠杆；
* **NOP** —— 空操作：既不读写也不动工作量计数；
* **命令码 > 0x0E** —— 本从站不实现（tshark 念 ``<UNKNOWN: n>``），不参与。

## WKC 递增口径

读 +1、写 +1、读写 +2；**比较型**（ARMW / FRMW）只在「本机读回的值与数据段里的值
相符」时 +1 并写入，不符则一分不加、一字不写。异常杠杆顶不出来时（广播命令）设备就
是照常加 —— 以设备实际做了什么为准，不假造异常。

## 寄存器模型

存储器是一整张 64 KiB 的 ESC 地址空间（``ado`` 只有 16 位，越界即无法服务），出厂
预置值**按 tshark ``ecat.reg.*`` 那张表摆放**（`tshark -G fields` 里 ecat 域的字段名与
偏移），否则主站读 AL Status 也只能解出 ``ecat.data``。设备自己驱动的几位在每次读前
刷新、写后被还原：AL Status（0x0130）与 AL Status Code（0x0134）由设备说了算，主站写
进去的值留不住（但 WKC 照加，这是真 ESC 的行为，不是本模型的宽容）；AL Ctrl（0x0120）
反过来是主站的方向盘 —— 写它真会改 AL 状态；站地址寄存器（0x0010）写它真换本机地址。
"""

from __future__ import annotations

import struct
import threading
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Mapping

from . import framing

if TYPE_CHECKING:  # pragma: no cover - 只为类型标注，不在运行时拉起 live
    from ...live.l2 import L2Channel

#: EtherCAT 的 EtherType（二层套接字筛的就是它）
ETHERCAT_ETHERTYPE = 0x88A4
#: 本机出厂站地址（FPRD / FPWR / FPRW / FRMW 按它寻址）
DEFAULT_STATION_ADDRESS = 0x03E9
#: ESC 的地址空间：``ado`` 是 16 位，越过 0x10000 的访问真 ESC 服务不了
ESC_ADDR_SPACE = 0x10000
#: 过程映像大小：两条 FMMU 各映 64 KiB
PI_ADDR_SPACE = 0x20000
#: 自增物理寻址里指向「链路上第一个从站」的那个 ADP 值
AUTO_INCREMENT_FIRST = 0x0000
#: 一个本线路上不存在的站地址（端点拿它顶异常，见 :mod:`icsgen.live.endpoints.ethercat`）
UNASSIGNED_STATION_ADDRESS = 0x0F0F
#: 逻辑命令的异常杠杆：这条逻辑区间没有任何 FMMU 映射
UNMAPPED_LOGICAL_ADDRESS = 0x00000000
#: 设备记的最近几条判决条数（给 describe 与 manifest 用）
LAST_EFFECTS = 8

# ---- AL 状态（0x0120 / 0x0130 的低 4 位，ETG.3000 那张状态表）----
AL_INIT = 0x01
AL_PREOP = 0x02
AL_BOOT = 0x03
AL_SAFEOP = 0x04
AL_OP = 0x08
#: AL Status 的错误位（bit4）：状态迁移被拒时置位，主站写 AL Ctrl 的 ERR-ACK 才清
AL_ERROR_BIT = 0x10
#: AL Ctrl 里的 ERR-ACK 位：与 AL Status 的错误位同号不同义（一个是问，一个是答）
AL_ERR_ACK = 0x10

#: AL Status Code：0x0011 状态迁移非法、0x0012 AL 控制字里的命令不认识，其余本模型不产
AL_NO_ERROR = 0x0000
AL_INVALID_STATE_CHANGE = 0x0011
AL_UNKNOWN_AL_CONTROL = 0x0012

#: 状态号 → 名字（tshark 只念数值，这个名字是给 metadata 与日志用的）
AL_STATE_NAMES = {
    AL_INIT: "INIT",
    AL_PREOP: "PREOP",
    AL_BOOT: "BOOT",
    AL_SAFEOP: "SAFEOP",
    AL_OP: "OP",
}
#: 允许的迁移（真从站的迁移表；不在表里的请求一律置错误位 + 0x0011）
AL_TRANSITIONS: dict[int, frozenset[int]] = {
    AL_INIT: frozenset({AL_PREOP, AL_BOOT}),
    AL_PREOP: frozenset({AL_INIT, AL_SAFEOP}),
    AL_BOOT: frozenset({AL_INIT}),
    AL_SAFEOP: frozenset({AL_PREOP, AL_OP}),
    AL_OP: frozenset({AL_SAFEOP, AL_INIT}),
}
#: 过程数据在这两个状态才流通（逻辑命令只在它们上面干活）
AL_PROCESS_DATA_STATES = frozenset({AL_SAFEOP, AL_OP})

# ---- 寄存器偏移（逐字对齐 tshark ``ecat.reg.*`` 的字段表）----
REG_TYPE = 0x0000  # ecat.reg.type
REG_REVISION = 0x0001  # ecat.reg.revision
REG_BUILD = 0x0002  # ecat.reg.build
REG_FMMUCNT = 0x0004  # ecat.reg.fmmucnt
REG_SMCNT = 0x0005  # ecat.reg.smcnt
REG_DPRAM = 0x0006  # ecat.reg.dpram
REG_PORTS = 0x0007  # ecat.reg.ports
REG_FEATURES = 0x0008  # ecat.reg.features（16 位）
REG_PHYSADDR = 0x0010  # ecat.reg.physaddr（16 位）
REG_DLCTRL1 = 0x0100  # ecat.reg.dlctrl1..4（0x0100-0x0103）
REG_DLSTATUS1 = 0x0110  # ecat.reg.dlstatus1 / 2（0x0110 / 0x0111）
REG_ALCTRL = 0x0120  # ecat.reg.alctrl（16 位）
REG_ALSTATUS = 0x0130  # ecat.reg.alstatus（16 位）
REG_ALSTATUSCODE = 0x0134  # ecat.reg.alstatuscode（16 位）
REG_PDICTRL1 = 0x0140  # ecat.reg.pdictrl1 / 2（0x0140 / 0x0141）
REG_CRC0 = 0x0300  # ecat.reg.crc0..3（0x0300-0x0306）
REG_PROCESSUNITERR = 0x030C  # ecat.reg.processuniterr
REG_LINKLOST0 = 0x0310  # ecat.reg.linklost0..3（0x0310-0x0313）
REG_FMMU = 0x0600  # FMMU 0（每条 16 字节）
REG_SM = 0x0800  # SyncManager 0（每条 8 字节）
REG_DC_RECV0 = 0x0900  # ecat.reg.dc.recv0 / recv1（0x0900 / 0x0904，各 32 位）
REG_DC_SYSTIME = 0x0910  # ecat.reg.dc.systime（0x0910，64 位）

#: ESC 的能力位（0x0008，16 位小端）：本模型自述支持 DC、四个端口的扩展链路检测与
#: CRC 扩展检测。位序照 tshark 的 ``ecat.reg.features.*``（bit2 DC / bit5、bit6 链路
#: 检测 / bit7 CRC），数值是**本台设备的配置**，不是某一型号的真实出厂值。
ESC_FEATURES = 0x00F4

#: 出厂寄存器表（偏移 → 字节）。只有落在这张表上的地址才会被 tshark 念成
#: ``ecat.reg.*``，其余地址读出来是 ``ecat.data``（实测）。
_FACTORY_REGISTERS: tuple[tuple[int, bytes], ...] = (
    (REG_TYPE, b"\x04"),
    (REG_REVISION, b"\x02"),
    (REG_BUILD, b"\x12\x00"),
    (REG_FMMUCNT, b"\x02"),  # 本模型实装两条 FMMU
    (REG_SMCNT, b"\x03"),  # 三个 SyncManager：FMMU 之外另有 0x0800 那张表
    (REG_DPRAM, b"\x08"),
    (REG_PORTS, b"\x04"),
    (REG_FEATURES, struct.pack("<H", ESC_FEATURES)),
    (REG_PHYSADDR, struct.pack("<H", DEFAULT_STATION_ADDRESS)),
    (REG_DLCTRL1, b"\x0C\x00\x00\x00"),
    (REG_PDICTRL1, b"\x00\x04"),  # PDI 类型 0（Vendor specific）+ 设备仿真位
)

# ---- 每条命令做什么（WKC 与数据段的方向都从这张表来）----
ACT_NONE = "none"
ACT_READ = "read"
ACT_WRITE = "write"
ACT_READ_WRITE = "read_write"
ACT_COMPARE_WRITE = "compare_write"

_ACTIONS: dict[int, str] = {
    framing.CMD_NOP: ACT_NONE,
    framing.CMD_APRD: ACT_READ,
    framing.CMD_APWR: ACT_WRITE,
    framing.CMD_APRW: ACT_READ_WRITE,
    framing.CMD_FPRD: ACT_READ,
    framing.CMD_FPWR: ACT_WRITE,
    framing.CMD_FPRW: ACT_READ_WRITE,
    framing.CMD_BRD: ACT_READ,
    framing.CMD_BWR: ACT_WRITE,
    framing.CMD_BRW: ACT_READ_WRITE,
    framing.CMD_LRD: ACT_READ,
    framing.CMD_LWR: ACT_WRITE,
    framing.CMD_LRW: ACT_READ_WRITE,
    framing.CMD_ARMW: ACT_COMPARE_WRITE,
    framing.CMD_FRMW: ACT_COMPARE_WRITE,
}

#: 读写同区间、工作量计数加二的命令
_TWO_STEP = frozenset({framing.CMD_APRW, framing.CMD_FPRW, framing.CMD_BRW, framing.CMD_LRW})
_AUTO_INCREMENT = frozenset(
    {framing.CMD_APRD, framing.CMD_APWR, framing.CMD_APRW, framing.CMD_ARMW}
)
_CONFIGURED = frozenset(
    {framing.CMD_FPRD, framing.CMD_FPWR, framing.CMD_FPRW, framing.CMD_FRMW}
)
_BROADCAST = frozenset({framing.CMD_BRD, framing.CMD_BWR, framing.CMD_BRW})

#: 存储器的两个区域：判决里的 ``target`` 取这两个名字
TARGET_PHYSICAL = "physical"
TARGET_IMAGE = "image"


def state_name(al_state: int) -> str:
    """状态号 → 名字；未知号原样念成十六进制。"""
    return AL_STATE_NAMES.get(int(al_state) & 0x0F, f"0x{al_state:02X}")


def process_image_pattern(size: int = PI_ADDR_SPACE) -> bytes:
    """过程映像的出厂内容：一条斜变图案。

    WHY 不给全零：全零时「从站真读了自己的存储器」与「从站什么都没动、数据段还是
    主站发来的那份」在线上完全一样 —— 演示场景里 ``LRW`` 的数据段是 ``deadbeef``，
    读回若也是 ``deadbeef`` 就分不清是谁写的。斜变图案让每一个回读字节都可核对。
    """
    return bytes((index * 7 + 3) & 0xFF for index in range(int(size)))


@dataclass(frozen=True)
class Fmmu:
    """一条 FMMU 映射：逻辑区间 ``[logical_start, +logical_length)`` → 过程映像偏移。

    ⚠️ 本模型不实现真 ESC 的方向位（那条位让 FMMU 只放行读或只放行写）—— 两条映射
    都可读可写。逻辑命令的异常杠杆另有其项（区间不在任何映射里），不需要靠方向位凑。
    """

    logical_start: int
    logical_length: int
    image_start: int

    def covers(self, start: int, length: int) -> bool:
        """``[start, start+length)`` 是否整段落在本条映射里（越界即不由本条服务）。"""
        begin, end = int(self.logical_start), int(self.logical_length)
        return begin <= int(start) and int(start) + int(length) <= begin + end

    def map(self, start: int) -> int:
        """逻辑地址 → 过程映像偏移。"""
        return int(self.image_start) + (int(start) - int(self.logical_start))

    def __str__(self) -> str:
        return (
            f"0x{self.logical_start:08X}..0x{self.logical_start + self.logical_length - 1:08X}"
            f"→映像+0x{self.image_start:04X}"
        )


#: 出厂 FMMU 表：逻辑 0x00010000 与 0x00020000 两段各 64 KiB，映进过程映像的两个半区
DEFAULT_FMMUS: tuple[Fmmu, ...] = (
    Fmmu(0x00010000, 0x10000, 0x0000),
    Fmmu(0x00020000, 0x10000, 0x10000),
)


# ---------------------------------------------------------------------- 状态


@dataclass
class SlaveState:
    """这台从站的存储器与 AL 状态。

    ``memory`` 是整张 ESC 地址空间（寄存器 + 双口 RAM 混在一起，与真 ESC 一样按偏移
    寻址）；``image`` 是过程映像，只有逻辑命令才摸得到它。
    """

    memory: bytearray
    image: bytearray
    #: 本机当前站地址（主站写 0x0010 会真的改掉它）
    station_address: int = DEFAULT_STATION_ADDRESS
    #: AL 状态号（不含错误位）
    al_state: int = AL_OP
    al_error: bool = False
    al_status_code: int = AL_NO_ERROR
    #: ESC 的四个端口：0 号接主站，链路Up；其余悬空
    link_up: tuple[bool, ...] = (True, False, False, False)
    #: 过程单元错误计数（0x030C）与端口 CRC 计数：本模型的链路是干净的
    process_unit_errors: int = 0
    fmmus: tuple[Fmmu, ...] = DEFAULT_FMMUS

    # ---- 记账 ----
    #: 转发的帧数（本机动不动手都算转发：帧本来就要回主站）
    forwarded: int = 0
    #: 动过手的帧数与数据报数（一个帧可能一条都不动）
    served: int = 0
    ignored: int = 0
    #: 记账：动过 ADP 的数据报数（自增寻址过站必减一，与执行不执行无关）
    adp_stepped: int = 0
    #: 不是 EtherCAT 命令帧、于是碰都没碰的帧
    rejected: int = 0
    #: 帧头合法但数据报链解不下去的帧（Length 谎报那一类，只属构造层）
    unparseable: int = 0
    #: 最近几条判决（describe 用）
    last: list[dict[str, Any]] = field(default_factory=list)
    #: 最近几次解帧失败的缘故
    notes: list[str] = field(default_factory=list)

    @classmethod
    def factory(cls, **overrides: Any) -> "SlaveState":
        """按出厂表造一台从站；``overrides`` 只覆盖属性，不改出厂寄存器内容。"""
        memory = bytearray(ESC_ADDR_SPACE)
        for offset, value in _FACTORY_REGISTERS:
            memory[offset : offset + len(value)] = value
        kwargs: dict[str, Any] = {
            "memory": memory,
            "image": bytearray(process_image_pattern()),
        }
        kwargs.update(overrides)
        state = cls(**kwargs)
        state.sync_device_registers()
        return state

    # ---- 设备自己驱动的那几位 ----

    @property
    def al_status_word(self) -> int:
        """AL Status 的 16 位值：状态号 + 错误位。"""
        return (int(self.al_state) & 0x0F) | (AL_ERROR_BIT if self.al_error else 0)

    def process_data_active(self) -> bool:
        """过程数据是否流通（逻辑命令只在 SAFEOP / OP 上干活）。"""
        return int(self.al_state) in AL_PROCESS_DATA_STATES

    def sync_device_registers(self) -> None:
        """把设备自己驱动的几个寄存器刷进存储器（每次读之前、每次写之后都刷）。

        AL Status / AL Status Code 是**设备写的**：主站往 0x0130 写什么都留不住（真
        ESC 上那两位由应用侧驱动，ECAT 写不进去）；站地址、DL Status 的链路位、
        过程单元错误同理，都以设备状态为准。
        """
        self.memory[REG_PHYSADDR : REG_PHYSADDR + 2] = struct.pack("<H", self.station_address & 0xFFFF)
        self.memory[REG_ALSTATUS : REG_ALSTATUS + 2] = struct.pack("<H", self.al_status_word)
        self.memory[REG_ALSTATUSCODE : REG_ALSTATUSCODE + 2] = struct.pack(
            "<H", self.al_status_code & 0xFFFF
        )
        # DL Status 低字节是端口链路位（bit4..7 = port0..3 physical link），高字节的
        # bit2 是「ESC 处于 operation 状态」—— AL 到 OP 才置
        dlstatus = sum(0x10 << index for index, up in enumerate(self.link_up) if up)
        if int(self.al_state) == AL_OP and not self.al_error:
            dlstatus |= 0x04
        self.memory[REG_DLSTATUS1] = dlstatus & 0xFF
        self.memory[REG_DLSTATUS1 + 1] = (dlstatus >> 8) & 0xFF
        self.memory[REG_PROCESSUNITERR] = min(0xFF, int(self.process_unit_errors)) & 0xFF

    def read(self, target: str, offset: int, length: int) -> bytes:
        """按判决的区域读回设备此刻的内容。"""
        if length <= 0:
            return b""
        if target == TARGET_IMAGE:
            return bytes(self.image[offset : offset + length])
        self.sync_device_registers()
        return bytes(self.memory[offset : offset + length])

    def write(self, target: str, offset: int, value: bytes) -> None:
        """按判决的区域写入，然后处理设备侧语义（AL Ctrl / 站地址 / 设备所有位）。"""
        if not value:
            return
        if target == TARGET_IMAGE:
            self.image[offset : offset + len(value)] = value
            return
        self.memory[offset : offset + len(value)] = value
        self._after_ecat_write(offset, len(value))
        self.sync_device_registers()

    def _after_ecat_write(self, offset: int, length: int) -> None:
        """主站这次写入摸到了哪几个有特殊语义的寄存器。"""
        end = offset + length
        if offset <= REG_PHYSADDR and end > REG_PHYSADDR:
            # 站地址寄存器被写了：本机从此按新地址被寻址
            self.station_address = struct.unpack_from("<H", self.memory, REG_PHYSADDR)[0]
        if offset <= REG_ALCTRL and end > REG_ALCTRL:
            word = struct.unpack_from("<H", self.memory, REG_ALCTRL)[0]
            self.request_al_state(word)

    def request_al_state(self, control_word: int) -> None:
        """主站写 AL Ctrl：状态迁移的真判断在这里。

        ERR-ACK 位先清错误（主站承认了上一次故障，才允许重新迁移），然后按
        :data:`AL_TRANSITIONS` 判这次请求合法不合法；非法迁移置错误位并记
        0x0011，请求一个不认识的状态号记 0x0012。请求与当前一致时什么都不做 ——
        真从站不会因为主站重复问「保持 OP」就报错。
        """
        word = int(control_word) & 0xFFFF
        if word & AL_ERR_ACK:
            self.al_error = False
            self.al_status_code = AL_NO_ERROR
        requested = word & 0x0F
        if requested not in AL_TRANSITIONS:
            self.al_error = True
            self.al_status_code = AL_UNKNOWN_AL_CONTROL
            return
        if requested == int(self.al_state):
            return
        if requested in AL_TRANSITIONS[int(self.al_state)]:
            self.al_state = requested
            if not self.al_error:
                self.al_status_code = AL_NO_ERROR
            return
        self.al_error = True
        self.al_status_code = AL_INVALID_STATE_CHANGE

    def map_logical(self, start: int, length: int) -> tuple[str, int] | None:
        """逻辑区间 → ``(TARGET_IMAGE, 映像偏移)``；没有任何一条 FMMU 整段覆盖则 None。"""
        for fmmu in self.fmmus:
            if fmmu.covers(start, length):
                return TARGET_IMAGE, fmmu.map(start)
        return None

    def remember(self, effects: list["Effect"]) -> None:
        """记下这次帧上的判决（只为 describe 看得见，不参与判定）。"""
        self.last.extend(effect.as_dict() for effect in effects)
        del self.last[:-LAST_EFFECTS]

    def note(self, reason: str) -> None:
        self.notes.append(reason)
        del self.notes[:-4]


# ---------------------------------------------------------------------- 判决


@dataclass(frozen=True)
class Effect:
    """一个数据报落在本机上的结果（纯判决，不改状态）。

    ``serves`` 为假时 ``wkc_delta`` 必为 0、数据段与存储器都不动 —— 这正是异常变体
    在线上的形态（帧原样折回，WKC 仍是主站写进去的那个）。
    """

    cmd: int
    name: str
    index: int
    adp: int
    ado: int
    logical_address: int
    length: int
    action: str
    wkc_in: int
    serves: bool
    wkc_delta: int
    reason: str
    #: 设备要覆写进数据段的字节（None = 数据段不动）
    data_out: bytes | None = None
    #: 设备要写入自己存储器的区域 / 偏移 / 内容
    write_target: str = ""
    write_offset: int = 0
    write_value: bytes = b""
    #: 自增寻址命令要写回帧里的 ADP（过一站减一）；非 AP* 命令为 None
    adp_out: int | None = None

    @property
    def wkc_out(self) -> int:
        return (int(self.wkc_in) + int(self.wkc_delta)) & 0xFFFF

    def as_dict(self) -> dict[str, Any]:
        """给 metadata / manifest 用的可读形式。"""
        info: dict[str, Any] = {
            "cmd": self.cmd,
            "command": self.name,
            "index": self.index,
            "action": self.action,
            "serves": self.serves,
            "wkc": f"0x{self.wkc_in:04X}→0x{self.wkc_out:04X}",
            "wkc_delta": self.wkc_delta,
            "reason": self.reason,
        }
        if framing.is_logical(self.cmd):
            info["logical_address"] = f"0x{self.logical_address:08X}"
        else:
            info["adp"] = f"0x{self.adp:04X}"
            info["ado"] = f"0x{self.ado:04X}"
        if self.adp_out is not None:
            info["adp_next"] = f"0x{self.adp_out:04X}"
        if self.length:
            info["length"] = self.length
        if self.data_out is not None:
            info["read_back"] = self.data_out.hex()
        if self.write_value:
            info["written"] = self.write_value.hex()
        return info


def decide(fields: Mapping[str, Any], state: SlaveState) -> Effect:
    """这一个数据报本机要不要动手、怎么动手。**只读状态，不改状态**。

    读回的内容是按当前存储器算的，写入则由 :meth:`SlaveState.write` 之后做 —— 读写
    同区间时「读回旧值、写入新值」这个先后不能颠倒（真 ESC 就是把旧值放进数据段、
    再把主站带来的新值收进寄存器）。
    """
    cmd = int(fields["cmd"])
    action = _ACTIONS.get(cmd)
    adp, ado = int(fields["adp"]), int(fields["ado"])
    lad = int(fields["logical_address"])
    length = int(fields["length"])
    data = bytes(fields["data"])
    #: 自增寻址的 ADP 写回值，在下面算出（非 AP* 命令一直为 None）
    adp_out: int | None = None

    def outcome(
        *,
        serves: bool,
        reason: str,
        wkc_delta: int = 0,
        data_out: bytes | None = None,
        write: tuple[str, int, bytes] | None = None,
    ) -> Effect:
        target, offset, value = write or ("", 0, b"")
        return Effect(
            cmd=cmd,
            name=framing.command_name(cmd),
            index=int(fields["index"]),
            adp=adp,
            ado=ado,
            logical_address=lad,
            length=length,
            action=action or "",
            wkc_in=int(fields["wkc"]),
            serves=serves,
            wkc_delta=wkc_delta if serves else 0,
            reason=reason,
            data_out=data_out,
            write_target=target,
            write_offset=offset,
            write_value=value,
            adp_out=adp_out,
        )

    if action is None:
        return outcome(serves=False, reason=f"命令码 0x{cmd:02X} 本机不实现（tshark 念 {framing.command_name(cmd)}）")
    if action == ACT_NONE:
        return outcome(serves=False, reason="NOP 既不读写，也不动工作量计数")

    logical = framing.is_logical(cmd)
    if not logical and cmd in _AUTO_INCREMENT:
        # 自增寻址过一站减一是 ESC 硬件的本分，与本机执不执行无关
        adp_out = (adp - 1) & 0xFFFF
    if logical:
        mapped = state.map_logical(lad, length)
        if mapped is None:
            covered = ", ".join(str(item) for item in state.fmmus)
            return outcome(
                serves=False,
                reason=f"逻辑地址 0x{lad:08X} 起的 {length} 字节不在任何 FMMU 映射里（本机的映射：{covered}）",
            )
        if not state.process_data_active():
            return outcome(
                serves=False,
                reason=f"AL 状态是 {state_name(state.al_state)}，过程数据还没流通",
            )
        target, offset = mapped
    else:
        if cmd in _AUTO_INCREMENT and adp != AUTO_INCREMENT_FIRST:
            return outcome(
                serves=False,
                reason=(
                    f"自增寻址 ADP=0x{adp:04X} 指的是链路上第 {adp + 1} 个从站，"
                    "本机是第一个（ADP=0x0000 才由本机执行）"
                ),
            )
        if cmd in _CONFIGURED and adp != state.station_address:
            return outcome(
                serves=False,
                reason=f"这一帧寻址的是站地址 0x{adp:04X}，本机是 0x{state.station_address:04X}",
            )
        if ado + length > ESC_ADDR_SPACE:
            return outcome(
                serves=False,
                reason=f"ado 0x{ado:04X} 起 {length} 字节越过 ESC 的 64 KiB 地址空间",
            )
        target, offset = TARGET_PHYSICAL, ado

    if action == ACT_READ:
        return outcome(
            serves=True,
            wkc_delta=1,
            data_out=state.read(target, offset, length),
            reason=f"读出 {target}+0x{offset:04X} 的 {length} 字节放进数据段，WKC +1",
        )
    if action == ACT_WRITE:
        return outcome(
            serves=True,
            wkc_delta=1,
            write=(target, offset, data),
            reason=f"把数据段的 {length} 字节写进 {target}+0x{offset:04X}，WKC +1",
        )
    if action == ACT_READ_WRITE:
        return outcome(
            serves=True,
            wkc_delta=2 if cmd in _TWO_STEP else 1,
            data_out=state.read(target, offset, length),
            write=(target, offset, data),
            reason=f"读回旧值、收下新值（{target}+0x{offset:04X}），WKC +{2 if cmd in _TWO_STEP else 1}",
        )
    # 比较型读多写（ARMW / FRMW）：本机值与数据段相符才算这一份工作量
    current = state.read(target, offset, length)
    if current == data:
        return outcome(
            serves=True,
            wkc_delta=1,
            write=(target, offset, data),
            reason="读回与数据段相符 → 认这份工作量，WKC +1 并写入",
        )
    return outcome(
        serves=False,
        reason=(
            f"比较型命令：本机 {target}+0x{offset:04X} 是 {current.hex() or '空'}，"
            f"数据段是 {data.hex() or '空'}，不相符 → 不加 WKC、也不写入"
        ),
    )


# ---------------------------------------------------------------------- 改写


class _ChainError(ValueError):
    """帧头是合法的 EtherCAT 命令帧，但数据报链解不下去。

    与「根本不是 EtherCAT 帧」分两类：前者本机看不懂也得按交换机的本分把帧折回主站
    （:func:`service` 原样转发并计数），后者不转发。合成侧的 Length 谎报只会落到前者。
    """


def _walk(payload: bytes) -> list[tuple[int, dict[str, Any]]]:
    """交出 ``[(数据段偏移, 字段)]`` —— 偏移是 :mod:`framing` 唯一没给的那件事。

    帧头判据照 :func:`icsgen.protocols.ethercat.framing.parse_frame`（type 必须为 1、
    帧头声明的数据报区长度不能超线上字节、more 位为 0 之后的剩余字节不算数据报），
    字段本身仍交给 :func:`framing.parse_datagram` 解，两处不会把「more 位是什么」各说
    一遍。帧头不对抛 ValueError，帧头对但链子断了抛 :class:`_ChainError`。
    """
    if len(payload) < framing.FRAME_HEADER_LEN:
        raise ValueError(f"帧头不足 {framing.FRAME_HEADER_LEN} 字节")
    (word,) = struct.unpack_from("<H", payload, 0)
    section_len = word & framing.LENGTH_MASK
    if (word >> 12) & 0xF != framing.FRAME_TYPE:
        raise ValueError(f"帧头 type 不是 EtherCAT 命令帧（实为 {(word >> 12) & 0xF}）")
    end = framing.FRAME_HEADER_LEN + section_len
    if end > len(payload):
        raise ValueError(f"帧头声明数据报区 {section_len} 字节，线上只有 {len(payload) - 2} 字节")
    spans: list[tuple[int, dict[str, Any]]] = []
    pos = framing.FRAME_HEADER_LEN
    while pos < end:
        if spans and not spans[-1][1]["more"]:
            break  # 上一个数据报自称是最后一个，剩下的字节不属于数据报链
        if pos + framing.DATAGRAM_HEADER_LEN > end:
            raise _ChainError("数据报固定头越界")
        (_, _, _, header_word, _) = struct.unpack_from("<BB4sHH", payload, pos)
        declared = header_word & framing.LENGTH_MASK
        span = framing.DATAGRAM_HEADER_LEN + declared + framing.WKC_LEN
        if pos + span > end:
            raise _ChainError(f"数据报 Length 谎报：声明数据段 {declared} 字节，剩余不足")
        fields = framing.parse_datagram(payload[pos : pos + span])
        spans.append((pos + framing.DATAGRAM_HEADER_LEN, fields))
        pos += span
    return spans


def service(state: SlaveState, raw: bytes) -> tuple[bytes | None, list[Effect]]:
    """一帧进去，改写版出来（就地覆写数据段与 WKC），本机不动手时也照样转发。

    返回 ``None`` 只有一种情况：**这不是 EtherCAT 命令帧**（帧头过短、type 不为 1、
    帧头长度超出线上字节）—— 真 ESC 不会替人转发它认不出的上层协议帧。帧头合法但
    数据报链解不下去（Length 谎报那一类，只有构造层会产）时按「本机没看懂、原帧往
    回送」处理，计数进 :attr:`SlaveState.unparseable`。
    """
    frame = bytearray(raw)
    try:
        spans = _walk(bytes(frame))
    except _ChainError as exc:
        state.unparseable += 1
        state.note(f"帧头合法但数据报链解不下去：{exc}")
        state.forwarded += 1
        return bytes(frame), []
    except ValueError as exc:
        state.rejected += 1
        state.note(f"不是可转发的 EtherCAT 命令帧：{exc}")
        return None, []

    effects: list[Effect] = []
    for data_off, fields in spans:
        effect = decide(fields, state)
        effects.append(effect)
        if effect.adp_out is not None:
            # 数据报固定头里的 Address 前两位就是 ADP（Cmd(1) Idx(1) ADP(2) ADO(2)）
            struct.pack_into(
                "<H", frame, data_off - framing.DATAGRAM_HEADER_LEN + 2, effect.adp_out & 0xFFFF
            )
            state.adp_stepped += 1
        if not effect.serves:
            state.ignored += 1
            continue
        if effect.write_target:
            state.write(effect.write_target, effect.write_offset, effect.write_value)
        if effect.data_out is not None:
            frame[data_off : data_off + len(effect.data_out)] = effect.data_out
        struct.pack_into("<H", frame, data_off + effect.length, effect.wkc_out)
        state.served += 1
    state.forwarded += 1
    state.remember(effects)
    return bytes(frame), effects


# ---------------------------------------------------------------- 设备与服务端


class EthercatDevice:
    """从站本体：一份状态 + 一把锁。

    二层循环与 :meth:`EthercatDeviceServer.describe` 摸的是同一张存储器，判决本身没有
    锁，所有临界区都收在这里 —— 与 :class:`icsgen.protocols.c37118.server.PmuDevice`
    同一个理由。
    """

    def __init__(self, state: SlaveState | None = None) -> None:
        self.state = state if state is not None else SlaveState.factory()
        self.lock = threading.RLock()

    def handle_frame(self, raw: bytes) -> tuple[bytes | None, list[Effect]]:
        """线上的一帧 → 本机改写完的那一帧（None = 不转发）。"""
        with self.lock:
            return service(self.state, bytes(raw))

    def view(self) -> dict[str, Any]:
        """设备此刻的可读快照（不参与任何判定）。"""
        with self.lock:
            state = self.state
            return {
                "station_address": f"0x{state.station_address:04X}",
                "al_state": state_name(state.al_state),
                "al_status": f"0x{state.al_status_word:04X}",
                "al_status_code": f"0x{state.al_status_code:04X}",
                "process_data": state.process_data_active(),
                "fmmu": [str(item) for item in state.fmmus],
                "link_up": list(state.link_up),
                "frames_forwarded": state.forwarded,
                "datagrams_served": state.served,
                "datagrams_ignored": state.ignored,
                "datagrams_adp_stepped": state.adp_stepped,
                "frames_rejected": state.rejected,
                "frames_unparseable": state.unparseable,
                "last_effects": [dict(item) for item in state.last],
                "notes": list(state.notes),
            }


def _live_l2() -> tuple[type["L2Channel"], type[Exception]]:
    """惰性拿 :class:`icsgen.live.l2.L2Channel` 与它的报错类型。

    WHY 惰性：拉一下 :mod:`icsgen.live` 会把 scapy 与抓包依赖一并 import 进字节测试的
    导入链（与 :func:`icsgen.protocols.pnio.server._live_l2` 同一条理由）。
    """
    from ...live.errors import LiveUnavailableError
    from ...live.l2 import L2Channel

    return L2Channel, LiveUnavailableError


class EthercatDeviceServer:
    """自研 EtherCAT 从站的常驻形态：真 AF_PACKET 循环 + 就地改写 + 折回主站。

    用法与 :class:`icsgen.protocols.pnio.server.PnioIoDeviceServer` 的 ``l2`` 档一致：
    :meth:`start_l2` 在指定接口上开原始套接字，收「发给本机 MAC」的帧，交给
    :class:`EthercatDevice` 判决改写，再按来包的源 MAC 发回去。EtherCAT 没有连接概
    念，也就没有 accept / 关闭 —— 一条二层通道就是那条线路本身。
    """

    def __init__(self, *, device: EthercatDevice | None = None, state: SlaveState | None = None) -> None:
        self.device = device if device is not None else EthercatDevice(state)
        self.state = self.device.state
        self._l2: "L2Channel | None" = None
        self._thread: threading.Thread | None = None
        self._running = threading.Event()
        self.iface = ""
        self.local_mac = ""
        self.ether_type = ETHERCAT_ETHERTYPE

    def start_l2(
        self,
        *,
        iface: str,
        local_mac: str | None = None,
        peer_mac: str = "",
        ether_type: int = ETHERCAT_ETHERTYPE,
        vlan_id: int | None = None,
    ) -> "EthercatDeviceServer":
        """在二层接口上起从站循环（需 CAP_NET_RAW）。

        ``local_mac`` 缺省取那个接口自己的硬件地址；live 拓扑里显式传场景声明的
        ``mac_dst``（AF_PACKET 发出时内核不改我们写好的源 MAC，所以应答的源地址要用
        场景那一份，才与抓到的方向判定对得上）。
        """
        channel_cls = _live_l2()[0]
        if local_mac is None:
            from ...live.l2 import interface_mac

            local_mac = interface_mac(iface)
        channel = channel_cls(
            iface=iface,
            ether_type=ether_type,
            local_mac=local_mac,
            peer_mac=peer_mac,
            vlan_id=vlan_id,
        ).open()
        self._l2 = channel
        self.iface = iface
        self.local_mac = local_mac
        self.ether_type = int(ether_type)
        self._running.set()
        self._thread = threading.Thread(target=self._serve_l2_loop, daemon=True)
        self._thread.start()
        return self

    def _serve_l2_loop(self) -> None:
        channel = self._l2
        if channel is None:  # pragma: no cover —— 只有 start_l2 会起这个线程
            return
        error = _live_l2()[1]
        while self._running.is_set():
            try:
                request = channel.recv_request(0.5)
            except (error, OSError):
                break
            if request is None:
                continue
            try:
                reply, _effects = self.device.handle_frame(request.payload)
            except Exception as exc:  # noqa: BLE001 —— 一帧解不动不能把整个循环带下去
                with self.device.lock:
                    self.state.note(f"这一帧处理失败：{type(exc).__name__}: {exc}")
                continue
            if reply is None:
                continue  # 不是 EtherCAT 命令帧：本机不转发
            try:
                channel.send(reply, dst_mac=request.src_mac)
            except (error, OSError):
                break

    def stop(self) -> None:
        self._running.clear()
        channel, self._l2 = self._l2, None
        if channel is not None:
            channel.close()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=2.0)

    def describe(self) -> dict[str, Any]:
        info: dict[str, Any] = {"backend": "icsgen 自研", "transports": ["l2"]}
        if self.iface:
            info["iface"] = self.iface
            info["mac"] = self.local_mac
            info["ether_type"] = f"0x{self.ether_type:04x}"
        info.update(self.device.view())
        return info


def run_ethercat_slave(
    *,
    iface: str,
    local_mac: str | None = None,
    peer_mac: str = "",
    vlan_id: int | None = None,
    on_ready: Callable[[EthercatDeviceServer], None] | None = None,
    block: bool = True,
) -> EthercatDeviceServer:
    """起一台常驻从站（``icsgen serve`` 那侧的入口）。

    EtherCAT 只有二层这一条路：没有 IP / 端口可以退，开不了原始套接字就直接报缺
    ``CAP_NET_RAW``，不静默降级。
    """
    from ...live.l2 import l2_supported

    if not l2_supported():
        raise RuntimeError(
            f"EtherCAT 从站（{iface}）需要 CAP_NET_RAW 权限 —— EtherCAT 不经 IP，"
            "没有任何可退的传输"
        )
    server = EthercatDeviceServer()
    server.start_l2(iface=iface, local_mac=local_mac, peer_mac=peer_mac, vlan_id=vlan_id)
    if on_ready is not None:
        on_ready(server)
    if block:
        try:
            threading.Event().wait()
        except KeyboardInterrupt:  # pragma: no cover —— 交互式 Ctrl-C
            server.stop()
    return server
