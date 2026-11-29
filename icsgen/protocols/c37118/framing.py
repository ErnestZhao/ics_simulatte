"""IEEE C37.118（Synchrophasor）帧的公共结构：同步字、帧长、时间标签与 CRC。

线上层次是 **公共头(6) ⊃ 时间标签(8) ⊃ 体（按帧型分派）⊃ CRC(2)**::

    sync(2)     | frsize(2) | idcode(2) | soc(4)     | timeqal(1) | fracsec(3) | 体…      | crc(2)
    0xAA,FT|VER  = 整帧字节数  数据流标识  UTC 秒      时间质量位    秒内的分数    从 14 起   末 2 字节

体的形状由帧型（`sync` 第二字节的高四位）决定，本模块只管这段公共结构：
体的字段表在 `layouts.py`，编解码走内核的 `codec.encoder` / `codec.decoder`
—— 体的元素宽度与个数都由**同会话的 CONFIG 帧**决定，与帧头无关，所以它
不适合塞进这里。

⚠️ **frsize = 整帧字节数，含那 2 字节 CRC**（实测：本仓 50 字节的 DATA 帧 tshark
念 `Framesize: 50 bytes`、394 字节的 CONFIG-2 念 394，语料里 9 份帧长 18..1460
的每一帧也是声明等于实际）。它谎报的后果在 tshark 4.4 上分三种，本模块
按同一口径实现：

  · **声明值大于可读长度** → `[Expert Info (Error/Protocol): Malformed Packet
    (Exception occurred)]`，而且 `synphasor.checksum` 整个不再导出；本仓
    :func:`parse_frame` 在这种帧上抛 ValueError（调用方降级成「这一帧不是
    C37.118」，与 FINS、HART-IP 同口径）。语料里确实有：
    `C37.118_4in1PMU_TCP.pcap` 的 3 帧 CONFIG 被 TCP 分段断开（声明 2324、
    段里只有 1460）。
  · **声明值小于实际长度、后面没有第二帧**（一包一帧的 UDP 包 / 单独一段）
    → `[Error/Checksum]: Bad checksum [should be 0x….]`，帧照旧逐字段解。
    因为 CRC 的**覆盖范围按声明值**数、**存储值取实际帧尾**两字节（实测：
    把本仓 394 字节的 CONFIG-2 声明改成 60，tshark 念 `Checksum: 0x7162`
    （= 物理末尾）与「should be 0x5d77」（= ``crc16(前 58 字节)``）；声明改成
    393 时同一对读数是 0x7162 / 0x019d）。:func:`crc16` 的覆盖范围因此
    取声明值而不是实际长度 —— 数错方向会让自家生成的帧在第三方抓包的
    「声明短一字节」故障上判成相符。
  · **声明值小于实际长度、后面紧跟的是另一帧**（真机 TCP 的经典拼帧）→
    tshark 按 frsize 切帧、**两帧各自逐字段解**（实测：同一包里
    `synphasor.frsize` 导出两个逗号分隔的值），每帧的 Checksum 就落在
    **声明帧长的末尾**而不是物理段尾。语料里这种帧有 947 个
    （`C37.118_2PMUsInSync_TCP.pcap` 612 帧：声明 48 / 段长 96 或 144；
    `C37.118_4in1PMU_TCP.pcap` 335 帧：声明 456 / 段长 1460 或 912），实测这
    947 帧**按声明取的两字节 100% 等于期望 CRC、按物理段尾取 100% 不等**。
    本仓生成侧恒一帧一段（两种取法重合），:func:`parse_frame` 取的是物理
    段尾那一个，于是拿它去读真机拼帧的段会把 CRC 判坏 —— 为了不把这件
    事藏起来，返回值多给一个 :data:`checksum_by_declared` 口径线索。

⚠️ **时间标签恒 8 字节，与版本号无关**（实测：把第二字节低四位从 1 改成 0
再改成 2，SOC / TIMEQAL / fracsec / 体里每个字段的读数一字不变）。2011 版
在时间标签里追加的「时标分辨率 + 续接序号 + 4 字节分数秒」**tshark 4.4 不
认**：本仓钉死 8 字节，版本号只作为 `synphasor.version` 的显示值存在。

⚠️ **CRC 是 CRC-CCITT（多项式 0x1021、初值 0xFFFF、不反射、无输出取反）、
大端直读**。与 DNP3 / Modbus 的反射 CRC 不同，与 S7 的 CRC 也不同；
`tshark` 把它导成 `synphasor.checksum` + `synphasor.checksum.status`
（1 Good / 0 Bad），坏校验时其余字段仍然导出（实测 CONFIG 帧如此）。

⚠️ **分数秒的单位换算要借同会话 CONFIG 帧的 TIMEBASE**：
`fracsec_ms = fracsec × 1000 / timebase`（实测：timebase=1000000、
raw=80000 时 tshark 念 80 毫秒）。timebase 不在 DATA 帧里，缺省取
:data:`DEFAULT_TIMEBASE`（0xFFFFFF，规范里「未规定」的值），:func:`fracsec_ms`
把这条换算单独钉成一个函数，避免两处各写一遍分母。

⚠️ **只有 TCP 4712 与 UDP 4713 会被解**，tshark 4.4 没有 C37.118 的
heuristic dissector —— 端口写别的（5000、5094）时整帧读不出任何字段。

⚠️ **TCP 上的分帧就是按 `frsize` 切**（:func:`take_frames`），这一点实测过
两种真机形状：一个段里拼两帧（语料 947 帧）tshark 按声明长度切开、两帧各自
逐字段解；一帧被段边界切断时它靠 `tcp.segments` 重组，**不报 malformed**。
所以切帧只需信 `frsize`，不需要重同步搜索。
"""

from __future__ import annotations

#: 同步字的第一字节（`synphasor.sync` 固定 0xAAAA）
SYNC = 0xAA

#: 公共头：sync(2) + frsize(2) + idcode(2)
HEADER_LEN = 6
#: 时间标签：SOC(4) + TIMEQAL(1) + fracsec(3)
TIME_LEN = 8
#: 体开始的偏移（公共头 + 时间标签）
BODY_OFFSET = HEADER_LEN + TIME_LEN
#: CRC 长度
CRC_LEN = 2
#: tshark 肯往下解的最短帧长 = 公共头(6) + 时间标签(8) + 体(至少 2) + CRC(2)。
#: 实测空体帧（14 + 2 = 16 字节）在 HDR / DATA / CMD / CFG 四种帧型下 tshark
#: **一个字段都不导**（连 synphasor.sync 都没有，等同于「这不是 C37.118」），
#: 体给到 2 字节才开始逐字段解 —— 所以本仓要求生成侧的体至少 2 字节。
MIN_FRAME_LEN = BODY_OFFSET + 2 + CRC_LEN

#: frsize 在帧里的偏移
LENGTH_OFFSET = 2
#: 数据流标识（`synphasor.idcode_stream_source`）在帧里的偏移
IDCODE_OFFSET = 4
#: 时间标签里 TIMEQAL 字节的偏移
TIMEQAL_OFFSET = HEADER_LEN + 4

#: 帧型（`synphasor.frtype` 高四位）。名字表逐字来自 `tshark -G values`。
FT_DATA = 0
FT_HEADER = 1
FT_CONFIG_1 = 2
FT_CONFIG_2 = 3
FT_COMMAND = 4
#: CONFIG_3：tshark 4.4 认得这个名字但**不深解载荷**（实测五种布局猜想全失败，
#: 只导出 15 个字段），本仓不产出这一帧型。
FT_CONFIG_3 = 5
FT_RESERVED_6 = 6
FT_RESERVED_7 = 7
#: 0x8..0xE 用户自定义；0xF 留给厂商
FT_USER_8 = 8
FT_USER_15 = 15

#: 可深解载荷的帧型集合（实测：6 / 7 / 0xF 给 `, invalid packet type [correct]`，
#: 5 不深解，其余 0..4 逐字段导出）
DEEP_TYPES = frozenset({FT_DATA, FT_HEADER, FT_CONFIG_1, FT_CONFIG_2, FT_COMMAND})

#: 版本号（第二字节低四位）。实测 1 与 2 的所有读数完全一致，本仓钉 1。
VERSION_2005 = 1
VERSION_2011 = 2
DEFAULT_VERSION = VERSION_2005

#: 缺省的数据流标识（`idcode`）。实测本仓的九份 C37.118 语料里它有三档：
#: `C37.118_1PMU_TCP.pcap` 全用 241、`C37.118_1PMU_UDP.pcap` 与
#: `C37.118_4in1PMU_TCP.pcap` 全用 60、`C37118/` 子目录那五份全用 1；只有
#: `C37.118_2PMUsInSync_TCP.pcap` 是混的（241 与 60 各 1505 / 890 帧 ——
#: 那份抓了两台 PMU）。都是 PMU 编号这类小整数。缺省取 241，与 `soc` 缺省
#: 同属 1PMU_TCP 那一份语料（两个缺省不会来自两台设备）。
DEFAULT_IDCODE = 241

#: 缺省的分数秒分母（TIMEBASE = 0xFFFFFF 表示「未规定」）
DEFAULT_TIMEBASE = 0xFFFFFF

#: 缺省的 TIMEQAL 字节（时钟锁定、无闰秒）—— 取值来由见
#: :func:`build_time_quality` 的 docstring
DEFAULT_TIMEQAL = 0x00

# ---- TIMEQAL 位（`synphasor.timeqal.*`）--------------------------------
#
# 掩码逐字取自 `tshark -G fields` 的 field id 列：lsdir 0x40 / lsocc 0x20 /
# lspend 0x10 / timequalindic 0x0F。**bit7 不解**（tshark 没有对应的字段），
# 本仓因此也不接受调用方给它赋值。

#: 闰秒方向（bit6）：1 加 1 秒、0 减 1 秒（`Add` / `Delete`）
TQ_LS_DIR_MASK = 0x40
#: 闰秒已发生（bit5）
TQ_LS_OCC_MASK = 0x20
#: 闰秒待定（bit4）
TQ_LS_PEND_MASK = 0x10
#: 时间质量码（bits3-0）
TQ_CODE_MASK = 0x0F

#: 质量码 0 = 「Normal operation, clock locked」，1..0xb 是各级失锁误差上限、
#: 0xf 是「Clock failure, time not reliable」（值表逐字来自 tshark）
TQ_NORMAL = 0x00
TQ_CLOCK_FAILURE = 0x0F

# ---- CRC ---------------------------------------------------------------

#: CRC-CCITT 多项式与初值（不反射、无输出取反 —— 与 DNP3 / Modbus 都不同）
CRC_POLY = 0x1021
CRC_INIT = 0xFFFF


def crc16(data: bytes) -> int:
    """C37.118 的 CRC-CCITT：覆盖 `data`，高位在前，无输出取反。"""
    crc = CRC_INIT
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ CRC_POLY) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def fracsec_ms(fracsec: int, timebase: int = DEFAULT_TIMEBASE) -> float:
    """分数秒原始值 → 毫秒：``fracsec × 1000 / timebase``。

    `timebase` 取自同会话 CONFIG 帧的 TIMEBASE；缺省 0xFFFFFF（未规定）时
    结果只是个数量级正确的近似，与 tshark 在同一份帧上的读数一致。
    """
    if timebase <= 0:
        return 0.0
    return fracsec * 1000 / timebase


def build_time_quality(
    *,
    leap_second_direction: int = 0,
    leap_second_occurred: int = 0,
    leap_second_pending: int = 0,
    time_quality_code: int = TQ_NORMAL,
) -> int:
    """拼 TIMEQAL 字节。

    位序按 tshark 念出来的那一张（掩码见上面的注释块）：bit6 闰秒方向、
    bit5 闰秒已发生、bit4 闰秒待定、bits3-0 质量码。质量码 0 =
    「Normal operation, clock locked」、0xb = 「Clock unlocked, time within
    10 s」、0xf = 「Clock failure, time not reliable」。

    缺省 0x00（时钟锁定、无闰秒）。✅ 实测本仓九份语料里的 TIMEQAL 只有两个
    取值：C37.118 官方样本（1PMU_TCP / 1PMU_UDP / 2PMUsInSync_TCP / 4in1PMU_TCP
    共 3 350 帧）**逐帧都是 0x00**；`C37118/` 子目录那五份几乎全用 0x0f
    （10 695 帧，每份只另有 3～12 帧 0x00）。按帧数 0x0f 更多，但它们是
    「时钟失效、时标不可信」那种降级报文，不能当缺省。四个闰秒位（bit6-4）
    在**全部 14 087 帧**里都是 0 —— 本仓曾把缺省钉成 0x20（闰秒已发生），
    那是不实说法，已改回 0x00。
    """
    return (
        ((int(leap_second_direction) & 1) << 6)
        | ((int(leap_second_occurred) & 1) << 5)
        | ((int(leap_second_pending) & 1) << 4)
        | (int(time_quality_code) & TQ_CODE_MASK)
    )


def parse_time_quality(byte: int) -> dict[str, int]:
    """拆 TIMEQAL 字节，位定义与 :func:`build_time_quality` 严格互逆。"""
    value = int(byte)
    return {
        "lsdir": (value & TQ_LS_DIR_MASK) >> 6,
        "lsocc": (value & TQ_LS_OCC_MASK) >> 5,
        "lspend": (value & TQ_LS_PEND_MASK) >> 4,
        "timequalindic": value & TQ_CODE_MASK,
    }


def build_time_label(soc: int, timeqal: int, fracsec: int) -> bytes:
    """8 字节时间标签：SOC(4) + TIMEQAL(1) + fracsec(3)。"""
    if not 0 <= int(soc) <= 0xFFFFFFFF:
        raise ValueError(f"SOC 超出 4 字节：{soc!r}")
    if not 0 <= int(timeqal) <= 0xFF:
        raise ValueError(f"TIMEQAL 超出 1 字节：{timeqal!r}")
    if not 0 <= int(fracsec) <= 0xFFFFFF:
        raise ValueError(f"分数秒超出 3 字节：{fracsec!r}")
    return (
        int(soc).to_bytes(4, "big") + bytes([int(timeqal) & 0xFF]) + int(fracsec).to_bytes(3, "big")
    )


def build_frame(
    frtype: int,
    body: bytes = b"",
    *,
    idcode: int = DEFAULT_IDCODE,
    soc: int = 0,
    timeqal: int = DEFAULT_TIMEQAL,
    fracsec: int = 0,
    version: int = DEFAULT_VERSION,
) -> bytes:
    """拼一整帧：公共头 + 时间标签 + 体 + CRC。

    `frsize` 由本函数按 **整帧长度（含 CRC）** 写入，`crc` 覆盖它写出来的
    那 frsize 字节的前 frsize-2 个 —— 两者都由 :func:`parse_frame` 的同一
    口径校验，生成侧与解析侧不会分叉。
    """
    if not 0 <= int(frtype) <= 0xF:
        raise ValueError(f"帧型 {frtype!r} 装不进 sync 第二字节的高四位")
    if not 0 <= int(version) <= 0xF:
        raise ValueError(f"版本号 {version!r} 装不进 sync 第二字节的低四位")
    if not 0 <= int(idcode) <= 0xFFFF:
        raise ValueError(f"数据流标识 {idcode!r} 超出 2 字节")
    raw = (
        bytes([SYNC, ((int(frtype) & 0xF) << 4) | (int(version) & 0xF)])
        + b"\x00\x00"
        + int(idcode).to_bytes(2, "big")
        + build_time_label(soc, timeqal, fracsec)
        + bytes(body)
    )
    size = len(raw) + CRC_LEN
    if size > 0xFFFF:
        raise ValueError(f"帧长 {size} 超出 frsize 的 2 字节值域")
    raw = raw[:LENGTH_OFFSET] + size.to_bytes(2, "big") + raw[LENGTH_OFFSET + 2 :]
    return raw + crc16(raw[: size - CRC_LEN]).to_bytes(2, "big")


def take_frames(buffer: bytearray) -> list[bytes]:
    """从 TCP 流里取出所有已经完整的帧，剩下的留在 ``buffer`` 里等下一批字节。

    C37.118 在 TCP 上**不套任何包装层**：一帧就是 ``frsize`` 数出来的那一段
    （含 CRC，见模块 docstring 第一条 ⚠️）。这条口径同时是 tshark 的分帧依据
    （实测一个段里的两帧被它按声明长度切开），设备侧与客户端侧必须用同一个
    函数切帧，否则两边会读出不同的帧边界。

    同步字不对、或声明长度不足一帧最小帧时抛 :class:`ValueError`：那是帧在
    撒谎，与 :func:`parse_frame` 的判据同口径，调用方清缓冲重找帧头。声明长度
    **大于**已收到的字节数不是错，只是这一帧还没收完 —— 留在缓冲里等下一批
    （实测 tshark 对这种被段边界切断的帧靠重组照样解出，也不报 malformed）。
    """
    frames: list[bytes] = []
    while buffer:
        if len(buffer) < HEADER_LEN:
            break
        if buffer[0] != SYNC:
            raise ValueError(f"同步字不是 0x{SYNC:02X}（实为 0x{buffer[0]:02X}）")
        declared = int.from_bytes(buffer[LENGTH_OFFSET : LENGTH_OFFSET + 2], "big")
        if declared < MIN_FRAME_LEN:
            raise ValueError(
                f"frsize 撒谎：声明 {declared} 字节，不足 {MIN_FRAME_LEN} 字节的最小帧"
            )
        if declared > len(buffer):
            break
        frames.append(bytes(buffer[:declared]))
        del buffer[:declared]
    return frames


def parse_frame(data: bytes) -> dict[str, object]:
    """拆一帧 C37.118 的公共结构，体原样留在 `body` 里。

    结构与协议不符时抛 ValueError，调用方（inspect、变异白名单）把它降级
    成「这一帧不是 C37.118 / 这一帧读不下去」，与 FINS、HART-IP 同口径。

    返回值除公共字段外还给出四个**口径线索**：

      · `trailing` —— 实际长度比声明的 frsize 多出来的字节数（>0 就是
        「frsize 在撒谎」；真机 TCP 的一个段里拼两帧也会是这副样子，
        那属于正常而撒谎属于异常，两者在 tshark 里的表现见模块 docstring）；
      · `crc_expected` —— 按声明范围（前 frsize-2 字节）算出的 CRC；
      · `checksum_by_declared` —— 声明帧长末尾的那两字节。一帧一段时它与
        `checksum` 相同；真机拼帧的段（语料里 947 帧）它才是帧自己的 CRC；
      · `body_length` —— 体的字节数，按**声明值**算，与 `len(body)` 在
        撒谎帧上不相等。
    """
    raw = bytes(data)
    if len(raw) < HEADER_LEN:
        raise ValueError(f"C37.118 公共头过短（不足 {HEADER_LEN} 字节）")
    if raw[0] != SYNC:
        raise ValueError(f"同步字不是 0xAA（实为 0x{raw[0]:02X}）")
    declared = int.from_bytes(raw[LENGTH_OFFSET : LENGTH_OFFSET + 2], "big")
    if declared > len(raw):
        # tshark 在这种帧上给 Malformed Packet，且不再导出 checksum
        raise ValueError(f"frsize 撒谎：声明 {declared} 字节，实际只有 {len(raw)} 字节")
    if declared < MIN_FRAME_LEN:
        raise ValueError(f"frsize 撒谎：声明 {declared} 字节，不足 {MIN_FRAME_LEN} 字节的最小帧")
    frtype = (raw[1] >> 4) & 0xF
    version = raw[1] & 0xF
    timeqal = raw[TIMEQAL_OFFSET]
    fracsec = int.from_bytes(raw[TIMEQAL_OFFSET + 1 : BODY_OFFSET], "big")
    body_length = declared - BODY_OFFSET - CRC_LEN
    return {
        "sync": int.from_bytes(raw[:2], "big"),
        "frtype": frtype,
        "frtype_deep": frtype in DEEP_TYPES,
        "version": version,
        "frsize": declared,
        "frame_length": len(raw),
        "trailing": len(raw) - declared,
        "idcode": int.from_bytes(raw[IDCODE_OFFSET : IDCODE_OFFSET + 2], "big"),
        "soc": int.from_bytes(raw[HEADER_LEN : HEADER_LEN + 4], "big"),
        "timeqal": timeqal,
        **parse_time_quality(timeqal),
        "fracsec": fracsec,
        "body": raw[BODY_OFFSET : BODY_OFFSET + body_length],
        "body_length": body_length,
        # ⚠️ 存储值取**实际段尾**那两字节，不是「声明帧长 - 2」处的两字节：
        # 实测一包一帧时 tshark 就是这么念的（本仓 394 字节的 CONFIG-2 声明改成
        # 60，它念 `Checksum: 0x7162` = 物理末尾，而「should be 0x5d77」才是
        # 按声明范围算的那个）。真机 TCP 一个段里拼多帧时这个口径会串位，
        # 靠下面的 `checksum_by_declared` 兼顾。
        "checksum": int.from_bytes(raw[-CRC_LEN:], "big"),
        # ✅ 实测：真机 TCP 把两帧拼在一个段里（语料 947 帧）时，帧自己的 CRC
        # 在**声明帧长的末尾**而不是物理段尾；本仓生成侧一帧一段，两个取法
        # 重合，所以两者相等。读真机拼帧的段时靠本键才能判对 CRC（口径详见
        # 模块 docstring 的「frsize 谎报的三种后果」）。
        "checksum_by_declared": int.from_bytes(raw[declared - CRC_LEN : declared], "big"),
        "crc_expected": crc16(raw[: declared - CRC_LEN]),
    }
