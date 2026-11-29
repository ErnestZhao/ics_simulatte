"""IEC 60870-5-104 的 APCI（应用规约控制信息）：启动字符、长度、控制域。

线上层次是 **APCI(6) ⊃ ASDU**::

    start(1) | len(1) | ctrl1(1) ctrl2(1) ctrl3(1) ctrl4(1) | ASDU…
    0x68     = 4 + N   └────── 控制域，三种格式二选一 ──────┘  N 字节

控制域的低两位选出格式（IEC 60870-5-104 §5.2，与本机 tshark 4.4 的
``iec60870_104.type`` 值表一致）：

  · **I 帧**（ctrl1 bit0 = 0，``type`` = 0）：ctrl1-2 是发送序号 N(S)、
    ctrl3-4 是接收序号 N(R)，后面跟 ASDU；
  · **S 帧**（ctrl1 = 0x01，``type`` = 1）：只有 N(R)，无 ASDU；
  · **U 帧**（ctrl1 & 0x03 == 0x03，``type`` = 3）：只有 STARTDT / STOPDT /
    TESTFR 的 act / con 六个功能位，无 ASDU。

⚠️ **序号字段是 15 位左移 1 位**（实测：真语料里 ``68 04 01 00 04 00`` 是
N(R)=2，``68 0e 00 00 00 00`` 是 N(S)=N(R)=0）。ctrl1 的 bit0 是 I/S 格式的
区分位、bit1 恒 0，所以两字节里能用的只有 15 位 —— 本仓的
:func:`seq_field` / :func:`parse_seq` 钉死这个「乘二」关系，写成裸的
16 位整数会让 tshark 读出双倍序号，并在 I 帧上顺手把 bit0 当成格式位、
把整帧降格成 U 帧。

⚠️ **``len`` 谎报的后果在 tshark 4.4 上分三种，本仓的畸形变体只走第三种**
（实测，逐帧喂给 tshark 量出来的）：

  · **声明值大于段里实际有的字节** → dissector **根本不上交**：Protocol 列
    只剩 TCP，``iec60870_104.*`` 一个字段都导不出，连 ``_ws.malformed``
    都不置位 —— 等于「这不是 IEC 104」。拿它当畸形帧，下游
    ``-Y _ws.malformed`` 的判据会读出一片空白。
  · **声明值等于 2**（不足控制域的四字节）→ ``[Malformed Packet:
    IEC 60870-5-104]``，``_ws.malformed`` 置位；
  · **声明值小于实际长度但不小于 4** → 仍被认成 IEC 104，报一条协议级
    fault ``Invalid Apdulen (19 != 14)``，``_ws.malformed`` 置位。

后两种都能让畸形帧被工具认出来；本仓取**改小**（:func:`corrupt_length`），
因为它保留了「这是一帧 IEC 104、只是长度对不上」这个语义，而改成 2 会把
整帧压成一个连控制域都装不下的壳。改大的那一档被明确排除，理由就是上面
第一条。

⚠️ **U 帧的「未定义功能位组合」tshark 照解、一声不响**（实测：
``0x0F`` → ``utype`` = 3、``0x17`` → 5、``0x47`` → 0x11，三种都不报任何
expert info）。规范只定义了六个组合（见下面的 ``U_*`` 常量），剩下的是
设备实现的私货；正因为工具认得「这是一帧 U 帧」而不判畸形，本仓才敢把
``illegal_fc`` 变体落在它身上 —— 一个非法功能位组合本该是「格式对、语义
错」，而不是「解不出」。

⚠️ **端口 2404 之外还得配 TCP 才有解**：tshark 4.4 有 ``iec60870_104`` 的
port-based dissector（默认表里 2404），但没有 heuristic —— 端口改到
5000 之类，整段字节只被当成 TCP 载荷。
"""

from __future__ import annotations

#: 启动字符（固定 0x68）
START = 0x68
#: APCI 定长：四个控制字节
CTRL_LEN = 4
#: 一帧 APDU 的头部（start + len）
HEADER_LEN = 2
#: 一帧 APDU 的最短**整帧**长度 = 头部 + 控制域（S / U 帧没有 ASDU）
MIN_APDU_LEN = HEADER_LEN + CTRL_LEN
#: ``len`` 字段的最小取值：规范规定 4..253，因为控制域是定长的四字节。
#: ⚠️ 这是**声明值**的下界，与上面那个整帧下界差两个字节 —— 拿它当整帧下界
#: 会把合法的 U / S 帧（声明 4、整帧 6）读成「长度字段在撒谎」。
MIN_DECLARED = CTRL_LEN
#: ``len`` 字段的最大取值（``len`` 只有 8 位，且规范规定 4..253）；整帧因此
#: 最长 255 字节
MAX_APDU_LEN = 253
#: ASDU 的最长字节数（``len`` 顶到 253 时）
MAX_ASDU_LEN = MAX_APDU_LEN - CTRL_LEN

#: 控制域的格式位（ctrl1 的低两位）
TYPE_I = 0
TYPE_S = 1
TYPE_U = 3
#: ctrl1 低两位的掩码；I 帧是「bit0 = 0」，故判类型时先掩两位
TYPE_MASK = 0x03

# ---- U 帧功能位（ctrl1 的 bit1..bit7，掩码即 ``utype`` 值 >> 2）----
#
# ``iec60870_104.utype`` 的值表逐字来自 ``tshark -G values``：0x07→1
# STARTDT act、0x0B→2 STARTDT con、0x13→4 STOPDT act、0x23→8 STOPDT con、
# 0x43→0x10 TESTFR act、0x83→0x20 TESTFR con。每一行的掩码就是那个控制字节。
U_STARTDT_ACT = 0x07
U_STARTDT_CON = 0x0B
U_STOPDT_ACT = 0x13
U_STOPDT_CON = 0x23
U_TESTFR_ACT = 0x43
U_TESTFR_CON = 0x83

#: 未定义的功能位组合（本仓的 ``illegal_fc`` 载体，实测 tshark 不判畸形）。
#: 每一个都是在合法 act 字节上多置一个规范没定义的位：
#: 0x0F = STARTDT act + bit3，0x17 = STOPDT act + bit2，0x47 = TESTFR act + bit1。
U_UNDEFINED_STARTDT = 0x0F
U_UNDEFINED_STOPDT = 0x17
U_UNDEFINED_TESTFR = 0x47

#: 序号字段的可用位数（15 位，见模块 docstring 第一条 ⚠️）
SEQ_BITS = 15
#: 序号取值掩码
SEQ_MASK = (1 << SEQ_BITS) - 1


def seq_field(value: int) -> bytes:
    """序号 → 线上两字节：15 位左移 1 位，小端。"""
    shifted = (int(value) & SEQ_MASK) << 1
    return bytes([shifted & 0xFF, (shifted >> 8) & 0xFF])


def parse_seq(data: bytes) -> int:
    """线上两字节 → 序号（:func:`seq_field` 的逆运算）。"""
    return int.from_bytes(data[:2], "little") >> 1


def i_frame(ns: int, nr: int, asdu: bytes = b"") -> bytes:
    """I 帧：带 N(S) / N(R) 的信息传输。"""
    return (
        bytes([START, CTRL_LEN + len(asdu)])
        + seq_field(ns)
        + seq_field(nr)
        + bytes(asdu)
    )


def s_frame(nr: int) -> bytes:
    """S 帧：确认收到到 N(R) 为止，不带 ASDU。"""
    return bytes([START, CTRL_LEN, 0x01, 0x00]) + seq_field(nr)


def u_frame(function: int) -> bytes:
    """U 帧：只带功能位，不带 ASDU。"""
    return bytes([START, CTRL_LEN, int(function) & 0xFF, 0x00, 0x00, 0x00])


def build_frame(
    kind: int,
    *,
    ns: int = 0,
    nr: int = 0,
    asdu: bytes = b"",
    function: int = 0,
) -> bytes:
    """按格式拼一帧 APDU。

    ``kind`` 取 :data:`TYPE_I` / :data:`TYPE_S` / :data:`TYPE_U`；只有 I 帧
    消费 ``asdu``，只有 U 帧消费 ``function``。S / U 帧没有 ASDU，硬塞会
    被静默丢弃 —— 那正是要防的「长度字段与实际内容对不上」的来源之一。
    """
    if kind == TYPE_I:
        return i_frame(ns, nr, asdu)
    if kind == TYPE_S:
        return s_frame(nr)
    if kind == TYPE_U:
        return u_frame(function)
    raise ValueError(f"未知的 APDU 格式 {kind!r}（只能是 {TYPE_I}/{TYPE_S}/{TYPE_U}）")


def corrupt_length(payload: bytes, *, shrink: int = 4) -> bytes:
    """把 ``len`` 字段改成比实际内容小的值（畸形变体）。

    只改这一个字节：IEC 104 没有 CRC，长度字段是唯一能被改出「纯长度
    fault」的地方。减到小于 :data:`MIN_DECLARED` 会被 tshark 判成另一种
    形态（``[Malformed Packet]`` 而不是 ``Invalid Apdulen``），故留出下界
    钳制 —— 本仓最小的 I 帧声明 13 字节（4 + 9 字节 ASDU 头），减 4 之后
    仍是合法的两字节序号区。
    """
    broken = bytearray(payload)
    declared = int(broken[1]) - shrink
    if declared < MIN_DECLARED:
        declared = MIN_DECLARED
    broken[1] = declared
    return bytes(broken)


def parse_frame(data: bytes) -> dict[str, object]:
    """拆一帧 APDU 的公共结构，ASDU 原样留在 ``asdu`` 里。

    与协议不符时抛 :class:`ValueError`，调用方（inspect、服务端、变异白名
    单）降级成「这一帧不是 IEC 104」—— 畸形帧本就是数据集的一部分，预览
    不该因此失败。

    返回值里的 ``trailing`` 是「实际长度比声明多出来的字节数」（整帧长度减去
    ``len`` 字段自己占的那两个字节）：> 0 说明 ``len`` 在撒谎（本仓的畸形帧就
    是这个形态），也是 TCP 上两帧粘在一个段里时的正常样子。
    """
    raw = bytes(data)
    if len(raw) < HEADER_LEN:
        raise ValueError(f"APDU 过短（不足 {HEADER_LEN} 字节）")
    if raw[0] != START:
        raise ValueError(f"启动字符不是 0x{START:02X}（实为 0x{raw[0]:02X}）")
    declared = int(raw[1])
    if declared < MIN_DECLARED:
        raise ValueError(f"长度字段撒谎：声明 {declared} 字节，不足控制域的 {MIN_DECLARED} 字节")
    if len(raw) < HEADER_LEN + declared:
        # tshark 对这种帧连 dissector 都不上交（口径见模块 docstring）
        raise ValueError(
            f"长度字段撒谎：声明 {declared} 字节，实际只有 {len(raw) - HEADER_LEN} 字节"
        )
    ctrl = [raw[2], raw[3], raw[4], raw[5]]
    kind = ctrl[0] & TYPE_MASK
    frame: dict[str, object] = {
        "start": raw[0],
        "apdu_len": declared,
        "frame_length": len(raw),
        "trailing": len(raw) - HEADER_LEN - declared,
        "ctrl1": ctrl[0],
        "ctrl2": ctrl[1],
        "ctrl3": ctrl[2],
        "ctrl4": ctrl[3],
    }
    if ctrl[0] & 0x01 == 0:
        frame["type"] = TYPE_I
        frame["ns"] = parse_seq(raw[2:4])
        frame["nr"] = parse_seq(raw[4:6])
        frame["function"] = None
        frame["asdu"] = raw[HEADER_LEN + CTRL_LEN : HEADER_LEN + declared]
    elif kind == TYPE_S:
        frame["type"] = TYPE_S
        frame["ns"] = None
        frame["nr"] = parse_seq(raw[4:6])
        frame["function"] = None
        frame["asdu"] = b""
    else:
        frame["type"] = TYPE_U
        frame["ns"] = None
        frame["nr"] = None
        frame["function"] = ctrl[0]
        frame["asdu"] = b""
    return frame


def take_frames(buffer: bytearray) -> list[bytes]:
    """从 TCP 流里取出所有已经完整的帧，剩下的留在 ``buffer`` 里等下一批字节。

    定长全靠 ``len`` 字段：一帧就是 ``declared + 2`` 个字节。启动字符不对、
    或声明长度不足最小 APDU 时抛 :class:`ValueError`（那是帧在撒谎，与
    :func:`parse_frame` 同口径，调用方清缓冲重找帧头）；声明长度超过已收到
    的字节数不是错，只是这一帧还没收完。

    ⚠️ 注意本函数信的是**声明**长度，而撒谎的长度恰恰会让切点错位：一个
    声明偏小的帧被切出来后，剩下的字节会被当成下一帧的开头。真设备不会这
    么发（本仓的畸形帧只走构造路径、不进真连接），服务端遇到对不上号的
    残段时由调用方 :meth:`icsgen.protocols.iec104.server.Iec104SlaveServer`
    清空缓冲兜底。
    """
    frames: list[bytes] = []
    while buffer:
        if len(buffer) < HEADER_LEN:
            break
        if buffer[0] != START:
            raise ValueError(f"启动字符不是 0x{START:02X}（实为 0x{buffer[0]:02X}）")
        declared = int(buffer[1])
        if declared < MIN_DECLARED:
            raise ValueError(
                f"长度字段撒谎：声明 {declared} 字节，不足控制域的 {MIN_DECLARED} 字节"
            )
        total = HEADER_LEN + declared
        if total > len(buffer):
            break
        frames.append(bytes(buffer[:total]))
        del buffer[:total]
    return frames
