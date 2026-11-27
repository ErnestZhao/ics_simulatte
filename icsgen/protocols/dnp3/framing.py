"""DNP3 的链路层组帧与 CRC（IEEE 1815-2012，CRC 启用、16 位寻址）。

帧结构::

    05 64 | len | ctrl | dst(2 LE) | src(2 LE) | 链路CRC(2 LE)
         | 块头(1) | 应用控制(1) | 功能码(1) | 对象… | 块CRC(2 LE) [| 下一个块 …]

传输头（= 首块的块头）与应用控制字节**是两个独立的计数**：真帧统计
（emrek + bro 的 12050 个独立成段帧）里 10939 帧的两者不相等，常见的是
相差 1（`c3 c2` / `c4 c3`）；传输头的 CON 位也只出现在传输头上（真帧
3160/12050）。**本仓一律取同值** —— 二者相等是合法的 DNP3（tshark 分开
解 `dnp3.tr.ctl` 与 `dnp3.al.ctl`，两侧都干净），而生成器是无状态的逐帧
构造，摸不出一个跨帧的传输序号流；要分开传 `transport_ctrl` 即可。
应用段 = ``应用控制字节(1) + 功能码(1) + 对象…``。

CRC 是 CRC-16/DNP：反射算法，多项式 ``0xA6BC``（0x3D65 的位反射）、
初值 0x0000、末异或 0xFFFF、**低字节在前**存储。两处 CRC 的覆盖范围
是从 emrek/DNP3 的 20 份真实抓包逐帧反推、并与 tshark 的 ``[correct]``
判定对拍得出的：

- 链路 CRC：覆盖 ``05 64`` 起至源地址（整帧第 0-7 字节，不含 CRC 自身）；
- 块 CRC：覆盖该块（含块头），不含 CRC 自身。

长度字段按真实抓包与 tshark 的口径写 **user 字节数 + 5 - 2 × 块数**
（单块即 user + 3，整帧长度 = len 字段值 + 7）。这一公式是对 emrek/DNP3
的 1.2 万余帧统计得出的：user - len 的分布只有三个主峰值，恰好对应
块数 1／2／3（+3 → 11864 帧、+1 → 1234 帧、-1 → 4 帧），其余偏差要么
是同一 TCP 载荷里粘连多帧、要么是长度字段顶到 255 上限而被饱和。

⚠️ 这个看似怪的公式是 **tshark 分帧的硬要求**（实测）：单块帧写
user + 1 会让它把块 CRC 当成应用数据（只给 ``AL Fragment Data`` 而不解
应用层）；多块帧写 user + 3 让它根本不上交 dissector。同时多块帧的
**首块块头必须 FIR 与 FIN 同时置位**（真帧 ``c1 c1`` 即如此）—— 只置
FIR 会被当成“报文延续到下一个 TCP 段”，单段内的多块帧同样不解应用层。

⚠️ 教科书常见的 ``0xA688`` 是**错的多项式**（真帧实测对不上）；
反射形式只有 ``0xA6BC`` 能通过全部真实帧的校验。
"""

from __future__ import annotations

#: 传输头起始两字节（IEEE 1815 固定 magic）
START_BYTES = b"\x05\x64"
#: 16 位寻址下链路头的总长（起始 2 + 长度 1 + 控制 1 + 目的 2 + 源 2 + CRC 2）
LINK_HEADER_LEN = 10
#: 单块最多承载的应用字节数 —— 块头(1) + 应用(15) = 16 字节，
#: 与 Wireshark ``dnp3.max_chunk_size`` 默认值一致；超出必须分块。
MAX_CHUNK_DATA = 15
#: 单块（块头 + 数据）的总字节数上限
MAX_CHUNK_TOTAL = MAX_CHUNK_DATA + 1
#: 长度字段与 user 字节数的换算基线（单块帧 len = user + LENGTH_ADJUST）
LENGTH_ADJUST = 3
#: 一帧里最多试切多少个传输块（链路长度字段只有 8 位，实际远到不了这个数）
MAX_CHUNKS = 16

#: 链路控制位（IEEE 1815 表 5-3）
DIR = 0x80  # 方向位：主站 → 从站时置位
PRM = 0x40  # 主站位
LINK_FUNC_USER_DATA = 0x04  # 控制功能码：非确认用户数据（承载传输层报文）

#: 传输层/应用层控制位：FIR=帧首、FIN=帧尾、CON=需要确认、UNS=主动上报
FIR = 0x80
FIN = 0x40
CON = 0x20
UNS = 0x10
SEQ_MASK = 0x0F

#: 应用层功能码（IEEE 1815 表 A.1，节选本仓用到的）
FUNC_CONFIRM = 0x00
FUNC_READ = 0x01
FUNC_WRITE = 0x02
FUNC_SELECT = 0x03
FUNC_OPERATE = 0x04
FUNC_DIRECT_OPERATE = 0x05
FUNC_DIRECT_OPERATE_NO_RESPONSE = 0x06
FUNC_RESPONSE = 0x81
FUNC_UNSOLICITED_RESPONSE = 0x82
#: 冷/热重启：真实抓包（emrek warmrestart.pcap）与 tshark 的权威编码
FUNC_COLD_RESTART = 0x0D
FUNC_WARM_RESTART = 0x0E


def crc16(data: bytes) -> int:
    """CRC-16/DNP：反射多项式 0xA6BC、初值 0、末异或 0xFFFF。"""
    crc = 0x0000
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 0x0001 else crc >> 1
    return crc ^ 0xFFFF


def build_frame(
    app_fragment: bytes,
    *,
    link_ctrl: int = DIR | PRM | LINK_FUNC_USER_DATA,
    dst: int = 1,
    src: int = 100,
    seq: int = 0,
    transport_ctrl: int | None = None,
) -> bytes:
    """把应用段（功能码 + 对象）组成完整的 DNP3 帧。

    应用控制字节由本函数补：FIR+FIN+seq；传输头的块头默认写同一字节
    （本仓约定，见模块 docstring），与它不同时调用方传 ``transport_ctrl``。
    响应侧由调用方在 ``app_fragment`` 里自带应用控制字节并走
    :func:`build_raw_frame`。
    """
    app_ctrl = FIR | FIN | (seq & SEQ_MASK)
    return _wrap_transport(
        bytes([app_ctrl]) + app_fragment,
        link_ctrl=link_ctrl,
        dst=dst,
        src=src,
        seq=seq,
        transport_ctrl=transport_ctrl,
    )


def build_raw_frame(
    fragment: bytes,
    *,
    link_ctrl: int = DIR | PRM | LINK_FUNC_USER_DATA,
    dst: int = 1,
    src: int = 100,
    seq: int = 0,
    transport_ctrl: int | None = None,
) -> bytes:
    """直接包已含应用控制字节的段（应答帧的 FIR/FIN/UNS 位由调用方控制）。"""
    return _wrap_transport(
        fragment,
        link_ctrl=link_ctrl,
        dst=dst,
        src=src,
        seq=seq,
        transport_ctrl=transport_ctrl,
    )


def build_response_frame(
    app_fragment: bytes,
    *,
    dst: int = 100,
    src: int = 1,
    seq: int = 0,
    transport_ctrl: int | None = None,
) -> bytes:
    """组一帧从站应答（PRM=0、DIR=0 的链路控制字节）。"""
    app_ctrl = FIR | FIN | (seq & SEQ_MASK)
    return build_raw_frame(
        bytes([app_ctrl]) + app_fragment,
        link_ctrl=LINK_FUNC_USER_DATA,
        dst=dst,
        src=src,
        seq=seq,
        transport_ctrl=transport_ctrl,
    )


def _wrap_transport(
    fragment: bytes,
    *,
    link_ctrl: int,
    dst: int,
    src: int,
    seq: int,
    transport_ctrl: int | None = None,
) -> bytes:
    """给应用段（首字节 = 应用控制）套上传输层与链路层。

    应用段长度 ≤ :data:`MAX_CHUNK_DATA` 时单块（传输头就是首块的块头，
    内容与位置都与真帧一致）；否则按块切，首块块头带 FIR+FIN（单段内完成的
    多块报文必须如此，tshark 才会当场解应用层）、后续块末块带 FIN，
    每块自带 CRC（emrek 真帧 select/operate 即为双块 16 + 6）。

    ⚠️ 除末块外每块都要**填满**到 :data:`MAX_CHUNK_TOTAL` 字节（首块还要
    装应用控制字节，故它的数据段少一个）—— 块边界本身不入帧，
    :func:`parse_frame` 只能按「非末块恒为满块」推回来；这里少填一个字节，
    第三条块起就会把 CRC 字节读成数据（实测三块帧必解失败）。

    ⚠️ 序号一律截到 :data:`SEQ_MASK`（低 4 位）：续块的块头里 bit4/bit5 是
    保留位（在首块分别是 UNS 与 CON），``seq + 块序`` 越界时必须回绕而不是
    把位擦到保留位上去 —— 漏了这一步，序号 0x0F 的长报文会带出一个假的
    UNS 块头。
    """
    chunks: list[bytes] = []
    if len(fragment) <= MAX_CHUNK_DATA:
        head = fragment[0] if transport_ctrl is None else transport_ctrl
        chunks.append(bytes([head]) + fragment)
    else:
        first = fragment[0]
        body = fragment[1:]
        pieces: list[bytes] = []
        pos = 0
        take = MAX_CHUNK_DATA - 1  # 首块的数据段还要装应用控制字节
        while pos < len(body):
            pieces.append(body[pos : pos + take])
            pos += take
            take = MAX_CHUNK_DATA
        for index, piece in enumerate(pieces):
            last = index == len(pieces) - 1
            if index == 0:
                # 首块块头同时是传输头：FIR 与 FIN 都要置位（见模块 docstring）
                hdr = (
                    FIR | FIN | (seq & SEQ_MASK)
                    if transport_ctrl is None
                    else transport_ctrl
                )
                chunk = bytes([hdr, first]) + piece
            else:
                hdr = (FIN if last else 0) | ((seq + index) & SEQ_MASK)
                chunk = bytes([hdr]) + piece
            if len(chunk) > MAX_CHUNK_TOTAL:
                raise ValueError(f"传输块超长：{len(chunk)} > {MAX_CHUNK_TOTAL}")
            chunks.append(chunk)
    user = b"".join(chunk + _le16(crc16(chunk)) for chunk in chunks)
    length = len(user) + LENGTH_ADJUST - 2 * (len(chunks) - 1)
    head = bytes([0x05, 0x64, length, link_ctrl]) + _le16(dst) + _le16(src)
    return head + _le16(crc16(head)) + user


def parse_frame(data: bytes) -> dict[str, object]:
    """拆开一帧，返回链路头字段与（逐块重拼后的）应用段。

    校验magic、链路 CRC、长度字段与每一块的 CRC；任何不符抛 ValueError，
    由调用方（inspect）降级成失败摘要 —— 畸形帧本就是数据集的一部分。

    块边界按 tshark 的 TCP 分帧同一口径推：每块总长取
    ``min(MAX_CHUNK_TOTAL, 剩余 user - 2)``（减掉块 CRC），与本仓
    :func:`_wrap_transport` 的切块严格互逆。长度字段要等块数知道
    才能校验，故放在逐块循环之后。
    """
    # 下界取「链路头 + 一个最小的合法块（块头 + 1 字节数据 + CRC）」：
    # 再短就连块都凑不出来，只能判「不是 DNP3 帧」；恰好一个数据字节的块
    # 要能走到后面的「应用段过短」，那里才是它的准确描述
    if len(data) < LINK_HEADER_LEN + 3 or data[:2] != START_BYTES:
        raise ValueError("不是 DNP3 帧（起始字节不是 05 64 或帧过短）")
    length = data[2]
    ctrl = data[3]
    dst = int.from_bytes(data[4:6], "little")
    src = int.from_bytes(data[6:8], "little")
    if int.from_bytes(data[8:10], "little") != crc16(data[0:8]):
        raise ValueError("链路层 CRC 校验失败")
    user = data[10:]
    fragment = bytearray()
    transport_ctrl: int | None = None
    chunks = 0
    pos = 0
    while pos < len(user):
        remaining = len(user) - pos
        size = min(MAX_CHUNK_TOTAL, remaining - 2)
        if size < 2:
            raise ValueError("传输块被截断（不足一个块头 + CRC）")
        chunk = user[pos : pos + size]
        if int.from_bytes(user[pos + size : pos + size + 2], "little") != crc16(chunk):
            raise ValueError(f"传输块 {chunks} CRC 校验失败")
        if transport_ctrl is None:
            transport_ctrl = chunk[0]
        # 每块块头之后的字节依次拼回应用段（首块的那一段以应用控制字节开头）
        fragment += chunk[1:]
        chunks += 1
        pos += size + 2
    if length != len(user) + LENGTH_ADJUST - 2 * (chunks - 1):
        raise ValueError(
            f"长度字段与帧内容不符：声明 len={length}，{chunks} 块共 "
            f"{len(user)} 字节 user data（应为 "
            f"{len(user) + LENGTH_ADJUST - 2 * (chunks - 1)}）"
        )
    if len(fragment) < 2:
        raise ValueError("应用段过短（连应用控制字节与功能码都装不下）")
    app_ctrl = fragment[0]
    return {
        "length": length,
        "ctrl": ctrl,
        "dir": bool(ctrl & DIR),
        "prm": bool(ctrl & PRM),
        "dst": dst,
        "src": src,
        # 传输头的块头字节整字节（FIR/FIN/CON/UNS + 低 4 位序号）：真帧里
        # 它与应用控制字节是两个独立计数，预览必须分开给
        "transport_ctrl": transport_ctrl if transport_ctrl is not None else 0,
        "transport_seq": (transport_ctrl or 0) & SEQ_MASK,
        "con": bool((transport_ctrl or 0) & CON),
        "chunks": chunks,
        "app_ctrl": app_ctrl,
        "app_seq": app_ctrl & SEQ_MASK,
        "unsolicited": bool(app_ctrl & UNS),
        "function_code": fragment[1],
        "user_data": bytes(fragment[2:]),
    }


def frame_length(length: int, chunks: int) -> int:
    """由长度字段与该帧的块数算整帧字节数。

    是 :func:`_wrap_transport` 那条 ``len = user + 3 - 2 × (块数-1)`` 的反解：
    整帧长 = 链路头 10 + user = ``length + 7 + 2 × (块数-1)``。
    """
    return int(length) + LINK_HEADER_LEN - LENGTH_ADJUST + 2 * (int(chunks) - 1)


def slice_frames(data: bytes) -> tuple[list[bytes], bytes]:
    """把 TCP 流里的字节切成完整帧，返回（帧列表，还得不全的尾巴）。

    DNP3 在 TCP 上的定长分帧只认链路头的长度字段，而块数不在头里 —— 只能从
    1 块起逐个试，取第一个「链路 CRC、每块 CRC、长度字段同时对上」的候选。
    比 Wireshark 的做法保守：它按 ``len`` 直接推块数，推错了也照解；这里宁可
    把尾巴留着等下一次 ``recv``，也不把一个对不上号的字节段交给
    :func:`parse_frame`。

    字节够长却没有一个候选能对上（畸形长度、脏字节）时抛 ValueError —— 静默
    丢字节会让「服务端收了但没答」这种局面查不出来。
    """
    frames: list[bytes] = []
    offset = 0
    while len(data) - offset >= LINK_HEADER_LEN:
        candidates = (
            frame_length(data[offset + 2], chunks) for chunks in range(1, MAX_CHUNKS + 1)
        )
        total = 0
        short = False
        for candidate in candidates:
            if candidate > len(data) - offset:
                short = True  # 这一帧还没收完，等下一次 recv
                break
            if _is_frame(data[offset : offset + candidate]):
                total = candidate
                break
        if total == 0:
            if short:
                break
            raise ValueError(
                f"流里的字节不是 DNP3 帧（长度字段 {data[offset + 2]} 配不上任何块数）"
            )
        frames.append(data[offset : offset + total])
        offset += total
    return frames, data[offset:]


def _is_frame(data: bytes) -> bool:
    """这一段字节是不是完整且自洽的一帧（只为 :func:`slice_frames` 试切用）。"""
    try:
        parse_frame(data)
    except ValueError:
        return False
    return True


def _le16(value: int) -> bytes:
    return int(value).to_bytes(2, "little")
