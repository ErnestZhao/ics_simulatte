"""HART-IP（IEC 62764-1）的消息头与透明转发段。

HART-IP 把一条 HART 命令帧原样塞进 IP 报文里，线上层次是
**HART-IP 头(8 字节) ⊃ 体（按 message_type / message_id 分派）⊃ 透明段**::

    头:  version | message_type | message_id | status | transaction_id(2) | msg_length(2)
         0           1              2           3          4-5                6-7

    体:  Session Initiate → host_type(1) + inactivity_close_timer(4)
         Session Close / Keep Alive → 空
         Error → error_code(1)
         Pass Through → 透明段（下面这段）

    透明段: preambles(0xFF×N) | delimiter(1) | address(1 或 5) | expansion(0..3)
            | command(1) | word_count(1) | data | checksum(1)

⚠️ **msg_length = 整帧字节数，含那 8 字节头**（实测：Session Initiate 的
5 字节体让 msg_length 读成 13，Keep Alive 的空体读成 8）。它与 FINS 包装层
的「整条报文 − 8」正好差一个常数，写错方向时 tshark 的表现是
`Malformed Packet (Exception occurred)`（声明值大于实际可读字节数）。

⚠️ **声明值小于实际字节数是真实设备的行为，不是错误**：实测抓包
（datasets/pcap-samples/hart/hart_ip.pcap 第 2 帧）的 Session Initiate
应答 msg_length=13、UDP 载荷却有 18 字节，尾部 5 个 0x00 是设备填充。
tshark 按 msg_length 读、多余的字节不看。:func:`parse_frame` 同口径：
声明值超出可读范围才判「帧在撒谎」，短于实际范围时把多余的字节数记在
`trailing` 上。

⚠️ **透明段的定长靠 word_count，不靠 msg_length**：word_count 之后的第
`word_count + 1` 个字节必须是校验和。本模块按这个等式判「帧在撒谎」
（:func:`parse_frame` 抛 ValueError）；实测 tshark 4.4 对此**更宽松** ——
声明 4 个字节只给 2 个时它照样把 2 个念出来并补一个 Checksum，不报任何
expert。宽松换来自洽性丢失，本仓取严格的那一侧。

⚠️ **校验和 = XOR(preambles 起、含 preambles、到最后一个数据字节)**。
「含前导」是实测钉下来的：前导为奇数（5 个 0xFF）的 121 帧只在「含」这一侧
成立，前导为偶数时两种口径等价。tshark 解出 `hart_ip.pt.checksum` 但
**不校验它**（坏校验和零告警），所以这一位只有本仓的解析器能判。

⚠️ **`address` 给出的是地址字段的原始字节，不是 tshark 念出来的轮询号**：
轮询地址（1 字节）那一种，tshark 的 `hart_ip.pt.short_addr` 按 ``字节 & 0x1F``
显示（实测：写 0xD2 的帧它念成 18）。本模块不预先丢位 —— 它是解析器，
该说清帧里到底有什么；生成侧只产 ≤ 0x1F 的轮询地址（见 `adapter`），
于是两边在自家流量上同口径，只有第三方抓包里的带标志位字节会差出高 3 位。
"""

from __future__ import annotations

from functools import reduce

#: 头长度（version … msg_length）
HEADER_LEN = 8
#: msg_length 在头里的偏移
LENGTH_OFFSET = 6
#: 事务号在头里的偏移
TRANSACTION_OFFSET = 4

#: 协议版本，实测抓包里只有 1
VERSION = 1

#: 消息类型（`hart_ip.message_type`）
TYPE_REQUEST = 0
TYPE_RESPONSE = 1
TYPE_PUBLISH = 2
TYPE_ERROR = 3
#: 同一语义的历史编码，tshark 与 3 同样按 Error 解
TYPE_ERROR_LEGACY = 15

#: 消息标识（`hart_ip.message_id`）
ID_SESSION_INITIATE = 0
ID_SESSION_CLOSE = 1
ID_KEEP_ALIVE = 2
ID_PASS_THROUGH = 3

#: Session Initiate 的体长（host_type 1 + inactivity_close_timer 4）
SESSION_INIT_BODY_LEN = 5
#: Error 的体长
ERROR_BODY_LEN = 1

#: 主站类型（`hart_ip.session_init.master_type`）
HOST_SECONDARY = 0
HOST_PRIMARY = 1

#: 会话层错误码（`hart_ip.error.error_code`）
ERROR_SESSION_CLOSED = 0
ERROR_PRIMARY_UNAVAILABLE = 1
ERROR_SERVICE_UNAVAILABLE = 2

#: 透明段分隔符里的帧类型（`hart_ip.pt.delimiter.frame_type`，bits2-0）
FRAME_TYPE_BACK = 1
FRAME_TYPE_STX = 2
FRAME_TYPE_ACK = 6
#: 物理层类型（bit3）：异步 / 同步 PSK
PHYSICAL_ASYNC = 0
PHYSICAL_SYNC = 1
#: 地址类型（bit7）：轮询地址 1 字节 / 唯一地址 5 字节
ADDRESS_POLLING = 0
ADDRESS_UNIQUE = 1

#: 前导字节
PREAMBLE_BYTE = 0xFF

#: 唯一地址的字节数
UNIQUE_ADDRESS_LEN = 5
#: 轮询地址的字节数
POLLING_ADDRESS_LEN = 1
#: 分隔符之后允许的最大扩展字节数
MAX_EXPANSION_BYTES = 3


def checksum(segment: bytes) -> int:
    """透明段的校验和：整段（**含前导**）逐字节异或。"""
    return reduce(lambda acc, byte: acc ^ byte, bytes(segment), 0)


def build_delimiter(
    frame_type: int,
    *,
    physical_layer: int = PHYSICAL_ASYNC,
    expansion_count: int = 0,
    address_type: int = ADDRESS_UNIQUE,
) -> int:
    """拼透明段的分隔符字节。

    位布局是 tshark 逐位念出来的那一张：bits2-0 帧类型、bit3 物理层、
    bits6-5 扩展字节数、bit7 地址类型。扩展那两位实测过：连写 0/1/2/3 个
    扩展字节得到 0x86/0xA6/0xC6/0xE6，tshark 的
    `hart_ip.pt.delimiter.number_of_expansion_bytes` 依次读成 0/1/2/3。
    """
    if not 0 <= int(expansion_count) <= MAX_EXPANSION_BYTES:
        raise ValueError(f"扩展字节数最多 {MAX_EXPANSION_BYTES}，收到 {expansion_count!r}")
    return (
        (int(frame_type) & 0x07)
        | ((int(physical_layer) & 1) << 3)
        | ((int(expansion_count) & 3) << 5)
        | ((int(address_type) & 1) << 7)
    )


def build_pass_through(
    command: int,
    payload: bytes = b"",
    *,
    address: int,
    frame_type: int = FRAME_TYPE_STX,
    address_type: int = ADDRESS_UNIQUE,
    preambles: int = 0,
    expansion_bytes: bytes = b"",
    physical_layer: int = PHYSICAL_ASYNC,
) -> bytes:
    """拼 Pass Through 的体：前导 + 分隔符 + 地址 + 扩展 + 命令 + 长度 + 数据 + 校验和。

    `payload` 是命令数据 —— 请求侧就是命令参数，应答侧**含**开头两字节
    （response_code + device_status），因为这两字节在线上是 data 的一部分，
    `word_count` 把它们算在内。
    """
    if not 0 <= int(command) <= 0xFF:
        raise ValueError(f"HART 命令号超出 1 字节：{command!r}")
    if not 0 <= int(preambles) <= 0xFF:
        raise ValueError(f"前导字节数超出 1 字节：{preambles!r}")
    expansions = bytes(expansion_bytes)
    if len(expansions) > MAX_EXPANSION_BYTES:
        raise ValueError(
            f"扩展字节最多 {MAX_EXPANSION_BYTES} 个，收到 {len(expansions)} 个"
        )
    width = UNIQUE_ADDRESS_LEN if address_type == ADDRESS_UNIQUE else POLLING_ADDRESS_LEN
    limit = (1 << (8 * width)) - 1
    if not 0 <= int(address) <= limit:
        raise ValueError(
            f"地址 {address!r} 装不进 {width} 字节的"
            f"{'唯一' if address_type == ADDRESS_UNIQUE else '轮询'}地址域"
        )
    delimiter = build_delimiter(
        frame_type,
        physical_layer=physical_layer,
        expansion_count=len(expansions),
        address_type=address_type,
    )
    segment = (
        bytes([PREAMBLE_BYTE]) * int(preambles)
        + bytes([delimiter])
        + int(address).to_bytes(width, "big")
        + expansions
        + bytes([int(command) & 0xFF, len(bytes(payload)) & 0xFF])
        + bytes(payload)
    )
    return segment + bytes([checksum(segment)])


def build_frame(
    message_type: int,
    message_id: int,
    body: bytes = b"",
    *,
    transaction_id: int = 0,
    status: int = 0,
    version: int = VERSION,
) -> bytes:
    """加一个 8 字节的 HART-IP 头。

    `msg_length` 按 **整帧长度**（头 + 体）写入，见模块 docstring 第一条 ⚠️。
    """
    raw = bytes(body)
    length = HEADER_LEN + len(raw)
    if length > 0xFFFF:
        raise ValueError(f"帧长 {length} 超出 msg_length 的 2 字节值域")
    return (
        bytes([int(version) & 0xFF, int(message_type) & 0xFF, int(message_id) & 0xFF,
               int(status) & 0xFF])
        + int(transaction_id).to_bytes(2, "big")
        + length.to_bytes(2, "big")
        + raw
    )


def build_session_initiate(
    transaction_id: int,
    *,
    host_type: int = HOST_PRIMARY,
    inactivity_close_timer: int = 30000,
    message_type: int = TYPE_REQUEST,
) -> bytes:
    """会话建立报文（请求与应答同形：主站类型 + 不活动超时毫秒）。"""
    body = int(host_type).to_bytes(1, "big") + int(inactivity_close_timer).to_bytes(4, "big")
    return build_frame(message_type, ID_SESSION_INITIATE, body, transaction_id=transaction_id)


def build_session_message(
    message_id: int,
    transaction_id: int,
    *,
    message_type: int = TYPE_REQUEST,
) -> bytes:
    """空体报文：Session Close 与 Keep Alive。

    ⚠️ 这两条的体**必须为空**。tshark 对带体的应答/发布给
    `[Expert Info (Warning/Protocol): Unexpected message body]`（实测
    覆盖抓包里 4 条），所以生成器在这里不接受任何命令数据。
    """
    return build_frame(message_type, message_id, b"", transaction_id=transaction_id)


def build_error(
    message_id: int,
    error_code: int,
    transaction_id: int,
    *,
    message_type: int = TYPE_ERROR,
) -> bytes:
    """会话层错误报文：体是 1 字节的 error_code。

    `message_id` 回指失败的那条报文（0 = Session Initiate、3 = Pass Through），
    这样 tshark 才能念成 "Session Initiate Error" / "Pass Through Error"。
    """
    body = int(error_code).to_bytes(1, "big")
    return build_frame(message_type, message_id, body, transaction_id=transaction_id)


def take_frames(buffer: bytearray) -> list[bytes]:
    """从 TCP 流里取出所有已经完整的报文，剩下的留在 ``buffer`` 里等下一批字节。

    HART-IP 的 TCP 载体**不套任何包装层**：一个报文就是头里 ``msg_length``
    数出来的那一段（含头，见模块 docstring 第一条 ⚠️）。这条口径同时是
    tshark 的分帧依据（实测覆盖抓包与真 socket 抓包都是「一段一报文」），设
    备侧与客户端侧必须用同一个函数切帧，否则两边会读出不同的报文边界。

    声明长度不足一个头时抛 :class:`ValueError`：那是帧在撒谎，与
    :func:`parse_frame` 的判据同口径，调用方清缓冲重找帧头。
    """
    frames: list[bytes] = []
    while buffer:
        if len(buffer) < HEADER_LEN:
            break
        declared = int.from_bytes(buffer[LENGTH_OFFSET : LENGTH_OFFSET + 2], "big")
        if declared < HEADER_LEN:
            raise ValueError(
                f"msg_length 撒谎：声明 {declared} 字节，不足 {HEADER_LEN} 字节的头"
            )
        if declared > len(buffer):
            break
        frames.append(bytes(buffer[:declared]))
        del buffer[:declared]
    return frames


def parse_frame(data: bytes) -> dict[str, object]:
    """拆一帧 HART-IP，返回头、体与透明段的全部可解字段。

    结构与协议事实不符时抛 ValueError，调用方（inspect、变异白名单）把它
    降级成「这一帧不是 HART-IP / 本帧没有这个字段」，与 FINS、BACnet 同口径。

    除头字段外还给出三个**偏移**（`command_offset` / `address_offset` /
    `checksum_offset`），供变异白名单直接定位 —— 透明段的字段位置随前导
    个数与地址类型漂移，固定偏移装不下这个分岔。
    """
    raw = bytes(data)
    if len(raw) < HEADER_LEN:
        raise ValueError("HART-IP 头过短（不足 8 字节）")
    declared = int.from_bytes(raw[LENGTH_OFFSET : LENGTH_OFFSET + 2], "big")
    if declared > len(raw):
        raise ValueError(f"msg_length 撒谎：声明 {declared} 字节，实际只有 {len(raw)} 字节")
    # ⚠️ 声明值小于头长是结构上不可能的事（msg_length 数的是整帧含头），必须
    # 在这里拦住：否则下面的 `raw[:declared]` 会把帧截到 8 字节以下，取
    # `raw[1]` 时抛 IndexError —— 而调用方（inspect、变异白名单）只把
    # ValueError 降级成「这一帧不是 HART-IP」，越界的下标会直接拖垮 CLI。
    if declared < HEADER_LEN:
        raise ValueError(f"msg_length 撒谎：声明 {declared} 字节，不足 {HEADER_LEN} 字节的头")
    trailing = len(raw) - declared
    raw = raw[:declared]
    message_type = raw[1]
    message_id = raw[2]
    info: dict[str, object] = {
        "version": raw[0],
        "message_type": message_type,
        "message_id": message_id,
        "status": raw[3],
        "transaction_id": int.from_bytes(raw[TRANSACTION_OFFSET : TRANSACTION_OFFSET + 2], "big"),
        "msg_length": declared,
        "trailing": trailing,
        "is_error": message_type in (TYPE_ERROR, TYPE_ERROR_LEGACY),
        "is_response": message_type in (TYPE_RESPONSE, TYPE_PUBLISH),
        "host_type": None,
        "inactivity_close_timer": None,
        "error_code": None,
        "unexpected_body": False,
        "has_transparent": False,
        "preambles": b"",
        "delimiter": None,
        "frame_type": None,
        "physical_layer": None,
        "expansion_bytes": b"",
        "address_type": None,
        "address": None,
        "command": None,
        "word_count": None,
        "data": b"",
        "checksum": None,
        "checksum_ok": None,
        "command_offset": None,
        "address_offset": None,
        "checksum_offset": None,
    }
    body = raw[HEADER_LEN:]
    if info["is_error"]:
        if len(body) >= ERROR_BODY_LEN:
            info["error_code"] = body[0]
        return info
    if message_id == ID_SESSION_INITIATE:
        if len(body) == SESSION_INIT_BODY_LEN:
            info["host_type"] = body[0]
            info["inactivity_close_timer"] = int.from_bytes(body[1:], "big")
        return info
    if message_id in (ID_SESSION_CLOSE, ID_KEEP_ALIVE):
        if body:
            # tshark 给 Warning/Unexpected message body，本仓把它记在标志位上
            info["unexpected_body"] = True
        return info
    if message_id != ID_PASS_THROUGH:
        return info
    info.update(_transparent_fields(body, HEADER_LEN))
    return info


def _transparent_fields(body: bytes, base: int) -> dict[str, object]:
    """解透明段。`base` 是体在整帧里的偏移，用于换出绝对偏移。"""
    if not body:
        raise ValueError("Pass Through 的体为空（连分隔符都没有）")
    index = 0
    while index < len(body) and body[index] == PREAMBLE_BYTE:
        index += 1
    if index >= len(body):
        raise ValueError("透明段只有前导，连分隔符都没送到")
    preambles = body[:index]
    delimiter = body[index]
    address_type = (delimiter >> 7) & 1
    expansion_count = (delimiter >> 5) & 3
    physical_layer = (delimiter >> 3) & 1
    frame_type = delimiter & 0x07
    width = UNIQUE_ADDRESS_LEN if address_type else POLLING_ADDRESS_LEN
    fixed = 1 + width + expansion_count + 2
    if len(body) - index < fixed:
        raise ValueError(
            f"透明段不完整：分隔符之后需要 {fixed - 1} 字节，实际 {len(body) - index - 1} 字节"
        )
    cursor = index + 1
    address = int.from_bytes(body[cursor : cursor + width], "big")
    cursor += width
    expansions = body[cursor : cursor + expansion_count]
    cursor += expansion_count
    command = body[cursor]
    word_count = body[cursor + 1]
    payload_start = cursor + 2
    payload_end = payload_start + word_count
    if len(body) - payload_end < 1:
        raise ValueError(
            f"word_count 撒谎：声明 {word_count} 字节数据，"
            f"实际只剩 {max(len(body) - payload_start, 0)} 字节"
        )
    payload = body[payload_start:payload_end]
    covered = body[:payload_end]
    checksum_offset = payload_end
    return {
        "has_transparent": True,
        "preambles": preambles,
        "delimiter": delimiter,
        "frame_type": frame_type,
        "physical_layer": physical_layer,
        "address_type": address_type,
        "address": address,
        "expansion_bytes": expansions,
        "command": command,
        "word_count": word_count,
        "data": payload,
        "checksum": body[checksum_offset],
        "checksum_ok": body[checksum_offset] == checksum(covered),
        "command_offset": base + cursor,
        "address_offset": base + index + 1,
        "checksum_offset": base + checksum_offset,
    }
