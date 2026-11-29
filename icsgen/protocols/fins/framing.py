"""Omron FINS（Network Command Set / W446）的消息层与 FINS/TCP 包装层。

FINS 的线上层次是 **TCP 包装层( 消息层( 命令数据 ))**，消息层本身没有
长度字段，定长全靠包装层与 UDP 报文边界：

裸消息（UDP 9600 或 TCP 包装层的载荷，共 12 字节头）::

    ICF | RSV | GCT | DNA | DA1 | DA2 | SNA | SA1 | SA2 | SID | Command(2) | 命令数据…
     0     1     2     3     4     5     6     7     8     9      10-11        12..

FINS/TCP 包装层（TCP 9600）::

    "FINS" | length(4) | command(4) | error(4) [| client(4)] [| server(4)] | 裸消息
      0-3      4-7         8-11        12-15           16-19                    …

⚠️ **length = 整条 TCP 报文长度 − 8**（只扣掉 magic 与长度字段本身，
包装层的 command/error 与裸消息都算在内）。这条是与 tshark 4.4 逐帧对拍
定下来的：写小了它报 `Malformed Packet`，写大了它**彻底放弃** dissector
（Protocol 列只剩 TCP，一个 `omron.*` 字段都解不出来）—— 两种形态都读不出
「长度字段被改坏」这个故障，所以变异规则里的 `length` 只能按真实公式生成。

⚠️ **消息层没有长度字段，命令数据的长度全靠 UDP 报文边界 / TCP 包装层的
length**。因此「命令数据的长度与固定布局对不上」是 FINS 唯一的结构故障：
实测（tshark 4.4）UDP 与 TCP 包装层下都会给出
`[Expert Info (Warning/Malformed): Unexpected Length]`，长度正确时零告警。

⚠️ ICF 的请求 / 应答缺省值（0x80 / 0xC1）取自两份真实抓包
（emrek/OMRON/omron.pcap 245 帧、omron/omron_test.pcap 的真 TCP 会话）：
bit7 GWB（网关注答位）请求应答都置位，bit6 DTB（数据类型位）**只在应答
置位** —— 它才是 tshark 用来分方向的位（`packet-omron-fins.c` 里就是
`if (icf_flags & 0x40) is_response = true`）；bit0 RSB 是「不需要应答」位，
与方向无关，UDP 那批真帧的应答顺手带了它（0xC1），TCP 会话里是 0xC0 ——
两种都合法，本仓固定用 0xC1。GCT 恒 0x02（生成器计数），RSV 恒 0x00。
"""

from __future__ import annotations

#: 裸消息头长度（含 2 字节命令字，**不含**命令数据）
MESSAGE_HEADER_LEN = 12
#: 命令字在消息里的偏移
COMMAND_OFFSET = 10
#: 包装层里不参与长度字节的字节数（magic + length 本身）
TCP_BASE_LEN = 8
#: 包装层固定头长度（magic + length + command + error）
TCP_HEADER_LEN = 16

#: ICF 位：网关注答位（需要过网关才起作用，本仓一律置位以与真帧一致）
ICF_GWB = 0x80
#: ICF 位：数据类型位 —— **只有应答置位**，`parse_frame` 靠它分方向
ICF_DTB = 0x40
#: ICF 位：「不需要应答」位（与方向无关，真帧的应答里 0x00 / 0x01 都见过）
ICF_RSB = 0x01
#: 请求的 ICF 缺省值（真帧：0x80）
ICF_REQUEST = 0x80
#: 应答的 ICF 缺省值（真帧 UDP：0xC1 = GWB + DTB + RSB）
ICF_RESPONSE = 0xC1
#: 生成器计数（Generate Counter），真帧恒 0x02
GCT_DEFAULT = 0x02
#: 保留字节，真帧恒 0x00
RSV_DEFAULT = 0x00

#: FINS/TCP 包装层的 magic（ASCII "FINS"）
TCP_MAGIC = b"FINS"

#: 包装层命令：节点地址数据发送（客户端 → 服务器，带 client）
TCP_NODE_ADDRESS_SEND = 0x00000000
#: 包装层命令：节点地址数据发送（服务器 → 客户端，带 client + server）
TCP_NODE_ADDRESS_REPLY = 0x00000001
#: 包装层命令：帧发送（承载一条裸消息，无尾巴）
TCP_FRAME_SEND = 0x00000002
#: 包装层命令：帧发送错误通知（无尾巴，error 非 0）
TCP_FRAME_SEND_ERROR = 0x00000003
#: 包装层命令：连接确认（带 client + server），断开连接也用它
TCP_CONNECTION_CONFIRM = 0x00000006

#: 包装层错误码：正常
TCP_ERROR_NORMAL = 0x00000000
#: 包装层错误码：请求头里的 ASCII 不是 "FINS"
TCP_ERROR_HEADER = 0x00000001
#: 包装层错误码：数据过长
TCP_ERROR_TOO_LONG = 0x00000002
#: 包装层错误码：命令不支持
TCP_ERROR_UNSUPPORTED = 0x00000003


def build_message(
    command: int,
    data: bytes = b"",
    *,
    icf: int = ICF_REQUEST,
    rsv: int = RSV_DEFAULT,
    gct: int = GCT_DEFAULT,
    dna: int = 0,
    da1: int = 0,
    da2: int = 0,
    sna: int = 0,
    sa1: int = 0,
    sa2: int = 0,
    sid: int = 0,
) -> bytes:
    """拼一条裸 FINS 消息（12 字节头 + 命令数据）。

    命令字是 2 字节大端的服务码（如 0x0101 内存区读出），地址域由调用方
    给全 —— 应答侧的地址互换、ICF 换成 0xC1 都在适配器里做，这一层只管拼装。
    """
    if not 0 <= int(command) <= 0xFFFF:
        raise ValueError(f"命令字超出 2 字节：{command!r}")
    head = bytes(
        [
            int(icf) & 0xFF,
            int(rsv) & 0xFF,
            int(gct) & 0xFF,
            int(dna) & 0xFF,
            int(da1) & 0xFF,
            int(da2) & 0xFF,
            int(sna) & 0xFF,
            int(sa1) & 0xFF,
            int(sa2) & 0xFF,
            int(sid) & 0xFF,
        ]
    )
    return head + int(command).to_bytes(2, "big") + bytes(data)


def build_request(command: int, data: bytes = b"", **addresses: int) -> bytes:
    """拼一帧请求（ICF = 0x80）。地址域关键字见 :func:`build_message`。"""
    return build_message(command, data, icf=ICF_REQUEST, **addresses)


def build_response(command: int, data: bytes = b"", **addresses: int) -> bytes:
    """拼一帧应答（ICF = 0xC1）。地址域关键字见 :func:`build_message`。"""
    return build_message(command, data, icf=ICF_RESPONSE, **addresses)


def wrap_tcp(
    message: bytes,
    *,
    command: int = TCP_FRAME_SEND,
    error: int = TCP_ERROR_NORMAL,
    client: int | None = None,
    server: int | None = None,
) -> bytes:
    """给裸消息套上 FINS/TCP 包装层。

    长度字段按 **整条报文 − 8** 计算（见模块 docstring 的那条 ⚠️）：包装层
    自己的 command/error 与尾巴里的 client/server 都算进去，只有 magic 与
    长度字段本身不算 —— 也就是「`body` 有多长，length 就是多少」。`client` /
    `server` 是 4 字节的节点地址域，真帧把节点号放在最低字节（客户端 0xFB、
    服务器 0xC8）。

    ⚠️ 这个减 8 是 tshark 侧的**分帧依据**：它按 ``length + 8`` 决定一条
    FINS/TCP 报文吃到哪里。多算 8 个字节，dissector 就会把下一条报文的开头
    并进本条（真帧 omron_test.pcap 实测 length = TCP 载荷长度 − 8），
    于是从第二条交互起全部错位。
    """
    tail = b"".join(
        int(value).to_bytes(4, "big") for value in (client, server) if value is not None
    )
    body = int(command).to_bytes(4, "big") + int(error).to_bytes(4, "big") + tail + bytes(message)
    return TCP_MAGIC + len(body).to_bytes(4, "big") + body


def build_tcp_control(
    command: int,
    *,
    error: int = TCP_ERROR_NORMAL,
    client: int | None = None,
    server: int | None = None,
) -> bytes:
    """拼不含裸消息的包装层报文（连接建立 / 确认 / 错误通知）。

    `TCP_NODE_ADDRESS_SEND`（客户端索取节点地址）只带 client；
    `TCP_NODE_ADDRESS_REPLY` 与 `TCP_CONNECTION_CONFIRM` 带 client + server；
    `TCP_FRAME_SEND_ERROR` 两个都不带。
    """
    return wrap_tcp(
        b"",
        command=command,
        error=error,
        client=client,
        server=server,
    )


def take_frames(buffer: bytearray) -> list[bytes]:
    """从 TCP 流里取出所有已经完整的帧，剩下的留在 ``buffer`` 里等下一批字节。

    切帧按包装层的 ``length + 8`` —— 这条长度口径就是 tshark 的分帧依据（见
    模块 docstring 的第一条 ⚠️）：不按它切，一次写进流里的两帧会被读成一帧。
    magic 不对时抛 :class:`ValueError`，调用方清缓冲重找帧头 —— 与
    :mod:`icsgen.protocols.dnp3.framing.slice_frames` 对畸形长度字段的处理
    同一口径。
    """
    frames: list[bytes] = []
    while buffer:
        if buffer[:4] != TCP_MAGIC:
            raise ValueError("流里读到的不是 FINS/TCP 包装层")
        if len(buffer) < TCP_BASE_LEN:
            break
        total = int.from_bytes(buffer[4:8], "big") + TCP_BASE_LEN
        if total > len(buffer):
            break
        frames.append(bytes(buffer[:total]))
        del buffer[:total]
    return frames


def parse_frame(data: bytes) -> dict[str, object]:
    """拆一帧 FINS，裸消息与 FINS/TCP 包装两种形态都认。

    返回的字典分两段：包装层（`wrapped` / `tcp_command` / `tcp_error` /
    `tcp_length` / `client` / `server` / `message_offset`）与消息层
    （`icf` … `sid` / `command` / `data` / `is_response`）。

    任何与协议事实不符的结构都抛 ValueError —— 调用方（inspect、变异白名单）
    把它降级成「这一帧不是 FINS / 本帧没有这个字段」，与 DNP3、BACnet 同一口径：
    分帧依据（包装层长度）与内容对不上时，tshark 自己也解不出后面的字段。
    """
    raw = bytes(data)
    offset = 0
    info: dict[str, object] = {
        "wrapped": False,
        "tcp_command": None,
        "tcp_error": None,
        "tcp_length": None,
        "client": None,
        "server": None,
        "message_offset": 0,
    }
    if raw[:4] == TCP_MAGIC:
        if len(raw) < TCP_HEADER_LEN:
            raise ValueError("FINS/TCP 包装层过短（连 command 与 error 都装不下）")
        declared = int.from_bytes(raw[4:8], "big")
        if declared != len(raw) - TCP_BASE_LEN:
            raise ValueError(
                f"包装层长度字段与报文不符：声明 {declared}，实际 {len(raw) - TCP_BASE_LEN}"
            )
        tcp_command = int.from_bytes(raw[8:12], "big")
        client: int | None = None
        server: int | None = None
        offset = TCP_HEADER_LEN
        # 尾巴的形状由包装层命令唯一决定（真帧与 tshark 的解法一致）：
        # 0 只有 client，1 与 6 是 client + server，2 与 3 什么都没有
        if tcp_command == TCP_NODE_ADDRESS_SEND:
            if len(raw) < offset + 4:
                raise ValueError("包装层缺少 client 节点地址域")
            client = int.from_bytes(raw[offset : offset + 4], "big")
            offset += 4
        elif tcp_command in (TCP_NODE_ADDRESS_REPLY, TCP_CONNECTION_CONFIRM):
            if len(raw) < offset + 8:
                raise ValueError("包装层缺少 client / server 节点地址域")
            client = int.from_bytes(raw[offset : offset + 4], "big")
            server = int.from_bytes(raw[offset + 4 : offset + 8], "big")
            offset += 8
        info.update(
            {
                "wrapped": True,
                "tcp_command": tcp_command,
                "tcp_error": int.from_bytes(raw[12:16], "big"),
                "tcp_length": declared,
                "client": client,
                "server": server,
                "message_offset": offset,
            }
        )
        if len(raw) == offset:
            # ⚠️ 只有套了包装层的报文才允许「包装层之后没有裸消息」——
            # 建链 / 确认 / 错误通知就是这种纯控制报文。空载荷不走这一支：
            # 它既没有 magic 也没有消息头，必须落到下面的「消息头过短」，
            # 否则预览会把一个空帧念成「Node Address Data Send」。
            info.update(_empty_message())
            return info
    info.update(_message_fields(raw, offset))
    return info


def _empty_message() -> dict[str, object]:
    """没有裸消息时的占位消息层字段。"""
    return {
        "icf": None,
        "rsv": None,
        "gct": None,
        "dna": None,
        "da1": None,
        "da2": None,
        "sna": None,
        "sa1": None,
        "sa2": None,
        "sid": None,
        "command": None,
        "data": b"",
        "is_response": False,
    }


def _message_fields(raw: bytes, offset: int) -> dict[str, object]:
    """解出消息层的十个头字段、命令字与命令数据。"""
    if len(raw) - offset < MESSAGE_HEADER_LEN:
        raise ValueError("FINS 消息头过短（不足 12 字节）")
    head = raw[offset : offset + MESSAGE_HEADER_LEN]
    icf = head[0]
    return {
        "icf": icf,
        "rsv": head[1],
        "gct": head[2],
        "dna": head[3],
        "da1": head[4],
        "da2": head[5],
        "sna": head[6],
        "sa1": head[7],
        "sa2": head[8],
        "sid": head[9],
        "command": int.from_bytes(head[10:12], "big"),
        "data": raw[offset + MESSAGE_HEADER_LEN :],
        # DTB（ICF bit6）只有应答置位 —— tshark 就是按这一位分方向的，
        # 不拿 RSB（bit0，「不需要应答」位）参与判断：真帧的应答里
        # 0xC1（UDP）与 0xC0（TCP）都出现过，只有 DTB 是恒定的
        "is_response": bool(icf & ICF_DTB),
    }
