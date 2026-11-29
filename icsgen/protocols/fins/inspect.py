"""Omron FINS 帧的预览解析。

预览页要展示「包装层命令 / 网络·节点·单元地址 / 服务码 / 结束码 / 命令数据
字段」，这些是协议知识，留在协议层而不是 Web 层。值表全部取自本机
`tshark -G values` 里 `omron.*` 的那几张表 —— 与 dissector 用同一套名字，
预览页与 tshark 的解码树才读得出同一个意思。

FINS 的名字表比 DNP3、BACnet 都长（服务码 60 条、结束码 85 条、内存区码
76 条），这里整表收录而不是只收录本仓用到的那些：FINS 的 pcap 样本
（emrek/OMRON 与 omron/omron_test）里出现了大量本仓不生成的服务，
把真 pcap 指到预览页时，读不出名字会被当成「解错了」。
"""

from __future__ import annotations

from typing import Any

from ...codec.decoder import DecodeError, decode
from ...codec.fields import Field, Layout
from ..base import FrameField, FrameView
from . import framing
from .layouts import fixed_size, get_tails

#: 服务码（`omron.command`）的显示名
SERVICE_NAMES: dict[int, str] = {
    0x0101: "Memory Area Read",
    0x0102: "Memory Area Write",
    0x0103: "Memory Area Fill",
    0x0104: "Multiple Memory Area Read",
    0x0105: "Memory Area Transfer",
    0x0201: "Parameter Area Read",
    0x0202: "Parameter Area Write",
    0x0203: "Parameter Area Clear",
    0x0220: "Data Link Table Read",
    0x0221: "Data Link Table Write",
    0x0304: "Program Area Protect",
    0x0305: "Program Area Protect Clear",
    0x0306: "Program Area Read",
    0x0307: "Program Area Write",
    0x0308: "Program Area Clear",
    0x0401: "Run",
    0x0402: "Stop",
    0x0403: "Reset",
    0x0501: "Controller Data Read",
    0x0502: "Connection Data Read",
    0x0601: "Controller Status Read",
    0x0602: "Network Status Read",
    0x0603: "Data Link Status Read",
    0x0620: "Cycle Time Read",
    0x0701: "Clock Read",
    0x0702: "Clock Write",
    0x0801: "LOOP-BACK Test",
    0x0802: "Broadcast Test Results Read",
    0x0803: "Broadcast Test Data Send",
    0x0920: "Message Read / Message Clear / FAL-FALS Read",
    0x0C01: "Access Right Acquire",
    0x0C02: "Access Right Forced Acquire",
    0x0C03: "Access Right Release",
    0x2101: "Error Clear",
    0x2102: "Error Log Read",
    0x2103: "Error Log Clear",
    0x2201: "File Name Read",
    0x2202: "Single File Read",
    0x2203: "Single File Write",
    0x2204: "Memory Card Format",
    0x2205: "File Delete",
    0x2206: "Volume Label Create/Delete",
    0x2207: "File Copy",
    0x2208: "File Name Change",
    0x2209: "File Data Check",
    0x220A: "Memory Area File Transfer",
    0x220B: "Parameter Area File Transfer",
    0x220C: "Program Area File Transfer",
    0x220F: "File Memory Index Read",
    0x2210: "File Memory Read",
    0x2211: "File Memory Write",
    0x2301: "Forced Set/Reset",
    0x2302: "Forced Set/Reset Cancel",
    0x230A: "Multiple Forced Status Read",
    0x2601: "Name Set",
    0x2602: "Name Delete",
    0x2603: "Name Read",
}

#: 应答结束码（`omron.response.code`，主码 << 8 | 次码）的显示名
RESPONSE_CODES: dict[int, str] = {
    0x0000: "Normal completion",
    0x0001: "Service was interrupted",
    0x0101: "Local node not part of Network",
    0x0102: "Token time-out, node number too large",
    0x0103: "Number of transmit retries exceeded",
    0x0104: "Maximum number of frames exceeded",
    0x0105: "Node number setting error (range)",
    0x0106: "Node number duplication error",
    0x0201: "Destination node not part of Network",
    0x0202: "No node with the specified node number",
    0x0203: "Third node not part of Network (broadcast specified)",
    0x0204: "Busy error, destination node busy",
    0x0205: "Response time-out",
    0x0301: "Error occurred, ERC indicator is lit",
    0x0302: "CPU error occurred in the PC at the destination node",
    0x0303: "A controller error has prevented a normal response",
    0x0304: "Node number setting error",
    0x0401: "An undefined command has been used",
    0x0402: "Cannot process command (specified unit model or version wrong)",
    0x0501: "Destination node number is not set in the routing table",
    0x0502: "Routing table is not registered",
    0x0503: "Routing table error",
    0x0504: "Max relay nodes (2) was exceeded",
    0x1001: "The command is longer than the max permissible length",
    0x1002: "The command is shorter than the min permissible length",
    0x1003: "The designated number of data items differs from the actual number",
    0x1004: "An incorrect command format has been used",
    0x1005: "An incorrect header has been used",
    0x1101: "Memory area code invalid or DM is not available",
    0x1102: "Access size is wrong in command",
    0x1103: "First address in inaccessible area",
    0x1104: "The end of specified word range exceeds acceptable range",
    0x1106: "A non-existent program number",
    0x1109: "The size of data items in command block are wrong",
    0x110A: "The IOM break function cannot be executed",
    0x110B: "The response block is longer than the max length",
    0x110C: "An incorrect parameter code has been specified",
    0x2002: "The data is protected",
    0x2003: "Registered table does not exist",
    0x2004: "Search data does not exist",
    0x2005: "Non-existent program number",
    0x2006: "Non-existent file",
    0x2007: "Verification error",
    0x2101: "Specified area is read-only",
    0x2102: "The data is protected",
    0x2103: "Too many files open",
    0x2105: "Non-existent program number",
    0x2106: "Non-existent file",
    0x2107: "File already exists",
    0x2108: "Data cannot be changed",
    0x2201: "The mode is wrong (executing)",
    0x2202: "The mode is wrong (stopped)",
    0x2203: "The PC is in the PROGRAM mode",
    0x2204: "The PC is in the DEBUG mode",
    0x2205: "The PC is in the MONITOR mode",
    0x2206: "The PC is in the RUN mode",
    0x2207: "The specified node is not the control node",
    0x2208: "The mode is wrong and the step cannot be executed",
    0x2301: "The file device does not exist where specified",
    0x2302: "The specified memory does not exist",
    0x2303: "No clock exists",
    0x2401: "Data link table is incorrect",
    0x2502: "Parity / checksum error occurred",
    0x2503: "I/O setting error",
    0x2504: "Too many I/O points",
    0x2505: "CPU bus error",
    0x2506: "I/O duplication error",
    0x2507: "I/O bus error",
    0x2509: "SYSMAC BUS/2 error",
    0x250A: "Special I/O Unit error",
    0x250D: "Duplication in SYSMAC BUS word allocation",
    0x250F: "A memory error has occurred",
    0x2510: "Terminator not connected in SYSMAC BUS system",
    0x2601: "The specified area is not protected",
    0x2602: "An incorrect password has been specified",
    0x2604: "The specified area is protected",
    0x2605: "The service is being executed",
    0x2606: "The service is not being executed",
    0x2607: "Service cannot be executed from local node",
    0x2608: "Service cannot be executed, settings are incorrect",
    0x2609: "Service cannot be executed, incorrect settings in command data",
    0x260A: "The specified action has already been registered",
    0x260B: "Cannot clear error, error still exists",
    0x3001: "The access right is held by another device",
    0x4001: "Command aborted with ABORT command",
}

#: 内存区码（`omron.memory.area.read`）的显示名，节选最常出现的那些
MEMORY_AREAS: dict[int, str] = {
    0x00: "CIO / TR / CPU Bus Link / Auxiliary : Bit status",
    0x01: "Timer/Counter : Completion Flag status",
    0x02: "CS1 mode: DM : Bit contents",
    0x03: "Transition : Flag status",
    0x04: "Step : Flag status",
    0x05: "Forced status : Bit status",
    0x06: "CS1 mode: Task flag : Bit contents",
    0x07: "CS1 mode: Clock pulses / Condition flags : Bit contents",
    0x30: "CS1 mode: CIO Area : Bit status",
    0x31: "CS1 mode: Work Area : Bit status",
    0x32: "CS1 mode: Holding Bit Area : Bit status",
    0x33: "CS1 mode: Auxiliary Area : Bit status",
    0x40: "CIO / TR / CPU Bus Link / Auxiliary : Bit status (with forced)",
    0x41: "Timer/Counter : Completion Flag status (with forced)",
    0x43: "Transition : Flag status (with forced)",
    0x44: "Step : Status",
    0x46: "CS1 mode: Task flag : Status",
    0x80: "CIO / TR / CPU Bus Link / Auxiliary : Word contents",
    0x81: "Timer/Counter : PV",
    0x82: "DM : Word contents",
    0x84: "Step : Step timer PV",
    0x85: "Forced status : Word contents",
    0x89: "CS1 mode: Timer/Counter : PV",
    0x9C: "Register : Register contents / Current bank no. of expansion DM",
    0xA0: "CS1 mode: Expansion DM : Word contents, bank E0",
    0xB0: "CS1 mode: CIO Area : Word contents",
    0xB1: "CS1 mode: Work Area : Word contents",
    0xB2: "CS1 mode: Holding Bit Area : Word contents",
    0xB3: "CS1 mode: Auxiliary Bit Area : Word contents",
    0xDC: "CS1 mode: Index register : Register contents",
    0xDD: "Interrupt status : Scheduled interrupt interval",
}

#: 强制置位 / 复位的规格码（`omron.set_reset_specification`）
FORCE_SPECIFICATIONS: dict[int, str] = {
    0x0000: "Force-reset (OFF)",
    0x0001: "Force-set (ON)",
    0x8000: "Forced status released and bit turned OFF (0)",
    0x8001: "Forced status released and bit turned ON (1)",
    0xFFFF: "Forced status released",
}

#: 运行模式码（`omron.mode_code`）
MODE_CODES: dict[int, str] = {
    0x00: "PROGRAM mode",
    0x01: "DEBUG mode",
    0x02: "MONITOR mode",
    0x04: "RUN mode",
}

#: 包装层命令（`omron.tcp.command`）
TCP_COMMANDS: dict[int, str] = {
    framing.TCP_NODE_ADDRESS_SEND: "Node Address Data Send (Client to Server)",
    framing.TCP_NODE_ADDRESS_REPLY: "Node Address Data Send (Server to Client)",
    framing.TCP_FRAME_SEND: "Frame Send",
    framing.TCP_FRAME_SEND_ERROR: "Frame Send Error Notification",
    framing.TCP_CONNECTION_CONFIRM: "Connection Confirmation",
}

#: 包装层错误码（`omron.tcp.error_code`）
TCP_ERRORS: dict[int, str] = {
    0x00000000: "Normal",
    0x00000001: "The header is not 'FINS'",
    0x00000002: "The data length is too long",
    0x00000003: "The command is not supported",
    0x00000020: "All connections are in use",
    0x00000021: "The specified node is already connected",
    0x00000022: "Attempt to access a protected node from an unspecified address",
    0x00000023: "The client FINS node address is out of range",
    0x00000024: "The same FINS node address is used by client and server",
    0x00000025: "All the node addresses available for allocation have been used",
}

#: 这些字段是「地址 / 计数」一类的标量，预览时顺带把名字表里的含义注出来
_NAMED_FIELDS: dict[str, dict[int, str]] = {
    "area": MEMORY_AREAS,
    "src_area": MEMORY_AREAS,
    "dst_area": MEMORY_AREAS,
    "mode": MODE_CODES,
}

#: 应答里带结束码的服务，异常判定的依据就是它非零。
#: FINS 没有 Modbus 那种「功能码 + 异常码」的第二条通道。
END_CODE_FIELD = "end_code"


def _format(value: Any) -> str:
    """把解码出的取值格式化成显示用的一行。"""
    if isinstance(value, bytes):
        return value.hex(" ")
    if isinstance(value, list):
        return ", ".join(_format(item) for item in value)
    return str(value)


def _named(name: str, value: Any) -> str:
    """给地址 / 模式这类字段附上值表里的名字。"""
    table = _NAMED_FIELDS.get(name)
    if table is not None and isinstance(value, int):
        label = table.get(value)
        if label is not None:
            return f"{value} ({label})"
    return _format(value)


def _decode_fields(
    layout: Layout, data: bytes, direction: str, layout_name: str
) -> tuple[list[FrameField], str | None]:
    """按布局解字段；解不出时返回空列表与失败原因。

    ⚠️ 尾缀段（「剩余字节全是数据」那一段）不走内核的 decoder：定长部分解完
    之后，剩下的字节整段归给它。这与 tshark 的做法一致 —— 这些服务的数据
    长度根本不在应答帧里（`layouts.py` 模块 docstring 的那一节）。
    """
    fields = layout.request if direction == "request" else layout.response
    tail = get_tails(layout_name)[0 if direction == "request" else 1]
    if tail is None:
        try:
            values = decode(fields, data)
        except DecodeError as exc:
            return [], str(exc)
    else:
        fixed = _drop_tail(fields, tail.name)
        size = fixed_size(fixed)
        if len(data) < size:
            return [], f"数据不足：定长部分需要 {size} 字节，实际 {len(data)} 字节"
        try:
            values = decode(fixed, data)
        except DecodeError as exc:
            return [], str(exc)
        values[tail.name] = data[size:]
    return [
        FrameField(name=name, value=_named(name, value)) for name, value in values.items()
    ], None


def _drop_tail(fields: tuple[Field, ...], name: str) -> tuple[Field, ...]:
    """去掉尾缀段字段，只留定长部分。"""
    return tuple(field for field in fields if field.name != name)


def _address_fields(parsed: dict[str, object]) -> list[FrameField]:
    """网络 / 节点 / 单元三段地址的展示。"""
    return [
        FrameField("目的地址", f"{parsed['dna']}.{parsed['da1']}.{parsed['da2']}"),
        FrameField("源地址", f"{parsed['sna']}.{parsed['sa1']}.{parsed['sa2']}"),
        FrameField("服务标识 SID", str(parsed["sid"])),
    ]


def inspect_frame(
    layout: Layout, payload: bytes, direction: str, layout_name: str
) -> FrameView:
    """解析一帧 FINS（裸消息或 FINS/TCP 包装都认）。

    解析失败（magic 与长度字段对不上、消息头不足 12 字节）不抛错，返回只含
    失败原因的 FrameView —— 畸形帧本就是数据集的一部分。
    """
    try:
        parsed = framing.parse_frame(payload)
    except ValueError as exc:
        return FrameView(summary=f"解析失败：{exc}")

    fields: list[FrameField] = []
    command = parsed["command"]

    if parsed["wrapped"]:
        tcp_command = int(parsed["tcp_command"] or 0)
        tcp_error = int(parsed["tcp_error"] or 0)
        fields.extend(
            [
                FrameField("包装层命令", f"0x{tcp_command:X} ({TCP_COMMANDS.get(tcp_command, '未知命令')})"),
                FrameField("包装层长度", str(parsed["tcp_length"])),
                FrameField(
                    "包装层错误码",
                    f"0x{tcp_error:X} ({TCP_ERRORS.get(tcp_error, '未知错误')})",
                ),
            ]
        )
        if parsed["client"] is not None:
            fields.append(FrameField("客户端节点", f"0x{int(parsed['client']) & 0xFF:02X}"))
        if parsed["server"] is not None:
            fields.append(FrameField("服务器节点", f"0x{int(parsed['server']) & 0xFF:02X}"))

    if command is None:
        # 纯包装层控制报文（连接建立 / 确认 / 错误通知）：没有消息层可解
        tcp_command = int(parsed["tcp_command"] or 0)
        return FrameView(
            summary=f"FINS/TCP {TCP_COMMANDS.get(tcp_command, '未知命令')}",
            fields=tuple(fields),
        )

    icf = int(parsed["icf"] or 0)
    service = int(command)
    summary = f"FINS {SERVICE_NAMES.get(service, '未知服务')}"
    fields.extend(
        [
            FrameField("ICF", f"0x{icf:02X}（{'应答' if icf & framing.ICF_DTB else '请求'}）"),
            FrameField("GCT", str(parsed["gct"])),
        ]
    )
    fields.extend(_address_fields(parsed))
    fields.append(FrameField("服务码", f"0x{service:04X}"))

    data = bytes(parsed["data"])
    # 方向按调用方给的 `direction` 判（它同时决定用哪一侧的布局）；
    # ICF 的应答位只在展示里注出来，不参与分派 —— 两者本仓总是一致
    is_response = direction == "response"
    end_code = 0
    if is_response and len(data) >= 2:
        end_code = int.from_bytes(data[:2], "big")
        fields.append(
            FrameField("结束码", f"0x{end_code:04X} ({RESPONSE_CODES.get(end_code, '未知结束码')})")
        )
    decoded, error = _decode_fields(layout, data, direction, layout_name)
    fields.extend(decoded)
    if error and data:
        summary = f"{summary}（字段解析失败：{error}）"
    return FrameView(
        summary=summary,
        fields=tuple(fields),
        is_exception=is_response and end_code != 0,
        exception_code=end_code if (is_response and end_code != 0) else None,
    )
