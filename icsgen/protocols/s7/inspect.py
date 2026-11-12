"""S7comm 帧的协议级解析：把裸帧拆成 TPKT / COTP / S7 头 / 参数块 / 数据块。

解析失败（帧被截断、协议标识不对、长度字段撒谎）一律返回只含失败原因的
FrameView —— 字段一个都不给。畸形帧本就是数据集的一部分，预览不该因此
失败；而**编造出来的字段**比没有字段更坏（它会让预览看起来解析成功了）。

口径与 P2 的 ENIP 解析一致（`icsgen/protocols/enip/inspect.py`）：失败时
`fields` 为空，摘要说清原因。
"""

from __future__ import annotations

from ..base import BuildContext, FrameField, FrameView
from . import iso, s7
from .item import parse_item
from .layouts import S7Layout


def _hex(value: bytes) -> str:
    """字节串 → 十六进制显示。"""
    return value.hex(" ")


def _parse_data_items(data: bytes) -> list[FrameField]:
    """数据块里的数据项 —— 返回码(1) + 传输尺寸(1) + 长度(2) + 载荷。

    长度单位随传输尺寸分档（snap7 的两处解析器一致的那一档，见
    `s7.BYTE_LENGTH_TRANSPORT_SIZES`）：按字节计长的尺寸直接取长度，
    其余按位计（长度 ÷ 8 得字节数）。

    ⚠️ 奇数长度的载荷**后面**可能跟一个 `0x00` 填充字节（项间补零、最后一项
    不补）—— 补零字节只在**还有下一项**时才有，故只在剩余字节多于填充本身
    时才吃掉它。
    """
    fields: list[FrameField] = []
    offset = 0
    index = 0
    while offset + 4 <= len(data):
        return_code = data[offset]
        transport_size = data[offset + 1]
        length = int.from_bytes(data[offset + 2 : offset + 4], "big")
        byte_sized = transport_size in s7.BYTE_LENGTH_TRANSPORT_SIZES
        size = length if byte_sized else length // 8
        offset += 4
        payload = data[offset : offset + size]
        offset += size
        if size % 2 != 0 and len(data) - offset > 0:
            # 项间补零（最后一项不补）—— 只在后面还有字节时吃掉它
            offset += 1
        index += 1
        code_name = s7.RETURN_CODES.get(return_code, "未知")
        fields.append(
            FrameField(
                f"数据项 {index}",
                f"返回码 0x{return_code:02X}（{code_name}）"
                f" 传输尺寸 0x{transport_size:02X}"
                f" 长度 {length} 载荷 {_hex(payload)}",
            )
        )
    return fields


def _parse_userdata_parameter(parameter: bytes, direction: str) -> list[FrameField]:
    """USERDATA 的参数块 —— 「UC」形式。

    请求是 8 字节（`00 01 12 04 11 4X 子功能 引用`），应答是 12 字节
    （末尾两字节是错误码，高字节在前）—— 见 `s7.py` 的模块 docstring。
    """
    fields: list[FrameField] = []
    if len(parameter) < 8:
        return [FrameField("USERDATA 参数块", _hex(parameter))]
    type_group = parameter[5]
    group = type_group & 0x0F
    subfunction = parameter[6]
    group_name = s7.USERDATA_GROUPS.get(group, "未知组")
    sub_name = s7.USERDATA_SUBFUNCTIONS.get(group, {}).get(subfunction, "未知子功能")
    fields.append(
        FrameField("USERDATA 组", f"0x{group:02X}（{group_name}）"),
    )
    fields.append(
        FrameField("USERDATA 子功能", f"0x{subfunction:02X}（{sub_name}）"),
    )
    if direction == "response" and len(parameter) >= 12:
        error_code = int.from_bytes(parameter[10:12], "big")
        fields.append(FrameField("错误码", f"0x{error_code:04X}"))
    return fields


def _parse_job_parameter(parameter: bytes) -> list[FrameField]:
    """Job 层的参数块 —— 首字节是功能码。

    变量规格类功能码（0x04 / 0x05）的第二字节是**项数**，其余字节是请求项
    （每项 12 字节）—— 逐项解出来报区域、传输尺寸、个数与地址。
    """
    fields: list[FrameField] = []
    if not parameter:
        return fields
    function = parameter[0]
    fields.append(
        FrameField(
            "功能码",
            f"0x{function:02X}（{s7.FUNCTIONS.get(function, '未知功能码')}）",
        )
    )
    if function in s7.VARIABLE_SPEC_FUNCTIONS and len(parameter) >= 2:
        item_count = parameter[1]
        fields.append(FrameField("项数", str(item_count)))
        items = parameter[2:]
        for index in range(item_count):
            start = index * 12
            chunk = items[start : start + 12]
            if len(chunk) < 12:
                break
            try:
                item = parse_item(chunk)
            except ValueError:
                break
            fields.append(
                FrameField(
                    f"请求项 {index + 1}",
                    f"区域 0x{item['area']:02X}"
                    f" 传输尺寸 0x{item['transport_size']:02X}"
                    f" 个数 {item['count']}"
                    f" DB {item['db']}"
                    f" 地址 {item['address']}",
                )
            )
    return fields


def inspect_frame(
    layout: S7Layout, payload: bytes, ctx: BuildContext, direction: str
) -> FrameView:
    """解析一帧 S7comm 请求或响应。

    `layout` 用来定位这个操作名的字段布局 —— 但**帧的实际结构由头里的
    rosctr 与长度字段决定**：同一个操作名在异常变体下的帧结构会变（Job 的
    异常应答是裸 ACK，参数块与数据块皆空），布局只是一份参考。

    解析失败不抛错，返回只含失败原因的 FrameView（`fields` 为空）。
    """
    try:
        _, cotp_payload = iso.parse_tpkt(payload)
        _, body = iso.parse_cotp_dt(cotp_payload)
        header = s7.parse_header(body)
    except ValueError as exc:
        return FrameView(summary=f"解析失败：{exc}")

    rosctr = header["rosctr"]
    rest = body[header["header_len"] :]
    parlg = header["parlg"]
    datlg = header["datlg"]
    if len(rest) < parlg + datlg:
        return FrameView(
            summary=(
                f"解析失败：S7 报文被截断（参数块 {parlg} 字节 + 数据块 "
                f"{datlg} 字节，实际只剩 {len(rest)} 字节）"
            )
        )
    parameter = rest[:parlg]
    data = rest[parlg : parlg + datlg]

    fields = [
        FrameField("PDU 类型", f"0x{rosctr:02X}（{s7.ROSCTR_NAMES[rosctr]}）"),
        FrameField("PDU 引用", str(header["pduref"])),
        FrameField("参数块长度", str(parlg)),
        FrameField("数据块长度", str(datlg)),
    ]
    if rosctr in (s7.ROSCTR_ACK, s7.ROSCTR_ACK_DATA):
        fields.append(FrameField("错误类", f"0x{header['errcls']:02X}"))
        fields.append(FrameField("错误码", f"0x{header['errcod']:02X}"))

    if rosctr == s7.ROSCTR_USERDATA:
        fields.extend(_parse_userdata_parameter(parameter, direction))
    else:
        fields.extend(_parse_job_parameter(parameter))
    fields.extend(_parse_data_items(data))

    is_exception = rosctr in (s7.ROSCTR_ACK, s7.ROSCTR_ACK_DATA) and (
        header["errcls"] != 0 or header["errcod"] != 0
    )
    summary = f"S7 {s7.ROSCTR_NAMES[rosctr]} 帧"
    if is_exception:
        summary += f"（错误类 0x{header['errcls']:02X} 错误码 0x{header['errcod']:02X}）"
    return FrameView(
        summary=summary,
        fields=tuple(fields),
        is_exception=is_exception,
        exception_code=(header["errcls"] << 8) | header["errcod"] if is_exception else None,
    )
