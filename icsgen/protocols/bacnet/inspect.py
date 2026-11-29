"""BACnet/IP 帧的预览解析。

预览页要展示「BVLC 功能码 / NPDU 控制 / APDU 类型 / 服务码 / tagged value
参数」，这些是协议知识，留在协议层而不是 Web 层。

三条口径：

· **名字按 tshark 的原文**。服务码与 BVLC 功能码的显示名都取自本机 tshark
  4.4 的解码文本（`readProperty`、`Register-Foreign-Device`），不是自己起的
  外号 —— 预览与抓包工具不一致会让人怀疑帧有问题。
· **对象标识符拆成「类型 / 实例」**。线上是一个 32 位数（高 10 位类型、
  低 22 位实例），原样打印成十进制没人读得懂，而 tshark 也是拆开除的。
  与 REAL 同一个口径：依据是它前面那个标签字节，不是字段名。
· **REAL 按浮点显示**。4 字节 `bytes` 字段光看十六进制看不出它是 50.0；
  认出它是 Real 的依据是**前一个字节的标签**（应用标签 4 = REAL，0x44），
  不靠字段名 —— 字段名是布局里的写法，标签才是线上的事实。
  端序与 `framing.real_bytes` 一致（最高位字节在前，与真帧同口径）。
"""

from __future__ import annotations

import struct
from typing import Any

from ...codec.decoder import DecodeError, decode
from ...codec.fields import Layout
from ..base import BuildContext, FrameField, FrameView
from . import framing

#: 确认服务的显示名（本机 tshark 4.4 对服务码 0..31 逐条探出来的 `Service Choice:` 原文）
CONFIRMED_SERVICE_NAMES: dict[int, str] = {
    0: "acknowledgeAlarm",
    1: "confirmedCOVNotification",
    2: "confirmedEventNotification",
    3: "getAlarmSummary",
    4: "getEnrollmentSummary",
    5: "subscribeCOV",
    6: "atomicReadFile",
    7: "atomicWriteFile",
    8: "addListElement",
    9: "removeListElement",
    10: "createObject",
    11: "deleteObject",
    12: "readProperty",
    13: "readPropertyConditional",
    14: "readPropertyMultiple",
    15: "writeProperty",
    16: "writePropertyMultiple",
    17: "deviceCommunicationControl",
    18: "confirmedPrivateTransfer",
    19: "confirmedTextMessage",
    20: "reinitializeDevice",
    21: "vtOpen",
    22: "vtClose",
    23: "vtData",
    24: "authenticate",
    25: "requestKey",
    26: "readRange",
    27: "lifeSafetyOperation",
    28: "subscribeCOVProperty",
    29: "getEventInformation",
    30: "subscribeCovPropertyMultiple",
    31: "confirmedCovNotificationMultiple",
}

#: 非确认服务的显示名（与确认服务是**两套编号**，按 APDU 类型区分；
#: 同样逐条探过 tshark，15 及以上报 `unknown service`，本表不列）
UNCONFIRMED_SERVICE_NAMES: dict[int, str] = {
    0: "i-Am",
    1: "i-Have",
    2: "unconfirmedCOVNotification",
    3: "unconfirmedEventNotification",
    4: "unconfirmedPrivateTransfer",
    5: "unconfirmedTextMessage",
    6: "timeSynchronization",
    7: "who-Has",
    8: "who-Is",
    9: "utcTimeSynchronization",
    10: "writeGroup",
    11: "unconfirmedCovNotificationMultiple",
    12: "unconfirmedAuditNotification",
    13: "who-am-I",
    14: "you-are",
}

#: APDU 类型的显示名（tshark `-V` 里 `APDU Type: xxx (N)` 的原文）
APDU_TYPE_NAMES: dict[int, str] = {
    framing.APDU_CONFIRMED: "Confirmed-REQ",
    framing.APDU_UNCONFIRMED: "Unconfirmed-REQ",
    framing.APDU_SIMPLE_ACK: "Simple-ACK",
    framing.APDU_COMPLEX_ACK: "Complex-ACK",
    framing.APDU_SEGMENT_ACK: "Segment-ACK",
    framing.APDU_ERROR: "Error",
    framing.APDU_REJECT: "Reject",
}

#: 错误类的显示名（BACnetErrorClass 只有八个取值，tshark 全解得出）
ERROR_CLASS_NAMES: dict[int, str] = {
    0: "device",
    1: "object",
    2: "property",
    3: "resources",
    4: "security",
    5: "services",
    6: "vt",
    7: "communication",
}

#: 错误码的显示名（BACnetError 有上百个取值，只列本仓会产出的、
#: 以及抓包里真出现过的；名字同样取自 tshark 的 `Error Code:` 原文。
#: ⚠️ 51 往后的那些在 tshark 里属于 Abort / Reject 的另一套枚举，不混进来）
ERROR_CODE_NAMES: dict[int, str] = {
    0: "other",
    5: "file-access-denied",
    7: "inconsistent-parameters",
    9: "invalid-data-type",
    13: "invalid-parameter-data-type",
    16: "missing-required-parameter",
    25: "operational-problem",
    26: "password-failure",
    27: "read-access-denied",
    29: "service-request-denied",
    30: "timeout",
    31: "unknown-object",
    32: "unknown-property",
    37: "value-out-of-range",
    40: "write-access-denied",
    42: "invalid-array-index",
    45: "optional-functionality-not-supported",
    50: "property-is-not-an-array",
}


def _format(name: str, value: Any, previous: Any) -> str:
    """把解码出的取值格式化成显示用的一行。

    ``previous`` 是同一布局里前一个字段的取值 —— 判断「这 4 字节是
    REAL 还是对象标识符」要用得到它前面的标签字节：布局里的字段名是写法
    （readPropertyMultiple 的应答里那个 oid 就叫 ``value_1``），线上的
    标签字节才是事实。
    """
    if isinstance(value, int) and previous in _OID_TAGS:
        object_type, instance = framing.split_object_identifier(value)
        return f"类型 {object_type} / 实例 {instance}"
    if isinstance(value, bytes):
        if len(value) == 4 and (name.endswith("_ip") or name.endswith("_mask")):
            # BDT 表项里的地址与掩码：tshark 也是按点分四段显示的，
            # 只给十六进制会让人自己去算 0xc0a80001 是哪个子网
            return f"{'.'.join(str(byte) for byte in value)}（{value.hex(' ')}）"
        if len(value) == 4 and previous == _REAL_TAG:
            try:
                # 与 `framing.real_bytes` 同一个端序：语料的 REAL 是最高位字节在前
                return f"{value.hex(' ')} = {struct.unpack('>f', value)[0]:.6g}"
            except struct.error:
                pass
        return value.hex(" ")
    if isinstance(value, list):
        return ", ".join(str(item) for item in value)
    return str(value)


#: 应用标签 4（REAL）的标签字节 —— 与 `layouts.TAG_REAL` 同一个字节，
#: 这里独立写一次是因为预览只认线上编码，不引布局层的语义名
_REAL_TAG = 0x44

#: 携带 BACnetObjectIdentifier 的标签字节：上下文标签 0 / 2 的 4 字节形式
#: （readProperty 的对象与 who-Has 的对象）与应用标签 12（非确认服务与
#: 应答里的对象）。三种线上都是「高 10 位类型 + 低 22 位实例」的 32 位数，
#: 与 `layouts.TAG_OBJECT_ID` / `TAG_UINT32_2` / `TAG_APP_OBJECT_ID` 逐一对应。
_OID_TAGS = frozenset({0x0C, 0x2C, 0xC4})


def _decode_fields(
    layout: Layout, data: bytes, direction: str
) -> tuple[list[FrameField], dict[str, Any], str | None]:
    """按布局解服务参数，返回显示字段、原值字典与失败原因。

    原值字典是给预览自己用的（比如看链路管理应答的结果码是不是非 0）——
    显示字段里的值已经格式化成中文行了，拿它反推数字是第二个事实源。
    """
    fields = layout.request if direction == "request" else layout.response
    if not fields:
        return [], {}, None
    try:
        values = decode(fields, data)
    except DecodeError as exc:
        return [], {}, str(exc)
    out: list[FrameField] = []
    previous: Any = None
    for name, value in values.items():
        out.append(FrameField(name=name, value=_format(name, value, previous)))
        previous = value
    return out, values, None


def _npdu_fields(parsed: dict[str, Any]) -> list[FrameField]:
    """NPDU 层的字段：控制位与（路由形式才有的）网络说明符、Hop Count。"""
    control = int(parsed["npdu_control"])
    flags = [
        "期望应答" if parsed["expecting_reply"] else None,
        "带目标网络" if control & framing.NPDU_DESTINATION else None,
        "带源网络" if control & framing.NPDU_SOURCE else None,
        "无地址说明符" if not control & 0x28 else None,
    ]
    fields = [
        FrameField("NPDU 版本", str(parsed["npdu_version"])),
        FrameField(
            "NPDU 控制",
            f"0x{control:02X}（{'、'.join(f for f in flags if f)}）",
        ),
    ]
    if parsed["destination_network"] is not None:
        fields.append(
            FrameField(
                "目标网络",
                _network_text(
                    int(parsed["destination_network"]), bytes(parsed["destination_address"])
                ),
            )
        )
    if parsed["source_network"] is not None:
        fields.append(
            FrameField(
                "源网络",
                _network_text(int(parsed["source_network"]), bytes(parsed["source_address"])),
            )
        )
    if parsed["hop_count"] is not None:
        fields.append(FrameField("Hop Count", str(parsed["hop_count"])))
    return fields


def _network_text(network: int, address: bytes) -> str:
    """网络号 + 可选的地址字节。0xFFFF 是真帧里「整个互联网」的写法。"""
    text = str(network)
    if network == framing.GLOBAL_NETWORK:
        text += "（0xFFFF=全局广播）"
    if address:
        text += f" / 地址 {address.hex(' ')}"
    return text


def _result_view(
    summary: str, fields: list[FrameField], data: bytes
) -> FrameView:
    """BVLC-Result：2 字节结果码 + 它在 tshark 值表里的名字。

    非 0 就是 NAK，与错误类/码那套是两回事 —— 这一层还没有 APDU。
    """
    if len(data) < 2:
        return FrameView(summary=f"{summary}（字段解析失败：结果码被截断）", fields=tuple(fields))
    code = int.from_bytes(data[:2], "big")
    name = framing.BVLC_RESULTS.get(code, "未知结果码")
    fields.append(FrameField("结果", f"0x{code:04X} {name}"))
    return FrameView(
        summary=f"{summary} {name}",
        fields=tuple(fields),
        is_exception=bool(code),
        exception_code=code if code else None,
    )


def inspect_frame(
    layout: Layout, payload: bytes, ctx: BuildContext, direction: str
) -> FrameView:
    """解析一帧 BACnet/IP 请求或应答。

    解析失败（magic 不符、BVLC 长度与内容对不上、APDU 类型未知）不抛错，
    返回只含失败原因的 FrameView —— 畸形帧本就是数据集的一部分。
    """
    try:
        parsed = framing.parse_frame(payload)
    except ValueError as exc:
        return FrameView(summary=f"解析失败：{exc}")

    function = int(parsed["bvlc_function"])
    function_name = framing.BVLC_FUNCTIONS.get(function, "未知功能码")
    fields: list[FrameField] = [
        FrameField("BVLC 功能", f"0x{function:02X} {function_name}"),
        FrameField("BVLC 长度", str(parsed["bvlc_length"])),
    ]

    if not parsed["has_npdu"]:
        # 链路管理报文：BVLC 头之后直接是结果码 / TTL / 表项，没有 APDU
        data = bytes(parsed["management_data"])
        summary = f"BACnet {function_name}"
        fields.append(FrameField("管理载荷", data.hex(" ") if data else "无"))
        if function == framing.BVLC_RESULT:
            # BVLC-Result 的载荷恒为 2 字节结果码，与「它在应答哪个操作」无关 ——
            # 按结果码自己解。拿场景那一侧的布局去解会错位：Read-BDT 的应答
            # 布局是 BDT 表项，而它的拒绝形式正是一条 BVLC-Result
            return _result_view(summary, fields, data)
        decoded, values, error = _decode_fields(layout, data, direction)
        if error:
            summary = f"{summary}（字段解析失败：{error}）"
        result = values.get("result")
        code = int(result) if isinstance(result, int) else None
        return FrameView(
            summary=summary,
            fields=tuple(fields + decoded),
            is_exception=bool(code),
            exception_code=code if code else None,
        )

    if parsed["origin_ip"]:
        origin = ".".join(str(byte) for byte in bytes(parsed["origin_ip"]))
        fields.append(FrameField("原始广播地址", f"{origin}:{parsed['origin_port']}"))
    fields.extend(_npdu_fields(parsed))

    apdu_type = int(parsed["apdu_type"])
    service = parsed["service"]
    fields.append(FrameField("APDU 类型", APDU_TYPE_NAMES.get(apdu_type, f"0x{apdu_type:02X}")))
    if parsed["max_apdu"] is not None:
        fields.append(FrameField("最大 APDU 尺寸", f"0x{int(parsed['max_apdu']):02X}"))
    if parsed["invoke_id"] is not None:
        fields.append(FrameField("Invoke ID", str(parsed["invoke_id"])))
    if apdu_type == framing.APDU_SEGMENT_ACK:
        # 分段确认不带服务码，它只说「这一段的序号是 N」（路由器抓包里的形式）
        return FrameView(
            summary="BACnet Segment-ACK",
            fields=tuple(fields + [FrameField("序列号", str(parsed["sequence_number"]))]),
        )
    if apdu_type == framing.APDU_UNCONFIRMED:
        service_name = UNCONFIRMED_SERVICE_NAMES.get(int(service or 0), "未知服务")
    else:
        service_name = CONFIRMED_SERVICE_NAMES.get(int(service or 0), "未知服务")
    fields.append(FrameField("服务", f"{service} {service_name}"))

    body = bytes(parsed["params"])
    is_exception = apdu_type == framing.APDU_ERROR
    exception_code: int | None = None
    if is_exception:
        error_class = parsed.get("error_class")
        error_code = parsed.get("error_code")
        is_exception = error_class is not None
        if error_class is not None:
            class_name = ERROR_CLASS_NAMES.get(int(error_class), "未知错误类")
            fields.append(FrameField("错误类", f"{error_class} {class_name}"))
        if error_code is not None:
            code_name = ERROR_CODE_NAMES.get(int(error_code), "未知错误码")
            fields.append(FrameField("错误码", f"{error_code} {code_name}"))
            exception_code = int(error_code)
    elif apdu_type == framing.APDU_REJECT:
        is_exception = True
        reason = parsed.get("reject_reason")
        fields.append(FrameField("拒绝原因", str(reason)))
        exception_code = int(reason) if reason is not None else None

    # 简单应答与拒绝应答没有服务参数；错误应答的参数是那两个枚举，
    # 已经在上面单独显示过 —— 拿布局去解它们只会得出一句「解不出来」
    skip_body = apdu_type in (framing.APDU_SIMPLE_ACK, framing.APDU_ERROR, framing.APDU_REJECT)
    summary = f"BACnet {service_name}"
    decoded: list[FrameField] = []
    if not skip_body:
        decoded, _values, error = _decode_fields(layout, body, direction)
        if error:
            summary = f"{summary}（字段解析失败：{error}）"
    return FrameView(
        summary=summary,
        fields=tuple(fields + decoded),
        is_exception=is_exception,
        exception_code=exception_code,
    )
