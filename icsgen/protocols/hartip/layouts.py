"""HART-IP 的命令数据布局。

布局描述**透明段里 command 与 word_count 之后**的那段数据。请求侧就是命令
参数；应答侧的前两字节**永远**是 response_code 与 device_status（线上它们是
data 的一部分，`word_count` 把它们算在内）—— 这一点与 FINS 的结束码同构，
与 Modbus 的「功能码 | 0x80 + 单字节异常码」不同：HART 的应答永远带状态两字节，
正常与否只看 response_code 是否为零。

⚠️ **word_count 不在布局里**：它由 :func:`framing.build_pass_through` 按
`len(payload)` 写。于是布局的单边长度就是这条命令在这份数据集里的
word_count，一个字节都不能差 —— 差了的帧本仓仍自洽（长度与内容一致），
但字段会被 tshark 整体错位读出来。

## 每个形状是怎么问出来的

字段宽度不是从 HART 规范抄的，是**问 tshark 4.4 问出来的**：给每条命令填
0x30 起逐字节递增的标记值，构造定形帧喂给 tshark，从分解树里每个字段的
取值反推它的宽度与位置（`0x3132` 这种取值直接暴露「这是一字节段的第二个
字节」）。这套形状同时是「零告警」的形状 —— 覆盖抓包
（datasets/pcap-samples/wireshark-tests/hartip_coverage.pcap）里同一命令
往往有 5 / 8 / 11 字节好几种长度，短的那些 tshark 一律退化
成一个 ``Payload`` 字段，只有实抓/覆盖抓包里**被完整分解**的那个长度才是
本仓该产出的。

两处与直觉不符，都是这么问出来的：

  · **命令 0 的 Configuration Change Counter 占 2 字节**，而命令 38 里同名字段
    也占 2 字节；命令 0 的 Expanded Device Type 只占 2 字节（HART 规范里
    「设备类型 + 厂商 ID」共 2 字节，dissector 把厂商 ID 单独又给了 2 字节）。
  · **命令 9 的槽位是 8 字节一格**（变量号 1 + 分类 1 + 单位 1 + 值 4 + 状态 1），
    首槽后面还挂一个 4 字节的 ``Slot0 Data TimeStamp``，所以 1/2/3/4 槽的
    word_count 依次是 15 / 23 / 31 / 39。本仓只产 4 槽那一种（39）——
    槽数不在帧里，它由 word_count 反推，声明式布局装不下这种「剩余字节
    按 8 对齐铺满」的形态，与 FINS 的 0x0501 只认 94 字节那一种同处理。

⚠️ **HART 的 4 字节浮点按位模式建模成 uint32**：内核的
``FIELD_SIZES`` 没有浮点类型。缺省值取**有意义的**位模式
（0x40800000 = 4.0 mA、0x42480000 = 50.0 %），边界上界同理取 255.0 的
位模式 0x437F0000 —— 顶到 0xFFFFFFFF 会让 tshark 念出 ``NaN``，那不是一个
可解释的边界，而是一个坏传感器。
"""

from __future__ import annotations

from icsgen.codec.fields import Field, Layout

#: 应答打头的两字节：命令未执行成功时 response_code 非零
ResponseCode = Field("response_code", "uint8", default=0x00)
#: 连续设备状态字节。真帧（Rosemount 3051 经 wihartgw 网关）恒回 0xD0，
#: 但 Wireshark 不解它的任何一位（`hart_ip.pt.device_status` 是裸 uint8），
#: 故本仓正常应答回 0x00（无状态位置位），边界变体顶到 0xFF
DeviceStatus = Field("device_status", "uint8", default=0x00)

#: 透明段里所有应答的公共前缀
_RSP_HEAD = (ResponseCode, DeviceStatus)

# ---- 会话层（message_id 0 / 1 / 2）与错误报文 --------------------------

#: Session Initiate 的体：主站类型 1 字节 + 不活动超时 4 字节。
#: ⚠️ 体必须正好 5 字节 —— 2/4/6 字节的体 tshark 不报错，但它退化成
#: 一整段 ``Message Data``，会话字段就再也念不出来了。
SESSION_INITIATE = Layout(
    request=(
        Field("host_type", "uint8", default=0x01),
        Field("inactivity_close_timer", "uint32", default=30000),
    ),
    response=(
        Field("host_type", "uint8", default=0x01),
        Field("inactivity_close_timer", "uint32", default=60000),
    ),
)

#: Keep Alive / Session Close 的体恒空。带体（在 msg_length 之内）会让
#: tshark 给 Warning/Unexpected message body，实测覆盖抓包里有 4 条
EMPTY = Layout(request=(), response=())

#: 会话层错误报文的体：1 字节 error_code（0 会话已关、1 主站不可用、2 服务不可用）
ERROR_BODY = Layout(
    request=(Field("error_code", "uint8", default=0x00),),
    response=(Field("error_code", "uint8", default=0x00),),
)

# ---- 通用命令（0 / 1 / 2 / 3 / 8 / 9 / 12 / 13）------------------------

#: 命令 0 读出设备类型：应答 22 字节数据（+ 状态两字节 = word_count 24）
READ_DEVICE_TYPE = Layout(
    request=(),
    response=_RSP_HEAD
    + (
        Field("expansion_code", "uint8", default=0xFE),
        Field("device_type", "uint16", default=0x264E),
        Field("min_request_preambles", "uint8", default=0x05),
        Field("universal_revision", "uint8", default=0x07),
        Field("device_revision", "uint8", default=0x01),
        Field("software_revision", "uint8", default=0x0E),
        Field("hardware_revision", "uint8", default=0x0C),
        Field("status_flags", "uint8", default=0x00),
        Field("device_id", "bytes", count=3, default=b"\x00\x00\xd2"),
        Field("min_response_preambles", "uint8", default=0x05),
        Field("max_device_variables", "uint8", default=0x02),
        Field("configuration_change_counter", "uint16", default=0x0002),
        Field("extended_device_status", "uint8", default=0xD0),
        Field("manufacturer_id", "uint16", default=0x0026),
        Field("private_label", "uint16", default=0x0026),
        Field("device_profile", "uint8", default=0x84),
    ),
)

#: 命令 1 读主变量：单位 1 字节 + 浮点值 4 字节
READ_PRIMARY_VARIABLE = Layout(
    request=(),
    response=_RSP_HEAD
    + (
        Field("pv_units", "uint8", default=0x03),
        Field("pv", "uint32", default=0x42480000),  # 50.0
    ),
)

#: 命令 2 读环路电流与百分比量程：两个浮点
READ_LOOP_CURRENT = Layout(
    request=(),
    response=_RSP_HEAD
    + (
        Field("pv_loop_current", "uint32", default=0x40800000),  # 4.0 mA
        Field("pv_percent_range", "uint32", default=0x42480000),  # 50.0 %
    ),
)

#: 命令 3 读四个动态变量：电流 + 四组（单位 + 值）
READ_DYNAMIC_VARIABLES = Layout(
    request=(),
    response=_RSP_HEAD
    + (
        Field("pv_loop_current", "uint32", default=0x40800000),
        Field("pv_units", "uint8", default=0x03),
        Field("pv", "uint32", default=0x42480000),
        Field("sv_units", "uint8", default=0x03),
        Field("sv", "uint32", default=0x42480000),
        Field("tv_units", "uint8", default=0x1F),
        Field("tv", "uint32", default=0x41200000),
        Field("qv_units", "uint8", default=0x1F),
        Field("qv", "uint32", default=0x41200000),
    ),
)

#: 命令 6 写轮询地址：请求与应答同形（地址 1 字节 + 环路电流模式 1 字节）
WRITE_POLL_ADDRESS = Layout(
    request=(
        Field("poll_address", "uint8", default=0x00),
        Field("loop_current_mode", "uint8", default=0x04),
    ),
    response=_RSP_HEAD
    + (
        Field("poll_address", "uint8", default=0x00),
        Field("loop_current_mode", "uint8", default=0x04),
    ),
)

#: 命令 7 设环路电流模式：请求只有 1 字节模式码（tshark 不解命令 7 的请求，
#: 给它一个 ``Payload``）；应答按命令 6 那一张表解出轮询地址 + 模式码两字节
SET_BURST_MODE = Layout(
    request=(Field("loop_current_mode", "uint8", default=0x04),),
    response=_RSP_HEAD
    + (
        Field("poll_address", "uint8", default=0x00),
        Field("loop_current_mode", "uint8", default=0x04),
    ),
)

#: 命令 8 读四个变量的分类码
READ_CLASSIFICATIONS = Layout(
    request=(),
    response=_RSP_HEAD
    + (
        Field("pv_classification", "uint8", default=0x0A),
        Field("sv_classification", "uint8", default=0x0A),
        Field("tv_classification", "uint8", default=0x0A),
        Field("qv_classification", "uint8", default=0x0A),
    ),
)

#: 命令 9 读连续变量采集参数：请求 4 字节（tshark 不解，给 ``Payload``，
#: 取值来自真帧 00 01 02 03）；应答是 4 个 8 字节槽位 + 4 字节时间戳，
#: 见模块 docstring 里「只产 4 槽那一种」
READ_DEVICE_VARIABLE_STATISTICS = Layout(
    request=(Field("selection", "bytes", count=4, default=b"\x00\x01\x02\x03"),),
    response=_RSP_HEAD
    + (
        Field("extended_device_status", "uint8", default=0xD0),
        Field("slot0_variable", "uint8", default=0x00),
        Field("slot0_classification", "uint8", default=0x0A),
        Field("slot0_units", "uint8", default=0x03),
        Field("slot0_value", "uint32", default=0x42480000),
        Field("slot0_status", "uint8", default=0x00),
        Field("slot1_variable", "uint8", default=0x01),
        Field("slot1_classification", "uint8", default=0x0A),
        Field("slot1_units", "uint8", default=0x03),
        Field("slot1_value", "uint32", default=0x42480000),
        Field("slot1_status", "uint8", default=0x00),
        Field("slot2_variable", "uint8", default=0x02),
        Field("slot2_classification", "uint8", default=0x0A),
        Field("slot2_units", "uint8", default=0x1F),
        Field("slot2_value", "uint32", default=0x41200000),
        Field("slot2_status", "uint8", default=0x00),
        Field("slot3_variable", "uint8", default=0x03),
        Field("slot3_classification", "uint8", default=0x0A),
        Field("slot3_units", "uint8", default=0x1F),
        Field("slot3_value", "uint32", default=0x41200000),
        Field("slot3_status", "uint8", default=0x00),
        Field("slot0_timestamp", "uint32", default=0x0001_0000),
    ),
)

#: 命令 12 读设备信息文本：24 字节 ASCII（HART 的 message 段含样式字节，
#: 高位为 1 表示该字符带下划线/闪烁；本仓给纯文本 + 空格填充）
READ_MESSAGE = Layout(
    request=(),
    response=_RSP_HEAD
    + (Field("message", "bytes", count=24, default=b"ICS GENERATOR TEST".ljust(24, b" ")),),
)

#: 命令 13 读 Tag / 描述符 / 日期：8 + 10 + 3。
#: ⚠️ 描述符是 10 字节 —— HART 规范写 12，但 word_count 23 减掉 Tag 8 与
#: 日期 3 只剩 10，tshark 也确实在这里切出一段 10 字节的 ``Descriptor``
READ_DYNAMIC_DEVICE_VARIABLES = Layout(
    request=(),
    response=_RSP_HEAD
    + (
        Field("tag", "bytes", count=8, default=b"wihartgw"),
        Field("descriptor", "bytes", count=10, default=b"GENERATOR".ljust(10, b" ")),
        Field("day", "uint8", default=0x12),
        Field("month", "uint8", default=0x0B),
        Field("year", "uint8", default=0x1A),
    ),
)

# ---- 配置与量程（14 / 15 / 16 / 19 / 20 / 38 / 48）--------------------

#: 命令 14 读换能器序列号与量程上下限
READ_TRANSDUCER_CALIBRATION = Layout(
    request=(),
    response=_RSP_HEAD
    + (
        Field("transducer_serial_number", "bytes", count=3, default=b"\x00\x00\x14"),
        Field("transducer_units", "uint8", default=0x03),
        Field("upper_transducer_limit", "uint32", default=0x437F0000),  # 255.0
        Field("lower_transducer_limit", "uint32", default=0x00000000),  # 0.0
        Field("minimum_span", "uint32", default=0x41200000),  # 10.0
    ),
)

#: 命令 15 读量程下限、阻尼与写保护
READ_LOWER_DEVICE_VARIABLES = Layout(
    request=(),
    response=_RSP_HEAD
    + (
        Field("pv_alarm_selection", "uint8", default=0x00),
        Field("pv_transfer_function", "uint8", default=0x00),
        Field("range_units", "uint8", default=0x03),
        Field("pv_upper_range_value", "uint32", default=0x437F0000),
        Field("pv_lower_range_value", "uint32", default=0x00000000),
        Field("pv_damping_value", "uint32", default=0x3F800000),  # 1.0
        Field("write_protect_code", "uint8", default=0x00),
        Field("reserved", "uint8", default=0x00),
        Field("pv_analog_channel_flags", "uint8", default=0x00),
    ),
)

#: 命令 16 读最终组件号：3 字节
READ_FINAL_ASSEMBLY_NUMBER = Layout(
    request=(),
    response=_RSP_HEAD
    + (Field("final_assembly_number", "bytes", count=3, default=b"001"),),
)

#: 命令 19 与命令 16 同形（tshark 用同一张表：``Final Assembly Number`` 3 字节）
WRITE_FINAL_ASSEMBLY_NUMBER = Layout(
    request=(Field("final_assembly_number", "bytes", count=3, default=b"001"),),
    response=_RSP_HEAD
    + (Field("final_assembly_number", "bytes", count=3, default=b"001"),),
)

#: 命令 20 的应答是 32 字节 Tag。真帧的请求是空体（网关回显写入内容），
#: 本仓照真帧的样子产：请求 0 字节、应答 32 字节
READ_LONG_DEVICE_TAG = Layout(
    request=(),
    response=_RSP_HEAD
    + (Field("tag", "bytes", count=32, default=b"wihartgw".ljust(32, b"\x00")),),
)

#: 命令 38 读配置改变计数器：2 字节
READ_CONFIGURATION_CHANGE_COUNTER = Layout(
    request=(),
    response=_RSP_HEAD
    + (Field("configuration_change_counter", "uint16", default=0x0002),),
)

#: 命令 48 读设备状态：厂商专用状态 6 字节 + 扩展状态 + 工作模式 + 四个
#: 标准化状态字节（tshark 在第三个标准化字节上单点出一个
#: ``Analog Channel Saturated`` 字段，故这里也给它单独一个字节）
READ_DEVICE_STATUS = Layout(
    request=(),
    response=_RSP_HEAD
    + (
        Field("device_specific_status", "bytes", count=6, default=b"\x10\x04\x07\x00\x00\x00"),
        Field("extended_device_status", "uint8", default=0x02),
        Field("device_operating_mode", "uint8", default=0x00),
        Field("standardized_status_0", "uint8", default=0x00),
        Field("standardized_status_1", "uint8", default=0x00),
        Field("analog_channel_saturated", "uint8", default=0x00),
        Field("standardized_status_2", "uint8", default=0x00),
        Field("standardized_status_3", "uint8", default=0x00),
    ),
)

#: 布局名 → 布局。名字与 catalog 的 ``layout:`` 字段一一对应
LAYOUTS: dict[str, Layout] = {
    "session_initiate": SESSION_INITIATE,
    "empty": EMPTY,
    "error_body": ERROR_BODY,
    "read_device_type": READ_DEVICE_TYPE,
    "read_primary_variable": READ_PRIMARY_VARIABLE,
    "read_loop_current": READ_LOOP_CURRENT,
    "read_dynamic_variables": READ_DYNAMIC_VARIABLES,
    "write_poll_address": WRITE_POLL_ADDRESS,
    "set_burst_mode": SET_BURST_MODE,
    "read_classifications": READ_CLASSIFICATIONS,
    "read_device_variable_statistics": READ_DEVICE_VARIABLE_STATISTICS,
    "read_message": READ_MESSAGE,
    "read_dynamic_device_variables": READ_DYNAMIC_DEVICE_VARIABLES,
    "read_transducer_calibration": READ_TRANSDUCER_CALIBRATION,
    "read_lower_device_variables": READ_LOWER_DEVICE_VARIABLES,
    "read_final_assembly_number": READ_FINAL_ASSEMBLY_NUMBER,
    "write_final_assembly_number": WRITE_FINAL_ASSEMBLY_NUMBER,
    "read_long_device_tag": READ_LONG_DEVICE_TAG,
    "read_configuration_change_counter": READ_CONFIGURATION_CHANGE_COUNTER,
    "read_device_status": READ_DEVICE_STATUS,
}


def get_layout(name: str) -> Layout:
    """按名称取布局，不存在时抛 KeyError。"""
    try:
        return LAYOUTS[name]
    except KeyError as exc:
        raise KeyError(f"不存在布局 {name!r}，可用布局：{sorted(LAYOUTS)}") from exc
