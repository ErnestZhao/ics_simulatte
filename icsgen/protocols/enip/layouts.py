"""ENIP / CIP 的字段布局。

布局描述的是**数据块**的字节结构 —— 封装层命令的数据块，或 CIP 消息体里
路径之后的数据部分。服务码与路径不是布局字段：服务码由 catalog 的
``func_code`` 给出，路径由适配器按 ``class_id`` / ``instance_id`` /
``attribute_id`` 拼装。

CIP 的字节序是小端，因此本模块所有多字节字段都声明 ``endian="little"``。
"""

from __future__ import annotations

from dataclasses import dataclass

from icsgen.codec.fields import Field, Layout


@dataclass(frozen=True)
class EnipLayout:
    """一个 ENIP 操作类型的布局与封装形态。

    carries_cip: 该操作是否把一段 CIP 消息放进 SendRRData 数据块
    cip_service: 承载的 CIP 服务码（操作不固定服务码时才用得上）
    default_path: 操作没声明路径参数时的（类 id, 实例 id）
    """

    layout: Layout
    carries_cip: bool = False
    cip_service: int | None = None
    default_path: tuple[int, int] = (0x02, 0x0001)


#: 通用服务默认落在消息路由器对象（类 2 实例 1）
_COMMON_PATH = (0x02, 0x0001)
#: 标签服务默认落在标识对象（类 1 实例 1）
_TAG_PATH = (0x01, 0x0001)
#: 连接管理器服务默认落在连接管理器对象（类 6 实例 1）
_CM_PATH = (0x06, 0x0001)

#: ODVA Network Parameters 的位定义（16 位，数值 LSB-first）。
#: 掩码照 Wireshark packet-cip.c 的 dissect_net_param16：
#: connection_size 0x01FF / variable 0x0200 / priority 0x0C00 /
#: connection_type 0x6000 / redundant_owner 0x8000。
_NET_PARAM_MEMBERS: dict[str, int] = {
    "connection_size": 9,
    "variable": 1,
    "priority": 2,
    "reserved": 1,
    "connection_type": 2,
    "redundant_owner": 1,
}

#: Network Parameters 的缺省值 —— 数值 0x43f8，与 pycomm 的
#: CONNECTION_PARAMETER['Default'] 一致（connection_size 504、type 2 点对点）。
_NET_PARAM_DEFAULT: dict[str, int] = {
    "connection_size": 504,
    "variable": 1,
    "priority": 0,
    "reserved": 0,
    "connection_type": 2,
    "redundant_owner": 0,
}

#: Forward_Open 的典型连接路径 —— Identity 实例 1 + 连接点 1，共 3 字 6 字节。
#: 路径进布局（而不是由适配器往数据块尾部追加）—— 声明了「3 字」就必须把
#: 3 个字的字节放在数据块里，否则帧在第三方解剖器眼里是残缺的。
_FORWARD_OPEN_PATH = bytes.fromhex("200124012c01")


def _bytes_to_words(count: int) -> int:
    """连接路径长度：字节数 → 字数。

    Forward_Open 的 Connection Path Size 字段在线上**以字计**
    （Wireshark `packet-cip.c` 的 `dissect_cip_cm_fwd_open_req` 读出该字节后
    乘 2 得到字节数），而数据块里跟在其后的是字节。
    """
    return count // 2


def _words_to_bytes(count: int) -> int:
    """连接路径长度：字数 → 字节数（Connection Path Size 的反变换）。"""
    return count * 2

LAYOUTS: dict[str, EnipLayout] = {
    # ---- 封装层命令 ----
    "enip_list_services": EnipLayout(Layout(request=(), response=())),
    "enip_list_identity": EnipLayout(Layout(request=(), response=())),
    "enip_list_interfaces": EnipLayout(Layout(request=(), response=())),
    "enip_register_session": EnipLayout(
        Layout(
            request=(
                Field("version", "uint16", endian="little", default=1),
                Field("options", "uint16", endian="little", default=0),
            ),
            response=(
                Field("version", "uint16", endian="little", default=1),
                Field("options", "uint16", endian="little", default=0),
                Field("session_handle", "uint32", endian="little", default=1),
            ),
        )
    ),
    "enip_unregister_session": EnipLayout(Layout(request=(), response=())),
    "enip_send_rr_data": EnipLayout(
        Layout(request=(), response=()),
        carries_cip=True,
        cip_service=0x0E,
    ),
    # ---- CIP 通用服务 ----
    "cip_no_data": EnipLayout(
        Layout(request=(), response=()), carries_cip=True, default_path=_COMMON_PATH
    ),
    "cip_read_attribute": EnipLayout(
        Layout(
            request=(),
            response=(Field("value", "uint16", endian="little", default=1),),
        ),
        carries_cip=True,
        default_path=_COMMON_PATH,
    ),
    "cip_write_attribute": EnipLayout(
        Layout(
            request=(Field("value", "uint16", endian="little", default=1),),
            response=(Field("value", "uint16", endian="little", default=1),),
        ),
        carries_cip=True,
        default_path=_COMMON_PATH,
    ),
    "cip_get_attribute_list": EnipLayout(
        Layout(
            request=(),
            response=(
                Field("count", "uint16", endian="little", count_of="attributes"),
                Field(
                    "attributes",
                    "array[uint16]",
                    count=8,
                    endian="little",
                    default=[1, 2, 3, 4, 5, 6, 7, 8],
                ),
            ),
        ),
        carries_cip=True,
        default_path=_COMMON_PATH,
    ),
    "cip_set_attribute_list": EnipLayout(
        Layout(
            request=(
                Field("count", "uint16", endian="little", count_of="values"),
                Field(
                    "values",
                    "array[uint16]",
                    count=8,
                    endian="little",
                    default=[1, 1, 1, 1, 1, 1, 1, 1],
                ),
            ),
            response=(),
        ),
        carries_cip=True,
        default_path=_COMMON_PATH,
    ),
    # ---- CIP 标签服务 ----
    "cip_tag_read": EnipLayout(
        Layout(
            request=(
                Field("tag_type", "uint16", endian="little", default=13),
                Field("tag_id", "uint32", endian="little", default=1),
            ),
            response=(
                Field("tag_count", "uint16", endian="little", default=1),
                Field("tag_type", "uint16", endian="little", default=13),
                Field("tag_value", "uint16", endian="little", default=1),
            ),
        ),
        carries_cip=True,
        default_path=_TAG_PATH,
    ),
    "cip_tag_write": EnipLayout(
        Layout(
            request=(
                Field("tag_type", "uint16", endian="little", default=13),
                Field("tag_id", "uint32", endian="little", default=1),
                Field("tag_value", "uint16", endian="little", default=1),
            ),
            response=(
                Field("tag_count", "uint16", endian="little", default=1),
                Field("tag_type", "uint16", endian="little", default=13),
            ),
        ),
        carries_cip=True,
        default_path=_TAG_PATH,
    ),
    "cip_tag_rmw": EnipLayout(
        Layout(
            request=(
                Field("tag_type", "uint16", endian="little", default=13),
                Field("tag_id", "uint32", endian="little", default=1),
                Field("mask", "uint32", endian="little", default=0xFFFFFFFF),
                Field("or_mask", "uint32", endian="little", default=0),
                Field("and_mask", "uint32", endian="little", default=0),
            ),
            response=(
                Field("tag_count", "uint16", endian="little", default=1),
                Field("tag_type", "uint16", endian="little", default=13),
                Field("tag_value", "uint16", endian="little", default=1),
            ),
        ),
        carries_cip=True,
        default_path=_TAG_PATH,
    ),
    # ---- CIP 连接管理器服务 ----
    "cip_cm_no_data": EnipLayout(
        Layout(request=(), response=()), carries_cip=True, default_path=_CM_PATH
    ),
    "cip_forward_open": EnipLayout(
        Layout(
            request=(
                # 字段顺序与宽度照 ODVA CIP Vol 1 的 Forward_Open。
                # 偏移对照 Wireshark 4.6.4 的 dissect_cip_cm_fwd_open_req
                # （配合 dissect_cip_cm_timeout / dissect_connection_triad /
                #  dissect_net_param16 / dissect_transport_type_trigger）：
                #   +0  priority / tick time        1 字节
                #   +1  timeout ticks               1 字节
                #   +2  O->T Network Connection ID  4 字节
                #   +6  T->O Network Connection ID  4 字节
                #   +10 Connection Serial Number    2 字节
                #   +12 Originator Vendor ID        2 字节
                #   +14 Originator Serial Number    4 字节（UDINT）
                #   +18 Connection Timeout Multiplier 1 字节
                #   +19 Reserved                    3 字节
                #   +22 O->T RPI                     4 字节
                #   +26 O->T Network Parameters      2 字节
                #   +28 T->O RPI                     4 字节
                #   +32 T->O Network Parameters      2 字节
                #   +34 Transport Type + Trigger     1 字节
                #   +35 Connection Path Size         1 字节（值以**字**计）
                #   +36 Connection Path              变长
                Field("priority_tick", "uint8", default=10),
                Field("timeout_ticks", "uint8", default=5),
                Field("oep_conn_id", "uint32", endian="little", default=0),
                Field("t2o_conn_id", "uint32", endian="little", default=0),
                Field("connection_serial", "uint16", endian="little", default=0),
                Field("vendor_id", "uint16", endian="little", default=1),
                Field("originator_serial", "uint32", endian="little", default=0),
                Field("timeout_multiplier", "uint8", default=1),
                Field("reserved", "array[uint8]", count=3, default=[0, 0, 0]),
                Field("oep_rpi", "uint32", endian="little", default=49152),
                Field(
                    "o2t_net_params",
                    "bitfield",
                    bit_width=16,
                    bit_fields=dict(_NET_PARAM_MEMBERS),
                    bit_order="lsb",
                    endian="little",
                    default=dict(_NET_PARAM_DEFAULT),
                ),
                Field("t2o_rpi", "uint32", endian="little", default=49152),
                Field(
                    "t2o_net_params",
                    "bitfield",
                    bit_width=16,
                    bit_fields=dict(_NET_PARAM_MEMBERS),
                    bit_order="lsb",
                    endian="little",
                    default=dict(_NET_PARAM_DEFAULT),
                ),
                # Transport Class + Trigger 是**一个字节**：bit7 方向、
                # bit 4-6 触发方式、bit 0-3 传输类别。缺省 0xa3 —— Wireshark
                # 解作 Direction: Server / Trigger: Application Object /
                # Class: 3（类别 0 是非法的传输类别，不能用）。
                Field("transport_class_trigger", "uint8", default=0xA3),
                # Connection Path Size 是**一个字节**，值以字计 —— 由连接路径
                # 的字节数除以 2 推出，不是一个写死的常量。
                Field(
                    "connection_path_size",
                    "uint8",
                    count_of="connection_path",
                    adjust=_bytes_to_words,
                ),
                # 连接路径的字节本身也在数据块里：声明了 3 个字就得给 3 个字。
                Field(
                    "connection_path",
                    "bytes",
                    count_from="connection_path_size",
                    count_adjust=_words_to_bytes,
                    default=_FORWARD_OPEN_PATH,
                ),
            ),
            response=(),
        ),
        carries_cip=True,
        default_path=_CM_PATH,
    ),
    "cip_unconnected_send": EnipLayout(
        Layout(
            request=(
                # 结构照 Wireshark 4.6.4 的 dissect_cip_cm_unconnected_send_req：
                #   +0  priority / tick time          1 字节
                #   +1  timeout ticks                 1 字节
                #   +2  message request size          2 字节（内嵌 CIP 消息的字节数）
                #   +4  内嵌 CIP 消息                 变长
                #   +N  route path size               1 字节（值以字计）
                #   +N+1 reserved                    1 字节
                Field("priority_tick", "uint8", default=10),
                Field("timeout_ticks", "uint8", default=5),
                Field(
                    "message_request_size",
                    "uint16",
                    endian="little",
                    count_of="message",
                ),
                Field(
                    "message",
                    "bytes",
                    count_from="message_request_size",
                    default=bytes.fromhex("0e03200125002c01"),
                ),
                Field("route_path_size", "uint8", default=0),
                Field("reserved", "uint8", default=0),
            ),
            response=(),
        ),
        carries_cip=True,
        default_path=_CM_PATH,
    ),
}


def get_layout(name: str) -> EnipLayout:
    """按名称取布局，不存在时抛 KeyError。"""
    try:
        return LAYOUTS[name]
    except KeyError as exc:
        raise KeyError(f"不存在 ENIP 布局 {name!r}，可用布局：{sorted(LAYOUTS)}") from exc
