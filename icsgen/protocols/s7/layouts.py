"""S7 的字段布局。

布局描述 **S7 头 / 参数块 / 数据块** 三段的字节结构 —— 与 ENIP 的分工一致：
ENIP 的布局只管数据块（服务码与路径由适配器拼），S7 的布局管头与两个块，
而**请求项（12 字节的变量规格）不在布局里** —— 项数是运行时参数，静态
布局表达不了。本模块提供 `build_wire_item`：它把 catalog 的参数（**字节
地址**口径）换算成线上的请求项（地址换算 + DB 号清零），适配器再把若干项
拼成 ``items`` 键放进取值字典（与 ENIP 手工拼路径是同一个道理）。

S7 全链路是**大端**（网络序）—— 与 ENIP 的小端相反，是本项目最容易写错的
地方。本模块的多字节字段一律用 codec 的缺省端序（big），不显式改成 little。

## 长度字段怎么写

长度字段一律用 codec 既有的机制表达（内核零改动）：

  · 头里的 ``parlg`` / ``datlg`` —— ``count_of`` 引用「参数块」「数据块」
    两段字节，编码时值取那两段的长度；
  · 参数块里的 ``item_count`` —— ``count_of`` 引用请求项字节串，``adjust``
    把字节数换算成项数（每项 12 字节）；
  · 数据项里的 ``length`` —— ``count_of`` 引用数据字节串，``adjust`` 把
    字节数换算成位（传输尺寸不在字节档时长度按位计，见 `s7.py` 的
    ``BYTE_LENGTH_TRANSPORT_SIZES``）。

## 事实依据

python-snap7 3.5.0 逐处核实：

  · `snap7/s7protocol.py` 第 155-192 行 —— 读请求（参数块 14 字节）；
  · `snap7/s7protocol.py` 第 291-375 行 —— 写请求（参数块 + 数据项）；
  · `snap7/s7protocol.py` 第 377-400 行 —— 建立通信（参数块 8 字节）；
  · `snap7/s7protocol.py` 第 405-440 行 —— PI 服务（热启动/停止的参数块）；
  · `snap7/s7protocol.py` 第 109-121 行 —— PI 服务的五个参数块
    （热/冷启动、压缩、拷贝里都有那个常量 `fd 00`）；
  · `snap7/s7protocol.py` 第 479-560 行 —— 上传三件套（开始/上传/结束）；
  · `snap7/s7protocol.py` 第 626-660 行 —— 请求下载（参数块 32 字节）；
  · `snap7/s7protocol.py` 第 749-833 行 —— USERDATA 请求参数块（8 字节）；
  · `snap7/s7protocol.py` 第 1035-1077 行 —— 读 SZL 请求（参数 + 数据块）；
  · `snap7/s7protocol.py` 第 1168-1207 行 —— 读时钟请求；
  · `snap7/s7protocol.py` 第 1209-1266 行 —— 设时钟请求（10 字节 BCD 时刻）；
  · `snap7/s7protocol.py` 第 1354-1420 行 —— 设置/清除会话口令；
  · `snap7/server/__init__.py` 第 2346-2361 行 —— USERDATA 应答参数块
    （12 字节）；
  · `snap7/server/__init__.py` 第 2225-2243 行 —— 块信息请求的数据段
    （`0x30 | 类型 | 5 位 ASCII 块号 | 'A'`）；
  · `snap7/server/__init__.py` 第 891/975 行 —— 读应答是 ACK_DATA（0x03）；
  · `snap7/server/__init__.py` 第 2437-2439 行 —— 开始上传的应答参数块
    （16 字节：功能码 + 6 保留 + 上传 ID + 3 保留 + 5 位 ASCII 块长度）；
  · `snap7/server/__init__.py` 第 1873 行 —— SZL 应答的载荷形状
    （SZL ID + 索引 + SZL 数据）。

## 应答的 PDU 类型只有一个事实来源

Job 层的**成功**应答一律是 ACK_DATA(0x03) —— snap7 服务端对读、写、建立
通信、PI 服务、块传送的应答全是 ACK_DATA；**只有** `_build_error_response`
用 ACK(0x02)。这个值写在**头布局的应答部分**里（`_HEADER_JOB`），适配器
不许再注入第二份 —— 2026-11-12 的复评就抓到过布局写 0x02、适配器写 0x03
的两份互相矛盾的说法。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from icsgen.codec.encoder import encode
from icsgen.codec.fields import Field, Layout

from . import asm, item
from .s7 import (
    PROTOCOL_ID,
    ROSCTR_ACK_DATA,
    ROSCTR_JOB,
    ROSCTR_USERDATA,
    USERDATA_UC_METHOD_REQUEST,
    USERDATA_UC_METHOD_RESPONSE,
    USERDATA_UC_TYPE_HEADER,
    USERDATA_UC_TYPE_REQUEST,
    USERDATA_UC_TYPE_RESPONSE,
)


#: 请求项的字节数 —— item spec 恒 12 字节（`item.ITEM_LEN`）。
ITEM_LEN = item.ITEM_LEN

#: **带 DB 号**的区域 —— 只有 DB 区（0x84）与实例 DB（0x85）带 DB 号，
#: 其余区域一律清零（snap7 客户端的 `datatypes.py` 第 119 行也这么清零）。
#: `item.py` 不做这件事（它照给的值写），故由本层负责。
DB_AREAS = frozenset({0x84, 0x85})

#: **线上地址按元素序号计**（不乘 8）的传输尺寸 —— 定时器/计数器那一档
#: （0x1C / 0x1D，以及 snap7 叫 COUNTER_200 / TIMER_200 的 0x1E / 0x1F）。
#: 其余尺寸（BIT / BYTE / CHAR / WORD / INT / DWORD / DINT / REAL）
#: 的线上地址是**字节地址 × 8**；BIT 取的是位序号（字节地址 × 8 + 位号，
#: catalog 没有位号参数，故位号恒为 0）。
ELEMENT_INDEX_TRANSPORT_SIZES = frozenset({0x1C, 0x1D, 0x1E, 0x1F})


def wire_address(address: int, transport_size: int) -> int:
    """catalog 的**字节地址** → 线上地址（3 字节大端的原值）。

    换算规则见 `item.py` 的模块 docstring（三条地址换算规则）：

      · BIT / 字节类尺寸 → 字节地址 × 8；
      · 定时器 / 计数器（0x1C / 0x1D / 0x1E / 0x1F）→ 元素序号，不乘 8。
    """
    if transport_size in ELEMENT_INDEX_TRANSPORT_SIZES:
        return address
    return address * 8


def build_wire_item(
    *,
    area: int,
    db: int,
    address: int,
    count: int,
    transport_size: int,
) -> bytes:
    """把 catalog 的参数换算成线上的 12 字节请求项。

    两处换算都在这里收口：

      · **DB 号**：只有 DB 区（0x84）与实例 DB（0x85）保留，其余区域清零
        —— snap7 客户端也是这么清零的（`datatypes.py` 第 119 行）；
      · **地址**：catalog 存的是人类可读的字节地址，线上是「字节地址 × 8」
        或定时器/计数器的元素序号（`wire_address`）。

    `item.build_item` 只管把字段写进线上格式，不做这两处换算 ——
    换算的责任在**知道传输尺寸**的那一层，就是这里。
    """
    return item.build_item(
        area=area,
        db=db if area in DB_AREAS else 0,
        address=wire_address(address, transport_size),
        count=count,
        transport_size=transport_size,
    )


def _bytes_to_items(count: int) -> int:
    """请求项字节数 → 项数（每项 12 字节）。

    字节数不是 12 的倍数时抛 ValueError —— 静默整除会造出「项数说 1 项、
    实际带 13 字节」的帧：对端按 1 项切 12 字节就多出 1 字节，谁也发现不了。
    """
    if count % ITEM_LEN != 0:
        raise ValueError(
            f"请求项的字节数必须是 {ITEM_LEN} 的倍数，收到 {count} 字节"
        )
    return count // ITEM_LEN


def _items_to_bytes(count: int) -> int:
    """项数 → 请求项字节数。"""
    return count * ITEM_LEN


def _bytes_to_bits(count: int) -> int:
    """字节数 → 位数。

    数据项的长度字段在**字节档之外**按位计（snap7 的两处解析器一致：
    传输尺寸 ∈ {0x00, 0x03, 0x06, 0x07, 0x09} 按字节，其余按位）。
    本模块用到的两个数据项传输尺寸是 0x04（读/写）与 0x09（USERDATA）：
    0x04 落在位档、0x09 落在字节档。
    """
    return count * 8


def _bits_to_bytes(count: int) -> int:
    """位数 → 字节数（`_bytes_to_bits` 的反变换）。"""
    return count // 8


#: 一个默认的请求项 —— DB1、BYTE、4 个元素（`item.py` 的黄金值）。
_DEFAULT_ITEM = bytes.fromhex("120a10020004000184000000")


@dataclass(frozen=True)
class S7Layout:
    """一个 S7 操作类型的布局。

    header: S7 头 —— 请求 10 字节（protid/rosctr/redid/pduref/parlg/datlg），
        应答 12 字节（多 errcls/errcod）；**USERDATA 的应答也是 10 字节**
        （它的错误码在参数块里，头里没有那两个字节）。
    parameter: 参数块。
    data: 数据块。
    rosctr: 该操作请求的 PDU 类型（Job 0x01 / Userdata 0x07）。

    应答的 PDU 类型不在这里 —— 它由**头布局的应答部分**声明（见
    `response_rosctr`），那是唯一的事实来源。

    `layout` 属性把参数块与数据块合并成一份布局 —— 变体规划
    （`icsgen.protocols.variants.plan_variant`）用它取值；两个块分开留着，
    是因为头里的 `parlg` / `datlg` 各自只跟其中一段的长度有关。
    """

    header: Layout
    parameter: Layout
    data: Layout
    rosctr: int = ROSCTR_JOB

    @property
    def layout(self) -> Layout:
        """参数块 + 数据块合并成的布局（变体规划用它取值）。"""
        return Layout(
            request=self.parameter.request + self.data.request,
            response=self.parameter.response + self.data.response,
        )

    @property
    def is_userdata(self) -> bool:
        """这个操作是不是走 USERDATA 层（rosctr 0x07）。"""
        return self.rosctr == ROSCTR_USERDATA

    @property
    def response_rosctr(self) -> int:
        """应答的 PDU 类型 —— 取**头布局里声明的缺省值**。

        声明处只有这一个：适配器不许再注入一份（两份可能对不上的说法，
        迟早会有一份是错的）。
        """
        return int(self.header.response[1].default)

    def encode_request(self, values: Mapping[str, Any]) -> bytes:
        """按布局拼出请求帧：S7 头 + 参数块 + 数据块。

        `values` 里可以带「请求项」「数据载荷」这类**由适配器拼装**的字节
        （键名与布局里的字段同名）；头里的 `parlg` / `datlg` 由本方法按两段
        的实际长度算出，调用方不必自己填。
        """
        parameter = encode(self.parameter.request, values)
        data = encode(self.data.request, values)
        header = encode(
            self.header.request,
            {**values, "parameter_block": parameter, "data_block": data},
        )
        return header + parameter + data

    def encode_response(self, values: Mapping[str, Any]) -> bytes:
        """按布局拼出应答帧：S7 头 + 参数块 + 数据块。

        应答头的 `rosctr` 缺省取**头布局里声明的值**（Job 0x03
        Ack_Data、USERDATA 0x07）；取值字典里带了 `rosctr` 时以取值为准。
        """
        parameter = encode(self.parameter.response, values)
        data = encode(self.data.response, values)
        header = encode(
            self.header.response,
            {**values, "parameter_block": parameter, "data_block": data},
        )
        return header + parameter + data


def _job_header() -> Layout:
    """Job 层的头 —— 请求 10 字节，应答 12 字节（多错误类/错误码）。

    应答的 `rosctr` **一律**是 0x03（Ack_Data）—— snap7 服务端对读、写、
    建立通信、PI 服务、块传送的**成功**应答全是 Ack_Data
    （`snap7/server/__init__.py` 第 847/891/975/1095/1180/1221/1250/
    2443/2521/2569/2650 行）；**只有** `_build_error_response`（第 1679 行）
    用 Ack(0x02) —— 那一条是异常应答，由适配器单独编码。

    ⚠️ 这个值必须落在**头布局的缺省值里**，不能靠编码时临时注入 ——
    头布局是对外声明的事实来源，另开一个字段就会出现两份可能对不上的说法
    （2026-11-12 的复评就抓到过这么一处：布局写 0x02、适配器写 0x03，
    两份测试还各自断言了一份）。
    """
    return Layout(
        request=(
            Field("protid", "uint8", default=PROTOCOL_ID),
            Field("rosctr", "uint8", default=ROSCTR_JOB),
            Field("redid", "uint16", default=0),
            Field("pduref", "uint16", default=1),
            Field("parlg", "uint16", count_of="parameter_block"),
            Field("datlg", "uint16", count_of="data_block"),
        ),
        response=(
            Field("protid", "uint8", default=PROTOCOL_ID),
            Field("rosctr", "uint8", default=ROSCTR_ACK_DATA),
            Field("redid", "uint16", default=0),
            Field("pduref", "uint16", default=1),
            Field("parlg", "uint16", count_of="parameter_block"),
            Field("datlg", "uint16", count_of="data_block"),
            Field("errcls", "uint8", default=0),
            Field("errcod", "uint8", default=0),
        ),
    )


#: Job 层的头 —— 应答是 ACK_DATA(0x03)（读、写、PI 服务、块传送都一样）。
_HEADER_JOB = _job_header()

#: USERDATA 的头 —— 请求与应答都是 10 字节（应答的错误码在参数块里）。
_HEADER_USERDATA = Layout(
    request=(
        Field("protid", "uint8", default=PROTOCOL_ID),
        Field("rosctr", "uint8", default=ROSCTR_USERDATA),
        Field("redid", "uint16", default=0),
        Field("pduref", "uint16", default=1),
        Field("parlg", "uint16", count_of="parameter_block"),
        Field("datlg", "uint16", count_of="data_block"),
    ),
    response=(
        Field("protid", "uint8", default=PROTOCOL_ID),
        Field("rosctr", "uint8", default=ROSCTR_USERDATA),
        Field("redid", "uint16", default=0),
        Field("pduref", "uint16", default=1),
        Field("parlg", "uint16", count_of="parameter_block"),
        Field("datlg", "uint16", count_of="data_block"),
    ),
)


def _var_parameter(function: int) -> Layout:
    """读/写变量的参数块：功能码(1) + 项数(1) + 请求项(12×n)。

    请求项**不在布局里** —— 项数是运行时参数，静态布局表达不了；适配器用
    `build_wire_item` 拼好一项（或多项）之后放进取值的 `items` 键
    （12 字节一项）。
    """
    return Layout(
        request=(
            Field("function", "uint8", default=function),
            Field("item_count", "uint8", count_of="items", adjust=_bytes_to_items),
            Field(
                "items",
                "bytes",
                count_from="item_count",
                count_adjust=_items_to_bytes,
                default=_DEFAULT_ITEM,
            ),
        ),
        response=(
            Field("function", "uint8", default=function),
            Field("item_count", "uint8", default=1),
        ),
    )


def _write_data() -> Layout:
    """写请求的数据块：返回码(1) + 传输尺寸(1) + 长度(2) + 数据。

    传输尺寸 0x04（BYTE/WORD/DWORD 那一档）落在**位**档 —— 长度字段按位计
    （snap7 的写请求构造：`s7protocol.py` 第 369 行）。

    ⚠️ 数据项里的传输尺寸**不是**地址项里的那个传输尺寸：地址项用的是
    0x01..0x08 那一档（catalog 的 `transport_size` 参数），数据项用的是
    0x03/0x04/0x05/0x07/0x09 那一档（snap7 的 `transport_size_map`）。
    两个码空间不同，故字段叫 `data_transport_size` —— 与 catalog 的参数
    **不同名**，免得变体规划按名字把参数灌进来（同名会被 codec 静默覆盖）。

    ⚠️ 写**多项**时数据段是「每项 4 字节头 + 载荷」的重复 —— 本布局描述的
    是**一项**的结构，多项的拼接由适配器负责。
    """
    return Layout(
        request=(
            Field("return_code", "uint8", default=0x00),
            Field("data_transport_size", "uint8", default=0x04),
            Field("length", "uint16", count_of="data", adjust=_bytes_to_bits),
            Field(
                "data",
                "bytes",
                count_from="length",
                count_adjust=_bits_to_bytes,
                default=b"\x01\x02\x03\x04",
            ),
        ),
        response=(),
    )


def _read_data() -> Layout:
    """读应答的数据块：返回码(1) + 传输尺寸(1) + 长度(2) + 数据。

    返回码 0xFF = 成功（snap7 的 `S7_RETURN_CODES`）。传输尺寸 0x04 落在位档，
    长度字段按位计。字段名的理由同 `_write_data`。
    """
    return Layout(
        request=(),
        response=(
            Field("return_code", "uint8", default=0xFF),
            Field("data_transport_size", "uint8", default=0x04),
            Field("length", "uint16", count_of="data", adjust=_bytes_to_bits),
            Field(
                "data",
                "bytes",
                count_from="length",
                count_adjust=_bits_to_bytes,
                default=b"\x00\x00\x00\x00",
            ),
        ),
    )


def _block_address_layout(
    function: int, suffix: str, response_fields: tuple[Field, ...] | None = None
) -> Layout:
    """块地址类请求的参数块：功能码(1) + 7 保留 + 地址长度(1) + 块地址(9)。

    块地址是 9 个 ASCII 字节：`_0` + 块类型(1) + 5 位块号 + 结尾符
    （上传用 `A`，下载用 `P`）—— snap7 的 `build_start_upload_request`
    （`s7protocol.py` 第 479-505 行）与 `_build_download_service_request`
    （`server/__init__.py` 第 2666-2671 行）。

    ⚠️ 块号是 ASCII 数字，**由适配器拼装**（catalog 给的是十进制块号）。

    `response_fields` 缺省是「只有功能码」的一字节应答（下载三件套与结束
    上传都是这样）；开始上传的应答另有形状，见 `_start_upload_response`。
    """
    return Layout(
        request=(
            Field("function", "uint8", default=function),
            Field("reserved", "array[uint8]", count=7, default=[0] * 7),
            Field("address_length", "uint8", default=0x09),
            Field(
                "block_address",
                "array[uint8]",
                count=9,
                default=list(b"_0" + bytes((0x41,)) + b"00001" + suffix.encode("ascii")),
            ),
        ),
        response=(
            (Field("function", "uint8", default=function),)
            if response_fields is None
            else response_fields
        ),
    )


def _start_upload_response_fields() -> tuple[Field, ...]:
    """开始上传的**应答**参数块 —— 16 字节。

    布局：功能码(1) + 6 保留 + 上传 ID(1) + 3 保留 + 5 位 ASCII 块长度。

    依据：snap7 服务端 `_handle_start_upload`
    （`snap7/server/__init__.py` 第 2437-2439 行）：
    `TResFunStartUploadParams: function, six reserved bytes, upload ID,
    three reserved bytes, and five ASCII length digits`。

    ⚠️ tshark 4.4.14 要求这个参数块**正好 16 字节** —— 短于此它判
    Malformed（实测）。
    """
    return (
        Field("function", "uint8", default=0x1D),
        Field("reserved", "array[uint8]", count=6, default=[0] * 6),
        Field("upload_id", "uint8", default=1),
        Field("reserved_tail", "array[uint8]", count=3, default=[0] * 3),
        Field("block_length_ascii", "array[uint8]", count=5, default=list(b"00000")),
    )


def _upload_parameter(function: int) -> Layout:
    """上传/结束上传的参数块：功能码(1) + 6 保留 + 上传 ID(1)。

    snap7 的 `build_upload_request` / `build_end_upload_request`
    （`s7protocol.py` 第 507-560 行）。
    """
    return Layout(
        request=(
            Field("function", "uint8", default=function),
            Field("reserved", "array[uint8]", count=6, default=[0] * 6),
            Field("upload_id", "uint8", default=1),
        ),
        response=(
            Field("function", "uint8", default=function),
        ),
    )


def _userdata_parameter(group: int, subfunction: int) -> Layout:
    """USERDATA 的参数块：请求 8 字节 / 应答 12 字节（「UC」形式）。

    请求：`00 | 01 | 12 | 04 | 11 | 4X | 子功能 | 数据单元引用`
    应答：`00 | 01 | 12 | 08 | 12 | 8X | 子功能 | 序列号 | 引用 | 末块 |
    错误码(2)`

    依据：`snap7/s7protocol.py` 第 749-833 行（请求）与
    `snap7/server/__init__.py` 第 2346-2361 行（应答）。

    ⚠️ 参数块里那个「04 / 08」叫 `data_unit_length`（数据单元长度），
    不叫 `length` —— 数据块里也有一个叫 `length` 的字段（载荷长度），
    同名会被变体规划按名字灌值，两段的长度就串了。
    """
    return Layout(
        request=(
            Field("reserved", "uint8", default=0x00),
            Field("param_count", "uint8", default=0x01),
            Field("type_header", "uint8", default=USERDATA_UC_TYPE_HEADER),
            Field("data_unit_length", "uint8", default=0x04),
            Field("method", "uint8", default=USERDATA_UC_METHOD_REQUEST),
            Field(
                "type_group",
                "uint8",
                default=(USERDATA_UC_TYPE_REQUEST << 4) | group,
            ),
            Field("subfunction", "uint8", default=subfunction),
            Field("data_ref", "uint8", default=0x00),
        ),
        response=(
            Field("reserved", "uint8", default=0x00),
            Field("param_count", "uint8", default=0x01),
            Field("type_header", "uint8", default=USERDATA_UC_TYPE_HEADER),
            Field("data_unit_length", "uint8", default=0x08),
            Field("method", "uint8", default=USERDATA_UC_METHOD_RESPONSE),
            Field(
                "type_group",
                "uint8",
                default=(USERDATA_UC_TYPE_RESPONSE << 4) | group,
            ),
            Field("subfunction", "uint8", default=subfunction),
            Field("sequence", "uint8", default=0x00),
            Field("data_ref", "uint8", default=0x00),
            Field("last_data_unit", "uint8", default=0x00),
            Field("error_code", "uint16", default=0x0000),
        ),
    )


def _userdata_data(request_fields: tuple[Field, ...], response_default: bytes) -> Layout:
    """USERDATA 的数据块：请求载荷 + 应答载荷。

    请求载荷各 op 不同（SZL 的 ID/索引、块类型、口令、时刻 …），由调用方
    给出字段；应答载荷统一是「返回码(1) + 传输尺寸(1) + 长度(2) + 数据」，
    长度按**字节**计（传输尺寸 0x09 = OCTET STRING 落在字节档）。
    """
    return Layout(
        request=request_fields,
        response=(
            Field("return_code", "uint8", default=0xFF),
            Field("transport_size", "uint8", default=0x09),
            Field("length", "uint16", count_of="data"),
            Field(
                "data",
                "bytes",
                count_from="length",
                default=response_default,
            ),
        ),
    )


#: SZL 应答的**载荷头长度**（字节）—— SZL ID(2) + 索引(2) + 记录长度(2)
#: + 记录个数(2)。
_SZL_HEADER_LEN = 8


def _szl_data_len(count: int) -> int:
    """SZL 应答数据项的长度字段 —— 载荷字节数 + 固定的头。

    长度字段量的是**数据项头之后**的字节数，而 SZL 的载荷前面还跟着
    8 字节的固定头（SZL ID / 索引 / 记录长度 / 记录个数）—— 少算这 8 字节，
    帧里的长度字段就会与实际载荷对不上。
    """
    return count + _SZL_HEADER_LEN


def _userdata_szl_data(request_fields: tuple[Field, ...], szl_id: int) -> Layout:
    """SZL 读的**应答**数据块 —— 返回码(1) + 传输尺寸(1) + 长度(2) + 载荷。

    载荷的形状照 snap7 服务端 `_handle_szl`（`server/__init__.py` 第 1873 行）：
    `SZL ID(2) + 索引(2) + SZL 数据`，而 SZL 数据本身是
    `记录长度(2) + 记录个数(2) + 记录本体`。

    ⚠️ tshark 4.4.14 的 SZL 解码要求**载荷 ≥ 8 字节** —— 短于此它判
    Malformed（实测：4 字节与 6 字节的载荷都判 Malformed，8 字节起正常）。
    故缺省载荷给到 8 字节：ID(2) + 索引(2) + 记录长度(2) + 记录个数(2)。

    ⚠️ 应答里的 **SZL ID 要回显请求里的那个**（由适配器灌值）—— 写死一个
    固定值会让边界变体的请求与应答对不上（请求问 0xFFFF、应答答 0x0011）。
    """
    return Layout(
        request=request_fields,
        response=(
            Field("return_code", "uint8", default=0xFF),
            Field("transport_size", "uint8", default=0x09),
            Field("length", "uint16", count_of="szl_payload", adjust=_szl_data_len),
            Field("szl_id", "uint16", default=szl_id),
            Field("szl_index", "uint16", default=0x0000),
            # 记录长度与记录个数：本仓不建模 SZL 的记录本体，两者都是 0
            Field("szl_record_length", "uint16", default=0x0000),
            Field("szl_record_count", "uint16", default=0x0000),
            Field("szl_payload", "bytes", count_from="length", default=b""),
        ),
    )


def _userdata_clock_data(request_fields: tuple[Field, ...]) -> Layout:
    """USERDATA 的时钟数据块：请求载荷 + 应答的 10 字节 BCD 时刻。

    ⚠️ 应答的时刻必须是**合法 BCD** —— snap7 的 `parse_get_clock_response`
    对全零时刻报 "invalid BCD timestamp"（与 snap7 互验时会炸）；tshark
    不深解 USERDATA 时钟，但也不能拿一个非法 BCD 充数。
    """
    return Layout(
        request=request_fields,
        response=(
            Field("return_code", "uint8", default=0xFF),
            Field("transport_size", "uint8", default=0x09),
            Field("length", "uint16", count_of="clock"),
            Field(
                "clock",
                "array[uint8]",
                count=10,
                default=list(asm.build_clock(90, 1, 1)),
            ),
        ),
    )


#: SZL 请求的载荷 —— SZL ID(2) + 索引(2)，恒 4 字节。
def _szl_request_fields(szl_id: int = 0x0011) -> tuple[Field, ...]:
    """SZL 请求的载荷 —— `FF 09 0004` + SZL ID(2) + 索引(2)，恒 8 字节。

    SZL ID 的缺省值随 op 而异：读模块顺序号/固件版本是 0x0011，读 CPU
    运行状态是 0x0424（snap7 的 `get_order_code` / `get_cpu_state`）。
    """
    return (
        Field("return_code", "uint8", default=0xFF),
        Field("transport_size", "uint8", default=0x09),
        Field("length", "uint16", default=0x0004),
        Field("szl_id", "uint16", default=szl_id),
        Field("szl_index", "uint16", default=0x0000),
    )

#: 空载荷的 USERDATA 请求 —— 返回码 0x0A + 传输尺寸 0x00 + 长度 0。
_EMPTY_REQUEST_FIELDS = (
    Field("return_code", "uint8", default=0x0A),
    Field("transport_size", "uint8", default=0x00),
    Field("length", "uint16", default=0x0000),
)

#: 块类型列表请求的载荷 —— `0x30` + 块类型（snap7 的请求格式）。
_BLOCK_TYPE_REQUEST_FIELDS = (
    Field("return_code", "uint8", default=0xFF),
    Field("transport_size", "uint8", default=0x09),
    Field("length", "uint16", default=0x0002),
    Field("indicator", "uint8", default=0x30),
    Field("block_type", "uint8", default=0x41),
)

#: 块信息请求的载荷 —— `0x30` + 块类型 + 5 位 ASCII 块号 + `A`。
_BLOCK_INFO_REQUEST_FIELDS = (
    Field("return_code", "uint8", default=0xFF),
    Field("transport_size", "uint8", default=0x09),
    Field("length", "uint16", default=0x0008),
    Field("indicator", "uint8", default=0x30),
    Field("block_type", "uint8", default=0x41),
    Field("block_number_ascii", "array[uint8]", count=5, default=list(b"00001")),
    Field("suffix", "uint8", default=0x41),
)

#: 「列出全部块」的应答载荷 —— 7 种块类型 × 4 字节（0x30 | 块类型 | 计数(2)）。
#: 块类型的取值与顺序照 snap7 的 `parse_list_blocks_response`（它按
#: 0x38/0x41/0x42/0x43/0x44/0x45/0x46 逐项认，顺序错一项它就判
#: "Duplicate block type in block-count response"）。
_BLOCK_COUNT_TYPES = (0x38, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46)


def _block_count_payload() -> bytes:
    """7 个块计数项 —— 指示字 0x30 + 块类型 + 计数(2)，共 28 字节。

    全零的载荷 snap7 的客户端解析器不认（"Invalid block-count response
    entry"），tshark 也不深解 USERDATA 的块列表 —— 但那不等于零就是合法的。
    """
    return b"".join(
        bytes((0x30, block_type)) + (0).to_bytes(2, "big")
        for block_type in _BLOCK_COUNT_TYPES
    )

#: 会话口令请求的载荷 —— 8 字节编码口令（snap7 的 `encode_password`）。
_PASSWORD_REQUEST_FIELDS = (
    Field("return_code", "uint8", default=0xFF),
    Field("transport_size", "uint8", default=0x09),
    Field("length", "uint16", count_of="password_bytes"),
    Field(
        "password_bytes",
        "array[uint8]",
        count=8,
        default=[0x34, 0x75, 0x41, 0x00, 0x34, 0x75, 0x41, 0x00],
    ),
)

#: 设时钟请求的载荷 —— 10 字节 BCD 时刻（1990-01-01 00:00:00，周一）。
#: 最后一个字节是「毫秒个位 | 星期」—— 星期 1 = 周日 … 7 = 周六
#: （snap7 的 `build_set_clock_request`：`isoweekday() % 7 + 1`），
#: 1990-01-01 是周一，故星期位为 2。
_CLOCK_REQUEST_FIELDS = (
    Field("return_code", "uint8", default=0xFF),
    Field("transport_size", "uint8", default=0x09),
    Field("length", "uint16", count_of="clock"),
    Field(
        "clock",
        "array[uint8]",
        count=10,
        default=[0x00, 0x19, 0x90, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02],
    ),
)


LAYOUTS: dict[str, S7Layout] = {
    # ---- 读/写变量（Job）----
    "s7_read_var": S7Layout(
        header=_HEADER_JOB,
        parameter=_var_parameter(0x04),
        data=_read_data(),
    ),
    "s7_write_var": S7Layout(
        header=_HEADER_JOB,
        parameter=_var_parameter(0x05),
        data=_write_data(),
    ),
    # ---- 块传送（Job）----
    "s7_request_download": S7Layout(
        header=_HEADER_JOB,
        parameter=Layout(
            request=(
                Field("function", "uint8", default=0x1A),
                # snap7 的字节序是「功能码 | 0x00 | 0x01」—— 服务端
                # （`server/__init__.py` 第 2600 行）也按这三个字节比对，
                # 故 0x01 是**第三个**字节，不是第二个。
                Field("reserved_byte", "uint8", default=0x00),
                Field("sequence", "uint8", default=0x01),
                Field("reserved", "array[uint8]", count=5, default=[0] * 5),
                Field("address_length", "uint8", default=0x09),
                Field(
                    "block_address",
                    "array[uint8]",
                    count=9,
                    default=list(b"_0" + bytes((0x41,)) + b"00001" + b"P"),
                ),
                Field("sizes_length", "uint8", default=0x0D),
                Field(
                    "sizes",
                    "array[uint8]",
                    count=13,
                    default=list(b"1000000000000"),
                ),
            ),
            response=(Field("function", "uint8", default=0x1A),),
        ),
        data=Layout(),
    ),
    "s7_download_block": S7Layout(
        header=_HEADER_JOB,
        parameter=_block_address_layout(0x1B, "P"),
        data=Layout(),
    ),
    "s7_download_ended": S7Layout(
        header=_HEADER_JOB,
        parameter=_block_address_layout(0x1C, "P"),
        data=Layout(),
    ),
    "s7_start_upload": S7Layout(
        header=_HEADER_JOB,
        parameter=_block_address_layout(0x1D, "A", _start_upload_response_fields()),
        data=Layout(),
    ),
    "s7_upload": S7Layout(
        header=_HEADER_JOB,
        parameter=_upload_parameter(0x1E),
        data=Layout(),
    ),
    "s7_end_upload": S7Layout(
        header=_HEADER_JOB,
        parameter=_upload_parameter(0x1F),
        data=Layout(),
    ),
    # ---- PI 服务与建立通信（Job）----
    "s7_plc_control": S7Layout(
        header=_HEADER_JOB,
        parameter=Layout(
            request=(
                Field("function", "uint8", default=0x28),
                # 6 个保留字节（snap7 的 `_HOT_START_PARAMS`：20 字节参数块
                # = 功能码 + 6 保留 + 2 字节常量 + 启动类型(1) + 长度(1) + 名字(9)）
                Field("reserved", "array[uint8]", count=6, default=[0] * 6),
                # 参数块第 8-9 字节是**固定常量 FD00H** —— snap7 的热启动、
                # 冷启动、压缩、拷贝四个参数块里它都一字不差是 `fd 00`
                # （跟在其后的字节才是启动类型：热启动 0x00、冷启动 0x02）。
                # 本仓全大端，故字段值写成 0xFD00，编码出来正好是 `fd 00`。
                # ⚠️ 它是常量，不是计数，不要改。
                Field("pi_block_count", "uint16", default=0xFD00),
                # 启动类型：0 = 热启动（冷启动是 2）
                Field("restart_type", "uint8", default=0x00),
                Field("pi_length", "uint8", count_of="pi_name"),
                Field("pi_name", "array[uint8]", count=9, default=list(b"P_PROGRAM")),
            ),
            response=(Field("function", "uint8", default=0x28),),
        ),
        data=Layout(),
    ),
    "s7_plc_stop": S7Layout(
        header=_HEADER_JOB,
        parameter=Layout(
            request=(
                Field("function", "uint8", default=0x29),
                Field("reserved", "array[uint8]", count=5, default=[0] * 5),
                Field("pi_length", "uint8", count_of="pi_name"),
                Field("pi_name", "array[uint8]", count=9, default=list(b"P_PROGRAM")),
            ),
            response=(Field("function", "uint8", default=0x29),),
        ),
        data=Layout(),
    ),
    "s7_setup_communication": S7Layout(
        header=_HEADER_JOB,
        parameter=Layout(
            request=(
                Field("function", "uint8", default=0xF0),
                Field("reserved", "uint8", default=0x00),
                Field("max_amq_caller", "uint16", default=1),
                Field("max_amq_callee", "uint16", default=1),
                Field("pdu_length", "uint16", default=480),
            ),
            response=(
                Field("function", "uint8", default=0xF0),
                Field("reserved", "uint8", default=0x00),
                Field("max_amq_caller", "uint16", default=1),
                Field("max_amq_callee", "uint16", default=1),
                Field("pdu_length", "uint16", default=480),
            ),
        ),
        data=Layout(),
    ),
    # ---- USERDATA ----
    "s7_userdata_szl": S7Layout(
        header=_HEADER_USERDATA,
        parameter=_userdata_parameter(0x04, 0x01),
        # 应答载荷是结构化的（SZL ID / 索引 / 记录长度 / 记录个数 / 记录本体），
        # 载荷至少 8 字节 —— tshark 的 SZL 解码短于此判 Malformed。
        data=_userdata_szl_data(_szl_request_fields(), 0x0011),
        rosctr=ROSCTR_USERDATA,
    ),
    "s7_userdata_system_state": S7Layout(
        header=_HEADER_USERDATA,
        # 组 0x04（SZL）/ 子功能 0x01（Read SZL）—— 与 `s7_userdata_szl` 同子
        # 功能，靠 **SZL ID 0x0424** 区分（规格 §5 第 16 行写的子功能 0x02
        # 在 snap7 侧没有请求构造器，且 tshark 4.4.14 会把它解成 Message
        # service 而判 Malformed —— 详见 `catalog.yaml` 的勘误登记）。
        parameter=_userdata_parameter(0x04, 0x01),
        data=_userdata_szl_data(_szl_request_fields(0x0424), 0x0424),
        rosctr=ROSCTR_USERDATA,
    ),
    "s7_userdata_list_blocks": S7Layout(
        header=_HEADER_USERDATA,
        parameter=_userdata_parameter(0x03, 0x01),
        # 「列出全部」的应答是 **7 种块类型 × 4 字节**（每种 4 字节：
        # 0x30 | 块类型 | 计数(2)，snap7 服务端 `server/__init__.py` 的
        # `_handle_list_blocks`）—— 全零不是合法的块计数表（snap7 的
        # `parse_list_blocks_response` 会拒收）。
        data=_userdata_data(_EMPTY_REQUEST_FIELDS, _block_count_payload()),
        rosctr=ROSCTR_USERDATA,
    ),
    "s7_userdata_list_blocks_of_type": S7Layout(
        header=_HEADER_USERDATA,
        parameter=_userdata_parameter(0x03, 0x02),
        # 「按类型列出」的应答是**每个匹配的块 4 字节**（BlockNum(2) +
        # Unknown(1) + BlockLang(1)，snap7 服务端 `server/__init__.py` 第
        # 2180-2187 行）—— 长度取决于实际匹配到几个块，静态布局给不出有
        # 依据的缺省，故缺省 0 字节；应答载荷由 Task 8（服务端）按实际
        # 块数生成。
        data=_userdata_data(_BLOCK_TYPE_REQUEST_FIELDS, b""),
        rosctr=ROSCTR_USERDATA,
    ),
    "s7_userdata_block_info": S7Layout(
        header=_HEADER_USERDATA,
        parameter=_userdata_parameter(0x03, 0x03),
        data=_userdata_data(_BLOCK_INFO_REQUEST_FIELDS, bytes(78)),
        rosctr=ROSCTR_USERDATA,
    ),
    "s7_userdata_set_password": S7Layout(
        header=_HEADER_USERDATA,
        parameter=_userdata_parameter(0x05, 0x01),
        data=_userdata_data(_PASSWORD_REQUEST_FIELDS, b""),
        rosctr=ROSCTR_USERDATA,
    ),
    "s7_userdata_clear_password": S7Layout(
        header=_HEADER_USERDATA,
        parameter=_userdata_parameter(0x05, 0x02),
        data=_userdata_data(_EMPTY_REQUEST_FIELDS, b""),
        rosctr=ROSCTR_USERDATA,
    ),
    "s7_userdata_get_clock": S7Layout(
        header=_HEADER_USERDATA,
        parameter=_userdata_parameter(0x07, 0x01),
        data=_userdata_clock_data(_EMPTY_REQUEST_FIELDS),
        rosctr=ROSCTR_USERDATA,
    ),
    "s7_userdata_set_clock": S7Layout(
        header=_HEADER_USERDATA,
        parameter=_userdata_parameter(0x07, 0x02),
        data=_userdata_clock_data(_CLOCK_REQUEST_FIELDS),
        rosctr=ROSCTR_USERDATA,
    ),
}


#: 「边界变体与正常变体必然同帧」的**操作例外集** —— 登记在案的例外，
#: 不是生成器缺陷。
#:
#: PI 服务的参数块在 snap7 里有 **16 / 18 / 20 / 22 四种长度**（取决于服务
#: 类型与程序块名）：热启动是 20 字节，冷启动是 22 字节（多出 `43 20`），
#: 压缩与拷贝又是别的长度。要正确表达就得引入**变长条件字段**，而 codec
#: 没有这个能力（加它要动内核）。本仓只产**热启动**形态（20 字节），而
#: `s7.plc_control` 的参数**没有可变的维度**（唯一那个参数是常量 FD00H），
#: 因此它的边界变体与正常变体产出相同的帧。
#:
#: ⚠️ 这条例外**必须显式登记在这里**（并在 `catalog.yaml` 的摘要里说明）——
#: 靠「从 catalog 推导」那种隐式办法，例外就藏起来了。
BOUNDARY_SAME_FRAME_OPERATIONS = frozenset({"s7.plc_control"})


def get_layout(name: str) -> S7Layout:
    """按名称取布局，不存在时抛 KeyError。"""
    try:
        return LAYOUTS[name]
    except KeyError as exc:
        raise KeyError(f"不存在 S7 布局 {name!r}，可用布局：{sorted(LAYOUTS)}") from exc
