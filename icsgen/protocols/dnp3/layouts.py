"""DNP3 应用层的字段布局。

布局描述**功能码之后**的字节（请求侧是对象，响应侧是 IIN + 对象）——
应用控制字节、功能码与链路/传输层由适配器与 `framing` 分别拼装，与
Modbus 把功能码交给适配器是同一套分工。

对象头一律按 IEEE 1815 的三层写法声明：``group``（组号）、
``variation``（变体号）、``qfi``（限定符），其后才是数量/指标/取值。
把这三个字节显式写进布局而不是藏在适配器里，是为了让变异与预览都能
看见它们 —— tshark 的解法也是逐字解出这三字节。

⚠️ DNP3 的多字节整数是**小端**，浮点数是 IEEE 754 小端单精度。内核的
``FIELD_SIZES`` 没有 float32，故浮点取值声明成 ``bytes``（4 字节定长），
由适配器把十进制参数换成字节串（S7 的整块字节注入是同一个套路）。

⚠️ 带品质的对象是**品质字节在前、取值在后**（g22v1 / g30v5 / g40v1 / g43v5 都是）。
写成「先取值后品质」时 tshark 一声不响 —— 它只是把 5 字节当成
「4 字节浮点 + 1 字节尾巴」按自己的顺序读，17.0 会被解成 37849088，
一个数字对不上的**静默错帧**，只能靠与真帧逐字节对拍才能发现。

⚠️ **变体号决定 tshark 把 4 字节读成整数还是浮点**，这一条与教科书差异最大：
`g30v1` / `g40v1` 是 32 位**整数**（它把同一批字节读成 1099431936 而不是
17.0，且不报任何告警），浮点形式只有 `g30v5`（输入）与 `g43v5`（输出控制）
它认得。写成 `g45v1`（规范里的 float 设定点）或 `g28v*`（Analog Output —
Measurement）时 tshark 只给「Unknown Object\\Variation」告警，解不出取值 ——
故浮点一律走 v5，整数走 v1。

⚠️ 限定符的取值以 **tshark 的范围码表**为准，它与教科书不完全一致：
`0x01` 才是「16 位起止指标」（Start and Stop Indices），`0x06` 是「无范围
字段」，而教科书常见的 `0x0C` 在 tshark 里是**未知范围码** —— 它会把后面
的字节当作第二个对象头的开始，报一条 Malformed。

⚠️ 所有布局的单边总长都控制在 15 字节以内 —— 一个传输块最多装
15 字节应用数据（`framing.MAX_CHUNK_DATA`），超出就要分块。分块帧 tshark
仍能解出应用层，但控制命令的长形式（g12v1 CROB）它把 `Count` 读在
`On Time` 之前，与 IEEE 1815 的字段序相反，对拍没有意义 —— 故控制命令
一律用 g11v1（单字节控制码，等价短形式）。分块路径由
`tests/test_dnp3_framing.py` 自己往返还拍，不依赖 tshark。
"""

from __future__ import annotations

from icsgen.codec.fields import Field, Layout

#: 响应侧的 IIN1/IIN2 成对字段（内部指示字节，tshark 逐位解出）。
#: 真帧统计（emrek + bro 的 6600 余条应答）里 IIN 绝大多数是 0x0000 ——
#: 正常应答就是「无指示」；bit0（IIN2 的 0x01）在 tshark 里是
#: 「Function Code not implemented」，把它当缺省值会让每条正常应答
#: 都被解成一个功能码未实现的告警。
_IIN = (Field("iin1", "uint8", default=0x00), Field("iin2", "uint8", default=0x00))

#: 对象头三字节 + 「1 字节指标前缀 + 单指标」的限定符与数量
def _object(group: int, variation: int, qfi: int = 0x18) -> tuple[Field, ...]:
    """对象头：组号、变体号、限定符，随后是 16 位小端的条目数与 1 字节指标。

    限定符 0x18 = 前缀码 1（1 字节指标前缀）+ 范围码 8（16 位单字段计数），
    tshark 逐字段解成 `Quantity (16 bit)` 与 `Index (8 bit)` —— 先条目数
    再指标，就是这个顺序。
    """
    return (
        Field("group", "uint8", default=group),
        Field("variation", "uint8", default=variation),
        Field("qfi", "uint8", default=qfi),
        Field("quantity", "uint16", default=1, endian="little"),
        Field("index", "uint8", default=1),
    )


#: 类轮询（g60）：变体号就是等级号 + 1，限定符 0x06 = 无指标。
#:
#: ⚠️ 对象头三字节带 `class_` 前缀 —— 内核的取值字典**按字段名索引**，
#: 而应答侧的 g1v1 也有 group/variation/qfi 三个同名字段（那是另一个
#: 对象）；请求侧的参数 `variation`（等级号）一旦撞进应答的对象头，
#: 轮询请求就会被写成 g1v1 的限定符。带前缀同时让预览页读得懂。
_READ_CLASS = Layout(
    request=(
        Field("class_group", "uint8", default=0x3C),
        Field("class_variation", "uint8", default=0x01),
        Field("class_qfi", "uint8", default=0x06),
    ),
    response=(*_IIN, *_object(1, 1), Field("flags", "uint8", default=0x00)),
)

#: 点位读取的请求形式：g? v? + 限定符 0x01 + 16 位小端的起止指标
def _read_request(group: int, variation: int = 1) -> tuple[Field, ...]:
    return (
        Field("group", "uint8", default=group),
        Field("variation", "uint8", default=variation),
        Field("qfi", "uint8", default=0x01),
        Field("start", "uint16", default=1, endian="little"),
        Field("stop", "uint16", default=3, endian="little"),
    )


#: 单点二进制输入（g1v1）：响应是一个单比特标志字节
_BINARY_INPUT = Layout(
    request=_read_request(1),
    response=(*_IIN, *_object(1, 1), Field("flags", "uint8", default=0x00)),
)

#: 二进制输出状态（g10v2）：响应的取值是输出状态字节。
#: 读取用 v2 而不是 v1 —— tshark 把 g10v1 叫 `Binary Output`、把 g10v2 叫
#: `Binary Output Status`，操心的就是后者。
_BINARY_OUTPUT = Layout(
    request=_read_request(10, 2),
    response=(*_IIN, *_object(10, 2), Field("status", "uint8", default=0x01)),
)

#: 模拟量输入（g30v5 = 32 位浮点）：1 字节品质 + 4 字节小端浮点。
#: ⚠️ 不用语义上也说得通的 g30v1 —— 那个变体在 tshark 里是 32 位**整数**，
#: 同一批浮点字节会被读成 1099431936（一声不响的数字错帧）。
_ANALOG_INPUT = Layout(
    request=_read_request(30, 5),
    response=(
        *_IIN,
        *_object(30, 5),
        Field("flags", "uint8", default=0x00),
        Field("value", "bytes", count=4, default=b"\x00\x00\x88\x41"),
    ),
)

#: 模拟量输出状态（g40v1 = 32 位**整数** + 品质）。
#: ⚠️ 不用 IEEE 1815 里更贴切的 g28（Analog Output — Measurement）——
#: tshark 对 g28 的**任何变体**都只给「Unknown Object\\Variation」告警，
#: 解不出指标与取值；g40v1 是它能认的形式。这个对象的取值是整数，
#: 故布局里它是 `uint32` 而不是 4 字节浮点（浮点走 `_WRITE_ANALOG`）。
_ANALOG_OUTPUT = Layout(
    request=_read_request(40),
    response=(
        *_IIN,
        *_object(40, 1),
        Field("flags", "uint8", default=0x00),
        Field("value", "uint32", default=17, endian="little"),
    ),
)

#: 累计量（g22v1）：1 字节品质 + 32 位小端计数
_COUNTER = Layout(
    request=_read_request(22),
    response=(
        *_IIN,
        *_object(22, 1),
        Field("flags", "uint8", default=0x00),
        Field("value", "uint32", default=1000, endian="little"),
    ),
)

#: 控制命令（g11v1 = 无时延的输出控制码，1 字节）
_CONTROL_RELAY = Layout(
    request=(*_object(11, 1), Field("op_type", "uint8", default=0x03)),
    response=(*_IIN, *_object(10, 2), Field("status", "uint8", default=0x01)),
)

#: 写模拟量输出设定点（g43v5 = 1 字节控制码 + 32 位浮点）。
#: ⚠️ 规范里 float 设定点是 g45，但 tshark 对 g45 的任何变体都给
#: 「Unknown Object\\Variation」；g43v5（tshark 叫 32-Bit Floating Point
#: Output Event w/o Time）是它能逐字段解出的浮点写入形式，控制码字节
#: 被解成 `Control Status`（0 = Req. Accepted/Init/Queued）。
_WRITE_ANALOG = Layout(
    request=(
        *_object(43, 5),
        Field("code", "uint8", default=0x00),
        Field("value", "bytes", count=4, default=b"\x00\x00\x88\x41"),
    ),
    response=(
        *_IIN,
        *_object(43, 5),
        Field("code", "uint8", default=0x00),
        Field("value", "bytes", count=4, default=b"\x00\x00\x88\x41"),
    ),
)

#: 重启类请求没有对象；应答的 IIN1 置 Device Restart（0x80）
_RESTART = Layout(
    request=(),
    response=(Field("iin1", "uint8", default=0x80), Field("iin2", "uint8", default=0x00)),
)

#: 确认（功能码 0）：主站对非请求响应的确认，本身没有对象
_CONFIRM = Layout(
    request=(),
    response=(*_IIN, *_object(1, 1), Field("flags", "uint8", default=0x00)),
)

#: 名称 → 布局
LAYOUTS: dict[str, Layout] = {
    "read_class": _READ_CLASS,
    "binary_input": _BINARY_INPUT,
    "binary_output": _BINARY_OUTPUT,
    "analog_input": _ANALOG_INPUT,
    "analog_output": _ANALOG_OUTPUT,
    "counter": _COUNTER,
    "control_relay": _CONTROL_RELAY,
    "write_analog": _WRITE_ANALOG,
    "restart": _RESTART,
    "confirm": _CONFIRM,
}


def get_layout(name: str) -> Layout:
    """按名称取布局，不存在时抛 KeyError。"""
    try:
        return LAYOUTS[name]
    except KeyError as exc:
        raise KeyError(f"不存在布局 {name!r}，可用布局：{sorted(LAYOUTS)}") from exc
