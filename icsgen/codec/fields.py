"""字段表驱动的编解码内核：字段声明与布局定义。

内核本身不含任何协议知识 —— 协议方通过声明 Field 序列描述报文的字节结构，
由 encoder / decoder 按声明完成转换。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

#: 各字段类型的字节宽度。bytes 视作 1 字节元素组成的数组。
FIELD_SIZES: dict[str, int] = {
    "uint8": 1,
    "int8": 1,
    "uint16": 2,
    "int16": 2,
    "uint24": 3,
    "uint32": 4,
    "int32": 4,
    "bytes": 1,
    # guid 与 bytes 不同：它是一整段 16 字节，不是 1 字节元素组成的数组 ——
    # PROFINET 的 ARUUID 装不进既有的整数类型，也塞不满 bytes 的数组语义。
    "guid": 16,
}

#: 数组类型的类型前缀：array[T]
ARRAY_PREFIX = "array["

#: 位域的合法位序取值
_BIT_ORDERS = frozenset({"msb", "lsb"})


def parse_array_type(ftype: str) -> str | None:
    """``array[T]`` → ``T``；不是数组类型则返回 None。

    数组的元素类型走 FIELD_SIZES 的既有宽度表 —— 不为 array[T] 单开
    一条宽度条目。
    """
    if not ftype.startswith(ARRAY_PREFIX) or not ftype.endswith("]"):
        return None
    return ftype[len(ARRAY_PREFIX) : -1]


@dataclass(frozen=True)
class Field:
    """一个协议字段的声明。

    count_of:  编码时本字段的值由被引用字段的元素个数决定（被引用字段是数组时取其长度）
    count_from: 解码时本字段是变长数组，元素个数由被引用字段的值除以本字段类型宽度得出
    len_from_request: 构造响应时本数组的元素个数取自请求中的该参数，仅用于构造：
                响应数组的参数在请求里（FC03 响应的寄存器数等于请求的 quantity），
                请求数组的参数在同一请求里（FC10 的 values 元素数等于同帧的 quantity）
    len_adjust: 构造响应时元素个数的线性修正，例如 Modbus FC0x01 的响应数据按位打包，
                字节数是线圈数向上取整除以 8
    count_is_elements: 被引用字段给出的是元素个数而非字节数时置真，解码不再除以元素宽度
    count_adjust: 元素个数换算后的线性修正，例如 Modbus FC0x15 的记录长度以寄存器计，
                  字节数是它的两倍
    adjust:    写入长度字段前的换算函数，例如 Modbus 的 byte_count = len(values) * 2
    default:   缺省值，编码时 values 中缺少该字段则使用
    count:     定长元素的个数：type 为 array[T] 时是元素个数；type 为 bytes 时
               是**字节数**（定长字节串，编解码都按它对齐 —— P5 Task 6）。
    bit_width: 位域（type 为 bitfield）的总位宽，必须是 8 的倍数
    bit_fields: 位域成员名 → 位宽；成员位宽之和必须等于 bit_width。
                注意：位分配按**声明顺序**推进，而 dataclass 的相等性忽略
                字典顺序 —— 两个成员顺序不同的位域字段彼此相等，却产出不同
                字节。位域字段不可按相等性比较或用于成员查找。
    bit_order: 位域的位分配方向：msb（默认，成员从字节 0 的最高位开始，与端序无关）
               或 lsb（成员按声明顺序从数值的最低位开始，数值再按 endian 写出）
               —— 只接受这两个取值，拼错（如 "LSB"）会被当场拒绝
    endian:    该字段的字节序：big（默认）或 little
    """

    name: str
    type: str
    count_of: str | None = None
    count_from: str | None = None
    len_from_request: str | None = None
    len_adjust: Callable[[int], int] | None = None
    count_is_elements: bool = False
    count_adjust: Callable[[int], int] | None = None
    adjust: Callable[[int], int] | None = None
    default: Any = None
    count: int | None = None
    bit_width: int | None = None
    bit_fields: dict[str, int] | None = None
    endian: str = "big"
    #: 放在字段列表**末尾**：位置参数调用（Field("x", "uint16", 16, {...}, "little")）
    #: 不会把端序错当成位序 —— 中间插入新字段会让老调用静默错位。
    bit_order: str = "msb"

    def __post_init__(self) -> None:
        """校验位序取值与计数参数互斥。

        位序：取值只有 "msb" 与 "lsb" 两个。非法取值（如 "LSB"）若放过去，
        编解码器会走 `== "lsb"` 的 else 分支**静默按 msb 解释** ——
        字节碰巧不同时只有黄金字节能发现，字节碰巧相同时完全无声。

        计数：`count_of`（变长，由被引用字段定长度）与 `count`（定长个数）
        同时给出是矛盾的，且两侧分派路径不同 —— encoder 先走 `count_of`
        分支并 `continue`（只写一个计数值），decoder 只认 `count_from`、
        会穿过 `type == "bytes" and count is not None` 分支按 `count` 字节读。
        结果是 encode 写 N 字节、decode 读 M 字节（P5 Task 6 复评登记）。
        构造时直接拒收，不给「全仓现在没人这么写」之外的静默不对称留口子。
        """
        if self.bit_order not in _BIT_ORDERS:
            raise ValueError(
                f"字段 {self.name!r} 的 bit_order 非法：{self.bit_order!r}"
                f"（只能是 'msb' 或 'lsb'）"
            )
        if self.count_of is not None and self.count is not None:
            raise ValueError(
                f"字段 {self.name!r} 同时设了 count_of={self.count_of!r} 与 "
                f"count={self.count!r} —— 两者互斥（encoder 走 count_of 分支、"
                f"decoder 走 count 分支，会导致编解码不对称）"
            )


@dataclass(frozen=True)
class Layout:
    """一组字段的布局，描述某个操作类型的请求与响应结构。"""

    request: tuple[Field, ...] = ()
    response: tuple[Field, ...] = ()
