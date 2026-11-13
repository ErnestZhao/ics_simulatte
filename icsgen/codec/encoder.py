"""按字段布局把取值字典编码成字节。"""

from __future__ import annotations

from typing import Any, Mapping

from .fields import FIELD_SIZES, Field, parse_array_type


class CodecError(ValueError):
    """字段值无法按布局编码。"""


def _pack_value(ftype: str, value: Any, endian: str = "big") -> bytes:
    """把单个标量值按类型打包为字节。"""
    size = FIELD_SIZES.get(ftype)
    if size is None:
        raise CodecError(f"未知字段类型 {ftype!r}")
    if ftype == "uint24":
        # 24 位无符号 —— 值域 [0, 0xFFFFFF]。
        # int.to_bytes(3, ...) 对越界值抛的是 OverflowError 而不是 CodecError，
        # 所以必须显式校验才能保住「编码失败一律 CodecError」的契约；
        # 也不许用掩码静默截断（截断会造出说不清来源的字节）。
        try:
            number = int(value)
        except (TypeError, ValueError, OverflowError) as exc:
            raise CodecError(f"值 {value!r} 无法编码为 {ftype}") from exc
        if not 0 <= number <= 0xFFFFFF:
            raise CodecError(f"值 {value!r} 超出 {ftype} 的值域 [0, 0xFFFFFF]")
        # 值域已校验，这里 to_bytes 只会因字节序非法而失败 —— 但那也得是
        # CodecError，否则调用方按 CodecError 抓编码失败时会漏掉它。
        try:
            return number.to_bytes(3, endian)
        except (TypeError, ValueError) as exc:
            raise CodecError(f"字节序 {endian!r} 非法，无法编码为 {ftype}") from exc
    if ftype == "guid":
        # 16 字节定长字节串（UUID / ARUUID）—— 不是整数，原样写出。
        # 长度必须正好 16：短了要报错，不能补零 —— 补出来的字节说不清来源。
        # 整数也要拒绝：bytes(16) 会造出 16 个零字节，等同于静默补零。
        if isinstance(value, int):
            raise CodecError(f"值 {value!r} 无法编码为 {ftype}")
        try:
            raw = bytes(value)
        except (TypeError, ValueError) as exc:
            raise CodecError(f"值 {value!r} 无法编码为 {ftype}") from exc
        if len(raw) != size:
            raise CodecError(f"{ftype} 必须是 {size} 字节，收到 {len(raw)} 字节")
        return raw
    try:
        if ftype == "bytes":
            # bytes 类型视作 1 字节元素：整数按单字节写出，字节串按原样写出
            if isinstance(value, int):
                return bytes([value])
            return bytes(value)
        return int(value).to_bytes(size, endian, signed=ftype.startswith("int"))
    except (TypeError, ValueError) as exc:
        raise CodecError(f"值 {value!r} 无法编码为 {ftype}") from exc


def _pack_array(f: Field, value: Any) -> bytes:
    """打包定长数组：按声明的元素个数逐个写出元素类型。"""
    element = parse_array_type(f.type)
    assert element is not None
    if f.count is None:
        raise CodecError(f"字段 {f.name!r} 是数组类型但没有声明 count")
    if not isinstance(value, (list, tuple)):
        raise CodecError(f"字段 {f.name!r} 是数组类型，值必须是序列")
    if len(value) != f.count:
        raise CodecError(
            f"字段 {f.name!r} 声明 {f.count} 个元素，收到 {len(value)} 个"
        )
    out = bytearray()
    for item in value:
        # 先按既有约定打包，再校验长度 —— 这样元素类型不对时报的是
        # CodecError（_pack_value 把 TypeError/ValueError 包过），
        # 而不是守卫自己抛出的裸 TypeError。
        packed = _pack_value(element, item, f.endian)
        if element == "bytes" and len(packed) != 1:
            # bytes 的元素宽度是 1（FIELD_SIZES 的既有约定）。写成更长的
            # 字节串会让帧长与元素个数对不上 —— 解码器按 1 字节切片会丢数据。
            raise CodecError(
                f"字段 {f.name!r} 的 bytes 元素必须是 1 字节，收到 {len(packed)} 字节"
            )
        out += packed
    return bytes(out)


def _pack_fixed_bytes(f: Field, value: Any) -> bytes:
    """定长 bytes 字段（type="bytes" 且声明了 count）—— 整段按 **字节串** 写出。

    P5 Task 6：闭合裸 bytes 与 count 的编解码不对称 —— 旧写法里 `count` 对
    裸 bytes 是 **空转**：encode 把整个值原样写出（不 pad 到 count）、decode
    又只读 1 字节（`FIELD_SIZES["bytes"]`），两者对不上、静默丢字节。本函数
    把定长 bytes 钉死为 **必须恰好 count 字节**：不多不少，绝不静默补零 /
    截断（补出来的字节说不清来源）。
    """
    if f.count is None:
        raise CodecError(f"字段 {f.name!r} 是 bytes 类型但没有声明 count")
    if isinstance(value, int):
        raw = bytes([value])
    else:
        try:
            raw = bytes(value)
        except (TypeError, ValueError) as exc:
            raise CodecError(f"值 {value!r} 无法编码为定长 bytes") from exc
    if len(raw) != f.count:
        raise CodecError(
            f"字段 {f.name!r} 是定长 {f.count} 字节的 bytes，收到 {len(raw)} 字节"
            "（不许静默补零或截断）"
        )
    return raw


def _pack_bitfield(f: Field, value: Any) -> bytes:
    """打包位域：msb 从字节 0 的最高位开始分配，lsb 从数值的最低位开始分配。"""
    members = f.bit_fields or {}
    if not members:
        raise CodecError(f"字段 {f.name!r} 是位域但没有声明成员")
    if f.bit_width is None or f.bit_width % 8 != 0:
        raise CodecError(f"字段 {f.name!r} 的 bit_width 必须是 8 的倍数")
    total = sum(members.values())
    if total != f.bit_width:
        raise CodecError(
            f"字段 {f.name!r} 的成员位宽之和 {total} 与 bit_width {f.bit_width} 不一致"
        )
    if not isinstance(value, dict):
        raise CodecError(f"字段 {f.name!r} 是位域，值必须是字典")
    if f.bit_order == "lsb":
        # 数值位序：成员按声明顺序从数值 bit 0 开始分配，数值再按端序写出。
        # CIP 的 Network Parameters 用这个方向（ODVA 位定义是数值 LSB-first）。
        number = 0
        bit_pos = 0
        for name, width in members.items():
            if name not in value:
                raise CodecError(f"字段 {f.name!r} 缺少成员 {name!r} 的值")
            member_value = int(value[name])
            if not 0 <= member_value < (1 << width):
                raise CodecError(
                    f"字段 {f.name!r} 的成员 {name!r} 的值 {member_value} 超出 {width} 位"
                )
            number |= member_value << bit_pos
            bit_pos += width
        return number.to_bytes(f.bit_width // 8, f.endian)
    out = bytearray(f.bit_width // 8)
    bit_pos = 0
    for name, width in members.items():
        if name not in value:
            raise CodecError(f"字段 {f.name!r} 缺少成员 {name!r} 的值")
        member_value = int(value[name])
        if not 0 <= member_value < (1 << width):
            raise CodecError(
                f"字段 {f.name!r} 的成员 {name!r} 的值 {member_value} 超出 {width} 位"
            )
        for shift in range(width - 1, -1, -1):
            if (member_value >> shift) & 1:
                out[bit_pos // 8] |= 1 << (7 - bit_pos % 8)
            bit_pos += 1
    return bytes(out)


def _field_default(fields: tuple[Field, ...], name: str) -> Any:
    """取同名字段的缺省值。"""
    for other in fields:
        if other.name == name:
            return other.default
    return None


def encode(fields: tuple[Field, ...], values: Mapping[str, Any]) -> bytes:
    """按 fields 声明把 values 编码成字节。

    count_of 字段写入被引用数组的长度（经 adjust 换算）；
    count_from 字段直接写入 values 中对应数组的各元素。
    数组与被引用字段都没有取值时，退回字段声明的缺省值。
    """
    out = bytearray()
    for f in fields:
        if f.count_of is not None:
            referenced = values.get(f.count_of)
            if referenced is None:
                referenced = _field_default(fields, f.count_of)
            if referenced is None:
                raise CodecError(f"字段 {f.name!r} 依赖的 {f.count_of!r} 缺失")
            if isinstance(referenced, (list, tuple, bytes, bytearray)):
                count = len(referenced)
            else:
                count = int(referenced)
            if f.adjust is not None:
                count = f.adjust(count)
            out += _pack_value(f.type, count, f.endian)
            continue
        if f.count_from is not None:
            items = values.get(f.name)
            if items is None:
                items = f.default
            if items is None:
                raise CodecError(f"缺少数组字段 {f.name!r}")
            # bytes 类型的变长字段，其元素是 1 字节整数或 1 字节字节串，
            # 两种形态都由 _pack_value 统一处理，编码结果与解码器对称。
            for item in items:
                out += _pack_value(f.type, item, f.endian)
            continue
        if f.name not in values:
            if f.default is None:
                raise CodecError(f"缺少字段 {f.name!r} 的值")
            value = f.default
        else:
            value = values[f.name]
        element = parse_array_type(f.type)
        if element is not None:
            out += _pack_array(f, value)
        elif f.type == "bitfield":
            out += _pack_bitfield(f, value)
        elif f.type == "bytes" and f.count is not None:
            out += _pack_fixed_bytes(f, value)
        else:
            out += _pack_value(f.type, value, f.endian)
    return bytes(out)
