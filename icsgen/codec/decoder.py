"""按字段布局把字节解码成取值字典。"""

from __future__ import annotations

from typing import Any

from .fields import FIELD_SIZES, Field, parse_array_type


class DecodeError(ValueError):
    """字节数据无法按布局解码。"""


def _unpack_value(ftype: str, data: bytes, offset: int, endian: str = "big") -> Any:
    """从 data 的 offset 处读出一个标量值。"""
    size = FIELD_SIZES.get(ftype)
    if size is None:
        raise DecodeError(f"未知字段类型 {ftype!r}")
    if offset + size > len(data):
        remaining = len(data) - offset
        raise DecodeError(f"数据不足：偏移 {offset} 需要 {size} 字节，实际剩余 {remaining} 字节")
    chunk = data[offset : offset + size]
    if ftype in ("bytes", "guid"):
        # 字节串原样给出：bytes 是 1 字节元素，guid 是整段 16 字节 ——
        # 转 UUID 字符串是解释层的活
        return chunk
    return int.from_bytes(chunk, endian, signed=ftype.startswith("int"))


def _unpack_array(f: Field, data: bytes, offset: int) -> tuple[list[Any], int]:
    """读出定长数组的元素，并返回读完后的偏移。"""
    element = parse_array_type(f.type)
    assert element is not None
    if f.count is None:
        raise DecodeError(f"字段 {f.name!r} 是数组类型但没有声明 count")
    width = FIELD_SIZES.get(element)
    if width is None:
        raise DecodeError(f"未知字段类型 {element!r}")
    total = f.count * width
    if offset + total > len(data):
        remaining = len(data) - offset
        raise DecodeError(
            f"数据不足：偏移 {offset} 需要 {total} 字节，实际剩余 {remaining} 字节"
        )
    if element in ("bytes", "guid"):
        # 字节串元素原样切出：bytes 是 1 字节一个，guid 是整段 16 字节一个
        items = [
            data[offset + index * width : offset + (index + 1) * width]
            for index in range(f.count)
        ]
    else:
        items = [
            int.from_bytes(
                data[offset + index * width : offset + (index + 1) * width],
                f.endian,
                signed=element.startswith("int"),
            )
            for index in range(f.count)
        ]
    return items, offset + total


def _unpack_bitfield(f: Field, data: bytes, offset: int) -> tuple[dict[str, int], int]:
    """拆开位域，返回成员取值与读完后的偏移。"""
    members = f.bit_fields or {}
    if not members:
        raise DecodeError(f"字段 {f.name!r} 是位域但没有声明成员")
    if f.bit_width is None or f.bit_width % 8 != 0:
        raise DecodeError(f"字段 {f.name!r} 的 bit_width 必须是 8 的倍数")
    total = sum(members.values())
    if total != f.bit_width:
        raise DecodeError(
            f"字段 {f.name!r} 的成员位宽之和 {total} 与 bit_width {f.bit_width} 不一致"
        )
    size = f.bit_width // 8
    if offset + size > len(data):
        remaining = len(data) - offset
        raise DecodeError(
            f"数据不足：偏移 {offset} 需要 {size} 字节，实际剩余 {remaining} 字节"
        )
    chunk = data[offset : offset + size]
    values: dict[str, int] = {}
    if f.bit_order == "lsb":
        number = int.from_bytes(chunk, f.endian)
        bit_pos = 0
        for name, width in members.items():
            values[name] = (number >> bit_pos) & ((1 << width) - 1)
            bit_pos += width
        return values, offset + size
    bit_pos = 0
    for name, width in members.items():
        member_value = 0
        for _ in range(width):
            byte = chunk[bit_pos // 8]
            member_value = (member_value << 1) | ((byte >> (7 - bit_pos % 8)) & 1)
            bit_pos += 1
        values[name] = member_value
    return values, offset + size


def decode(fields: tuple[Field, ...], data: bytes, offset: int = 0) -> dict[str, Any]:
    """按 fields 声明把 data 解码成取值字典。

    count_from 字段的元素个数 = 被引用字段的值 ÷ 本字段类型宽度；
    被引用字段声明 count_is_elements 时不再除以宽度，count_adjust 再做一次修正。
    count_of 字段在解码时按普通定长字段处理。
    bytes 类型的变长字段解码为连续的 bytes 对象，与编码器对称。
    """
    values: dict[str, Any] = {}
    for f in fields:
        if f.count_from is not None:
            referenced = values.get(f.count_from)
            if referenced is None:
                raise DecodeError(f"字段 {f.name!r} 依赖的 {f.count_from!r} 尚未解码")
            width = FIELD_SIZES.get(f.type)
            if width is None:
                raise DecodeError(f"未知字段类型 {f.type!r}")
            count = int(referenced)
            if not f.count_is_elements:
                # 引用值是字节计数时换算成元素个数
                count = count // width
            if f.count_adjust is not None:
                count = f.count_adjust(count)
            if f.type == "bytes":
                # bytes 类型宽度为 1，长度即字节数，直接切片返回连续字节串
                if offset + count > len(data):
                    remaining = len(data) - offset
                    raise DecodeError(
                        f"数据不足：偏移 {offset} 需要 {count} 字节，实际剩余 {remaining} 字节"
                    )
                values[f.name] = data[offset : offset + count]
                offset += count
                continue
            items: list[Any] = []
            for _ in range(count):
                items.append(_unpack_value(f.type, data, offset, f.endian))
                offset += width
            values[f.name] = items
            continue
        element = parse_array_type(f.type)
        if element is not None:
            values[f.name], offset = _unpack_array(f, data, offset)
        elif f.type == "bitfield":
            values[f.name], offset = _unpack_bitfield(f, data, offset)
        elif f.type == "bytes" and f.count is not None:
            # 定长 bytes（声明了 count）—— 按 count 整段读回，与
            # `_pack_fixed_bytes` 对称（P5 Task 6；旧写法只读 1 字节）。
            if offset + f.count > len(data):
                remaining = len(data) - offset
                raise DecodeError(
                    f"数据不足：偏移 {offset} 需要 {f.count} 字节，实际剩余 {remaining} 字节"
                )
            values[f.name] = data[offset : offset + f.count]
            offset += f.count
        else:
            values[f.name] = _unpack_value(f.type, data, offset, f.endian)
            offset += FIELD_SIZES[f.type]
    return values
