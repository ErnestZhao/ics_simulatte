"""codec 的扩展字段类型：定长数组、位域与按字段端序。"""

import pytest

from icsgen.codec.decoder import DecodeError, decode
from icsgen.codec.encoder import CodecError, encode
from icsgen.codec.fields import Field, parse_array_type


def test_parse_array_type_extracts_element_type():
    assert parse_array_type("array[uint16]") == "uint16"
    assert parse_array_type("array[int32]") == "int32"
    assert parse_array_type("uint16") is None
    assert parse_array_type("bytes") is None


def test_array_field_encodes_fixed_number_of_elements():
    fields = (Field("values", "array[uint16]", count=3),)
    assert encode(fields, {"values": [1, 2, 3]}) == b"\x00\x01\x00\x02\x00\x03"


def test_array_field_decodes_back_to_the_same_elements():
    fields = (Field("values", "array[uint16]", count=3),)
    decoded = decode(fields, b"\x00\x01\x00\x02\x00\x03")
    assert decoded == {"values": [1, 2, 3]}


def test_array_field_round_trip_is_symmetric():
    fields = (Field("values", "array[uint8]", count=4),)
    values = {"values": [0x10, 0x20, 0x30, 0x40]}
    assert decode(fields, encode(fields, values)) == values


def test_array_field_without_count_is_rejected():
    fields = (Field("values", "array[uint16]"),)
    with pytest.raises(CodecError):
        encode(fields, {"values": [1]})


def test_array_field_rejects_non_sequence():
    fields = (Field("values", "array[uint16]", count=1),)
    with pytest.raises(CodecError):
        encode(fields, {"values": 1})


def test_array_field_reports_short_data():
    fields = (Field("values", "array[uint16]", count=3),)
    with pytest.raises(DecodeError):
        decode(fields, b"\x00\x01")


def test_bitfield_packs_members_from_the_high_bits():
    """第一个成员占字节 0 的最高位。"""
    fields = (Field("flags", "bitfield", bit_width=16, bit_fields={"mode": 8, "level": 8}),)
    assert encode(fields, {"flags": {"mode": 0xA5, "level": 0x5A}}) == b"\xa5\x5a"


def test_bitfield_decodes_back_to_the_same_members():
    fields = (Field("flags", "bitfield", bit_width=16, bit_fields={"mode": 8, "level": 8}),)
    decoded = decode(fields, b"\xa5\x5a")
    assert decoded == {"flags": {"mode": 0xA5, "level": 0x5A}}


def test_bitfield_crosses_byte_boundary():
    """位宽之和等于 bit_width，成员可以跨字节边界。"""
    fields = (
        Field("mixed", "bitfield", bit_width=32, bit_fields={"a": 1, "b": 15, "c": 16}),
    )
    values = {"mixed": {"a": 1, "b": 0x1234, "c": 0xBEEF}}
    # a 占最高 1 位、b 占接下来 15 位、c 占最低 16 位
    packed = (1 << 31) | (0x1234 << 16) | 0xBEEF
    assert encode(fields, values) == packed.to_bytes(4, "big")
    assert decode(fields, packed.to_bytes(4, "big")) == values


def test_bitfield_rejects_member_width_mismatch():
    fields = (Field("flags", "bitfield", bit_width=16, bit_fields={"mode": 4}),)
    with pytest.raises(CodecError):
        encode(fields, {"flags": {"mode": 1}})


def test_bitfield_rejects_value_out_of_range():
    fields = (Field("flags", "bitfield", bit_width=8, bit_fields={"mode": 4}),)
    with pytest.raises(CodecError):
        encode(fields, {"flags": {"mode": 99}})


def test_bitfield_rejects_missing_member():
    fields = (Field("flags", "bitfield", bit_width=16, bit_fields={"a": 8, "b": 8}),)
    with pytest.raises(CodecError):
        encode(fields, {"flags": {"a": 1}})


def test_bitfield_lsb_order_packs_members_from_the_low_bits():
    """bit_order="lsb"：成员从数值的最低位开始分配。"""
    fields = (
        Field(
            "net_params",
            "bitfield",
            bit_width=16,
            bit_fields={
                "connection_size": 9,
                "variable": 1,
                "priority": 2,
                "reserved": 1,
                "connection_type": 2,
                "redundant_owner": 1,
            },
            bit_order="lsb",
            endian="little",
        ),
    )
    values = {
        "net_params": {
            "connection_size": 504,
            "variable": 1,
            "priority": 0,
            "reserved": 0,
            "connection_type": 0,
            "redundant_owner": 0,
        }
    }
    # 数值 = 504 | (1 << 9) = 0x03f8，按小端写出
    assert encode(fields, values) == b"\xf8\x03"
    assert decode(fields, b"\xf8\x03") == values


def test_bitfield_lsb_order_matches_the_odva_network_parameters():
    """ODVA Network Parameters —— pycomm 的 CONNECTION_PARAMETER['Default'] = 0x43f8。"""
    members = {
        "connection_size": 9,
        "variable": 1,
        "priority": 2,
        "reserved": 1,
        "connection_type": 2,
        "redundant_owner": 1,
    }
    fields = (
        Field(
            "net_params",
            "bitfield",
            bit_width=16,
            bit_fields=members,
            bit_order="lsb",
            endian="little",
        ),
    )
    values = {
        "net_params": {
            "connection_size": 504,
            "variable": 1,
            "priority": 0,
            "reserved": 0,
            "connection_type": 2,
            "redundant_owner": 0,
        }
    }
    assert encode(fields, values) == b"\xf8\x43"
    assert decode(fields, b"\xf8\x43") == values


def test_bitfield_default_order_is_unchanged():
    """默认仍是 msb —— 既有布局的行为一字不改。"""
    fields = (Field("flags", "bitfield", bit_width=16, bit_fields={"mode": 8, "level": 8}),)
    assert encode(fields, {"flags": {"mode": 0xA5, "level": 0x5A}}) == b"\xa5\x5a"


def test_bitfield_lsb_order_rejects_a_missing_member():
    fields = (
        Field(
            "net_params",
            "bitfield",
            bit_width=16,
            bit_fields={
                "connection_size": 9,
                "variable": 1,
                "priority": 2,
                "reserved": 1,
                "connection_type": 2,
                "redundant_owner": 1,
            },
            bit_order="lsb",
            endian="little",
        ),
    )
    with pytest.raises(CodecError):
        encode(fields, {"net_params": {"connection_size": 504}})


def test_bitfield_lsb_order_rejects_a_value_out_of_range():
    fields = (
        Field(
            "net_params",
            "bitfield",
            bit_width=16,
            bit_fields={
                "connection_size": 9,
                "variable": 1,
                "priority": 2,
                "reserved": 1,
                "connection_type": 2,
                "redundant_owner": 1,
            },
            bit_order="lsb",
            endian="little",
        ),
    )
    with pytest.raises(CodecError):
        encode(
            fields,
            {
                "net_params": {
                    "connection_size": 504,
                    "variable": 2,
                    "priority": 0,
                    "reserved": 0,
                    "connection_type": 0,
                    "redundant_owner": 0,
                }
            },
        )


def test_little_endian_field_is_encoded_little_endian():
    fields = (Field("value", "uint16", endian="little"),)
    assert encode(fields, {"value": 0x1234}) == b"\x34\x12"
    assert decode(fields, b"\x34\x12") == {"value": 0x1234}


def test_big_endian_remains_the_default():
    fields = (Field("value", "uint16"),)
    assert encode(fields, {"value": 0x1234}) == b"\x12\x34"


def test_little_endian_signed_field():
    fields = (Field("value", "int16", endian="little"),)
    assert encode(fields, {"value": -2}) == b"\xfe\xff"
    assert decode(fields, b"\xfe\xff") == {"value": -2}


def test_little_endian_array_field():
    fields = (Field("values", "array[uint16]", count=2, endian="little"),)
    assert encode(fields, {"values": [0x1234, 0x5678]}) == b"\x34\x12\x78\x56"


def test_count_of_field_honors_its_own_endian():
    """计数标量按自己的端序写出 —— ENIP 的计数是小端。"""
    fields = (
        Field("count", "uint16", count_of="values", endian="little"),
        Field("values", "array[uint16]", count=3, endian="little"),
    )
    assert encode(fields, {"values": [1, 2, 3]}) == b"\x03\x00\x01\x00\x02\x00\x03\x00"


def test_count_from_field_honors_its_own_endian():
    """变长数组的元素个数与元素本身都按自己的端序处理。

    count_from 的既有语义是「被引用字段给的是字节数，元素个数 = 字节数 ÷
    元素宽度」—— 6 字节就是 3 个 uint16。
    """
    fields = (
        Field("length", "uint16", endian="little"),
        Field("values", "uint16", count_from="length", endian="little"),
    )
    assert decode(fields, b"\x06\x00\x34\x12\x78\x56\x02\x00") == {
        "length": 6,
        "values": [0x1234, 0x5678, 2],
    }


def test_array_rejects_wrong_element_count():
    fields = (Field("values", "array[uint16]", count=3),)
    with pytest.raises(CodecError):
        encode(fields, {"values": [1, 2]})


def test_array_of_signed_elements_keeps_the_sign():
    fields = (Field("values", "array[int16]", count=2, endian="little"),)
    assert decode(fields, b"\xff\xff\x02\x00") == {"values": [-1, 2]}


def test_array_of_bytes_round_trips_as_bytes():
    """bytes 元素解码回字节，不能变成整数 —— 往返必须对称。"""
    fields = (Field("values", "array[bytes]", count=2),)
    encoded = encode(fields, {"values": [b"\x01", b"\x02"]})
    assert encoded == b"\x01\x02"
    assert decode(fields, encoded) == {"values": [b"\x01", b"\x02"]}


def test_variant_default_for_fixed_array_has_exactly_count_elements():
    """变体规划的缺省值必须能被编码器接受 —— 元素个数正好 count。"""
    from icsgen.protocols.variants import _default_for

    f = Field("values", "array[uint32]", count=3)
    assert _default_for(f) == [0, 0, 0]


def test_variant_default_for_bitfield_covers_every_member():
    """位域的缺省值必须给每个成员都有值 —— 否则编码器报缺成员。"""
    from icsgen.protocols.variants import _default_for

    f = Field("flags", "bitfield", bit_width=8, bit_fields={"a": 4, "b": 4})
    assert _default_for(f) == {"a": 0, "b": 0}


def test_array_of_bytes_rejects_elements_longer_than_one_byte():
    """bytes 元素的宽度是 1 —— 写更长的字节串会让帧长与元素个数对不上。"""
    fields = (Field("values", "array[bytes]", count=2),)
    with pytest.raises(CodecError):
        encode(fields, {"values": [b"\x01\x02", b"\x03\x04"]})


def test_variant_default_for_array_of_bytes_is_bytes():
    """array[bytes] 的缺省值也要是字节串，否则解出来会变成整数。"""
    from icsgen.protocols.variants import _default_for

    f = Field("values", "array[bytes]", count=2)
    assert _default_for(f) == [b"\x00", b"\x00"]


def test_array_of_bytes_rejects_a_non_bytes_element_with_a_codec_error():
    """元素类型不对时报 CodecError —— 不能让裸 TypeError 穿透。"""
    fields = (Field("values", "array[bytes]", count=2),)
    with pytest.raises(CodecError):
        encode(fields, {"values": ["ab", "cd"]})


def test_array_of_bytes_accepts_a_single_byte_integer():
    """整数按单字节写出 —— 与标量 bytes、变长 bytes 两条路径一致。"""
    fields = (Field("values", "array[bytes]", count=2),)
    assert encode(fields, {"values": [5, 6]}) == b"\x05\x06"


def test_field_rejects_an_illegal_bit_order():
    """bit_order 只认 "msb" 与 "lsb" —— 拼错（如 "LSB"）当场拒绝。

    编解码器走的是 `== "lsb"` 的二分支：非法取值会被**静默按 msb 解释**，
    字节碰巧不同时只有黄金字节能发现，字节碰巧相同时完全无声。
    """
    with pytest.raises(ValueError):
        Field("flags", "bitfield", bit_width=16, bit_fields={"a": 8, "b": 8}, bit_order="LSB")


def test_uint24_round_trips_with_three_bytes():
    """24 位字段占 3 字节 —— S7 的地址项就是 3 字节（区域内偏移）。"""
    fields = (Field("address", "uint24", endian="big"),)
    data = encode(fields, {"address": 0xABCDEF})
    assert data == bytes.fromhex("abcdef")
    assert decode(fields, data) == {"address": 0xABCDEF}


def test_uint24_rejects_a_value_above_its_range():
    """0x1000000 装不进 3 字节 —— 必须报错，不许静默截断。"""
    fields = (Field("address", "uint24", endian="big"),)
    # 先钉住类型本身是已知且可编码的 —— 否则「未知字段类型」也会抛
    # CodecError，下面的断言就成了空转。
    assert encode(fields, {"address": 0xFFFFFF}) == b"\xff\xff\xff"
    with pytest.raises(CodecError):
        encode(fields, {"address": 0x1000000})


def test_uint24_rejects_a_negative_value():
    """uint24 无符号 —— 负数同样越界，必须报错而不是绕回。"""
    fields = (Field("address", "uint24", endian="big"),)
    # 先钉住类型本身是已知且可编码的、下界 0 合法 —— 否则「未知字段类型」
    # 也会抛 CodecError，下面的断言就成了空转。
    assert encode(fields, {"address": 0}) == b"\x00\x00\x00"
    with pytest.raises(CodecError):
        encode(fields, {"address": -1})


def test_uint24_honors_the_endian_of_its_own_field():
    """端序是每字段属性 —— 小端字段写出的是反序的 3 字节。"""
    fields = (Field("address", "uint24", endian="little"),)
    data = encode(fields, {"address": 0xABCDEF})
    assert data == bytes.fromhex("efcdab")
    assert decode(fields, data) == {"address": 0xABCDEF}


def test_uint24_rejects_a_value_that_is_not_a_number():
    """值转不成整数时报 CodecError —— 不能让裸 ValueError 穿透。"""
    fields = (Field("address", "uint24", endian="big"),)
    with pytest.raises(CodecError):
        encode(fields, {"address": "abc"})


def test_uint24_rejects_an_illegal_endian_with_a_codec_error():
    """字节序非法时报 CodecError —— 与同函数其它类型的失败口径一致。"""
    fields = (Field("address", "uint24", endian="Big"),)
    with pytest.raises(CodecError):
        encode(fields, {"address": 1})


def test_uint24_rejects_a_non_finite_value():
    """inf 转不成整数 —— 越界/非法一律 CodecError，不许裸 OverflowError 穿透。"""
    fields = (Field("address", "uint24", endian="big"),)
    with pytest.raises(CodecError):
        encode(fields, {"address": float("inf")})


def test_field_accepts_the_two_legal_bit_orders():
    assert Field("flags", "bitfield", bit_width=16, bit_fields={"a": 8, "b": 8}).bit_order == "msb"
    assert (
        Field("flags", "bitfield", bit_width=16, bit_fields={"a": 8, "b": 8}, bit_order="lsb").bit_order
        == "lsb"
    )


def test_guid_round_trips_as_sixteen_bytes():
    """guid 是 16 字节定长字节串 —— PROFINET 的 ARUUID 就是它。"""
    fields = (Field("ar_uuid", "guid"),)
    raw = bytes(range(16))
    assert encode(fields, {"ar_uuid": raw}) == raw
    assert decode(fields, raw) == {"ar_uuid": raw}


def test_guid_rejects_a_value_that_is_not_sixteen_bytes():
    """长度不对必须报错 —— 静默补零会造出说不清来源的字节。"""
    fields = (Field("ar_uuid", "guid"),)
    # 先钉住类型本身是已知且可编码的 —— 否则「未知字段类型」也会抛
    # CodecError，下面的断言就成了空转。
    assert encode(fields, {"ar_uuid": bytes(16)}) == bytes(16)
    with pytest.raises(CodecError):
        encode(fields, {"ar_uuid": b"\x00" * 15})


def test_guid_rejects_a_value_longer_than_sixteen_bytes():
    """多给字节同样要报错 —— 帧长与声明对不上。"""
    fields = (Field("ar_uuid", "guid"),)
    assert encode(fields, {"ar_uuid": bytes(16)}) == bytes(16)
    with pytest.raises(CodecError):
        encode(fields, {"ar_uuid": b"\x00" * 17})


def test_guid_decodes_to_a_bytes_object_not_a_string():
    """解码给 bytes —— 线上就是 16 字节，转 UUID 字符串是解释层的活。"""
    fields = (Field("ar_uuid", "guid"),)
    decoded = decode(fields, bytes(range(16)))
    assert isinstance(decoded["ar_uuid"], bytes)
    assert not isinstance(decoded["ar_uuid"], str)


def test_guid_reports_short_data():
    """数据不足 16 字节时报 DecodeError —— 不能读出半个 UUID。"""
    fields = (Field("ar_uuid", "guid"),)
    # 先钉住类型本身是已知且可解码的 —— 否则「未知字段类型」同样抛
    # DecodeError，下面的断言就成了空转。
    assert decode(fields, bytes(16)) == {"ar_uuid": bytes(16)}
    with pytest.raises(DecodeError):
        decode(fields, b"\x00" * 15)


def test_array_of_guid_decodes_back_to_bytes_elements():
    """array[guid] 的元素同样解成 bytes —— 与标量 guid 口径一致。"""
    fields = (Field("uuids", "array[guid]", count=2),)
    first = bytes(range(16))
    second = bytes(range(16, 32))
    encoded = encode(fields, {"uuids": [first, second]})
    assert encoded == first + second
    assert decode(fields, encoded) == {"uuids": [first, second]}


def test_guid_rejects_an_integer_instead_of_padding_it_with_zeros():
    """整数必须被拒 —— bytes(16) 会造出 16 个零字节并通过长度校验，
    那正是「静默补零造出说不清来源的字节」。"""
    fields = (Field("ar_uuid", "guid"),)
    # 先钉住类型本身是已知且可编码的 —— 否则「未知字段类型」也会抛
    # CodecError，下面的断言就成了空转。
    assert encode(fields, {"ar_uuid": bytes(16)}) == bytes(16)
    # 整数若被放行，bytes(16) 就会静默变成 16 个零字节 —— ARUUID 全零。
    with pytest.raises(CodecError):
        encode(fields, {"ar_uuid": 16})


def test_array_of_guid_rejects_an_element_that_is_not_sixteen_bytes():
    """元素长度不符同样要报错 —— 补零会造出说不清来源的字节。"""
    fields = (Field("uuids", "array[guid]", count=1),)
    with pytest.raises(CodecError, match="guid 必须是 16 字节，收到 15 字节"):
        encode(fields, {"uuids": [b"\x00" * 15]})


def test_array_of_guid_reports_short_data():
    """声明的元素数多于数据时报 DecodeError —— 不能读出半个 UUID。"""
    fields = (Field("uuids", "array[guid]", count=2),)
    # 先钉住类型本身是已知且可解码的 —— 否则「未知字段类型」同样抛
    # DecodeError，下面的断言就成了空转。
    assert decode(fields, bytes(32)) == {"uuids": [bytes(16), bytes(16)]}
    with pytest.raises(DecodeError):
        decode(fields, bytes(16))


# ------------------------------------------------------------------ 定长 bytes（P5 Task 6）
#
# 裸 bytes 字段声明 count 时的编解码对称性。尾巴 #6 登记的不对称：旧写法里
# count 对裸 bytes 是空转 —— encode 把整个值原样写出、decode 只读 1 字节，
# 静默丢字节。修好后 count = 字节数，编解码都按它对齐。


def test_fixed_bytes_field_round_trips_symmetrically():
    fields = (Field("blob", "bytes", count=6),)
    values = {"blob": b"\x01\x02\x03\x04\x05\x06"}
    encoded = encode(fields, values)
    assert encoded == b"\x01\x02\x03\x04\x05\x06"
    assert decode(fields, encoded) == values
    assert encode(fields, decode(fields, encoded)) == encoded


def test_fixed_bytes_field_does_not_drop_trailing_bytes():
    """回归守卫：多字节的定长 bytes 必须整段读回 —— 旧实现只读 1 字节。"""
    fields = (Field("blob", "bytes", count=3),)
    decoded = decode(fields, b"\xaa\xbb\xcc")
    assert decoded == {"blob": b"\xaa\xbb\xcc"}


def test_fixed_bytes_field_rejects_a_value_that_is_too_short():
    fields = (Field("blob", "bytes", count=6),)
    with pytest.raises(CodecError, match="定长 6 字节的 bytes，收到 2 字节"):
        encode(fields, {"blob": b"\x01\x02"})


def test_fixed_bytes_field_rejects_a_value_that_is_too_long():
    """不许静默截断 —— 多余字节要报错，而不是丢掉。"""
    fields = (Field("blob", "bytes", count=6),)
    with pytest.raises(CodecError, match="收到 7 字节"):
        encode(fields, {"blob": b"\x01" * 7})


def test_fixed_bytes_field_reports_short_data_on_decode():
    fields = (Field("blob", "bytes", count=6),)
    with pytest.raises(DecodeError):
        decode(fields, b"\x01\x02\x03")


def test_variable_bytes_with_count_from_is_still_symmetric():
    """count_from 的变长 bytes 路径不受影响 —— 与定长 count 是两条路。"""
    fields = (
        Field("n", "uint8", count_of="blob"),
        Field("blob", "bytes", count_from="n"),
    )
    values = {"n": 4, "blob": b"\xde\xad\xbe\xef"}
    assert decode(fields, encode(fields, values)) == values


def test_field_rejects_count_together_with_count_of():
    """`count_of` 与 `count` 互斥 —— 构造时当场拒收。

    这组写法在两侧走不相同的分派：encoder 的 `count_of` 分支在前并
    `continue`（只写一个计数值），decoder 只认 `count_from`、会穿过
    `bytes + count` 分支按 `count` 字节读 —— encode 写 1 字节、decode 读
    N 字节。P5 Task 6 复评登记：全仓现有布局都用 `count_from` 走变长路径，
    所以这不是可执行 bug，但必须堵掉未来的误用（不靠“没人这么写”兼容）。
    """
    with pytest.raises(ValueError, match="互斥"):
        Field("blob", "bytes", count=4, count_of="n")

    # 合法组合不得误伤：定长 count / 变长 count_from / 只当计数器的 count_of
    assert Field("blob", "bytes", count=4).count == 4
    assert Field("blob", "bytes", count_from="n").count_from == "n"
    assert Field("n", "uint8", count_of="blob").count_of == "blob"
