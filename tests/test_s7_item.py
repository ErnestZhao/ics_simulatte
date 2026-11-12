"""S7comm 的地址项：item spec、区域码与传输尺寸。

S7 全链路是**大端**（网络序）—— 与 ENIP 的小端相反。所以这里的断言一律
**逐字节**：期望值写成十六进制常量，不做「解出来相等」式的断言。

黄金值的出处：python-snap7 3.5.0 的
  · `snap7/datatypes.py` 第 112-122 行 —— 请求项打包（12 字节布局），
  · `snap7/datatypes.py` 第 23-48 行 —— `S7Area` / `S7WordLen` 枚举，
  · `snap7/datatypes.py` 第 55-73 行 —— `S7DataTypes.WORD_LEN_SIZE` 宽度表，
  · `snap7/server/__init__.py` 第 1596-1617 行 —— 服务端解析同一份布局，
  · `snap7/server/__init__.py` 第 941-949 行与第 1009-1017 行 —— 服务端把
    传输尺寸换算成字节数，
以及 tshark 4.4.14 的 `s7comm.param.item.area` / `s7comm.param.item.transp_size`
值表（`tshark -G values`）。
snap7 不是本仓的依赖，故这里只引用其字节布局，不在测试里 import 它。
"""

import struct

import pytest

from icsgen.protocols.s7 import item as item_mod


# ---- 请求项的字节布局 ----


def test_item_is_twelve_bytes_with_a_three_byte_address():
    """请求项 12 字节：0x12 | 0x0A | 语法 | 尺寸 | 个数(2) | DB(2) | 区域 | 地址(3)。"""
    item = item_mod.build_item(
        transport_size=0x02, count=4, db=1, area=0x84, address=0
    )
    assert len(item) == 12
    assert item == bytes.fromhex("120a10020004000184000000")


def test_item_matches_the_snap7_golden_bytes():
    """黄金值照 snap7 `S7DataTypes.encode_address`（datatypes.py 第 112-122 行）。

    三个区域各来一份：DB（带 DB 号）、标志位 M（DB 号恒 0）、输入 I。
    地址是 snap7 换算过的**线上值**（字节地址 × 8，见 `encode_address`）。
    """
    assert item_mod.build_item(
        transport_size=0x02, count=4, db=1, area=0x84, address=0
    ) == bytes.fromhex("120a10020004000184000000")
    assert item_mod.build_item(
        transport_size=0x02, count=4, db=0, area=0x83, address=0
    ) == bytes.fromhex("120a10020004000083000000")
    # 输入 IW20 —— snap7 把字节地址 20 换成位地址 160（0xA0）。
    assert item_mod.build_item(
        transport_size=0x04, count=1, db=0, area=0x81, address=160
    ) == bytes.fromhex("120a100400010000810000a0")


def test_item_carries_the_variable_specification_marker():
    """头两字节是 0x12（变量规格标记）与 0x0A（其后地址规格 10 字节）。"""
    item = item_mod.build_item(
        transport_size=0x02, count=1, db=0, area=0x84, address=0
    )
    assert item[0] == 0x12
    assert item[1] == 0x0A
    # 0x0A 正是其后 10 字节的地址规格
    assert item[1] == item_mod.ITEM_LEN - 2


def test_item_carries_the_s7any_syntax_id():
    """语法 ID 是 0x10（S7ANY）—— snap7 每处构造都写死它。"""
    item = item_mod.build_item(
        transport_size=0x02, count=1, db=0, area=0x84, address=0
    )
    assert item[2] == 0x10
    assert item_mod.SYNTAX_ID_S7ANY == 0x10


def test_item_places_the_transport_size_at_the_fourth_byte():
    """传输尺寸在第 4 字节（0 基）—— 它决定对端怎么解释后面的数据。"""
    item = item_mod.build_item(
        transport_size=0x08, count=1, db=0, area=0x84, address=0
    )
    assert item[3] == 0x08


def test_item_count_is_big_endian():
    """个数是 2 字节大端 —— 写成小端，0x0102 会变成 0x0201。"""
    item = item_mod.build_item(
        transport_size=0x02, count=0x0102, db=0, area=0x84, address=0
    )
    assert item[4:6] == b"\x01\x02"


def test_item_db_number_is_big_endian():
    """DB 号是 2 字节大端。"""
    item = item_mod.build_item(
        transport_size=0x02, count=1, db=0x0102, area=0x84, address=0
    )
    assert item[6:8] == b"\x01\x02"


def test_item_area_code_is_at_the_ninth_byte():
    """区域码在第 9 字节（0 基）—— DB 是 0x84，不是 snap7 服务端的 5。"""
    item = item_mod.build_item(
        transport_size=0x02, count=1, db=1, area=0x84, address=0
    )
    assert item[8] == 0x84
    assert item_mod.AREA_CODES[0x84] == "Data blocks (DB)"


def test_item_address_is_three_bytes_big_endian():
    """地址是 3 字节大端 —— 不是 2 字节。"""
    item = item_mod.build_item(
        transport_size=0x02, count=1, db=1, area=0x84, address=0x010203
    )
    assert item[9:12] == b"\x01\x02\x03"


def test_item_keeps_the_db_number_the_caller_gave():
    """DB 号照调用方给的值写 —— snap7 客户端对非 DB 区域写 0，但 0x85（实例 DB）
    同样要带 DB 号，故本模块不做那个「自动清零」。"""
    item = item_mod.build_item(
        transport_size=0x02, count=1, db=7, area=0x85, address=0
    )
    assert item[6:8] == b"\x00\x07"


# ---- 越界与类型 ----


def test_address_above_twenty_four_bits_is_rejected():
    """地址是 3 字节 —— 超过 0xFFFFFF 必须报错，不许静默截断。"""
    with pytest.raises(ValueError, match="地址"):
        item_mod.build_item(
            transport_size=0x02, count=1, db=1, area=0x84, address=0x1000000
        )


def test_negative_address_is_rejected():
    """负地址不是「从 0xFFFFFF 起数」—— 报错。"""
    with pytest.raises(ValueError, match="地址"):
        item_mod.build_item(
            transport_size=0x02, count=1, db=1, area=0x84, address=-1
        )


def test_count_above_the_two_byte_field_is_rejected():
    """个数是 2 字节 —— 超界要报 ValueError，不能漏出 struct.error。"""
    with pytest.raises(ValueError) as excinfo:
        item_mod.build_item(
            transport_size=0x02, count=0x10000, db=1, area=0x84, address=0
        )
    assert not isinstance(excinfo.value, struct.error)


def test_db_number_above_the_two_byte_field_is_rejected():
    """DB 号是 2 字节 —— 超界要报 ValueError。"""
    with pytest.raises(ValueError) as excinfo:
        item_mod.build_item(
            transport_size=0x02, count=1, db=0x10000, area=0x84, address=0
        )
    assert not isinstance(excinfo.value, struct.error)


def test_build_item_rejects_an_unknown_area_code():
    """区域码不在表里就报错 —— 免得拼出一个对端不认的地址。"""
    with pytest.raises(ValueError, match="区域码"):
        item_mod.build_item(
            transport_size=0x02, count=1, db=1, area=0x99, address=0
        )


def test_build_item_rejects_an_unknown_transport_size():
    """传输尺寸不在表里就报错。"""
    with pytest.raises(ValueError, match="传输尺寸"):
        item_mod.build_item(
            transport_size=0x99, count=1, db=1, area=0x84, address=0
        )


def test_build_item_rejects_a_syntax_id_other_than_s7any():
    """别的语法 ID 是另一种地址项格式（长度字段不是 0x0A）—— 拼出来对端解不出。"""
    with pytest.raises(ValueError, match="语法 ID"):
        item_mod.build_item(
            syntax_id=0x11, transport_size=0x02, count=1, db=1, area=0x84, address=0
        )


def test_build_item_rejects_non_integer_fields():
    """类型不对要报 TypeError —— 不能漏出 struct.error（后者不是 TypeError）。"""
    with pytest.raises(TypeError):
        item_mod.build_item(
            transport_size=0.02, count=1, db=1, area=0x84, address=0
        )
    with pytest.raises(TypeError):
        item_mod.build_item(
            transport_size=0x02, count="1", db=1, area=0x84, address=0
        )
    with pytest.raises(TypeError):
        item_mod.build_item(
            transport_size=0x02, count=1, db=1, area=0x84, address=1.5
        )


# ---- 传输尺寸换算成字节数 ----


def test_byte_length_follows_the_transport_size():
    """元素个数 × 尺寸宽度 —— BYTE 1 字节、WORD/INT 2 字节、DWORD/DINT/REAL 4 字节。"""
    assert item_mod.byte_length(0x02, 4) == 4  # BYTE
    assert item_mod.byte_length(0x04, 4) == 8  # WORD
    assert item_mod.byte_length(0x08, 4) == 16  # REAL


def test_byte_length_covers_every_two_and_four_byte_width():
    """WORD/INT/TIMER/COUNTER → 2 字节；DWORD/DINT/REAL → 4 字节。

    口径照 snap7 服务端把传输尺寸换算成字节数的那两段
    （server/__init__.py 第 941-949 行与第 1009-1017 行）。
    """
    assert item_mod.byte_length(0x05, 3) == 6  # INT
    assert item_mod.byte_length(0x06, 3) == 12  # DWORD
    assert item_mod.byte_length(0x07, 3) == 12  # DINT
    assert item_mod.byte_length(0x1C, 3) == 6  # COUNTER
    assert item_mod.byte_length(0x1D, 3) == 6  # TIMER


def test_byte_length_for_bit_is_one_byte_regardless_of_the_count():
    """BIT 恒 1 字节 —— snap7 服务端判的是 `byte_count = 1`，**不乘个数**。

    服务端 `server/__init__.py` 第 946-947 行：`elif word_len == S7WordLen.BIT:
    byte_count = 1`。按「个数 × 1」算会与服务端实际读的字节数对不上。
    """
    assert item_mod.byte_length(0x01, 1) == 1
    assert item_mod.byte_length(0x01, 8) == 1


def test_byte_length_for_bit_stays_one_byte_for_sixteen_bits():
    """BIT 恒 1 字节 —— **不**改成 `ceil(count/8)`。

    真实协议里 16 个位是 2 字节，tshark 也把请求项里 BIT 项的 `count` 当
    **位数**解（`count=16` 显示为 `BIT 16`，占 2 字节）；但已裁定的 S3-6 与
    规格 §1.5 走 snap7 **服务端**的口径（只读 1 字节），这一口径只对
    `count ≤ 8` 成立。这一条把那个口径钉住 —— 将来有人「顺手修正」成
    `(count + 7) // 8` 时，这里会红。
    """
    assert item_mod.byte_length(0x01, 16) == 1


def test_byte_length_for_the_remaining_sizes_is_one_byte_per_element():
    """其余尺寸（CHAR/TOD/TIME/S5TIME/DATE_AND_TIME/IEC TIMER/IEC COUNTER）按
    1 字节一个元素算 —— 服务端它们落到 `else` 分支（`byte_count = count`）。"""
    for transport_size in (0x03, 0x0A, 0x0B, 0x0C, 0x0F, 0x1E, 0x1F, 0x20):
        assert item_mod.byte_length(transport_size, 4) == 4


def test_byte_length_of_zero_elements_is_zero():
    """个数为 0 时没有字节 —— 但 BIT 例外（服务端恒 1 字节）。"""
    assert item_mod.byte_length(0x02, 0) == 0
    assert item_mod.byte_length(0x04, 0) == 0


def test_byte_length_rejects_an_unknown_transport_size():
    """传输尺寸不在表里就报错 —— 不许按「其余」那档默默算出个数个字节。"""
    with pytest.raises(ValueError, match="传输尺寸"):
        item_mod.byte_length(0x99, 4)


def test_byte_length_rejects_a_negative_count():
    """负个数报错。"""
    with pytest.raises(ValueError, match="元素个数"):
        item_mod.byte_length(0x02, -1)


def test_byte_length_rejects_non_integer_arguments():
    """类型不对要报 TypeError。"""
    with pytest.raises(TypeError):
        item_mod.byte_length(0.02, 4)
    with pytest.raises(TypeError):
        item_mod.byte_length(0x02, "4")


# ---- 解析 ----


def test_parse_item_reads_every_field():
    """解析出的字段逐个对上。"""
    parsed = item_mod.parse_item(bytes.fromhex("120a10020004000184000003"))
    assert parsed["spec_type"] == 0x12
    assert parsed["spec_len"] == 0x0A
    assert parsed["syntax_id"] == 0x10
    assert parsed["transport_size"] == 0x02
    assert parsed["count"] == 4
    assert parsed["db"] == 1
    assert parsed["area"] == 0x84
    assert parsed["address"] == 3


def test_parse_item_reports_the_item_length():
    """`item_len` 是调用方唯一能知道「下一项从哪开始」的依据。"""
    parsed = item_mod.parse_item(bytes.fromhex("120a10020004000184000000"))
    assert parsed["item_len"] == 12


def test_parse_item_ignores_the_bytes_after_the_item():
    """参数块里可能连着好几项 —— 多余的字节不算错，但 `item_len` 要说清项长。"""
    parsed = item_mod.parse_item(
        bytes.fromhex("120a10020004000184000000") + bytes.fromhex("deadbeef")
    )
    assert parsed["address"] == 0
    assert parsed["item_len"] == 12


def test_parse_item_round_trips_a_built_item():
    """构造出来的项解回去要一样 —— 少一个字节或端序写反都会在这里露馅。"""
    item = item_mod.build_item(
        transport_size=0x08, count=2, db=5, area=0x84, address=0x010203
    )
    parsed = item_mod.parse_item(item)
    assert parsed["transport_size"] == 0x08
    assert parsed["count"] == 2
    assert parsed["db"] == 5
    assert parsed["area"] == 0x84
    assert parsed["address"] == 0x010203


def test_parse_item_rejects_a_short_buffer():
    """不足 12 字节连项都不全 —— 报错，不许把半个字段读成值。"""
    with pytest.raises(ValueError, match="不足"):
        item_mod.parse_item(bytes.fromhex("120a100200040001840000"))


def test_parse_item_rejects_a_wrong_specification_type():
    """第 1 字节不是 0x12 就不是地址项 —— 报错，不许照解。"""
    with pytest.raises(ValueError, match="0x12"):
        item_mod.parse_item(bytes.fromhex("130a10020004000184000000"))


def test_parse_item_rejects_a_wrong_specification_length():
    """第 2 字节必须是 0x0A —— 它说的是其后地址规格有多少字节。"""
    with pytest.raises(ValueError, match="0x0A"):
        item_mod.parse_item(bytes.fromhex("120910020004000184000000"))


def test_parse_item_rejects_a_non_bytes_buffer():
    """类型不对要报 TypeError。"""
    with pytest.raises(TypeError):
        item_mod.parse_item("120a10020004000184000000")


def test_parse_item_accepts_an_area_code_outside_the_table():
    """解析面对的是**对端发来的字节** —— 表外的区域码要照实报出。

    `build_item` 校验白名单（不许拼出对端不认的地址项），`parse_item`
    **故意不**校验（对端的陌生码不是「非法报文」，只是本仓不认识）。这个
    **有意的**不对称必须钉住 —— 将来有人做「一致性重构」给 `parse_item`
    也加上白名单，Task 8 服务端对陌生码的容忍度会**静默**消失，而测试
    不红。
    """
    parsed = item_mod.parse_item(bytes.fromhex("120a10020004000199000000"))
    assert parsed["area"] == 0x99


def test_parse_item_accepts_a_transport_size_outside_the_table():
    """传输尺寸同理 —— 表外的尺寸照实报出（本仓不认识 ≠ 对端发错了）。"""
    parsed = item_mod.parse_item(bytes.fromhex("120a10990200040084000000"))
    assert parsed["transport_size"] == 0x99


# ---- 区域码与传输尺寸表 ----


def test_area_codes_match_snap7_and_tshark():
    """区域码表照 snap7 的 `S7Area`（datatypes.py 第 23-31 行）与 tshark 的
    `s7comm.param.item.area` 值表（tshark 4.4.14）。

    snap7 只覆盖 6 个码（PE/PA/MK/DB/CT/TM），其余来自 tshark ——
    snap7 的枚举里根本没有那些区域。
    """
    assert item_mod.AREA_CODES[0x81] == "Inputs (I)"
    assert item_mod.AREA_CODES[0x82] == "Outputs (Q)"
    assert item_mod.AREA_CODES[0x83] == "Flags (M)"
    assert item_mod.AREA_CODES[0x84] == "Data blocks (DB)"
    assert item_mod.AREA_CODES[0x85] == "Instance data blocks (DI)"
    assert item_mod.AREA_CODES[0x86] == "Local data (L)"
    assert item_mod.AREA_CODES[0x1C] == "S7 counters (C)"
    assert item_mod.AREA_CODES[0x1D] == "S7 timers (T)"
    assert item_mod.AREA_CODES[0x03] == "System info of 200 family"
    assert item_mod.AREA_CODES[0x05] == "System flags of 200 family"
    assert item_mod.AREA_CODES[0x06] == "Analog inputs of 200 family"
    assert item_mod.AREA_CODES[0x07] == "Analog outputs of 200 family"
    assert item_mod.AREA_CODES[0x1E] == "IEC counters (200 family)"
    assert item_mod.AREA_CODES[0x1F] == "IEC timers (200 family)"


def test_area_codes_are_the_wire_codes_not_the_server_area_ids():
    """线上码 ≠ snap7 服务端的 `SrvArea`（PE=0/PA=1/MK=2/CT=3/TM=4/DB=5）。

    本模块只管线上码 —— 服务端那套的换算留给 Task 8。线上的 DB 是 `0x84`，
    不是服务端那套的 5；表里的 `0x05` 是「200 系系统标志」，与 DB 无关。
    """
    assert item_mod.AREA_CODES[0x84] == "Data blocks (DB)"
    assert item_mod.AREA_CODES[0x05] == "System flags of 200 family"
    assert 0 not in item_mod.AREA_CODES
    assert 4 not in item_mod.AREA_CODES


def test_area_codes_cover_exactly_the_known_codes():
    """表里不许有凭记忆加的码 —— 多一条就可能发出对端不认的区域。"""
    assert set(item_mod.AREA_CODES) == {
        0x01, 0x03, 0x05, 0x06, 0x07,
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x1C, 0x1D, 0x1E, 0x1F,
    }


def test_transport_sizes_match_snap7_and_tshark():
    """传输尺寸表照 snap7 的 `S7WordLen`（datatypes.py 第 34-48 行）与 tshark 的
    `s7comm.param.item.transp_size` 值表。

    TOD/TIME/S5TIME/DATE_AND_TIME snap7 的枚举里没有 —— 那几个来自 tshark。
    """
    assert item_mod.TRANSPORT_SIZES[0x01] == "BIT"
    assert item_mod.TRANSPORT_SIZES[0x02] == "BYTE"
    assert item_mod.TRANSPORT_SIZES[0x03] == "CHAR"
    assert item_mod.TRANSPORT_SIZES[0x04] == "WORD"
    assert item_mod.TRANSPORT_SIZES[0x05] == "INT"
    assert item_mod.TRANSPORT_SIZES[0x06] == "DWORD"
    assert item_mod.TRANSPORT_SIZES[0x07] == "DINT"
    assert item_mod.TRANSPORT_SIZES[0x08] == "REAL"
    assert item_mod.TRANSPORT_SIZES[0x0A] == "TOD"
    assert item_mod.TRANSPORT_SIZES[0x0B] == "TIME"
    assert item_mod.TRANSPORT_SIZES[0x0C] == "S5TIME"
    assert item_mod.TRANSPORT_SIZES[0x0F] == "DATE_AND_TIME"
    assert item_mod.TRANSPORT_SIZES[0x1C] == "COUNTER"
    assert item_mod.TRANSPORT_SIZES[0x1D] == "TIMER"
    assert item_mod.TRANSPORT_SIZES[0x1E] == "IEC TIMER"
    assert item_mod.TRANSPORT_SIZES[0x1F] == "IEC COUNTER"


def test_transport_sizes_cover_exactly_the_known_codes():
    """表里不许有凭记忆加的码 —— 多一条就可能发出对端不认的尺寸。"""
    assert set(item_mod.TRANSPORT_SIZES) == {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x0A, 0x0B, 0x0C, 0x0F,
        0x1C, 0x1D, 0x1E, 0x1F, 0x20,
    }
