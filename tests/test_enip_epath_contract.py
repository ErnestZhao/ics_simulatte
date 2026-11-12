"""EPATH 的**边界契约** —— Task 8 修复轮 R2 / R3 的验收。

Task 8 修复轮 R1 的独立复评（``task-8-fix-1-review.md``）判定 Task 8 本身
可以结项，但留下 4 条 MINOR + 1 条 NIT，全部属于「**实现正确、测试牙齿
没钉死**」这一类：

| 编号 | 内容 | 复评的证据 |
|---|---|---|
| MINOR-1 | 符号段 / 数据段 / 扩展符号段的**截断阈值**没被测试钉住 | 变异体 M25 / M37 / M38 **存活** —— 存活形态正是 MAJOR-1 的形状（长度字段说 N、载荷只有 N-1） |
| MINOR-2 | ``build_service_id`` 的**合法上界 255** 没有断言 | 变异体 M28（上界 255 → 254）**存活** |
| MINOR-3 | ``build_data`` / ``build_extended_symbol`` 的长度字段**没有显式域校验**，错误消息不可读 | 越界时抛的是内建的「bytes must be in range(0, 256)」 |
| MINOR-4 | 逻辑段种类 ``0x14`` 在 Wireshark 是 **Electronic Key Segment**，本仓却当普通逻辑段 → **静默错分段** | Wireshark 4.6.4 ``packet-cip.h:330`` / ``packet-cip.c:1126`` / ``packet-cip.c:6276-6278`` |
| NIT-2 | ``epath.py:97-98``（``_logical`` 的 32 位构造分支）未覆盖 | 变异体 M35（宽度守卫 ``(8,16,32)`` → ``(8,16)``）**存活** |

本文件把上述边界**钉成断言**。它单独成文件（不塞进 ``tests/test_enip_cip.py``），
因为这些是**跨段的契约边界**，与该文件里逐个段的常规用例是两类东西。

⚠️ 本文件不新增任何**字节输出**的期望值 —— 它全部是「越界必须报错」与
「合法上界必须放过」的断言，不影响生成侧。

**R3 追加**：R2 的独立复评（``task-8-fix-2-review.md``）留下 1 条 MINOR ——
32 位逻辑段的**取值上界 0xFFFFFFFF 没被钉住**（自建变异体 M51 把 32 位上界
改小 1，结果**存活** —— 合法值被误杀而测试全绿）。R3 补上「放行侧」断言，
与既有的「越界侧」断言成对。
"""

import pytest

from icsgen.protocols.enip import epath


# ---- MINOR-1：三处截断阈值（声明长度恰好等于实际 / 声明比实际多 1 字节）----


def test_symbol_segment_accepts_a_payload_of_exactly_the_declared_length():
    """符号段：类型字节低 5 位是名字长度，段总长 = 1 + 长度。

    「声明长度**恰好等于**实际」是合法输入 —— 阈值钉在这里，一字节都不多。
    """
    assert epath.parse_path(b"\x63abc") == [
        {"family": "symbolic", "kind": "symbol", "length": 3, "value": b"abc"}
    ]


def test_symbol_segment_rejects_a_payload_one_byte_short():
    """符号段缺 1 字节必须报错 —— 阈值就是 ``1 + size``。

    变异体 M25 把检查从 ``1 + size`` 放宽成 ``size``：本用例会**解析成功**，
    返回「声明 3 字节、载荷只有 2 字节」的自相矛盾结果。
    """
    with pytest.raises(ValueError, match="符号段被截断"):
        epath.parse_path(b"\x63ab")


def test_data_segment_accepts_a_payload_of_exactly_the_declared_length():
    """简单数据段：长度字节按**字**计，段总长 = 2 + 长度字节 × 2。

    「声明长度**恰好等于**实际」是合法输入。
    """
    assert epath.parse_path(b"\x80\x02\xaa\xbb\xcc\xdd") == [
        {"family": "data", "kind": "simple", "length": 4, "value": b"\xaa\xbb\xcc\xdd"}
    ]


def test_data_segment_rejects_a_payload_one_byte_short():
    """数据段缺 1 字节必须报错 —— 阈值就是 ``2 + need``。

    变异体 M37 把检查从 ``2 + need`` 放宽成 ``1 + need``：本用例会**解析成功**，
    返回「length 4、载荷只有 3 字节」的自相矛盾结果。
    """
    with pytest.raises(ValueError, match="数据段被截断"):
        epath.parse_path(b"\x80\x02\xaa\xbb\xcc")


def test_extended_symbol_segment_accepts_a_payload_of_exactly_the_declared_length():
    """扩展符号段：段总长 = 2 + 长度字节（长度字节为偶数时不补齐）。

    「声明长度**恰好等于**实际」是合法输入。
    """
    assert epath.parse_path(b"\x91\x04abcd") == [
        {
            "family": "data",
            "kind": "extended_symbol",
            "length": 4,
            "value": b"abcd",
        }
    ]


def test_extended_symbol_segment_rejects_a_payload_one_byte_short():
    """扩展符号段缺 1 字节必须报错 —— 阈值就是 ``2 + need``。

    变异体 M38 把检查从 ``2 + need`` 放宽成 ``1 + need``：本用例会**解析成功**，
    返回「length 4、载荷只有 3 字节」的自相矛盾结果。
    """
    with pytest.raises(ValueError, match="扩展符号段被截断"):
        epath.parse_path(b"\x91\x04abc")


# ---- MINOR-2：build_service_id 的合法上界 ----


def test_service_id_segment_accepts_its_maximum_value():
    """服务 id 段的取值是 1 字节，**255 是合法值**。

    变异体 M28 把上界从 255 改成 254：255 是合法值，被误杀之后测试仍然全绿。
    """
    assert epath.build_service_id(0xFF) == bytes.fromhex("38ff")


def test_service_id_segment_rejects_a_value_above_its_maximum():
    """256 越界必须报错 —— 上界是 255，不是 254 也不是 256。"""
    with pytest.raises(ValueError, match="服务 id 越界"):
        epath.build_service_id(0x100)


# ---- MINOR-3：构造侧长度字段的显式域校验 ----


def test_simple_data_segment_accepts_a_payload_of_its_maximum_length():
    """简单数据段的长度字节是 1 字节（最多 255 字 = 510 字节）—— 510 必须放过。"""
    assert epath.build_data(b"\x00" * 510) == bytes([0x80, 0xFF]) + b"\x00" * 510


def test_simple_data_segment_rejects_a_payload_above_its_maximum_length():
    """512 字节（256 字）越界必须报**可读**的消息。

    没有显式校验时抛的是内建的「bytes must be in range(0, 256)」—— 类型对，
    但既没说哪个段、也没说声明多少、实际多少。
    """
    with pytest.raises(ValueError, match="简单数据段的长度字节最多 255"):
        epath.build_data(b"\x00" * 512)


def test_extended_symbol_segment_accepts_a_name_of_its_maximum_length():
    """扩展符号段的长度字节是 1 字节（名字最长 255）—— 255 必须放过。

    255 是奇数，段尾会补一个对齐字节。
    """
    out = epath.build_extended_symbol(b"\x00" * 255)
    assert out[:2] == bytes([0x91, 0xFF])
    assert out[2:257] == b"\x00" * 255
    assert out[257:] == b"\x00"  # 补齐字节


def test_extended_symbol_segment_rejects_a_name_above_its_maximum_length():
    """256 字节的名字越界必须报**可读**的消息。

    没有显式校验时抛的是内建的「bytes must be in range(0, 256)」。
    """
    with pytest.raises(ValueError, match="扩展符号段的长度字节最多 255"):
        epath.build_extended_symbol(b"\x00" * 256)


# ---- MINOR-4：0x14（Electronic Key Segment）显式拒绝 ----


def test_parse_path_rejects_a_special_logical_segment_with_a_self_explanatory_message():
    """``0x14`` 在 ODVA 里是 **Electronic Key Segment**，本仓本期不实现。

    Wireshark 4.6.4 对同一串字节走 ``dissect_segment_logical_special``
    （``packet-cip.c:6276-6278``），结构是「类型字节 | key_format |
    vendor_id(2) | device_type(2) | major_rev | minor_rev | …」—— **变长**，
    与普通逻辑段的「类型字节 + 取值」结构无关。

    本仓原来把它当普通逻辑段，**静默错分段**：``b"\\x34\\x10\\x12\\x34"`` 会
    被解析成「8 位特殊逻辑段 + 一个端口段」。现在显式报错。
    """
    with pytest.raises(ValueError, match="Electronic Key Segment"):
        epath.parse_path(b"\x34\x10\x12\x34")


def test_special_logical_segment_is_not_in_the_kind_name_table():
    """``0x14`` 不在 ``KIND_NAMES`` 里 —— 留着它就等于宣告「本仓支持这个段」。

    去掉它之后，即使有人把 ``_parse_logical`` 的显式分支挪走，兜底分支
    「不支持的逻辑段种类」也会拦下 0x14 —— 两道防线。
    """
    assert epath.KIND_SPECIAL not in epath.KIND_NAMES


# ---- NIT-2：_logical 的 32 位构造分支 ----


def test_logical_segment_supports_the_thirty_two_bit_format():
    """32 位逻辑段：类型字节 = 0x20 | 0x00 | 0x02 = 0x22，取值 4 字节小端。

    变异体 M35 把宽度守卫从 ``(8, 16, 32)`` 放宽成 ``(8, 16)``：本用例会
    抛「宽度只能是 8 / 16 / 32」而不是产出正确的字节。
    """
    assert epath._logical(epath.KIND_CLASS, 0x01020304, 32) == bytes.fromhex(
        "220004030201"
    )


def test_logical_segment_rejects_a_value_above_the_thirty_two_bit_range():
    """32 位的上界是 0xFFFFFFFF —— 越界必须报错，不是掩码成别的值。"""
    with pytest.raises(ValueError, match="逻辑段取值越界"):
        epath._logical(epath.KIND_CLASS, 0x1_0000_0000, 32)


# ---- MINOR-1（R3）：32 位取值上界的**放行侧** ----


def test_logical_segment_accepts_its_thirty_two_bit_maximum_value():
    """32 位的**合法上界**是 0xFFFFFFFF —— 守卫不能误伤合法输入。

    只测「越界侧」的话，把 32 位上界改小 1（0xFFFFFFFF → 0xFFFFFFFE）
    的变异体会存活：合法值被误杀，测试却全绿。

    与 :func:`test_logical_segment_rejects_a_value_above_the_thirty_two_bit_range`
    成对 —— 一条守「越界必须报错」，一条守「上界必须放过」。

    守卫**误杀**合法值时也报「断言失败」（而不是把 ``ValueError`` 漏给
    pytest）—— 误杀与越界是两种不同的缺陷，报告里要能一眼分开。
    """
    try:
        produced = epath._logical(epath.KIND_CLASS, 0xFFFFFFFF, 32)
    except ValueError as exc:
        raise AssertionError(f"32 位的合法上界 0xFFFFFFFF 被守卫误杀：{exc}") from exc
    assert produced == bytes.fromhex("2200ffffffff")
