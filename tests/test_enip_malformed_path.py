"""畸形 EPATH 在 inspector 层的表现 —— Task 8 修复轮 R1 的跨任务验收。

Task 8 的独立复评把 MAJOR-1 定性为缺陷时，给出的最硬的一条证据是**组合
系统里的可观测后果**：

| 输入帧的 CIP 路径 | 修复前 inspector 的输出 |
|---|---|
| 正常（`2001 25002c01`） | `路径 = class=1 / instance=300` |
| `25 00`（实例段截断） | `路径 = instance=0` ← **编造的值被当成事实显示** |
| `22 00`（32 位段截断） | `路径 = class=0` ← 编造 |
| `80 02`（数据段截断） | `路径 = simple[4]` ← 长度说 4，载荷 0 字节 |

「静默的错值」是这批缺陷里最坏的失败模式：与真实设备交互的人分辨不出
`instance=0` 是编造出来的。复评同时给出修法上的保证 —— **修好
``epath.py`` 之后 ``inspect.py`` 一行都不用改**，畸形帧会自动走到
「解析失败」分支。

本文件把这条保证**钉成断言**：它跨 Task 8（``epath.py``）与 Task 10
（``inspect.py``）两层，所以单独成文件，不塞进任一层的既有测试。

⚠️ 路径的**长度**字节与实际字节不符时报的是 CIP 层的错
（「CIP 请求声明的路径是 N 字…」），那不是 ``epath`` 的责任。本文件构造的
畸形帧都满足「路径长度正确、段内部被截断」—— 只有这样才会走到
``parse_path`` 的长度检查。
"""

import pytest

from icsgen.protocols.base import BuildContext
from icsgen.protocols.enip import cip, framing
from icsgen.protocols.enip.inspect import inspect_frame
from icsgen.protocols.enip.layouts import get_layout

#: 被测布局：承载 CIP 消息的读属性操作
LAYOUT = get_layout("cip_read_attribute")

#: ENIP 封装层的字段名 —— 解析失败时解析结果里**只该有**这些
ENIP_LAYER_FIELDS = frozenset({"命令", "会话句柄", "封装状态", "长度"})


def _frame(cip_body: bytes) -> bytes:
    """把一段 CIP 消息包进一帧 SendRRData。"""
    payload = framing.build_send_data_payload(cip_body)
    return (
        framing.build_header(
            framing.COMMAND_SEND_RR_DATA,
            len(payload),
            session=framing.SESSION_HANDLE,
            context=framing.build_context(0),
        )
        + payload
    )


def _request(path: bytes) -> bytes:
    """一帧带指定路径的 CIP 请求（路径长度按字计，与实际字节一致）。"""
    return _frame(cip.build_request(0x0E, path))


def _summary(path: bytes) -> str:
    return inspect_frame(LAYOUT, _request(path), BuildContext(), "request").summary


def _path_field(path: bytes) -> str:
    """解析结果里的「路径」字段 —— 畸形帧没有这个字段（解析失败时只有摘要）。"""
    view = inspect_frame(LAYOUT, _request(path), BuildContext(), "request")
    for field in view.fields:
        if field.name == "路径":
            return field.value
    raise AssertionError(f"解析结果里没有「路径」字段：{[f.name for f in view.fields]}")


def test_a_truncated_instance_segment_is_reported_as_a_parse_failure():
    """实例段只给了类型字节与补齐字节 —— 必须报「解析失败」，不能显示 instance=0。"""
    assert "解析失败" in _summary(bytes.fromhex("20012500"))


def test_a_truncated_thirty_two_bit_segment_is_reported_as_a_parse_failure():
    """32 位段被截断 —— 必须报「解析失败」，不能显示 class=0。"""
    assert "解析失败" in _summary(bytes.fromhex("2200"))


def test_a_truncated_data_segment_is_reported_as_a_parse_failure():
    """数据段声明 2 字却只剩 0 字节 —— 必须报「解析失败」，不能显示 simple[4]。"""
    assert "解析失败" in _summary(bytes.fromhex("8002"))


def test_a_truncated_symbol_segment_is_reported_as_a_parse_failure():
    """符号段声明 3 字节却只剩 1 字节 —— 必须报「解析失败」，不能显示 symbol[3]。"""
    assert "解析失败" in _summary(bytes.fromhex("6374"))


def test_a_truncated_extended_symbol_segment_is_reported_as_a_parse_failure():
    """扩展符号段声明 3 字节却只剩 0 字节 —— 必须报「解析失败」。"""
    assert "解析失败" in _summary(bytes.fromhex("9103"))


def test_a_normal_path_is_still_parsed():
    """正常路径不受影响 —— 守卫不能把合法帧也拒了。

    只测「畸形侧」的话，把长度检查的比较方向写反的变异体（``<`` 写成 ``>``）
    会存活：合法段被误拒，测试却全绿。
    """
    summary = _summary(bytes.fromhex("200125002c01"))
    assert "解析失败" not in summary
    assert _path_field(bytes.fromhex("200125002c01")) == "class=1 / instance=300"


# ---- MINOR-5：畸形帧的解析结果里不得有编造的字段 ----


@pytest.mark.parametrize(
    "path_hex",
    [
        "20012500",  # 实例段截断 —— 复评里编造的是「路径 = instance=0」
        "2200",  # 32 位段截断 —— 复评里编造的是「路径 = class=0」
        "8002",  # 数据段截断 —— 复评里编造的是「路径 = simple[4]」
        "6374",  # 符号段截断 —— 复评里编造的是「路径 = symbol[3]」
        "9103",  # 扩展符号段截断 —— 复评里编造的是「路径 = symbol[3]」
    ],
)
def test_a_malformed_path_yields_no_fabricated_path_field(path_hex: str):
    """畸形帧的解析结果里**不得出现编造的字段** —— 失败即编造。

    上一条（摘要维度）只守住了「解析失败」这几个字，**没守住**解析结果里
    的字段：复评自建的变异体 M40 在 ``inspect.py`` 的 ``except`` 分支里
    **既**报「解析失败」**又**编造一个「路径」字段
    （``FrameField("路径", "class=0 / instance=0")``），结果**存活** ——
    编造的字段与「解析失败」同屏出现。

    本用例守两层：

    1. 字段名里**没有「路径」** —— 直接对上 M40 编造的那个字段；
    2. 字段名**恰好是 ENIP 封装层的四个**（命令 / 会话句柄 / 封装状态 / 长度）
       —— 将来有人在 ``except`` 分支里编造**别名字段**（比如
       「CIP 服务码 = 0x0E」）也会被咬住。

    ⚠️ 这条断言**只对畸形帧成立** —— ``inspect_frame`` 对正常帧还会加
    CIP 层的字段（「CIP 服务码」「路径」等），正常帧由
    :func:`test_a_normal_path_is_still_parsed` 守。
    """
    view = inspect_frame(LAYOUT, _request(bytes.fromhex(path_hex)), BuildContext(), "request")
    assert "解析失败" in view.summary
    names = [field.name for field in view.fields]
    # 1) 直接对上 M40 编造的那个字段名
    assert names.count("路径") == 0
    # 2) 字段名**恰好**是 ENIP 封装层的四个 —— 比「子集」更严：
    #    「子集」对「字段被清空」也成立（空集是任何集合的子集），
    #    「相等」把那种情况也咬住；将来编造**别名字段**同样会被咬住。
    assert set(names) == ENIP_LAYER_FIELDS


def test_a_truncated_send_data_block_yields_no_fabricated_path_field():
    """**封装层**的 SendRRData 解析失败时也不得编造字段 —— 另一条「解析失败」分支。

    ``inspect.py`` 里有**两条**会返回「解析失败」的分支：``parse_send_data``
    失败的那条与 ``_cip_fields`` 失败的那条。前面的参数化用例只覆盖了后者
    （畸形 EPATH 走的就是那条）。这条覆盖前者 —— 数据块里的 ItemData 声明了
    比实际剩余更多的字节。

    两条分支的 ``fields`` 都应该是 ENIP 封装层的四个字段 —— 少一个说明
    解析结果被清空了，多一个说明有人编造了。
    """
    payload = framing.build_send_data_payload(cip.build_request(0x0E, bytes.fromhex("200125002c01")))
    truncated = payload[:-2]  # ItemData 声明的长度比实际剩余多 2 字节
    frame = (
        framing.build_header(
            framing.COMMAND_SEND_RR_DATA,
            len(truncated),
            session=framing.SESSION_HANDLE,
            context=framing.build_context(0),
        )
        + truncated
    )
    view = inspect_frame(LAYOUT, frame, BuildContext(), "request")
    assert "解析失败" in view.summary
    names = [field.name for field in view.fields]
    assert names.count("路径") == 0
    assert set(names) == ENIP_LAYER_FIELDS
def test_a_truncated_data_block_yields_no_fields_at_all():
    """封装头的 ``length`` 字段撒谎时，**一个字段都不该有**。

    ``inspect.py`` 里有**三条**会返回「解析失败」的分支：

    - ``_slice`` 失败 —— 封装头的 ``length`` 声明比实际剩余多，**连头都切不出来**；
    - ``parse_send_data`` 失败 —— 数据块里的 ItemData 声明了比实际剩余更多的字节；
    - ``_cip_fields`` 失败 —— CIP 消息里的路径畸形。

    后两条**解出了封装头**，所以 ``fields`` 是 ENIP 封装层的四个字段
    （命令 / 会话句柄 / 封装状态 / 长度）。第一条**连头都没有** —— 声明的长度
    都对不上，无从说起哪个字段是多少 —— 所以 ``fields`` 必须是**空的**。

    ⚠️ 这条分支此前**没有任何断言守着**：R3 的复评自建变异体 **M63**
    （在该分支里编造一个「路径」字段 ``class=0 / instance=0``）**存活** ——
    编造的字段与「解析失败」同屏出现，正是 MINOR-5 当初要根除的失败模式。
    """
    frame = (
        framing.build_header(
            framing.COMMAND_SEND_RR_DATA,
            100,  # 声明 100 字节的数据块
            session=framing.SESSION_HANDLE,
            context=framing.build_context(0),
        )
        + b"\x00" * 10  # 实际只剩 10 字节
    )
    view = inspect_frame(LAYOUT, frame, BuildContext(), "request")
    assert "解析失败" in view.summary
    assert view.fields == ()
