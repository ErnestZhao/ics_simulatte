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

from icsgen.protocols.base import BuildContext
from icsgen.protocols.enip import cip, framing
from icsgen.protocols.enip.inspect import inspect_frame
from icsgen.protocols.enip.layouts import get_layout

#: 被测布局：承载 CIP 消息的读属性操作
LAYOUT = get_layout("cip_read_attribute")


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
