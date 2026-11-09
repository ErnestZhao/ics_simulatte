"""ENIP 帧解析的补充断言：按 length 切帧与截断检查。

计划正本 Task 10 的测试块钉的是「CIP 消息解析」那一层。在那一层上，
``inspect._slice`` 的两条行为是**看不见**的：

- CPF 的 ItemData 自带长度字段，粘在后面的下一帧字节落在项长之外，
  CIP 消息的解析结果一字不变 —— 切不切帧都通过；
- 数据块被截断时，CPF 层先报「ItemData 数据被截断」，而计划里的断言
  只查「截断」二字 —— 两条不同的消息都满足它。

因此这里改用**封装层命令**（数据块不是 CPF 结构，切出来的长度直接可见）
把这两条行为钉死。
"""

from icsgen.protocols.base import BuildContext
from icsgen.protocols.enip.adapter import ENIP_STATUS_INVALID_COMMAND, load_enip_adapter
from icsgen.spec.model import Operation, Variant


def _register_session_frame() -> bytes:
    """一帧 RegisterSession：24 字节封装头 + 4 字节数据块（版本 + 选项）。"""
    adapter = load_enip_adapter()
    return adapter.build(Operation(op="enip.register_session"), BuildContext()).payload


def _data_block_value(view) -> str:
    """取解析结果里的「数据块」字段。"""
    for field in view.fields:
        if field.name == "数据块":
            return field.value
    raise AssertionError(f"解析结果里没有「数据块」字段：{[f.name for f in view.fields]}")


def test_slice_bounds_the_data_block_to_the_declared_length():
    """两帧粘在一起时，数据块只能有本帧声明的那 4 字节。

    头之后的字节是「头之后的全部字节」—— 不按 length 切，下一帧的字节
    会一起算进本帧的数据块。
    """
    adapter = load_enip_adapter()
    frame = _register_session_frame()
    glued = frame + frame
    view = adapter.inspect("enip.register_session", glued, BuildContext(), "request")
    assert "解析失败" not in view.summary
    assert _data_block_value(view) == "01 00 00 00"


def test_slice_reports_a_truncated_data_block():
    """对端声明的长度大于实际剩余时，报「数据块被截断」而不是继续解析。

    断言的是完整措辞「数据块被截断」而不是「截断」二字 —— CPF 层的
    「ItemData 数据被截断」也含「截断」，只查两个字钉不住这一层。
    """
    adapter = load_enip_adapter()
    frame = _register_session_frame()
    truncated = frame[:24]  # 只剩封装头，数据块一个字节都没有
    view = adapter.inspect("enip.register_session", truncated, BuildContext(), "request")
    assert "解析失败" in view.summary
    assert "数据块被截断" in view.summary


def test_encapsulation_exception_response_carries_the_invalid_command_status():
    """封装层操作的异常变体回一个封装状态非 0 的空数据块。

    封装状态在封装头的第 8..12 字节（小端）—— CIP 的通用状态是另一处，
    两者别混。
    """
    adapter = load_enip_adapter()
    op = Operation(op="enip.list_services", variant=Variant.EXCEPTION)
    response = adapter.build_response(op, BuildContext())
    assert response is not None
    assert response.payload[24:] == b""
    assert int.from_bytes(response.payload[8:12], "little") == ENIP_STATUS_INVALID_COMMAND
    assert response.metadata["enip_status"] == ENIP_STATUS_INVALID_COMMAND

    view = adapter.inspect("enip.list_services", response.payload, BuildContext(), "response")
    assert view.is_exception is True
    assert view.exception_code == ENIP_STATUS_INVALID_COMMAND
