"""Modbus 产物的字节级黄金快照。

Phase 0 的内核改动（变体下沉、codec 扩类型、变异层查表）都不得改变
Modbus 的任何产出字节。这里的期望值是逐字节抄下来的当前实现输出 ——
改动内核后它们必须原样成立。
"""

from icsgen.protocols.base import BuildContext
from icsgen.protocols.modbus.adapter import load_modbus_adapter
from icsgen.spec.model import Operation, Variant


def _frames(op, variant, params):
    """构建一次交互的请求与响应帧。"""
    adapter = load_modbus_adapter()
    operation = Operation(op=op, params=params, variant=variant)
    ctx = BuildContext(transaction_id=1, unit_id=0xFF)
    request = adapter.build(operation, ctx)
    response = adapter.build_response(operation, ctx)
    return request.payload, (response.payload if response is not None else None)


def test_read_holding_registers_normal_bytes():
    """FC03 正常请求与响应。"""
    request, response = _frames(
        "modbus.read_holding_registers",
        Variant.NORMAL,
        {"start_addr": 0, "quantity": 3},
    )
    assert request == bytes.fromhex("000100000006ff0300000003")
    assert response == bytes.fromhex("000100000009ff0306000000000000")


def test_write_single_register_normal_bytes():
    """FC06 正常请求与响应。"""
    request, response = _frames(
        "modbus.write_single_register",
        Variant.NORMAL,
        {"start_addr": 16, "value": 4660},
    )
    assert request == bytes.fromhex("000100000006ff0600101234")
    assert response == bytes.fromhex("000100000006ff0600000000")


def test_exception_variant_bytes():
    """异常变体：功能码置最高位，后跟异常码。"""
    request, response = _frames(
        "modbus.read_holding_registers",
        Variant.EXCEPTION,
        {"start_addr": 0, "quantity": 3},
    )
    assert request == bytes.fromhex("000100000006ff0300000003")
    assert response == bytes.fromhex("000100000003ff8302")


def test_boundary_variant_bytes():
    """边界变体：参数顶到上界（FC01 的 quantity 上界 2000）。"""
    request, _ = _frames(
        "modbus.read_coils", Variant.BOUNDARY, {"start_addr": 0, "quantity": 8}
    )
    assert request == bytes.fromhex("000100000006ff01ffff07d0")
