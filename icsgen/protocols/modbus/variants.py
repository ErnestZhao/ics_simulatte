"""Modbus 变体语义的转发入口。

变体规划本身与协议无关，已下沉到 :mod:`icsgen.protocols.variants`。
本模块保留原有导入路径（Modbus 适配器与既有测试都从这里导入），
转发的是同一批对象，行为完全不变。
"""

from __future__ import annotations

from ..variants import (
    DEFAULT_EXCEPTION_CODE,
    ILLEGAL_FUNCTION_EXCEPTION_CODE,
    VariantPlan,
    plan_variant,
)

__all__ = [
    "DEFAULT_EXCEPTION_CODE",
    "ILLEGAL_FUNCTION_EXCEPTION_CODE",
    "VariantPlan",
    "plan_variant",
]
