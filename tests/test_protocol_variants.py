"""协议无关的变体规划模块。

变体规划原本住在 Modbus 包里，但它不含任何 Modbus 知识。下沉之后
Modbus 包只做转发，行为逐字节不变。
"""

import ast
import inspect

from icsgen.protocols import variants as generic
from icsgen.protocols.modbus import variants as modbus


def _imported_modules(module) -> list[str]:
    """模块里 import 到的模块名（`__future__` 是编译期指令，不算依赖）。"""
    tree = ast.parse(inspect.getsource(module))
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                continue
            names.append(node.module or "")
        elif isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
    return names


def _relative_imports(module) -> list[str]:
    """模块里**相对** import 到的模块名。

    绝对导入（标准库）不受约束 —— 这条检查只管项目内部依赖。
    """
    tree = ast.parse(inspect.getsource(module))
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level:
            names.append("." * node.level + (node.module or ""))
    return names


def test_modbus_module_forwards_to_generic_module():
    """Modbus 包里的变体模块只是转发 —— 同一个对象，不是两份实现。"""
    assert modbus.plan_variant is generic.plan_variant
    assert modbus.VariantPlan is generic.VariantPlan
    assert modbus.DEFAULT_EXCEPTION_CODE == generic.DEFAULT_EXCEPTION_CODE
    assert modbus.ILLEGAL_FUNCTION_EXCEPTION_CODE == generic.ILLEGAL_FUNCTION_EXCEPTION_CODE


def test_generic_module_does_not_import_modbus():
    """通用变体模块不许 import Modbus 包 —— 协议无关是硬约束。"""
    offenders = [name for name in _imported_modules(generic) if "modbus" in name]
    assert offenders == []


def test_generic_module_only_depends_on_the_kernel():
    """通用变体模块只依赖 codec 与 spec 两个内核模块。"""
    for name in _relative_imports(generic):
        assert name.startswith(("..codec", "..spec")), name


def test_generic_module_exposes_the_public_names():
    """公开名字齐全 —— 下游按名字导入，不靠 __getattr__ 兜底。"""
    for name in (
        "VariantPlan",
        "plan_variant",
        "DEFAULT_EXCEPTION_CODE",
        "ILLEGAL_FUNCTION_EXCEPTION_CODE",
    ):
        assert hasattr(generic, name), name
