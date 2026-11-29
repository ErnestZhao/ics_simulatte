"""操作目录（catalog）的加载与查询。

catalog 是操作类型的唯一事实源：每个条目声明操作名、所用布局、可用变体
与参数 schema。框架代码不感知任何具体操作。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import BaseModel, ConfigDict, Field


class OperationEntry(BaseModel):
    """catalog 中的一个操作类型条目。

    params 是「参数名 -> 该参数的 JSON Schema 片段」的映射；其中的 default
    键是该参数的权威缺省值 —— 适配器在场景未显式给出该参数时用它填充，
    场景显式给出的值优先。字段布局里的 Field.default 是更靠后的兜底
    （构造响应时请求参数不可得的情况）。

    本条目不声明 tier：语义层由变体唯一决定（icsgen.spec.model.VARIANT_TIER），
    catalog 再声明一个 tier 会成为第二事实源，且对同时含合法变体与异常变体的
    操作类型必然自相矛盾。
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    summary: str = ""
    layout: str
    variants: list[str] = Field(default_factory=lambda: ["normal"])
    params: dict[str, Any] = Field(default_factory=dict)
    func_code: int | None = None
    #: 服务码的字节宽度。Modbus 恒为 1；ENIP 的封装层命令是 2 字节
    #: （CIP 服务码是 1 字节）—— 两个数值空间由这个宽度区分。
    code_width: int = 1
    #: 该操作所在的传输。没声明时按目录的全局传输算。
    #: PROFINET 的每个操作只存在于一种传输上（RT/DCP/PTCP 在 l2、RPC 在 udp），
    #: 不声明就会按全局传输数乘一遍，覆盖条目数失真。
    transports: list[str] | None = None


class CatalogModel(BaseModel):
    """catalog.yaml 的结构。"""

    model_config = ConfigDict(extra="forbid")

    protocol: str
    transports: list[str] = Field(default_factory=lambda: ["tcp"])
    operations: list[OperationEntry]


@dataclass(frozen=True)
class Catalog:
    """已加载的操作目录。"""

    protocol: str
    operations: dict[str, OperationEntry]
    transports: tuple[str, ...] = ("tcp",)

    def get(self, name: str) -> OperationEntry:
        """按操作名取条目，不存在时抛 KeyError。"""
        try:
            return self.operations[name]
        except KeyError as exc:
            raise KeyError(f"catalog {self.protocol!r} 中不存在操作 {name!r}") from exc

    def count(self) -> int:
        """操作类型数量。"""
        return len(self.operations)

    def coverage_count(self) -> int:
        """覆盖条目数 = Σ(每个操作类型的变体数 × 该操作的传输数)。

        这是 §15 丰富度指标的度量口径：一条覆盖条目对应一个
        (操作类型, 变体, 传输) 组合，即一条可生成的流量样本。
        操作没声明自己的传输时，按目录的全局传输算。
        """
        total = 0
        for entry in self.operations.values():
            transports = entry.transports if entry.transports is not None else self.transports
            total += len(entry.variants) * len(transports)
        return total


def _check_default(entry: OperationEntry, param: str, schema: dict, path: Path) -> None:
    """缺省值必须落在自己声明的值域里，且类型正确。

    ``check_schema`` 只回答「这个 schema 本身合不合法」，**不**回答
    「缺省值合不合法」：``default`` 落在 ``minimum``/``maximum`` 之外、
    或类型与 ``type`` 不符（整数写成字符串），一律放行。

    缺省值是适配器填参数的权威来源 —— 越界的缺省值会一路走进帧里，
    在最下游变成一个说不清来源的字节。
    """
    if "default" not in schema:
        return
    value = schema["default"]
    errors = sorted(
        Draft202012Validator(schema).iter_errors(value),
        key=lambda err: list(err.absolute_path),
    )
    if errors:
        raise ValueError(
            f"catalog {path} 中操作 {entry.name!r} 的参数 {param!r} 的缺省值 "
            f"{value!r} 不满足自己的 schema：{errors[0].message}"
        )


def _check_params_schema(entry: OperationEntry, path: Path) -> None:
    """自检 catalog 声明的参数 schema，把手写 YAML 的错误挡在加载期。

    params 是「参数名 -> 该参数的 JSON Schema 片段」的映射：片段不是对象，
    或引用了未知的类型关键字，交给 jsonschema 会抛出第三方异常甚至
    AttributeError，调用方难以判断是自己写错了 catalog。

    缺省值也要过一遍自己的 schema —— **schema 合法**不等于**缺省值合法**。
    """
    for param, schema in entry.params.items():
        if not isinstance(schema, dict):
            raise ValueError(
                f"catalog {path} 中操作 {entry.name!r} 的参数 {param!r} 的 schema 必须是对象"
            )
        try:
            Draft202012Validator.check_schema(schema)
        except SchemaError as exc:
            raise ValueError(
                f"catalog {path} 中操作 {entry.name!r} 的参数 {param!r} 的 schema 非法：{exc.message}"
            ) from exc
        _check_default(entry, param, schema, path)


def _check_transports(entry: OperationEntry, allowed: tuple[str, ...], path: Path) -> None:
    """操作声明的传输必须是目录全局传输的子集。

    传输名写错时覆盖条目数不会失真（只看 len），错误会一路留到生成阶段
    才炸 —— 那时堆栈指向生成器而不是 catalog。

    空列表不是「未声明」而是错误：它是唯一会让覆盖条目数静默少算的输入
    （「忘写」已经由 YAML 里裸写 `transports:` → None 覆盖）。
    """
    if entry.transports is None:
        return
    if not entry.transports:
        raise ValueError(
            f"catalog {path} 中操作 {entry.name!r} 的 transports 是空列表 —— 不声明就省略该字段"
        )
    unknown = [t for t in entry.transports if t not in allowed]
    if unknown:
        raise ValueError(
            f"catalog {path} 中操作 {entry.name!r} 声明了目录未列出的传输 {unknown}，"
            f"目录的传输是 {list(allowed)}"
        )
    if len(set(entry.transports)) != len(entry.transports):
        raise ValueError(
            f"catalog {path} 中操作 {entry.name!r} 的 transports 有重复项 {entry.transports}"
        )


def load_catalog(path: Path) -> Catalog:
    """从 YAML 文件加载 catalog。"""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    model = CatalogModel.model_validate(raw)
    for entry in model.operations:
        _check_params_schema(entry, path)
        _check_transports(entry, tuple(model.transports), path)
    operations = {entry.name: entry for entry in model.operations}
    if len(operations) != len(model.operations):
        raise ValueError(f"catalog {path} 中存在重复的操作名")
    return Catalog(
        protocol=model.protocol,
        operations=operations,
        transports=tuple(model.transports),
    )
