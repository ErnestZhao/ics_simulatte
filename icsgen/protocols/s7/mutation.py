"""S7 的变异字段白名单 —— 加载器。

内核的白名单（`icsgen/codec/mutation.py`）只认**四个**概念名
（length / code / address / crc），且**一个概念只能放一个偏移**。S7 的偏移
**随方向漂移** —— 请求参数块从整帧第 17 字节起、应答参数块从第 19 字节起
（应答头比请求头多错误类与错误码两个字节）—— 故请求侧与应答侧的字段必须
**分开声明**，内核那四个名字装不下。

本模块提供 S7 自己的白名单语法：

  · YAML（`mutation.yaml`）里用 **S7 的字段名**声明 —— `func` /
    `func_response` / `area` / `db` / `address` / `return_code` / `length`；
  · 加载后**别名**到内核那四个概念名上（`code` → `func`、`crc` →
    `return_code` …）—— 变异规则（`icsgen/mutate/rules.py`）只认内核那四个
    名字，别名是它们与 S7 字段之间唯一的桥。

⚠️ **内核零改动** —— 本模块只**用**内核的数据结构（`FieldLocation` /
`Guard` / `MutationWhitelist`），不改它们一个字节。

## 别名怎么选的

| 内核概念 | S7 字段 | 落点 | 理由 |
|---|---|---|---|
| `length` | `length` | 头里的 datlg（第 15-16 字节） | S7 的长度字段就是它，双向同偏移 |
| `code` | `func` | 请求参数块第 0 字节（第 17 字节） | 内核的规则叫「篡改功能码」，S7 的功能码就是它 |
| `address` | `address` | 请求项的 3 字节地址（第 28-30 字节） | S7 的地址就在请求项里 |
| `crc` | `return_code` | 应答数据项第 0 字节（第 21 字节） | S7 **没有**校验字段；最接近「帧尾那个状态字节」的是返回码（0xFF 成功）—— 把它打成别的值就是「把成功打成失败」 |

⚠️ `crc` 落在**应答**里，而内核的单帧规则只改会话的首帧（请求）——
故 `crc_corrupt` 在数据集变异里不适用（规则不适用，不是改错字节）。

## 六个概念与内核规则的可达性（实测，2026-11-12）

内核（`icsgen/mutate/rules.py`）只有**四条字段类规则**，它们各自认一个内核
概念名。故本文件声明的六个概念里，只有**四个**够得着规则：

| 内核规则 | 内核概念 | S7 字段 | 68 条覆盖条目里的命中数 |
|---|---|---|---|
| `length_field_corrupt` | `length` | `length`（S7 头 datlg）| **68** |
| `func_code_corrupt` | `code` | `func`（请求侧功能码）| **38**（仅 Job 请求）|
| `address_corrupt` | `address` | `address`（请求项的 3 字节地址）| **12**（仅读/写变量）|
| `crc_corrupt` | `crc` | `return_code`（应答侧返回码）| **0** |

⚠️ **另外三个概念（`area` / `db` / `func_response`）是声明性的** —— 定位正确、
守卫正确、也有断言守着，但内核**没有**对应的规则去消费它们 → 没有任何变异
规则会用它们，只有测试在用。

⚠️ **`crc` 的 0 条不是缺陷，是规则不适用**：`crc` 的别名落点是 `return_code`
（整帧第 21 字节，**只在应答里**），而内核的单帧规则只改**会话首帧**（请求）→
守卫在这条链路上**永远不成立** → 规则不适用，**不是改错字节**。

⚠️ 这两条都是 **Phase 0 的内核能力缺口**（内核没有「篡改区域码 / DB 号 /
应答功能码」这类规则，也没有能改非首帧的字段类规则）。按 Global Constraints
「若 P3 需要改别的内核能力，说明 Phase 0 漏了缺口，**要记进报告而不是顺手
改**」—— 故**只登记，不改内核**。
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError

from icsgen.codec.mutation import (
    FieldLocation,
    FieldLocationModel,
    Guard,
    GuardModel,
    MutationWhitelist,
)

#: 白名单文件位置 —— 与 catalog 同目录
MUTATION_PATH = Path(__file__).resolve().parent / "mutation.yaml"

#: S7 的字段概念 —— 白名单里可以出现的名字
CONCEPTS: tuple[str, ...] = (
    "length",
    "func",
    "func_response",
    "area",
    "db",
    "address",
    "return_code",
)

#: 内核概念名 → S7 字段名 —— 变异规则只认内核那四个名字
KERNEL_ALIASES: dict[str, str] = {
    "length": "length",
    "code": "func",
    "address": "address",
    "crc": "return_code",
}


class WhitelistModel(BaseModel):
    """S7 白名单文件的内容。

    与内核的那份差在两处：`base_guards`（每条字段都自动带上的基础守卫）
    与 `fields` 的概念名（S7 自己的字段名，不受内核那四个约束）。
    """

    model_config = ConfigDict(extra="forbid")

    protocol: str
    anchors: dict[str, int] = {}
    base_guards: list[GuardModel] = []
    fields: dict[str, FieldLocationModel | None] = {}


def _guards(specs: list[GuardModel], path: Path) -> tuple[Guard, ...]:
    """把 YAML 的守卫声明转成内核的 `Guard`。

    掩码的长度必须与被比对的字节数一致 —— 不一致时比较会静默按短的来，
    守卫就成了半条。
    """
    guards: list[Guard] = []
    for spec in specs:
        mask = bytes(spec.mask) if spec.mask is not None else None
        if mask is not None and len(mask) != len(spec.bytes):
            raise ValueError(
                f"白名单 {path} 的守卫 mask 长度 {len(mask)} 与 bytes 长度 "
                f"{len(spec.bytes)} 不一致"
            )
        guards.append(Guard(offset=spec.offset, data=bytes(spec.bytes), mask=mask))
    return tuple(guards)


def _location(
    spec: FieldLocationModel,
    base_guards: tuple[Guard, ...],
    anchors: dict[str, int],
    path: Path,
    name: str,
) -> FieldLocation:
    """一条字段声明 → 内核的 `FieldLocation`。

    守卫是「基础守卫 + 本字段自己的守卫」，全部成立才算成立。
    """
    if spec.endian not in ("big", "little"):
        raise ValueError(
            f"白名单 {path} 的字段 {name!r} 的端序非法：{spec.endian!r}"
        )
    if spec.width < 1:
        raise ValueError(f"白名单 {path} 的字段 {name!r} 的宽度必须至少为 1")
    if spec.anchor not in anchors:
        # 锚点没声明却在运行期才炸，排查方向会被带偏 —— 加载期就拦下。
        raise ValueError(
            f"白名单 {path} 的字段 {name!r} 引用了未声明的锚点 "
            f"{spec.anchor!r}，已声明：{sorted(anchors)}"
        )
    return FieldLocation(
        offset=spec.offset,
        width=spec.width,
        endian=spec.endian,
        anchor=spec.anchor,
        min_value=spec.min_value,
        guards=base_guards + _guards(spec.guard, path),
    )


def load_s7_whitelist(path: Path = MUTATION_PATH) -> MutationWhitelist:
    """加载 S7 的变异字段白名单。

    返回的是内核的 `MutationWhitelist` —— 字段表里既有 S7 自己的概念名，
    也有别名到内核那四个概念名的入口（`locate` 对两者都管用）。
    """
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    try:
        model = WhitelistModel.model_validate(raw)
    except ValidationError as exc:
        raise ValueError(f"白名单 {path} 的内容不合法：{exc}") from exc
    unknown = sorted(set(model.fields) - set(CONCEPTS))
    if unknown:
        raise ValueError(
            f"白名单 {path} 声明了未知的字段概念 {unknown}，可用概念：{list(CONCEPTS)}"
        )
    base_guards = _guards(model.base_guards, path)
    fields: dict[str, FieldLocation | None] = {}
    for name, spec in model.fields.items():
        if spec is None:
            fields[name] = None
            continue
        fields[name] = _location(spec, base_guards, model.anchors, path, name)
    # 内核那四个概念名 → S7 的字段（别名）。S7 没声明的那个就是 None ——
    # 内核按「协议没有这个概念」处理，规则不适用。
    for kernel_name, s7_name in KERNEL_ALIASES.items():
        fields[kernel_name] = fields.get(s7_name)
    return MutationWhitelist(
        protocol=model.protocol,
        anchors=dict(model.anchors),
        fields=fields,
    )
