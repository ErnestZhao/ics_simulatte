"""变异字段白名单：协议把「哪个字节是哪个字段」声明成数据。

变异规则本身与协议无关 —— 翻转 bit、截断、篡改长度这些动作对任何协议
都一样。协议相关的是「长度字段在哪几个字节」。本模块把这件事从代码里
挪到 YAML 声明里：新增协议只要加一个 mutation.yaml，mutate/ 里的代码
一行都不用改。

白名单文件形如::

    protocol: modbus
    anchors:
      frame: 0
    fields:
      length: {offset: 4, width: 2, endian: big, min_value: 0}
      code:   {offset: 0, width: 1, endian: big, min_value: 1}
      crc:    null

offset 为负表示从帧尾往回数；anchor 指明相对哪一段定位，锚点偏移由
anchors 给出。fields 的值写 null 表示该协议没有这个概念。

字段还可以带 guard::

    code: {offset: 0, width: 1, endian: little, min_value: 1,
           guard: {offset: 0, bytes: [0x6F, 0x00]}}

guard 表示「从**整帧起点**起第 offset 字节开始的后缀必须逐字节等于 bytes」——
守卫不成立时该字段在当前帧里不存在，locate 返回 None。
守卫的偏移相对整帧（字段自身的偏移相对锚点）：守卫表达的是
「这一帧长什么样」的整帧前提，与字段落在哪个锚点无关。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError

#: 变异规则关心的字段概念，固定四个
CONCEPTS: tuple[str, ...] = ("length", "code", "address", "crc")


class GuardModel(BaseModel):
    """守卫：该字段只在满足条件的帧里存在。"""

    model_config = ConfigDict(extra="forbid")

    offset: int = 0
    bytes: list[int] = []


class FieldLocationModel(BaseModel):
    """白名单里一个字段概念的位置声明。"""

    model_config = ConfigDict(extra="forbid")

    offset: int
    width: int = 1
    endian: str = "big"
    anchor: str = "frame"
    min_value: int = 0
    guard: GuardModel | None = None


class WhitelistModel(BaseModel):
    """白名单文件的内容。"""

    model_config = ConfigDict(extra="forbid")

    protocol: str
    anchors: dict[str, int] = {}
    fields: dict[str, FieldLocationModel | None] = {}


@dataclass(frozen=True)
class Guard:
    """守卫：从整帧起点起第 offset 字节开始的后缀必须等于 data。"""

    offset: int
    data: bytes


@dataclass(frozen=True)
class FieldLocation:
    """字段概念在帧里的位置。"""

    offset: int
    width: int
    endian: str
    anchor: str
    min_value: int
    guard: Guard | None = None


@dataclass(frozen=True)
class MutationWhitelist:
    """一个协议的变异字段白名单。"""

    protocol: str
    anchors: dict[str, int]
    fields: dict[str, FieldLocation | None]

    def _anchor_base(self, anchor: str) -> int:
        base = self.anchors.get(anchor)
        if base is None:
            raise KeyError(
                f"白名单 {self.protocol!r} 引用了未声明的锚点 {anchor!r}"
            )
        return base

    def _guard_holds(self, location: FieldLocation, data: bytes) -> bool:
        """守卫是否成立。

        守卫的偏移相对**整帧起点**，与字段自身落在哪个锚点无关。
        """
        guard = location.guard
        if guard is None:
            return True
        start = guard.offset
        if start < 0:
            start += len(data)
        if start < 0 or start + len(guard.data) > len(data):
            return False
        return data[start : start + len(guard.data)] == guard.data

    def locate(self, concept: str, data: bytes) -> tuple[int, int, str] | None:
        """求某个概念的 (绝对偏移, 宽度, 端序)。

        协议没有这个概念、或该概念在本帧里不存在（守卫不成立）时返回 None
        —— 对应的变异规则不适用。
        """
        location = self.fields.get(concept)
        if location is None:
            return None
        if not self._guard_holds(location, data):
            return None
        if location.offset < 0:
            absolute = len(data) + location.offset
        else:
            absolute = self._anchor_base(location.anchor) + location.offset
        return absolute, location.width, location.endian

    def min_value(self, concept: str) -> int:
        """某个概念的取值下界（不含）。"""
        location = self.fields.get(concept)
        return location.min_value if location is not None else 0


def load_whitelist(path: Path) -> MutationWhitelist:
    """从 YAML 文件加载白名单。"""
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
    fields: dict[str, FieldLocation | None] = {}
    for name, location in model.fields.items():
        if location is None:
            fields[name] = None
            continue
        if location.endian not in ("big", "little"):
            raise ValueError(
                f"白名单 {path} 的字段 {name!r} 的端序非法：{location.endian!r}"
            )
        if location.width < 1:
            raise ValueError(
                f"白名单 {path} 的字段 {name!r} 的宽度必须至少为 1"
            )
        if location.anchor not in model.anchors:
            # 锚点没声明却在运行期才炸，排查方向会被带偏 —— 加载期就拦下。
            raise ValueError(
                f"白名单 {path} 的字段 {name!r} 引用了未声明的锚点 "
                f"{location.anchor!r}，已声明：{sorted(model.anchors)}"
            )
        guard = None
        if location.guard is not None:
            guard = Guard(
                offset=location.guard.offset,
                data=bytes(location.guard.bytes),
            )
        fields[name] = FieldLocation(
            offset=location.offset,
            width=location.width,
            endian=location.endian,
            anchor=location.anchor,
            min_value=location.min_value,
            guard=guard,
        )
    return MutationWhitelist(
        protocol=model.protocol,
        anchors=dict(model.anchors),
        fields=fields,
    )
