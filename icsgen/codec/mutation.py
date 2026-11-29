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

守卫可以是**一条**（写成映射）也可以是**多条**（写成列表）—— 一条字段要
同时满足多个整帧前提时（例如「这一帧是 SendRRData」与「这一帧是请求」）
就写列表，全部成立才算成立。

守卫的 bytes 还可以带 mask::

    {offset: 36, bytes: [0x00], mask: [0x80]}

mask 是逐字节的掩码：比较的是 ``(帧字节 & 掩码) == bytes``，掩码缺省时
是 0xFF（逐字节相等）。掩码让守卫能表达**位级**前提 —— 例如 CIP 的
服务码最高位是响应标志位（请求是 0、响应是 1），用掩码就能把
「这一帧是请求」写成一条守卫。

min_value 是取值下界，**含**下界：候选集是 ``range(min_value, 1 << (8*width))``。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

#: 变异规则关心的字段概念，固定四个
CONCEPTS: tuple[str, ...] = ("length", "code", "address", "crc")


class GuardModel(BaseModel):
    """守卫：该字段只在满足条件的帧里存在。"""

    model_config = ConfigDict(extra="forbid")

    offset: int = 0
    bytes: list[int] = []
    #: 逐字节的掩码 —— 守卫比较的是 (帧字节 & 掩码) == bytes。
    #: 缺省时掩码是 0xFF，即逐字节相等。掩码让守卫能表达位级前提
    #: （如 CIP 服务码的最高位是响应标志位）。
    mask: list[int] | None = None


class FieldLocationModel(BaseModel):
    """白名单里一个字段概念的位置声明。"""

    model_config = ConfigDict(extra="forbid")

    offset: int
    width: int = 1
    endian: str = "big"
    anchor: str = "frame"
    #: 取值下界，**含**下界（候选集是 range(min_value, limit)）。
    min_value: int = 0
    #: 守卫 —— 一条（映射）或多条（列表）。写列表时全部成立才算成立。
    guard: list[GuardModel] = []

    @field_validator("guard", mode="before")
    @classmethod
    def _accept_a_single_guard(cls, value: object) -> object:
        """守卫写成一条映射时按一条处理 —— 列表是可选的写法，不是要求。"""
        if value is None:
            return []
        if isinstance(value, dict):
            return [value]
        return value


class WhitelistModel(BaseModel):
    """白名单文件的内容。"""

    model_config = ConfigDict(extra="forbid")

    protocol: str
    anchors: dict[str, int] = {}
    fields: dict[str, FieldLocationModel | None] = {}


@dataclass(frozen=True)
class Guard:
    """守卫：从整帧起点起第 offset 字节开始的后缀必须满足某个字节前提。

    ``mask`` 是逐字节的掩码：比较的是 ``(帧字节 & 掩码) == data``。
    ``mask`` 为 ``None`` 时掩码是 0xFF，即逐字节相等。
    """

    offset: int
    data: bytes
    mask: bytes | None = None


@dataclass(frozen=True)
class FieldLocation:
    """字段概念在帧里的位置。

    ``guards`` 是**全部成立**才算成立的守卫集合 —— 空集合表示无条件成立。
    """

    offset: int
    width: int
    endian: str
    anchor: str
    min_value: int
    guards: tuple[Guard, ...] = ()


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
        一条字段可以带多条守卫，**全部成立**才算成立。
        """
        for guard in location.guards:
            start = guard.offset
            if start < 0:
                start += len(data)
            if start < 0 or start + len(guard.data) > len(data):
                return False
            chunk = data[start : start + len(guard.data)]
            if guard.mask is None:
                if chunk != guard.data:
                    return False
            else:
                masked = bytes(
                    byte & mask for byte, mask in zip(chunk, guard.mask, strict=True)
                )
                if masked != guard.data:
                    return False
        return True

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
        """某个概念的取值下界（**含**下界）。"""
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
        guards: list[Guard] = []
        for guard in location.guard:
            mask = bytes(guard.mask) if guard.mask is not None else None
            if mask is not None and len(mask) != len(guard.bytes):
                raise ValueError(
                    f"白名单 {path} 的字段 {name!r} 的守卫 mask 长度 "
                    f"{len(mask)} 与 bytes 长度 {len(guard.bytes)} 不一致"
                )
            guards.append(
                Guard(
                    offset=guard.offset,
                    data=bytes(guard.bytes),
                    mask=mask,
                )
            )
        fields[name] = FieldLocation(
            offset=location.offset,
            width=location.width,
            endian=location.endian,
            anchor=location.anchor,
            min_value=location.min_value,
            guards=tuple(guards),
        )
    return MutationWhitelist(
        protocol=model.protocol,
        anchors=dict(model.anchors),
        fields=fields,
    )
