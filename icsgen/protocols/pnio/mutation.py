"""PROFINET IO 的变异字段白名单 —— 加载器。

内核的白名单（`icsgen/codec/mutation.py`）只认**四个**概念名
（length / code / address / crc），且**一个概念只能放一个偏移**。PROFINET 的
三条字节层（RT / DCP / RPC-CM）**布局完全不同**、没有共同的 magic 字节 ——
同一概念（例如「服务码」）在 RT 里是偏移 0 的 frameID、在 RPC 里是偏移 68
的 opnum —— 内核那四个名字装不下，故本模块提供 PROFINET 自己的白名单语法。

⚠️ **内核零改动** —— 本模块只**用**内核的数据结构（`FieldLocation` /
`Guard` / `MutationWhitelist`），不改它们一个字节。写法照 P3 的
`icsgen/protocols/s7/mutation.py`。

## 帧的字节层（**载荷相对偏移**，全大端）

变异规则拿到的是 `ProtocolFrame.payload`（不含 Ether / IP / UDP 封装），故
偏移都相对载荷首字节：

  · **RT / DCP / PTCP / 报警 / 分片层**（二层，EtherType 0x8892）：载荷首
    2 字节就是 frameID；DCP 的服务 ID 在 frameID 之后第 2 字节（载荷偏移 2）；
  · **RPC / CM 层**（UDP 34964）：载荷是 DCE/RPC v4 桩 —— rpc_vers(1)=4 在
    偏移 0、opnum(2) 在偏移 68、fragment_length(2) 在偏移 74；读写块从偏移
    100 起（block_type(2)@100、body@106），其中 slot@128、subslot@130、
    index@134。

## 别名怎么选的（内核四概念 → PROFINET 字段）

| 内核概念 | PROFINET 字段 | 落点 | 可达性 |
|---|---|---|---|
| `code` | `frame_id` | 载荷偏移 0（2 字节）| 所有二层帧的第 0-1 字节都是 frameID；RPC 桩的第 0 字节是 rpc_vers —— 都被打成「篡改帧类别字节」|
| `length` | `rpc_fragment_length` | 载荷偏移 74（2 字节）| 守卫 rpc_vers==4 → **仅 RPC 帧**；RT / DCP 载荷里没有对应的长度字段 |
| `address` | `index` | 载荷偏移 134（2 字节）| 守卫 rpc_vers==4 **且** 首块 block_type∈{0x0008,0x0009}（读写请求）→ 仅读写 RPC 请求 |
| `crc` | —（不存在）| — | PROFINET 载荷里**没有**校验字段（CRC 在以太网 FCS，是链路层、不在载荷）→ 不别名，`crc_corrupt` 不适用 |

⚠️ **`frame_id`（`code`）无守卫** —— 它命中所有帧（二层与 RPC 都有第 0-1
字节）。这**不是**「改错字段」：把二层帧的 frameID 高位、或把 RPC 桩的
rpc_vers 改掉，都是 PROFINET 变异数据集里该有的「破坏帧类别」形态。

## 声明性概念（登记，不是缺陷）

`opnum` / `dcp_service` / `slot` / `subslot` 四个概念的定位与守卫都**正确**、
也有断言守着，但内核只有 length / code / address / crc **四条字段类规则**，
没有「篡改 opnum」「篡改 DCP 服务码」「篡改槽号」这类规则 → 这四个概念
**没有任何变异规则会消费**，只有测试在用。这是 **Phase 0 的内核能力缺口** ——
按 Global Constraints「若要改别的内核能力，说明 Phase 0 漏了缺口，要记进
报告而不是顺手改」，故**只登记、不改内核**。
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

#: PROFINET 的字段概念 —— 白名单里可以出现的名字
CONCEPTS: tuple[str, ...] = (
    "frame_id",
    "dcp_service",
    "opnum",
    "rpc_fragment_length",
    "slot",
    "subslot",
    "index",
)

#: 内核概念名 → PROFINET 字段名 —— 变异规则只认内核那四个名字。
#: `crc` 不在此表：PROFINET 载荷没有校验字段（CRC 是链路层 FCS）。
KERNEL_ALIASES: dict[str, str] = {
    "length": "rpc_fragment_length",
    "code": "frame_id",
    "address": "index",
}


class WhitelistModel(BaseModel):
    """PROFINET 白名单文件的内容。

    与内核的那份差在两处：`base_guards`（每条字段都自动带上的基础守卫）
    与 `fields` 的概念名（PROFINET 自己的字段名，不受内核那四个约束）。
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


def load_pnio_whitelist(path: Path = MUTATION_PATH) -> MutationWhitelist:
    """加载 PROFINET IO 的变异字段白名单。

    返回的是内核的 `MutationWhitelist` —— 字段表里既有 PROFINET 自己的概念名，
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
    # 内核那四个概念名 → PROFINET 字段（别名）。PROFINET 没声明的那个就是
    # None —— 内核按「协议没有这个概念」处理，规则不适用。
    for kernel_name, pnio_name in KERNEL_ALIASES.items():
        fields[kernel_name] = fields.get(pnio_name)
    return MutationWhitelist(
        protocol=model.protocol,
        anchors=dict(model.anchors),
        fields=fields,
    )
