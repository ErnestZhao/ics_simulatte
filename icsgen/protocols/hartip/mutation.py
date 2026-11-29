"""HART-IP 的变异字段白名单加载器。

内核的白名单（`icsgen/codec/mutation.py`）只认**四个**概念名，且**一个概念
只能放一个固定偏移 + 一组字节相等的守卫**。HART-IP 有三个概念装不进这个
语法，全都是透明段那一段的字节：

· 命令号、设备地址、校验和的位置随帧形态漂移 —— 前导有 0 到 N 个 0xFF、
  地址是 1 字节（轮询）还是 5 字节（唯一）、分隔符之后还有 0 到 3 个扩展
  字节，三段任一变化都把后面的字段整体推走。守卫表达不出这种条件，
  故按帧解析（用的就是 :func:`framing.parse_frame`，与预览、自洽测试同一个
  解析器，不另立一套口径）。
· 会话层报文（建会话 / 保活 / 关会话 / Error）**压根没有透明段** —— 对它们
  这三个概念不适用（返回 None），而 `length` 仍然可达，那正是唯一能被坏掉
  的会话层字段。

⚠️ **`address` 只改地址的最后一个字节**（宽度 1）不是省事：内核的候选集是
``range(min_value, 1 << (8 * width))``，宽度 5 就是 2^40 个候选，变异会当场
跑死。取最后一个字节既落在唯一地址的「设备 ID」那一段上（改一位就是
另一台设备），也与轮询地址（本来就只有 1 字节）自然同构。

⚠️ **内核零改动** —— 本模块只**用**内核的数据结构，`HartipWhitelist` 是
`MutationWhitelist` 的子类，只多一个 `locate` 覆写（与 FINS、BACnet 同一
手法）。与 FINS 的差别在于本协议的 `crc` 也存在，因此它**不能**出现在
`mutation.yaml` 的 `fields` 里（声明会盖掉动态定位，见那里的 ⚠️）。

## 四个概念的落点

| 内核概念 | 落点 | 可达性 |
|---|---|---|
| `length` | msg_length 两字节 | 所有 HART-IP 报文 —— 声明在 `mutation.yaml` |
| `code` | 透明段的命令号 | 只有承载了透明段的帧 |
| `address` | 设备地址的末字节 | 同上 |
| `crc` | 透明段末尾的 XOR 校验和 | 同上 |
"""

from __future__ import annotations

from pathlib import Path

from icsgen.codec.mutation import MutationWhitelist, load_whitelist

from . import framing

#: 白名单文件位置 —— 与 catalog 同目录
MUTATION_PATH = Path(__file__).resolve().parent / "mutation.yaml"

#: 需要按帧解析的概念（`length` 不在其列，它是固定偏移）
DYNAMIC_CONCEPTS: tuple[str, ...] = ("code", "address", "crc")


class HartipWhitelist(MutationWhitelist):
    """HART-IP 的白名单：`length` 走声明，其余三个按帧解析。"""

    def locate(self, concept: str, data: bytes) -> tuple[int, int, str] | None:
        """求某个概念的 (绝对偏移, 宽度, 端序)，不适用时返回 None。

        声明过的概念（`mutation.yaml` 里的 `length`）按内核的偏移 + 守卫来；
        `code` / `address` / `crc` 先解析帧再决定 —— 解析不出来（不是 HART-IP
        帧、长度撒谎、透明段残缺）、或这一帧压根没有透明段，都算
        「本帧没有这个概念」，返回 None。
        """
        if concept in self.fields:
            return super().locate(concept, data)
        if concept not in DYNAMIC_CONCEPTS:
            return None
        try:
            parsed = framing.parse_frame(data)
        except ValueError:
            return None
        if not parsed["has_transparent"]:
            return None
        if concept == "code":
            return _offset_of(parsed, "command_offset"), 1, "big"
        if concept == "crc":
            return _offset_of(parsed, "checksum_offset"), 1, "big"
        width = (
            framing.UNIQUE_ADDRESS_LEN
            if parsed["address_type"] == framing.ADDRESS_UNIQUE
            else framing.POLLING_ADDRESS_LEN
        )
        # 末字节：见模块 docstring 里「只改地址最后一个字节」那条 ⚠️
        return _offset_of(parsed, "address_offset") + width - 1, 1, "big"


def _offset_of(parsed: dict[str, object], key: str) -> int:
    """取解析器给出的绝对偏移。

    `has_transparent` 为真时这三个偏移必然都在（解析器在同一处一起写），
    这里只是把 Optional 收口成 int，顺带在解析器行为变了的时候**大声**失败。
    """
    value = parsed[key]
    if value is None:
        raise KeyError(f"解析结果声称有透明段却没给出 {key}")
    return int(value)


def load_hartip_whitelist(path: Path = MUTATION_PATH) -> MutationWhitelist:
    """加载 HART-IP 的变异字段白名单。

    先按内核的语法读 `mutation.yaml`（拿到 `length` 的偏移与两条守卫），
    再换成 :class:`HartipWhitelist` —— 换的是**加载结果的类型**，YAML 的语法
    与内核完全一致，不需要像 S7 那样自带一套字段概念名。
    """
    base = load_whitelist(path)
    return HartipWhitelist(protocol=base.protocol, anchors=base.anchors, fields=base.fields)
