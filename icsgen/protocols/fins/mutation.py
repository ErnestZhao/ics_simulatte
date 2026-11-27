"""FINS 的变异字段白名单加载器。

内核的白名单（`icsgen/codec/mutation.py`）只认**四个**概念名，且**一个概念
只能放一个固定偏移 + 一组字节相等的守卫**。FINS 有两个概念装不进这个语法：

· **偏移随载体漂移** —— 同一个服务码，UDP 上在第 10-11 字节，TCP 上要在
  `"FINS" + length + command + error` 这 16 字节之后再偏移 10；目的节点号
  同理（第 4 字节 vs 第 20 字节）。守卫只能表达「整帧第 N 字节起等于某串
  字节」，表达不出「有 magic 就加 16」这种条件 —— 故这两个概念在 `locate`
  里按帧解析（用的就是 :func:`framing.parse_frame`，与预览、自洽测试同一个
  解析器，不另立一套口径）。
· **纯包装层报文根本没有消息层** —— 建链 / 断链 / 错误通知只有
  `"FINS" + length + command + error [+ client] [+ server]`，里面既没有
  服务码也没有节点号。对它们这两个概念不适用（返回 None），而 `length`
  仍然可达 —— 那正是唯一能被坏掉的包装层字段。

⚠️ **只改服务码的低字节**（宽度 1）不是省事：内核的 `_func_code_corrupt`
把写入宽度钉死成 1 字节，且写的是 `locate` 返回偏移上的**前**若干个字节。
声明成第 10 字节 + 宽度 2 会改掉高字节（0x01xx → 0xFFxx，一个谁都不认的
服务族）；声明成第 11 字节 + 宽度 1 才落在「同一服务族里的另一个服务」上
（0x0101 读出 → 0x0102 写入），与真机上「用错服务码」的形态一致。

⚠️ **内核零改动** —— 本模块只**用**内核的数据结构，`FinsWhitelist` 是
`MutationWhitelist` 的子类，只多一个 `locate` 覆写（与 BACnet 同一手法）。

## 四个概念的落点

| 内核概念 | 落点 | 可达性 |
|---|---|---|
| `length` | 包装层长度的低两字节 | 只有 TCP 包装的帧 —— 声明在 `mutation.yaml` |
| `code` | 服务码低字节 | 承载了裸消息的帧（UDP 裸消息 / TCP 的 Frame Send） |
| `address` | 目的节点号 DA1 | 同上 |
| `crc` | —（不存在）| FINS 的消息层与包装层都没有校验字段 → `crc_corrupt` 不适用 |
"""

from __future__ import annotations

from pathlib import Path

from icsgen.codec.mutation import MutationWhitelist, load_whitelist

from . import framing

#: 白名单文件位置 —— 与 catalog 同目录
MUTATION_PATH = Path(__file__).resolve().parent / "mutation.yaml"

#: 目的节点号 DA1 在消息头里的偏移
_DA1_OFFSET = 4


class FinsWhitelist(MutationWhitelist):
    """FINS 的白名单：`length` / `crc` 走声明，`code` / `address` 按载体算。"""

    def locate(self, concept: str, data: bytes) -> tuple[int, int, str] | None:
        """求某个概念的 (绝对偏移, 宽度, 端序)，不适用时返回 None。

        声明过的概念（`mutation.yaml` 里的 `length` 与 `crc`）按内核的偏移 +
        守卫来；`code` 与 `address` 先解析帧再决定 —— 解析不出来（不是 FINS
        帧、包装层长度与内容对不上）、或这一帧压根没有消息层，都算
        「本帧没有这个概念」，返回 None。
        """
        if concept in self.fields:
            return super().locate(concept, data)
        if concept != "code" and concept != "address":
            return None
        try:
            parsed = framing.parse_frame(data)
        except ValueError:
            return None
        if parsed["command"] is None or not _looks_like_fins(parsed):
            return None
        base = int(parsed["message_offset"])
        if concept == "code":
            # 低字节：见模块 docstring 里「只改服务码低字节」那条 ⚠️
            return base + framing.COMMAND_OFFSET + 1, 1, "big"
        return base + _DA1_OFFSET, 1, "big"


def _looks_like_fins(parsed: dict[str, object]) -> bool:
    """裸消息（UDP 那一种）的额外前提：RSV 恒 0x00、GCT 恒 0x02。

    TCP 包装的帧已经被 magic 与长度字段校验过了，不需要再设前提；裸消息
    没有任何自描述字段，只要长度够就能「解析成功」—— 不加这条约束，
    变异规则会把别协议的 UDP 载荷也当成 FINS 来改服务码。解析器本身保持
    宽松（真帧的 GCT 万一不是 0x02 也照样能预览），把保守只放在变异这一侧。
    """
    if parsed["wrapped"]:
        return True
    return parsed["rsv"] == framing.RSV_DEFAULT and parsed["gct"] == framing.GCT_DEFAULT


def load_fins_whitelist(path: Path = MUTATION_PATH) -> MutationWhitelist:
    """加载 FINS 的变异字段白名单。

    先按内核的语法读 `mutation.yaml`（拿到 `length` 的声明与 "FINS" 守卫），
    再换成 :class:`FinsWhitelist` —— 换的是**加载结果的类型**，YAML 的语法
    与内核完全一致，不需要像 S7 那样自带一套字段概念名。
    """
    base = load_whitelist(path)
    return FinsWhitelist(protocol=base.protocol, anchors=base.anchors, fields=base.fields)
