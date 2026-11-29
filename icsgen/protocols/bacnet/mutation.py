"""BACnet/IP 的变异字段白名单 —— 加载器与按形态分派的定位。

内核的白名单（`icsgen/codec/mutation.py`）只认**四个**概念名，且**一个概念
只能放一个固定偏移 + 一组字节相等的守卫**。BACnet 有两个概念装不进这个语法：

· **服务码在哪一个字节**随帧形态漂移 —— 链路管理报文（Read-BDT、
  Register-Foreign）根本没有 APDU，能代表「这是哪个功能」的是第 1 字节的 BVLC
  功能码；非确认请求的 APDU 头只有两字节，服务码落在第 7 字节；确认请求多一个
  「最大 APDU 尺寸」字节，服务码在第 9 字节；应答类 APDU 又是第三个字节。
  守卫写不出「如果第 6 字节高 4 位是 0 就取第 9 字节否则取第 7 字节」这种条件
  —— 故它在 `locate` 里按帧解析（用的就是 :func:`framing.parse_frame`，
  与预览、自洽测试同一个解析器，不另立一套口径）。
· **对象标识符是 tagged value，不是定长字段** —— BACnet 的服务参数是
  「标签 + 长度 + 值」的自描述序列，同一个「实例号」在不同操作里可以是 1、2、
  3 或 4 字节。这里的处理是取**参数区第一个 tagged value**（本仓所有布局都把
  对象引用或 who-Is 区间放在第一位），并且只改它低 1..2 个字节。

⚠️ **只改低两字节**不是省事，是被内核的规则约束：`_set_field` 的候选集是
``range(min_value, 1 << (8 * width))``，宽度 4 就是 42 亿个候选 —— 会把变异
跑死。而 4 字节对象标识符的线上编码是「高 10 位类型 + 低 22 位实例」，
改低 2 字节正好只动实例号、保留对象类型 —— 语义上想要的就是这个
（「读一个不存在的实例」而不是「读一个不存在的对象类型」）。

⚠️ **内核零改动** —— 本模块只**用**内核的数据结构，`BacnetWhitelist` 是
`MutationWhitelist` 的子类，只多一个 `locate` 覆写。

## 四个概念的落点

| 内核概念 | 落点 | 可达性 |
|---|---|---|
| `length` | BVLC 长度（第 2-3 字节）| 所有帧 —— 声明在 `mutation.yaml` |
| `code` | APDU 服务码；链路管理报文是 BVLC 功能码 | 除 Reject / Segment-ACK 外的所有帧 |
| `address` | 参数区第一个 tagged value 的低位 | 带对象引用或区间的帧；链路管理类不适用 |
| `crc` | —（不存在）| BACnet/IP 的三层都没有校验字段 → `crc_corrupt` 不适用 |
"""

from __future__ import annotations

from pathlib import Path

from icsgen.codec.mutation import MutationWhitelist, load_whitelist

from . import framing

#: 白名单文件位置 —— 与 catalog 同目录
MUTATION_PATH = Path(__file__).resolve().parent / "mutation.yaml"

#: APDU 类型 → 服务码相对 APDU 头首字节的偏移。
#: 确认请求多「最大 APDU 尺寸」一个字节，非确认请求没有 Invoke ID，
#: 应答类则是「类型 + Invoke ID + 服务码」的第三个字节。
#: Reject 与 Segment-ACK 不在这张表里 —— 它们没有服务码字段。
_SERVICE_OFFSET: dict[int, int] = {
    framing.APDU_CONFIRMED: 3,
    framing.APDU_UNCONFIRMED: 1,
    framing.APDU_SIMPLE_ACK: 2,
    framing.APDU_COMPLEX_ACK: 2,
    framing.APDU_ERROR: 2,
}

#: `address` 认的上下文标签号：0 与 2 是 BACnetObjectIdentifier
#: （readProperty 的对象、who-Has 的对象），1 是 who-Is 的区间下界
_OBJECT_CONTEXT = frozenset({0, 2})
#: 应用标签 12 才是 BACnetObjectIdentifier（I-Am / I-Have 的写法）
_APPLICATION_OBJECT = 12
#: tagged value 的值最长只认到这里（LVT 5/6/7 是开闭标签与扩展长度，不是值）
_MAX_VALUE_LENGTH = 4
#: 一次最多改几个字节 —— 见模块文档里 `_set_field` 候选集规模那条 ⚠️
_MAX_MUTATED_WIDTH = 2


class BacnetWhitelist(MutationWhitelist):
    """BACnet 的白名单：`length` / `crc` 走声明，`code` / `address` 按形态算。"""

    def locate(self, concept: str, data: bytes) -> tuple[int, int, str] | None:
        """求某个概念的 (绝对偏移, 宽度, 端序)，不适用时返回 None。

        声明过的概念（`mutation.yaml` 里的 `length` 与 `crc`）按内核的偏移 +
        守卫来；`code` 与 `address` 先解析帧再决定 —— 解析不出来（不是 BACnet
        帧、或长度字段与内容不符）就是「本帧没有这个概念」，返回 None。
        """
        if concept in self.fields:
            return super().locate(concept, data)
        if concept != "code" and concept != "address":
            return None
        try:
            parsed = framing.parse_frame(data)
        except ValueError:
            return None
        if not parsed["has_npdu"]:
            # 链路管理报文：能代表「这是哪个功能」的只有 BVLC 功能码
            return None if concept == "address" else (1, 1, "big")
        apdu_type = int(parsed["apdu_type"])
        body = int(parsed["body_offset"])
        if concept == "code":
            offset = _SERVICE_OFFSET.get(apdu_type)
            if offset is None:
                return None
            # 服务码相对 APDU 起点，而 `body_offset` 已经跳过了整个头
            return body - framing.APDU_HEADERS[apdu_type] + offset, 1, "big"
        return _address_location(body, bytes(parsed["params"]))


def _address_location(body: int, params: bytes) -> tuple[int, int, str] | None:
    """定位参数区第一个 tagged value 的低位字节。

    ``body`` 是服务参数在载荷里的绝对偏移。标签不认（不是对象引用也不是
    实例号）、或值被截断时返回 None —— 「本帧没有地址字段」，规则不适用。
    """
    if not params:
        return None
    tag = params[0]
    lvt = tag & 0x07
    if not 1 <= lvt <= _MAX_VALUE_LENGTH:
        return None
    number = tag >> 4
    if tag & framing.TAG_CONTEXT:
        if number not in _OBJECT_CONTEXT:
            return None
    elif number != _APPLICATION_OBJECT:
        return None
    if len(params) < 1 + lvt:
        return None
    width = min(lvt, _MAX_MUTATED_WIDTH)
    return body + 1 + lvt - width, width, "big"


def load_bacnet_whitelist(path: Path = MUTATION_PATH) -> MutationWhitelist:
    """加载 BACnet 的变异字段白名单。

    先按内核的语法读 `mutation.yaml`（拿到 `length` 与 `crc` 的声明与守卫），
    再换成 :class:`BacnetWhitelist` —— 换的是**加载结果的类型**，YAML 的语法
    与内核完全一致，不需要像 S7 那样自带一套字段概念名。
    """
    base = load_whitelist(path)
    return BacnetWhitelist(protocol=base.protocol, anchors=base.anchors, fields=base.fields)
