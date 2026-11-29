"""OPC UA 的变异字段白名单加载器。

内核白名单只认固定偏移 + 字节守卫。OPC UA 的两个概念装不进这个语法：

· `address`（SecureChannelId）只在 OPN/CLO/MSG 上存在（HEL/ACK/ERR 的第 8
  字节是 Version / 缓冲区），有无随消息类型变；
· `code`（服务 TypeId 的数值段）的偏移随消息类型与非对称安全头长度漂移。

两者都在 :meth:`OpcuaWhitelist.locate` 里按帧解析（复用 :mod:`framing` 的
解码原语，与预览、自洽测试同一口径）。`length` 是固定偏移，声明在
`mutation.yaml`，走内核的 `locate`。

⚠️ **内核零改动** —— `OpcuaWhitelist` 是 `MutationWhitelist` 的子类，只多
一个 `locate` 覆写（与 FINS、HART-IP 同一手法）。

## 四个概念的落点

| 内核概念 | 落点 | 可达性 |
|---|---|---|
| `length` | 消息头第 4-7 字节（LE）| 所有消息 —— 声明在 `mutation.yaml` |
| `address` | SecureChannelId 第 8-11 字节 | 只有 OPN/CLO/MSG |
| `code` | 服务 TypeId 的数值段（编码宽度 1/2/4）| 只有 OPN/CLO/MSG |
| `crc` | —（不存在）| OPC UA 依赖 TCP 完整性，无自带校验 → 不适用 |
"""

from __future__ import annotations

import struct
from pathlib import Path

from icsgen.codec.mutation import MutationWhitelist, load_whitelist

from . import framing

#: 白名单文件位置 —— 与 catalog 同目录
MUTATION_PATH = Path(__file__).resolve().parent / "mutation.yaml"

#: 消息类型 → 服务 TypeId 的 NodeId 起始偏移（相对帧首）
_TYPE_MSG = b"MSG"
_ASYM_TYPES = (b"OPN", b"CLO")


class OpcuaWhitelist(MutationWhitelist):
    """OPC UA 的白名单：`length` 走声明，`code` / `address` 按帧解析。"""

    def locate(self, concept: str, data: bytes) -> tuple[int, int, str] | None:
        if concept in self.fields:
            return super().locate(concept, data)
        if concept == "address":
            return self._locate_address(data)
        if concept == "code":
            return self._locate_code(data)
        return None

    @staticmethod
    def _locate_address(data: bytes) -> tuple[int, int, str] | None:
        if len(data) < 12:
            return None
        # SecureChannelId 本体是 4 字节，但只报**低两字节**（offset 8-9，LE）：
        # 内核 `_address_corrupt` 不传 width，候选集是 `range(min, 1 << (8*width))`，
        # 宽度 4 就是 42 亿候选会当场跑死（与 length/FINS 同一坑）。真实信道号
        # 量级远小于 2^16，高两字节恒为 0，只动低两字节即可把信道改假。
        if data[0:3] in (_TYPE_MSG,) or data[0:3] in _ASYM_TYPES:
            return 8, 2, "little"
        return None

    @staticmethod
    def _locate_code(data: bytes) -> tuple[int, int, str] | None:
        if len(data) < framing.MSG_HEADER_LEN:
            return None
        mtype = data[0:3]
        if mtype == _TYPE_MSG:
            node_start = framing.MSG_SERVICE_ID_OFFSET
        elif mtype in _ASYM_TYPES:
            node_start = _asymmetric_service_offset(data)
        else:
            return None
        if node_start is None or node_start >= len(data):
            return None
        encoding = data[node_start] & 0x0F
        if encoding == framing.NODEID_TWO_BYTE:
            return node_start + 1, 1, "little"
        if encoding == framing.NODEID_FOUR_BYTE:
            return node_start + 2, 2, "little"
        if encoding == framing.NODEID_NUMERIC:
            return node_start + 3, 4, "little"
        return None


def _asymmetric_service_offset(data: bytes) -> int | None:
    """OPN/CLO 帧里服务 TypeId 的 NodeId 起始偏移。

    头(8) + SecureChannelId(4) + AsymmetricSecurityHeader(变长) + Seq(4) +
    ReqId(4)。变长头 = String + ByteString + ByteString，逐个按长度跳过。
    """
    try:
        pos = 8 + 4  # 过类型头与 SecureChannelId
        slen = struct.unpack_from("<i", data, pos)[0]
        pos += 4 + (max(slen, 0))
        for _ in range(2):  # SenderCertificate, ReceiverThumbprint
            blen = struct.unpack_from("<i", data, pos)[0]
            pos += 4 + (max(blen, 0))
        pos += 8  # SequenceNumber + RequestId
        return pos
    except (struct.error, IndexError):
        return None


def load_opcua_whitelist(path: Path = MUTATION_PATH) -> MutationWhitelist:
    """加载 OPC UA 的变异字段白名单（动态定位 code / address）。"""
    base = load_whitelist(path)
    return OpcuaWhitelist(protocol=base.protocol, anchors=base.anchors, fields=base.fields)
