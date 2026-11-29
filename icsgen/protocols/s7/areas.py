"""线上区域码 ↔ snap7 服务端区域码的换算 —— **不依赖 snap7**。

## 为什么单独一个模块

`snap7` 是**可选依赖**（`pip install 'icsgen[s7]'`），而这层换算是**纯查表**
—— 不碰 snap7 也能算。故把它从 `server.py` 里挪出来：

  · `server.py` 可以照旧在需要时才 `import snap7`；
  · **换算表本身**可以被**没有装 snap7 的环境**测到 —— 「线上 0x84 → 服务端
    5」这条裁定（S3-3）不该因为「没装可选依赖」而测不了。

## 裁定 S3-3：两套码不是一回事

**线上码**（请求项里的区域码，与 tshark 的 `s7comm.param.item.area` 一致）
与**服务端码**（snap7 的 `SrvArea`）是两套：

| 线上码 | 区域 | `SrvArea` |
|---|---|---|
| `0x81` | 过程输入 I | `PE` = 0 |
| `0x82` | 过程输出 Q | `PA` = 1 |
| `0x83` | 标志位 M | `MK` = 2 |
| `0x84` | 数据块 DB | `DB` = **5** |
| `0x1C` | 计数器 C | `CT` = 3 |
| `0x1D` | 定时器 T | `TM` = 4 |

⚠️ **DB 是 5 不是 4** —— 4 是 TM（定时器）。这个错位最容易踩：把线上的
`0x84`（132）直接喂给 `register_area`，报的是 `Unsupported area: 132`。

⚠️ snap7 服务端**没有实例 DB（0x85）**那一档 —— 换算不成，明确报错。

事实依据（python-snap7 3.5.0）：

  · `snap7/type.py` 第 146-159 行 —— `SrvArea`（**服务端那套区域码**：
    PE=0 / PA=1 / MK=2 / CT=3 / TM=4 / **DB=5**）；
  · `snap7/server/__init__.py` 第 214-251 行 —— `register_area` 把 `SrvArea`
    映射回 `S7Area`（线上那套区域码），**传错码直接
    `ValueError: Unsupported area: 132`**。
"""

from __future__ import annotations

#: **线上区域码 → snap7 服务端区域码（`SrvArea` 的取值）** —— 裁定 S3-3。
#:
#: ⚠️ 这两套码**不是一回事**：线上 DB 是 `0x84`（132），服务端 DB 是 5。
#: 传错直接 `ValueError: Unsupported area: 132`（snap7 的
#: `register_area` 找不到映射就抛这个）。
WIRE_TO_SRV_AREA: dict[int, int] = {
    0x81: 0,  # PE —— 过程输入 I
    0x82: 1,  # PA —— 过程输出 Q
    0x83: 2,  # MK —— 标志位 M
    0x1C: 3,  # CT —— 计数器 C
    0x1D: 4,  # TM —— 定时器 T
    0x84: 5,  # DB —— 数据块（**不是 4**，4 是 TM）
}

#: 线上 DB 区域码
AREA_DB = 0x84

#: 非 DB 的区域（线上码）—— 这些区域没有 DB 号，服务端按索引 0 注册。
NON_DB_AREAS: tuple[int, ...] = (0x81, 0x82, 0x83, 0x1C, 0x1D)


def srv_area_value(wire_area: int) -> int:
    """线上区域码 → snap7 服务端区域码（`SrvArea` 的整数值）。

    换算不成（snap7 服务端没有那一档）就抛 ValueError —— 静默当成别的区域
    去注册，会把数据写进错误的地方。

    ⚠️ 本函数**不依赖 snap7** —— 它是纯查表，故没装 snap7 的环境也能用
    （并被测到）。
    """
    try:
        return WIRE_TO_SRV_AREA[wire_area]
    except KeyError:
        known = " / ".join(f"0x{code:02X}" for code in sorted(WIRE_TO_SRV_AREA))
        raise ValueError(
            f"区域码 0x{wire_area:02X} 没有对应的 snap7 服务端区域"
            f"（服务端只支持：{known}）"
        ) from None
