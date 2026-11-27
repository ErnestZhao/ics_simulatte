"""EtherCAT 的标量旋钮布局（内核取值方案用）。

EtherCAT 的数据报是**变长**的（Data 段长度随命令与参数变，地址语义随命令
分派），装不进内核 ``FIELD_SIZES`` 的定长字段表 —— 帧的字节全部由
:mod:`framing` 的构建函数按 kwargs 拼。本模块的布局只声明**能被内核顶格的
整型旋钮**（index / adp / ado / logical_address / wkc / irq），供
``plan_variant`` 生成 normal / boundary 取值、供变异与预览看见它们。

⚠️ **布局字段不是字节位置**：适配器把 ``plan.request_values`` 按字段名喂给
``framing`` 的关键字参数，字节怎么摆是 ``framing`` 的事。这与 DNP3 / FINS
把定长字节焊进布局不同 —— EtherCAT 的数据报不是定长字段序列。

## 不进布局的参数

· **数据段 ``data``**：变长字节串，内核没有「变长 bytes 且个数来自外部参数」
  的定长字段，作直传参数由适配器从 ``params`` 取，交给 ``framing``；
· **``roundtrip`` / ``more``**：Length 字里的两个布尔位，不是整型字段，
  作直传参数；
· **``declared_length``**：仅 ``malformed`` 变体用（让 Length 字谎报数据段
  长度），不是常规参数，适配器按变体自己决定。

所有 15 个命令共用这一张标量布局 —— 它们的整型旋钮同名同宽，差别只在
``framing`` 按 ``cmd`` 分派地址编码与数据段。
"""

from __future__ import annotations

from icsgen.codec.fields import Field, Layout

# ---- 数据报的标量旋钮（所有命令共用）----

_DATAGRAM = Layout(
    request=(
        Field("index", "uint8", default=0x20),
        Field("adp", "uint16", default=0x0000),
        Field("ado", "uint16", default=0x0130),
        Field("logical_address", "uint32", default=0x00010000),
        Field("irq", "uint16", default=0x0000),
        Field("wkc", "uint16", default=0x0001),
    ),
    # EtherCAT 在本仓是单向数据报（见 adapter 模块 docstring），没有应答帧布局。
    response=(),
)

_LAYOUTS: dict[str, Layout] = {
    "datagram": _DATAGRAM,
}


def get_layout(name: str) -> Layout:
    """按布局名取 Layout。未知布局名直接抛 KeyError（catalog 与代码不同步的哨兵）。"""
    return _LAYOUTS[name]


def layout_names() -> tuple[str, ...]:
    """全部布局名（测试用来核对 catalog 的 layout 字段都注册过）。"""
    return tuple(_LAYOUTS)
