"""S7comm 协议适配器。

把一次操作变成协议帧，字节顺序是 **TPKT( COTP DT( S7 头( 参数块( 数据块))))** ——
最外层是 TPKT（RFC 1006 的分帧头），里面是 COTP 的 DT PDU，再里面才是 S7 报文。

一次操作产出请求与响应两帧，响应由服务端发往客户端。

## 布局表达不了的那几块

catalog 的参数是十进制分量（区域码、字节地址、块号、口令字符码、两位年），
而线上是若干**整块字节**（12 字节请求项、9 字节块地址、8 字节口令、10 字节
BCD 时刻）。静态字段布局表达不了它们（长度要运行时才知道），故由适配器用
catalog 的参数拼好，再按布局里的字段名灌进取值字典 —— 与 ENIP 手工拼 EPATH
是同一个道理。拼装的字节一律走 `asm.py` 里的函数（带 snap7 出处）。

## 应答的 PDU 类型（rosctr）

裁定（2026-11-12 核实 snap7 3.5.0 与 tshark 4.4.14 得出）：

  · **正常应答一律 ACK_DATA(0x03)** —— snap7 服务端对读、写、建立通信、
    PI 服务、块传送的应答**全是** ACK_DATA（`snap7/server/__init__.py` 第
    847/891/975/1095/1180/1221/1250/2443/2521/2569/2650 行）；tshark 也
    **只在 rosctr = 0x03 时才解参数块与数据块**（rosctr = 0x02 时它只解头，
    参数块与数据块整段不可见 —— 实测）。
  · **异常应答用 ACK(0x02)** —— snap7 的 `_build_error_response`（第 1679 行）
    用的是 ACK，注释里明说「matching real S7-1200/1500 PLC behavior」；
    错误类/错误码在 12 字节应答头里，tshark 在 ACK 下正确解得出来。
  · **USERDATA 应答是 10 字节头** —— 它的错误码在**参数块**里，头里没有
    那两个字节（别给 USERDATA 塞 12 字节应答头）。

⚠️ 正常应答的 rosctr **只声明在布局的头里**（`layouts._HEADER_JOB`）——
本模块**不注入**第二份。2026-11-12 的复评就抓到过布局写 0x02、适配器写
0x03 的两份互相矛盾的说法（两份测试还各自断言了一份）。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ...codec.encoder import encode
from ...spec.catalog import Catalog, OperationEntry, load_catalog
from ...spec.model import Operation, Variant
from ..base import BuildContext, FrameView, OperationSpec, ProtocolFrame
from ..variants import plan_variant
from . import asm, iso
from .inspect import inspect_frame
from .item import byte_length
from .layouts import S7Layout, build_wire_item, get_layout
from .s7 import ROSCTR_ACK, ROSCTR_ACK_DATA, build_data_item

#: catalog 文件位置
CATALOG_PATH = Path(__file__).resolve().parent / "catalog.yaml"

#: Job 层**正常**应答的 PDU 类型 —— ACK_DATA(0x03)。
#: ⚠️ 这只是 `s7.ROSCTR_ACK_DATA` 的别名：**声明处**在布局的头里
#: （`layouts._HEADER_JOB`），本模块不再注入第二份。
RESPONSE_ROSCTR = ROSCTR_ACK_DATA

#: Job 层**异常**应答的 PDU 类型 —— ACK(0x02)
ERROR_ROSCTR = ROSCTR_ACK

#: 异常应答的错误类 —— 0x84「服务处理出错」（tshark 的 `s7comm.header.errcls` 值表）
ERROR_CLASS = 0x84

#: 异常应答的错误码
ERROR_CODE = 0x00

#: 异常应答的**合并错误码**（错误类 << 8 | 错误码）—— 进 metadata，
#: 让帧里的错误码与线上那两个字节对得上（变体规划的缺省是 Modbus 口径的
#: 0x02「非法数据地址」，那不是 S7 的错误码）。
S7_EXCEPTION_CODE = (ERROR_CLASS << 8) | ERROR_CODE

#: S7 的功能码：读变量
FUNCTION_READ_VAR = 0x04

#: S7 的功能码：写变量
FUNCTION_WRITE_VAR = 0x05

#: S7 的功能码：开始上传 —— 它的块地址尾符是 `A`（下载三件套是 `P`）
FUNCTION_START_UPLOAD = 0x1D

#: 数据项的返回码：成功（snap7 的 `S7_RETURN_CODES`）
RETURN_CODE_SUCCESS = 0xFF


def _param_defaults(entry: OperationEntry) -> dict[str, Any]:
    """catalog 为这个操作类型声明的缺省值。"""
    return {
        name: spec["default"]
        for name, spec in entry.params.items()
        if isinstance(spec, dict) and "default" in spec
    }


class S7Adapter:
    """S7comm 协议适配器。"""

    name = "s7"

    def __init__(self, catalog: Catalog) -> None:
        self.catalog = catalog
        self.operations = {
            name: OperationSpec(
                name=name,
                summary=entry.summary,
                layout=entry.layout,
                variants=tuple(entry.variants),
                params_schema=entry.params,
            )
            for name, entry in catalog.operations.items()
        }

    def build(self, op: Operation, ctx: BuildContext) -> ProtocolFrame:
        """把一次操作构建成请求帧。"""
        entry = self.catalog.get(op.op)
        layout = get_layout(entry.layout)
        _, plan = self._plan(op)
        params = self._param_values(entry, op)
        values = dict(plan.request_values)
        self._apply_assembly(layout, entry, params, values)
        body = self._encode_request(layout, entry, params, values)
        payload = iso.build_tpkt(iso.build_cotp_dt(body))
        metadata: dict[str, Any] = {
            "rosctr": layout.rosctr,
            "func_code": entry.func_code,
            "transport": ctx.transport,
            "is_exception": plan.is_exception,
        }
        metadata.update(plan.metadata)
        return ProtocolFrame(payload=payload, metadata=metadata)

    def build_response(self, op: Operation, ctx: BuildContext) -> ProtocolFrame | None:
        """把一次操作构建成响应帧。

        正常应答是 **ACK_DATA(0x03)**、异常应答是 **ACK(0x02)**（裁定见模块
        docstring）。畸形帧没有可解析的响应，返回 None。
        """
        entry = self.catalog.get(op.op)
        layout = get_layout(entry.layout)
        _, plan = self._plan(op)
        if op.variant is Variant.MALFORMED:
            return None
        params = self._param_values(entry, op)

        if plan.is_exception:
            body = self._error_body(layout)
            rosctr = ERROR_ROSCTR if not layout.is_userdata else layout.response_rosctr
        else:
            values = self._response_values(layout, entry, params)
            parameter = encode(layout.parameter.response, values)
            data = self._response_data(layout, entry, params, values)
            header = encode(
                layout.header.response,
                {**values, "parameter_block": parameter, "data_block": data},
            )
            body = header + parameter + data
            rosctr = layout.response_rosctr

        payload = iso.build_tpkt(iso.build_cotp_dt(body))
        metadata: dict[str, Any] = {
            "rosctr": rosctr,
            "func_code": entry.func_code,
            "transport": ctx.transport,
            "is_exception": plan.is_exception,
        }
        metadata.update(plan.metadata)
        return ProtocolFrame(payload=payload, metadata=metadata)

    def inspect(self, op: str, payload: bytes, ctx: BuildContext, direction: str) -> FrameView:
        """解析一帧请求或响应，布局按操作名定位。"""
        entry = self.catalog.get(op)
        layout = get_layout(entry.layout)
        return inspect_frame(layout, payload, ctx, direction)

    def effective_params(self, op: Operation) -> dict[str, Any]:
        """catalog 缺省值与场景参数合并后的取值（不含变体的顶上界）。

        live 端点要用外部协议栈的 API 表达同一次操作，用的就是这份取值。
        让它自己再拼一遍缺省值，就会出现「build 用一套、端点用另一套」。
        """
        return {**_param_defaults(self.catalog.get(op.op)), **op.params}

    # ---- 组装 ----

    def _encode_request(
        self, layout: S7Layout, entry: OperationEntry, params: dict[str, Any], values: dict[str, Any]
    ) -> bytes:
        """请求帧的 S7 部分：头 + 参数块 + 数据块。

        ⚠️ 这里**没有**用 `S7Layout.encode_request` —— 那一支假定数据块由布局
        表达得了，而**多项写**的数据块是「每项 4 字节头 + 载荷」的重复，布局
        表达不了（见 `_request_data`）。
        """
        parameter = encode(layout.parameter.request, values)
        data = self._request_data(layout, entry, params, values)
        header = encode(
            layout.header.request,
            {**values, "parameter_block": parameter, "data_block": data},
        )
        return header + parameter + data

    def _request_data(
        self, layout: S7Layout, entry: OperationEntry, params: dict[str, Any], values: dict[str, Any]
    ) -> bytes:
        """请求的数据块。

        写变量（0x05）的数据块是「4 字节头 + 载荷」；多项写时逐项重复，且
        **奇数长度的载荷之间补一个 `0x00`**（最后一项不补）—— snap7 服务端
        `_handle_multi_write_area`（`snap7/server/__init__.py` 第 1148-1152 行）
        就是这么切的，少一个补零它就把下一项的头读歪了。
        """
        if entry.func_code != FUNCTION_WRITE_VAR:
            return encode(layout.data.request, values)
        payload = bytes(values.get("data") or b"")
        count = self._item_count(params)
        parts: list[bytes] = []
        for index in range(count):
            parts.append(encode(layout.data.request, {**values, "data": payload}))
            if index < count - 1 and len(payload) % 2 != 0:
                parts.append(b"\x00")
        return b"".join(parts)

    def _apply_assembly(
        self,
        layout: S7Layout,
        entry: OperationEntry,
        params: dict[str, Any],
        values: dict[str, Any],
    ) -> None:
        """把 catalog 的参数拼成线上字节，按布局里的字段名灌进取值字典。

        灌进去的字节一律走 `asm.py`（块地址 / 口令 / 时刻）与
        `layouts.build_wire_item`（请求项）—— 各自都有 snap7 的出处。
        """
        parameter_fields = {field.name for field in layout.parameter.request}
        data_fields = {field.name for field in layout.data.request}

        if "items" in parameter_fields:
            values["items"] = self._build_items(params)
        if "block_address" in parameter_fields:
            values["block_address"] = list(
                asm.build_block_address(
                    block_type=int(params["block_type"]),
                    block_number=int(params["block_number"]),
                    suffix=self._block_suffix(entry),
                )
            )
        if "sizes" in parameter_fields:
            # 长度表 —— catalog 没有块长度参数，故恒为空块（两个长度都是 0）
            values["sizes"] = list(asm.build_download_sizes(0, 0))
        if "password_bytes" in data_fields:
            values["password_bytes"] = list(
                asm.encode_password(chr(int(params["password"])))
            )
        if "clock" in data_fields:
            values["clock"] = list(
                asm.build_clock(
                    year=int(params["year"]),
                    month=int(params["month"]),
                    day=int(params["day"]),
                    hour=int(params["hour"]),
                    minute=int(params["minute"]),
                    second=int(params["second"]),
                )
            )
        if "block_number_ascii" in data_fields:
            values["block_number_ascii"] = list(
                f"{int(params['block_number']):05d}".encode("ascii")
            )

    def _build_items(self, params: dict[str, Any]) -> bytes:
        """请求项 —— 12 字节一项，多项时重复同样的项。

        ⚠️ catalog 只给了**一个**地址参数，故多项的每一项都用同一份地址规格
        （变的只有项数）。凭空编一个「每项地址递增」的规则没有依据 —— 那会让
        帧里的地址与 catalog 声明的语义对不上。
        """
        count = self._item_count(params)
        item = build_wire_item(
            area=int(params["area"]),
            db=int(params["db"]),
            address=int(params["address"]),
            count=int(params["count"]),
            transport_size=int(params["transport_size"]),
        )
        return item * count

    @staticmethod
    def _item_count(params: dict[str, Any]) -> int:
        """请求项的个数 —— catalog 的 `item_count` 参数，缺省 1。"""
        count = int(params.get("item_count", 1))
        if count < 1:
            raise ValueError(f"请求项个数非法：{count}（至少 1 项）")
        return count

    @staticmethod
    def _block_suffix(entry: OperationEntry) -> str:
        """块地址的尾符 —— 开始上传是 `A`，下载三件套是 `P`。

        依据 snap7：`build_start_upload_request` 用 `A`（`s7protocol.py` 第
        495 行），`build_download_request` 与服务端的
        `_build_download_service_request` 用 `P`。
        """
        if entry.func_code == FUNCTION_START_UPLOAD:
            return asm.BLOCK_SUFFIX_UPLOAD
        return asm.BLOCK_SUFFIX_DOWNLOAD

    # ---- 应答 ----

    def _response_values(
        self, layout: S7Layout, entry: OperationEntry, params: dict[str, Any]
    ) -> dict[str, Any]:
        """应答的取值：布局声明的缺省值 + 适配器必须覆盖的项。

        ⚠️ 取的是**布局的缺省值**而不是变体规划算出来的响应取值 ——
        后者的变长数组是照**请求**的长度推的（USERDATA 的请求长度与应答长度
        毫无关系），推出来的应答载荷会是空的。

        ⚠️ 这里**不注入 `rosctr`** —— 应答的 PDU 类型由**头布局**声明
        （`layout.response_rosctr`），再注入一份就成了第二个事实来源。
        """
        values: dict[str, Any] = {}
        if entry.func_code in (FUNCTION_READ_VAR, FUNCTION_WRITE_VAR):
            values["item_count"] = self._item_count(params)
        response_fields = {field.name for field in layout.data.response}
        # SZL 读的应答要**回显请求里的 SZL ID 与索引** —— 写死一个固定值
        # 会让边界变体的请求与应答对不上（请求问 0xFFFF、应答答 0x0011）。
        if "szl_id" in response_fields and "szl_id" in params:
            values["szl_id"] = int(params["szl_id"])
        if "szl_index" in response_fields and "szl_index" in params:
            values["szl_index"] = int(params["szl_index"])
        # 设时钟的应答回显**刚设进去的那个时刻** —— 时钟是一个有值的字段，
        # 应答里给它另一个值就与请求对不上了。
        if "clock" in response_fields and "year" in params:
            values["clock"] = list(
                asm.build_clock(
                    year=int(params["year"]),
                    month=int(params["month"]),
                    day=int(params["day"]),
                    hour=int(params["hour"]),
                    minute=int(params["minute"]),
                    second=int(params["second"]),
                )
            )
        return values

    def _response_data(
        self,
        layout: S7Layout,
        entry: OperationEntry,
        params: dict[str, Any],
        values: dict[str, Any],
    ) -> bytes:
        """应答的数据块。

          · 读变量（0x04）：每项一个数据项（4 字节头 + 载荷），**奇数长度的
            载荷之间补一个 `0x00`**（最后一项不补）—— snap7 服务端
            `_handle_multi_read_area`（`server/__init__.py` 第 925-970 行）
            的规则；
          · 写变量（0x05）：每项一个返回码（0xFF 成功）—— snap7 服务端
            `_handle_write_area`（第 1109 行）单写回 1 字节、多写回 N 字节；
          · 其余：布局声明的数据块。
        """
        if entry.func_code == FUNCTION_READ_VAR:
            payload = self._read_payload(params)
            count = self._item_count(params)
            parts: list[bytes] = []
            for index in range(count):
                parts.append(
                    encode(layout.data.response, {**values, "data": payload})
                )
                if index < count - 1 and len(payload) % 2 != 0:
                    parts.append(b"\x00")
            return b"".join(parts)
        if entry.func_code == FUNCTION_WRITE_VAR:
            return bytes([RETURN_CODE_SUCCESS]) * self._item_count(params)
        return encode(layout.data.response, values)

    @staticmethod
    def _read_payload(params: dict[str, Any]) -> bytes:
        """读应答的载荷 —— 元素个数 × 元素宽度（`item.byte_length` 的口径）。

        口径照 snap7 服务端把传输尺寸换算成字节数的那段代码
        （`server/__init__.py` 第 941-949 行）：BIT 恒 1 字节，其余按宽度乘个数。
        """
        length = byte_length(
            int(params["transport_size"]), int(params["count"])
        )
        return b"\x00" * length

    def _error_body(self, layout: S7Layout) -> bytes:
        """异常应答的 S7 部分。

          · Job 层：**裸 ACK** —— 12 字节头（带错误类/错误码），参数块与数据块
            皆空（snap7 的 `_build_error_response`，`server/__init__.py` 第
            1679-1695 行）；
          · USERDATA：头仍是 10 字节，错误码在**参数块**里（高位在前），
            数据块是 snap7 的错误数据项（`错误类 | 00 | 0000`，见
            `_build_userdata_error_response`，`server/__init__.py` 第
            2311 行）。
        """
        if not layout.is_userdata:
            return encode(
                layout.header.response,
                {
                    "rosctr": ERROR_ROSCTR,
                    "errcls": ERROR_CLASS,
                    "errcod": ERROR_CODE,
                    "parameter_block": b"",
                    "data_block": b"",
                },
            )
        parameter = encode(
            layout.parameter.response, {"error_code": S7_EXCEPTION_CODE}
        )
        # 错误数据项恒是 4 字节（返回码 + 传输尺寸 0 + 长度 0）—— 与操作无关，
        # 故**不**用该操作的数据块布局拼（那会把 SZL 的字段也编进去）。
        data = build_data_item(ERROR_CLASS, 0x00, b"")
        header = encode(
            layout.header.response,
            {"parameter_block": parameter, "data_block": data},
        )
        return header + parameter + data

    # ---- 取值方案 ----

    def _plan(self, op: Operation) -> tuple[S7Layout, Any]:
        """解析一次操作：catalog 缺省值 + 场景参数 → 布局与取值方案。"""
        entry: OperationEntry = self.catalog.get(op.op)
        layout = get_layout(entry.layout)
        defaults = {
            name: spec["default"]
            for name, spec in entry.params.items()
            if isinstance(spec, dict) and "default" in spec
        }
        # 边界变体的上界：标量参数取 maximum，数组参数取元素上界
        maxima = {
            name: int(spec["maximum"])
            for name, spec in entry.params.items()
            if isinstance(spec, dict) and "maximum" in spec
        }
        maxima.update(
            {
                name: int(spec["items"]["maximum"])
                for name, spec in entry.params.items()
                if isinstance(spec, dict)
                and spec.get("type") == "array"
                and isinstance(spec.get("items"), dict)
                and "maximum" in spec["items"]
            }
        )
        # 数组参数的元素个数上界：只顶元素值而不顶个数，帧里的计数标量
        # 会与实际内容对不上
        max_counts = {
            name: int(spec["maxItems"])
            for name, spec in entry.params.items()
            if isinstance(spec, dict)
            and spec.get("type") == "array"
            and "maxItems" in spec
        }
        func_code = entry.func_code if entry.func_code is not None else 0
        plan = plan_variant(
            layout=layout.layout,
            op_name=op.op,
            func_code=func_code,
            params={**defaults, **op.params},
            variant=op.variant,
            maxima=maxima,
            max_counts=max_counts,
            exception_code=S7_EXCEPTION_CODE,
        )
        return layout, plan

    @staticmethod
    def _param_values(entry: OperationEntry, op: Operation) -> dict[str, Any]:
        """catalog 缺省值 + 场景参数；边界变体把参数顶到上界。

        与 ENIP 的同名方法同构，但这里对**所有**参数顶上界 —— S7 的参数
        （区域码、字节地址、块号、口令、时刻）大多不是布局字段，变体规划
        看不见它们，不在这里顶，边界变体的帧就与正常变体逐字节相同。
        """
        values: dict[str, Any] = _param_defaults(entry)
        values.update(op.params)
        if op.variant is Variant.BOUNDARY:
            for name, spec in entry.params.items():
                if isinstance(spec, dict) and "maximum" in spec:
                    values[name] = int(spec["maximum"])
        return values


def load_s7_adapter() -> S7Adapter:
    """加载内置 catalog 并构造适配器。"""
    return S7Adapter(load_catalog(CATALOG_PATH))
