"""ENIP / CIP 协议适配器。

把一次操作变成协议帧：封装层操作产出 ENIP 封装头 + 该命令自己的数据块；
CIP 操作产出 ENIP 封装头 + SendRRData 数据块 + CIP 消息（服务码 + 路径 +
数据）。一次操作产出请求与响应两帧，响应由服务端发往客户端。

路径（EPATH）不是布局字段 —— 它由 catalog 的 class_id / instance_id /
attribute_id 参数拼装，因此边界变体的上界要由适配器自己顶：
``plan_variant`` 只认布局字段，看不见路径参数。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ...codec.encoder import encode
from ...spec.catalog import Catalog, OperationEntry, load_catalog
from ...spec.model import Operation, Variant
from ..base import BuildContext, FrameView, OperationSpec, ProtocolFrame
from ..variants import plan_variant
from . import cip, epath, framing
from .inspect import inspect_frame
from .layouts import EnipLayout, get_layout

#: catalog 文件位置
CATALOG_PATH = Path(__file__).resolve().parent / "catalog.yaml"

#: CIP 异常响应的通用状态码：路径段错误
CIP_EXCEPTION_CODE = 0x04

#: 封装层错误的封装状态码：非法命令
ENIP_STATUS_INVALID_COMMAND = 0x0001

#: 边界变体要顶上界的参数（路径参数与承载的服务码）
_BOUNDARY_PARAMS = ("cip_service", "class_id", "instance_id", "attribute_id")


class EnipAdapter:
    """ENIP / CIP 协议适配器。"""

    name = "enip"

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
        command = self._command(entry)
        metadata: dict[str, Any] = {
            "enip_command": command,
            "transport": ctx.transport,
            "is_exception": plan.is_exception,
        }
        if layout.carries_cip:
            service = self._cip_service(entry, layout, op)
            metadata["cip_service"] = service
            path = self._path(entry, op, layout)
            data = encode(layout.layout.request, plan.request_values)
            payload = framing.build_send_data_payload(cip.build_request(service, path, data))
        else:
            payload = encode(layout.layout.request, plan.request_values)
        frame = (
            framing.build_header(
                command,
                len(payload),
                session=framing.SESSION_HANDLE,
                context=framing.build_context(ctx.transaction_id),
            )
            + payload
        )
        metadata.update(plan.metadata)
        metadata["enip_command"] = command
        metadata["is_exception"] = plan.is_exception
        return ProtocolFrame(payload=frame, metadata=metadata)

    def build_response(self, op: Operation, ctx: BuildContext) -> ProtocolFrame | None:
        """把一次操作构建成响应帧。

        **承载 CIP 的操作**（``layout.carries_cip``）的异常变体回 CIP 错误响应
        （通用状态非 0）；**不承载 CIP 的操作**的异常变体回一个封装状态非 0 的
        空数据块。畸形帧没有可解析的响应，返回 None。

        ⚠️ 分支条件是 ``layout.carries_cip``，**不是**「是不是封装层操作」——
        ``enip.send_rr_data`` 是封装层命令，但它承载 CIP 消息
        （``carries_cip=True``），它的异常变体回的是 **CIP 通用状态非 0、
        封装状态为 0** 的 SendRRData 响应。
        """
        entry = self.catalog.get(op.op)
        layout = get_layout(entry.layout)
        _, plan = self._plan(op)
        if op.variant is Variant.MALFORMED:
            return None

        command = self._command(entry)
        metadata: dict[str, Any] = {
            "enip_command": command,
            "transport": ctx.transport,
            "is_exception": plan.is_exception,
        }
        status = 0
        if layout.carries_cip:
            service = self._cip_service(entry, layout, op)
            metadata["cip_service"] = service
            path = self._path(entry, op, layout)
            if plan.is_exception:
                code = int(plan.metadata.get("exception_code", CIP_EXCEPTION_CODE))
                message = cip.build_error_reply(service, code)
            else:
                data = encode(layout.layout.response, plan.response_values)
                message = cip.build_reply(service, 0, b"", data)
            payload = framing.build_send_data_payload(message)
        else:
            if plan.is_exception:
                payload = b""
                status = ENIP_STATUS_INVALID_COMMAND
            else:
                builder = framing.LIST_REPLY_BUILDERS.get(command)
                payload = (
                    builder()
                    if builder is not None
                    else encode(layout.layout.response, plan.response_values)
                )
            metadata["enip_status"] = status

        frame = (
            framing.build_header(
                command,
                len(payload),
                session=framing.SESSION_HANDLE,
                status=status,
                context=framing.build_context(ctx.transaction_id),
            )
            + payload
        )
        metadata.update(plan.metadata)
        metadata["enip_command"] = command
        metadata["is_exception"] = plan.is_exception
        if not layout.carries_cip:
            metadata.pop("exception_code", None)
            metadata["enip_status"] = status
        return ProtocolFrame(payload=frame, metadata=metadata)

    def effective_params(self, op: Operation) -> dict[str, Any]:
        """catalog 缺省值与场景参数合并后的取值（不含变体的顶上界）。

        live 端点要靠这份取值判断「这次操作有没有可顶成异常应答的参数」，
        口径与 :meth:`icsgen.protocols.s7.adapter.S7Adapter.effective_params`
        一致 —— 变体的顶界由端点自己的触发表负责，不是这里。
        """
        return {**self._param_defaults(self.catalog.get(op.op)), **op.params}

    def inspect(self, op: str, payload: bytes, ctx: BuildContext, direction: str) -> FrameView:
        """解析一帧请求或响应，布局按操作名定位。"""
        entry = self.catalog.get(op)
        layout = get_layout(entry.layout)
        return inspect_frame(layout, payload, ctx, direction)

    def _plan(self, op: Operation) -> tuple[EnipLayout, Any]:
        """解析一次操作：catalog 缺省值 + 场景参数 → 布局与取值方案。"""
        entry: OperationEntry = self.catalog.get(op.op)
        layout = get_layout(entry.layout)
        defaults = self._param_defaults(entry)
        maxima = {
            name: int(spec["maximum"])
            for name, spec in entry.params.items()
            if isinstance(spec, dict) and "maximum" in spec
        }
        func_code = entry.func_code if entry.func_code is not None else 0
        plan = plan_variant(
            layout=layout.layout,
            op_name=op.op,
            func_code=func_code,
            params={**defaults, **op.params},
            variant=op.variant,
            maxima=maxima,
            exception_code=CIP_EXCEPTION_CODE,
        )
        return layout, plan

    @staticmethod
    def _command(entry: OperationEntry) -> int:
        """封装层命令码。1 字节服务码的操作一律走 SendRRData。"""
        if entry.code_width == 1:
            return framing.COMMAND_SEND_RR_DATA
        return int(entry.func_code or 0)

    def _cip_service(self, entry: OperationEntry, layout: EnipLayout, op: Operation) -> int:
        """CIP 消息承载的服务码。"""
        if entry.code_width == 1:
            return int(entry.func_code or 0)
        service = self._param_values(entry, op).get("cip_service", layout.cip_service)
        if service is None:
            raise ValueError(f"操作 {op.op!r} 没有可承载的 CIP 服务码")
        return int(service)

    def _path(self, entry: OperationEntry, op: Operation, layout: EnipLayout) -> bytes:
        """按参数拼装 EPATH：类段 | 实例段 [| 属性段]。"""
        values = self._param_values(entry, op)
        class_id = int(values.get("class_id", layout.default_path[0]))
        instance_id = int(values.get("instance_id", layout.default_path[1]))
        segments = [epath.build_class(class_id), epath.build_instance(instance_id)]
        if "attribute_id" in values:
            segments.append(epath.build_attribute(int(values["attribute_id"])))
        return epath.build_path(segments)

    @staticmethod
    def _param_defaults(entry: OperationEntry) -> dict[str, Any]:
        """catalog 里声明了缺省值的参数。"""
        return {
            name: spec["default"]
            for name, spec in entry.params.items()
            if isinstance(spec, dict) and "default" in spec
        }

    @classmethod
    def _param_values(cls, entry: OperationEntry, op: Operation) -> dict[str, Any]:
        """catalog 缺省值 + 场景参数；边界变体把路径参数与承载的服务码顶到上界。"""
        values: dict[str, Any] = cls._param_defaults(entry)
        values.update(op.params)
        if op.variant is Variant.BOUNDARY:
            for name in _BOUNDARY_PARAMS:
                schema = entry.params.get(name)
                if isinstance(schema, dict) and "maximum" in schema:
                    values[name] = int(schema["maximum"])
        return values


def load_enip_adapter() -> EnipAdapter:
    """加载内置 catalog 并构造适配器。"""
    return EnipAdapter(load_catalog(CATALOG_PATH))
