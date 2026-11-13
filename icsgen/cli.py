"""icsgen 命令行界面。

所有命令都是薄封装，核心逻辑在 icsgen 的库接口中，命令行仅负责参数
解析与结果呈现。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer

from .emit.dataset import Artifact, DatasetBuilder, frame_roles, session_key
from .generator import build_dataset
from .mutate.engine import mutate_frames
from .protocols.registry import get_adapter, get_catalog, get_whitelist
from .spec.catalog import Catalog
from .spec.loader import ScenarioError, load_scenario
from .transport.link import encapsulate
from .transport.session import TcpSession
from .transport.spec import TransportSpec

app = typer.Typer(help="ICS 工控协议流量生成器")
ops_app = typer.Typer(help="操作类型目录")
app.add_typer(ops_app, name="ops")


def _catalog_for(protocol: str) -> Catalog:
    try:
        return get_catalog(protocol)
    except KeyError as exc:
        raise typer.BadParameter(str(exc)) from exc


@ops_app.command("list")
def ops_list(
    protocol: str = typer.Option("modbus", "--protocol", help="协议名"),
    variant: str = typer.Option(None, "--variant", help="只列出支持该变体的操作"),
    as_json: bool = typer.Option(False, "--json", help="以 JSON 输出"),
) -> None:
    """列出操作类型。"""
    catalog = _catalog_for(protocol)
    items: list[dict[str, Any]] = []
    for name, entry in catalog.operations.items():
        if variant is not None and variant not in entry.variants:
            continue
        items.append(
            {
                "name": name,
                "summary": entry.summary,
                "layout": entry.layout,
                "variants": entry.variants,
                "func_code": entry.func_code,
            }
        )
    if as_json:
        typer.echo(json.dumps(items, ensure_ascii=False, indent=2))
        return
    for item in items:
        typer.echo(f"{item['name']:<52} {item['summary']}")


@ops_app.command("show")
def ops_show(
    name: str = typer.Argument(..., help="操作名"),
    protocol: str = typer.Option("modbus", "--protocol", help="协议名"),
) -> None:
    """显示单个操作类型的详情。"""
    catalog = _catalog_for(protocol)
    entry = catalog.get(name)
    typer.echo(f"名称: {entry.name}")
    typer.echo(f"说明: {entry.summary}")
    typer.echo(f"布局: {entry.layout}")
    typer.echo(f"功能码: {entry.func_code}")
    typer.echo(f"可用变体: {', '.join(entry.variants)}")
    if entry.params:
        typer.echo("参数:")
        for param, spec in entry.params.items():
            typer.echo(f"  {param}: {json.dumps(spec, ensure_ascii=False)}")


@app.command("validate")
def validate(
    scenario: Path = typer.Argument(..., help="场景 YAML 路径"),
    protocol: str = typer.Option("modbus", "--protocol", help="协议名"),
) -> None:
    """校验场景文件。"""
    catalog = _catalog_for(protocol)
    try:
        loaded = load_scenario(scenario, catalog)
    except ScenarioError as exc:
        typer.echo(f"校验失败: {exc}", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"校验通过: {loaded.name}，共 {len(loaded.operations)} 条操作")


@app.command("generate")
def generate(
    scenario: Path = typer.Argument(..., help="场景 YAML 路径"),
    output: Path = typer.Option(..., "-o", "--output", help="数据集输出目录"),
    protocol: str = typer.Option("modbus", "--protocol", help="协议名"),
) -> None:
    """按场景生成分层数据集。"""
    catalog = _catalog_for(protocol)
    try:
        loaded = load_scenario(scenario, catalog)
    except ScenarioError as exc:
        typer.echo(f"场景不合法: {exc}", err=True)
        raise typer.Exit(code=1)
    # 传输参数单独验：TransportSpec 是取值的唯一事实源，构造器验得住就
    # 别拖到构建阶段才炸。场景的操作参数已由 load_scenario 按 catalog 校验过，
    # 因此这里剩下的用户输入问题只有传输配置这一处。
    try:
        TransportSpec.from_dict(loaded.transport)
    except (TypeError, ValueError) as exc:
        typer.echo(f"传输配置不合法: {exc}", err=True)
        raise typer.Exit(code=1)
    adapter = get_adapter(protocol)
    # 构建阶段不再兜 ValueError：那里面剩下的都是框架自己的不变式
    # （帧数对不上、会话前导包重复插入之类），是 bug，不该伪装成场景错误。
    root = build_dataset(loaded, adapter, output, name=loaded.name)
    typer.echo(f"已生成数据集: {root}")


@app.command("mutate")
def mutate_cmd(
    dataset: Path = typer.Argument(..., help="源数据集目录"),
    output: Path = typer.Option(..., "-o", "--output", help="变异数据集输出目录"),
    rules: str = typer.Option("all", "--rules", help="逗号分隔的规则名，all 表示全部"),
    seed: int = typer.Option(0, "--seed", help="随机种子"),
) -> None:
    """对数据集做变异，产出 mutated 层。

    变异以一次操作为单位：请求帧与响应帧构成一段会话，规则作用于整段
    会话。变异结果按源数据集的链路参数重新封装，进入 mutated 层的
    session.pcap，与其它层保持同样的目录结构。
    """
    manifest_path = dataset / "manifest.json"
    if not manifest_path.exists():
        typer.echo(f"找不到 {manifest_path}", err=True)
        raise typer.Exit(code=1)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    transport = manifest.get("transport")
    try:
        spec = TransportSpec.from_dict(transport) if transport else None
    except (TypeError, ValueError) as exc:
        typer.echo(f"源数据集的传输参数不合法: {exc}", err=True)
        raise typer.Exit(code=1)
    if spec is None:
        typer.echo("源数据集未记录传输层参数，mutated 层不生成 session.pcap", err=True)
    builder = DatasetBuilder(
        manifest.get("dataset", dataset.name), output, transport=transport
    )
    rule_names = [r.strip() for r in rules.split(",") if r.strip()]

    sessions: dict[str, TcpSession] = {}
    for entry in manifest["artifacts"]:
        frames_dir = (
            dataset / entry["tier"] / f"{entry['protocol']}_{entry['transport']}" / "frames"
        )
        request_path = frames_dir / f"{entry['id']}.bin"
        if not request_path.exists():
            continue
        source_frames = [request_path.read_bytes()]
        response_path = frames_dir / f"{entry['id']}.resp.bin"
        if response_path.exists():
            source_frames.append(response_path.read_bytes())
        try:
            whitelist = get_whitelist(entry["protocol"])
            mutated_frames = mutate_frames(source_frames, rule_names, seed, whitelist)
        except KeyError as exc:
            typer.echo(f"变异规则名非法: {exc}", err=True)
            raise typer.Exit(code=1)
        except ValueError as exc:
            typer.echo(f"变异白名单不合法: {exc}", err=True)
            raise typer.Exit(code=1)
        for mutated in mutated_frames:
            frames = list(mutated.frames)
            artifact = Artifact(
                id=f"{entry['id']}~{mutated.rule}",
                protocol=entry["protocol"],
                transport=entry["transport"],
                op=entry["op"],
                variant=entry["variant"],
                tier="mutated",
                payload=frames[0],
                response=frames[1] if len(frames) > 1 else None,
                extra_frames=tuple(frames[2:]),
                metadata=entry.get("meta", {}),
                parent_id=entry["id"],
                mutation={
                    "rule": mutated.rule,
                    "seed": mutated.seed,
                    "offset": mutated.offset,
                    "original_sha256": mutated.original_sha256,
                },
            )
            builder.add(artifact)
            if spec is None:
                continue
            if spec.kind == "tcp":
                key = session_key(artifact)
                session = sessions.get(key)
                if session is None:
                    session = TcpSession(spec)
                    sessions[key] = session
                    if spec.session == "full":
                        builder.begin_session(key, session.handshake())
                packets = [
                    session.data(frame, outgoing=outgoing)
                    for frame, outgoing in zip(frames, frame_roles(artifact))
                ]
            else:
                packets = [
                    encapsulate(frame, spec if outgoing else spec.reversed())
                    for frame, outgoing in zip(frames, frame_roles(artifact))
                ]
            builder.add_linked_packets(artifact.id, packets)

    for key, session in sessions.items():
        if spec is not None and spec.session == "full":
            builder.end_session(key, session.teardown())

    root = builder.write()
    typer.echo(f"已生成变异数据集: {root}")


@app.command("catalog")
def catalog_cmd(
    protocol: str = typer.Option("modbus", "--protocol", help="协议名"),
    count: bool = typer.Option(False, "--count", help="只输出覆盖条目数"),
) -> None:
    """查看操作目录统计。"""
    catalog = _catalog_for(protocol)
    if count:
        typer.echo(str(catalog.coverage_count()))
        return
    typer.echo(
        f"协议 {catalog.protocol}，操作类型 {catalog.count()} 个，"
        f"传输 {'/'.join(catalog.transports)}，覆盖条目 {catalog.coverage_count()} 个"
    )


@app.command("serve")
def serve(
    protocol: str = typer.Option("modbus", "--protocol", help="协议名"),
    transport: str = typer.Option(
        "tcp",
        "--transport",
        help="tcp 或 serial（数据集生成侧另支持 udp/l2，服务端尚未实现）",
    ),
    host: str = typer.Option("127.0.0.1", "--host", help="监听地址"),
    port: int = typer.Option(5020, "--port", help="监听端口"),
    role: str = typer.Option("plc", "--role", help="plc 被动应答 / client 主动请求"),
) -> None:
    """启动 PLC 服务端模拟。

    已实现服务端实现的协议：`modbus`（自研，pymodbus）与 `s7`（snap7 驱动）。
    ⚠️ S7comm 的标准端口是 **102**（特权端口，要 root）；默认的 5020 只是
    一个免特权的落脚点。
    """
    if protocol == "modbus":
        from .server.modbus_server import run_modbus_server

        def show_address(server) -> None:
            # 串口服务端的设备路径是启动后才有的，不打出来用户没法用
            typer.echo(f"服务地址: {server.address}")

        try:
            run_modbus_server(
                transport=transport, host=host, port=port, role=role, on_ready=show_address
            )
        except ValueError as exc:
            raise typer.BadParameter(str(exc)) from exc
        return

    if protocol == "s7":
        from .protocols.s7.server import Snap7UnavailableError, run_s7_server

        def show_s7_address(server) -> None:
            typer.echo(f"服务地址: {server.address}")

        try:
            run_s7_server(
                transport=transport,
                host=host,
                port=port,
                role=role,
                on_ready=show_s7_address,
            )
        except (ValueError, Snap7UnavailableError) as exc:
            raise typer.BadParameter(str(exc)) from exc
        return

    if protocol == "pnio":
        from .protocols.pnio.server import run_pnio_server

        def show_pnio_address(server) -> None:
            typer.echo(f"服务地址: {server.address}")

        try:
            run_pnio_server(
                transport=transport, host=host, port=port, on_ready=show_pnio_address
            )
        except (ValueError, RuntimeError) as exc:
            raise typer.BadParameter(str(exc)) from exc
        return

    # --protocol 此前是「接受但忽略」—— 登记 enip 之后会静默起一个
    # Modbus 服务端，用户以为在跑别的协议。明确报错，不猜。
    raise typer.BadParameter(f"协议 {protocol!r} 暂无服务端实现")


@app.command("web")
def web(
    host: str = typer.Option("127.0.0.1", "--host", help="监听地址（0.0.0.0 = IPv4 + IPv6 全地址）"),
    port: int = typer.Option(8080, "--port", help="监听端口"),
    output: Path = typer.Option(None, "--output", help="账本与生成目录的存放位置"),
) -> None:
    """启动 Web 交互界面。"""
    import uvicorn

    from .web.app import create_app, default_root
    from .web.binding import build_listeners

    root = output if output is not None else default_root()
    listeners = build_listeners(host, port)
    typer.echo(f"Web 界面: http://{host}:{port}（数据目录 {root}）")
    config = uvicorn.Config(create_app(root), host=host, port=port)
    server = uvicorn.Server(config)
    try:
        server.run(sockets=listeners)
    finally:
        for listener in listeners:
            listener.close()
