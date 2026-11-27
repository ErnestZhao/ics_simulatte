"""各协议的 live 闭环：真通信产出的数据集，断言一律下到语义层。

这里每一条用例都要真建 netns、真起对端、真抓包，因此整模块带 ``live``
标记：没有权限或没有 iproute2 的环境里整组 skip，并把缺什么写在理由里
（对应计划第九节「live 侧新增用例在有权限环境全绿、无权限环境 skip 并明确
报告」）。既有的 ``test_<proto>_end_to_end.py`` 是**零 skip** 的构造基线，
两边 skip 条件互斥，按仓里既有约定分文件放，不折进那些模块的 ``pytestmark``。

数据集按场景建一次，供该场景的全部用例复用 —— 一次完整 live 跑是秒级到
几十秒级（15 份演示场景合计约 5 分钟），逐条重跑既慢又会让断言之间看到
不同的字节。

跑法：``sudo python3 -m pytest -q -m live``（CI 只挑 ``-k modbus`` 冒烟）。
必须用装了 ``icsgen[live]`` 那个 extra 的解释器：缺外部协议栈时只有那一个
协议的 live 端点会报错，其余照常跑。
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from scapy.all import Ether, IP, TCP, UDP, rdpcap

from icsgen.emit.dataset import (
    PROVENANCE_APP_TAP,
    PROVENANCE_LIVE,
    PROVENANCE_SYNTHETIC,
    ROLE_ACK,
    ROLE_OTHER,
    ROLE_REQUEST,
    ROLE_RESPONSE,
)
from icsgen.generator import MODE_LIVE, build_dataset
from icsgen.live.topology import CAPTURE_BACKENDS, unavailable_reason
from icsgen.protocols import registry
from icsgen.spec.loader import load_scenario
from icsgen.transport.session import CLIENT_ISN, SERVER_ISN

ROOT = Path(__file__).resolve().parents[1]

#: 本机跑不了 live 的缘故；None 表示真能跑
_LIVE_BLOCKED = unavailable_reason()
#: 交叉校验用的 tshark；没有它时只有那两条语义用例 skip，其余照跑
_TSHARK = shutil.which("tshark")

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(_LIVE_BLOCKED is not None, reason=f"本机跑不了 live 生成：{_LIVE_BLOCKED}"),
]

#: 算「真通信产物」的 provenance：串口 pty 那一路抓不到线路字节，记的是
#: live-app-tap（见计划第六节），它与 live 一样受逐包角色口径约束
LIVE_PROVENANCES = (PROVENANCE_LIVE, PROVENANCE_APP_TAP)
#: manifest 里允许出现的包角色
PACKET_ROLES = (ROLE_REQUEST, ROLE_RESPONSE, ROLE_ACK, ROLE_OTHER)

#: 场景 → (协议, 传输, tshark 该认出的 dissector 名)
#:
#: dissector 名是本机 tshark 4.4 实测 ``-z io,phs`` 的结果，不是猜的：
#: Modbus TCP 走 ``mbtcp``、Omron FINS 走 ``omron``、DNP3 走 ``dnp3``、
#: HART-IP 走 ``hart_ip``、IEC C37.118 走 ``synphasor``、IEC 60870-5-104 走
#: ``iec60870_104``、EtherCAT 二层走
#: ``ecat``、PROFINET 实时帧走 ``pn_rt`` / ``pn_dcp``、RPC 那一路走
#: ``pn_io_device``。
#:
#: ``c37118_udp_demo`` 不在表里：UDP 4713 只有发布方向，协议在那一侧没有
#: 「客户端先发」的报文，抓包窗口切不出归属，端点因此只声明 tcp —— 理由写在
#: :mod:`icsgen.live.endpoints.c37118`，「报错而不是降级」的用例在
#: ``tests/test_c37118.py`` 里离线跑。
SCENARIOS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "modbus_demo": ("modbus", "tcp", ("mbtcp",)),
    "s7_demo": ("s7", "tcp", ("s7comm",)),
    "opcua_tcp_demo": ("opcua", "tcp", ("opcua",)),
    "bacnet_demo": ("bacnet", "udp", ("bacapp", "bvlc")),
    "enip_demo": ("enip", "tcp", ("enip",)),
    "pnio_udp_demo": ("pnio", "udp", ("pn_io_device",)),
    "pnio_l2_demo": ("pnio", "l2", ("pn_rt", "pn_dcp")),
    "dnp3_demo": ("dnp3", "tcp", ("dnp3",)),
    "fins_tcp_demo": ("fins", "tcp", ("omron",)),
    "fins_udp_demo": ("fins", "udp", ("omron",)),
    "hartip_tcp_demo": ("hartip", "tcp", ("hart_ip",)),
    "hartip_udp_demo": ("hartip", "udp", ("hart_ip",)),
    # IEC 104 的 ASDU 是子层：`iec60870_104` 只到 APCI，过程层字段全在
    # `iec60870_asdu` 里（实测 `-z io,phs` 的层次）
    "iec104_tcp_demo": ("iec104", "tcp", ("iec60870_104", "iec60870_asdu")),
    "c37118_tcp_demo": ("c37118", "tcp", ("synphasor",)),
    "ethercat_l2_demo": ("ethercat", "l2", ("ecat", "ecatf")),
}


def _raw(packet: Any) -> bytes:
    """帧的原始字节。

    优先 ``original``：scapy 解 EtherCAT 这类它认不全的载荷时会丢尾巴
    （实测报 ``unknown or invalid DLPDU type``），重编码出来的
    ``bytes(packet)`` 就比线上少几个字节 —— 而这里要比的正是线上那份。
    """
    original = getattr(packet, "original", None)
    return bytes(original) if original else bytes(packet)


@dataclass
class LiveDataset:
    """一份 live 跑出来的数据集：manifest + 按需读进来的 pcap。

    pcap 与 tshark 输出都在实例里缓存：同一个场景的八九条用例读的是同一批
    文件，反复解析既慢又没必要。
    """

    scenario: str
    protocol: str
    kind: str
    dissectors: tuple[str, ...]
    root: Path
    manifest: dict[str, Any]
    _pcaps: dict[str, list[Any]] = field(default_factory=dict, repr=False)
    _taps: dict[str, str] = field(default_factory=dict, repr=False)

    @property
    def transport(self) -> dict[str, Any]:
        """本次运行的传输层事实（含声明值与 ``actual``）。"""
        return self.manifest["transport"]

    @property
    def artifacts(self) -> list[dict[str, Any]]:
        return self.manifest["artifacts"]

    def captured(self) -> list[dict[str, Any]]:
        """真通信产出的那几条 —— 逐包口径只该落在它们身上。"""
        return [a for a in self.artifacts if a["provenance"] in LIVE_PROVENANCES]

    def pcaps(self, tier: str | None = None) -> list[Path]:
        """数据集里的会话 pcap；给了 tier 就只要那一层的。"""
        found = sorted(self.root.rglob("session.pcap"))
        if tier is None:
            return found
        return [p for p in found if p.relative_to(self.root).parts[0] == tier]

    def packets(self, pcap: Path) -> list[Any]:
        cached = self._pcaps.get(str(pcap))
        if cached is None:
            cached = self._pcaps[str(pcap)] = list(rdpcap(str(pcap)))
        return cached

    def frame(self, entry: dict[str, Any], key: str = "pcap_index") -> bytes:
        """产物登记的某个包在 pcap 里的那份原始字节。"""
        packets = self.packets(self.pcap(entry))
        index = int(entry[key])
        assert 0 <= index < len(packets), f"{entry['id']} 的 {key}={index} 越出 {len(packets)} 帧"
        return _raw(packets[index])

    def pcap(self, entry: dict[str, Any]) -> Path:
        return self.root / entry["pcap_file"]

    def frame_dir(self, entry: dict[str, Any]) -> Path:
        """该产物应用字节的落盘目录（``<会话>/frames``）。"""
        return self.pcap(entry).parent / "frames"

    def recorded(self, entry: dict[str, Any], suffix: str = "") -> bytes:
        """产物自己那份应用字节（``suffix`` 传 ``".resp"`` 取应答）。"""
        path = self.frame_dir(entry) / f"{entry['id']}{suffix}.bin"
        assert path.exists(), f"缺少帧文件 {path}"
        return path.read_bytes()

    def tap(self, argv: list[str], pcap: Path) -> str:
        """跑一条 tshark 并缓存输出（同一个 pcap 会被好几条用例问）。"""
        key = f"{pcap}|{' '.join(argv)}"
        out = self._taps.get(key)
        if out is None:
            done = subprocess.run(  # noqa: S603
                [*argv, "-r", str(pcap)], capture_output=True, text=True, check=False
            )
            assert done.returncode == 0, f"{argv[0]} 读不了 {pcap}：{done.stderr.strip()}"
            out = self._taps[key] = done.stdout
        return out


def _build(scenario: str, root: Path) -> LiveDataset:
    """真跑一次 live 生成，把 manifest 读回来。"""
    protocol, kind, dissectors = SCENARIOS[scenario]
    loaded = load_scenario(ROOT / "scenarios" / f"{scenario}.yaml", registry.get_catalog(protocol))
    dataset = build_dataset(
        loaded, registry.get_adapter(protocol), root, name=scenario, mode=MODE_LIVE
    )
    manifest = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
    return LiveDataset(
        scenario=scenario,
        protocol=protocol,
        kind=kind,
        dissectors=dissectors,
        root=dataset,
        manifest=manifest,
    )


@pytest.fixture(scope="session")
def live_dataset(request, tmp_path_factory) -> LiveDataset:
    """按场景缓存的 live 数据集。"""
    scenario = request.param
    return _build(scenario, tmp_path_factory.mktemp(f"live-{scenario}"))


def every_scenario(fn):
    """把一条用例按全部 live 可跑的演示场景展开。"""
    return pytest.mark.parametrize("live_dataset", sorted(SCENARIOS), indirect=True)(fn)


def _phs_names(output: str) -> set[str]:
    """从 ``-z io,phs`` 的表里取出出现过的协议名。"""
    names: set[str] = set()
    for line in output.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1].startswith("frames:"):
            names.add(parts[0])
    return names


# ==================== provenance 与来源一致 ====================


@every_scenario
def test_provenance_says_where_the_bytes_came_from(live_dataset):
    """只有构造出来的畸形帧记 synthetic，其余一律 live。

    这是计划第九节那条验收标准的直接形态：``provenance == "synthetic"``
    只出现在 malformed / mutated 上。
    """
    dataset = live_dataset
    assert dataset.transport["mode"] == MODE_LIVE
    assert dataset.artifacts, "manifest 里一条产物都没有"
    assert any(a["provenance"] == PROVENANCE_LIVE for a in dataset.artifacts)
    for entry in dataset.artifacts:
        provenance = entry["provenance"]
        if provenance == PROVENANCE_SYNTHETIC:
            assert entry["variant"] == "malformed", (
                f"{entry['id']} 记 synthetic 却不是畸形操作（variant={entry['variant']}）："
                "真实通信的产物必须记 live"
            )
            assert not entry["meta"].get("live_capture")
            continue
        assert provenance in LIVE_PROVENANCES, f"{entry['id']} 的 provenance {provenance!r} 不认识"
        assert entry["meta"].get("live_capture") is True, (
            f"{entry['id']} 记 {provenance} 却没有 live_capture 标记"
        )
    assert set(dataset.manifest["provenance"]) == {a["provenance"] for a in dataset.artifacts}


@every_scenario
def test_counts_cover_every_operation(live_dataset):
    """产物条数等于场景里的操作条数，分层计数与逐条记录对得上。"""
    dataset = live_dataset
    counts = dataset.manifest["counts"]
    assert sum(counts.values()) == len(dataset.artifacts)
    tiers: dict[str, int] = {}
    for entry in dataset.artifacts:
        tiers[entry["tier"]] = tiers.get(entry["tier"], 0) + 1
    assert tiers == counts, f"counts {counts} 与逐条 tier {tiers} 不一致"
    loaded = load_scenario(
        ROOT / "scenarios" / f"{dataset.scenario}.yaml", registry.get_catalog(dataset.protocol)
    )
    assert len(dataset.artifacts) == len(loaded.operations), (
        f"产出 {len(dataset.artifacts)} 条，场景写了 {len(loaded.operations)} 条操作"
    )


# ==================== 逐包口径来自真窗口 ====================


@every_scenario
def test_the_capture_block_describes_its_own_window(live_dataset):
    """每条 live 产物的 capture 块说的都是它自己那个抓包窗口。

    包数、角色序列、pcap 里的帧数三者必须同口径；时间戳要是真实 epoch，
    不是构造流水线里从 0 排起的序号。
    """
    dataset = live_dataset
    captured = dataset.captured()
    assert captured, "一份 live 数据集里没有任何真通信产物"
    for entry in captured:
        capture = entry.get("capture") or {}
        ident = f"{entry['id']} 的 capture 块"
        assert capture, f"{ident} 整个缺失"
        assert capture["backend"] in CAPTURE_BACKENDS, f"{ident} 后端 {capture['backend']!r} 不认识"
        assert capture["netns"].startswith("icsgen-"), f"{ident} 命名空间 {capture['netns']!r}"
        assert capture["iface"] and capture["filter"], f"{ident} 缺接口或过滤器：{capture}"
        assert isinstance(capture["link_type"], int), f"{ident} link_type={capture['link_type']!r}"
        assert capture.get("server"), f"{ident} 没记下对端是什么：{capture}"
        roles = capture["roles"]
        assert roles, f"{ident} 一个包都没有"
        assert set(roles) <= set(PACKET_ROLES), f"{ident} 出现了没定义的角色 {set(roles)}"
        assert ROLE_REQUEST in roles, f"{ident} 的窗口里没有客户端请求：{roles}"
        assert entry["packet_roles"] == roles, f"{ident} 的 packet_roles 与 capture.roles 不一致"
        assert capture["packet_count"] == len(roles) == entry["pcap_frame_count"], (
            f"{ident} 包数口径不齐：packet_count={capture['packet_count']} "
            f"roles={len(roles)} pcap_frame_count={entry['pcap_frame_count']}"
        )
        assert capture["first_ts"] <= capture["last_ts"], f"{ident} 时间戳倒挂"
        assert capture["first_ts"] > 1_000_000_000, (
            f"{ident} 的 first_ts={capture['first_ts']} 不像抓包时刻的 epoch 秒"
        )


@every_scenario
def test_the_recorded_bytes_are_the_bytes_on_the_wire(live_dataset):
    """``frames/<id>.bin`` 里的应用字节，就是 pcap 那一帧里带着的字节。

    产物定位靠 ``pcap_index`` / ``pcap_resp_index``（0 基），比的是整帧原始
    字节里的连续一段 —— 真协议栈把两个 PDU 合进同一个 TCP 段时，段里除了
    这份 PDU 还有别的字节，所以判「包含」而不是判「相等」。
    """
    dataset = live_dataset
    for entry in dataset.captured():
        assert "pcap_index" in entry, f"{entry['id']} 没有包位置信息"
        body = dataset.recorded(entry)
        assert body, f"{entry['id']} 记录的请求字节是空的"
        frame = dataset.frame(entry)
        assert body in frame, (
            f"{entry['id']} 的请求字节不在第 {entry['pcap_index']} 帧里："
            f"记录 {body.hex()} / 帧 {frame.hex()}"
        )
        if entry.get("pcap_resp_index") is None:
            continue
        response = dataset.recorded(entry, ".resp")
        assert response in dataset.frame(entry, "pcap_resp_index"), (
            f"{entry['id']} 的应答字节不在第 {entry['pcap_resp_index']} 帧里："
            f"记录 {response.hex()}"
        )


@every_scenario
def test_the_directions_are_the_declared_ones(live_dataset):
    """包里的主 MAC / IP 就是场景声明的那一对，方向按角色归位。

    这一条是 live 相对构造流水线的核心增量：地址不是写出来的，是真通信
    用出来的。二层场景（没有 IP）只比 MAC 与以太类型。
    """
    dataset = live_dataset
    transport = dataset.transport
    declared = (transport["mac_src"], transport["mac_dst"])
    for entry in dataset.captured():
        frame = dataset.frame(entry)
        request = Ether(frame)
        ident = f"{entry['id']} 的请求帧"
        assert (request.src, request.dst) == declared, (
            f"{ident} 的 MAC 是 {request.src}->{request.dst}，场景声明的是 {declared[0]}->{declared[1]}"
        )
        response_index = entry.get("pcap_resp_index")
        if dataset.kind in ("tcp", "udp"):
            ip = request[IP]
            assert (ip.src, ip.dst) == (transport["src_ip"], transport["dst_ip"]), (
                f"{ident} 的 IP 方向是 {ip.src}->{ip.dst}，"
                f"场景声明 {transport['src_ip']}->{transport['dst_ip']}"
            )
        elif dataset.kind == "l2":
            assert request.type == int(transport["ether_type"]), (
                f"{ident} 的以太类型是 0x{request.type:04x}，场景声明 0x{transport['ether_type']:04x}"
            )
        if response_index is None:
            continue
        back = Ether(dataset.frame(entry, "pcap_resp_index"))
        assert (back.src, back.dst) == (declared[1], declared[0]), (
            f"{entry['id']} 的应答帧方向是 {back.src}->{back.dst}，应当反过来"
        )
        if dataset.kind in ("tcp", "udp"):
            reply = back[IP]
            assert (reply.src, reply.dst) == (transport["dst_ip"], transport["src_ip"]), (
                f"{entry['id']} 的应答帧 IP 方向是 {reply.src}->{reply.dst}，应当反过来"
            )


@every_scenario
def test_actual_conversations_stay_inside_the_declared_endpoints(live_dataset):
    """``transport.actual`` 记的是线上真用过的会话，一条都不许越出声明。

    两侧都要出现过（只有去程说明没抓到回程），TCP / UDP 还要能看到场景声明
    的服务端口落在去程的目的端或回程的源端上。
    """
    dataset = live_dataset
    transport = dataset.transport
    actual = transport.get("actual") or []
    assert actual, "manifest 里没有 actual 会话记录"
    assert {e["dir"] for e in actual} == {"out", "in"}, f"actual 的方向集合 {actual}"
    if dataset.kind in ("tcp", "udp"):
        declared = {transport["src_ip"], transport["dst_ip"]}
        for record in actual:
            assert record["layer"] == dataset.kind, f"actual 里混进 {record}"
            assert {record["src_ip"], record["dst_ip"]} <= declared, f"越出场景地址：{record}"
            assert {record["mac_src"], record["mac_dst"]} <= {
                transport["mac_src"],
                transport["mac_dst"],
            }, f"越出场景 MAC：{record}"
        outbound = {e.get("dport") for e in actual if e["dir"] == "out"}
        inbound = {e.get("sport") for e in actual if e["dir"] == "in"}
        assert transport["dport"] in outbound | inbound, (
            f"场景声明的服务端口 {transport['dport']} 没出现在实际会话里：{sorted(outbound | inbound)}"
        )
    else:
        for record in actual:
            assert record["ethertype"] == f"0x{int(transport['ether_type']):04x}", (
                f"actual 的以太类型 {record['ethertype']} 与场景声明不符"
            )
            assert {record["mac_src"], record["mac_dst"]} <= {
                transport["mac_src"],
                transport["mac_dst"],
            }, f"越出场景 MAC：{record}"


# ==================== 真握手与真时间戳 ====================


@every_scenario
def test_the_pcap_carries_real_wall_clock(live_dataset):
    """每个会话 pcap 的时间戳单调不减，且真出现过间隔。

    构造流水线是从 0 开始按序赋的假时间；这里既要看到 epoch 秒，也要看到
    同一会话里至少两个不同时刻 —— 全同一戳说明窗口是从一个瞬间里抠出来的。
    """
    dataset = live_dataset
    live_files = {dataset.pcap(e) for e in dataset.captured()}
    assert live_files, "没有 live 产物可比对时间戳"
    for pcap in sorted(live_files):
        stamps = [float(p.time) for p in dataset.packets(pcap)]
        assert all(s > 1_000_000_000 for s in stamps), f"{pcap.name} 里有不是 epoch 秒的时间戳"
        assert stamps == sorted(stamps), f"{pcap.name} 的时间戳不是单调不减"
        assert len(set(stamps)) > 1, f"{pcap.name} 里所有包共用一个时间戳：{stamps}"


@pytest.mark.skipif(_TSHARK is None, reason="本机没有 tshark")
@every_scenario
def test_tcp_sessions_really_handshook(live_dataset):
    """TCP 场景的每一段会话都真握过手、真收过尾，ISN 不是构造用的定值。"""
    dataset = live_dataset
    if dataset.kind != "tcp":
        pytest.skip(f"{dataset.scenario} 跑在 {dataset.kind} 上，没有 TCP 握手可看")
    for pcap in dataset.pcaps():
        packets = dataset.packets(pcap)
        flags = [p[TCP].flags for p in packets if TCP in p]
        assert flags, f"{pcap.name} 里没有 TCP 包"
        opened = [f for f in flags if "S" in f and "A" not in f]
        acked = [f for f in flags if "S" in f and "A" in f]
        closed = [f for f in flags if "F" in f or "R" in f]
        assert opened and acked, (
            f"{pcap.name} 的握手不完整：SYN={len(opened)} SYN-ACK={len(acked)}"
        )
        assert closed, f"{pcap.name} 里没有 FIN / RST，连接没收尾"
        # 构造流水线给客户端 / 服务端写死的初始终号；真协议栈的 ISN 是随机的
        isns = {int(p[TCP].seq) for p in packets if TCP in p and "S" in p[TCP].flags}
        assert not isns & {CLIENT_ISN, SERVER_ISN}, (
            f"{pcap.name} 的 ISN 撞上了构造流水线的定值 {isns}"
        )


# ==================== tshark 看得懂这些字节 ====================


@pytest.mark.skipif(_TSHARK is None, reason="本机没有 tshark")
@every_scenario
def test_tshark_dissects_the_protocol(live_dataset):
    """tshark 认得这份 pcap：协议层次里出现该协议的 dissector。

    外部栈编出来的字节与本仓 codec 的期望有偏差时（事务号、保留字段），
    以真字节为准；真字节要是 tshark 解不出来，live 生成的保真价值就没了。
    """
    dataset = live_dataset
    seen: set[str] = set()
    for pcap in dataset.pcaps():
        seen |= _phs_names(dataset.tap([_TSHARK, "-q", "-z", "io,phs"], pcap))
    hit = seen & set(dataset.dissectors)
    assert hit, (
        f"{dataset.scenario} 的 pcap 里 tshark 没解出 {'/'.join(dataset.dissectors)}；"
        f"实际协议层次：{sorted(seen)}"
    )


@pytest.mark.skipif(_TSHARK is None, reason="本机没有 tshark")
@every_scenario
def test_tshark_calls_the_requests_well_formed(live_dataset):
    """真协议栈发出的请求帧，tshark 不判畸形。

    应答方向不在这条断言里：本仓 catalog 的期望与外部栈的行为不完全一致
    （s7 的 read_szl 应答尾巴上就多带了三个字节，实测 tshark 报
    ``Malformed Packet``），那类偏差按计划的第十节登记在案，不改外部栈。
    """
    dataset = live_dataset
    for pcap in dataset.pcaps():
        malformed = {
            int(line)
            for line in dataset.tap(
                [_TSHARK, "-Y", "_ws.malformed", "-T", "fields", "-e", "frame.number"], pcap
            ).split()
        }
        for entry in dataset.captured():
            if dataset.pcap(entry) != pcap:
                continue
            # pcap_index 是 0 基，frame.number 是 1 基
            assert int(entry["pcap_index"]) + 1 not in malformed, (
                f"{entry['id']} 的请求帧（第 {int(entry['pcap_index']) + 1} 帧）被 tshark 判畸形"
            )
