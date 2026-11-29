"""live 拓扑（netns + veth）：命名规则、探测、建销、异常回滚与地址占位。

不带 ``live`` 标记的用例**不碰真命令**：它们把 ``ip`` 的调用换成记录器，考的是
「失败时收没收回滚」「报错有没有把下一步说清」「根命名空间里的全局地址有没
被看住」。真建一份 netns 的用例带 ``live`` 标记，无权限环境里整组 skip。
"""

from __future__ import annotations

import subprocess
import threading
import time
import types

import pytest

from icsgen.live import topology as live_topology
from icsgen.live.errors import LiveUnavailableError, TopologyError
from icsgen.live.topology import (
    BACKEND_SNIFFER,
    BACKEND_TCPDUMP,
    IFACE_MAXLEN,
    LiveTopology,
    Topology,
    claimed_addresses,
    make_tag,
    require_topology_support,
    tcpdump_available,
    unavailable_reason,
)
from icsgen.transport.spec import TransportSpec

#: 本机建不了 live 拓扑的缘故；None 表示真能建
_LIVE_BLOCKED = unavailable_reason()
_LIVE_READY = _LIVE_BLOCKED is None

#: 命名空间查询命令（真拓扑用例里核对资源在不在）
_NETNS_LIST = ["ip", "netns", "list"]


def _clear_claims() -> None:
    with live_topology._ADDRESS_GATE:
        live_topology._ADDRESS_HOLDERS.clear()
        live_topology._ADDRESS_GATE.notify_all()


@pytest.fixture(autouse=True)
def _address_claims_do_not_leak():
    """地址占位表是模块级状态，用例之间必须互不残留。

    有几个用例只考「建链命令序列」，``open()`` 之后并不 ``close()``；不清就
    会把同一份场景地址一直占着，下一个用例得干等 ``ADDRESS_WAIT_SECONDS``。
    """
    _clear_claims()
    yield
    _clear_claims()


def _topology(kind="tcp", **overrides) -> Topology:
    fields = {
        "netns": "icsgen-abc",
        "host_iface": "ihabc",
        "device_iface": "idabc",
        "src_ip": "192.168.1.10",
        "dst_ip": "192.168.1.20",
        "mac_src": "02:00:00:00:00:01",
        "mac_dst": "02:00:00:00:00:02",
        "kind": kind,
    }
    fields.update(overrides)
    return Topology(**fields)


def _recording(monkeypatch, fail_at=None):
    """把 ``_ip`` / ``_run`` 换成记录器，返回 (命令列表, 清理命令列表)。

    ``fail_at`` 匹配到某条命令时抛 :class:`TopologyError`，用来演「建到一半
    失败」—— 这时 :meth:`LiveTopology.open` 必须已经把建好的部分收回去了。
    """
    commands: list[list[str]] = []
    cleaned: list[list[str]] = []

    def run(argv):
        joined = " ".join(argv)
        commands.append(list(argv))
        if fail_at and fail_at in joined:
            raise TopologyError(f"模拟失败：{joined}")
        return ""

    def quiet(argv):
        cleaned.append(list(argv))

    monkeypatch.setattr(live_topology, "_ip", lambda args: run(["ip", *args]))
    monkeypatch.setattr(live_topology, "_run", run)
    monkeypatch.setattr(live_topology, "_quiet", quiet)
    return commands, cleaned


# ================= 资源命名 =================


def test_tag_from_a_hint_is_readable_and_bounded():
    """给了 hint 就压成小写字母数字，最长 10 字符。"""
    assert make_tag("gen_abc123") == "genabc123"
    assert len(make_tag("a" * 40)) == 10


def test_tag_without_a_hint_is_random():
    first, second = make_tag(), make_tag()
    assert first != second
    assert len(first) == 10
    # 撞名的拓扑会互相抢 netns，随机段必须全落在 [a-z0-9] 里
    assert make_tag().isalnum()


def test_hint_of_only_illegal_chars_falls_back_to_random():
    tag = make_tag("!!!")
    assert tag != "!!!" and len(tag) == 10


def test_resource_names_are_derived_from_the_tag(monkeypatch):
    """netns 与两端接口名全由 tag 拼出，并发生成靠它隔离。"""
    _recording(monkeypatch)
    topo = LiveTopology(TransportSpec(kind="tcp"), tag="gen7f3a").open().require()
    assert topo.netns == "icsgen-gen7f3a"
    assert topo.host_iface == "ihgen7f3a"
    assert topo.device_iface == "idgen7f3a"
    assert topo.tag == "gen7f3a"


# ================= 拓扑查询 =================


def test_in_namespace_wraps_the_argv():
    assert _topology().in_namespace(["python", "-c", "pass"]) == [
        "ip",
        "netns",
        "exec",
        "icsgen-abc",
        "python",
        "-c",
        "pass",
    ]


def test_device_and_client_addresses_come_from_the_scenario():
    topo = _topology()
    assert topo.device_ip == "192.168.1.20"
    assert topo.client_ip == "192.168.1.10"


def test_capture_iface_follows_the_backend():
    """tcpdump 在命名空间里那侧抓，scapy 在宿主这侧抓。"""
    topo = _topology()
    assert topo.capture_iface(BACKEND_TCPDUMP) == topo.device_iface
    assert topo.capture_iface(BACKEND_SNIFFER) == topo.host_iface
    with pytest.raises(ValueError, match="未知的抓包后端"):
        topo.capture_iface("wireshark")


def test_capture_prefix_only_tcpdump_needs_the_namespace():
    topo = _topology()
    assert topo.capture_prefix(BACKEND_TCPDUMP) == ["ip", "netns", "exec", "icsgen-abc"]
    assert topo.capture_prefix(BACKEND_SNIFFER) == []
    with pytest.raises(ValueError, match="未知的抓包后端"):
        topo.capture_prefix("wireshark")


def test_topology_records_the_declared_link_parameters():
    topo = _topology(vlan_id=7)
    assert topo.to_dict()["vlan_id"] == 7
    # tag 只是资源名线索，不进 manifest：manifest 记的是能核对的链路事实
    assert "tag" not in topo.to_dict()


# ================= 前置探测 =================


def test_probe_says_what_is_missing(monkeypatch):
    monkeypatch.setattr(live_topology, "shutil", types.SimpleNamespace(which=lambda _n: None))
    assert "iproute2" in unavailable_reason()


def test_probe_says_privilege_is_missing(monkeypatch):
    monkeypatch.setattr(
        live_topology, "os", types.SimpleNamespace(geteuid=lambda: 1000, path=None)
    )
    monkeypatch.setattr(live_topology, "shutil", types.SimpleNamespace(which=lambda _n: "/usr/sbin/ip"))
    assert "sudo" in unavailable_reason() or "root" in unavailable_reason()


def test_probe_says_af_packet_is_missing(monkeypatch):
    monkeypatch.setattr(live_topology, "socket", types.SimpleNamespace())
    assert "AF_PACKET" in unavailable_reason()


def test_require_support_raises_instead_of_degrading(monkeypatch):
    """前置不满足要抛错并指名构造模式 —— 绝不能静默退回 synthetic。"""
    monkeypatch.setattr(live_topology, "shutil", types.SimpleNamespace(which=lambda _n: None))
    with pytest.raises(LiveUnavailableError) as info:
        require_topology_support()
    assert "--mode synthetic" in str(info.value)


def test_topology_construction_checks_support(monkeypatch):
    """``LiveTopology(...)`` 构造即检查，不留「建了一半才发现没权限」的坑。"""
    monkeypatch.setattr(live_topology, "shutil", types.SimpleNamespace(which=lambda _n: None))
    with pytest.raises(LiveUnavailableError):
        LiveTopology(TransportSpec(kind="tcp"))


def test_tcpdump_probe_follows_the_binary(monkeypatch):
    monkeypatch.setattr(live_topology, "shutil", types.SimpleNamespace(which=lambda n: "/usr/bin/" + n))
    assert tcpdump_available() is True
    monkeypatch.setattr(live_topology, "shutil", types.SimpleNamespace(which=lambda _n: None))
    assert tcpdump_available() is False


# ================= 建与拆（命令被替换成记录器）=================


def test_open_builds_the_expected_sequence(monkeypatch):
    commands, _cleaned = _recording(monkeypatch)
    topo = LiveTopology(TransportSpec(kind="tcp", vlan_id=None), tag="abc").open().require()
    joined = [" ".join(argv) for argv in commands]
    # 1) 建 netns 2) 建 veth 并把设备端移进去（MAC 在建链路时定下）
    assert joined[0] == "ip netns add icsgen-abc"
    assert "link add ihabc address 02:00:00:00:00:01 type veth peer name idabc" in joined[1]
    assert joined[1].endswith("netns icsgen-abc")
    # 3) 两端 up + ns 里的 lo up（协议栈起来先探 lo）
    assert "ip link set ihabc up" in joined
    assert "ip -n icsgen-abc link set idabc up" in joined
    assert "ip -n icsgen-abc link set lo up" in joined
    # 4) /32 地址 + on-link 路由，不要求场景地址同网段
    assert "ip addr add 192.168.1.10/32 dev ihabc" in joined
    assert "ip route add 192.168.1.20/32 dev ihabc scope link" in joined
    assert "ip -n icsgen-abc addr add 192.168.1.20/32 dev idabc" in joined
    assert "ip -n icsgen-abc route add 192.168.1.10/32 dev idabc scope link" in joined
    # 5) 宿主侧混杂模式，旁站帧与 ARP 重播才收得到
    assert "ip link set ihabc promisc on" in joined
    assert topo.netns == "icsgen-abc"


def test_layer_two_topology_gets_no_ip_address(monkeypatch):
    """二层会话不过 IP 层，配了地址反而会引走内核的转发判断。"""
    commands, _cleaned = _recording(monkeypatch)
    LiveTopology(TransportSpec(kind="l2", ether_type=0x8892), tag="abc").open()
    joined = [" ".join(argv) for argv in commands]
    assert not [argv for argv in joined if " addr add" in argv]
    assert not [argv for argv in joined if " route add" in argv]


def test_serial_transport_is_refused_before_any_link_is_built(monkeypatch):
    """pty 不是网络设备，抓不到包 —— 报错要指名 live-app-tap 那条出路。"""
    commands, cleaned = _recording(monkeypatch)
    with pytest.raises(TopologyError, match="串口传输没有网络链路可抓包"):
        LiveTopology(TransportSpec(kind="serial"), tag="abc").open()
    # 拒绝得趁早：一个内核资源都不动，也就没有什么要回滚
    assert commands == [] and cleaned == []


def test_vlan_on_an_ip_transport_is_refused(monkeypatch):
    """IP 传输上不建 802.1Q 子接口：与其交出没标签的数据集，不如报错。"""
    commands, _cleaned = _recording(monkeypatch)
    with pytest.raises(TopologyError, match="VLAN 子接口"):
        LiveTopology(TransportSpec(kind="tcp", vlan_id=7), tag="abc").open()
    assert commands == []


def test_vlan_on_layer_two_is_allowed(monkeypatch):
    """二层的标签由 AF_PACKET 路径自己打，拓扑不需要为此建子接口。"""
    _commands, _cleaned = _recording(monkeypatch)
    topo = LiveTopology(TransportSpec(kind="l2", vlan_id=7), tag="abc").open().require()
    assert topo.vlan_id == 7


def test_iface_names_over_the_kernel_limit_are_refused():
    """接口名超 IFNAMSIZ 在内核里报的错看不出是长度问题，这里提前拦。

    tag 已被 :func:`make_tag` 压到 10 字符，走正常路径凑不出超长名，
    因此直接考这道守卫本身。
    """
    too_long = "i" * (IFACE_MAXLEN + 1)
    with pytest.raises(TopologyError, match="超过 Linux 上限"):
        live_topology._check_iface_names(_topology(host_iface=too_long))
    with pytest.raises(TopologyError, match="超过 Linux 上限"):
        live_topology._check_iface_names(_topology(device_iface=too_long))
    # 刚好卡在上限内则放过
    live_topology._check_iface_names(_topology(host_iface="i" * IFACE_MAXLEN))


def test_open_twice_is_refused(monkeypatch):
    _recording(monkeypatch)
    holder = LiveTopology(TransportSpec(kind="tcp"), tag="abc").open()
    with pytest.raises(TopologyError, match="拓扑已经建好"):
        holder.open()


def test_require_before_open_says_so(monkeypatch):
    monkeypatch.setattr(live_topology, "require_topology_support", lambda: None)
    holder = LiveTopology(TransportSpec(kind="tcp"), tag="abc")
    assert holder.ready is False
    with pytest.raises(TopologyError, match="拓扑还没建"):
        holder.require()


def test_failure_halfway_rolls_back_what_was_built(monkeypatch):
    """建到配地址失败：已建的 netns 与宿主端 veth 必须收干净。"""
    _commands, cleaned = _recording(monkeypatch, fail_at="addr add")
    with pytest.raises(TopologyError, match="模拟失败"):
        LiveTopology(TransportSpec(kind="tcp"), tag="abc").open()
    assert ["ip", "netns", "del", "icsgen-abc"] in cleaned
    assert ["ip", "link", "del", "ihabc"] in cleaned
    # 失败后仍然可拆：残留的 netns 会把后续生成的资源名全占住
    assert cleaned.count(["ip", "netns", "del", "icsgen-abc"]) == 1


def test_close_is_idempotent(monkeypatch):
    _commands, cleaned = _recording(monkeypatch)
    holder = LiveTopology(TransportSpec(kind="tcp"), tag="abc").open()
    holder.close()
    holder.close()
    # 再拆一次不能报错，也不能重复发删除命令（否则会在别人的同名资源上动手）
    assert cleaned.count(["ip", "netns", "del", "icsgen-abc"]) == 1
    assert cleaned.count(["ip", "link", "del", "ihabc"]) == 1


def test_context_manager_closes_even_when_the_body_raises(monkeypatch):
    _commands, cleaned = _recording(monkeypatch)
    with pytest.raises(RuntimeError, match="业务失败"):
        with LiveTopology(TransportSpec(kind="tcp"), tag="abc"):
            raise RuntimeError("业务失败")
    assert ["ip", "netns", "del", "icsgen-abc"] in cleaned
    assert ["ip", "link", "del", "ihabc"] in cleaned


def test_command_failures_carry_iproute2_words():
    """``ip`` 的原话要进报错，否则只剩「命令失败」无从下手。"""
    with pytest.raises(TopologyError) as info:
        live_topology._run(["ip", "netns", "exec", "icsgen-不存在的命名空间", "true"])
    assert "失败" in str(info.value)


def test_missing_binary_is_reported_as_such():
    with pytest.raises(TopologyError, match="跑不起来"):
        live_topology._run(["icsgen-没有这个命令"])


def test_quiet_swallows_cleanup_failures():
    """清理路径上的失败不能盖掉原始错误 —— 连命令不存在都不该抛。"""
    live_topology._quiet(["icsgen-没有这个命令"])


# ================= 根命名空间的地址占位 =================


def test_an_ip_topology_holds_the_host_side_addresses(monkeypatch):
    """宿主端的地址与 /32 路由落在根命名空间的全局表里，建拓扑就得占住它们。"""
    _recording(monkeypatch)
    LiveTopology(TransportSpec(kind="tcp"), tag="abc").open()
    assert claimed_addresses() == {"192.168.1.10": "abc", "192.168.1.20": "abc"}


def test_a_layer_two_topology_holds_no_address(monkeypatch):
    """二层拓扑不配 IP，占着地址只会白白挡住别的生成。"""
    _recording(monkeypatch)
    LiveTopology(TransportSpec(kind="l2"), tag="abc").open()
    assert claimed_addresses() == {}


def test_close_hands_the_addresses_back(monkeypatch):
    _recording(monkeypatch)
    holder = LiveTopology(TransportSpec(kind="tcp"), tag="abc").open()
    holder.close()
    assert claimed_addresses() == {}


def test_a_half_built_open_hands_the_addresses_back(monkeypatch):
    """建到一半失败也要交还地址，否则一次失败就把这份场景永久堵死。"""
    _recording(monkeypatch, fail_at="route add")
    with pytest.raises(TopologyError, match="模拟失败"):
        LiveTopology(TransportSpec(kind="tcp"), tag="abc").open()
    assert claimed_addresses() == {}


def test_two_different_address_pairs_start_together(monkeypatch):
    """并发生成的隔离手段就是各用一份场景地址。"""
    _recording(monkeypatch)
    first = LiveTopology(
        TransportSpec(kind="tcp", src_ip="192.168.1.10", dst_ip="192.168.1.20"), tag="aaa"
    ).open()
    second = LiveTopology(
        TransportSpec(kind="udp", src_ip="10.44.0.1", dst_ip="10.44.0.2"), tag="bbb"
    ).open()
    assert claimed_addresses() == {
        "192.168.1.10": "aaa",
        "192.168.1.20": "aaa",
        "10.44.0.1": "bbb",
        "10.44.0.2": "bbb",
    }
    first.close()
    second.close()


def test_the_same_address_makes_the_second_generation_wait(monkeypatch):
    """同一对地址被占着时不能偷偷建第二份 —— 路由会撞 ``File exists``，
    就算不撞，内核也只会把包从先建好的那条 veth 发出去。"""
    commands, _cleaned = _recording(monkeypatch)
    monkeypatch.setattr(live_topology, "ADDRESS_WAIT_SECONDS", 0.2)
    holder = LiveTopology(TransportSpec(kind="tcp"), tag="aaa").open()
    built = len(commands)
    with pytest.raises(TopologyError) as info:
        LiveTopology(TransportSpec(kind="tcp"), tag="bbb").open()
    message = str(info.value)
    assert "同一份地址只能排队" in message
    assert "--mode synthetic" in message
    # 报错要点名是哪个地址、被谁占着
    assert "192.168.1.20←aaa" in message
    # 排队失败的一方既没占名额，也没动任何内核资源
    assert claimed_addresses() == {"192.168.1.10": "aaa", "192.168.1.20": "aaa"}
    assert len(commands) == built
    holder.close()


def test_the_next_generation_starts_once_the_address_is_back(monkeypatch):
    _recording(monkeypatch)
    LiveTopology(TransportSpec(kind="tcp"), tag="aaa").open().close()
    second = LiveTopology(TransportSpec(kind="tcp"), tag="bbb").open()
    assert claimed_addresses() == {"192.168.1.10": "bbb", "192.168.1.20": "bbb"}
    second.close()


def test_a_waiting_generation_wakes_when_the_address_is_returned(monkeypatch):
    """排队靠条件变量唤醒，不是干等到超时才报错。"""
    _recording(monkeypatch)
    monkeypatch.setattr(live_topology, "ADDRESS_WAIT_SECONDS", 10.0)
    holder = LiveTopology(TransportSpec(kind="tcp"), tag="aaa").open()
    outcome: list[object] = []

    def claim():
        second = LiveTopology(TransportSpec(kind="tcp"), tag="bbb")
        try:
            second.open()
        except BaseException as exc:  # noqa: BLE001 - 交回主线程判定
            outcome.append(exc)
        else:
            outcome.append(second)

    thread = threading.Thread(target=claim, daemon=True)
    thread.start()
    # 让它先排上队：地址还在 aaa 手里，它不可能建得起来
    time.sleep(0.1)
    assert outcome == []
    holder.close()
    thread.join(10.0)
    assert not thread.is_alive()
    assert len(outcome) == 1
    second = outcome[0]
    assert isinstance(second, LiveTopology), second
    assert second.require().tag == "bbb"
    assert second.require().host_iface == "ihbbb"
    second.close()
    assert claimed_addresses() == {}


def test_a_stale_host_route_explains_itself(monkeypatch):
    """残留 veth 占着同一条路由时，内核只会说 ``File exists``，得翻译成下一步。"""

    def fake_run(argv):
        if "route" in argv:
            raise TopologyError("ip route add 失败：RTNETLINK answers: File exists")
        return ""

    monkeypatch.setattr(live_topology, "_ip", lambda args: fake_run(["ip", *args]))
    monkeypatch.setattr(live_topology, "_run", fake_run)
    monkeypatch.setattr(live_topology, "_quiet", lambda _argv: None)
    with pytest.raises(TopologyError) as info:
        LiveTopology(TransportSpec(kind="tcp"), tag="abc").open()
    message = str(info.value)
    assert "RTNETLINK answers: File exists" in message
    assert "残留" in message and "ip netns list" in message
    assert "--mode synthetic" in message


# ================= 真建一份拓扑 =================


@pytest.mark.live
@pytest.mark.skipif(not _LIVE_READY, reason=f"本机建不了 live 拓扑：{_LIVE_BLOCKED}")
def test_real_topology_reaches_the_peer_and_cleans_up():
    """netns / veth / 地址真建起来，拆完一个不留。"""
    holder = LiveTopology(TransportSpec(kind="tcp"), tag=make_tag())
    topo = holder.open().require()
    listed = subprocess.run(_NETNS_LIST, capture_output=True, text=True, check=True).stdout
    assert topo.netns in listed
    try:
        # /32 + on-link 路由：跨子网的场景地址也要能直接通
        done = subprocess.run(
            ["ping", "-c", "1", "-W", "2", "-I", topo.host_iface, topo.dst_ip],
            capture_output=True,
            text=True,
            check=False,
        )
        assert done.returncode == 0, done.stderr
        # 设备侧接口确实在命名空间里，不在宿主上
        inside = subprocess.run(
            topo.in_namespace(["ip", "-o", "link", "show", topo.device_iface]),
            capture_output=True,
            text=True,
            check=True,
        )
        assert topo.device_iface in inside.stdout
    finally:
        holder.close()
    listed = subprocess.run(_NETNS_LIST, capture_output=True, text=True, check=True).stdout
    assert topo.netns not in listed
    host_side = subprocess.run(
        ["ip", "-o", "link", "show", topo.host_iface], capture_output=True, text=True, check=False
    )
    assert host_side.returncode != 0


@pytest.mark.live
@pytest.mark.skipif(not _LIVE_READY, reason=f"本机建不了 live 拓扑：{_LIVE_BLOCKED}")
def test_two_topologies_coexist():
    """并发生成靠 tag 隔离命名空间、靠各自的场景地址隔离全局路由表。

    两份拓扑必须用**不同**的 ``src_ip`` / ``dst_ip``：宿主端的地址与路由落在
    根命名空间里，同一对地址只能排队（另见
    :func:`test_the_same_address_makes_the_second_generation_wait`）。
    """
    first = LiveTopology(
        TransportSpec(kind="tcp", src_ip="192.168.1.10", dst_ip="192.168.1.20"),
        tag=make_tag(),
    ).open()
    second = LiveTopology(
        TransportSpec(kind="udp", dport=44818, src_ip="10.44.0.1", dst_ip="10.44.0.2"),
        tag=make_tag(),
    ).open()
    try:
        assert first.require().netns != second.require().netns
        assert first.require().host_iface != second.require().host_iface
        for holder in (first, second):
            topo = holder.require()
            done = subprocess.run(
                ["ip", "-o", "link", "show", topo.host_iface], capture_output=True, text=True, check=False
            )
            assert done.returncode == 0
            # 各自的地址各自通：包不会跑到另一场生成的设备上去
            reachable = subprocess.run(
                ["ping", "-c", "1", "-W", "2", "-I", topo.host_iface, topo.dst_ip],
                capture_output=True,
                text=True,
                check=False,
            )
            assert reachable.returncode == 0, f"{topo.host_iface} → {topo.dst_ip}: {reachable.stderr}"
    finally:
        first.close()
        second.close()
    assert claimed_addresses() == {}
