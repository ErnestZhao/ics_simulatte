"""FINS 单元测试合集：framing / catalog / adapter / inspect。"""

from __future__ import annotations

from __future__ import annotations
import glob
import json
import pytest
from collections import Counter
from pathlib import Path
from scapy.all import IP, TCP, UDP, rdpcap
from icsgen.protocols.fins import framing
from icsgen.protocols.fins.inspect import SERVICE_NAMES, RESPONSE_CODES, TCP_ERRORS, MEMORY_AREAS, TCP_COMMANDS, inspect_frame
from icsgen.protocols.base import BuildContext
from icsgen.protocols.fins.adapter import EXCEPTION_CODES, load_fins_adapter, CPU_UNIT, DEFAULT_EXCEPTION_CODE, MASTER_NODE, SERVER_NODE, TCP_CLIENT_NODE, TCP_EXCEPTION_ERRORS, TCP_SERVER_NODE, FinsAdapter
from icsgen.protocols.fins.layouts import LAYOUTS, TAILS, get_layout, get_tails, fixed_size
from icsgen.protocols.registry import get_catalog, get_protocol, get_adapter
from icsgen.spec.model import Operation, Variant
import socket
import threading
import time
from icsgen.protocols.fins import server
from icsgen.live import endpoint as live_endpoint
from icsgen.live.endpoints import fins as fins_endpoint
from icsgen.live.topology import Topology
from icsgen.transport.spec import TransportSpec


# ================= 源：tests/test_fins_framing.py =================

ROOT = Path(__file__).resolve().parents[1]

DATASETS = ROOT / "datasets" / "pcap-samples"

#: 参与真帧对拍的抓包（UDP 裸消息与 TCP 包装层两种载体都有）
CAPTURE_GLOBS = (
    "emrek/OMRON/*.pcap",
    "automayt/FINS (OMRON)/omron/*.pcap",
    "omron/*.pcap",
)

#: 真帧条数下限 —— 少于此说明样本没找到或端口过滤口径变了（实测 947 条）
MIN_REAL_FRAMES = 900

#: 真帧里出现过的服务码种数下限（实测 56 种）
MIN_REAL_COMMANDS = 50

#: 真 TCP 会话（`omron/omron_test.pcap` 第 6-9 包）：
#: (报文总字节, 包装层命令, 长度字段, client, server, 服务码, ICF)
REAL_TCP_SESSION = (
    (20, framing.TCP_NODE_ADDRESS_SEND, 12, 0x00, None, None, None),
    (24, framing.TCP_NODE_ADDRESS_REPLY, 16, 0xFB, 0xC8, None, None),
    (29, framing.TCP_FRAME_SEND, 21, None, None, 0x0501, 0x80),
    (122, framing.TCP_FRAME_SEND, 114, None, None, 0x0501, 0xC0),
)

def _capture_files() -> list[Path]:
    paths = {
        Path(match)
        for pattern in CAPTURE_GLOBS
        for match in glob.glob(str(DATASETS / pattern), recursive=True)
    }
    return sorted(paths)

def _real_frames() -> list[tuple[str, bytes]]:
    """真帧的 (载体标签, 应用层载荷)。

    ⚠️ 端口过滤按「任一端是 9600」算，不只看目的端口：真会话里服务器的
    应答是从 9600 **发出**的，只查目的端口会漏掉一半的帧（也正好漏掉全部
    应答 —— 方向位那条口径就再也验不了了）。
    """
    frames: list[tuple[str, bytes]] = []
    for path in _capture_files():
        for packet in rdpcap(str(path)):
            if IP not in packet:
                continue
            for layer, label in ((UDP, "udp"), (TCP, "tcp")):
                if layer not in packet:
                    continue
                port = packet[layer]
                if 9600 not in (port.sport, port.dport):
                    continue
                blob = bytes(port.payload)
                if blob:
                    frames.append((label, blob))
    return frames

@pytest.fixture(scope="module")
def real_frames() -> list[tuple[str, bytes]]:
    return _real_frames()

def test_message_head_is_twelve_bytes_with_a_big_endian_command():
    """命令字在头部的第 10-11 字节，大端 —— 这是 FINS 唯一的自描述字段。"""
    message = framing.build_message(0x0101, b"\x82\x00\x00\x00\x00\x04")
    assert len(message) == framing.MESSAGE_HEADER_LEN + 6
    assert message[framing.COMMAND_OFFSET : framing.COMMAND_OFFSET + 2] == b"\x01\x01"
    assert message[:3] == bytes([framing.ICF_REQUEST, framing.RSV_DEFAULT, framing.GCT_DEFAULT])

def test_build_message_rejects_an_out_of_range_command():
    with pytest.raises(ValueError, match="命令字超出 2 字节"):
        framing.build_message(0x1_0000)

def test_request_and_response_defaults_differ_only_in_icf():
    """两个构造器的差别只有 ICF 一个字节（0x80 / 0xC1）。"""
    addresses = {"dna": 0, "da1": 0x0C, "da2": 0, "sna": 0, "sa1": 0xFA, "sa2": 0, "sid": 7}
    request = framing.build_request(0x0101, b"\xAA", **addresses)
    response = framing.build_response(0x0101, b"\xAA", **addresses)
    assert request[0] == framing.ICF_REQUEST == 0x80
    assert response[0] == framing.ICF_RESPONSE == 0xC1
    assert request[1:] == response[1:]

def test_head_fields_come_back_in_order():
    message = framing.build_message(
        0x2301,
        b"\x00\x01",
        icf=0xC1,
        rsv=0x00,
        gct=0x02,
        dna=1,
        da1=2,
        da2=3,
        sna=4,
        sa1=5,
        sa2=6,
        sid=7,
    )
    parsed = framing.parse_frame(message)
    assert parsed["wrapped"] is False
    assert parsed["message_offset"] == 0
    assert [parsed[key] for key in ("icf", "rsv", "gct")] == [0xC1, 0x00, 0x02]
    assert [parsed[key] for key in ("dna", "da1", "da2")] == [1, 2, 3]
    assert [parsed[key] for key in ("sna", "sa1", "sa2")] == [4, 5, 6]
    assert (parsed["sid"], parsed["command"], bytes(parsed["data"])) == (7, 0x2301, b"\x00\x01")

def test_a_bare_message_shorter_than_the_head_is_refused():
    with pytest.raises(ValueError, match="FINS 消息头过短"):
        framing.parse_frame(b"\x80\x00\x02\x00\x00\x00")

def test_an_empty_payload_is_not_a_pure_control_frame():
    """⚠️ 「包装层之后没有裸消息」只对有 magic 的帧成立。

    空载荷若不报错，预览会把它念成「FINS/TCP Node Address Data Send」——
    一个看得到名字的空帧比一句「解不出来」更容易被当成正常数据。
    """
    with pytest.raises(ValueError, match="FINS 消息头过短"):
        framing.parse_frame(b"")

def test_icf_bit_constants_match_the_dissector_masks():
    """位值照 `packet-omron-fins.c` 的掩码写：GWB 0x80、DTB 0x40、RSB 0x01。"""
    assert framing.ICF_GWB == 0x80
    assert framing.ICF_DTB == 0x40
    assert framing.ICF_RSB == 0x01
    assert framing.ICF_REQUEST & framing.ICF_DTB == 0  # 请求不带 DTB
    assert framing.ICF_RESPONSE & framing.ICF_DTB  # 应答必带 DTB

@pytest.mark.parametrize(
    ("icf", "is_response"),
    [
        (0x00, False),
        # ⚠️ 只有 RSB 的一帧仍是**请求**：曾经按 bit0 判方向，于是 TCP 会话里
        # 0xC0 的应答被当成请求，真帧对拍当场错位
        (0x01, False),
        (0x80, False),  # 真帧请求的取值
        (0x81, False),
        (0x40, True),
        (0xC0, True),  # 真帧 TCP 应答的取值
        (0xC1, True),  # 真帧 UDP 应答的取值
        (0xFF, True),
    ],
)
def test_only_the_dtb_bit_decides_the_direction(icf: int, is_response: bool):
    message = framing.build_message(0x0101, b"\x00\x00", icf=icf)
    assert framing.parse_frame(message)["is_response"] is is_response

def test_wrapper_is_sixteen_bytes_of_header_plus_the_message():
    frame = framing.wrap_tcp(framing.build_message(0x0101))
    assert len(frame) == framing.TCP_HEADER_LEN + framing.MESSAGE_HEADER_LEN
    assert frame[:4] == framing.TCP_MAGIC
    assert framing.TCP_BASE_LEN == 8 and framing.TCP_HEADER_LEN == 16

@pytest.mark.parametrize("message_len", (0, 4, 13, 106, 122))
def test_wrapper_length_field_counts_the_payload_not_itself(message_len: int):
    """`length` = 整条报文 − 8（见模块 docstring 的第一条 ⚠️）。"""
    frame = framing.wrap_tcp(bytes(message_len))
    declared = int.from_bytes(frame[4:8], "big")
    assert len(frame) == message_len + framing.TCP_HEADER_LEN
    assert declared == len(frame) - framing.TCP_BASE_LEN == message_len + 8

def test_a_length_that_counts_itself_is_refused():
    """把 length 写成「整条报文长」是最容易犯的错 —— 必须报错而不是错位解。"""
    frame = bytearray(framing.wrap_tcp(framing.build_message(0x0101, bytes(6))))
    total = len(frame)
    frame[4:8] = total.to_bytes(4, "big")
    with pytest.raises(ValueError, match="包装层长度字段与报文不符"):
        framing.parse_frame(bytes(frame))

def test_wrapper_rejects_a_short_and_a_foreign_header():
    with pytest.raises(ValueError, match="包装层过短"):
        framing.parse_frame(framing.TCP_MAGIC + b"\x00\x00\x00\x10\x00")
    # magic 差一个字母就不是 FINS/TCP：当成裸消息解，随后因长度不够而报错
    with pytest.raises(ValueError, match="FINS 消息头过短"):
        framing.parse_frame(b"FINX" + bytes(6))

def test_tail_shape_follows_the_wrapper_command():
    """尾巴里有几个节点地址由包装层命令唯一决定（真帧与 dissector 同口径）。"""
    shapes = {
        framing.TCP_NODE_ADDRESS_SEND: (0x00, None),
        framing.TCP_NODE_ADDRESS_REPLY: (0xFB, 0xC8),
        framing.TCP_CONNECTION_CONFIRM: (0xFB, 0xC8),
        framing.TCP_FRAME_SEND_ERROR: (None, None),
    }
    for command, (client, server) in shapes.items():
        frame = framing.build_tcp_control(command, client=client, server=server)
        parsed = framing.parse_frame(frame)
        assert parsed["wrapped"] is True and parsed["tcp_command"] == command
        assert parsed["client"] == client and parsed["server"] == server
        assert parsed["command"] is None and bytes(parsed["data"]) == b""
        assert parsed["message_offset"] == len(frame)
        assert int.from_bytes(frame[4:8], "big") == len(frame) - framing.TCP_BASE_LEN

def test_error_notification_carries_its_error_code():
    frame = framing.build_tcp_control(
        framing.TCP_FRAME_SEND_ERROR, error=framing.TCP_ERROR_TOO_LONG
    )
    parsed = framing.parse_frame(frame)
    assert parsed["tcp_error"] == framing.TCP_ERROR_TOO_LONG
    assert frame[12:16] == b"\x00\x00\x00\x02"

@pytest.mark.parametrize(
    ("command", "kwargs", "missing"),
    [
        (framing.TCP_NODE_ADDRESS_SEND, {"client": 0x00}, "缺少 client"),
        (framing.TCP_NODE_ADDRESS_REPLY, {"client": 0xFB, "server": 0xC8}, "缺少 client / server"),
        (framing.TCP_CONNECTION_CONFIRM, {"client": 0xFB, "server": 0xC8}, "缺少 client / server"),
    ],
)
def test_control_commands_that_need_node_addresses_refuse_a_truncated_frame(
    command: int, kwargs: dict, missing: str
):
    """尾巴的形状是命令的一部分：少了就报错，不能当「没有尾巴」解过去。

    ⚠️ 砍掉尾巴后必须把长度字段一并改对：否则先撞上「长度字段与报文不符」，
    测到的是分帧校验而不是尾巴形状。两个校验各自独立，才能各自报错。
    """
    frame = bytearray(framing.build_tcp_control(command, **kwargs))
    del frame[-4:]
    frame[4:8] = (len(frame) - framing.TCP_BASE_LEN).to_bytes(4, "big")
    with pytest.raises(ValueError, match=missing):
        framing.parse_frame(bytes(frame))

def test_a_wrapped_message_is_parsed_from_its_own_offset():
    """包装层之后的裸消息照常解出全部字段，`message_offset` 指出从哪开始。"""
    message = framing.build_request(0x0601, da1=0xC8, sa1=0xFB, sid=3)
    parsed = framing.parse_frame(framing.wrap_tcp(message))
    assert parsed["wrapped"] is True
    assert parsed["tcp_command"] == framing.TCP_FRAME_SEND
    assert parsed["message_offset"] == framing.TCP_HEADER_LEN
    assert parsed["command"] == 0x0601
    assert parsed["da1"] == 0xC8 and parsed["sa1"] == 0xFB and parsed["sid"] == 3
    assert bytes(parsed["data"]) == b""

def test_the_capture_corpus_is_present(real_frames):
    assert len(_capture_files()) >= 7, "真样本目录没找到，后面的对拍全是空跑"
    assert len(real_frames) >= MIN_REAL_FRAMES

def test_the_parser_understands_every_real_frame(real_frames):
    """947 条真帧载荷**一条都不许解不出来**。

    真抓包里没有任何畸形帧，所以这里的期望是 0 失败 —— 一旦解析器对某个
    形状变严（比如给裸消息加了长度校验），就会直接红在这里。
    """
    failures: list[str] = []
    for _, blob in real_frames:
        try:
            framing.parse_frame(blob)
        except ValueError as exc:
            failures.append(f"{blob[:20].hex()}: {exc}")
    assert not failures, failures[:10]

def test_parsed_offsets_agree_with_the_bytes(real_frames):
    """逐条核对「解出的偏移」与「字节本身」—— 输入是设备发的，不是自证。

    五条不变式：包装层的长度字段就是「报文长 − 8」；尾巴长度与包装层命令
    相称；消息头各字段落在 `message_offset` 之后的固定位置；命令字大端；
    `is_response` 与 ICF 的 DTB 位同真同假。
    """
    wrapped = 0
    for _, blob in real_frames:
        parsed = framing.parse_frame(blob)
        base = int(parsed["message_offset"])
        if parsed["wrapped"]:
            wrapped += 1
            assert parsed["tcp_length"] == len(blob) - framing.TCP_BASE_LEN
            tail = (parsed["client"] is not None) * 4 + (parsed["server"] is not None) * 4
            assert base == framing.TCP_HEADER_LEN + tail
        if parsed["command"] is None:
            continue  # 纯包装层控制报文：建链之后一个消息层字节都没有
        assert parsed["icf"] == blob[base]
        assert parsed["rsv"] == blob[base + 1]
        assert parsed["gct"] == blob[base + 2]
        assert parsed["sid"] == blob[base + 9]
        assert parsed["command"] == int.from_bytes(blob[base + 10 : base + 12], "big")
        assert bytes(parsed["data"]) == blob[base + framing.MESSAGE_HEADER_LEN :]
        assert parsed["is_response"] is bool(parsed["icf"] & framing.ICF_DTB)
    # 同一段会话在语料里有两份（`omron/omron_test.pcap` 与 `emrek/OMRON/omrontest.pcap`）
    assert wrapped == 2 * len(REAL_TCP_SESSION), "真 TCP 会话的包装帧数量变了"

def test_real_captures_separate_direction_by_dtb_not_rsb(real_frames):
    """真帧的 ICF 分布就是方向位的证据：请求只有 0x80，应答有 0xC1 与 0xC0。

    应答里 bit0 时有时无（UDP 置位、TCP 会话清位），**bit6 全都置位** ——
    所以能分方向的只有 DTB。这条测试同时是「RSB 误用」那次的反证：按 bit0
    判时，0xC0 的 4 条应答会被读成请求。
    """
    requests = Counter()
    responses = Counter()
    for _, blob in real_frames:
        parsed = framing.parse_frame(blob)
        if parsed["command"] is None:
            continue
        (responses if parsed["is_response"] else requests)[int(parsed["icf"])] += 1
    assert set(requests) == {0x80}, f"请求侧出现了带 DTB 的 ICF：{requests}"
    assert set(responses) == {0xC0, 0xC1}, f"应答侧的 ICF 分布变了：{responses}"
    assert responses[0xC0] >= 1, "真帧里 0xC0 的应答没了 —— DTB 口径失去依据"
    assert sum(requests.values()) >= 300 and sum(responses.values()) >= 300

def test_real_frames_keep_rsv_zero_and_gct_two(real_frames):
    """⚠️ 真帧 943 条里 RSV 恒 0x00、GCT 恒 0x02 —— 变异白名单拿这两字节当
    「这帧真是 FINS」的旁证（`mutation._looks_like_fins`），依据就在这里。"""
    rsv = Counter()
    gct = Counter()
    for _, blob in real_frames:
        parsed = framing.parse_frame(blob)
        if parsed["command"] is None:
            continue
        rsv[int(parsed["rsv"])] += 1
        gct[int(parsed["gct"])] += 1
    assert set(rsv) == {framing.RSV_DEFAULT}
    assert set(gct) == {framing.GCT_DEFAULT}

def test_the_real_tcp_session_tiles_by_length_plus_eight(real_frames):
    """真会话的四条包装帧：报文长 = 长度字段 + 8，逐条对上（本层定音锤）。

    这四条是 `omron/omron_test.pcap` 里完整的建链 → 取节点地址 → 一发一答，
    尾巴形状与长度字段都由它给标准答案：20 字节只带 client、24 字节带
    client + server、29 与 122 字节是 Frame Send 装着 13 / 106 字节的裸消息。
    """
    session = [blob for label, blob in real_frames if framing.TCP_MAGIC == blob[:4]]
    frames = [bytes(blob) for blob in session if len(blob) >= framing.TCP_HEADER_LEN]
    checked = 0
    for expected in REAL_TCP_SESSION:
        total, command, length, client, server, service, icf = expected
        match = next((f for f in frames if len(f) == total), None)
        assert match is not None, f"真会话里找不到 {total} 字节的报文"
        parsed = framing.parse_frame(match)
        assert parsed["tcp_command"] == command
        assert parsed["tcp_length"] == length == total - framing.TCP_BASE_LEN
        assert parsed["client"] == client and parsed["server"] == server
        assert parsed["command"] == service
        if icf is None:
            assert parsed["icf"] is None, "纯包装层报文不该解出消息层"
        else:
            assert parsed["icf"] == icf
        checked += 1
    assert checked == len(REAL_TCP_SESSION)

def test_every_real_service_code_is_named(real_frames):
    """真帧解出的每个服务码都得在预览名表里 —— 名字表漏一条就是预览读不出。

    实测真帧覆盖 56 种服务码，名表 57 条：多出来的那条是 0x0403（Reset），
    这批抓包里没有先例，本仓也不生成它 —— 收录只是为了预览别人抓的包。
    """
    seen: set[int] = set()
    for _, blob in real_frames:
        command = framing.parse_frame(blob)["command"]
        if command is not None:
            seen.add(int(command))
    assert len(seen) >= MIN_REAL_COMMANDS
    unnamed = {f"0x{code:04X}" for code in seen if code not in SERVICE_NAMES}
    assert not unnamed, f"这些真帧服务码在预览里没有名字：{sorted(unnamed)}"

def test_every_service_this_repository_emits_has_a_real_precedent(real_frames):
    """本仓 catalog 生成的服务码，真帧里必须都出现过 —— 不发明协议。"""
    from icsgen.protocols.registry import get_catalog

    seen: set[int] = set()
    for _, blob in real_frames:
        command = framing.parse_frame(blob)["command"]
        if command is not None:
            seen.add(int(command))
    emitted = {
        int(entry.func_code)
        for entry in get_catalog("fins").operations.values()
        if entry.layout != "tcp_control"
    }
    assert emitted <= seen, f"这些服务码真帧里没有：{sorted(f'0x{c:04X}' for c in emitted - seen)}"


# ================= 源：tests/test_fins_catalog.py =================

KNOWN_VARIANTS = {"normal", "boundary", "exception", "illegal_fc", "malformed"}

#: 长度上界 —— 表里「≥N 任意」写成 range(N, _ANY)，够用且不必造 64K 的 range
_ANY = 1 << 20

#: 服务码 → (请求侧合法长度, 应答侧合法长度)。每一项是「可选值集合」，
#: 里面每个成员要么是精确值元组、要么是 `range(起, 止, 步长)`。
#: 判据逐条照 `packet-omron-fins.c` 的 `case` 抄，注释里给出该服务的名字。
LEGAL_DATA_LENGTHS: dict[int, tuple[tuple, tuple]] = {
    0x0101: (((6,),), (range(2, _ANY),)),  # 内存区读出：应答是结束码 + 任意数据
    0x0102: ((range(6, _ANY),), ((2,),)),  # 内存区写入：数据整段读，不查奇偶
    0x0103: (((8,),), ((2,),)),  # 内存区填充：填充字是定长 2 字节
    0x0105: (((10,),), ((2,),)),  # 内存区传送：源与目的各 4 + 词数 2
    0x0201: (((6,),), (range(8, _ANY),)),  # 参数区读出：应答回显三件套 8 字节
    0x0202: ((range(6, _ANY),), ((2,),)),  # 参数区写入
    0x0220: (((8,),), (range(3, _ANY, 8),)),  # 数据链路表：应答 1 字节条数 + 每条 8
    0x0306: (((8,),), (range(10, _ANY),)),  # 程序区读出：应答回显 10 字节
    0x0307: ((range(8, _ANY),), ((10,),)),  # 程序区写入：应答**恰** 10（回显）
    0x0308: (((3,),), ((2,),)),  # 程序区清除：程序号 + 1 字节规格
    0x0401: (((2, 3),), ((2,),)),  # 运行：程序号 2 或程序号 + 模式码 3
    0x0402: (((0,),), ((2,),)),  # 停止：没有命令数据
    0x0501: (((1,),), ((94, 69, 161),)),  # 控制器数据：应答只有这三种形状
    0x0502: ((range(1, _ANY),), (range(24, _ANY, 21),)),  # 连接数据：每单元 21
    0x0601: (((0,),), ((28,),)),  # 控制器状态：应答定长 28
    0x0620: (((1,),), ((2, 14),)),  # 循环时间：应答 12 字节三位数或只回结束码
    0x0701: (((0,),), ((9,),)),  # 时钟读出：应答 7 + 2 = 9
    0x0702: (((5, 7),), ((2,),)),  # 时钟写入：年份占 1 字节，7 或 5 才合法
    0x0920: (((2,),), ((2, 20), range(4, _ANY, 32))),  # 信息读出：选择域回显 + 32
    0x0C01: (((2,),), ((2, 5),)),  # 访问权获取：应答带单元 / 节点 / 网络号
    0x2101: (((2,),), ((2,),)),  # 错误清除：FAL 编号 2
    0x2102: (((4,),), (range(8, _ANY, 10),)),  # 错误日志：三个计数 + 每条 10
    0x2205: ((range(16, _ANY, 12),), ((4,),)),  # 文件删除：每个名字 12 字节
    0x2301: ((range(8, _ANY, 6),), ((2,),)),  # 强制置位：每条记录 6 字节
    0x2302: (((0,),), ((2,),)),  # 强制取消：没有命令数据
    0x2601: ((range(1, 9),), ((2,),)),  # 名称登记：名字 1..8 字节
}

@pytest.fixture(scope="module")
def catalog():
    return get_catalog("fins")

@pytest.fixture(scope="module")
def adapter():
    return load_fins_adapter()

def _field_names(layout_name: str) -> tuple[set[str], set[str]]:
    layout = get_layout(layout_name)
    return {f.name for f in layout.request}, {f.name for f in layout.response}

def _matches(length: int, alternatives: tuple) -> bool:
    return any(length in member for member in alternatives)

def _ctx(transport: str) -> BuildContext:
    return BuildContext(transport=transport)

def udp_ctx() -> BuildContext:
    return _ctx("udp")

def tcp_ctx() -> BuildContext:
    return _ctx("tcp")

def _layout_by_code(catalog) -> dict[int, str]:
    """服务码 → 布局名（纯包装层的三个操作没有服务码，排除在外）。"""
    return {
        int(entry.func_code): entry.layout
        for entry in catalog.operations.values()
        if entry.layout != "tcp_control"
    }

#: 应答**必须回显**请求参数区的服务：只回 2 字节结束码会被判脏
#: → (布局名, 紧跟结束码之后的回显字段)。0x0920 的「只回结束码」也是合法
#: 形状，但本仓取带文本的那一种；0x2205 只回显 `no_files`、不回显 `disk`。
ECHO_SERVICES = {
    0x0201: ("param_read", ["code", "word", "count"]),
    0x0306: ("program_read", ["program_number", "begin", "count"]),
    0x0307: ("program_write", ["program_number", "begin", "count"]),
    0x0920: ("message_read", ["message_select"]),
    0x2205: ("file_delete", ["no_files"]),
}

def test_catalog_header(catalog):
    assert catalog.protocol == "fins"
    # 两种载体只差一层包装皮，命令数据同构
    assert catalog.transports == ("udp", "tcp")

def test_every_operation_name_is_namespaced(catalog):
    for name, entry in catalog.operations.items():
        assert name.startswith("fins.")
        assert entry.name == name
        assert entry.summary, f"{name} 没有 summary（预览页与 Web 目录都要用它）"

def test_coverage_meets_the_registered_threshold(catalog):
    """29 个操作 × 各自变体 × 各自载体 = 152 条覆盖条目，CI 门槛 130。"""
    info = get_protocol("fins")
    assert catalog.count() == 29
    assert catalog.coverage_count() == 152
    assert catalog.coverage_count() >= info.coverage_threshold

def test_variants_are_known_and_normal_is_always_available(catalog):
    for name, entry in catalog.operations.items():
        assert set(entry.variants) <= KNOWN_VARIANTS, name
        assert "normal" in entry.variants, name

def test_no_operation_declares_the_malformed_variant(catalog):
    """⚠️ 畸形形态不在目录里：FINS 的「畸形」= 命令数据长度与布局不符，
    而那正是 :data:`LEGAL_DATA_LENGTHS` 要防的东西 —— 让它只由变异规则
    （包装层 `length`）产生，避免同一个故障有两条互相掩盖的产生路径。"""
    for name, entry in catalog.operations.items():
        assert "malformed" not in entry.variants, name
        assert "illegal_fc" not in entry.variants, name

def test_parametrised_operations_offer_boundary_and_the_rest_do_not(catalog):
    """有可顶参数的工作 normal / boundary / exception 三变体，无参的只给两个。

    无参操作（0x0402 停止、0x0601 状态读出、0x2302 强制取消……）没有标量可顶，
    加 boundary 会与 normal 字节相同 —— 覆盖条目数会虚高。
    """
    for name, entry in catalog.operations.items():
        if entry.params:
            assert list(entry.variants) == ["normal", "boundary", "exception"], name
        else:
            assert list(entry.variants) == ["normal", "exception"], name

def test_every_layout_name_resolves(catalog):
    for name, entry in catalog.operations.items():
        assert entry.layout in LAYOUTS, f"{name} 引用了不存在的布局 {entry.layout!r}"

def test_declared_params_are_real_fields(catalog):
    """目录里声明的每个参数都必须是布局的真实字段 —— 否则它就是死参数。"""
    for name, entry in catalog.operations.items():
        request, response = _field_names(entry.layout)
        for param in entry.params:
            assert param in request | response, f"{name} 的参数 {param!r} 不是布局字段"

def test_no_param_shadows_the_response_end_code(catalog):
    """⚠️ 任何参数都不许叫 `end_code`：应答的第一个字段就是它，且由适配器
    按变体单独写入（`adapter.encode_response`）。同名参数会把结束码顶掉，
    于是一条异常应答变成正常应答 —— 静默地丢掉整个异常维度。"""
    for name, entry in catalog.operations.items():
        assert "end_code" not in entry.params, name

def test_tail_segments_are_the_last_field_and_unbounded(catalog):
    """TAILS 登记的尾缀必须是那一侧的最后一个字段，且声明成不带 `count` 的
    `bytes` —— 编码器原样写出收到的字节串，长度由协议层算（见 layouts 的文档）。"""
    for layout_name, (request_tail, response_tail) in TAILS.items():
        layout = get_layout(layout_name)
        for tail, fields in ((request_tail, layout.request), (response_tail, layout.response)):
            if tail is None:
                continue
            assert tail.name == fields[-1].name, f"{layout_name} 的尾缀不在末尾"
            last = fields[-1]
            assert last.type == "bytes" and last.count is None and last.count_from is None, (
                f"{layout_name} 的尾缀 {tail.name} 不是变长 bytes"
            )
            assert tail.unit > 0 and tail.fill, f"{layout_name} 的尾缀 {tail.name} 没有宽度"
    assert set(TAILS) <= set(LAYOUTS)

def test_tail_counters_are_on_one_of_the_two_sides(catalog):
    """每个尾缀的驱动计数器必须是同一布局里的真实字段（任一侧）。

    解析顺序是「应答侧同名字段 → 请求侧同名字段」（见 `layouts.tail_bytes`）：
    前者对应 0x0220 的 `record_count`（应答自描述的条数），后者对应
    0x0101 的 `count`（词数只在请求里出现）。取不到计数器时只给一个单位，
    长度就会静默变短 —— 所以「字段存在」比「字段在哪一侧」更值得钉。
    """
    for layout_name, (request_tail, response_tail) in TAILS.items():
        request, response = _field_names(layout_name)
        for tail in (request_tail, response_tail):
            if tail is None or tail.field is None:
                continue
            assert tail.field in request | response, (
                f"{layout_name} 的尾缀计数器 {tail.field} 不是布局字段"
            )
        for tail, side in ((request_tail, request), (response_tail, response)):
            if tail is None:
                continue
            assert tail.name in side, f"{layout_name} 的尾缀 {tail.name} 不在对应那一侧"

def test_every_service_code_is_two_bytes_and_named(catalog):
    """FINS 的服务码是 2 字节（`code_width: 2`），且必须在预览名表里。"""
    for name, entry in catalog.operations.items():
        assert entry.code_width == 2, name
        assert entry.func_code is not None, name
        assert 0 <= int(entry.func_code) <= 0xFFFF, name
        if entry.layout == "tcp_control":
            continue  # 这三个的 func_code 是包装层命令，不是服务码
        assert int(entry.func_code) in SERVICE_NAMES, f"{name} 的服务码 0x{entry.func_code:04X} 没名字"

def test_service_codes_are_unique_except_for_the_tcp_control_ops(catalog):
    """一个服务码对应一个布局；只有纯包装层的三个操作共用 `tcp_control`。"""
    seen: dict[int, str] = {}
    for name, entry in catalog.operations.items():
        code = int(entry.func_code or 0)
        if entry.layout == "tcp_control":
            assert code in {framing.TCP_NODE_ADDRESS_SEND, framing.TCP_FRAME_SEND_ERROR,
                            framing.TCP_CONNECTION_CONFIRM}, name
            continue
        assert code not in seen, f"{name} 与 {seen.get(code)} 共用服务码 0x{code:04X}"
        seen[code] = name

def test_wrapper_only_operations_are_tcp_only(catalog):
    """建链 / 断链 / 错误通知只存在于 TCP（per-op `transports: [tcp]`）。"""
    control = {name for name, entry in catalog.operations.items() if entry.layout == "tcp_control"}
    assert control == {"fins.tcp_connect", "fins.tcp_release", "fins.tcp_error_notify"}
    for name, entry in catalog.operations.items():
        if name in control:
            assert entry.transports == ["tcp"], name
        else:
            assert entry.transports is None, f"{name} 不该覆盖载体（回落 catalog 的 udp+tcp）"

def test_the_legal_table_covers_every_service_this_catalog_emits(catalog):
    """新增操作时必须同时补上它在 dissector 里的长度判据 —— 不给默认放行。"""
    emitted = {
        int(entry.func_code) for entry in catalog.operations.values() if entry.layout != "tcp_control"
    }
    assert emitted == set(LEGAL_DATA_LENGTHS), (
        f"目录有而表没有：{sorted(f'0x{c:04X}' for c in emitted - set(LEGAL_DATA_LENGTHS))}；"
        f"表有而目录没有：{sorted(f'0x{c:04X}' for c in set(LEGAL_DATA_LENGTHS) - emitted)}"
    )

@pytest.mark.parametrize("transport", ["udp", "tcp"])
def test_every_command_data_length_is_legal_for_the_dissector(catalog, adapter, transport):
    """每条覆盖条目、每个变体的请求与应答，命令数据长度都落在合法集合里。

    这是 FINS 唯一的结构故障判据（消息层没有长度字段）：本仓所有帧的
    长度都由布局算出，一旦某个布局被改错一个字节，这里就会点名 —— 不必等
    tshark。（tshark 侧的反证见 `test_fins_end_to_end.py`：故意坏长度时
    它确实报 `Unexpected Length`。）
    """
    ctx = _ctx(transport)
    for entry in catalog.operations.values():
        if entry.layout == "tcp_control":
            continue
        if transport == "udp" and entry.transports == ["tcp"]:  # pragma: no cover - 防御
            continue
        service = int(entry.func_code)
        legal_request, legal_response = LEGAL_DATA_LENGTHS[service]
        for variant in entry.variants:
            operation = Operation(op=entry.name, variant=Variant(variant))
            request = framing.parse_frame(adapter.build(operation, ctx).payload)
            response = framing.parse_frame(adapter.build_response(operation, ctx).payload)
            request_len = len(bytes(request["data"]))
            response_len = len(bytes(response["data"]))
            assert _matches(request_len, legal_request), (
                f"{entry.name}/{variant} 的请求命令数据 {request_len} 字节，"
                f"服务码 0x{service:04X} 的合法长度是 {legal_request}"
            )
            assert _matches(response_len, legal_response), (
                f"{entry.name}/{variant} 的应答命令数据 {response_len} 字节，"
                f"服务码 0x{service:04X} 的合法长度是 {legal_response}"
            )

def test_the_controller_data_response_is_the_94_byte_shape(adapter, catalog):
    """⚠️ 0x0501 的应答三档里本仓只产 94 字节那一种。

    69 字节的 CPU Bus 形态在真帧里脱离配对请求就报 Unexpected Length
    （dissector 要靠配对请求的 `omron.memory.area.read.unknown` 决定怎么切），
    单帧构造的生成器复现不了；161 字节同理。写死 94 是取舍，必须留痕。
    """
    frame = adapter.build_response(Operation(op="fins.controller_data_read"), udp_ctx())
    assert len(bytes(framing.parse_frame(frame.payload)["data"])) == 94

def test_the_message_read_response_echoes_the_select_field(adapter, catalog):
    """⚠️ 0x0920 的应答是 4 + 32N 而不是 2 + 32N：中间那 2 字节是信息选择域回显。

    少回显时应答 34 字节，`while (remaining >= 32)` 一次都不进，剩下的 30 字节
    直接判脏 —— 本仓曾经就这么写。这里把字节形状钉死：结束码 + 选择域 + 32 字节文本。
    """
    layout = get_layout("message_read")
    names = [f.name for f in layout.response]
    assert names == ["end_code", "message_select", "message_text"], names
    frame = adapter.build_response(Operation(op="fins.message_read"), udp_ctx())
    data = bytes(framing.parse_frame(frame.payload)["data"])
    assert len(data) == 36
    assert int.from_bytes(data[2:4], "big") == 0x00FF  # 与请求的选择域同值

def test_file_names_are_twelve_bytes_not_sixteen(adapter, catalog):
    """⚠️ 0x2205 的文件名按 dissector 的 12 字节一格算，不是规格书的 16。

    合法总长因此是 4 + 12N（N ≥ 1）：本仓 normal 是 16（一个名字）、
    boundary 是 100（八个名字）。写成 16 字节一格会得到 20 / 132，
    两个都不在合法集合里。
    """
    request_tail = get_tails("file_delete")[0]
    assert (request_tail.field, request_tail.unit) == ("no_files", 12)
    for variant, expected in (("normal", 16), ("boundary", 100)):
        frame = adapter.build(
            Operation(op="fins.file_delete", variant=Variant(variant)), udp_ctx()
        )
        assert len(bytes(framing.parse_frame(frame.payload)["data"])) == expected

def test_end_code_only_responses_carry_nothing_else(catalog):
    """合法表里应答「恰 2 字节」的服务，布局的应答侧就只能有结束码一个字段。

    这一组全是写类与动作类命令（内存区写入 / 填充 / 传送、参数区写入、
    程序区清除、运行、停止、时钟写入、错误清除、强制、名称登记）：多回显
    一个参数就是 Unexpected Length。与 :func:`test_echoing_responses_carry_the_request_parameters`
    合起来才是完整规则 —— 两种形状由合法表的长度唯一区分，不能凭名字猜。
    """
    end_only = {
        code
        for code, (_, legal_response) in LEGAL_DATA_LENGTHS.items()
        if legal_response == ((2,),)
    }
    assert end_only, "表里没有任何「应答恰 2 字节」的服务，这条判据已经失效"
    assert not end_only & set(ECHO_SERVICES), "同一个服务不能既要求只回结束码又要求回显"
    by_code = _layout_by_code(catalog)
    for service in sorted(end_only):
        layout_name = by_code[service]
        names = [f.name for f in get_layout(layout_name).response]
        assert names == ["end_code"], f"0x{service:04X}（{layout_name}）的应答侧多回显了：{names}"

def test_echoing_responses_carry_the_request_parameters(catalog):
    """回显类服务的应答必须把参数区紧跟在结束码后面。

    回显字段必须在请求侧同名的存在（否则不是回显而是自描字段），且顺序
    不能漂：dissector 是按固定偏移读的，把它们放到数据段后面就解不对了。
    """
    by_code = _layout_by_code(catalog)
    for service, (layout_name, echo) in sorted(ECHO_SERVICES.items()):
        assert by_code[service] == layout_name, f"0x{service:04X} 的布局变了名"
        layout = get_layout(layout_name)
        names = [f.name for f in layout.response]
        assert names[0] == "end_code", layout_name
        assert names[1 : 1 + len(echo)] == echo, f"{layout_name} 的回显没紧跟结束码：{names}"
        requested = {f.name for f in layout.request}
        assert set(echo) <= requested, f"{layout_name} 回显了请求里不存在的字段：{echo}"

def test_both_carriers_carry_identical_command_data(catalog, adapter):
    """两种载体只差一层包装皮：同一操作的命令数据字节在 UDP 与 TCP 上全等。

    这是「一份布局服务两种 transport」这个设计的不变式 —— 一旦布局或适配器
    开始按 `ctx.transport` 分岔拼命令数据，对拍表与 tshark 都只能验其中一侧。
    """
    for entry in catalog.operations.values():
        if entry.layout == "tcp_control":
            continue
        for variant in entry.variants:
            operation = Operation(op=entry.name, variant=Variant(variant))
            over_udp = framing.parse_frame(adapter.build(operation, udp_ctx()).payload)
            over_tcp = framing.parse_frame(adapter.build(operation, tcp_ctx()).payload)
            assert bytes(over_udp["data"]) == bytes(over_tcp["data"]), f"{entry.name}/{variant}"
            assert over_udp["command"] == over_tcp["command"] == int(entry.func_code)
            assert over_tcp["wrapped"] is True and over_udp["wrapped"] is False

def test_exception_codes_cover_every_service_with_an_exception_variant(catalog):
    """每个 exception 变体都有查得到的结束码，且结束码都在 tshark 的值表里。

    0x0402 停止（1026）等服务的结束码也在表内；查不到的会回落到
    `DEFAULT_EXCEPTION_CODE`，那意味着「这个服务的常见错误我没想过」。
    """
    services = {
        int(entry.func_code)
        for entry in catalog.operations.values()
        if entry.layout != "tcp_control" and "exception" in entry.variants
    }
    assert services == set(EXCEPTION_CODES), (
        f"目录有而表没有：{sorted(f'0x{c:04X}' for c in services - set(EXCEPTION_CODES))}"
    )
    unnamed = {f"0x{code:04X}" for code in EXCEPTION_CODES.values() if code not in RESPONSE_CODES}
    assert not unnamed, f"这些结束码在 tshark 的值表里没有名字：{sorted(unnamed)}"

def test_wrapper_error_codes_are_named_in_the_value_table(catalog):
    """纯包装层操作的异常形态是包装层错误码（`omron.tcp.error_code`）。"""
    from icsgen.protocols.fins.adapter import TCP_EXCEPTION_ERRORS
    from icsgen.protocols.fins.inspect import TCP_ERRORS

    for command, error in TCP_EXCEPTION_ERRORS.items():
        assert error in TCP_ERRORS, f"包装层命令 {command} 的错误码 0x{error:X} 没名字"
    assert set(TCP_EXCEPTION_ERRORS) == {
        framing.TCP_NODE_ADDRESS_SEND,
        framing.TCP_CONNECTION_CONFIRM,
        framing.TCP_FRAME_SEND_ERROR,
    }


# ================= 源：tests/test_fins_adapter.py =================

#: 表里的短名拼成 catalog 全名的前缀
PREFIX = "fins."

#: 黄金字节用的事务号：SID 取低字节 0x34 = 52
TX = 0x1234

def _ctx_fins_adapter(transport: str) -> BuildContext:
    return BuildContext(transaction_id=TX, transport=transport)

UDP_CTX = _ctx_fins_adapter('udp')

TCP_CTX = _ctx_fins_adapter('tcp')

#: (短操作名, 变体, 载体, 请求字节, 应答字节)。全部由 `adapter.build` /
#: `build_response` 在 ``UDP_CTX`` / ``TCP_CTX`` 下生成，再与本机 tshark 4.4
#: 对拍确认零 expert（逐帧复核见 `test_fins_end_to_end.py`）。
GOLDEN: tuple[tuple[str, str, str, str, str], ...] = (
    ("read_memory", "normal", "udp",
        "800002000000000000340101820000000004",
        "c100020000000000003401010000cccccccccccccccc"),
    ("read_memory", "boundary", "udp",
        "800002000000000000340101ffffff0f0020",
        "c100020000000000003401010000cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
    ("read_memory", "exception", "udp",
        "800002000000000000340101820000000004",
        "c100020000000000003401011101cccccccccccccccc"),
    ("read_memory", "normal", "tcp",
        "46494e530000001a000000020000000080000200c80000fb00340101820000000004",
        "46494e530000001e0000000200000000c1000200fb0000c8003401010000cccccccccccccccc"),
    ("read_memory", "exception", "tcp",
        "46494e530000001a000000020000000080000200c80000fb00340101820000000004",
        "46494e530000001e0000000200000000c1000200fb0000c8003401011101cccccccccccccccc"),
    ("write_memory", "normal", "udp",
        "800002000000000000340102820064000002cccccccc",
        "c100020000000000003401020000"),
    ("fill_memory", "normal", "udp",
        "8000020000000000003401038200000000080000",
        "c100020000000000003401030000"),
    ("memory_transfer", "normal", "udp",
        "80000200000000000034010582000000820100000004",
        "c100020000000000003401050000"),
    ("forced_set", "normal", "udp",
        "8000020000000000003423010001000182000001",
        "c100020000000000003423010000"),
    ("forced_reset_cancel", "normal", "udp",
        "800002000000000000342302",
        "c100020000000000003423020000"),
    ("param_read", "normal", "udp",
        "800002000000000000340201801000000002",
        "c100020000000000003402010000801000000002cccccccc"),
    ("param_write", "normal", "udp",
        "800002000000000000340202801000000002cccccccc",
        "c100020000000000003402020000"),
    ("data_link_table_read", "normal", "udp",
        "8000020000000000003402200000000000000001",
        "c100020000000000003402200000010000000000000000"),
    ("program_read", "normal", "udp",
        "8000020000000000003403060000000000000002",
        "c1000200000000000034030600000000000000000002cccccccc"),
    ("program_write", "normal", "udp",
        "8000020000000000003403070000000000000002cccccccc",
        "c1000200000000000034030700000000000000000002"),
    ("program_clear", "normal", "udp",
        "800002000000000000340308000000",
        "c100020000000000003403080000"),
    ("run", "exception", "udp",
        "800002000000000000340401000004",
        "c100020000000000003404012203"),
    ("stop", "normal", "udp",
        "800002000000000000340402",
        "c100020000000000003404020000"),
    ("controller_data_read", "normal", "udp",
        "80000200000000000034050100",
        "c100020000000000003405010000435331472d435055343448202020202020202020312e323320202020202020202020202020202020000000000000000000000000000000000000000000000000000000000000000000000000000000000fa008300004007530000000"),
    ("connection_data_read", "normal", "udp",
        "8000020000000000003405020001",
        "c1000200000000000034050200000100435331472d435055343448202020202020202020"),
    ("status_read", "normal", "udp",
        "800002000000000000340601",
        "c1000200000000000034060100000004000000000000000000000000000000000000000000000000"),
    ("cycle_time_read", "normal", "udp",
        "80000200000000000034062000",
        "c10002000000000000340620000000003a9800004e2000002710"),
    ("clock_read", "normal", "udp",
        "800002000000000000340701",
        "c1000200000000000034070100001a010100000001"),
    ("clock_write", "normal", "udp",
        "8000020000000000003407021a01120c000001",
        "c100020000000000003407020000"),
    ("message_read", "normal", "udp",
        "80000200000000000034092000ff",
        "c10002000000000000340920000000ff484f4d494e47204359434c45204f4b2020202020202020202020202020202020"),
    ("access_right_get", "normal", "udp",
        "800002000000000000340c010000",
        "c10002000000000000340c010000000c00"),
    ("error_clear", "normal", "udp",
        "8000020000000000003421010000",
        "c100020000000000003421010000"),
    ("error_log_read", "normal", "udp",
        "80000200000000000034210200000001",
        "c10002000000000000342102000000640001000100000000000000000000"),
    ("file_delete", "normal", "udp",
        "800002000000000000342205000000015245504f52542e42494e2020",
        "c1000200000000000034220500000001"),
    ("name_set", "normal", "udp",
        "8000020000000000003426014350553031202020",
        "c100020000000000003426010000"),
    ("tcp_connect", "normal", "tcp",
        "46494e530000000c000000000000000000000000",
        "46494e53000000100000000100000000000000fb000000c8"),
    ("tcp_connect", "exception", "tcp",
        "46494e530000000c000000000000000000000000",
        "46494e53000000100000000100000020000000fb000000c8"),
    ("tcp_release", "normal", "tcp",
        "46494e53000000100000000600000000000000fb000000c8",
        "46494e53000000100000000600000000000000fb000000c8"),
    ("tcp_error_notify", "normal", "tcp",
        "46494e53000000080000000300000002",
        "46494e53000000080000000300000000"),
    ("tcp_error_notify", "exception", "tcp",
        "46494e53000000080000000300000002",
        "46494e53000000080000000300000003"),
)

@pytest.fixture(scope='module')
def adapter_fins_adapter() -> FinsAdapter:
    return load_fins_adapter()

def _data(frame: bytes) -> bytes:
    """取出一帧的命令数据（包装层与消息头都剥掉）。"""
    return bytes(framing.parse_frame(frame)["data"])

@pytest.mark.parametrize(('short', 'variant', 'kind', 'request_hex', 'response_hex'), GOLDEN, ids=[f'{carrier}/{name}-{var}' for name, var, carrier, _, _ in GOLDEN])
def test_golden_bytes(adapter_fins_adapter, short, variant, kind, request_hex, response_hex):
    ctx = _ctx_fins_adapter(kind)
    operation = Operation(op=PREFIX + short, variant=Variant(variant))
    assert adapter_fins_adapter.build(operation, ctx).payload.hex() == request_hex
    built = adapter_fins_adapter.build_response(operation, ctx)
    assert built is not None and built.payload.hex() == response_hex

def test_the_golden_table_covers_every_layout(adapter_fins_adapter):
    """每种命令数据形状至少有一条黄金字节 —— 防止新增布局时漏钉。"""
    covered = {adapter_fins_adapter.catalog.operations[PREFIX + short].layout for short, *_ in GOLDEN}
    assert covered == set(LAYOUTS), f'这些布局没有黄金字节：{sorted(set(LAYOUTS) - covered)}'

def test_the_golden_table_covers_all_three_wrapper_control_ops(adapter_fins_adapter):
    """建链 / 断链 / 错误通知三种纯包装层操作都在表里（它们没有命令数据可验）。"""
    control = {'tcp_connect', 'tcp_release', 'tcp_error_notify'}
    assert control <= {short for short, *_ in GOLDEN}
    for short in control:
        assert adapter_fins_adapter.catalog.operations[PREFIX + short].layout == 'tcp_control', short

def test_request_head_is_the_twelve_bytes_before_the_command(adapter_fins_adapter):
    """头部逐字节：ICF 0x80、RSV 0、GCT 2、三段地址、SID、2 字节服务码。"""
    frame = adapter_fins_adapter.build(Operation(op='fins.read_memory'), UDP_CTX).payload
    assert frame[:framing.MESSAGE_HEADER_LEN].hex() == '800002000000000000340101'
    assert frame[0] == framing.ICF_REQUEST
    assert frame[9] == TX & 255

def test_response_head_flips_icf_and_mirrors_the_addresses(adapter_fins_adapter):
    """UDP：请求 0.0.0 → 0.0.0（两侧都是 CPU 本体），应答只换 ICF。"""
    operation = Operation(op='fins.read_memory')
    request = framing.parse_frame(adapter_fins_adapter.build(operation, UDP_CTX).payload)
    response = framing.parse_frame(adapter_fins_adapter.build_response(operation, UDP_CTX).payload)
    assert response['icf'] == framing.ICF_RESPONSE
    assert request['da1'] == SERVER_NODE and request['sa1'] == MASTER_NODE
    assert (response['da1'], response['sa1']) == (request['sa1'], request['da1'])
    assert response['sid'] == request['sid']
    assert (response['dna'], response['sna']) == (request['dna'], request['sna'])

def test_tcp_node_numbers_come_from_the_real_session(adapter_fins_adapter):
    """⚠️ TCP 会话的节点号是实测值：服务器 0xC8、客户端 0xFB，应答镜像过来。"""
    operation = Operation(op='fins.read_memory')
    request = framing.parse_frame(adapter_fins_adapter.build(operation, TCP_CTX).payload)
    response = framing.parse_frame(adapter_fins_adapter.build_response(operation, TCP_CTX).payload)
    assert (request['da1'], request['sa1']) == (TCP_SERVER_NODE, TCP_CLIENT_NODE)
    assert (response['da1'], response['sa1']) == (TCP_CLIENT_NODE, TCP_SERVER_NODE)
    assert request['client'] is None and request['server'] is None

@pytest.mark.parametrize('transaction_id', (0, 52, 171, 511, 65535))
def test_sid_is_the_low_byte_of_the_transaction_id(adapter_fins_adapter, transaction_id: int):
    """FINS 没有事务号，SID（1 字节）就是配对依据 —— 超一字节必须回绕。"""
    ctx = BuildContext(transaction_id=transaction_id, transport='udp')
    request = adapter_fins_adapter.build(Operation(op='fins.stop'), ctx).payload
    response = adapter_fins_adapter.build_response(Operation(op='fins.stop'), ctx).payload
    assert request[9] == response[9] == transaction_id & 255

@pytest.mark.parametrize(('unit_id', 'da1'), ((255, SERVER_NODE), (0, SERVER_NODE), (7, 7)))
def test_unit_id_is_reused_as_the_destination_node_on_udp(adapter_fins_adapter, unit_id: int, da1: int):
    """⚠️ UDP 上 `unit_id` 当目的节点号用（0 / 0xFF 回落到 0 号节点 = CPU 本体）。

    FINS 的单元号在消息头里是 DA2，本仓恒 0 —— 生成器传的 `unit_id` 若原样
    落进 DA2，解出来的地址会变成 `0.0.0`，主站根本收不到。挪到 DA1 才能
    表达「发给 7 号节点」，与 DNP3 的同一约定保持一致。
    """
    ctx = BuildContext(transaction_id=TX, unit_id=unit_id, transport='udp')
    parsed = framing.parse_frame(adapter_fins_adapter.build(Operation(op='fins.stop'), ctx).payload)
    assert parsed['da1'] == da1
    assert parsed['da2'] == parsed['sa2'] == CPU_UNIT

def test_unit_id_is_ignored_on_tcp(adapter_fins_adapter):
    """TCP 的节点号是会话定的，`unit_id` 改不动它（改了会破坏真会话形状）。"""
    ctx = BuildContext(transaction_id=TX, unit_id=7, transport='tcp')
    parsed = framing.parse_frame(adapter_fins_adapter.build(Operation(op='fins.stop'), ctx).payload)
    assert parsed['da1'] == TCP_SERVER_NODE

@pytest.mark.parametrize('kind', ['udp', 'tcp'])
def test_every_frame_the_adapter_builds_parses(adapter_fins_adapter, catalog, kind: str):
    """适配器产出的每一帧都得能被自己的分帧器解出来（每个覆盖条目×双向）。"""
    ctx = _ctx_fins_adapter(kind)
    checked = 0
    for entry in catalog.operations.values():
        for variant in entry.variants:
            operation = Operation(op=entry.name, variant=Variant(variant))
            for frame in (adapter_fins_adapter.build(operation, ctx), adapter_fins_adapter.build_response(operation, ctx)):
                parsed = framing.parse_frame(frame.payload)
                expected = kind == 'tcp' or entry.layout == 'tcp_control'
                assert parsed['wrapped'] is expected, f'{entry.name}/{variant}/{kind}'
                checked += 1
    assert checked == 2 * sum((len(e.variants) for e in catalog.operations.values()))

def test_tcp_frames_are_the_udp_message_under_a_wrapper(adapter_fins_adapter, catalog):
    """TCP 载荷 = 包装层 + 「把节点号换成会话值」的那条 UDP 裸消息，逐字节。

    ⚠️ 这里比的是**整条裸消息**，不只是命令数据：命令数据相同这件事由
    `test_fins_catalog.py` 保证，节点号、SID、ICF 的对应关系归本函数。
    """
    for entry in catalog.operations.values():
        if entry.layout == 'tcp_control':
            continue
        for variant in entry.variants:
            operation = Operation(op=entry.name, variant=Variant(variant))
            message = bytearray(adapter_fins_adapter.build(operation, UDP_CTX).payload)
            message[4] = TCP_SERVER_NODE
            message[7] = TCP_CLIENT_NODE
            frame = adapter_fins_adapter.build(operation, TCP_CTX).payload
            assert frame == framing.wrap_tcp(bytes(message)), entry.name
            parsed = framing.parse_frame(frame)
            assert parsed['tcp_command'] == framing.TCP_FRAME_SEND
            assert parsed['tcp_length'] == len(frame) - framing.TCP_BASE_LEN

def test_responses_are_always_produced(adapter_fins_adapter, catalog):
    """FINS 每个操作都有应答形态（包括纯包装层），不像某些协议的非确认服务。"""
    for entry in catalog.operations.values():
        for variant in entry.variants:
            operation = Operation(op=entry.name, variant=Variant(variant))
            assert adapter_fins_adapter.build_response(operation, UDP_CTX) is not None, entry.name

def test_normal_responses_end_with_zero(adapter_fins_adapter, catalog):
    for entry in catalog.operations.values():
        if entry.layout == 'tcp_control':
            continue
        data = _data(adapter_fins_adapter.build_response(Operation(op=entry.name), UDP_CTX).payload)
        assert data[:2] == b'\x00\x00', entry.name

def test_exception_variant_changes_only_the_end_code(adapter_fins_adapter, catalog):
    """⚠️ 异常应答与正常应答的字节差只有结束码那两字节（见模块 docstring）。"""
    head = framing.MESSAGE_HEADER_LEN
    for entry in catalog.operations.values():
        if entry.layout == 'tcp_control' or 'exception' not in entry.variants:
            continue
        normal = adapter_fins_adapter.build_response(Operation(op=entry.name), UDP_CTX).payload
        bad = adapter_fins_adapter.build_response(Operation(op=entry.name, variant=Variant.EXCEPTION), UDP_CTX).payload
        service = int(entry.func_code)
        assert len(bad) == len(normal), entry.name
        assert bad[:head] == normal[:head], entry.name
        assert bad[head:head + 2] == EXCEPTION_CODES[service].to_bytes(2, 'big'), entry.name
        assert bad[head + 2:] == normal[head + 2:], entry.name
        assert adapter_fins_adapter.build(Operation(op=entry.name), UDP_CTX).payload == adapter_fins_adapter.build(Operation(op=entry.name, variant=Variant.EXCEPTION), UDP_CTX).payload, entry.name

def test_exception_codes_are_named_nonzero_and_cover_the_writes(adapter_fins_adapter):
    """表里 26 个结束码都在 tshark 值表里，且覆盖了全部带 exception 变体的服务。"""
    assert len(EXCEPTION_CODES) == 26
    services = {int(entry.func_code) for entry in get_catalog('fins').operations.values() if entry.layout != 'tcp_control' and 'exception' in entry.variants}
    assert services == set(EXCEPTION_CODES)
    for service, code in EXCEPTION_CODES.items():
        assert code != 0, f'0x{service:04X} 的异常码是 0（等于正常完成）'
        assert code in RESPONSE_CODES, f'0x{service:04X} 的结束码 0x{code:04X} 没名字'

def test_an_unlisted_service_falls_back_to_the_default_code(adapter_fins_adapter):
    """新增服务忘了查表时给「区域码非法」而不是 0 —— 别让异常变体静默变正常。"""
    from types import SimpleNamespace
    entry = SimpleNamespace(func_code=2049)
    operation = Operation(op='fins.loopback', variant=Variant.EXCEPTION)
    assert FinsAdapter._end_code(entry, operation) == DEFAULT_EXCEPTION_CODE != 0
    assert DEFAULT_EXCEPTION_CODE in RESPONSE_CODES

def test_illegal_fc_variant_would_use_the_same_table(adapter_fins_adapter):
    """`illegal_fc` 不在目录里，但 `_end_code` 与 exception 同路径 —— 留着备用。"""
    from types import SimpleNamespace
    entry = SimpleNamespace(func_code=257)
    operation = Operation(op='fins.read_memory', variant=Variant.ILLEGAL_FC)
    assert FinsAdapter._end_code(entry, operation) == EXCEPTION_CODES[257]

def test_node_address_send_asks_with_a_zero_client(adapter_fins_adapter):
    """建链请求的 client 恒 0：客户端还没有节点号，正是来要的。"""
    frame = adapter_fins_adapter.build(Operation(op='fins.tcp_connect'), TCP_CTX).payload
    parsed = framing.parse_frame(frame)
    assert parsed['tcp_command'] == framing.TCP_NODE_ADDRESS_SEND
    assert parsed['client'] == 0 and parsed['server'] is None
    assert parsed['command'] is None and bytes(parsed['data']) == b''

def test_connect_response_switches_to_the_server_reply_command(adapter_fins_adapter):
    """⚠️ 建链应答是**另一个命令**（1），带分配好的 client + server 一对。"""
    request = adapter_fins_adapter.build(Operation(op='fins.tcp_connect'), TCP_CTX).payload
    reply = adapter_fins_adapter.build_response(Operation(op='fins.tcp_connect'), TCP_CTX).payload
    parsed = framing.parse_frame(reply)
    assert parsed['tcp_command'] == framing.TCP_NODE_ADDRESS_REPLY
    assert parsed['client'] == TCP_CLIENT_NODE and parsed['server'] == TCP_SERVER_NODE
    assert framing.parse_frame(request)['tcp_command'] == framing.TCP_NODE_ADDRESS_SEND
    assert parsed['tcp_error'] == framing.TCP_ERROR_NORMAL

@pytest.mark.parametrize(('short', 'command'), (('tcp_release', framing.TCP_CONNECTION_CONFIRM), ('tcp_error_notify', framing.TCP_FRAME_SEND_ERROR)))
def test_release_and_error_keep_their_command_in_the_response(adapter_fins_adapter, short, command):
    """断链与错误通知的应答沿用同一命令（只有建链会换成命令 1）。"""
    frame = adapter_fins_adapter.build_response(Operation(op=PREFIX + short), TCP_CTX).payload
    parsed = framing.parse_frame(frame)
    assert parsed['tcp_command'] == command
    assert int.from_bytes(frame[8:12], 'big') == command

def test_error_notification_carries_an_error_code_in_both_directions(adapter_fins_adapter):
    """normal 请求带「数据过长」（真机就是这么通知的），应答回落成 Normal。"""
    normal = adapter_fins_adapter.build(Operation(op='fins.tcp_error_notify'), TCP_CTX).payload
    normal_reply = adapter_fins_adapter.build_response(Operation(op='fins.tcp_error_notify'), TCP_CTX).payload
    assert framing.parse_frame(normal)['tcp_error'] == framing.TCP_ERROR_TOO_LONG
    assert framing.parse_frame(normal_reply)['tcp_error'] == framing.TCP_ERROR_NORMAL
    bad = adapter_fins_adapter.build_response(Operation(op='fins.tcp_error_notify', variant=Variant.EXCEPTION), TCP_CTX).payload
    assert framing.parse_frame(bad)['tcp_error'] == TCP_EXCEPTION_ERRORS[framing.TCP_FRAME_SEND_ERROR]

@pytest.mark.parametrize(('short', 'command'), (('tcp_connect', framing.TCP_NODE_ADDRESS_SEND), ('tcp_release', framing.TCP_CONNECTION_CONFIRM), ('tcp_error_notify', framing.TCP_FRAME_SEND_ERROR)))
def test_wrapper_exceptions_set_the_wrapper_error(adapter_fins_adapter, short, command):
    """纯包装层操作没有结束码，异常只能落在 `omron.tcp.error_code` 上。"""
    frame = adapter_fins_adapter.build_response(Operation(op=PREFIX + short, variant=Variant.EXCEPTION), TCP_CTX).payload
    parsed = framing.parse_frame(frame)
    assert parsed['tcp_error'] == TCP_EXCEPTION_ERRORS[command] != 0
    assert int(parsed['tcp_error']) in TCP_ERRORS

def test_wrapper_control_ops_ignore_the_transport(adapter_fins_adapter):
    """⚠️ 三个纯包装层操作即使在 UDP 载体下也产出 FINS/TCP 帧。

    它们**就是**包装层的握手，没有裸消息可言；`metadata["wrapped"]` 因此是
    False —— 那个键说的是「Frame Send 里套了裸消息」，不是「有 magic 头」。
    """
    frame = adapter_fins_adapter.build(Operation(op='fins.tcp_connect'), UDP_CTX)
    assert frame.payload[:4] == framing.TCP_MAGIC
    assert frame.metadata['wrapped'] is False
    assert framing.parse_frame(frame.payload)['wrapped'] is True

def test_request_metadata_records_the_wiring(adapter_fins_adapter):
    """生成器与 Web 页读 metadata 拼会话，字段名不能漂。"""
    frame = adapter_fins_adapter.build(Operation(op='fins.read_memory'), TCP_CTX)
    assert frame.metadata == {'func_code': 257, 'code_width': 2, 'da1': TCP_SERVER_NODE, 'sa1': TCP_CLIENT_NODE, 'sid': TX & 255, 'transport': 'tcp', 'wrapped': True, 'is_exception': False, 'op': 'fins.read_memory'}

def test_response_metadata_carries_the_end_code(adapter_fins_adapter):
    operation = Operation(op='fins.read_memory', variant=Variant.EXCEPTION)
    frame = adapter_fins_adapter.build_response(operation, UDP_CTX)
    assert frame.metadata['end_code'] == EXCEPTION_CODES[257]
    assert frame.metadata['is_exception'] is True
    assert frame.metadata['func_code'] == 257
    assert frame.metadata['transport'] == 'udp'

def test_exception_metadata_reports_the_same_code_twice(adapter_fins_adapter):
    """请求的 metadata 里 `exception_code` 来自变体规划器，与应答的 `end_code` 同值。"""
    operation = Operation(op='fins.status_read', variant=Variant.EXCEPTION)
    request = adapter_fins_adapter.build(operation, UDP_CTX)
    response = adapter_fins_adapter.build_response(operation, UDP_CTX)
    assert request.metadata['is_exception'] is True
    assert request.metadata['exception_code'] == response.metadata['end_code']

@pytest.mark.parametrize(('short', 'variant', 'side', 'expected'), (('read_memory', 'normal', 'response', 2 + 2 * 4), ('read_memory', 'boundary', 'response', 2 + 2 * 32), ('write_memory', 'normal', 'request', 6 + 2 * 2), ('write_memory', 'boundary', 'request', 6 + 2 * 32), ('forced_set', 'normal', 'request', 2 + 6 * 1), ('forced_set', 'boundary', 'request', 2 + 6 * 16), ('file_delete', 'normal', 'request', 4 + 12 * 1), ('file_delete', 'boundary', 'request', 4 + 12 * 8), ('data_link_table_read', 'normal', 'response', 2 + 1 + 8), ('connection_data_read', 'normal', 'response', 2 + 1 + 21), ('error_log_read', 'normal', 'response', 2 + 6 + 10)))
def test_tail_segments_follow_their_counter(adapter_fins_adapter, short, variant, side, expected):
    """尾缀那段「长度不在帧里」的数据按计数器铺，单位宽度来自对拍。"""
    operation = Operation(op=PREFIX + short, variant=Variant(variant))
    build = adapter_fins_adapter.build if side == 'request' else adapter_fins_adapter.build_response
    assert len(_data(build(operation, UDP_CTX).payload)) == expected

def test_tail_segments_are_never_empty(adapter_fins_adapter, catalog):
    """⚠️ 尾缀段至少铺**一个完整单位**：`tail_bytes` 取不到计数器时回落成一个单位。

    给空段会让命令数据短一个单位 —— 长度判据当场不满足，帧变成脏帧，而且
    没有任何报错提示是尾缀没铺出来。这里按「定长部分 + 整数个单位」验，
    不依赖具体字节（字节由上面的黄金字节与长度表钉）。
    """
    for entry in catalog.operations.values():
        layout = get_layout(entry.layout)
        sides = (('request', layout.request), ('response', layout.response))
        tails = TAILS.get(entry.layout, (None, None))
        for (side, fields), tail in zip(sides, tails):
            if tail is None:
                continue
            fixed = fixed_size(tuple((f for f in fields if f.name != tail.name)))
            build = adapter_fins_adapter.build if side == 'request' else adapter_fins_adapter.build_response
            for variant in entry.variants:
                operation = Operation(op=entry.name, variant=Variant(variant))
                length = len(_data(build(operation, UDP_CTX).payload))
                assert length >= fixed + tail.unit, f'{entry.name}/{variant} 的 {side} 尾缀段空了'
                assert (length - fixed) % tail.unit == 0, f'{entry.name}/{variant} 的 {side} 尾缀不是整数个 {tail.unit} 字节单位'

@pytest.mark.parametrize(('short', 'params', 'expected'), (('read_memory', {'area': 130, 'word': 4660, 'bit': 3, 'count': 2}, '821234030002'), ('stop', {}, ''), ('cycle_time_read', {'parameter': 1}, '01'), ('run', {'program_number': 1, 'mode': 0}, '000100')))
def test_params_reach_the_command_data(adapter_fins_adapter, short, params, expected):
    """catalog 声明的参数必须真的落进字节 —— 否则它是死参数。"""
    operation = Operation(op=PREFIX + short, params=params)
    assert _data(adapter_fins_adapter.build(operation, UDP_CTX).payload).hex() == expected

def test_adapter_is_registered_and_mirrors_the_catalog(catalog):
    adapter_fins_adapter = get_adapter('fins')
    assert isinstance(adapter_fins_adapter, FinsAdapter)
    assert adapter_fins_adapter.name == 'fins'
    assert set(adapter_fins_adapter.operations) == set(catalog.operations)
    for name, spec in adapter_fins_adapter.operations.items():
        entry = catalog.operations[name]
        assert spec.layout == entry.layout
        assert spec.params_schema == entry.params
        assert spec.summary == entry.summary
        assert list(spec.variants) == list(entry.variants)


# ================= 源：tests/test_fins_inspect.py =================

UDP_CTX_fins_inspect = BuildContext(transaction_id=TX, transport='udp')

TCP_CTX_fins_inspect = BuildContext(transaction_id=TX, transport='tcp')

#: 会话里服务器节点号的十进制写法（预览的三段地址用十进制）
TCP_SERVER_DEC = 200  # 0xC8

#: 消息头那六行的固定顺序（`inspect._address_fields` 与主函数拼出来的）
HEAD_FIELDS = ("ICF", "GCT", "目的地址", "源地址", "服务标识 SID", "服务码")

def _view(adapter, short, kind='udp', direction='request', variant=None, operation=None):
    """按操作名造一帧再预览，返回 (FrameView, 载荷)。"""
    ctx = UDP_CTX_fins_inspect if kind == 'udp' else TCP_CTX_fins_inspect
    op = operation or f'fins.{short}'
    request = Operation(op=op, variant=Variant(variant)) if variant else Operation(op=op)
    build = adapter.build if direction == 'request' else adapter.build_response
    payload = build(request, ctx).payload
    return (adapter.inspect(op, payload, ctx, direction), payload)

def _names(view):
    return [field.name for field in view.fields]

def _value(view, name):
    for field in view.fields:
        if field.name == name:
            return field.value
    raise AssertionError(f"预览里没有 {name}：{_names(view)}")

def test_summary_is_the_service_name_from_the_tshark_table(adapter):
    view, _ = _view(adapter, "read_memory")
    assert view.summary == f"FINS {SERVICE_NAMES[0x0101]}"
    assert SERVICE_NAMES[0x0101] == "Memory Area Read"

def test_head_fields_come_in_a_fixed_order(adapter):
    view, _ = _view(adapter, "read_memory")
    assert _names(view)[:6] == list(HEAD_FIELDS)
    assert _value(view, "服务码") == "0x0101"
    assert _value(view, "GCT") == str(framing.GCT_DEFAULT)
    assert _value(view, "服务标识 SID") == str(TX & 0xFF)

def test_addresses_are_dotted_decimal_triplets(adapter):
    """⚠️ 三段地址按十进制点分（`0.200.0`），节点号才是十六进制。

    真机手册与 tshark 的 Data Link 层都用十进制节点号，预览跟着它；
    包装层的 client / server 显示成 `0xFB` 是因为 tshark 那里也是十六进制。
    """
    view, _ = _view(adapter, "read_memory", kind="tcp")
    assert _value(view, "目的地址") == f"0.{TCP_SERVER_DEC}.0"
    assert _value(view, "源地址") == "0.251.0"
    udp_view, _ = _view(adapter, "read_memory", kind="udp")
    assert _value(udp_view, "目的地址") == "0.0.0"

@pytest.mark.parametrize(
    ("icf", "label"),
    (
        (0x80, "请求"),
        (0x01, "请求"),  # 只有 RSB 位 —— 仍然不是应答
        (0x40, "应答"),
        (0xC0, "应答"),  # TCP 会话里的应答
        (0xC1, "应答"),  # UDP 里的应答
    ),
)
def test_the_direction_label_follows_the_dtb_bit(adapter, icf: int, label: str):
    message = framing.build_message(0x0101, b"\x82\x00\x00\x00\x00\x04", icf=icf)
    direction = "response" if label == "应答" else "request"
    view = inspect_frame(get_layout("memory_read"), message, direction, "memory_read")
    assert _value(view, "ICF") == f"0x{icf:02X}（{label}）"

def test_named_scalars_carry_their_value_table_label(adapter):
    """`area` / `mode` 这类字段顺带注出 tshark 值表里的名字。"""
    view, _ = _view(adapter, "read_memory")
    assert _value(view, "area") == f"130 ({MEMORY_AREAS[0x82]})"
    run, _ = _view(adapter, "run")
    assert _value(run, "mode") == "4 (RUN mode)"

def test_unnamed_scalars_are_plain_numbers(adapter):
    view, _ = _view(adapter, "read_memory")
    assert _value(view, "word") == "0"
    assert _value(view, "count") == "4"

def test_byte_strings_are_shown_space_separated_in_hex(adapter):
    view, _ = _view(adapter, "read_memory", direction="response")
    assert _value(view, "data") == "cc cc cc cc cc cc cc cc"

def test_responses_show_the_end_code_twice_on_purpose(adapter):
    """「结束码」是给人看的带名字行，`end_code` 是布局字段 —— 两条都要。

    ⚠️ 看着重复，但布局字段那一行不能删：Web 页的字段表由布局生成，
    删了它会让应答侧的字段列表与布局对不上。
    """
    view, _ = _view(adapter, "read_memory", direction="response")
    assert _names(view) == [*HEAD_FIELDS, "结束码", "end_code", "data"]
    assert _value(view, "结束码") == "0x0000 (Normal completion)"

@pytest.mark.parametrize("service", sorted(EXCEPTION_CODES))
def test_exception_responses_are_flagged_by_the_end_code(adapter, service: int):
    """异常判定只看结束码非零，且必须给出值表里的名字。"""
    short = next(
        entry.name.partition(".")[2]
        for entry in adapter.catalog.operations.values()
        if entry.layout != "tcp_control" and int(entry.func_code) == service
    )
    view, _ = _view(adapter, short, direction="response", variant="exception")
    code = EXCEPTION_CODES[service]
    assert view.is_exception is True
    assert view.exception_code == code
    assert _value(view, "结束码") == f"0x{code:04X} ({RESPONSE_CODES[code]})"

def test_a_normal_response_is_not_an_exception(adapter):
    view, _ = _view(adapter, "read_memory", direction="response")
    assert view.is_exception is False and view.exception_code is None

def test_a_request_is_never_marked_exception(adapter):
    """⚠️ 请求侧没有结束码，即便操作声明了异常变体也不该判成异常。"""
    view, _ = _view(adapter, "run", direction="request", variant="exception")
    assert view.is_exception is False and view.exception_code is None
    assert "结束码" not in _names(view)

def test_wrapper_fields_precede_the_message(adapter):
    view, _ = _view(adapter, "read_memory", kind="tcp")
    assert _names(view)[:3] == ["包装层命令", "包装层长度", "包装层错误码"]
    assert _names(view)[3:9] == list(HEAD_FIELDS)
    assert _value(view, "包装层命令") == "0x2 (Frame Send)"
    assert _value(view, "包装层长度") == "26"
    assert _value(view, "包装层错误码") == "0x0 (Normal)"
    # Frame Send 不带节点地址尾巴，这两行就不该出现
    assert "客户端节点" not in _names(view) and "服务器节点" not in _names(view)

@pytest.mark.parametrize(
    ("short", "direction", "summary", "client", "server"),
    (
        ("tcp_connect", "request",
         "FINS/TCP Node Address Data Send (Client to Server)", "0x00", None),
        ("tcp_connect", "response",
         "FINS/TCP Node Address Data Send (Server to Client)", "0xFB", "0xC8"),
        ("tcp_release", "request", "FINS/TCP Connection Confirmation", "0xFB", "0xC8"),
        ("tcp_error_notify", "request",
         "FINS/TCP Frame Send Error Notification", None, None),
    ),
)
def test_pure_control_frames_summarise_the_wrapper_command(
    adapter, short, direction, summary, client, server
):
    """没有消息层的帧：摘要就是包装层命令名，字段里只有包装层那几行。"""
    view, payload = _view(adapter, short, kind="tcp", direction=direction)
    assert view.summary == summary
    assert _names(view)[0] == "包装层命令"
    assert "服务码" not in _names(view) and "ICF" not in _names(view)
    names = _names(view)
    if client is None:
        assert "客户端节点" not in names
    else:
        assert _value(view, "客户端节点") == client
    if server is None:
        assert "服务器节点" not in names
    else:
        assert _value(view, "服务器节点") == server
    assert framing.parse_frame(payload)["command"] is None

def test_wrapper_error_code_is_named(adapter):
    view, _ = _view(adapter, "tcp_error_notify", kind="tcp", direction="request")
    assert _value(view, "包装层错误码") == (
        f"0x2 ({TCP_ERRORS[framing.TCP_ERROR_TOO_LONG]})"
    )
    bad, _ = _view(adapter, "tcp_connect", kind="tcp", direction="response", variant="exception")
    assert "All connections are in use" in _value(bad, "包装层错误码")

def test_an_unparsable_payload_degrades_to_a_summary(adapter):
    for blob in (b"", b"\x80\x00\x02", b"FIN" + bytes(8)):
        view = inspect_frame(get_layout("memory_read"), blob, "request", "memory_read")
        assert view.summary.startswith("解析失败："), blob
        assert view.fields == ()
        assert view.is_exception is False

def test_a_wrapper_whose_length_lies_still_degrades(adapter):
    frame = bytearray(framing.wrap_tcp(framing.build_message(0x0101, bytes(6))))
    frame[4:8] = (len(frame) + 4).to_bytes(4, "big")
    view = inspect_frame(get_layout("memory_read"), bytes(frame), "request", "memory_read")
    assert view.summary.startswith("解析失败：包装层长度字段与报文不符")
    assert "声明 38，实际 26" in view.summary, view.summary

def test_truncated_command_data_says_so_in_the_summary(adapter):
    """⚠️ 字段解不完整时，摘要带上原因，但**不**判成异常。

    布局说这条应答有 36 字节命令数据，实际只剩 31 —— 这是结构故障
    （tshark 那里是 Unexpected Length），不是「服务器回了个错误码」。
    两件事混在一起，数据集里的畸形率与异常率就没法分别统计了。
    """
    _, payload = _view(adapter, "message_read", direction="response")
    chopped = payload[:-5]
    view = inspect_frame(get_layout("message_read"), chopped, "response", "message_read")
    assert "字段解析失败" in view.summary
    assert view.is_exception is False and view.exception_code is None

def test_a_foreign_service_code_is_labelled_unknown(adapter):
    message = framing.build_message(0x2800, b"\x00\x00")
    view = inspect_frame(get_layout("error_clear"), message, "request", "error_clear")
    assert view.summary == "FINS 未知服务"
    assert 0x2800 not in SERVICE_NAMES
    assert _value(view, "服务码") == "0x2800"

def test_direction_decides_the_layout_not_the_icf(adapter):
    """拿请求载荷要 response 视图，预览照 response 布局解（见模块 docstring 的 ⚠️）。

    这条不是「期望这样」，而是把现状钉住：改了分派方式就会红，届时得连带
    检查 Web 页传 direction 的那条路径。
    """
    _, payload = _view(adapter, "read_memory", direction="request")
    view = inspect_frame(get_layout("memory_read"), payload, "response", "memory_read")
    assert _value(view, "ICF") == f"0x{framing.ICF_REQUEST:02X}（请求）"
    assert _value(view, "结束码") == "0x8200 (未知结束码)"
    assert view.is_exception is True

def test_every_covered_entry_previews_without_a_failure(adapter):
    """29 个操作 × 各自变体 × 两种载体 × 双向，预览都得念得出来。"""
    checked = 0
    for entry in adapter.catalog.operations.values():
        control = entry.layout == 'tcp_control'
        for variant in entry.variants:
            for ctx in (UDP_CTX_fins_inspect, TCP_CTX_fins_inspect):
                operation = Operation(op=entry.name, variant=Variant(variant))
                for direction in ('request', 'response'):
                    build = adapter.build if direction == 'request' else adapter.build_response
                    view = adapter.inspect(entry.name, build(operation, ctx).payload, ctx, direction)
                    assert view.summary.startswith('FINS'), entry.name
                    assert '解析失败' not in view.summary and '字段解析失败' not in view.summary
                    assert view.fields, entry.name
                    if control:
                        assert '包装层命令' in _names(view)
                    else:
                        assert _names(view)[:6] == list(HEAD_FIELDS) or '包装层命令' in _names(view)
                    checked += 1
    assert checked >= 300

def test_the_real_capture_corpus_all_previews(adapter):
    """真帧也能预览：拿 pcap 里的载荷直接喂 `inspect_frame`，不许有解不出来的。

    这里不比对字段值，只保证「读得出摘要」。
    """

    layouts = {entry.layout for entry in adapter.catalog.operations.values()}
    views = 0
    for _, blob in _real_frames():
        parsed = framing.parse_frame(blob)
        command = parsed["command"]
        if command is None:
            assert "FINS/TCP" in inspect_frame(
                get_layout("tcp_control"), blob, "request", "tcp_control"
            ).summary
            continue
        name = SERVICE_NAMES.get(int(command))
        assert name, f"0x{int(command):04X} 没名字"
        # 真帧的服务大多没有本仓布局，退到 memory_read 只验外壳字段能念出来
        layout_name = next(
            (
                entry.layout
                for entry in adapter.catalog.operations.values()
                if entry.layout in layouts and int(entry.func_code or 0) == int(command)
            ),
            "memory_read",
        )
        direction = "response" if parsed["is_response"] else "request"
        view = inspect_frame(get_layout(layout_name), blob, direction, layout_name)
        assert view.summary.startswith(f"FINS {name}") or "字段解析失败" in view.summary
        views += 1
    assert views >= 900

def test_the_wrapper_command_table_covers_every_command_the_parser_emits(adapter):
    """`TCP_COMMANDS` 少一条就会在预览里显示成「未知命令」。"""
    # 尾巴的形状由命令唯一决定（`test_fins_framing.py` 里同一张表）：
    # 给错字段数的帧会被分帧器当成「包装层之后还有裸消息」而报错
    shapes = {
        framing.TCP_NODE_ADDRESS_SEND: {"client": 0x00},
        framing.TCP_NODE_ADDRESS_REPLY: {"client": 0xFB, "server": 0xC8},
        framing.TCP_FRAME_SEND_ERROR: {"error": framing.TCP_ERROR_TOO_LONG},
        framing.TCP_CONNECTION_CONFIRM: {"client": 0xFB, "server": 0xC8},
    }
    assert set(shapes) | {framing.TCP_FRAME_SEND} == set(TCP_COMMANDS)
    for command, kwargs in shapes.items():
        frame = framing.build_tcp_control(command, **kwargs)
        view = inspect_frame(get_layout("tcp_control"), frame, "request", "tcp_control")
        assert view.summary == f"FINS/TCP {TCP_COMMANDS[command]}", command
        assert _value(view, "包装层命令") == f"0x{command:X} ({TCP_COMMANDS[command]})"


# ================= 源：自研 Omron PLC（live 服务端） =================

#: ``answer_message`` 是纯函数式的裁决核心，但状态是挂在 ``PlcState`` 上的：
#: 每个用例自己拿一台出厂字典的 PLC，先后操作才看得见彼此的效果。
ASK_LOCK = threading.Lock()


def _live_build(transport: str = "udp", tx: int = 1) -> BuildContext:
    return BuildContext(transaction_id=tx, transport=transport, seed=tx)


def _live_op(name: str, variant: Variant = Variant.NORMAL, **params) -> Operation:
    return Operation(op=name, variant=variant, params=params)


def _plc_frame(name: str, transport: str = "udp", tx: int = 1, **params) -> bytes:
    """本仓 codec 造出的那一帧请求（UDP 裸消息，TCP 则带包装层）。"""
    return get_adapter("fins").build(
        _live_op(name, **params), _live_build(transport, tx)
    ).payload


def _ask(state: server.PlcState, frame: bytes) -> bytes:
    """让一台 PLC 处理这一帧裸消息，返回它给出的那一帧裸应答。"""
    reply = server.answer_message(frame, state, ASK_LOCK)
    assert reply is not None, frame[:20].hex()
    return reply


def _ask_op(state: server.PlcState, name: str, tx: int = 1, **params) -> bytes:
    return _ask(state, _plc_frame(name, "udp", tx, **params))


def _end(reply: bytes) -> int:
    """应答消息层那 2 字节结束码。"""
    return int.from_bytes(bytes(framing.parse_frame(reply)["data"])[:2], "big")


def _body(reply: bytes) -> bytes:
    """结束码之后的命令数据（比对内容差异看的就是这一段）。"""
    return bytes(framing.parse_frame(reply)["data"])[2:]


def test_a_factory_read_answers_with_the_default_word_fill():
    """没写过的区读出来就是出厂内容：本仓预期与设备表上都是 0xCCCC。"""
    reply = _ask_op(server.PlcState(), "fins.read_memory", word=0, count=4)
    assert _end(reply) == server.NORMAL
    assert _body(reply) == bytes.fromhex("cccc") * 4


def test_a_write_lands_in_the_area_table_and_a_fill_moves_real_words():
    """写与填充真进了稀疏区表：读回的是填进去的那一个字，不是出厂内容。"""
    state = server.PlcState()
    _ask_op(state, "fins.write_memory", word=100, count=2)
    assert state.word(0x82, 100) == server.WORD_DEFAULT, "写进去的字应记在区表上"
    assert 100 in state.areas.get(0x82, {}), "写过就得有表项（哪怕取值与出厂相同）"
    _ask_op(state, "fins.fill_memory", word=200, count=8, fill=0x1234)
    assert _body(_ask_op(state, "fins.read_memory", tx=2, word=200, count=4)) == (
        bytes.fromhex("1234") * 4
    )


def test_a_transfer_moves_words_between_two_areas():
    """传送是设备自己搬的：源区填过，目的区才读得到那份内容。"""
    state = server.PlcState()
    _ask_op(state, "fins.fill_memory", word=200, count=8, fill=0xABCD)
    assert _end(_ask_op(state, "fins.memory_transfer", tx=2,
                        src_area=0x82, src_word=200, dst_area=0x80,
                        dst_word=0, count=4)) == server.NORMAL
    assert _body(_ask_op(state, "fins.read_memory", tx=3, area=0x80, word=0, count=4)) == (
        bytes.fromhex("abcd") * 4
    )


def test_an_area_this_cpu_does_not_have_is_refused_three_ways():
    """区域码非法在读写填三条路上都是 0x1101，且被拒的写不会落进区表。"""
    state = server.PlcState()
    for name in ("fins.read_memory", "fins.write_memory", "fins.fill_memory"):
        assert _end(_ask_op(state, name, area=0xFF)) == server.CODE_AREA, name
    assert state.areas.get(0xFF) is None


def test_a_start_address_off_the_end_of_the_area_is_refused():
    """起始字落在不可访问地址上是 0x1103，不是区域码非法。"""
    assert _end(_ask_op(server.PlcState(), "fins.memory_transfer",
                        src_word=0xFFFF, count=4)) == server.CODE_FIRST_ADDRESS


def test_the_forced_table_only_takes_eight_points_at_a_time():
    """一次报得比表能吃的多 → 0x1102；报得下一格就真进了强制表。"""
    state = server.PlcState()
    assert _end(_ask_op(state, "fins.forced_set", count=16)) == server.CODE_ACCESS_SIZE
    assert state.forced == [], "被拒的那一帧不该留下表项"
    assert _end(_ask_op(state, "fins.forced_set", tx=2, count=1)) == server.NORMAL
    assert len(state.forced) == 1


def test_the_running_pc_refuses_to_have_its_forced_table_cancelled():
    """取消强制表只能在停下来之后做（0x2201），做完之后表真的空了。"""
    state = server.PlcState()
    _ask_op(state, "fins.forced_set", count=1)
    assert _end(_ask_op(state, "fins.forced_reset_cancel", tx=2)) == server.CODE_MODE_EXECUTING
    assert len(state.forced) == 1, "被拒的取消不该动表"
    _ask_op(state, "fins.stop", tx=3)
    assert _end(_ask_op(state, "fins.forced_reset_cancel", tx=4)) == server.NORMAL
    assert state.forced == []


def test_an_unregistered_parameter_code_is_a_parameter_error():
    """参数码不在表上 → 0x110C，且应答把请求里那个码原样拄了回来。"""
    reply = _ask_op(server.PlcState(), "fins.param_read", code=0xFFFF, word=0, count=2)
    assert _end(reply) == server.CODE_PARAM_CODE
    assert _body(reply)[:2] == b"\xff\xff"


def test_only_the_registered_program_number_answers():
    """程序号只有 0 登记在跑：三件程序区操作对 9 号都回 0x1106。"""
    state = server.PlcState()
    for name in ("fins.program_read", "fins.program_write", "fins.program_clear"):
        assert _end(_ask_op(state, name, program_number=9)) == server.CODE_PROGRAM, name
    assert _end(_ask_op(state, "fins.program_read", tx=4, program_number=0)) == server.NORMAL


def test_the_information_and_log_tables_answer_only_for_what_they_hold():
    """信息选择域与日志起点查不到都是 0x2004，与区域码非法不是一回事。"""
    state = server.PlcState()
    assert _end(_ask_op(state, "fins.message_read", message_select=255)) == server.NORMAL
    assert _end(_ask_op(state, "fins.message_read", tx=2, message_select=7)) == server.CODE_NO_DATA
    assert _end(_ask_op(state, "fins.error_log_read", tx=3,
                        start=0, count=1)) == server.NORMAL
    assert _end(_ask_op(state, "fins.error_log_read", tx=4,
                        start=0xFFFF, count=1)) == server.CODE_NO_DATA


def test_the_selection_fields_off_the_small_tables_are_device_errors():
    """子选择 / 单元号 / 时间参数顶到未定义的那一个，结束码由设备给。"""
    state = server.PlcState()
    cases = (
        ("fins.controller_data_read", {"sub_code": 0xFF}, server.CODE_CANNOT_PROCESS),
        ("fins.connection_data_read", {"unit": 127, "count": 1}, server.CODE_CANNOT_PROCESS),
        ("fins.cycle_time_read", {"parameter": 0xFF}, server.CODE_UNDEFINED_COMMAND),
        ("fins.data_link_table_read", {"unit": 0xFFFF}, server.CODE_LINK_TABLE),
    )
    for tx, (name, params, wanted) in enumerate(cases, start=1):
        assert _end(_ask_op(state, name, tx=tx, **params)) == wanted, name


def test_the_run_mode_machine_decides_stop_name_and_access():
    """三条状态相关的拒绝：RUN 下不能改名、已停过不能再停、非 PROGRAM 不能取消。"""
    state = server.PlcState()
    assert state.mode == server.MODE_RUN
    assert _end(_ask_op(state, "fins.name_set")) == server.CODE_DATA_FIXED
    assert _end(_ask_op(state, "fins.stop", tx=2)) == server.NORMAL
    assert state.mode == server.MODE_PROGRAM
    assert _end(_ask_op(state, "fins.stop", tx=3)) == server.CODE_MODE_STOPPED
    assert _end(_ask_op(state, "fins.name_set", tx=4)) == server.NORMAL
    _ask_op(state, "fins.run", tx=5, mode=0x01)
    assert state.mode == 0x01, "mode=1 是 DEBUG：既非 RUN 也非 PROGRAM"
    assert _end(_ask_op(state, "fins.stop", tx=6)) == server.CODE_MODE_STOPPED
    assert _end(_ask_op(state, "fins.name_set", tx=7)) == server.CODE_DATA_FIXED


def test_program_is_not_a_target_mode_for_the_run_command():
    """mode=0 是 PROGRAM：它不在受理的模式表上，但说的是「PC 在 PROGRAM 模式」。"""
    state = server.PlcState()
    assert _end(_ask_op(state, "fins.run", mode=server.MODE_PROGRAM)) == server.CODE_PROGRAM_MODE
    assert _end(_ask_op(state, "fins.run", tx=2, mode=9)) == server.CODE_PARAM_CODE


def test_the_clock_keeps_what_was_written_to_it():
    """时钟有出厂值、写进去就读得回、13 月只能判参数不对而不是「没有时钟」。"""
    state = server.PlcState()
    assert _body(_ask_op(state, "fins.clock_read")) == bytes(state.clock)
    _ask_op(state, "fins.clock_write", tx=2, year=26, month=11, date=18,
            hour=12, minute=30, second=0, day=3)
    assert state.clock == [26, 11, 18, 12, 30, 0, 3]
    assert _body(_ask_op(state, "fins.clock_read", tx=3)) == bytes(state.clock)
    bad = _ask_op(state, "fins.clock_write", tx=4, month=13)
    assert _end(bad) == server.CODE_PARAM_CODE != server.CODE_NO_CLOCK
    assert state.clock == [26, 11, 18, 12, 30, 0, 3], "被拒的写入不得改时钟"


def test_access_right_is_held_per_node_and_refused_for_another_one():
    """访问权按节点号记：同一个节点再索取没事，换成别的节点就是 0x3001。"""
    state = server.PlcState()
    frame = _plc_frame("fins.access_right_get", tx=1)
    assert _end(_ask(state, frame)) == server.NORMAL
    assert _end(_ask(state, _plc_frame("fins.access_right_get", tx=2))) == server.NORMAL
    assert _end(_ask(state, fins_endpoint._spoof_source_node(frame))) == server.CODE_ACCESS_HELD


def test_an_unclearable_fal_stays_on_the_book():
    """普通 FAL 清得掉，挂着硬件故障的那一条回 0x260B。"""
    state = server.PlcState()
    assert _end(_ask_op(state, "fins.error_clear", fal_number=0)) == server.NORMAL
    assert _end(_ask_op(state, "fins.error_clear", tx=2,
                        fal_number=20)) == server.CODE_CLEAR_FAILED


def test_only_the_files_in_the_directory_can_be_deleted():
    """删一条真少一条；报两个同名文件时第二个已不在，个数按实际删掉的回。"""
    state = server.PlcState()
    assert state.files == list(server.DEFAULT_FILES)
    reply = _ask_op(state, "fins.file_delete", no_files=1)
    assert _end(reply) == server.NORMAL
    assert _body(reply) == b"\x00\x01"
    assert state.files == list(server.DEFAULT_FILES)[1:]
    again = _ask_op(state, "fins.file_delete", tx=2, no_files=2)
    assert _end(again) == server.CODE_NO_FILE
    assert _body(again) == b"\x00\x00"
    assert state.files == list(server.DEFAULT_FILES)[1:], "一个也没删掉就得保持原样"


def test_an_unknown_service_answers_only_the_end_code():
    """目录里没有的服务码只回 0x0401：没有布局可解，就不铺命令数据。"""
    raw = framing.build_request(0xFFF0, b"", dna=0, da1=1, da2=0, sna=0, sa1=2, sa2=1, sid=9)
    reply = server.answer_message(raw, server.PlcState(), ASK_LOCK)
    assert reply is not None
    assert _end(reply) == server.CODE_UNDEFINED_COMMAND
    assert _body(reply) == b""


def test_a_frame_that_is_not_a_request_gets_no_answer():
    """应答形状、解不出来的字节都不回话：猜一个应答只会污染抓包。"""
    state = server.PlcState()
    assert server.answer_message(framing.build_response(0x0101, b"\x00\x00"), state, ASK_LOCK) is None
    assert server.answer_message(b"\x01\x02", state, ASK_LOCK) is None
    assert server.answer_message(b"", state, ASK_LOCK) is None


def test_the_reply_address_field_mirrors_the_request():
    """应答把目的与源整对调过来、ICF 换成 0xC1、SID 原样回显。"""
    raw = framing.build_request(0x0101, bytes.fromhex("820000000004"),
                                dna=0, da1=1, da2=0, sna=0, sa1=2, sa2=1, sid=9)
    parsed = framing.parse_frame(server.answer_message(raw, server.PlcState(), ASK_LOCK))
    assert parsed["icf"] == 0xC1
    assert (parsed["dna"], parsed["da1"], parsed["da2"]) == (0, 2, 1)
    assert (parsed["sna"], parsed["sa1"], parsed["sa2"]) == (0, 1, 0)
    assert parsed["sid"] == 9
    assert parsed["command"] == 0x0101


def test_a_normal_answer_is_byte_identical_to_the_synthetic_expectation():
    """受理路径必须与本仓合成预期逐字节相同（回显真表取值的那几条除外）。"""
    adapter = get_adapter("fins")
    ctx = _live_build("udp", 7)
    op = _live_op("fins.status_read")
    assert _ask(server.PlcState(), adapter.build(op, ctx).payload) == (
        adapter.build_response(op, ctx).payload
    )


# ---- 真监听 ----


def _start_plc(*transports: str) -> server.FinsPlcServer:
    plc = server.FinsPlcServer(host="127.0.0.1", port=0, transports=transports or ("tcp",))
    return plc.start()


def _recv_frame(sock: socket.socket) -> bytes:
    """从套接字收满一整帧（切帧口径与 live 客户端里那一份相同）。"""
    buffer = b""
    while True:
        chunk = sock.recv(65535)
        assert chunk, "连接被 PLC 关掉了"
        buffer += chunk
        frames = framing.take_frames(bytearray(buffer))
        if frames:
            return frames[0]


def _recv_frames(sock: socket.socket, want: int) -> list[bytes]:
    """收满 ``want`` 帧：两帧可能进同一个段，收一帧就返回会把后一帧丢在流里。"""
    buffer = bytearray()
    frames: list[bytes] = []
    while len(frames) < want:
        chunk = sock.recv(65535)
        assert chunk, "连接被 PLC 关掉了"
        buffer += chunk
        # take_frames 原地吃掉已完整的帧，没完整的那半截留在 buffer 里
        frames += framing.take_frames(buffer)
    return frames


def test_the_plc_listens_on_both_carriers_at_once():
    """TCP 走包装层、UDP 直接装裸消息，裁决用的是同一份代码。"""
    plc = _start_plc("tcp", "udp")
    try:
        facts = plc.describe()
        assert facts["tcp_port"] > 0 and facts["udp_port"] > 0
        with socket.create_connection(("127.0.0.1", facts["tcp_port"]), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(_plc_frame("fins.tcp_connect", "tcp"))
            wrapped = framing.parse_frame(_recv_frame(sock))
        assert wrapped["tcp_command"] == framing.TCP_NODE_ADDRESS_REPLY
        assert (wrapped["client"], wrapped["server"]) == (TCP_CLIENT_NODE, TCP_SERVER_NODE)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.settimeout(3.0)
            peer.sendto(_plc_frame("fins.read_memory", "udp", word=0, count=2),
                        ("127.0.0.1", facts["udp_port"]))
            bare, _addr = peer.recvfrom(65535)
        assert framing.parse_frame(bare)["wrapped"] is False
        assert _body(bare) == bytes.fromhex("cccc") * 2
    finally:
        plc.stop()


def test_the_listener_splits_a_segment_that_carries_two_requests():
    """Nagle 关掉也挡不住对端把两帧并进一个段里：包装层的长度字段就是分帧依据。"""
    plc = _start_plc("tcp")
    try:
        with socket.create_connection(("127.0.0.1", plc.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(
                _plc_frame("fins.tcp_connect", "tcp")
                + _plc_frame("fins.read_memory", "tcp", tx=2, count=3)
            )
            first, second = _recv_frames(sock, 2)
        assert framing.parse_frame(first)["tcp_command"] == framing.TCP_NODE_ADDRESS_REPLY
        assert framing.parse_frame(second)["command"] == 0x0101
        assert _body(second) == bytes.fromhex("cccc") * 3
    finally:
        plc.stop()


def test_the_connection_table_has_exactly_one_slot():
    """同一连接上再索取一次就是「表已满」(0x00000020)，不是再分一个节点号。"""
    plc = _start_plc("tcp")
    try:
        assert server.MAX_CONNECTIONS == 1
        with socket.create_connection(("127.0.0.1", plc.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            frame = _plc_frame("fins.tcp_connect", "tcp")
            sock.sendall(frame)
            granted = framing.parse_frame(_recv_frame(sock))
            # 表只能在连接还开着的时候查：一断开服务端就把那一格还回去
            assert len(plc._links) == 1
            sock.sendall(frame)
            full = framing.parse_frame(_recv_frame(sock))
            assert len(plc._links) == 1, "被拒的索取不得再多占一格"
        assert granted["tcp_error"] == framing.TCP_ERROR_NORMAL
        assert full["tcp_error"] == 0x00000020
        assert full["tcp_command"] == framing.TCP_NODE_ADDRESS_REPLY
    finally:
        plc.stop()


def test_the_slot_comes_back_when_the_peer_hangs_up():
    """TCP 断开必须把那一格还回去：否则一个残留连接就把后面的会话全锁死了。"""
    plc = _start_plc("tcp")
    frame = _plc_frame("fins.tcp_connect", "tcp")
    try:
        with socket.create_connection(("127.0.0.1", plc.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(frame)
            _recv_frame(sock)
        deadline = 3.0
        while plc._links and deadline > 0:
            time.sleep(0.05)
            deadline -= 0.05
        assert plc._links == [], "断开之后服务端得把表项清掉"
        with socket.create_connection(("127.0.0.1", plc.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(frame)
            assert framing.parse_frame(_recv_frame(sock))["tcp_error"] == 0
    finally:
        plc.stop()


def test_the_frame_error_notification_is_answered_with_silence():
    """包装层命令 3 在真机上由服务器单向发出：客户端回发它，PLC 不回话。"""
    plc = _start_plc("tcp")
    try:
        with socket.create_connection(("127.0.0.1", plc.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(_plc_frame("fins.tcp_connect", "tcp"))
            _recv_frame(sock)
            sock.sendall(framing.build_tcp_control(
                framing.TCP_FRAME_SEND_ERROR, error=framing.TCP_ERROR_TOO_LONG))
            sock.settimeout(0.6)
            try:
                chunk = sock.recv(4096)
            except TimeoutError:
                chunk = b""
            assert chunk == b"", chunk.hex()
            sock.settimeout(3.0)
            sock.sendall(_plc_frame("fins.status_read", "tcp", tx=2))
            assert framing.parse_frame(_recv_frame(sock))["command"] == 0x0601
    finally:
        plc.stop()


def test_releasing_a_link_that_does_not_exist_keeps_the_slot():
    """client 与 server 写成同一个：回 0x24 但不释放；正常断链才把格子还回来。"""
    plc = _start_plc("tcp")
    try:
        with socket.create_connection(("127.0.0.1", plc.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(_plc_frame("fins.tcp_connect", "tcp"))
            _recv_frame(sock)
            sock.sendall(framing.build_tcp_control(
                framing.TCP_CONNECTION_CONFIRM, client=TCP_SERVER_NODE, server=TCP_SERVER_NODE))
            refused = framing.parse_frame(_recv_frame(sock))
            assert refused["tcp_error"] == 0x00000024
            assert (refused["client"], refused["server"]) == (TCP_SERVER_NODE, TCP_SERVER_NODE)
            assert len(plc._links) == 1, "回 0x24 那一条不得把链路拆了"
            sock.sendall(framing.build_tcp_control(
                framing.TCP_CONNECTION_CONFIRM, client=TCP_CLIENT_NODE, server=TCP_SERVER_NODE))
            released = framing.parse_frame(_recv_frame(sock))
            assert released["tcp_error"] == framing.TCP_ERROR_NORMAL
            assert len(plc._links) == 0
    finally:
        plc.stop()


def test_a_bare_message_inside_the_tcp_stream_gets_no_answer():
    """流里出现没包装层的字节：真机不会这样，回什么都是猜。"""
    plc = _start_plc("tcp")
    try:
        with socket.create_connection(("127.0.0.1", plc.port), timeout=3.0) as sock:
            sock.settimeout(0.6)
            sock.sendall(framing.build_request(0x0101, bytes.fromhex("820000000004")))
            try:
                chunk = sock.recv(4096)
            except TimeoutError:
                chunk = b""
            assert chunk == b"", chunk.hex()
            # 流没被弄坏：接下去的包装层报文照旧有人处理
            sock.settimeout(3.0)
            sock.sendall(_plc_frame("fins.tcp_connect", "tcp"))
            assert framing.parse_frame(_recv_frame(sock))["tcp_command"] == (
                framing.TCP_NODE_ADDRESS_REPLY
            )
    finally:
        plc.stop()


def test_stopping_an_unstarted_plc_is_harmless():
    server.FinsPlcServer(host="127.0.0.1", port=0).stop()


def test_describe_before_start_reports_the_requested_port():
    """没起监听也要能报出场景声明的那个端号（就绪行靠它）。"""
    facts = server.FinsPlcServer(host="0.0.0.0", port=server.DEFAULT_PORT).describe()
    assert facts["tcp_port"] == facts["udp_port"] == server.DEFAULT_PORT
    assert facts["backend"] == "icsgen 自研"
    assert facts["max_connections"] == server.MAX_CONNECTIONS


# ================= 源：FINS live 端点 =================


def _live_ctx(
    slot: str = "",
    transport: str = "tcp",
    dport: int = server.DEFAULT_PORT,
    first_op: Operation | None = None,
) -> live_endpoint.LiveContext:
    """一个指向环回的真拓扑形状：端点单测不建命名空间，只校选路与记账。"""
    topo = Topology(
        netns="icsgen-test",
        host_iface="ifinstest",
        device_iface="dfinstest",
        src_ip="127.0.0.1",
        dst_ip="127.0.0.1",
        mac_src="02:00:00:00:00:01",
        mac_dst="02:00:00:00:00:02",
    )
    spec = TransportSpec(kind=transport, dport=dport, src_ip="127.0.0.1", dst_ip="127.0.0.1")
    return live_endpoint.LiveContext(
        topology=topo,
        spec=spec,
        build=_live_build(transport),
        adapter=get_adapter("fins"),
        slot=slot,
        first_op=first_op,
    )


def _triggered(ctx: live_endpoint.LiveContext, name: str, tx: int = 1) -> tuple[bytes, dict]:
    """异常变体顶完之后真要发出去的那一帧，连同改动说明。"""
    moved, trigger = fins_endpoint._exception_trigger(_live_op(name, Variant.EXCEPTION), ctx)
    shape = str(trigger.get("frame") or "") if trigger else ""
    return fins_endpoint._trigger_frame(ctx, moved, shape or None), trigger


# ---- 选路与契约 ----


def test_the_endpoint_claims_both_carriers_and_nothing_else():
    endpoint = fins_endpoint.FinsEndpoint()
    assert (endpoint.protocol, tuple(endpoint.transports)) == ("fins", ("tcp", "udp"))
    assert endpoint.supports("tcp") is True and endpoint.supports("udp") is True
    assert endpoint.supports("l2") is False and endpoint.supports("serial") is False


def test_the_endpoint_is_registered_under_its_protocol_name():
    assert isinstance(live_endpoint.get_endpoint("fins"), fins_endpoint.FinsEndpoint)
    assert live_endpoint.require_endpoint("fins", "udp").protocol == "fins"
    with pytest.raises(live_endpoint.LiveUnavailableError, match="不覆盖传输"):
        live_endpoint.require_endpoint("fins", "l2")


def test_one_client_mechanism_needs_no_session_slot():
    """TCP 与 UDP 共用同一套客户端机制（只差套不套包装层），不给槽位。"""
    endpoint = fins_endpoint.FinsEndpoint()
    for kind in ("tcp", "udp"):
        spec = TransportSpec(kind=kind, dport=server.DEFAULT_PORT)
        assert live_endpoint.endpoint_slot(endpoint, _live_op("fins.read_memory"), spec) == ""


def test_the_capture_filter_narrows_by_address_and_port_only():
    """按协议内容筛会把 PLC 自己的 ACK / 握手 / 拆连挡在窗口外。"""
    endpoint = fins_endpoint.FinsEndpoint()
    tcp_ctx = _live_ctx(transport="tcp")
    expr = endpoint.bpf(None, tcp_ctx.topology, tcp_ctx.spec)
    assert f"tcp and port {server.DEFAULT_PORT}" in expr
    assert "host 127.0.0.1" in expr
    udp_ctx = _live_ctx(transport="udp")
    assert endpoint.bpf(None, udp_ctx.topology, udp_ctx.spec).startswith("udp and port")
    for name in ("omron", "fins"):
        assert name not in expr, "过滤器不能靠协议识别器收窄"


def test_no_operation_in_the_catalog_claims_an_illegal_function_code():
    """catalog 只有 normal / boundary / exception：illegal_fc 在 FINS 上没活干。"""
    catalog = get_catalog("fins")
    assert all("illegal_fc" not in entry.variants for entry in catalog.operations.values())


# ---- 异常触发表 ----

#: 顶完参数仍拿不到 catalog 声明的那个结束码的操作：端点 docstring 偏差 2
#: （本机时钟是真的，``month=13`` 只能让它判「参数不对」，凑不出「没有时钟」）
_TRIGGER_DEVIATIONS = {"fins.clock_write": 0x110C}


def test_a_normal_variant_is_not_touched_at_all():
    ctx = _live_ctx(transport="udp")
    op = _live_op("fins.read_memory", Variant.NORMAL, area=0x82, word=100)
    assert fins_endpoint._exception_trigger(op, ctx) == (op, None)


@pytest.mark.parametrize(
    "name", sorted(set(fins_endpoint._TRIGGERS) - set(_TRIGGER_DEVIATIONS))
)
def test_every_trigger_buys_the_refusal_the_catalog_declares(name):
    """触发表不能只停在 params 上：顶完得真让这台 CPU 拒绝，且结束码同形。

    合法变体先在这台设备上走一遍 —— 访问权、文件目录那几条要的是「本会话已经
    持有 / 目录里已经少了一个」，与 live 会话里的排布同一口径。
    """
    ctx = _live_ctx(transport="udp")
    state = server.PlcState()
    _ask(state, _plc_frame(name, "udp"))
    frame, trigger = _triggered(ctx, name)
    assert _end(_ask(state, frame)) == _end(
        ctx.adapter.build_response(_live_op(name, Variant.EXCEPTION), ctx.build).payload
    ), name
    assert "错误应答由设备产生" in trigger["reason"]


def test_the_clock_write_exception_can_only_reach_a_parameter_error():
    """偏差在案：catalog 说的 0x2303 是「没有时钟」，这台 CPU 的时钟是真的。"""
    ctx = _live_ctx(transport="udp")
    state = server.PlcState()
    _ask(state, _plc_frame("fins.clock_write", "udp"))
    frame, _trigger = _triggered(ctx, "fins.clock_write")
    assert _end(_ask(state, frame)) == _TRIGGER_DEVIATIONS["fins.clock_write"]
    expected = ctx.adapter.build_response(
        _live_op("fins.clock_write", Variant.EXCEPTION), ctx.build
    )
    assert _end(expected.payload) == 0x2303


@pytest.mark.parametrize("name", sorted(fins_endpoint._TRIGGERS))
def test_the_trigger_reports_the_value_the_frame_was_actually_built_with(name):
    """``from`` 取 catalog 缺省与场景参数合并后的那份，不是场景没写时的一片空白。"""
    ctx = _live_ctx(transport="udp")
    _moved, trigger = fins_endpoint._exception_trigger(
        _live_op(name, Variant.EXCEPTION, area=0x82, code=0x0001, unit=0), ctx
    )
    assert set(trigger["params"]) == set(fins_endpoint._TRIGGERS[name][0]), name
    for key, move in trigger["params"].items():
        assert move["from"] is not None, key
        assert move["from"] != move["to"], key


def test_a_pushed_area_actually_lands_in_the_request_bytes():
    ctx = _live_ctx(transport="udp")
    plain = _plc_frame("fins.read_memory", "udp", area=0x82)
    frame, _trigger = _triggered(ctx, "fins.read_memory")
    assert plain != frame
    # 裸消息的 data 就是命令数据：请求侧头一个字节是区域码
    assert bytes(framing.parse_frame(frame)["data"])[0] == fins_endpoint.UNKNOWN_AREA


@pytest.mark.parametrize("name", ["fins.status_read", "fins.clock_read"])
def test_an_operation_with_nothing_to_push_is_recorded_instead_of_invented(name):
    ctx = _live_ctx(transport="udp")
    op = _live_op(name, Variant.EXCEPTION)
    moved, trigger = fins_endpoint._exception_trigger(op, ctx)
    assert moved is op
    assert trigger["params"] == {}
    assert "没有可顶的参数" in trigger["reason"]
    assert "frame" not in trigger


def test_the_same_node_shape_rewrites_the_wrapper_not_the_params():
    """断链异常靠包装层那两个节点号相同，与消息层无关。"""
    ctx = _live_ctx(transport="tcp")
    frame, trigger = _triggered(ctx, "fins.tcp_release")
    assert trigger["frame"] == "same-node" and trigger["params"] == {}
    info = framing.parse_frame(frame)
    assert info["tcp_command"] == framing.TCP_CONNECTION_CONFIRM
    assert info["client"] == info["server"] == TCP_SERVER_NODE


def test_the_foreign_node_shape_moves_exactly_one_byte():
    """访问权按节点号记：只换 SA1，帧长与包装层长度字段照旧对得上。"""
    ctx = _live_ctx(transport="udp")
    plain = _plc_frame("fins.access_right_get", "udp")
    frame, trigger = _triggered(ctx, "fins.access_right_get")
    assert trigger["frame"] == "foreign-node"
    assert len(frame) == len(plain)
    assert sum(left != right for left, right in zip(frame, plain)) == 1
    assert framing.parse_frame(frame)["sa1"] == fins_endpoint.FOREIGN_NODE
    # 本会话先真把访问权拿在手里，「被别的设备占着」这条才有对象可指
    state = server.PlcState()
    _ask(state, plain)
    assert _end(_ask(state, frame)) == 0x3001


# ---- 帧事实 ----


def test_the_wrapper_side_facts_come_from_the_tcp_carrier_only():
    facts = fins_endpoint._frame_facts(_plc_frame("fins.read_memory", "tcp"))
    assert facts["wrapped"] is True
    assert facts["tcp_command_name"] == "Frame Send"
    # 命令 2 没有节点号尾巴（只有 0 / 1 / 6 有），编不出来也不能捕成有
    assert facts["client"] is None and facts["server"] is None
    assert facts["tcp_length"] == len(_plc_frame("fins.read_memory", "tcp")) - framing.TCP_BASE_LEN
    assert facts["service_name"] == "Memory Area Read"
    assert facts["is_response"] is False


def test_a_bare_message_has_no_wrapper_fields_to_report():
    facts = fins_endpoint._frame_facts(_plc_frame("fins.read_memory", "udp"))
    assert facts["wrapped"] is False
    for key in fins_endpoint._WRAPPED_KEYS:
        if key == "wrapped":
            continue
        assert facts[key] is None, key


def test_a_pure_wrapper_frame_has_no_service_code():
    frame = framing.build_tcp_control(
        framing.TCP_NODE_ADDRESS_REPLY, client=TCP_CLIENT_NODE, server=TCP_SERVER_NODE
    )
    facts = fins_endpoint._frame_facts(frame)
    assert facts["tcp_command_name"] == "Node Address Data Send (Server to Client)"
    assert "service" not in facts and "end_code" not in facts


def test_the_end_code_is_named_with_the_same_table_the_preview_uses():
    reply = _ask(server.PlcState(), _plc_frame("fins.read_memory", "udp", area=0xFF))
    facts = fins_endpoint._frame_facts(reply)
    assert facts["end_code"] == 0x1101
    assert facts["end_name"] == RESPONSE_CODES[0x1101]


def test_the_frame_facts_survive_bytes_they_cannot_parse():
    """畸形式样本本就是数据集的一部分：读到一帧怪东西不能抹掉整次生成。"""
    assert fins_endpoint._frame_facts(b"\x05d\x99") == {"unparsed": "056499"}


# ---- 偏差说明 ----


def test_explain_without_an_expected_frame_leaves_a_note():
    """本仓造不出预期字节（如拒收的裸消息）：留一句话，而不是造个假预期。"""
    observed = framing.build_response(0x0101, b"\x00\x00")
    explained = fins_endpoint.FinsEndpoint().explain("response", None, observed)
    assert explained == {
        "response_deviation": "本仓没有这一侧的预期字节，只记录链路上实际抓到的"
    }


def test_explain_says_nothing_when_nothing_was_observed():
    assert fins_endpoint.FinsEndpoint().explain("response", b"\x05d", None) == {}


def test_a_wrapper_command_difference_is_named_first():
    want = framing.build_tcp_control(
        framing.TCP_NODE_ADDRESS_REPLY, client=TCP_CLIENT_NODE, server=TCP_SERVER_NODE
    )
    got = framing.build_tcp_control(
        framing.TCP_CONNECTION_CONFIRM, client=TCP_CLIENT_NODE, server=TCP_SERVER_NODE
    )
    deviation = fins_endpoint.FinsEndpoint().explain("response", want, got)["response_deviation"]
    assert deviation.startswith("包装层命令不同：预期 Node Address Data Send (Server to Client)")
    assert "线上 Connection Confirmation" in deviation


def test_a_wrapper_error_is_blamed_on_the_connection_table():
    want = framing.build_tcp_control(
        framing.TCP_NODE_ADDRESS_REPLY, client=TCP_CLIENT_NODE, server=TCP_SERVER_NODE
    )
    got = framing.build_tcp_control(
        framing.TCP_NODE_ADDRESS_REPLY,
        error=0x00000020,
        client=TCP_CLIENT_NODE,
        server=TCP_SERVER_NODE,
    )
    deviation = fins_endpoint.FinsEndpoint().explain("response", want, got)["response_deviation"]
    assert deviation.startswith("包装层错误码不同：预期 0x00000000，线上 0x00000020")
    assert "连接表" in deviation


def test_a_different_service_code_is_named_not_dumped():
    want = framing.build_response(0x0101, b"\x00\x00")
    got = framing.build_response(0x0102, b"\x00\x00")
    explained = fins_endpoint.FinsEndpoint().explain("response", want, got)
    assert explained["response_service_matches"] is False
    assert explained["response_deviation"] == (
        "服务码不同：预期 Memory Area Read，线上 Memory Area Write"
    )


def test_the_node_number_echo_is_called_an_echo():
    """断链那一帧差的是包装层尾巴：把它说成「地址域镜像」会把人引向消息层。"""
    want = framing.build_tcp_control(
        framing.TCP_CONNECTION_CONFIRM, client=TCP_CLIENT_NODE, server=TCP_SERVER_NODE
    )
    got = framing.build_tcp_control(
        framing.TCP_CONNECTION_CONFIRM, client=TCP_SERVER_NODE, server=TCP_SERVER_NODE
    )
    explained = fins_endpoint.FinsEndpoint().explain("response", want, got)
    assert explained["response_head_matches"] is False
    assert explained["response_deviation"].startswith("包装层的节点号回显不同")
    assert "链路上那一份为准" in explained["response_deviation"]


def test_a_message_address_difference_is_reported_as_a_mirror():
    want = framing.build_response(0x0101, b"\x00\x00", sid=3)
    got = framing.build_response(0x0101, b"\x00\x00", sid=9)
    deviation = fins_endpoint.FinsEndpoint().explain("response", want, got)["response_deviation"]
    assert deviation.startswith("消息层的地址域不同")
    assert "应答的地址域是请求的镜像" in deviation


def test_an_accepted_request_is_called_accepted():
    """没有可顶参数的操作：设备回 0x0000 开比「结束码不同」有用。"""
    want = framing.build_response(0x0601, b"\x03\x03")
    got = framing.build_response(0x0601, b"\x00\x00")
    deviation = fins_endpoint.FinsEndpoint().explain("response", want, got)["response_deviation"]
    assert deviation.startswith("结束码不同：预期 0x0303")
    assert "这台 CPU 受理了" in deviation


def test_a_different_end_code_names_both_sides_with_the_response_table():
    want = framing.build_response(0x2302, b"\x23\x03")
    got = framing.build_response(0x2302, b"\x11\x0C")
    deviation = fins_endpoint.FinsEndpoint().explain("response", want, got)["response_deviation"]
    assert "预期 0x2303（No clock exists）" in deviation
    assert "线上 0x110C（An incorrect parameter code has been specified）" in deviation
    assert "以链路上的那份为准" in deviation


def test_a_length_difference_is_blamed_on_the_counter():
    want = framing.build_response(0x0101, b"\x00\x00" + b"\xcc" * 8)
    got = framing.build_response(0x0101, b"\x00\x00" + b"\xcc" * 4)
    deviation = fins_endpoint.FinsEndpoint().explain("response", want, got)["response_deviation"]
    assert deviation.startswith("结束码一致而命令数据长度不同：预期 10 字节，线上 6 字节")
    assert "计数器" in deviation


def test_same_length_different_content_is_left_to_the_device_table():
    want = framing.build_response(0x0101, b"\x00\x00\x01\x01")
    got = framing.build_response(0x0101, b"\x00\x00\x0c\x00")
    deviation = fins_endpoint.FinsEndpoint().explain("response", want, got)["response_deviation"]
    assert deviation.startswith("结束码与长度一致而内容不同")
    assert "Memory Area Read" in deviation


def test_bytes_the_parser_does_not_know_are_compared_whole():
    """包装层长度与实际报文对不上：分帧都不可信，只能整帧比。"""
    lying = framing.wrap_tcp(b"\x00" * 14, command=framing.TCP_FRAME_SEND)[:20]
    deviation = fins_endpoint.FinsEndpoint().explain(
        "request", framing.build_request(0x0101, b"\x82"), lying
    )["request_deviation"]
    assert deviation == "有一侧不是本仓认得的 FINS 帧，只能整帧比"


def test_a_bare_message_pair_is_compared_on_the_message_layer():
    """UDP 没有包装层：一堆 ``None`` 相比恒真，得退到只比消息层。"""
    want = fins_endpoint._frame_facts(framing.build_response(0x0101, b"\x00\x00", sid=3))
    other = fins_endpoint._frame_facts(framing.build_response(0x0101, b"\x00\x00", sid=9))
    assert want["client"] is None and other["server"] is None
    assert fins_endpoint._head_equal(want, want) is True
    assert fins_endpoint._head_equal(want, other) is False


def test_the_deviation_facts_are_json_serialisable():
    """这些事实要进 ``manifest.json``：转不成 JSON 就写不出去。"""
    want = framing.build_response(0x0101, b"\x00\x00" + b"\xcc" * 4)
    got = framing.build_response(0x0101, b"\x11\x01")
    dumped = json.loads(json.dumps(fins_endpoint.FinsEndpoint().explain("response", want, got)))
    assert dumped["response_observed"]["end_name"] == RESPONSE_CODES[0x1101]
    assert dumped["response_deviation"]


# ---- 主站客户端 ----


class _FakeSock:
    """只记写了什么、按脚本回字节：这一侧要校的是端点怎么走这一问一答。"""

    def __init__(self, replies=(), error=None):
        self.written: list[bytes] = []
        self._replies = list(replies)
        self._error = error

    def sendall(self, data):
        self.written.append(data)

    def send(self, data):
        self.written.append(data)

    def recv(self, _size):
        if self._error is not None:
            raise self._error
        assert self._replies, "本例不该再收"
        return self._replies.pop(0)

    def recvfrom(self, _size):
        return self.recv(_size), ("127.0.0.1", server.DEFAULT_PORT)

    def setsockopt(self, *args):
        pass

    def shutdown(self, _how):
        pass

    def close(self):
        pass


def _fake_client(transport: str = "tcp", sock: _FakeSock | None = None):
    """一个已经「连上」的主站客户端：不真开套接字，只看它怎么走这一问一答。"""
    ctx = _live_ctx(transport=transport)
    client = fins_endpoint._FinsClient(ctx)
    client._sock = sock or _FakeSock()
    return client, client._sock


def test_driving_before_open_says_the_session_is_not_up_yet():
    endpoint = fins_endpoint.FinsEndpoint()
    with pytest.raises(live_endpoint.LiveUnavailableError, match="还没建立"):
        endpoint.drive(_live_op("fins.read_memory"), _live_ctx())


def test_exchanging_before_connecting_says_the_same():
    client = fins_endpoint._FinsClient(_live_ctx())
    with pytest.raises(live_endpoint.LiveUnavailableError, match="还没建立"):
        client.exchange(_live_op("fins.read_memory"), client.ctx)


def test_reserving_a_link_before_connect_is_refused():
    client = fins_endpoint._FinsClient(_live_ctx())
    with pytest.raises(live_endpoint.LiveUnavailableError, match="先 connect"):
        client.reserve_link()


def test_the_client_puts_our_own_bytes_on_the_wire():
    """live 会话里的请求就是本仓 codec 那一份字节 —— 抓包窗口看到的必须同字。"""
    ctx = _live_ctx(transport="tcp")
    op = _live_op("fins.read_memory", word=0, count=4)
    answer = ctx.adapter.build_response(op, ctx.build).payload
    client, sock = _fake_client("tcp", _FakeSock([answer]))
    result = client.exchange(op, ctx)
    assert sock.written == [result.request]
    assert result.request == ctx.adapter.build(op, ctx.build).payload
    assert result.metadata["live_level"] == "codec"
    assert result.metadata["transport"] == "tcp"
    assert result.metadata["response_end_code"] == server.NORMAL
    assert result.metadata["response_is_response"] is True


def test_the_udp_carrier_sends_one_datagram_and_reads_one():
    ctx = _live_ctx(transport="udp")
    op = _live_op("fins.status_read")
    answer = ctx.adapter.build_response(op, ctx.build).payload
    client, sock = _fake_client("udp", _FakeSock([answer]))
    result = client.exchange(op, ctx)
    assert sock.written == [ctx.adapter.build(op, ctx.build).payload]
    assert result.metadata["transport"] == "udp"
    assert result.metadata["response_wrapped"] is False


def test_the_exception_trigger_is_recorded_on_the_metadata():
    ctx = _live_ctx(transport="udp")
    op = _live_op("fins.read_memory", Variant.EXCEPTION)
    answer = ctx.adapter.build_response(op, ctx.build).payload
    client, _sock = _fake_client("udp", _FakeSock([answer]))
    result = client.exchange(op, ctx)
    assert result.metadata["exception_trigger"]["params"]["area"]["to"] == 0xFF
    assert result.metadata["response_end_code"] == server.CODE_AREA


def test_an_operation_that_should_not_be_answered_is_not_waited_for():
    """``expect_response: false`` 的操作不能拿 RESPONSE_TIMEOUT 去堵会话。"""
    client, _sock = _fake_client("tcp", _FakeSock(error=AssertionError("不该等应答")))
    op = Operation(op="fins.read_memory", variant=Variant.NORMAL, params={}, expect_response=False)
    result = client.exchange(op, client.ctx)
    assert result.metadata.get("server_silent") is None
    assert "response_end_code" not in result.metadata


def test_a_silent_plc_is_recorded_without_losing_the_request():
    """等满上限就是这台 CPU 对这一帧不回话，而不是链路慢。"""
    client, sock = _fake_client("tcp", _FakeSock(error=TimeoutError("timed out")))
    result = client.exchange(_live_op("fins.read_memory"), client.ctx)
    assert result.request == sock.written[0]
    assert result.metadata["server_silent"] is True
    assert "没给出可解析的应答" in result.note


def test_a_peer_that_hangs_up_is_recorded_the_same_way():
    client, _sock = _fake_client("tcp", _FakeSock([b""]))
    result = client.exchange(_live_op("fins.read_memory"), client.ctx)
    assert result.metadata["server_silent"] is True
    assert "连接被对端关闭" in result.note


def test_the_read_stops_at_the_wrapper_length_boundary():
    """一次写进流里的两帧得切成两帧：不分好就会把两次交互读成一次。"""
    ctx = _live_ctx(transport="tcp")
    first = ctx.adapter.build_response(_live_op("fins.read_memory"), ctx.build).payload
    second = framing.build_tcp_control(
        framing.TCP_NODE_ADDRESS_REPLY, client=TCP_CLIENT_NODE, server=TCP_SERVER_NODE
    )
    client, _sock = _fake_client("tcp", _FakeSock([first[:6], first[6:] + second[:4], second[4:]]))
    assert client._recv() == first


def test_reserve_link_asks_for_a_node_number_before_the_window():
    """0x00000020 靠窗口之前真开一条链接：那一帧得是命令 0。"""
    reply = framing.build_tcp_control(
        framing.TCP_NODE_ADDRESS_REPLY, client=TCP_CLIENT_NODE, server=TCP_SERVER_NODE
    )
    client, sock = _fake_client("tcp", _FakeSock([reply]))
    client.reserve_link()
    info = framing.parse_frame(sock.written[0])
    assert info["tcp_command"] == framing.TCP_NODE_ADDRESS_SEND
    assert info["client"] == 0
    assert len(sock.written) == 1, "占位那一帧不该再发第二遍"


def test_the_client_close_is_idempotent():
    client, _sock = _fake_client("tcp")
    client.close()
    client.close()


def test_endpoint_close_without_open_is_harmless():
    fins_endpoint.FinsEndpoint().close()


def test_a_dead_port_names_the_address_that_was_tried():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    dead = probe.getsockname()[1]
    probe.close()
    client = fins_endpoint._FinsClient(_live_ctx(dport=dead))
    with pytest.raises(live_endpoint.LiveUnavailableError, match=f"连不上 127.0.0.1:{dead}"):
        client.connect()


# ---- 设备侧与整会话 ----


def test_the_device_server_only_listens_on_the_carrier_the_scene_asks_for():
    """场景说 TCP，UDP 那一边就不该有人接（否则窗口里会多出本仓没发的帧）。"""
    config = live_endpoint.DeviceConfig(
        protocol="fins", transport="tcp", listen_ip="127.0.0.1", peer_ip="127.0.0.1",
        port=server.DEFAULT_PORT,
    )
    device = fins_endpoint.FinsEndpoint().make_server(config)
    device.start()
    try:
        described = device.describe()
        assert described["backend"] == "icsgen 自研"
        assert described["transports"] == ["tcp"]
        assert described["tcp_port"] == described["udp_port"] == server.DEFAULT_PORT
        assert described["server_node"] == TCP_SERVER_NODE
        with socket.create_connection(("127.0.0.1", described["tcp_port"]), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(_plc_frame("fins.read_memory", "tcp"))
            facts = fins_endpoint._frame_facts(_recv_frame(sock))
        assert facts["end_code"] == server.NORMAL
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.settimeout(0.4)
        probe.sendto(_plc_frame("fins.read_memory", "udp"), ("127.0.0.1", server.DEFAULT_PORT))
        with pytest.raises((TimeoutError, ConnectionRefusedError)):
            probe.recvfrom(64)
        probe.close()
    finally:
        device.stop()


def test_an_unsupported_carrier_falls_back_to_listening_on_both():
    config = live_endpoint.DeviceConfig(
        protocol="fins", transport="serial", listen_ip="127.0.0.1", peer_ip="127.0.0.1",
        port=server.DEFAULT_PORT,
    )
    device = fins_endpoint.FinsLiveServer(config)
    device.start()
    try:
        described = device.describe()
        assert described["transports"] == ["tcp", "udp"]
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.settimeout(3.0)
        probe.sendto(_plc_frame("fins.status_read", "udp"), ("127.0.0.1", described["udp_port"]))
        data, _peer = probe.recvfrom(4096)
        probe.close()
        assert fins_endpoint._frame_facts(data)["end_code"] == server.NORMAL
    finally:
        device.stop()


def test_a_whole_live_session_round_trips_over_tcp():
    """open → drive → close 走一遍真 TCP：不建命名空间也能跑完整条客户端路。"""
    plc = _start_plc("tcp")
    ctx = _live_ctx(transport="tcp", dport=plc.port)
    endpoint = fins_endpoint.FinsEndpoint()
    try:
        endpoint.open(ctx)
        op = _live_op("fins.read_memory", word=0, count=4)
        result = endpoint.drive(op, ctx)
        assert result.request == ctx.adapter.build(op, ctx.build).payload
        assert result.metadata["response_wrapped"] is True
        assert result.metadata["response_end_code"] == server.NORMAL
        assert result.metadata["response_body_length"] == 2 + 2 * 4
        assert result.metadata["response_icf"] == framing.ICF_RESPONSE
        moved = endpoint.drive(_live_op("fins.read_memory", Variant.EXCEPTION), ctx)
        assert moved.metadata["response_end_code"] == server.CODE_AREA
    finally:
        endpoint.close()
        plc.stop()


def test_a_whole_live_session_round_trips_over_udp():
    plc = _start_plc("udp")
    ctx = _live_ctx(transport="udp", dport=plc.port)
    endpoint = fins_endpoint.FinsEndpoint()
    try:
        endpoint.open(ctx)
        result = endpoint.drive(_live_op("fins.read_memory", word=0, count=4), ctx)
        assert result.metadata["response_wrapped"] is False
        assert result.metadata["response_end_code"] == server.NORMAL
        assert result.metadata["response_body_length"] == 2 + 2 * 4
        refused = endpoint.drive(_live_op("fins.program_read", Variant.EXCEPTION), ctx)
        assert refused.metadata["response_end_code"] == server.CODE_PROGRAM
    finally:
        endpoint.close()
        plc.stop()


def test_the_link_full_exception_needs_a_real_link_before_the_window():
    """会话开起来时先占住那一格，否则 tcp_connect 的异常变体只会拿到 0。"""
    plc = _start_plc("tcp")
    ctx = _live_ctx(
        transport="tcp",
        dport=plc.port,
        first_op=_live_op("fins.tcp_connect", Variant.EXCEPTION),
    )
    endpoint = fins_endpoint.FinsEndpoint()
    try:
        endpoint.open(ctx)
        assert plc.describe()["links"] == 1
        result = endpoint.drive(_live_op("fins.tcp_connect", Variant.EXCEPTION), ctx)
        assert result.metadata["response_tcp_error"] == 0x00000020
        assert result.metadata["response_tcp_command_name"] == (
            "Node Address Data Send (Server to Client)"
        )
    finally:
        endpoint.close()
        plc.stop()


def test_without_that_pre_window_link_the_same_frame_just_succeeds():
    plc = _start_plc("tcp")
    ctx = _live_ctx(transport="tcp", dport=plc.port)
    endpoint = fins_endpoint.FinsEndpoint()
    try:
        endpoint.open(ctx)
        assert plc.describe()["links"] == 0, "合法会话不该先去占连接表"
        result = endpoint.drive(_live_op("fins.tcp_connect", Variant.EXCEPTION), ctx)
        assert result.metadata["response_tcp_error"] == 0x00000000
    finally:
        endpoint.close()
        plc.stop()
