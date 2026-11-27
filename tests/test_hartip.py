"""HART IP 单元测试合集：framing / catalog / adapter / inspect。"""

from __future__ import annotations

from __future__ import annotations
import glob
import json
import pytest
import socket
import threading
import tomllib
from collections import Counter
from pathlib import Path
from scapy.all import IP, TCP, UDP, rdpcap
from icsgen.protocols.hartip import framing
from dataclasses import dataclass, field, replace
from icsgen.codec.encoder import encode
from icsgen.codec.fields import FIELD_SIZES
from icsgen.protocols.base import BuildContext, ProtocolFrame
from icsgen.protocols.hartip import server
from icsgen.protocols.hartip.adapter import CATALOG_PATH, DEFAULT_EXCEPTION_CODE, DEFAULT_UNIQUE_ADDRESS, EXCEPTION_CODES, POLLING_ADDRESS_LIMIT, SESSION_EXCEPTION_ERRORS, UNSOLICITED_OPERATIONS, load_hartip_adapter, DEFAULT_SESSION_ERROR, POLLING_FALLBACK_ADDRESS, TRANSACTION_MASK, HartipAdapter
from icsgen.protocols.hartip.inspect import ERROR_CODES, MESSAGE_IDS, MESSAGE_TYPES, ADDRESS_TYPES, FRAME_TYPES, HOST_TYPES, PHYSICAL_LAYERS, inspect_frame
from icsgen.protocols.hartip.layouts import LAYOUTS, get_layout
from icsgen.protocols.registry import get_catalog, get_protocol, get_adapter
from icsgen.live import endpoint as live_endpoint
from icsgen.live.endpoints import hartip as hartip_endpoint
from icsgen.live.topology import Topology
from icsgen.spec.model import Operation, Variant
from icsgen.spec.catalog import OperationEntry
from icsgen.transport.spec import TransportSpec


# ================= 源：tests/test_hartip_framing.py =================

ROOT = Path(__file__).resolve().parents[1]

DATASETS = ROOT / "datasets" / "pcap-samples"

#: 参与真帧对拍的抓包：一次完整会话 + dissector 的覆盖样本
CAPTURE_GLOBS = (
    "hart/**/*.pcap",
    "wireshark-tests/hartip_coverage.pcap",
)

#: 真帧条数下限（实测 190 条 5094 载荷）
MIN_REAL_PAYLOADS = 180

#: 三种体的会话层报文整帧长度
EMPTY_BODY = 8

SESSION_INITIATE_FRAME = 13

ERROR_FRAME = 9

#: 真帧里本仓解析器**解不出来**的 14 条：(载荷 hex, 报错关键词)。
#: 1 条是 TCP 重组的续传分片（6 个 0x00，不是报文开头），2 条是覆盖样本的
#: TCP 段里并进来的多条报文（开头就不是 HART-IP 的头），其余 11 条是
#: dissectors 故意做坏的帧 —— tshark 对其中一部分照旧念字段、不报任何
#: expert，本仓一律拒绝（见模块 docstring 的第三条口径）。
MALFORMED_REAL_PAYLOADS: tuple[tuple[str, str], ...] = (
    ("000000000000", "HART-IP 头过短"),
    ("01000300002a000effff82010203", "透明段不完整：分隔符之后需要 7 字节，实际 3 字节"),
    ("01000300002b000cffffffff", "透明段只有前导"),
    ("01000300002c000aff02", "透明段不完整：分隔符之后需要 3 字节，实际 0 字节"),
    ("01000300002d000bff0205", "透明段不完整：分隔符之后需要 3 字节，实际 1 字节"),
    ("01000300002e000cff020501", "透明段不完整：分隔符之后需要 3 字节，实际 2 字节"),
    ("01000300002f000dff02050100", "word_count 撒谎：声明 0 字节数据"),
    ("01010300002f000dff06050102", "word_count 撒谎：声明 2 字节数据"),
    ("01010300002f000eff0605010200", "word_count 撒谎：声明 2 字节数据"),
    ("01010300002f000fff060501020040", "word_count 撒谎：声明 2 字节数据"),
    ("0100030000300008", "Pass Through 的体为空"),
    ("010103000035005dffffff", "msg_length 撒谎：声明 93 字节"),
    (
        "ffff862612345678094700408000012741a40000c001012741ac0000c002012741b40000c0"
        "03012741bc0000c004012741",
        "msg_length 撒谎：声明 22136 字节",
    ),
    (
        "c40000c005012741cc0000c006012741d40000c007012741dc0000c006fba860ec0100020000360008",
        "msg_length 撒谎：声明 10049 字节",
    ),
)

#: 真帧里 XOR 校验和**错**的那一条（覆盖样本里故意做坏的位）。它是本仓
#: 判得出、tshark 判不出的唯一一类故障，所以必须有真帧先例可对。
REAL_BAD_CHECKSUM = "01010300002f0010ff060501020040cc"

#: 真帧里带尾填充的两条：(载荷 hex 前缀, 声明长度, 实际长度)
REAL_TRAILING = (
    ("0100020000310008", 8, 47),
    ("010103000015002e", 46, 54),
)

#: 真帧里 Keep Alive / Session Close **带体**的三条：tshark 给
#: Warning/Unexpected message body，本仓记在 `unexpected_body` 标志上
REAL_UNEXPECTED_BODY = (
    "010102000003000a0001",
    "010202000004000942",
    "010101000037000900",
)

#: 真帧透明段的分隔符取值 → 地址类型（覆盖位域的每一种真实组合）
REAL_DELIMITERS: dict[int, int] = {
    0x01: framing.ADDRESS_POLLING,  # BACK 发布
    0x02: framing.ADDRESS_POLLING,  # STX 请求
    0x06: framing.ADDRESS_POLLING,  # ACK 应答
    0x0A: framing.ADDRESS_POLLING,  # STX + 同步 PSK
    0x22: framing.ADDRESS_POLLING,  # STX + 1 个扩展字节
    0x62: framing.ADDRESS_POLLING,  # STX + 3 个扩展字节
    0x81: framing.ADDRESS_UNIQUE,  # BACK 发布 + 唯一地址
    0x82: framing.ADDRESS_UNIQUE,
    0x86: framing.ADDRESS_UNIQUE,
    0xC2: framing.ADDRESS_UNIQUE,  # STX + 2 个扩展字节
}

def _capture_files() -> list[Path]:
    paths = {
        Path(match)
        for pattern in CAPTURE_GLOBS
        for match in glob.glob(str(DATASETS / pattern), recursive=True)
    }
    return sorted(paths)

def _real_payloads() -> list[bytes]:
    """5094 端口上的应用层载荷（UDP 与 TCP 两种载体都要）。

    ⚠️ 端口过滤按「任一端是 5094」算：真会话里设备的应答是从 5094 **发出**
    的，只查目的端口会漏掉全部应答 —— 而应答才是透明段字段的主体。
    """
    payloads: list[bytes] = []
    for path in _capture_files():
        for packet in rdpcap(str(path)):
            if IP not in packet:
                continue
            for layer in (UDP, TCP):
                if layer not in packet:
                    continue
                port = packet[layer]
                if 5094 not in (port.sport, port.dport):
                    continue
                blob = bytes(port.payload)
                if blob:
                    payloads.append(blob)
    return payloads

@pytest.fixture(scope="module")
def real_payloads() -> list[bytes]:
    return _real_payloads()

@pytest.fixture(scope="module")
def real_frames() -> list[tuple[bytes, dict]]:
    """真帧里能解出来的那些：(载荷, 解析结果)。"""
    out: list[tuple[bytes, dict]] = []
    for blob in _real_payloads():
        try:
            out.append((blob, framing.parse_frame(blob)))
        except ValueError:
            continue
    return out

def _pass_through_request(**kwargs: object) -> bytes:
    """造一帧带透明段的 Pass Through 请求，旋钮全部透传给 `framing`。"""
    body = framing.build_pass_through(**kwargs)  # type: ignore[arg-type]
    return framing.build_frame(framing.TYPE_REQUEST, framing.ID_PASS_THROUGH, body)

def test_header_is_eight_bytes_of_big_endian_self_description():
    frame = framing.build_frame(
        framing.TYPE_REQUEST, framing.ID_KEEP_ALIVE, transaction_id=0x1234
    )
    assert frame[:4] == bytes(
        [framing.VERSION, framing.TYPE_REQUEST, framing.ID_KEEP_ALIVE, 0x00]
    )
    assert frame[framing.TRANSACTION_OFFSET : framing.TRANSACTION_OFFSET + 2] == b"\x12\x34"
    assert frame[framing.LENGTH_OFFSET : framing.LENGTH_OFFSET + 2] == b"\x00\x08"
    assert framing.HEADER_LEN == 8 and framing.VERSION == 1

@pytest.mark.parametrize(
    ("body_len", "expected"),
    [(0, EMPTY_BODY), (1, ERROR_FRAME), (5, SESSION_INITIATE_FRAME), (37, 45)],
)
def test_msg_length_counts_the_whole_frame_including_the_head(body_len: int, expected: int):
    """⚠️ `msg_length` = 头 + 体，不是净荷长度（模块 docstring 第一条口径）。"""
    frame = framing.build_frame(
        framing.TYPE_REQUEST, framing.ID_PASS_THROUGH, bytes(body_len)
    )
    assert len(frame) == expected
    assert int.from_bytes(frame[framing.LENGTH_OFFSET : framing.LENGTH_OFFSET + 2], "big") == (
        framing.HEADER_LEN + body_len
    ) == expected

def test_a_frame_too_long_for_the_length_field_is_refused():
    with pytest.raises(ValueError, match="超出 msg_length 的 2 字节值域"):
        framing.build_frame(framing.TYPE_REQUEST, framing.ID_PASS_THROUGH, bytes(0xFFF9))

def test_head_fields_come_back_in_order():
    frame = framing.build_frame(
        framing.TYPE_PUBLISH,
        framing.ID_SESSION_INITIATE,
        bytes(5),
        transaction_id=0xABCD,
        status=0x09,
    )
    parsed = framing.parse_frame(frame)
    assert parsed["version"] == framing.VERSION
    assert [parsed[key] for key in ("message_type", "message_id", "status")] == [2, 0, 0x09]
    assert parsed["transaction_id"] == 0xABCD
    assert parsed["msg_length"] == SESSION_INITIATE_FRAME
    assert parsed["is_error"] is False and parsed["is_response"] is True

def test_both_error_encodings_are_recognised_as_errors():
    """message_type 3 与 15 语义相同、编码不同，解析器一视同仁。"""
    for message_type in (framing.TYPE_ERROR, framing.TYPE_ERROR_LEGACY):
        parsed = framing.parse_frame(
            framing.build_error(
                framing.ID_PASS_THROUGH, 0x02, 0x0001, message_type=message_type
            )
        )
        assert parsed["message_type"] == message_type
        assert parsed["is_error"] is True
        assert parsed["error_code"] == 0x02
        assert parsed["msg_length"] == ERROR_FRAME

@pytest.mark.parametrize(
    ("message_type", "is_response"),
    [
        (framing.TYPE_REQUEST, False),
        (framing.TYPE_RESPONSE, True),
        (framing.TYPE_PUBLISH, True),
        (framing.TYPE_ERROR, False),
    ],
)
def test_publish_and_response_are_reads_while_request_and_error_are_not(
    message_type: int, is_response: bool
):
    frame = framing.build_frame(message_type, framing.ID_KEEP_ALIVE)
    assert framing.parse_frame(frame)["is_response"] is is_response

def test_a_declaration_larger_than_the_bytes_is_refused():
    """声明大于可读：tshark 给 Malformed，本仓直接拒绝。"""
    frame = bytearray(framing.build_frame(framing.TYPE_REQUEST, framing.ID_KEEP_ALIVE))
    frame[framing.LENGTH_OFFSET : framing.LENGTH_OFFSET + 2] = b"\x00\x20"
    with pytest.raises(ValueError, match="msg_length 撒谎：声明 32 字节，实际只有 8 字节"):
        framing.parse_frame(bytes(frame))

@pytest.mark.parametrize("declared", (0, 1, 7))
def test_a_declaration_shorter_than_the_head_fails_loudly_not_by_index(declared: int):
    """⚠️ 声明 < 8 时帧会被截到头部之下；这里必须报 ValueError 而不是
    IndexError —— 调用方（inspect、变异白名单）只把 ValueError 降级成
    「这一帧不是 HART-IP」，越界下标会直接拖垮 CLI。"""
    frame = bytearray(framing.build_frame(framing.TYPE_REQUEST, framing.ID_KEEP_ALIVE))
    frame[framing.LENGTH_OFFSET : framing.LENGTH_OFFSET + 2] = declared.to_bytes(2, "big")
    with pytest.raises(ValueError, match=f"不足 {framing.HEADER_LEN} 字节的头"):
        framing.parse_frame(bytes(frame))

def test_trailing_padding_is_reported_not_rejected():
    """声明小于实际是真实设备的填充行为：读声明、留尾、不报错。"""
    frame = framing.build_frame(framing.TYPE_REQUEST, framing.ID_KEEP_ALIVE) + bytes(5)
    parsed = framing.parse_frame(frame)
    assert parsed["msg_length"] == EMPTY_BODY
    assert parsed["trailing"] == 5
    assert parsed["message_id"] == framing.ID_KEEP_ALIVE

def test_bytes_outside_the_declaration_are_never_parsed():
    """声明之外的字节不参与任何字段计算 —— 填了垃圾也不能读出来。"""
    frame = (
        framing.build_frame(framing.TYPE_REQUEST, framing.ID_SESSION_INITIATE, bytes(5))
        + b"\xff\xff\xff\xff\xff"
    )
    parsed = framing.parse_frame(frame)
    assert parsed["trailing"] == 5
    assert parsed["host_type"] == 0
    assert parsed["inactivity_close_timer"] == 0

@pytest.mark.parametrize("blob", (b"", b"\x01\x00\x03", bytes(7)))
def test_a_payload_shorter_than_the_head_is_refused(blob: bytes):
    with pytest.raises(ValueError, match="HART-IP 头过短"):
        framing.parse_frame(blob)

def test_session_initiate_body_is_master_type_plus_timer():
    frame = framing.build_session_initiate(0x0002, inactivity_close_timer=30000)
    parsed = framing.parse_frame(frame)
    assert len(frame) == SESSION_INITIATE_FRAME
    assert parsed["message_id"] == framing.ID_SESSION_INITIATE
    assert parsed["host_type"] == framing.HOST_PRIMARY
    assert parsed["inactivity_close_timer"] == 30000
    assert frame[8:] == b"\x01\x00\x00\x75\x30"  # 真帧请求里的 30000 ms

def test_a_secondary_host_is_a_legal_session_initiate():
    parsed = framing.parse_frame(
        framing.build_session_initiate(
            0x0002, host_type=framing.HOST_SECONDARY, inactivity_close_timer=60000
        )
    )
    assert parsed["host_type"] == framing.HOST_SECONDARY
    assert parsed["inactivity_close_timer"] == 60000

@pytest.mark.parametrize("body_len", (1, 2, 3, 4, 6, 7))
def test_a_session_initiate_body_of_any_other_length_yields_no_session_fields(
    body_len: int,
):
    """⚠️ 体不正好 5 字节时 tshark 退化成一段 `Message Data`，会话字段就
    念不出来了 —— 本仓同口径：不报错，但 `host_type` 与定时器都给 None。"""
    parsed = framing.parse_frame(
        framing.build_frame(
            framing.TYPE_REQUEST, framing.ID_SESSION_INITIATE, bytes(body_len)
        )
    )
    assert parsed["host_type"] is None
    assert parsed["inactivity_close_timer"] is None
    assert parsed["has_transparent"] is False

@pytest.mark.parametrize(
    ("message_id", "name"),
    [(framing.ID_SESSION_CLOSE, "Session Close"), (framing.ID_KEEP_ALIVE, "Keep Alive")],
)
def test_empty_body_session_messages_are_eight_bytes(message_id: int, name: str):
    frame = framing.build_session_message(message_id, 0x0003)
    parsed = framing.parse_frame(frame)
    assert len(frame) == EMPTY_BODY, name
    assert parsed["msg_length"] == EMPTY_BODY
    assert parsed["unexpected_body"] is False
    assert parsed["has_transparent"] is False

@pytest.mark.parametrize("message_id", (framing.ID_SESSION_CLOSE, framing.ID_KEEP_ALIVE))
def test_a_body_on_an_empty_body_message_is_flagged_not_rejected(message_id: int):
    """带体的保活 / 关会话：本仓不造，但别人的包要能念出「这里带了意外体」。"""
    parsed = framing.parse_frame(
        framing.build_frame(framing.TYPE_RESPONSE, message_id, b"\x00\x01")
    )
    assert parsed["unexpected_body"] is True
    assert parsed["msg_length"] == 10

def test_error_message_points_back_at_the_failed_message():
    """`message_id` 回指失败的那条报文，tshark 才念得出是哪一层的错误。"""
    for message_id in (
        framing.ID_SESSION_INITIATE,
        framing.ID_SESSION_CLOSE,
        framing.ID_KEEP_ALIVE,
        framing.ID_PASS_THROUGH,
    ):
        for error_code in (
            framing.ERROR_SESSION_CLOSED,
            framing.ERROR_PRIMARY_UNAVAILABLE,
            framing.ERROR_SERVICE_UNAVAILABLE,
        ):
            parsed = framing.parse_frame(framing.build_error(message_id, error_code, 0x0004))
            assert (parsed["message_id"], parsed["error_code"]) == (message_id, error_code)

def test_an_error_message_without_its_body_has_no_error_code():
    parsed = framing.parse_frame(
        framing.build_frame(framing.TYPE_ERROR, framing.ID_SESSION_INITIATE)
    )
    assert parsed["is_error"] is True
    assert parsed["error_code"] is None

@pytest.mark.parametrize(
    ("frame_type", "physical_layer", "expansion_count", "address_type", "expected"),
    [
        # 真帧的三种主力分隔符：请求 STX + 唯一地址、应答 ACK + 唯一地址、
        # 突发发布 BACK + 轮询地址
        (framing.FRAME_TYPE_STX, 0, 0, framing.ADDRESS_UNIQUE, 0x82),
        (framing.FRAME_TYPE_ACK, 0, 0, framing.ADDRESS_UNIQUE, 0x86),
        (framing.FRAME_TYPE_BACK, 0, 0, framing.ADDRESS_POLLING, 0x01),
        # 真帧里另外三种带标志位的：同步 PSK、1 个扩展、3 个扩展
        (framing.FRAME_TYPE_STX, framing.PHYSICAL_SYNC, 0, framing.ADDRESS_POLLING, 0x0A),
        (framing.FRAME_TYPE_STX, 0, 1, framing.ADDRESS_POLLING, 0x22),
        (framing.FRAME_TYPE_STX, 0, 3, framing.ADDRESS_POLLING, 0x62),
        (framing.FRAME_TYPE_STX, 0, 2, framing.ADDRESS_UNIQUE, 0xC2),
    ],
)
def test_delimiter_bit_layout_is_what_tshark_reads(
    frame_type: int,
    physical_layer: int,
    expansion_count: int,
    address_type: int,
    expected: int,
):
    """bits2-0 帧类型、bit3 物理层、bits6-5 扩展字节数、bit7 地址类型。

    ⚠️ 扩展那两位容易错写成 bits5-4：实测依据是把 `expansion_count` 连取
    0..3 跑一遍 tshark，`hart_ip.pt.delimiter.number_of_expansion_bytes`
    对 0x86/0xA6/0xC6/0xE6 依次读成 0/1/2/3 —— 期望值里的 0x22 / 0x62 /
    0xC2 多出那些 0x20 的倍数，就是这两位踩在 bit6-bit5 上的证据。
    误写成 bits5-4 时本仓依然自产自解（两边用同一个错位置），但 tshark
    会把这些帧念成「0 个扩展字节」，后面的命令号跟着错位。
    """
    assert framing.build_delimiter(
        frame_type,
        physical_layer=physical_layer,
        expansion_count=expansion_count,
        address_type=address_type,
    ) == expected

def test_delimiter_refuses_more_than_three_expansion_bytes():
    with pytest.raises(ValueError, match="扩展字节数最多 3，收到 4"):
        framing.build_delimiter(framing.FRAME_TYPE_STX, expansion_count=4)

def test_pass_through_fields_drift_with_preambles_and_address_width():
    """⚠️ 命令号 / 地址 / 校验和的偏移随前导个数、地址宽度与扩展字节数漂移
    —— 固定偏移装不下这个分岔，变异白名单因此必须按帧解析（`mutation.py`）。

    每行是 (旋钮, 请求侧命令数据, 地址偏移, 命令偏移, 校验和偏移)。
    """
    cases = [
        # 唯一地址、无前导无扩展：本仓透明段的缺省形状
        ({"address_type": framing.ADDRESS_UNIQUE, "address": 0x264E0000D2}, 9, 14, 22),
        # 轮询地址：命令号前移 4 字节
        ({"address_type": framing.ADDRESS_POLLING, "address": 0x01}, 9, 10, 18),
        # 5 个前导把整段推后 5 字节
        (
            {"address_type": framing.ADDRESS_POLLING, "address": 0x01, "preambles": 5},
            14,
            15,
            23,
        ),
        # 2 个扩展字节推后命令号，不推地址
        (
            {
                "address_type": framing.ADDRESS_UNIQUE,
                "address": 0x264E0000D2,
                "expansion_bytes": b"\x00\x00",
            },
            9,
            16,
            24,
        ),
    ]
    for kwargs, address_offset, command_offset, checksum_offset in cases:
        frame = _pass_through_request(command=8, payload=b"\x00\x00\x0a\x0a\x0a\x0a", **kwargs)
        parsed = framing.parse_frame(frame)
        assert parsed["address_offset"] == address_offset, kwargs
        assert parsed["command_offset"] == command_offset, kwargs
        assert parsed["checksum_offset"] == checksum_offset, kwargs
        assert frame[parsed["command_offset"]] == 8
        assert parsed["checksum"] == frame[-1] == frame[checksum_offset]
        assert checksum_offset == len(frame) - 1
        assert bytes(parsed["data"]) == b"\x00\x00\x0a\x0a\x0a\x0a"

def test_pass_through_header_fields_round_trip():
    frame = _pass_through_request(
        command=13,
        payload=bytes(range(23)),
        address=0x2612345678,
        address_type=framing.ADDRESS_UNIQUE,
        frame_type=framing.FRAME_TYPE_ACK,
        preambles=5,
        expansion_bytes=b"\x77\x88",
    )
    parsed = framing.parse_frame(frame)
    assert parsed["has_transparent"] is True
    assert bytes(parsed["preambles"]) == bytes([framing.PREAMBLE_BYTE]) * 5
    assert parsed["delimiter"] == 0xC6
    assert parsed["frame_type"] == framing.FRAME_TYPE_ACK
    assert parsed["physical_layer"] == framing.PHYSICAL_ASYNC
    assert parsed["address_type"] == framing.ADDRESS_UNIQUE
    assert parsed["address"] == 0x2612345678
    assert bytes(parsed["expansion_bytes"]) == b"\x77\x88"
    assert parsed["command"] == 13
    assert parsed["word_count"] == 23
    assert bytes(parsed["data"]) == bytes(range(23))
    assert parsed["checksum_ok"] is True

def test_word_count_is_written_from_the_command_data_alone():
    """`word_count` 数的是命令数据（应答含开头两字节），不含透明段的头与校验和。"""
    for size in (0, 2, 24, 39, 255):
        body = framing.build_pass_through(
            1, bytes(size), address=0x01, address_type=framing.ADDRESS_POLLING
        )
        parsed = framing.parse_frame(
            framing.build_frame(framing.TYPE_RESPONSE, framing.ID_PASS_THROUGH, body)
        )
        assert parsed["word_count"] == size == len(bytes(parsed["data"]))

def test_bytes_past_the_declared_word_count_are_ignored_like_padding():
    """⚠️ 定界只查「不够」，不查「多了」：多余字节与 msg_length 之外的填充
    同口径 —— 都不看。真帧里 tshark 也是这么处理的，两边一致。"""
    body = (
        bytes([0x82])
        + (0x264E0000D2).to_bytes(5, "big")
        + bytes([0x01, 0x02])
        + b"\x00\x00"
        + b"\xff\xff\xff\xff"
    )
    parsed = framing.parse_frame(
        framing.build_frame(framing.TYPE_RESPONSE, framing.ID_PASS_THROUGH, body)
    )
    assert parsed["word_count"] == 2
    assert bytes(parsed["data"]) == b"\x00\x00"
    assert parsed["checksum"] == 0xFF  # 紧跟数据的那个字节，而不是帧尾

@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"command": 0x100, "address": 1}, "命令号超出 1 字节"),
        ({"command": 1, "address": 1, "preambles": 0x100}, "前导字节数超出 1 字节"),
        ({"command": 1, "address": 1, "expansion_bytes": bytes(4)}, "扩展字节最多 3 个"),
        (
            {"command": 1, "address": 0x100, "address_type": framing.ADDRESS_POLLING},
            "装不进 1 字节的轮询地址域",
        ),
        (
            {"command": 1, "address": 1 << 40, "address_type": framing.ADDRESS_UNIQUE},
            "装不进 5 字节的唯一地址域",
        ),
    ],
)
def test_pass_through_refuses_values_that_do_not_fit_the_wire(kwargs: dict, message: str):
    with pytest.raises(ValueError, match=message):
        framing.build_pass_through(**kwargs)

@pytest.mark.parametrize(
    ("data", "message"),
    [
        # msg_length 之内只有前导
        ("01000300002b000cffffffff", "透明段只有前导"),
        # 声明 14 字节的体，分隔符之后只剩 3 字节（唯一地址要 5）
        ("01000300002a000effff82010203", "透明段不完整"),
        # 体长度正好停在 8 字节头之后：一个字节都没有
        ("0100030000300008", "Pass Through 的体为空"),
        # word_count 声明 2，只剩 1 个数据字节（连校验和都不够）
        ("01010300002f000eff0605010200", "word_count 撒谎"),
    ],
)
def test_truncated_transparent_segments_are_refused(data: str, message: str):
    with pytest.raises(ValueError, match=message):
        framing.parse_frame(bytes.fromhex(data))

def test_the_repository_is_stricter_than_tshark_on_a_lying_word_count():
    """⚠️ 口径差（本仓严格、tshark 宽松）：这条真帧声明 2 字节数据、只给了
    2 字节却没有校验和的位置，tshark 照样念出字段并补一个 Checksum、零
    expert，本仓拒绝。完整反证在 `test_hartip_end_to_end.py`，这里先钉住
    本仓这一侧的判据。"""
    lying = "01010300002f000fff060501020040"
    with pytest.raises(ValueError, match="word_count 撒谎：声明 2 字节数据，实际只剩 2 字节"):
        framing.parse_frame(bytes.fromhex(lying))

def test_checksum_is_the_xor_of_the_segment_including_the_preamble():
    assert framing.checksum(b"") == 0
    assert framing.checksum(b"\xff\xff\xff") == 0xFF  # 奇数个前导
    assert framing.checksum(b"\xff\xff") == 0x00  # 偶数个前导
    segment = bytes([0x82, 0x26, 0x4E, 0x00, 0x00, 0xD2, 0x00, 0x00])
    assert framing.checksum(segment) == 0x38  # 黄金帧 read_device_type/normal/req

def test_a_flipped_data_byte_breaks_the_checksum():
    frame = bytearray(
        _pass_through_request(
            command=1,
            payload=b"\x00\x00\x03\x42\x48\x00\x00",
            address=0x264E0000D2,
            address_type=framing.ADDRESS_UNIQUE,
        )
    )
    parsed = framing.parse_frame(bytes(frame))
    assert parsed["checksum_ok"] is True
    data_offset = int(parsed["command_offset"]) + 2
    frame[data_offset] ^= 0x01  # 改一个数据字节，不动校验和
    reparsed = framing.parse_frame(bytes(frame))
    assert reparsed["checksum_ok"] is False
    assert reparsed["checksum"] == parsed["checksum"]

def test_preamble_bytes_are_covered_by_the_checksum():
    """前导进校验和：5 个 0xFF 就是再异或一个 0xFF。"""
    plain = framing.parse_frame(
        _pass_through_request(command=3, payload=bytes(26), address=0x01,
                              address_type=framing.ADDRESS_POLLING)
    )
    led = framing.parse_frame(
        _pass_through_request(command=3, payload=bytes(26), address=0x01,
                              address_type=framing.ADDRESS_POLLING, preambles=5)
    )
    assert int(led["checksum"]) ^ int(plain["checksum"]) == 0xFF
    assert led["checksum_ok"] is True and plain["checksum_ok"] is True

def test_the_checksum_offset_always_lands_one_byte_past_the_declared_data():
    """定界的另一半：`word_count` 之后第 1 个字节就是校验和，不看 msg_length。"""
    for preambles, expansion, address_type in (
        (0, 0, framing.ADDRESS_UNIQUE),
        (5, 3, framing.ADDRESS_POLLING),
        (20, 1, framing.ADDRESS_UNIQUE),
    ):
        frame = _pass_through_request(
            command=9,
            payload=bytes(39),
            address=0x01 if address_type == framing.ADDRESS_POLLING else 0x264E0000D2,
            address_type=address_type,
            preambles=preambles,
            expansion_bytes=bytes(expansion),
        )
        parsed = framing.parse_frame(frame)
        assert parsed["checksum_offset"] == (
            int(parsed["command_offset"]) + 2 + int(parsed["word_count"])
        )
        assert parsed["checksum_ok"] is True

def test_the_capture_corpus_is_present(real_payloads):
    assert len(_capture_files()) >= 2, "真样本没找到，后面的对拍全是空跑"
    assert len(real_payloads) >= MIN_REAL_PAYLOADS

def test_the_parser_reads_all_but_the_known_malformed_frames(real_payloads):
    """本仓解析器在这批语料上的失败面**逐条点名**，多一条少一条都算红。

    覆盖样本里那些是 dissectors 故意做坏的帧，hart_ip.pcap 里的那条是 TCP
    重组的续传分片 —— 除了这些，真帧必须全解得出来。
    """
    failures: dict[str, str] = {}
    for blob in real_payloads:
        try:
            framing.parse_frame(blob)
        except ValueError as exc:
            failures[blob.hex()] = str(exc)
    known = {hexed for hexed, _ in MALFORMED_REAL_PAYLOADS}
    assert set(failures) == known, (
        f"意外失败：{sorted(set(failures) - known)}；"
        f"该失败却解出来了：{sorted(known - set(failures))}"
    )
    for hexed, reason in MALFORMED_REAL_PAYLOADS:
        assert reason in failures[hexed], f"{hexed} 的报错关键词变了：{failures[hexed]}"

def test_every_real_frame_declares_a_length_it_can_back_up(real_frames):
    """真帧的 `msg_length` 都 ≤ 实际长度，且版本恒 1（实测抓包只有 1）。"""
    assert real_frames
    assert set(Counter(int(parsed["version"]) for _, parsed in real_frames)) == {
        framing.VERSION
    }
    for blob, parsed in real_frames:
        assert int(parsed["msg_length"]) <= len(blob)
        assert int(parsed["trailing"]) == len(blob) - int(parsed["msg_length"])

def test_real_transparent_offsets_agree_with_the_bytes(real_frames):
    """逐条核对「解析器给出的偏移」与「帧里的字节」—— 输入是设备发的，不是自证。"""
    checked = 0
    for blob, parsed in real_frames:
        if not parsed["has_transparent"]:
            continue
        checked += 1
        address_offset = int(parsed["address_offset"])
        command_offset = int(parsed["command_offset"])
        checksum_offset = int(parsed["checksum_offset"])
        assert blob[address_offset - 1] == int(parsed["delimiter"])
        assert bytes(parsed["preambles"]) == blob[8 : address_offset - 1]
        assert blob[command_offset] == int(parsed["command"])
        assert blob[command_offset + 1] == int(parsed["word_count"])
        assert blob[checksum_offset] == int(parsed["checksum"])
        assert checksum_offset == len(blob) - int(parsed["trailing"]) - 1
        assert int(parsed["word_count"]) == checksum_offset - command_offset - 2
        width = (
            framing.UNIQUE_ADDRESS_LEN
            if int(parsed["address_type"]) == framing.ADDRESS_UNIQUE
            else framing.POLLING_ADDRESS_LEN
        )
        assert (
            int.from_bytes(blob[address_offset : address_offset + width], "big")
            == int(parsed["address"])
        )
    assert checked == 145, "带透明段的真帧数量变了"

def test_real_delimiters_decode_to_the_bit_fields_tshark_names(real_frames):
    """真帧用过的分隔符取值（10 种）与它们的地址类型逐一对上。"""
    seen = {
        int(parsed["delimiter"]): int(parsed["address_type"])
        for _, parsed in real_frames
        if parsed["has_transparent"]
    }
    assert seen == REAL_DELIMITERS
    for delimiter, address_type in seen.items():
        # 地址类型就是 bit7，其余位域由 build_delimiter 的位布局反解回来
        assert ((delimiter >> 7) & 1) == address_type
        assert framing.build_delimiter(
            delimiter & 0x07,
            physical_layer=(delimiter >> 3) & 1,
            expansion_count=(delimiter >> 5) & 3,
            address_type=address_type,
        ) == delimiter
    # 三种帧类型都在：请求 STX、应答 ACK、发布 BACK
    assert {delimiter & 0x07 for delimiter in seen} == {
        framing.FRAME_TYPE_BACK,
        framing.FRAME_TYPE_STX,
        framing.FRAME_TYPE_ACK,
    }

def test_real_preambles_are_odd_for_125_frames_and_the_checksum_covers_them(
    real_frames,
):
    """⚠️ 「校验和含前导」的实测依据：125 条前导为奇数（5 个）的真帧。

    奇数个 0xFF 异或起来是 0xFF，所以「含前导」与「不含前导」两种口径
    不可能同时对 —— 这些帧全部按「含」成立（144 条校验和正确，只有
    :data:`REAL_BAD_CHECKSUM` 一条错），按「不含」重算就是全错。
    """
    segments = [
        (blob, parsed)
        for blob, parsed in real_frames
        if parsed["has_transparent"] and len(bytes(parsed["preambles"])) % 2 == 1
    ]
    assert len(segments) == 125, f"奇数前导的真帧数量变了：{len(segments)}"
    assert set(len(bytes(parsed["preambles"])) for _, parsed in segments) == {1, 5}
    for blob, parsed in segments:
        covered = blob[8 : int(parsed["checksum_offset"])]
        skip = len(bytes(parsed["preambles"]))
        if blob.hex() == REAL_BAD_CHECKSUM:
            continue  # 唯一那条故意做坏的，见下一条测试
        assert parsed["checksum_ok"] is True
        assert int(parsed["checksum"]) == framing.checksum(covered)
        assert int(parsed["checksum"]) != framing.checksum(covered[skip:])

def test_exactly_one_real_frame_has_a_wrong_checksum(real_frames):
    """坏校验和：本仓判得出，tshark 判不出（它解出字段但不校验）。"""
    broken = [
        blob.hex()
        for blob, parsed in real_frames
        if parsed["has_transparent"] and not parsed["checksum_ok"]
    ]
    assert broken == [REAL_BAD_CHECKSUM]
    raw = bytes.fromhex(REAL_BAD_CHECKSUM)
    parsed = framing.parse_frame(raw)
    assert (int(parsed["command"]), int(parsed["word_count"])) == (1, 2)
    covered = raw[8 : int(parsed["checksum_offset"])]
    assert framing.checksum(covered) != int(parsed["checksum"])

@pytest.mark.parametrize(
    ("address_type", "expected"),
    [
        (framing.ADDRESS_UNIQUE, {0x264E0000D2, 0x2612345678}),
        (framing.ADDRESS_POLLING, {0x00, 0x01, 0x05}),
    ],
)
def test_real_device_addresses_are_the_two_known_kinds(
    real_frames, address_type: int, expected: set[int]
):
    """唯一地址是那台 Rosemount 与网关的自测地址；轮询地址只用低 5 位。

    ⚠️ 轮询那一种 tshark 按 ``字节 & 0x1F`` 念 `hart_ip.pt.short_addr`，
    本仓给的是原始字节。真帧里高 3 位**从未置过位**，所以两边在这批语料上
    同口径；本仓生成侧也只产 ≤ 0x1F 的轮询地址（见 `adapter._address`）。
    """
    seen = {
        int(parsed["address"])
        for _, parsed in real_frames
        if parsed["has_transparent"] and int(parsed["address_type"]) == address_type
    }
    assert seen == expected
    assert all(value <= 0x1F for value in seen) is (address_type == framing.ADDRESS_POLLING)

def test_real_frames_cover_the_shapes_the_repository_emits(real_frames):
    """本仓 catalog 要生成的命令号与分隔符组合，真帧里都得有先例 —— 不发明协议。"""
    from icsgen.protocols.registry import get_catalog

    commands = {
        int(parsed["command"]) for _, parsed in real_frames if parsed["has_transparent"]
    }
    emitted = {
        int(entry.func_code)
        for entry in get_catalog("hartip").operations.values()
        if entry.layout not in ("session_initiate", "empty", "error_body")
    }
    assert emitted <= commands, f"这些命令号真帧里没有：{sorted(emitted - commands)}"
    assert len(commands) == 28, "真帧覆盖的命令号种数变了"

def test_real_session_layer_frames_are_the_shapes_we_build(real_frames):
    """会话层的真帧形状：建会话 13 字节、关会话与保活 8 字节、错误 9 字节。"""
    shapes = Counter(
        (int(parsed["message_type"]), int(parsed["message_id"]), int(parsed["msg_length"]))
        for _, parsed in real_frames
        if not parsed["has_transparent"]
    )
    assert shapes[(framing.TYPE_REQUEST, framing.ID_SESSION_INITIATE, 13)] == 7
    assert shapes[(framing.TYPE_RESPONSE, framing.ID_SESSION_INITIATE, 13)] == 4
    # 空体的保活：8 字节是主体（含那条声明 8、载荷 47 字节的 TCP 并流），
    # 9 / 10 / 11 是设备自己多带了体
    assert shapes[(framing.TYPE_REQUEST, framing.ID_KEEP_ALIVE, 8)] == 4
    assert shapes[(framing.TYPE_RESPONSE, framing.ID_SESSION_CLOSE, 8)] == 1
    errors = {
        (int(parsed["message_type"]), int(parsed["msg_length"]))
        for _, parsed in real_frames
        if parsed["is_error"]
    }
    assert errors == {
        (framing.TYPE_ERROR, 9),
        (framing.TYPE_ERROR, 11),
        (framing.TYPE_ERROR_LEGACY, 8),
        (framing.TYPE_ERROR_LEGACY, 9),
    }

def test_real_frames_that_pad_past_their_declaration_are_two(real_frames):
    """尾填充的两条真帧：tshark 不看多余字节，本仓记在 `trailing` 上。"""
    padded = [
        (blob.hex()[:16], int(parsed["msg_length"]), len(blob))
        for blob, parsed in real_frames
        if int(parsed["trailing"])
    ]
    assert padded == list(REAL_TRAILING)

def test_real_frames_with_an_unexpected_body_are_three(real_frames):
    """⚠️ 真设备确实发过带体的保活 / 关会话（3 条），tshark 给 Warning。

    本仓的 `build_session_message` 恒给空体，所以这几条只能从别人的包里
    读出来 —— 标志位留着，否则这类帧会被念成一条干净的保活。
    """
    flagged = sorted(b.hex() for b, parsed in real_frames if parsed["unexpected_body"])
    assert flagged == sorted(REAL_UNEXPECTED_BODY)


# ================= 源：tests/test_hartip_catalog.py =================

#: 目录只用这三个变体：`illegal_fc` 在 HART-IP 没有对应物（命令号坏掉就是
#: 另一条命令），`malformed` 交给变异规则
KNOWN_VARIANTS = {"normal", "boundary", "exception"}

#: 透明段的四个旋钮：它们不是布局字段，而是帧外壳的装配参数
TRANSPARENT_KNOBS = frozenset({"address", "address_type", "preambles", "expansion_count"})

#: 会话层与错误报文的布局名（其余 17 个布局都属透明段）
SESSION_LAYOUTS = frozenset({"session_initiate", "empty", "error_body"})

#: 标量类型：`bytes` / `guid` 之外的 FIELD_SIZES 条目
SCALAR_TYPES = frozenset(FIELD_SIZES) - {"bytes", "guid"}

#: 4 字节 HART 浮点的上界位模式：255.0。全 F 会被 tshark 念成 NaN
FLOAT_MAX = 0x437F0000

#: 请求侧带数据的操作 —— 其余 Pass Through 的请求全是空体（wc 0）。
#: 值是对应的 word_count，来自真帧的 STX 方向样本
REQUEST_BEARING_OPERATIONS = {
    "hartip.write_poll_address": 2,  # 轮询地址 1 + 环路电流模式 1
    "hartip.set_burst_mode": 1,  # 只有模式码（tshark 不解这条请求）
    "hartip.read_device_variable_statistics": 4,  # 槽位选择 4 字节
    "hartip.write_final_assembly_number": 3,  # 组件号 3 字节
}

#: 分隔符帧类型 → 方向名。对拍表用它把真帧与本仓产出对齐
DIRECTIONS = {
    framing.FRAME_TYPE_STX: "req",
    framing.FRAME_TYPE_ACK: "res",
    framing.FRAME_TYPE_BACK: "pub",
}

#: 语料里**完全没有样本**的 (命令号, 方向) 组合。逐条来由：
#:   · (7, "req") —— 命令 7 语料只给了应答，本仓请求是 1 字节模式码；
#:   · (8/14/15/16/38, "req") —— 这五条读命令语料同样只有应答，本仓请求空体；
#:   · (19, "req") —— 语料只给了命令 19 的应答，本仓请求是 3 字节组件号。
#: 名单里的每一项在 :func:`test_the_no_sample_list_is_still_unprecedented`
#: 里还要反过来查一次语料：新抓包一旦给出样本，这里就必须搬走。
NO_SAMPLE_PAIRS = frozenset(
    {
        (7, "req"),
        (8, "req"),
        (14, "req"),
        (15, "req"),
        (16, "req"),
        (19, "req"),
        (38, "req"),
    }
)

#: 语料**有**样本、但本仓故意给不同长度的组合：(命令号, 方向) →
#: (本仓的 word_count, 语料的 word_count 集合)。与上面那张名单分开是有必要的：
#: 「没样本可对」与「有样本但不跟」是两种不同强度的债务，后者必须逐字节
#: 给出两边的长度，否则它就退化成了一个无声的放行。
SHAPE_MISMATCHES: dict[tuple[int, str], tuple[int, frozenset[int]]] = {
    (3, "pub"): (26, frozenset({12})),  # 唯一的真帧 BACK 是缩短版突发报文
}

#: 本目录的 17 条 HART 命令号。写死一份而不是只查语料，是为了让「删掉一条
#: 命令」也能被点名（语料那一侧只约束「不许凭空加」）
CATALOG_COMMANDS = frozenset({0, 1, 2, 3, 6, 7, 8, 9, 12, 13, 14, 15, 16, 19, 20, 38, 48})

#: 语料里出现、但本目录不产的命令号。它们要么是厂商专用命令（178/203/250），
#: 要么没有可完整分解的形状。写死这份名单是为了「不产」也必须是有意识的决定
CORPUS_ONLY_COMMANDS = frozenset({11, 17, 18, 21, 22, 31, 33, 77, 178, 203, 250})

#: 本仓产出的错误报文形状 (message_type, message_id, msg_length) 里，语料
#: 没有直接样本的那三种。每一维单独都有先例：type 15 与 id 0 都有、id 1/3
#: 的 Error 也有 —— 缺的只是组合。这是「同一故障的两种线上形态」的代价。
INFERRED_ERROR_SHAPES = frozenset({(15, 0, 9), (3, 1, 9), (3, 3, 9)})

#: 语料里带多余体的会话层报文形状：Session Initiate 声明 11 字节（体 3）、
#: Response Session Close 9 字节、Response Keep Alive 10 字节、Publish Keep
#: Alive 9 字节。本仓一律只产体精确的那一种（13 / 8 / 8）
CORPUS_ONLY_SESSION_SHAPES = frozenset({(0, 0, 11), (1, 1, 9), (1, 2, 10), (2, 2, 9)})

@dataclass(frozen=True)
class Corpus:
    """两份抓包里能解出来的 HART-IP 帧，按对拍需要的维度聚合。"""

    payloads: list[bytes]
    #: (命令号, 方向) → 该组合出现过的 word_count 集合
    wc: dict[tuple[int, str], set[int]] = field(default_factory=dict)
    #: 语料里出现过的所有 HART 命令号
    commands: set[int] = frozenset()
    #: 语料里出现过的分隔符字节
    delimiters: frozenset[int] = frozenset()
    #: ACK 应答的前两字节 (response_code, device_status)
    ack_head: list[tuple[int, int]] = field(default_factory=list)
    #: 会话层（非错误、非透明段）报文形状 → 条数
    session_shapes: Counter = field(default_factory=Counter)
    #: 错误报文形状 (message_type, message_id, msg_length) → 条数
    error_shapes: Counter = field(default_factory=Counter)

def _load_corpus() -> Corpus:
    """解出语料里所有能解的帧并聚合。

    ⚠️ 端口过滤按「任一端是 5094」算：设备的应答是从 5094 **发出**的，只查
    目的端口会漏掉全部应答 —— 而应答才是本目录字段的主体。
    """
    payloads: list[bytes] = []
    for path in _capture_files():
        for packet in rdpcap(str(path)):
            if IP not in packet:
                continue
            for layer in (UDP, TCP):
                if layer not in packet:
                    continue
                port = packet[layer]
                if 5094 not in (port.sport, port.dport):
                    continue
                blob = bytes(port.payload)
                if blob:
                    payloads.append(blob)

    wc: dict[tuple[int, str], set[int]] = {}
    commands: set[int] = set()
    delimiters: set[int] = set()
    ack_head: list[tuple[int, int]] = []
    session_shapes: Counter = Counter()
    error_shapes: Counter = Counter()
    for blob in payloads:
        try:
            parsed = framing.parse_frame(blob)
        except ValueError:
            continue  # 解不出来的 14 条由 test_hartip_framing.py 逐条点名
        if parsed["has_transparent"]:
            direction = DIRECTIONS.get(int(parsed["frame_type"]))
            command = int(parsed["command"])
            commands.add(command)
            delimiters.add(int(parsed["delimiter"]))
            if direction is not None:
                wc.setdefault((command, direction), set()).add(int(parsed["word_count"]))
            if direction == "res" and int(parsed["word_count"]) >= 2:
                data = bytes(parsed["data"])
                ack_head.append((data[0], data[1]))
        elif parsed["is_error"]:
            error_shapes[(int(parsed["message_type"]), int(parsed["message_id"]), int(parsed["msg_length"]))] += 1
        else:
            session_shapes[
                (int(parsed["message_type"]), int(parsed["message_id"]), int(parsed["msg_length"]))
            ] += 1
    return Corpus(
        payloads=payloads,
        wc=wc,
        commands=frozenset(commands),
        delimiters=frozenset(delimiters),
        ack_head=ack_head,
        session_shapes=session_shapes,
        error_shapes=error_shapes,
    )

@pytest.fixture(scope="module")
def catalog():
    return get_catalog("hartip")

@pytest.fixture(scope="module")
def adapter():
    return load_hartip_adapter()

@pytest.fixture(scope="module")
def corpus():
    return _load_corpus()

def _kind(layout_name: str) -> str:
    """这一条操作落在哪一层（与 `adapter._kind` 同一分派，按布局名判）。"""
    if layout_name == "session_initiate":
        return "session_initiate"
    if layout_name == "empty":
        return "session"
    if layout_name == "error_body":
        return "error"
    return "pass_through"

def _ctx(transport: str = "tcp") -> BuildContext:
    """一条真实会话里的主站上下文。

    `unit_id` 取 0x07：轮询地址回落时要用它，而 7 落在 tshark 会念出来的
    低 5 位里。`transaction_id` 固定，避免测试之间漂。
    """
    return BuildContext(transaction_id=0x1234, unit_id=0x07, transport=transport, seed=1)

def _pair(adapter, name: str, variant: str, transport: str = "tcp") -> tuple[dict, dict | None]:
    """构一帧请求与它对应的应答，双双解析后返回（应答可能为 None）。"""
    ctx = _ctx(transport)
    op = Operation(op=name, variant=Variant(variant))
    request = framing.parse_frame(adapter.build(op, ctx).payload)
    frame = adapter.build_response(op, ctx)
    response = framing.parse_frame(frame.payload) if frame is not None else None
    return request, response

def _pass_through_entries(catalog):
    return [(n, e) for n, e in catalog.operations.items() if _kind(e.layout) == "pass_through"]

def _session_entries(catalog):
    return [(n, e) for n, e in catalog.operations.items() if _kind(e.layout) != "pass_through"]

def _data_width(fields) -> int:
    """布局单边的字节数（按缺省值编码，与真帧的 word_count 同口径）。"""
    return len(encode(fields, {}))

def test_catalog_header(catalog):
    assert catalog.protocol == "hartip"
    # HART-IP 的 TCP 与 UDP 只差端口，不差一个字节（模块 docstring 的来由）
    assert catalog.transports == ("tcp", "udp")
    assert catalog.count() == 23

def test_every_operation_name_is_namespaced(catalog):
    for name, entry in catalog.operations.items():
        assert name.startswith("hartip.")
        assert entry.name == name
        assert entry.summary, f"{name} 没有 summary（预览页与 Web 目录都要用它）"

def test_coverage_meets_the_registered_threshold(catalog):
    """23 个操作 = 16 个三变体 + 7 个两变体，两种载体 → 124 条，CI 门槛 110。"""
    info = get_protocol("hartip")
    three = sum(1 for e in catalog.operations.values() if len(e.variants) == 3)
    two = sum(1 for e in catalog.operations.values() if len(e.variants) == 2)
    assert (three, two) == (16, 7)
    assert catalog.coverage_count() == (three * 3 + two * 2) * 2 == 124
    assert catalog.coverage_count() >= info.coverage_threshold == 110

def test_variants_are_known_and_normal_is_always_available(catalog):
    for name, entry in catalog.operations.items():
        assert set(entry.variants) <= KNOWN_VARIANTS, name
        assert "normal" in entry.variants, name

def test_no_operation_declares_the_unused_variants(catalog):
    """⚠️ `illegal_fc` / `malformed` 都不在目录里。

    HART-IP 的命令号坏掉等于换了一条命令（没有「非法命令」这个线上概念），
    而畸形 = 长度撒谎 / 透明段残缺 / 校验和错，那三类由 `mutation.yaml` 负责。
    让变体与变异各管一半，避免同一个故障有两条互相掩盖的产生路径。
    """
    for name, entry in catalog.operations.items():
        assert "malformed" not in entry.variants, name
        assert "illegal_fc" not in entry.variants, name

def test_no_operation_overrides_the_global_transports(catalog):
    """23 个操作两种载体全给 —— 这是「TCP 不套包装层」的直接后果。

    与 FINS 相反：FINS 的建链 / 断链只在 TCP 上存在，故那几个操作要 per-op
    `transports: [tcp]`。HART-IP 一旦有人这么写，就一定是在重复 FINS 的形状。
    """
    for name, entry in catalog.operations.items():
        assert entry.transports is None, f"{name} 不该覆盖载体（回落 catalog 的 tcp+udp）"

def test_param_defaults_are_inside_declared_bounds(catalog):
    for name, entry in catalog.operations.items():
        for param, spec in entry.params.items():
            if not isinstance(spec, dict) or spec.get("type") != "integer":
                continue
            low, high, default = spec["minimum"], spec["maximum"], spec["default"]
            assert low <= default <= high, f"{name}.{param} 缺省 {default} 落在 [{low}, {high}] 之外"

def test_boundary_variant_offered_exactly_where_a_scalar_param_can_be_topped(catalog):
    """能给 boundary 的判据是「有一个**布局标量**参数可以顶」，不是「有参数」。

    七个不给 boundary 的操作（保活、关会话、读信息文本、读最终组件号、写最终
    组件号、读长 Tag……）照样带四个透明段旋钮 —— 但旋钮不是布局字段，顶它们
    改的是帧外壳而不是命令数据，与 normal 的命令数据字节完全相同，覆盖条目
    数会虚高。判据必须穿过这一层。
    """
    for name, entry in catalog.operations.items():
        layout = get_layout(entry.layout)
        scalars = {f.name for f in layout.request + layout.response if f.type in SCALAR_TYPES}
        topable = {
            param
            for param, spec in entry.params.items()
            if param in scalars and isinstance(spec, dict) and spec.get("maximum", 0) > spec.get("default", 0)
        }
        if topable:
            assert "boundary" in entry.variants, f"{name} 有可顶标量 {sorted(topable)} 却不给 boundary"
        else:
            assert "boundary" not in entry.variants, f"{name} 没有可顶标量却给了 boundary"

def test_exception_variant_offered_except_for_the_burst_publish(catalog):
    """唯一不给 exception 的操作是突发发布。

    ⚠️ 透明段的异常通道是**应答**里的非零 `response_code`；BACK 发布帧没有
    应答可错，把它的状态字节顶非零会造出「设备在广播里报错」这种语料与规范
    都没有的形态。错误报文的 exception 是另一回事 —— 那条通道换 message_type
    15，所以两个错误操作照给。
    """
    for name, entry in catalog.operations.items():
        if name == "hartip.burst_publish":
            assert entry.variants == ["normal", "boundary"], name
        else:
            assert "exception" in entry.variants, name

def test_every_layout_name_resolves(catalog):
    for name, entry in catalog.operations.items():
        assert entry.layout in LAYOUTS, f"{name} 引用了不存在的布局 {entry.layout!r}"

def test_catalog_uses_every_layout_it_ships(catalog):
    """布局表里不留死条目：20 个布局与 23 个操作一一对得上。

    共用布局的两处是有意的：`empty`（保活 + 关会话）与
    `read_dynamic_variables`（命令 3 的请求应答 + 突发发布）。
    """
    used = {entry.layout for entry in catalog.operations.values()}
    assert used == set(LAYOUTS)
    shared = {n: c for n, c in Counter(entry.layout for entry in catalog.operations.values()).items() if c > 1}
    assert set(shared) == {"empty", "error_body", "read_dynamic_variables"}

def test_declared_params_are_layout_fields_or_transparent_knobs(catalog):
    for name, entry in catalog.operations.items():
        layout = get_layout(entry.layout)
        fields = {f.name for f in layout.request + layout.response}
        for param in entry.params:
            assert param in fields | TRANSPARENT_KNOBS, f"{name} 的参数 {param!r} 既不是字段也不是旋钮"

def test_transparent_knobs_are_declared_on_every_pass_through_operation(catalog):
    """命令号之外的四个旋钮必须齐全 —— 缺一个，变异与预览就少一个自由度。

    `preambles` / `expansion_count` 的存在不是为了像串口，而是为了让
    command / address / checksum 的**字节位置随帧形态漂移**，逼着白名单按帧
    解析（见 `hartip/mutation.py`）。
    """
    for name, entry in _pass_through_entries(catalog):
        assert TRANSPARENT_KNOBS <= set(entry.params), f"{name} 缺旋钮：{sorted(TRANSPARENT_KNOBS - set(entry.params))}"

def test_session_layer_operations_have_no_knobs(catalog):
    """会话层的体里不存在透明段，旋钮给它只会变成死参数。"""
    for name, entry in _session_entries(catalog):
        assert not TRANSPARENT_KNOBS & set(entry.params), name

def test_no_param_shadows_the_response_code(catalog):
    """⚠️ 没有任何参数叫 `response_code`：它由适配器按变体单独写入。

    同名参数会把异常码顶掉（或反过来把正常应答顶成异常），于是一个变体的
    语义层错位而字节长度不变 —— 只有逐字段对拍才看得出来，所以在这里防。
    """
    for name, entry in catalog.operations.items():
        assert "response_code" not in entry.params, name

def test_no_param_touches_the_device_status_byte(catalog):
    """命令数据的第二个状态字节不给旋钮：本仓恒回 0x00。

    tshark 把 `hart_ip.pt.device_status` 当裸 uint8、一位都不解，语料里它
    只取 0x40 / 0xD0 / 0x00 三种值（见
    :func:`test_our_normal_device_status_is_the_rarest_one_in_the_corpus`）。
    开一个参数等于允许用户往里写设备才会写的位，那不是生成器该做的事。
    """
    for name, entry in catalog.operations.items():
        assert "device_status" not in entry.params, name

def test_pass_through_responses_start_with_the_two_status_bytes(catalog):
    """应答的 data 永远以 response_code + device_status 打头。

    这两个字节**算在 word_count 内**（线上它们是 data 的一部分），所以布局
    的应答侧宽度 = 该命令的 word_count，一个字节都不能差。
    """
    for name, entry in _pass_through_entries(catalog):
        layout = get_layout(entry.layout)
        assert layout.response[0].name == "response_code", name
        assert layout.response[1].name == "device_status", name
        assert layout.response[0].type == layout.response[1].type == "uint8", name

def test_session_layer_layouts_have_no_status_head(catalog):
    """会话层与错误报文的体里没有那两字节 —— 它们是透明段专属的前缀。"""
    for name, entry in _session_entries(catalog):
        layout = get_layout(entry.layout)
        names = {f.name for f in layout.request + layout.response}
        assert "response_code" not in names and "device_status" not in names, name

def test_read_commands_send_empty_requests(catalog, adapter):
    """请求侧带数据的只有四个操作，其余 13 个读命令的请求全是空体。

    HART-IP 的可顶标量因此绝大多数落在应答侧，内核的 boundary 够不着 ——
    适配器 `_response_values` 补位这件事由 `test_hartip_adapter.py` 验，这里
    先把「哪些命令的请求真的有数据」钉住：它等于 word_count 的 STX 样本集。

    ⚠️ 突发发布单独一档：它没有请求/应答之分，发布帧直接带应答侧的 26 字节
    形状（BACK 帧的 data 里照样有 response_code + device_status，语料那条
    word_count 12 的 BACK 帧也是如此）。
    """
    empty = []
    for name, entry in _pass_through_entries(catalog):
        request, _ = _pair(adapter, name, "normal")
        width = int(request["word_count"])
        if name in REQUEST_BEARING_OPERATIONS:
            assert width == REQUEST_BEARING_OPERATIONS[name], f"{name} 的请求 word_count 漂了"
        elif name == "hartip.burst_publish":
            assert width == 26, name
        else:
            empty.append(name)
            assert width == 0, f"{name} 的请求本应是空体，实际 {width} 字节"
    assert len(empty) == 13
    assert set(REQUEST_BEARING_OPERATIONS) <= {n for n, _ in _pass_through_entries(catalog)}

def test_response_width_equals_the_word_count_we_emit(catalog, adapter):
    """布局单边的字节数必须等于本仓实际发出的 word_count。

    这是「布局即长度」的等价式：`framing.build_pass_through` 按
    `len(payload)` 写 word_count，所以布局改一个字节，这里与真帧对拍会同时
    报警 —— 前者说不清是谁错了，后者说不清是自己漂了，两条一起才有定位力。
    """
    for name, entry in _pass_through_entries(catalog):
        layout = get_layout(entry.layout)
        for variant in entry.variants:
            request, response = _pair(adapter, name, variant)
            if name in UNSOLICITED_OPERATIONS:
                # 发布帧带的是应答侧形状
                assert int(request["word_count"]) == _data_width(layout.response), name
                continue
            assert int(request["word_count"]) == _data_width(layout.request), f"{name}/{variant} 请求"
            if response is not None and response["has_transparent"]:
                assert int(response["word_count"]) == _data_width(layout.response), f"{name}/{variant} 应答"

def test_session_initiate_body_is_five_bytes_and_the_two_timers_differ(catalog):
    """⚠️ 体的请求侧 30000 ms、应答侧 60000 ms —— 两个数都来自真帧那一对。

    体不是 5 字节时 tshark 不报错，但会话字段会退化成一整段
    ``Message Data``；把应答也回 30000 则是把网关的自报配置抹成客户端的
    请求值，那个 60000 永远出不来。
    """
    layout = get_layout("session_initiate")
    assert _data_width(layout.request) == _data_width(layout.response) == 5
    request = {f.name: f.default for f in layout.request}
    response = {f.name: f.default for f in layout.response}
    assert request["inactivity_close_timer"] == 30000
    assert response["inactivity_close_timer"] == 60000
    assert request["host_type"] == response["host_type"] == framing.HOST_PRIMARY

def test_error_body_is_exactly_one_byte(catalog):
    layout = get_layout("error_body")
    assert [f.name for f in layout.request] == ["error_code"]
    assert _data_width(layout.request) == _data_width(layout.response) == 1
    assert framing.ERROR_BODY_LEN == 1

def test_empty_layout_is_empty_on_both_sides(catalog):
    """保活 / 关会话的体恒空：带体就是 tshark 的 Unexpected message body。"""
    layout = get_layout("empty")
    assert layout.request == () and layout.response == ()

def test_float_valued_params_are_bounded_by_a_readable_bit_pattern(catalog):
    """所有当浮点用的 uint32 参数，上界都是 255.0 的位模式，不是全 F。

    内核没有浮点类型，4 字节 HART 浮点按 uint32 建模；顶到 0xFFFFFFFF 会让
    tshark 念出 `NaN` —— 那是坏传感器，不是一个可解释的边界值。
    """
    checked = 0
    for name, entry in catalog.operations.items():
        layout = get_layout(entry.layout)
        floats = {f.name for f in layout.request + layout.response if f.type == "uint32"}
        floats -= {"inactivity_close_timer"}  # 它是毫秒计数，不是浮点
        for param, spec in entry.params.items():
            if param in floats:
                assert spec["maximum"] == FLOAT_MAX, f"{name}.{param} 的浮点上界不是 0x437F0000"
                assert spec["default"] <= FLOAT_MAX, f"{name}.{param} 缺省位模式越界"
                checked += 1
    assert checked >= 15, f"浮点参数只剩 {checked} 个，这条判据快失效了"

def test_address_parameter_follows_the_two_address_formats(catalog):
    """唯一地址上界是 5 字节全 F，轮询形态上界是 0x1F。

    tshark 的 `hart_ip.pt.short_addr` 只念低 5 位，所以轮询地址给 31 以上
    就是造一个「线上装得下、预览念不出」的数 —— burst_publish 是唯一用
    轮询地址的操作，它的上界必须已经收到 0x1F。
    """
    assert DEFAULT_UNIQUE_ADDRESS == 0x264E0000D2
    for name, entry in _pass_through_entries(catalog):
        address = entry.params["address"]
        kind = entry.params["address_type"]["default"]
        if kind == framing.ADDRESS_POLLING:
            assert address["maximum"] == POLLING_ADDRESS_LIMIT == 0x1F, name
        else:
            assert address["maximum"] == (1 << 40) - 1, name

def test_code_width_is_one_everywhere(catalog):
    """命令号与 message_id 都是 1 字节 —— 没有 FINS 那种 2 字节服务码。"""
    for name, entry in catalog.operations.items():
        assert entry.code_width == 1, name
        assert entry.func_code is not None, name
        assert 0 <= int(entry.func_code) <= 0xFF, name

def test_pass_through_codes_are_hart_commands_and_session_codes_are_message_ids(catalog):
    """同一个字段承载两种编号，各自的取值空间分开查。

    会话层与错误操作的编号必须能在 tshark 的 message_id 值表里念出名字；
    Pass Through 的编号则是本目录认领的那 17 条 HART 命令 —— 少一条、多一条
    都要在这里点名（与语料的对拍在
    :func:`test_every_command_the_catalog_emits_appears_in_the_captures`）。
    """
    emitted = set()
    for name, entry in catalog.operations.items():
        code = int(entry.func_code)
        if _kind(entry.layout) == "pass_through":
            emitted.add(code)
        else:
            assert code in MESSAGE_IDS, f"{name} 的 func_code {code} 不是 message_id"
    assert emitted == CATALOG_COMMANDS

def test_the_two_number_spaces_really_do_overlap(catalog):
    """0 / 1 / 2 / 3 在两个空间里同时存在 —— 所以唯一性必须按层判。

    命令 0（读设备类型）、Session Initiate (id 0)、Session Initiate Error
    (id 0) 三者共存在一份目录里，靠 `layout` 分别。任何「按 func_code 建索引」
    的代码（Web 预览、场景校验）都必须带上层信息。
    """
    keys = Counter(
        (_kind(entry.layout), int(entry.func_code)) for entry in catalog.operations.values()
    )
    duplicated = {key for key, count in keys.items() if count > 1}
    assert duplicated == {("pass_through", 3)}, f"同层撞号：{sorted(duplicated)}"
    assert keys[("pass_through", 3)] == 2  # 读动态变量 + 突发发布，见下一节
    codes = {int(catalog.operations[n].func_code) for n in catalog.operations}
    assert {0, 1, 2, 3} <= codes
    overlap = {
        int(entry.func_code)
        for name, entry in catalog.operations.items()
        if _kind(entry.layout) == "pass_through"
    } & {int(entry.func_code) for name, entry in _session_entries(catalog)}
    assert overlap == {0, 1, 2, 3}

def test_burst_publish_shares_command_three_on_purpose(catalog):
    """突发发布与读动态变量同为命令 3，差别在层不在命令号。

    发布用 message_type 2 + 帧类型 BACK + 轮询地址，请求用 0 + STX + 唯一
    地址 —— 这是本目录里唯一一处「一个命令号两个操作」，必须显式钉住。
    """
    publish = catalog.operations["hartip.burst_publish"]
    read = catalog.operations["hartip.read_dynamic_variables"]
    assert publish.func_code == read.func_code == 3
    assert publish.layout == read.layout == "read_dynamic_variables"
    assert publish.params["address_type"]["default"] == framing.ADDRESS_POLLING
    assert read.params["address_type"]["default"] == framing.ADDRESS_UNIQUE

def test_error_operations_point_at_the_message_id_being_answered(catalog):
    """错误报文的 message_id 回指「出错的那条报文」。"""
    assert int(catalog.operations["hartip.session_initiate_error"].func_code) == framing.ID_SESSION_INITIATE
    assert int(catalog.operations["hartip.pass_through_error"].func_code) == framing.ID_PASS_THROUGH
    assert int(catalog.operations["hartip.session_close"].func_code) == framing.ID_SESSION_CLOSE
    assert int(catalog.operations["hartip.keep_alive"].func_code) == framing.ID_KEEP_ALIVE

def test_every_command_the_catalog_emits_appears_in_the_captures(catalog, corpus):
    """不发明协议（命令号层面）：17 条命令全部在语料里出现过。"""
    emitted = {int(entry.func_code) for name, entry in _pass_through_entries(catalog)}
    assert emitted <= corpus.commands
    assert corpus.commands - emitted == CORPUS_ONLY_COMMANDS

def test_the_corpus_is_big_enough_to_be_a_judge(corpus):
    assert len(corpus.payloads) >= 180, len(corpus.payloads)
    assert len(corpus.wc) >= 30, len(corpus.wc)
    assert len(corpus.ack_head) == 102, len(corpus.ack_head)

def test_every_emitted_shape_with_a_real_sample_matches_it(catalog, adapter, corpus):
    """每个有样本的 (命令, 方向)，本仓的 word_count 都落在样本集合里。

    逐条判据来自 `layouts.py` 的问字段过程，结论是「能被完整分解的那个长度
    才是该产的」：语料里同一命令常给出 5 / 8 / 11 几种长度，短的那些 tshark
    一律退化成 ``Payload``，本仓不跟。
    """
    seen: set[tuple[int, str]] = set()
    for name, entry in _pass_through_entries(catalog):
        for variant in entry.variants:
            request, response = _pair(adapter, name, variant)
            frames = [request] + ([response] if response is not None and response["has_transparent"] else [])
            for parsed in frames:
                direction = DIRECTIONS[int(parsed["frame_type"])]
                key = (int(parsed["command"]), direction)
                samples = corpus.wc.get(key)
                if samples is None:
                    seen.add(key)
                    continue
                if key in SHAPE_MISMATCHES:
                    ours, theirs = SHAPE_MISMATCHES[key]
                    assert int(parsed["word_count"]) == ours, (
                        f"{key} 的形状差已变：本仓现在是 {parsed['word_count']}，登记的是 {ours}"
                    )
                    assert samples == theirs, f"{key} 的语料样本现在是 {sorted(samples)}，登记的是 {sorted(theirs)}"
                    continue
                assert int(parsed["word_count"]) in samples, (
                    f"{name}/{variant} 的 {key[0]} 号命令 {key[1]} 方向给 word_count "
                    f"{parsed['word_count']}，语料里只有 {sorted(samples)}"
                )
    assert seen == NO_SAMPLE_PAIRS, (
        f"新出现的无样本组合：{sorted(seen - NO_SAMPLE_PAIRS)}；"
        f"名单里已经不需要的：{sorted(NO_SAMPLE_PAIRS - seen)}"
    )

def test_the_no_sample_list_is_still_unprecedented(corpus):
    """名单里的每一项都要反过来查一次语料。

    新抓包一旦给出样本，这里就会点名要求把它搬走（搬到
    :data:`SHAPE_MISMATCHES` 或直接消失）—— 名单只许用来登记「确实没有」，
    不许用来豁免对拍。
    """
    for pair in sorted(NO_SAMPLE_PAIRS):
        assert pair not in corpus.wc, f"{pair} 现在有真帧样本 {sorted(corpus.wc[pair])}，请把它从名单里删掉"

def test_the_shape_mismatch_list_is_still_a_mismatch(corpus):
    """「有样本但不跟」的每一项都必须仍是两边的实际取值。

    语料一旦给出 26 字节的 BACK 帧，本条就要求把名单删掉、让对拍自动转绿；
    本仓一旦改了发布形状，也必须先来这里改账。
    """
    for key, (ours, theirs) in sorted(SHAPE_MISMATCHES.items()):
        assert key in corpus.wc, f"{key} 现在没有样本了，应搬到 NO_SAMPLE_PAIRS"
        assert corpus.wc[key] == theirs, f"{key} 的语料样本现在是 {sorted(corpus.wc[key])}"
        assert ours not in theirs, f"{key} 的形状差已经消失，请删掉这条登记"

def test_the_unsampled_pairs_are_exactly_the_ones_the_captures_skip(catalog, corpus):
    """无样本的组合全是请求侧与发布侧，一个应答侧的都没有。

    应答侧（ACK）是本目录字段的主体，17 条命令全有样本 —— 所以名单里
    出现任何 `res` 组合都说明目录被改坏了；而语料压根没给请求的那些命令
    （7/8/14/15/16/19/38 只在应答里出现过）就是这份名单的全部来源。
    """
    assert all(direction != "res" for _, direction in NO_SAMPLE_PAIRS)
    for command in sorted({c for c, _ in NO_SAMPLE_PAIRS}):
        assert (command, "res") in corpus.wc, f"命令 {command} 连应答样本都没有，名单解释不了"

def test_burst_publish_is_the_one_shape_we_cannot_match(catalog, adapter, corpus):
    """⚠️ 突发发布：语料 1 条 BACK 帧 word_count 12，本仓产 26。

    语料那条只有「状态 2 + 电流 4 + PV 4 + 余 2」，是一份缩短版突发报文；
    本仓把命令 3 应答的完整 26 字节形状原样发布（同形不同长）。取舍理由：
    缩短版没有可对齐的字段表，而 26 字节的形状在 ACK 方向有硬先例。
    这个差额必须**保持可见** —— 语料一旦给出 26 的样本，本条会因
    :func:`test_every_emitted_shape_with_a_real_sample_matches_it` 自动转绿。
    """
    request, response = _pair(adapter, "hartip.burst_publish", "normal")
    assert response is None
    assert int(request["frame_type"]) == framing.FRAME_TYPE_BACK
    assert int(request["word_count"]) == SHAPE_MISMATCHES[(3, "pub")][0] == 26
    assert corpus.wc[(3, "pub")] == SHAPE_MISMATCHES[(3, "pub")][1] == frozenset({12})
    assert int(request["delimiter"]) == 0x01  # BACK + 轮询地址，与语料同字节
    assert request["delimiter"] in corpus.delimiters

def test_the_corpus_never_shows_a_nonzero_response_code(corpus):
    """⚠️ 102 条 ACK 应答的 response_code 全是 0：异常码是规范推的，不是抄的。

    这是本目录唯一一处「线上没见过」的产出，所以它需要一个显式的留痕测试。
    异常码本身合理（HART 规范命令级响应码），tshark 也会原样念出这个 uint8
    （它不带响应码值表），但没有任何真帧能证明「命令 12 报 0x10」这类配对。
    """
    assert {code for code, _ in corpus.ack_head} == {0}

def test_our_normal_device_status_is_the_rarest_one_in_the_corpus(corpus, adapter):
    """本仓正常应答回 0x00，语料 102 条里只有 1 条是 0x00（其余 0x40 / 0xD0）。

    取舍：0x40 与 0xD0 是设备真实的连续设备状态位（网关 3051 恒回 0xD0），
    生成器把它写成一个「有含义」的位组合等于替设备编造状态；tshark 一位都
    不解，预览里也只是数字，故本仓保持 0x00，异常只由 response_code 表达。
    """
    statuses = {status for _, status in corpus.ack_head}
    assert statuses == {0x00, 0x40, 0xD0}
    assert sum(1 for _, status in corpus.ack_head if status == 0x00) == 1
    _, response = _pair(adapter, "hartip.read_device_type", "normal")
    assert bytes(response["data"])[1] == 0x00
    assert bytes(response["data"])[0] == 0x00

def test_the_exception_variant_changes_exactly_one_byte(catalog, adapter):
    """异常变体与正常变体只差 response_code 那一个字节。

    模块 docstring 第二条口径的具体化：HART-IP 不靠「缩短应答」表达异常，
    命令数据形状照旧（截短会让 tshark 把后面的字段整体错位读出来）。
    """
    for name, entry in _pass_through_entries(catalog):
        if "exception" not in entry.variants:
            continue
        _, normal = _pair(adapter, name, "normal")
        _, exc = _pair(adapter, name, "exception")
        normal_data = bytes(normal["data"])
        exc_data = bytes(exc["data"])
        assert len(normal_data) == len(exc_data), name
        assert normal_data[1:] == exc_data[1:], f"{name} 的异常形态改动了一个字节以上"
        assert normal_data[0] == 0x00 and exc_data[0] != 0x00, name

def test_session_layer_frames_have_real_shapes(catalog, adapter, corpus):
    """会话层三种报文的 (类型, 标识, 长度) 全部在语料里出现过。"""
    emitted = set()
    for name in ("hartip.session_initiate", "hartip.keep_alive", "hartip.session_close"):
        for variant in catalog.operations[name].variants:
            request, response = _pair(adapter, name, variant)
            for parsed in (request, response):
                if parsed is None or parsed["is_error"]:
                    continue
                emitted.add((int(parsed["message_type"]), int(parsed["message_id"]), int(parsed["msg_length"])))
    assert emitted == {
        (framing.TYPE_REQUEST, framing.ID_SESSION_INITIATE, 13),
        (framing.TYPE_RESPONSE, framing.ID_SESSION_INITIATE, 13),
        (framing.TYPE_REQUEST, framing.ID_KEEP_ALIVE, 8),
        (framing.TYPE_RESPONSE, framing.ID_KEEP_ALIVE, 8),
        (framing.TYPE_REQUEST, framing.ID_SESSION_CLOSE, 8),
        (framing.TYPE_RESPONSE, framing.ID_SESSION_CLOSE, 8),
    }
    assert emitted <= set(corpus.session_shapes)

def test_we_only_emit_the_body_exact_session_shapes(corpus):
    """语料另有四种「体不精确」的会话报文，本仓一个都不产。

    11 字节的 Session Initiate（体 3）、9 / 10 字节的 Close / Keep Alive
    （多带体）—— tshark 对后者给 Unexpected message body，对前者把会话字段
    退化成 ``Message Data``。真实设备会这么发，生成器不该学。
    """
    exact = {(0, 0, 13), (1, 0, 13), (0, 1, 8), (1, 1, 8), (0, 2, 8), (1, 2, 8)}
    sloppy = set(corpus.session_shapes) - exact
    assert sloppy == CORPUS_ONLY_SESSION_SHAPES

def test_error_message_shapes_are_three_matched_three_inferred(catalog, adapter, corpus):
    """错误报文形状：三种有直接先例，三种只有「每维都有、组合没有」的先例。

    ⚠️ (3, 1, 9)（Session Close 出错）、(3, 3, 9)（Pass Through 出错，语料只
    给了它的历史编码 15）、(15, 0, 9)（历史编码 + 建会话）—— 三种都是规范
    里成立、语料里缺失的组合。名单必须与
    :data:`INFERRED_ERROR_SHAPES` 全等，新增错误操作时要么找到样本要么登记。
    """
    emitted = set()
    for name, entry in catalog.operations.items():
        for variant in entry.variants:
            request, response = _pair(adapter, name, variant)
            for parsed in (request, response):
                if parsed is not None and parsed["is_error"]:
                    emitted.add(
                        (int(parsed["message_type"]), int(parsed["message_id"]), int(parsed["msg_length"]))
                    )
    assert emitted & set(corpus.error_shapes) == {(3, 0, 9), (3, 2, 9), (15, 3, 9)}
    assert emitted - set(corpus.error_shapes) == INFERRED_ERROR_SHAPES

def test_error_parameter_bounds_are_the_named_values_of_the_tshark_table(catalog):
    """`error_code` 的上界 2 = tshark 值表里最后一个有名字的值。

    语料里有一条 code=9 的错误报文，tshark 念得出数字、给不出名字。本仓把
    参数收到 0..2，是因为超出值表的码在预览里只能显示「未知错误」——那不是
    一个可解释的边界。
    """
    for name in ("hartip.session_initiate_error", "hartip.pass_through_error"):
        spec = catalog.operations[name].params["error_code"]
        assert (spec["minimum"], spec["maximum"]) == (0, 2), name
    assert set(ERROR_CODES) == {0, 1, 2}

def test_unsolicited_operations_are_the_publish_and_the_two_error_frames(catalog, adapter):
    """三个操作没有应答：一条发布 + 两种错误报文（错误报文本身不再回话）。"""
    assert set(UNSOLICITED_OPERATIONS) <= set(catalog.operations)
    for name in UNSOLICITED_OPERATIONS:
        assert adapter.build_response(Operation(op=name), _ctx()) is None, name
    for name in catalog.operations:
        if name not in UNSOLICITED_OPERATIONS:
            assert adapter.build_response(Operation(op=name), _ctx()) is not None, name

def test_exception_codes_cover_every_pass_through_command(catalog):
    """17 条命令各有一个异常码，且都是非零单字节。

    键集必须等于目录的命令集：少一条就会静默回落到
    `DEFAULT_EXCEPTION_CODE`，那是「这个命令的常见错误我没想过」。
    """
    commands = {int(entry.func_code) for name, entry in _pass_through_entries(catalog)}
    assert commands == set(EXCEPTION_CODES)
    assert DEFAULT_EXCEPTION_CODE != 0x00
    for command, code in EXCEPTION_CODES.items():
        assert 1 <= code <= 0xFF, f"命令 {command} 的异常码 {code} 不是非零单字节"

def test_exception_codes_are_categorised_by_command_kind(catalog):
    """写类命令报「越界 / 要密码」，读类命令报「忙 / 记录不存在」。

    这条判据不是规范抄的，是按命令语义分组的一致性检查：全表都填 0x01
    也能过上一节，但那等于没查。语料没有非零响应可对（见
    :func:`test_the_corpus_never_shows_a_nonzero_response_code`），所以只能
    在分组层面自证。
    """
    writes = {6: 0x03, 7: 0x0E, 19: 0x0E}  # 参数越界 / 需要访问密码
    missing_record = {12: 0x10, 20: 0x10}  # 没有这个块 / 记录
    assert {c: EXCEPTION_CODES[c] for c in writes} == writes
    assert {c: EXCEPTION_CODES[c] for c in missing_record} == missing_record

def test_session_exception_errors_cover_the_session_message_ids(catalog):
    """会话层的异常通道降级成 Error 报文，错误码必须落在值表里。"""
    ids = {
        int(catalog.operations[n].func_code)
        for n in ("hartip.session_initiate", "hartip.session_close", "hartip.keep_alive")
    }
    assert ids == set(SESSION_EXCEPTION_ERRORS)
    for error in SESSION_EXCEPTION_ERRORS.values():
        assert error in ERROR_CODES, f"会话异常码 0x{error:X} 不在 tshark 值表里"

def test_both_carriers_emit_identical_bytes(catalog, adapter):
    """TCP 与 UDP 的载荷一字不差 —— HART-IP 与 FINS 最大的结构差别。

    FINS/TCP 要套 `"FINS" + length` 包装层，命令数据同构但外层不同；HART-IP
    的一个 TCP 段就是一条报文。这条不变式一旦破了，对拍就只能验其中一侧。
    """
    for name, entry in catalog.operations.items():
        for variant in entry.variants:
            over_udp, res_udp = _pair(adapter, name, variant, transport="udp")
            over_tcp, res_tcp = _pair(adapter, name, variant, transport="tcp")
            assert over_udp == over_tcp, f"{name}/{variant} 的 UDP 与 TCP 请求不同构"
            assert (res_udp is None) == (res_tcp is None), name
            if res_udp is not None:
                assert res_udp == res_tcp, f"{name}/{variant} 的应答不同构"
        assert entry.layout in LAYOUTS, name

def test_metadata_names_the_layer_and_the_message_id(catalog, adapter):
    """metadata 里的 message_id 只在会话层等于 func_code。

    Pass Through 的 func_code 是命令号，而它在线上的 message_id 恒为 3 ——
    两者混起来会让 Web 层把「命令 3」显示成「Session Close」。
    """
    for name, entry in catalog.operations.items():
        frame = adapter.build(Operation(op=name), _ctx())
        kind = _kind(entry.layout)
        expected_id = framing.ID_PASS_THROUGH if kind == "pass_through" else int(entry.func_code)
        assert frame.metadata["message_id"] == expected_id, name
        assert frame.metadata["message_type"] in MESSAGE_TYPES, name
        assert frame.metadata["transport"] == "tcp", name

def test_the_yaml_files_ship_with_the_package():
    """catalog.yaml / mutation.yaml 必须在 package-data 里 —— 漏了会在装出来的
    环境里 KeyError，而仓库内跑测试一切正常。"""
    with open(ROOT / "pyproject.toml", "rb") as handle:
        pyproject = tomllib.load(handle)
    shipped = pyproject["tool"]["setuptools"]["package-data"]["icsgen.protocols.hartip"]
    assert sorted(shipped) == ["catalog.yaml", "mutation.yaml"]
    assert CATALOG_PATH.name == "catalog.yaml" and CATALOG_PATH.is_file()
    assert CATALOG_PATH.parent == Path(__file__).resolve().parents[1] / "icsgen" / "protocols" / "hartip"

def test_registry_points_at_the_same_catalog_as_the_adapter():
    info = get_protocol("hartip")
    assert info.catalog_path == CATALOG_PATH
    assert info.name == "hartip"
    assert tuple(info.transports) == ("tcp", "udp")


# ================= 源：tests/test_hartip_adapter.py =================

#: 表里的短名拼成 catalog 全名的前缀
PREFIX = "hartip."

#: 黄金字节用的事务号与 unit_id：低 16 位是 0x1234，unit_id 是覆盖抓包那台设备
TX = 0x1234

UNIT = 0x07

#: 正常应答里主变量的位模式（50.0）
FLOAT_NORMAL = 0x42480000

def _ctx_hartip_adapter(transport: str='udp', *, transaction_id: int=TX, unit_id: int=UNIT) -> BuildContext:
    return BuildContext(transaction_id=transaction_id, unit_id=unit_id, transport=transport, seed=1)

CTX = _ctx_hartip_adapter()

TCP_CTX = _ctx_hartip_adapter('tcp')

#: (标签, 短操作名, 变体, 方向, 额外参数, 期望字节)。方向 ``req`` 走
#: `adapter.build`、``res`` 走 `build_response`。全部由本机 tshark 4.4 逐帧
#: 复核：零 Warning / Malformed，只有 4 条 Keep Alive 空体报 "No data"
#: （Note 级，空体是协议本意，见 `test_keep_alive_body_is_really_empty`）。
_GOLDEN_ROWS: tuple[tuple[str, str, str, str, tuple, str], ...] = (
    # ---- 会话层：建会话 / 保活 / 关会话 ----
    ("session_initiate/normal/req", "session_initiate", "normal", "req", (),
     "010000001234000d0100007530"),
    ("session_initiate/normal/res", "session_initiate", "normal", "res", (),
     "010100001234000d010000ea60"),
    ("session_initiate/boundary/req", "session_initiate", "boundary", "req", (),
     "010000001234000d01000927c0"),
    ("session_initiate/exception/res", "session_initiate", "exception", "res", (),
     "010300001234000901"),
    ("keep_alive/normal/req", "keep_alive", "normal", "req", (), "0100020012340008"),
    ("keep_alive/normal/res", "keep_alive", "normal", "res", (), "0101020012340008"),
    ("keep_alive/exception/res", "keep_alive", "exception", "res", (),
     "010302001234000900"),
    ("keep_alive/exception/req", "keep_alive", "exception", "req", (),
     "0100020012340008"),
    ("session_close/normal/req", "session_close", "normal", "req", (),
     "0100010012340008"),
    ("session_close/exception/res", "session_close", "exception", "res", (),
     "010301001234000902"),
    # ---- 错误报文：message_type 3 与历史编码 15 ----
    ("session_initiate_error/normal", "session_initiate_error", "normal", "req", (),
     "010300001234000901"),
    ("session_initiate_error/boundary", "session_initiate_error", "boundary", "req", (),
     "010300001234000902"),
    ("session_initiate_error/exception", "session_initiate_error", "exception", "req",
     (), "010f00001234000901"),
    ("pass_through_error/normal", "pass_through_error", "normal", "req", (),
     "010303001234000901"),
    ("pass_through_error/exception", "pass_through_error", "exception", "req", (),
     "010f03001234000901"),
    # ---- 命令 0 读设备类型：24 字节应答，四种层形状都在这里 ----
    ("read_device_type/normal/req", "read_device_type", "normal", "req", (),
     "010003001234001182264e0000d2000038"),
    ("read_device_type/normal/res", "read_device_type", "normal", "res", (),
     "010103001234002986264e0000d200180000fe264e0507010e0c000000d205020002d0002600268430"),
    ("read_device_type/boundary/res", "read_device_type", "boundary", "res", (),
     "010103001234002986264e0000d200180000ffffff05ff010e0c000000d205020002d0ffff0026fffc"),
    ("read_device_type/exception/res", "read_device_type", "exception", "res", (),
     "010103001234002986264e0000d200180100fe264e0507010e0c000000d205020002d0002600268431"),
    ("read_device_type/preambles5/req", "read_device_type", "normal", "req",
     (("preambles", 5),), "0100030012340016ffffffffff82264e0000d20000c7"),
    ("read_device_type/polling/req", "read_device_type", "normal", "req",
     (("address_type", 0),), "010003001234000d0207000005"),
    ("read_device_type/expansion3/res", "read_device_type", "normal", "res",
     (("expansion_count", 3),),
     "010103001234002ce6264e0000d200000000180000fe264e0507010e0c000000d205020002d0002600268450"),
    # ---- 命令 1 / 2 / 3：三个读浮点的形状 ----
    ("read_primary_variable/normal/req", "read_primary_variable", "normal", "req", (),
     "010003001234001182264e0000d2010039"),
    ("read_primary_variable/exception/req", "read_primary_variable", "exception", "req",
     (), "010003001234001182264e0000d2010039"),
    ("read_primary_variable/normal/res", "read_primary_variable", "normal", "res", (),
     "010103001234001886264e0000d201070000034248000033"),
    ("read_primary_variable/boundary/res", "read_primary_variable", "boundary", "res", (),
     "010103001234001886264e0000d201070000ff437f0000f9"),
    ("read_primary_variable/exception/res", "read_primary_variable", "exception", "res",
     (), "010103001234001886264e0000d201070a00034248000039"),
    ("read_loop_current/normal/res", "read_loop_current", "normal", "res", (),
     "010103001234001b86264e0000d2020a00004080000042480000fe"),
    ("read_loop_current/boundary/res", "read_loop_current", "boundary", "res", (),
     "010103001234001b86264e0000d2020a0000437f0000437f000034"),
    ("read_loop_current/exception/res", "read_loop_current", "exception", "res", (),
     "010103001234001b86264e0000d2020a01004080000042480000ff"),
    ("read_dynamic_variables/normal/res", "read_dynamic_variables", "normal", "res", (),
     "010103001234002b86264e0000d2031a000040800000034248000003424800001f412000001f41200000e5"),
    ("read_dynamic_variables/boundary/res", "read_dynamic_variables", "boundary", "res",
     (),
     "010103001234002b86264e0000d2031a000040800000ff437f000003437f00001f437f00001f437f000019"),
    ("read_dynamic_variables/exception/res", "read_dynamic_variables", "exception", "res",
     (),
     "010103001234002b86264e0000d2031a020040800000034248000003424800001f412000001f41200000e7"),
    # ---- 命令 3 的发布形态：同布局、BACK 帧、轮询地址、没有应答 ----
    ("burst_publish/normal", "burst_publish", "normal", "req", (),
     "01020300123400270101031a000040800000034248000003424800001f412000001f41200000d9"),
    ("burst_publish/boundary", "burst_publish", "boundary", "req", (),
     "01020300123400270101031a00004080000003437f000003437f00001f437f00001f437f0000d9"),
    ("burst_publish/maxaddress", "burst_publish", "normal", "req", (("address", 31),),
     "0102030012340027011f031a000040800000034248000003424800001f412000001f41200000c7"),
    ("burst_publish/preambles20", "burst_publish", "normal", "req", (("preambles", 20),),
     "010203001234003bffffffffffffffffffffffffffffffffffffffff"
     "0101031a000040800000034248000003424800001f412000001f41200000d9"),
    # ---- 组态写入 6 / 7 / 19：唯一一组请求带数据、应答回显的命令 ----
    ("write_poll_address/normal/req", "write_poll_address", "normal", "req", (),
     "010003001234001382264e0000d20602010439"),
    ("write_poll_address/normal/res", "write_poll_address", "normal", "res", (),
     "010103001234001586264e0000d20604000001043b"),
    ("write_poll_address/boundary/req", "write_poll_address", "boundary", "req", (),
     "010003001234001382264e0000d206020f0734"),
    ("write_poll_address/boundary/res", "write_poll_address", "boundary", "res", (),
     "010103001234001586264e0000d2060400000f0736"),
    ("write_poll_address/exception/res", "write_poll_address", "exception", "res", (),
     "010103001234001586264e0000d206040300010438"),
    ("set_burst_mode/normal/req", "set_burst_mode", "normal", "req", (),
     "010003001234001282264e0000d20701043a"),
    ("set_burst_mode/boundary/req", "set_burst_mode", "boundary", "req", (),
     "010003001234001282264e0000d207010739"),
    ("set_burst_mode/normal/res", "set_burst_mode", "normal", "res", (),
     "010103001234001586264e0000d20704000000043b"),
    ("set_burst_mode/exception/res", "set_burst_mode", "exception", "res", (),
     "010103001234001586264e0000d207040e00000435"),
    # ---- 其余读命令：每种布局至少一条 normal ----
    ("read_classifications/normal/res", "read_classifications", "normal", "res", (),
     "010103001234001786264e0000d2080600000a0a0a0a32"),
    ("read_classifications/expansion2/res", "read_classifications", "normal", "res",
     (("expansion_count", 2),), "0101030012340019c6264e0000d20000080600000a0a0a0a72"),
    ("read_classifications/exception/res", "read_classifications", "exception", "res", (),
     "010103001234001786264e0000d2080602000a0a0a0a30"),
    ("read_device_variable_statistics/normal/req", "read_device_variable_statistics",
     "normal", "req", (), "010003001234001582264e0000d209040001020335"),
    ("read_device_variable_statistics/normal/res", "read_device_variable_statistics",
     "normal", "res", (),
     "010103001234003886264e0000d209270000d0000a034248000000010a034248000000020a1f4120000000030a1f412000000000010000c3"),
    ("read_device_variable_statistics/boundary/res", "read_device_variable_statistics",
     "boundary", "res", (),
     "010103001234003886264e0000d209270000ff000a03437f000000010a03437f000000020a1f437f00000"
     "0030a1f437f00000000010000ec"),
    ("read_device_variable_statistics/exception/res", "read_device_variable_statistics",
     "exception", "res", (),
     "010103001234003886264e0000d209270200d0000a034248000000010a034248000000020a1f4120000000030a1f412000000000010000c1"),
    ("read_message/normal/res", "read_message", "normal", "res", (),
     "010103001234002b86264e0000d20c1a00004943532047454e455241544f52205445535420202020202036"),
    ("read_message/exception/res", "read_message", "exception", "res", (),
     "010103001234002b86264e0000d20c1a10004943532047454e455241544f52205445535420202020202026"),
    ("read_dynamic_device_variables/normal/res", "read_dynamic_device_variables",
     "normal", "res", (),
     "010103001234002886264e0000d20d170000776968617274677747454e455241544f5220120b1a57"),
    ("read_dynamic_device_variables/boundary/res", "read_dynamic_device_variables",
     "boundary", "res", (),
     "010103001234002886264e0000d20d170000776968617274677747454e455241544f52201f0c6324"),
    ("read_dynamic_device_variables/exception/res", "read_dynamic_device_variables",
     "exception", "res", (),
     "010103001234002886264e0000d20d170100776968617274677747454e455241544f5220120b1a56"),
    ("read_transducer_calibration/normal/res", "read_transducer_calibration", "normal",
     "res", (), "010103001234002386264e0000d20e12000000001403437f000000000000412000006a"),
    ("read_transducer_calibration/boundary/res", "read_transducer_calibration", "boundary",
     "res", (), "010103001234002386264e0000d20e120000000014ff437f0000437f0000437f0000f7"),
    ("read_lower_device_variables/normal/res", "read_lower_device_variables", "normal",
     "res", (), "010103001234002586264e0000d20f140000000003437f0000000000003f800000000000a7"),
    ("read_lower_device_variables/boundary/res", "read_lower_device_variables", "boundary",
     "res", (), "010103001234002586264e0000d20f140000ffffff437f0000437f0000437f0000ff00001b"),
    ("read_final_assembly_number/normal/res", "read_final_assembly_number", "normal",
     "res", (), "010103001234001686264e0000d21005000030303118"),
    ("read_final_assembly_number/exception/res", "read_final_assembly_number", "exception",
     "res", (), "010103001234001686264e0000d21005010030303119"),
    ("write_final_assembly_number/normal/req", "write_final_assembly_number", "normal",
     "req", (), "010003001234001482264e0000d2130330303119"),
    ("write_final_assembly_number/normal/res", "write_final_assembly_number", "normal",
     "res", (), "010103001234001686264e0000d2130500003030311b"),
    ("write_final_assembly_number/exception/res", "write_final_assembly_number",
     "exception", "res", (), "010103001234001686264e0000d213050e0030303115"),
    ("read_long_device_tag/normal/res", "read_long_device_tag", "normal", "res", (),
     "010103001234003386264e0000d21422000077696861727467770000000000000000000000000000000000000000000000000b"),
    ("read_long_device_tag/exception/res", "read_long_device_tag", "exception", "res", (),
     "010103001234003386264e0000d21422100077696861727467770000000000000000000000000000000000000000000000001b"),
    ("read_configuration_change_counter/normal/res", "read_configuration_change_counter",
     "normal", "res", (), "010103001234001586264e0000d22604000000021c"),
    ("read_configuration_change_counter/boundary/res", "read_configuration_change_counter",
     "boundary", "res", (), "010103001234001586264e0000d226040000ffff1e"),
    ("read_device_status/normal/res", "read_device_status", "normal", "res", (),
     "010103001234002086264e0000d2300f00001004070000000200000000000012"),
    ("read_device_status/boundary/res", "read_device_status", "boundary", "res", (),
     "010103001234002086264e0000d2300f0000100407000000ffffff00000000ef"),
    ("read_device_status/exception/res", "read_device_status", "exception", "res", (),
     "010103001234002086264e0000d2300f01001004070000000200000000000013"),
)

#: 展开成 pytest 参数（用标签做用例名，失败时一眼看出是哪条形状变了）
GOLDEN = tuple(
    pytest.param(short, variant, side, dict(params), expected, id=label)
    for label, short, variant, side, params, expected in _GOLDEN_ROWS
)

#: 四种分层：建会话、空体会话报文、错误报文、透明段
LAYERS = ("session_initiate", "session", "error", "pass_through")

#: 没有应答的操作（短名）
UNSOLICITED_SHORTS = frozenset(name[len(PREFIX) :] for name in UNSOLICITED_OPERATIONS)

@pytest.fixture(scope='module')
def adapter_hartip_adapter() -> HartipAdapter:
    return load_hartip_adapter()

def _layer(adapter_hartip_adapter: HartipAdapter, short: str) -> str:
    """这一条操作落在哪一层 —— 与 `adapter._kind` 同口径，但只用公开常量判。

    直接抄私有函数会让测试与实现同错，所以这里按 catalog 的布局名重新推一遍：
    `session_initiate` / `empty` / `error_body` 三个布局之外都是透明段。
    """
    layout = adapter_hartip_adapter.catalog.operations[PREFIX + short].layout
    if layout == 'session_initiate':
        return 'session_initiate'
    if layout == 'empty':
        return 'session'
    if layout == 'error_body':
        return 'error'
    return 'pass_through'

def _build(adapter_hartip_adapter: HartipAdapter, short: str, variant: str='normal', side: str='req', params: dict | None=None, ctx: BuildContext=CTX) -> ProtocolFrame:
    """按 (操作, 变体, 方向) 生成一帧，应答分支为 None 时直接失败。"""
    operation = Operation(op=PREFIX + short, params=dict(params or {}), variant=Variant(variant))
    frame = adapter_hartip_adapter.build(operation, ctx) if side == 'req' else adapter_hartip_adapter.build_response(operation, ctx)
    assert frame is not None, f'{short}/{variant} 没有应答'
    return frame

def _payload(adapter_hartip_adapter: HartipAdapter, *args, **kwargs) -> bytes:
    return _build(adapter_hartip_adapter, *args, **kwargs).payload

def _transparent(adapter_hartip_adapter: HartipAdapter, *args, **kwargs) -> dict:
    """生成并按 `framing.parse_frame` 拆开，用于按字段（而不是按偏移）断言。"""
    return framing.parse_frame(_payload(adapter_hartip_adapter, *args, **kwargs))

def _data_start(parsed: dict) -> int:
    """命令数据第一个字节（response_code）在整帧里的下标。"""
    return int(parsed["command_offset"]) + 2

def _shorts_by_layer(layer: str, adapter_hartip_adapter: HartipAdapter) -> list[str]:
    return [name[len(PREFIX):] for name, entry in adapter_hartip_adapter.catalog.operations.items() if _layer(adapter_hartip_adapter, name[len(PREFIX):]) == layer]

@pytest.mark.parametrize(('short', 'variant', 'side', 'params', 'expected'), GOLDEN)
def test_golden_bytes(adapter_hartip_adapter, short, variant, side, params, expected):
    frame = _build(adapter_hartip_adapter, short, variant, side, params)
    assert frame.payload.hex() == expected

def test_the_golden_table_is_seventy_four_rows_and_unique():
    labels = [row[0] for row in _GOLDEN_ROWS]
    assert len(labels) == 74
    assert len(set(labels)) == 74, "标签重复会掩盖漏钉的用例"

def test_the_golden_table_covers_every_operation(adapter_hartip_adapter):
    """23 个操作全在表里 —— 新增操作时这条会红，逼着补黄金字节。"""
    covered = {short for _, short, *_ in _GOLDEN_ROWS}
    declared = {name[len(PREFIX):] for name in adapter_hartip_adapter.catalog.operations}
    assert covered == declared, f'没有黄金字节的操作：{sorted(declared - covered)}'

def test_the_golden_table_covers_every_layout(adapter_hartip_adapter):
    """20 种命令数据形状全被钉住（23 个操作共用 20 种布局）。"""
    covered = {adapter_hartip_adapter.catalog.operations[PREFIX + short].layout for _, short, *_ in _GOLDEN_ROWS}
    assert covered == set(LAYOUTS), f'这些布局没有黄金字节：{sorted(set(LAYOUTS) - covered)}'

def test_the_golden_table_covers_all_four_layers(adapter_hartip_adapter):
    """会话 / 空体 / 错误 / 透明段四层都至少有一条 req 与一条 res（错误层只有 req）。"""
    by_layer: dict[str, set[str]] = {layer: set() for layer in LAYERS}
    for _, short, _, side, _params, _hex in _GOLDEN_ROWS:
        by_layer[_layer(adapter_hartip_adapter, short)].add(side)
    assert by_layer == {'session_initiate': {'req', 'res'}, 'session': {'req', 'res'}, 'error': {'req'}, 'pass_through': {'req', 'res'}}

def test_every_golden_frame_is_self_consistent(adapter_hartip_adapter):
    """每条黄金字节都要过自家解析器：长度诚实、无多余字节、校验和正确。

    ⚠️ 校验和这一条**只有本仓能判**：tshark 解出 `hart_ip.pt.checksum` 却不校验
    它（坏校验和零告警），所以对拍通过不代表校验和对。
    """
    for label, short, variant, side, params, expected in _GOLDEN_ROWS:
        parsed = framing.parse_frame(bytes.fromhex(expected))
        assert parsed['version'] == framing.VERSION, label
        assert parsed['msg_length'] == len(expected) // 2, label
        assert parsed['trailing'] == 0, label
        if parsed['has_transparent']:
            assert parsed['checksum_ok'] is True, label
            assert parsed['command'] == adapter_hartip_adapter.catalog.operations[PREFIX + short].func_code

def test_the_golden_table_pins_the_request_side_unchanged_by_variant():
    """⚠️ 异常变体不动请求帧：表里同一操作的 req 行若同时给了 normal 与
    exception，两者的字节必须完全相同（`read_primary_variable` 就是这一对）。
    """
    by_key: dict[tuple[str, str], str] = {
        (short, variant): hex_
        for _label, short, variant, side, params, hex_ in _GOLDEN_ROWS
        if side == "req" and not params
    }
    paired = [
        short
        for (short, variant), _hex in by_key.items()
        if variant == "exception" and (short, "normal") in by_key
    ]
    assert sorted(paired) == [
        "keep_alive",
        "pass_through_error",
        "read_primary_variable",
        "session_initiate_error",
    ]
    unchanged = sorted(s for s in paired if by_key[(s, "normal")] == by_key[(s, "exception")])
    assert unchanged == ["keep_alive", "read_primary_variable"]
    # 剩下的就是两条错误报文：它们的「出错」只体现在 message_type 一个字节上
    for short in sorted(set(paired) - set(unchanged)):
        normal = bytes.fromhex(by_key[(short, "normal")])
        exception = bytes.fromhex(by_key[(short, "exception")])
        assert len(normal) == len(exception), short
        assert {i for i in range(len(normal)) if normal[i] != exception[i]} == {1}, short
        assert normal[1] == framing.TYPE_ERROR, short
        assert exception[1] == framing.TYPE_ERROR_LEGACY, short

def test_head_is_eight_bytes_and_length_counts_the_whole_frame(adapter_hartip_adapter):
    """⚠️ msg_length 数的是**整帧含头**（实测 13 / 8），与 FINS 包装层差 8。"""
    frame = _payload(adapter_hartip_adapter, 'session_initiate')
    assert frame[:2] == bytes([framing.VERSION, framing.TYPE_REQUEST])
    assert int.from_bytes(frame[6:8], 'big') == len(frame) == 13
    keep_alive = _payload(adapter_hartip_adapter, 'keep_alive')
    assert int.from_bytes(keep_alive[6:8], 'big') == len(keep_alive) == 8

def test_response_flips_the_message_type_and_keeps_the_transaction_id(adapter_hartip_adapter):
    """请求与应答同号（实测一次会话里两边都是同一个 2 字节号）。"""
    for short in ('session_initiate', 'keep_alive', 'session_close', 'read_message'):
        request = framing.parse_frame(_payload(adapter_hartip_adapter, short, side='req'))
        response = framing.parse_frame(_payload(adapter_hartip_adapter, short, side='res'))
        assert request['message_type'] == framing.TYPE_REQUEST
        assert response['message_type'] == framing.TYPE_RESPONSE
        assert request['transaction_id'] == response['transaction_id'] == TX

def test_message_id_points_at_the_layer(adapter_hartip_adapter):
    """空体报文与错误报文的 message_id 各回指自己；透明段一律是 3。"""
    assert _transparent(adapter_hartip_adapter, 'keep_alive')['message_id'] == framing.ID_KEEP_ALIVE
    assert _transparent(adapter_hartip_adapter, 'session_close')['message_id'] == framing.ID_SESSION_CLOSE
    assert _transparent(adapter_hartip_adapter, 'session_initiate_error')['message_id'] == framing.ID_SESSION_INITIATE
    assert _transparent(adapter_hartip_adapter, 'pass_through_error')['message_id'] == framing.ID_PASS_THROUGH
    for short in ('read_device_type', 'write_poll_address', 'burst_publish'):
        parsed = _transparent(adapter_hartip_adapter, short, side='res' if short != 'burst_publish' else 'req')
        assert parsed['message_id'] == framing.ID_PASS_THROUGH, short

def test_transaction_id_is_masked_to_two_bytes(adapter_hartip_adapter):
    """⚠️ 内核给的事务号可以是任意整数，头里只有 2 字节 —— 取低 16 位。"""
    wide = BuildContext(305419896, unit_id=UNIT, transport='udp', seed=1)
    frame = _payload(adapter_hartip_adapter, 'read_device_type', ctx=wide)
    assert frame[4:6] == (305419896 & TRANSACTION_MASK).to_bytes(2, 'big')
    assert framing.parse_frame(frame)['transaction_id'] == 22136
    metadata = _build(adapter_hartip_adapter, 'read_device_type', ctx=wide).metadata
    assert metadata['transaction_id'] == 22136

def test_publish_uses_message_type_two_and_a_back_frame(adapter_hartip_adapter):
    """突发发布：message_type Publish(2) + 帧类型 BACK(1)，真机不给应答。"""
    parsed = _transparent(adapter_hartip_adapter, 'burst_publish')
    assert parsed['message_type'] == framing.TYPE_PUBLISH
    assert parsed['frame_type'] == framing.FRAME_TYPE_BACK
    assert parsed['is_response'] is True
    assert parsed['word_count'] == 26

def test_request_and_response_frame_types_are_stx_and_ack(adapter_hartip_adapter):
    """请求 STX(2)、应答 ACK(6) —— 从真帧分隔符 0x82 / 0x86 反解出来的三个值。"""
    request = _transparent(adapter_hartip_adapter, 'read_device_type', side='req')
    response = _transparent(adapter_hartip_adapter, 'read_device_type', side='res')
    assert request['frame_type'] == framing.FRAME_TYPE_STX
    assert response['frame_type'] == framing.FRAME_TYPE_ACK
    assert request['delimiter'] == 130
    assert response['delimiter'] == 134

def test_unique_address_is_five_bytes_and_defaults_to_the_real_device(adapter_hartip_adapter):
    """缺省地址是那台 Rosemount 的唯一地址 0x264E0000D2，占 5 字节。"""
    parsed = _transparent(adapter_hartip_adapter, 'read_device_type', side='req')
    assert parsed['address_type'] == framing.ADDRESS_UNIQUE
    assert parsed['address'] == DEFAULT_UNIQUE_ADDRESS == 164517380306
    entry = adapter_hartip_adapter.catalog.operations['hartip.read_device_type']
    assert entry.params['address']['default'] == DEFAULT_UNIQUE_ADDRESS, 'catalog 缺省值与 adapter 常量是两个事实源，必须相等'

def test_polling_address_is_one_byte_and_only_the_low_five_bits_count(adapter_hartip_adapter):
    """轮询形态下地址缩成 1 字节，整帧短 4 字节；tshark 按 `字节 & 0x1F` 念它。"""
    unique = _transparent(adapter_hartip_adapter, 'read_device_type', side='req')
    polling = _transparent(adapter_hartip_adapter, 'read_device_type', side='req', params={'address_type': 0})
    assert polling['address_type'] == framing.ADDRESS_POLLING
    assert int(polling['msg_length']) == int(unique['msg_length']) - 4
    assert unique['delimiter'] & 128 != polling['delimiter'] & 128
    maxed = _transparent(adapter_hartip_adapter, 'read_device_type', side='req', params={'address_type': 0, 'address': 31})
    assert maxed['address'] == POLLING_ADDRESS_LIMIT == 31

def test_burst_publish_caps_its_address_at_the_polling_limit(adapter_hartip_adapter):
    """⚠️ burst_publish 的 address 上界写成 31 不是随手写的：它是轮询地址操作，
    超过 `POLLING_ADDRESS_LIMIT` 的值会被 `_address` 丢掉、回落到 unit_id。"""
    entry = adapter_hartip_adapter.catalog.operations['hartip.burst_publish']
    assert entry.params['address']['maximum'] == POLLING_ADDRESS_LIMIT
    assert entry.params['address_type']['default'] == framing.ADDRESS_POLLING
    assert _transparent(adapter_hartip_adapter, 'burst_publish')['address'] == 1

@pytest.mark.parametrize(('address_type', 'address', 'unit_id', 'expected'), [(1, 0, 7, DEFAULT_UNIQUE_ADDRESS), (1, 73588229205, 7, 73588229205), (1, 0, 255, DEFAULT_UNIQUE_ADDRESS), (0, 31, 7, 31), (0, 5, 7, 5), (0, 32, 7, 7), (0, DEFAULT_UNIQUE_ADDRESS, 9, 9), (0, 0, 7, 7), (0, 0, 255, POLLING_FALLBACK_ADDRESS), (0, 0, 0, POLLING_FALLBACK_ADDRESS), (0, 0, 40, POLLING_FALLBACK_ADDRESS), (0, 0, 30, 30)])
def test_polling_address_falls_back_through_the_documented_chain(adapter_hartip_adapter, address_type: int, address: int, unit_id: int, expected: int):
    """回落链：显式参数 → ``ctx.unit_id`` → 0x01（与 DNP3 的 unit_id 约定同口径）。"""
    parsed = _transparent(adapter_hartip_adapter, 'read_device_type', side='req', params={'address_type': address_type, 'address': address}, ctx=_ctx_hartip_adapter(unit_id=unit_id))
    assert parsed['address'] == expected

def test_the_address_field_sits_right_after_the_delimiter(adapter_hartip_adapter):
    """地址偏移 = 分隔符之后，长度由 address_type 决定 —— 变异白名单靠这两个偏移定位。"""
    parsed = _transparent(adapter_hartip_adapter, 'read_device_type', side='req')
    assert parsed['address_offset'] == 8 + 1
    assert parsed['command_offset'] == parsed['address_offset'] + framing.UNIQUE_ADDRESS_LEN
    assert parsed['checksum_offset'] == parsed['msg_length'] - 1

def test_write_responses_echo_the_request_bytes(adapter_hartip_adapter):
    """⚠️ 写类命令的应答把请求参数原样吐回（真机行为）。

    边界值那对最能说明问题：请求写 0x0F / 0x07，应答末尾必须还是 0x0F / 0x07。
    删掉 `_response_values` 里「同名即回显」那条，应答会退回布局缺省值。
    """
    for short in ('write_poll_address', 'write_final_assembly_number'):
        for variant in ('normal', 'boundary'):
            request = framing.parse_frame(_payload(adapter_hartip_adapter, short, variant, side='req'))
            response = framing.parse_frame(_payload(adapter_hartip_adapter, short, variant, side='res'))
            written = bytes(request['data'])
            echoed = bytes(response['data'])[2:]
            assert echoed == written, f'{short}/{variant}'

def test_set_burst_mode_echoes_only_the_field_it_has(adapter_hartip_adapter):
    """命令 7 的请求只有 1 个模式码，应答按命令 6 那张表解出 2 字节：

    回显只补上 `loop_current_mode`，请求里根本没有的 `poll_address` 落回布局缺省
    0 —— 黄金字节 `set_burst_mode/normal/res` 末尾的 `0004` 就是这么来的。
    """
    parsed = _transparent(adapter_hartip_adapter, 'set_burst_mode', side='res')
    assert bytes(parsed['data']) == bytes([0, 0, 0, 4])

def test_read_requests_are_empty_bodies(adapter_hartip_adapter):
    """13 条读命令的请求 word_count 为 0 —— 参数全在应答侧，这是本协议的特殊处。"""
    transparent = _shorts_by_layer('pass_through', adapter_hartip_adapter)
    assert len(transparent) == 18
    zeros = [short for short in transparent if framing.parse_frame(_payload(adapter_hartip_adapter, short, side='req'))['word_count'] == 0]
    assert len(zeros) == 13, f'空体读命令的数量变了：{sorted(zeros)}'
    carrying = sorted(set(transparent) - set(zeros))
    assert carrying == ['burst_publish', 'read_device_variable_statistics', 'set_burst_mode', 'write_final_assembly_number', 'write_poll_address']

def test_boundary_tops_the_response_scalars(adapter_hartip_adapter):
    """⚠️ 应答侧的顶格由适配器补：内核 `plan_variant` 只顶 `layout.request`。"""
    parsed = _transparent(adapter_hartip_adapter, 'read_primary_variable', 'boundary', side='res')
    data = bytes(parsed['data'])
    assert data[0] == 0
    assert data[2] == 255
    assert int.from_bytes(data[3:7], 'big') == FLOAT_MAX
    assert data[1] == 0

def test_boundary_only_tops_fields_the_catalog_declares(adapter_hartip_adapter):
    """命令 3 的应答里环路电流**不被顶格**：catalog 没把它列成参数，于是落回
    布局缺省 4.0（0x40800000），而四个变量值全顶到 255.0。

    这条钉的是「顶格的来源是 catalog，不是布局」—— 把 `_response_values`
    改成遍历布局字段，这里立刻红。
    """
    normal = bytes(_transparent(adapter_hartip_adapter, 'read_dynamic_variables', side='res')['data'])
    boundary = bytes(_transparent(adapter_hartip_adapter, 'read_dynamic_variables', 'boundary', side='res')['data'])
    assert normal[:6] == boundary[:6]
    assert normal[2:6].hex() == '40800000' == boundary[2:6].hex()
    assert boundary.count(FLOAT_MAX.to_bytes(4, 'big')) == 4
    assert normal.count(FLOAT_MAX.to_bytes(4, 'big')) == 0

def test_session_response_timer_is_the_gateways_own_number(adapter_hartip_adapter):
    """⚠️ 会话层不回显：请求 30000 ms、应答 60000 ms（实测真帧那对数字）。"""
    request = framing.parse_frame(_payload(adapter_hartip_adapter, 'session_initiate', side='req'))
    response = framing.parse_frame(_payload(adapter_hartip_adapter, 'session_initiate', side='res'))
    assert request['inactivity_close_timer'] == 30000
    assert response['inactivity_close_timer'] == 60000
    assert request['host_type'] == response['host_type'] == framing.HOST_PRIMARY

def test_explicit_session_param_reaches_both_directions(adapter_hartip_adapter):
    """用户显式给的参数优先于布局缺省 —— 但只在他真的给了的时候。"""
    frames = [framing.parse_frame(_payload(adapter_hartip_adapter, 'session_initiate', side=side, params={'inactivity_close_timer': 45000})) for side in ('req', 'res')]
    assert [int(f['inactivity_close_timer']) for f in frames] == [45000, 45000]

def test_boundary_beats_the_catalog_default_on_the_session_layer(adapter_hartip_adapter):
    """boundary 排在缺省参数之前：请求与应答都顶到上界 600000 ms。"""
    for side in ('req', 'res'):
        parsed = framing.parse_frame(_payload(adapter_hartip_adapter, 'session_initiate', 'boundary', side))
        assert parsed['inactivity_close_timer'] == 600000, side

def test_boundary_tops_the_error_code(adapter_hartip_adapter):
    """错误报文的 error_code 上界是 2（`ERROR_CODES` 全集），boundary 顶到它。"""
    normal = framing.parse_frame(_payload(adapter_hartip_adapter, 'session_initiate_error', side='req'))
    boundary = framing.parse_frame(_payload(adapter_hartip_adapter, 'session_initiate_error', 'boundary', side='req'))
    assert normal['error_code'] == 1
    assert boundary['error_code'] == 2

def _pass_through_with_exception(adapter_hartip_adapter: HartipAdapter) -> list[str]:
    return [name[len(PREFIX):] for name, entry in adapter_hartip_adapter.catalog.operations.items() if _layer(adapter_hartip_adapter, name[len(PREFIX):]) == 'pass_through' and 'exception' in entry.variants]

def test_transparent_exception_changes_exactly_two_bytes(adapter_hartip_adapter):
    """⚠️ 透明段的异常只换 response_code 一字节，命令数据形状照旧。

    第二处字节差是校验和（XOR 必然跟着变）。截短应答看着更像「真出错」，
    但 tshark 按 word_count 解数据，少给字节会把后面的字段整体错位读出来 ——
    于是「逻辑错误」变成「结构脏帧」，两种故障没法分别归因。
    """
    shorts = _pass_through_with_exception(adapter_hartip_adapter)
    assert len(shorts) == 17, f'带异常变体的透明段操作数量变了：{sorted(shorts)}'
    for short in shorts:
        normal = _payload(adapter_hartip_adapter, short, side='res')
        exception = _payload(adapter_hartip_adapter, short, 'exception', side='res')
        assert len(normal) == len(exception), short
        differing = {i for i in range(len(normal)) if normal[i] != exception[i]}
        start = _data_start(framing.parse_frame(normal))
        assert differing == {start, len(normal) - 1}, short
        assert normal[start] == 0, short
        assert exception[-1] == normal[-1] ^ exception[start], short

def test_exception_code_follows_the_command_table(adapter_hartip_adapter):
    """每条命令的异常码来自 `EXCEPTION_CODES`（按 HART 规范推，语料里没有先例）。"""
    for short in _pass_through_with_exception(adapter_hartip_adapter):
        func_code = int(adapter_hartip_adapter.catalog.operations[PREFIX + short].func_code)
        data = bytes(_transparent(adapter_hartip_adapter, short, 'exception', side='res')['data'])
        assert data[0] == EXCEPTION_CODES[func_code], short
        metadata = _build(adapter_hartip_adapter, short, 'exception', 'res').metadata
        assert metadata['exception_code'] == metadata['response_code'] == data[0]

def test_the_response_code_is_always_zero_on_normal_variants(adapter_hartip_adapter):
    for short in _pass_through_with_exception(adapter_hartip_adapter):
        data = bytes(_transparent(adapter_hartip_adapter, short, side='res')['data'])
        assert data[0] == 0, short
        metadata = _build(adapter_hartip_adapter, short, side='res').metadata
        assert metadata['response_code'] == 0 and 'exception_code' not in metadata

def test_an_unlisted_command_falls_back_to_the_default_code(adapter_hartip_adapter):
    """查不到表的操作给 0x01（设备忙），不抛错 —— 目录扩了命令也不会崩生成器。"""
    ghost = OperationEntry(name='hartip.ghost', layout='read_primary_variable', func_code=99)
    assert 99 not in EXCEPTION_CODES
    operation = Operation(op='hartip.ghost', variant=Variant.EXCEPTION)
    assert HartipAdapter._response_code(ghost, operation) == DEFAULT_EXCEPTION_CODE
    assert HartipAdapter._session_error(ghost) == DEFAULT_SESSION_ERROR

def test_illegal_fc_variant_uses_the_same_tables(adapter_hartip_adapter):
    """目录没声明 illegal_fc，但内核有这一档：两条通道都按 exception 同一张表给码。"""
    entry = adapter_hartip_adapter.catalog.operations['hartip.write_poll_address']
    operation = Operation(op='hartip.write_poll_address', variant=Variant.ILLEGAL_FC)
    assert HartipAdapter._response_code(entry, operation) == EXCEPTION_CODES[6]
    session_entry = adapter_hartip_adapter.catalog.operations['hartip.keep_alive']
    assert HartipAdapter._session_error(session_entry) == SESSION_EXCEPTION_ERRORS[2]

def test_session_exception_degrades_the_response_to_an_error_message(adapter_hartip_adapter):
    """⚠️ 会话层没有「带错误码的应答」这种形态，异常只能整条降级成 Error 报文。"""
    cases = {'session_initiate': (framing.ID_SESSION_INITIATE, framing.ERROR_PRIMARY_UNAVAILABLE), 'session_close': (framing.ID_SESSION_CLOSE, framing.ERROR_SERVICE_UNAVAILABLE), 'keep_alive': (framing.ID_KEEP_ALIVE, framing.ERROR_SESSION_CLOSED)}
    for short, (message_id, error_code) in cases.items():
        normal = framing.parse_frame(_payload(adapter_hartip_adapter, short, side='res'))
        exception = framing.parse_frame(_payload(adapter_hartip_adapter, short, 'exception', 'res'))
        assert normal['message_type'] == framing.TYPE_RESPONSE
        assert exception['message_type'] == framing.TYPE_ERROR, short
        assert exception['message_id'] == message_id, short
        assert exception['error_code'] == error_code, short
        assert exception['msg_length'] == 9, short
        metadata = _build(adapter_hartip_adapter, short, 'exception', 'res').metadata
        assert metadata['exception_code'] == error_code
        assert 'response_code' not in metadata, short

def test_session_error_response_equals_the_hand_written_error_message(adapter_hartip_adapter):
    """同一故障的两种写法必须逐字节相同：Session Initiate 的异常应答就是
    一条 Session Initiate Error 报文（黄金字节里那两行 hex 完全一致）。"""
    degraded = _payload(adapter_hartip_adapter, 'session_initiate', 'exception', 'res')
    explicit = _payload(adapter_hartip_adapter, 'session_initiate_error', side='req')
    assert degraded == explicit

def test_error_variant_switches_to_the_legacy_message_type(adapter_hartip_adapter):
    """错误报文自身出错 → 换历史编码 15。tshark 与 3 同样按 Error 解。"""
    for short in ('session_initiate_error', 'pass_through_error'):
        normal = framing.parse_frame(_payload(adapter_hartip_adapter, short, side='req'))
        exception = framing.parse_frame(_payload(adapter_hartip_adapter, short, 'exception', 'req'))
        assert normal['message_type'] == framing.TYPE_ERROR, short
        assert exception['message_type'] == framing.TYPE_ERROR_LEGACY, short
        assert normal['error_code'] == exception['error_code'], short
        assert normal['msg_length'] == exception['msg_length'] == 9

def test_keep_alive_body_is_really_empty(adapter_hartip_adapter):
    """⚠️ 保活 / 关会话带体就是 tshark 的 Warning/Unexpected message body。

    实测覆盖抓包里有 4 条这样的帧；本仓的 `build_session_message` 干脆不接受
    命令数据，所以这两条操作的请求与正常应答都停在 msg_length 8。异常变体
    的应答是例外 —— 它整条降级成 Error 报文，不再是这一层的帧形。
    """
    for short in ('keep_alive', 'session_close'):
        for side in ('req', 'res'):
            parsed = framing.parse_frame(_payload(adapter_hartip_adapter, short, 'normal', side))
            assert parsed['msg_length'] == 8, (short, side)
            assert parsed['unexpected_body'] is False
            degraded = framing.parse_frame(_payload(adapter_hartip_adapter, short, 'exception', side))
            if side == 'res':
                assert degraded['message_type'] == framing.TYPE_ERROR
                assert degraded['msg_length'] == 9
            else:
                assert degraded['msg_length'] == 8

def test_unsolicited_operations_have_no_response(adapter_hartip_adapter):
    for short in sorted(UNSOLICITED_SHORTS):
        operation = Operation(op=PREFIX + short, variant=Variant('normal'))
        assert adapter_hartip_adapter.build_response(operation, CTX) is None, short

def test_every_other_operation_has_a_response(adapter_hartip_adapter):
    answered = [name[len(PREFIX):] for name in adapter_hartip_adapter.catalog.operations if name not in UNSOLICITED_OPERATIONS]
    assert len(answered) == 20
    assert set(answered) | UNSOLICITED_SHORTS == {name[len(PREFIX):] for name in adapter_hartip_adapter.catalog.operations}
    for short in answered:
        assert _build(adapter_hartip_adapter, short, side='res') is not None, short

def test_the_unsolicited_set_matches_the_layers(adapter_hartip_adapter):
    """发布与两条错误报文没有应答；错误操作在 catalog 里是 `error` 层，
    发布是唯一的 `pass_through` 层单向操作。"""
    by_layer = {name[len(PREFIX):]: _layer(adapter_hartip_adapter, name[len(PREFIX):]) for name in adapter_hartip_adapter.catalog.operations}
    unsolicited = UNSOLICITED_SHORTS
    assert {s for s, layer in by_layer.items() if layer == 'error'} <= unsolicited
    publishes = {short for short in by_layer if by_layer[short] == 'pass_through' and _build(adapter_hartip_adapter, short).metadata['message_type'] == framing.TYPE_PUBLISH}
    assert publishes == {'burst_publish'}

@pytest.mark.parametrize('count', [0, 1, 2, 3])
def test_expansion_bytes_extend_the_frame_and_the_delimiter(adapter_hartip_adapter, count: int):
    """每加一个扩展字节：帧长 +1、分隔符 bits6-5 加 1、校验和异或 (n << 5)。

    实测依据：`expansion_count` 连取 0..3 得到 0x86 / 0xA6 / 0xC6 / 0xE6，
    tshark 的 `hart_ip.pt.delimiter.number_of_expansion_bytes` 依次读成 0/1/2/3。
    """
    base = _transparent(adapter_hartip_adapter, 'read_classifications', side='res')
    knobs = _transparent(adapter_hartip_adapter, 'read_classifications', side='res', params={'expansion_count': count})
    assert int(knobs['msg_length']) == int(base['msg_length']) + count
    assert knobs['delimiter'] == 134 | count << 5
    assert len(bytes(knobs['expansion_bytes'])) == count
    assert knobs['command_offset'] == int(base['command_offset']) + count
    assert bytes(knobs['data']) == bytes(base['data'])
    assert knobs['checksum'] == int(base['checksum']) ^ count << 5

@pytest.mark.parametrize('count', [0, 5, 20])
def test_preambles_shift_the_segment_and_may_or_may_not_move_the_checksum(adapter_hartip_adapter, count: int):
    """⚠️ 前导**计入**校验和：奇数个 0xFF 把校验和整个翻转，偶数个等于没加。

    这一条是「校验和含前导」口径的另一种证法 —— 5 个前导的帧若按「不含」算，
    两种口径给出的校验和会一直相同，这里就看不出差别了。
    """
    base = _transparent(adapter_hartip_adapter, 'read_device_type', side='req')
    knobs = _transparent(adapter_hartip_adapter, 'read_device_type', side='req', params={'preambles': count})
    assert len(bytes(knobs['preambles'])) == count
    assert int(knobs['msg_length']) == int(base['msg_length']) + count
    assert knobs['delimiter'] == base['delimiter']
    assert knobs['address'] == base['address']
    assert knobs['command_offset'] == int(base['command_offset']) + count
    flip = 255 if count % 2 else 0
    assert knobs['checksum'] == int(base['checksum']) ^ flip

def test_knobs_do_not_change_the_command_or_the_data(adapter_hartip_adapter):
    """两个旋钮只挪位置，不改内容：命令号、字数、命令数据三样在四种形态下全等。"""
    reference = _transparent(adapter_hartip_adapter, 'read_device_type', side='res')
    for preambles in (0, 3, 7):
        for expansions in (0, 1, 2, 3):
            knobs = _transparent(adapter_hartip_adapter, 'read_device_type', side='res', params={'preambles': preambles, 'expansion_count': expansions})
            assert knobs['command'] == reference['command']
            assert knobs['word_count'] == reference['word_count']
            assert bytes(knobs['data']) == bytes(reference['data'])
            assert knobs['checksum_ok'] is True

def test_knobs_are_whys_the_mutation_whitelist_must_parse(adapter_hartip_adapter):
    """同一命令号 / 地址 / 校验和在下标 14、19、24 上都出现过 —— 固定偏移写不进
    变异白名单（`mutation.py` 因此按帧解析）。"""
    offsets = set()
    for preambles in (0, 5):
        for expansions in (0, 3):
            for address_type in (0, 1):
                parsed = _transparent(adapter_hartip_adapter, 'read_device_type', side='req', params={'preambles': preambles, 'expansion_count': expansions, 'address_type': address_type})
                offsets.add(int(parsed['command_offset']))
    assert len(offsets) == 8, f'旋钮的组合塌缩了：{sorted(offsets)}'

def test_tcp_and_udp_payloads_are_byte_identical(adapter_hartip_adapter):
    """⚠️ HART-IP/TCP 不套包装层：一个 TCP 段就是一条报文，与 UDP 只差端口。"""
    for short in adapter_hartip_adapter.catalog.operations:
        for variant in adapter_hartip_adapter.catalog.operations[short].variants:
            for side in ('req', 'res'):
                operation = Operation(op=short, variant=Variant(variant))
                udp = adapter_hartip_adapter.build(operation, CTX) if side == 'req' else adapter_hartip_adapter.build_response(operation, CTX)
                tcp = adapter_hartip_adapter.build(operation, TCP_CTX) if side == 'req' else adapter_hartip_adapter.build_response(operation, TCP_CTX)
                if udp is None or tcp is None:
                    continue
                assert udp.payload == tcp.payload, (short, variant, side)
                assert udp.metadata['transport'] == 'udp'
                assert tcp.metadata['transport'] == 'tcp'

def test_adapter_inspect_reads_back_every_golden_frame(adapter_hartip_adapter):
    """每条黄金字节都要能被 `adapter.inspect` 读回，且失败信息不出现。"""
    for label, short, variant, side, params, expected in _GOLDEN_ROWS:
        view = adapter_hartip_adapter.inspect(PREFIX + short, bytes.fromhex(expected), CTX, 'request' if side == 'req' else 'response')
        assert not view.summary.startswith('解析失败'), label
        assert view.fields, label

def test_inspect_flags_the_exception_only_on_the_response(adapter_hartip_adapter):
    """⚠️ 请求侧的 exception 变体在 inspect 眼里不是异常 —— 出错这件事只写在应答里。"""
    for short in ('read_primary_variable', 'write_poll_address'):
        request = _build(adapter_hartip_adapter, short, 'exception', 'req')
        response = _build(adapter_hartip_adapter, short, 'exception', 'res')
        assert adapter_hartip_adapter.inspect(PREFIX + short, request.payload, CTX, 'request').is_exception is False, short
        view = adapter_hartip_adapter.inspect(PREFIX + short, response.payload, CTX, 'response')
        assert view.is_exception is True and view.exception_code == response.metadata['exception_code'], short

def test_metadata_records_the_layer_and_the_wiring(adapter_hartip_adapter):
    """请求 metadata 记 code_width / message_id，应答只记线上真有的东西。"""
    request = _build(adapter_hartip_adapter, 'read_message').metadata
    assert request['code_width'] == 1
    assert request['func_code'] == 12 and request['message_id'] == framing.ID_PASS_THROUGH
    assert request['op'] == 'hartip.read_message'
    response = _build(adapter_hartip_adapter, 'read_message', side='res').metadata
    assert response['message_type'] == framing.TYPE_RESPONSE
    assert 'code_width' not in response and 'op' not in response

def test_response_metadata_omits_fields_the_frame_does_not_have(adapter_hartip_adapter):
    """⚠️ 早先的实现给每条应答都塞 `response_code`，于是会话层降级成 Error 报文
    后仍报出一个帧里不存在的码。现在只有透明段应答带这个键。"""
    transparent = set(_build(adapter_hartip_adapter, 'read_message', side='res').metadata)
    session = set(_build(adapter_hartip_adapter, 'keep_alive', side='res').metadata)
    assert 'response_code' in transparent
    assert 'response_code' not in session
    assert transparent - session == {'response_code'}

def test_adapter_is_registered_and_shares_the_catalog(catalog):
    registered = get_adapter("hartip")
    assert registered.operations.keys() == catalog.operations.keys()
    for name, spec in registered.operations.items():
        entry = catalog.operations[name]
        assert spec.layout == entry.layout, name
        assert spec.variants == tuple(entry.variants), name
        assert spec.summary == entry.summary, name

def test_operations_expose_the_same_variants_as_the_catalog(adapter_hartip_adapter):
    """内核契约：`operations[name].variants` 决定生成器能挑哪些变体。"""
    assert adapter_hartip_adapter.name == 'hartip'
    for name, entry in adapter_hartip_adapter.catalog.operations.items():
        assert adapter_hartip_adapter.operations[name].variants == tuple(entry.variants)
        assert set(entry.variants) <= {'normal', 'boundary', 'exception'}


# ================= 源：tests/test_hartip_inspect.py =================

ROOT_hartip_inspect = Path(__file__).resolve().parent.parent

CTX_hartip_inspect = BuildContext(transaction_id=TX, unit_id=7, transport='udp', seed=1)

#: 头那六行的固定顺序（`inspect._header_fields`）
HEAD_FIELDS = ("版本", "消息类型", "消息标识", "状态", "事务号", "报文长度")

#: 透明段骨架的固定顺序（`inspect._transparent_fields`，扩展字节是条件行）
SEGMENT_FIELDS = (
    "前导",
    "分隔符",
    "帧类型",
    "物理层",
    "扩展字节数",
    "地址类型",
    "设备地址",
    "命令号",
    "字数",
    "校验和",
)

#: 真语料里带体的关会话 / 保活：(帧, 意外命令体字节数)
REAL_UNEXPECTED_BODIES = {
    "010102000003000a0001": 2,
    "010202000004000942": 1,
    "010101000037000900": 1,
}

@pytest.fixture(scope='module')
def real_payloads_hartip_inspect() -> list[bytes]:
    """5094 端口上的应用层载荷。

    ⚠️ 端口过滤按「任一端是 5094」算：真会话里设备的应答从 5094 **发出**，
    只查目的端口会漏掉全部应答 —— 而应答才是透明段字段的主体。
    """
    paths = sorted({Path(match) for pattern in CAPTURE_GLOBS for match in glob.glob(str(DATASETS / pattern), recursive=True)})
    payloads: list[bytes] = []
    for path in paths:
        for packet in rdpcap(str(path)):
            if IP not in packet:
                continue
            for layer in (UDP, TCP):
                if layer not in packet:
                    continue
                port = packet[layer]
                if 5094 not in (port.sport, port.dport):
                    continue
                blob = bytes(port.payload)
                if blob:
                    payloads.append(blob)
    return payloads

def _view(adapter, short, variant='normal', direction='request', params=None, ask=None):
    """按操作名造一帧再预览，返回 (FrameView, 载荷)。

    `direction` 决定造哪一侧的帧，`ask` 决定问预览要哪一侧的视图；不给 `ask`
    时两者一致。「造请求帧、问 response 视图」这种故意错配只在 `ask` 上用。
    """
    name = f'hartip.{short}'
    operation = Operation(op=name, params=dict(params or {}), variant=Variant(variant))
    build = adapter.build if direction == 'request' else adapter.build_response
    frame = build(operation, CTX_hartip_inspect)
    if frame is None:
        frame = adapter.build(operation, CTX_hartip_inspect)
    return (adapter.inspect(name, frame.payload, CTX_hartip_inspect, ask or direction), frame.payload)

def _names(view):
    return [field.name for field in view.fields]

def _value(view, name):
    for field in view.fields:
        if field.name == name:
            return field.value
    raise AssertionError(f"预览里没有 {name}：{_names(view)}")

def test_summary_is_built_from_the_tshark_value_tables(adapter):
    view, _ = _view(adapter, "session_initiate")
    assert view.summary == "HART-IP Request Session Initiate（Primary Host）"
    view, _ = _view(adapter, "read_primary_variable", direction="response")
    assert view.summary == "HART-IP Response Pass Through：命令 1，响应码 0"

def test_head_fields_come_in_a_fixed_order(adapter):
    view, _ = _view(adapter, "read_device_type")
    assert _names(view)[:6] == list(HEAD_FIELDS)
    assert _value(view, "版本") == "1"
    assert _value(view, "消息类型") == "0 (Request)"
    assert _value(view, "消息标识") == "3 (Pass Through)"
    assert _value(view, "事务号") == str(TX)

def test_unknown_numbers_are_labelled_not_dropped(adapter):
    """tshark 表里没有的取值念「未知」，整帧照解 —— 预览不该被一个新值卡住。"""
    frame = framing.build_frame(7, 9, transaction_id=1)
    view = inspect_frame(get_layout("empty"), frame, "request", "empty")
    assert view.summary == "HART-IP 未知类型 未知标识"
    assert _value(view, "消息类型") == "7 (未知)"
    assert _value(view, "消息标识") == "9 (未知)"
    # ⚠️ 字段值里的兜底词是「未知」，摘要里的才是「未知类型 / 未知标识」：
    # 前者跟在数字后面读着不歧义，后者单独成词必须点名是哪一维。
    assert view.summary != "HART-IP 未知 未知"

def test_the_value_tables_are_exactly_what_tshark_ships():
    """⚠️ 七张表的逐字抄录（`tshark -G values | grep hart_ip`）。

    Wireshark 4.4 就带这些：没有 HART 命令名表，也没有 response_code、
    device_status、单位码、分类码的表。改这张表等于改口径，必须同时对齐 tshark。
    """
    assert MESSAGE_TYPES == {
        0: "Request",
        1: "Response",
        2: "Publish",
        3: "Error",
        15: "Error",  # 历史编码，tshark 与 3 同名
    }
    assert MESSAGE_IDS == {
        0: "Session Initiate",
        1: "Session Close",
        2: "Keep Alive",
        3: "Pass Through",
    }
    assert HOST_TYPES == {0: "Secondary Host", 1: "Primary Host"}
    assert ERROR_CODES == {
        0: "Session closed",
        1: "Primary session unavailable",
        2: "Service unavailable",
    }
    assert FRAME_TYPES == {
        1: "BACK (Burst Frame)",
        2: "STX (Master to Field Device)",
        6: "ACK (Field Device to Master)",
    }
    assert PHYSICAL_LAYERS == {0: "Asynchronous", 1: "Synchronous (i.e, PSK)"}
    assert ADDRESS_TYPES == {0: "Polling (1 Byte)", 1: "Unique (5 Bytes)"}

def test_the_legacy_error_type_shares_the_error_label(adapter):
    """message_type 15 与 3 在预览里都念 Error —— tshark 也这么念。"""
    normal, _ = _view(adapter, "pass_through_error")
    legacy, _ = _view(adapter, "pass_through_error", "exception")
    assert _value(normal, "消息类型") == "3 (Error)"
    assert _value(legacy, "消息类型") == "15 (Error)"

def test_fields_without_a_tshark_table_stay_plain_numbers(adapter):
    """⚠️ 不编名字：`response_code` / `device_status` / `pv_units` 都给裸数字。

    规范里确实有这些码表，可 tshark 没有 —— 编一张就成了没法与对拍工具核对的
    第二事实源。这条测试的作用是让「谁带了括号」这件事必须显式改动。
    """
    view, _ = _view(adapter, "read_primary_variable", direction="response")
    for name in ("response_code", "device_status", "pv_units", "pv"):
        assert "(" not in _value(view, name), name
    assert _value(view, "pv") == "1112014848"

def test_byte_fields_are_shown_space_separated_in_hex(adapter):
    """命令数据里的字节串按 `49 43 53 …` 展示，与 tshark 的十六进制读法一致。"""
    view, _ = _view(adapter, "read_message", direction="response")
    assert _value(view, "message").startswith("49 43 53 20")
    assert "ICS GENERATOR TEST" in bytes.fromhex(
        _value(view, "message").replace(" ", "")
    ).decode()

def test_session_initiate_shows_the_host_and_the_timer(adapter):
    view, _ = _view(adapter, "session_initiate", direction="response")
    assert _value(view, "主站类型") == "1 (Primary Host)"
    assert _value(view, "不活动超时(ms)") == "60000"
    assert _value(view, "报文长度") == "13"

def test_empty_bodied_session_messages_show_only_the_head(adapter):
    """⚠️ 保活 / 关会话的正常帧只有头六行：体是空的，多一行就是解析器在编。"""
    for short in ("keep_alive", "session_close"):
        view, _ = _view(adapter, short)
        assert _names(view) == list(HEAD_FIELDS), short

def test_unexpected_body_is_called_out_like_tshark_does(adapter):
    """⚠️ 带体的保活 / 关会话：tshark 给 Warning/Unexpected message body。

    本仓不产这种帧（`build_session_message` 不接受命令数据），但第三方抓包里
    有 —— 预览必须念出来，否则与 tshark 的告警对不上号。
    """
    for hex_, extra in REAL_UNEXPECTED_BODIES.items():
        view = inspect_frame(
            get_layout("empty"), bytes.fromhex(hex_), "response", "empty"
        )
        assert not view.summary.startswith("解析失败"), hex_
        assert _value(view, "意外命令体") == f"{extra} 字节", hex_
        assert view.summary.endswith(f"（带 {extra} 字节命令体）"), hex_

def test_error_messages_are_flagged_with_a_reason(adapter):
    for short, code in (
        ("session_initiate_error", 1),
        ("pass_through_error", 1),
    ):
        view, _ = _view(adapter, short)
        assert view.is_exception is True, short
        assert view.exception_code == code, short
        assert view.summary.endswith("：Primary session unavailable"), short

@pytest.mark.parametrize(
    ("code", "label"),
    [(0, "Session closed"), (1, "Primary session unavailable"), (2, "Service unavailable")],
)
def test_every_session_error_code_is_named(code: int, label: str):
    frame = framing.build_error(framing.ID_SESSION_INITIATE, code, TX)
    view = inspect_frame(get_layout("error_body"), frame, "request", "error_body")
    assert view.is_exception is True and view.exception_code == code
    assert _value(view, "错误码") == f"{code} ({label})"
    assert view.summary.endswith(f"：{label}")

def test_an_error_frame_without_a_body_says_so():
    """体不足 1 字节的 Error 报文：能认出是错误，但报不出码。"""
    frame = framing.build_frame(
        framing.TYPE_ERROR, framing.ID_PASS_THROUGH, b"", transaction_id=TX
    )
    view = inspect_frame(get_layout("error_body"), frame, "request", "error_body")
    assert view.is_exception is True
    assert view.exception_code is None
    assert view.summary.endswith("：错误体缺失")
    assert _value(view, "错误体") == "缺失（体不足 1 字节）"

def test_an_unlisted_error_code_keeps_the_frame_but_loses_the_name():
    frame = framing.build_error(framing.ID_SESSION_INITIATE, 9, TX)
    view = inspect_frame(get_layout("error_body"), frame, "request", "error_body")
    assert _value(view, "错误码") == "9"  # 没名字也照原样报数
    assert view.summary.endswith("：未知错误")

def test_transparent_fields_follow_the_head(adapter):
    """骨架十行紧接头六行；请求侧空体就只给十六行，应答侧从第 17 行起铺命令数据。

    ⚠️ 读类命令的请求本身没数据（`read_device_type` 的 request 侧为空布局），
    所以“只有十六行”是正确行为而不是解析失败 —— 预览不能为了凑字段编东西。
    """
    head, segment = len(HEAD_FIELDS), len(SEGMENT_FIELDS)
    request, _ = _view(adapter, "read_device_type")
    assert _names(request) == list(HEAD_FIELDS) + list(SEGMENT_FIELDS)
    assert "解析失败" not in request.summary
    names = _names(_view(adapter, "read_device_type", direction="response")[0])
    assert names[: head + segment] == list(HEAD_FIELDS) + list(SEGMENT_FIELDS)
    assert names[head + segment : head + segment + 2] == [
        "response_code",
        "device_status",
    ]
    assert names[0] == "版本" and names[head - 1] == "报文长度"

def test_the_delimiter_is_shown_both_raw_and_bit_split(adapter):
    """分隔符同时给原始字节和三个位域 —— 对拍时两个都要看。"""
    view, _ = _view(adapter, "read_device_type", direction="response")
    assert _value(view, "分隔符") == "0x86"
    assert _value(view, "帧类型") == "6 (ACK (Field Device to Master))"
    assert _value(view, "物理层") == "0 (Asynchronous)"
    assert _value(view, "地址类型") == "1 (Unique (5 Bytes))"

def test_preambles_are_counted_not_dumped(adapter):
    view, _ = _view(adapter, "read_device_type")
    assert _value(view, "前导") == "无"
    view, _ = _view(adapter, "read_device_type", params={"preambles": 5})
    assert _value(view, "前导") == "5 × 0xFF"

def test_the_expansion_line_only_appears_when_there_are_expansion_bytes(adapter):
    view, _ = _view(adapter, "read_classifications", direction="response")
    assert "扩展字节" not in _names(view)
    assert _value(view, "扩展字节数") == "0"
    view, _ = _view(
        adapter, "read_classifications", direction="response", params={"expansion_count": 2}
    )
    assert _value(view, "扩展字节数") == "2"
    assert _value(view, "扩展字节") == "00 00"
    # 条件行插在设备地址与命令号之间（线上顺序：地址 → 扩展 → 命令）
    assert _names(view).index("扩展字节") == _names(view).index("设备地址") + 1

@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({}, "0x264E0000D2"),
        ({"address_type": 0}, "0x07"),
        ({"address_type": 0, "address": 31}, "0x1F"),
    ],
)
def test_the_device_address_width_follows_the_address_type(adapter, params, expected):
    """⚠️ 地址的显示宽度跟着地址类型走：唯一 10 位十六进制、轮询 2 位。

    固定宽度会把轮询地址念成 `0x0000000007`，那是本仓自己造出来的形状，
    tshark 的 `hart_ip.pt.short_addr` 只给一个字节。
    """
    view, _ = _view(adapter, "read_device_type", params=params)
    assert _value(view, "设备地址") == expected

def test_the_checksum_line_marks_agreement(adapter):
    view, payload = _view(adapter, 'read_primary_variable', direction='response')
    assert _value(view, '校验和').endswith('（相符）')
    broken = bytearray(payload)
    broken[-3] ^= 255
    view = adapter.inspect('hartip.read_primary_variable', bytes(broken), CTX_hartip_inspect, 'response')
    assert _value(view, '校验和').endswith('（不符）')
    assert view.summary.startswith('HART-IP Response Pass Through：命令 1，响应码')

def test_command_data_uses_the_side_named_in_the_summary(adapter):
    """写类命令的参数据在请求侧；应答侧多两字节状态头，字段名也随之不同。"""
    request, _ = _view(adapter, "write_poll_address")
    response, _ = _view(adapter, "write_poll_address", direction="response")
    assert _names(request)[-2:] == ["poll_address", "loop_current_mode"]
    assert _names(response)[-4:-2] == ["response_code", "device_status"]
    assert _value(request, "poll_address") == "1"
    assert _value(response, "poll_address") == "1"  # 应答回显

def test_publish_frames_decode_on_the_response_side_even_when_asked_as_request(
    adapter,
):
    """⚠️ 帧头说是发布（message_type 2）就按应答布局解，不信 direction。

    `burst_publish` 是 `adapter.build` 产出、按 request 方向进预览的，而它的命令
    数据是应答形状（开头两字节 response_code + device_status）。跟着 direction 走
    会让自家唯一的发布操作预览成「该操作不应有命令数据」。
    """
    view, _ = _view(adapter, "burst_publish")  # direction 默认就是 request
    assert "解析失败" not in view.summary
    assert view.summary == "HART-IP Publish Pass Through：命令 3，响应码 0"
    assert _value(view, "消息类型") == "2 (Publish)"
    assert _value(view, "帧类型") == "1 (BACK (Burst Frame))"
    assert _value(view, "字数") == "26"
    assert _value(view, "response_code") == "0"
    assert _value(view, "device_status") == "0"
    # 发布与应答共用 read_dynamic_variables 的应答侧形状（前缀就是两字节状态头）
    assert _names(view)[len(HEAD_FIELDS) + len(SEGMENT_FIELDS) :] == [
        "response_code",
        "device_status",
        "pv_loop_current",
        "pv_units",
        "pv",
        "sv_units",
        "sv",
        "tv_units",
        "tv",
        "qv_units",
        "qv",
    ]

def test_a_request_frame_asked_as_response_still_follows_the_caller(adapter):
    """⚠️ 只有「帧头说是应答 / 发布」才覆盖 direction；请求帧问错方向照旧硬解。

    这是与 FINS 同口径的那一半：调用方拿请求载荷问 response 视图，预览就按
    response 布局解并把失败原因写进摘要，不偷偷纠正调用方。

    两个读数各自独立：摘要里的 Request / Response 永远来自帧头（这里是
    Request），布局解不动时命令数据一行也不补（不拿半截字段误导人）。
    """
    view, _ = _view(adapter, "write_poll_address", ask="response")  # 帧是请求帧
    assert view.summary.startswith("HART-IP Request Pass Through：命令 6")
    assert "按 write_poll_address 解析失败：数据不足：偏移 2 需要 1 字节，实际剩余 0 字节" in (
        view.summary
    )
    assert _names(view) == list(HEAD_FIELDS) + list(SEGMENT_FIELDS)

def test_a_nonzero_response_code_marks_the_response_exception(adapter):
    view, _ = _view(adapter, "read_primary_variable", "exception", direction="response")
    assert view.is_exception is True
    assert view.exception_code == 10  # EXCEPTION_CODES[1] = 0x0A：数值已过期
    assert view.summary.endswith("，响应码 10")

def test_a_nonzero_response_code_never_marks_a_request(adapter):
    """请求侧透明段没有 response_code 这个字节（STX 帧），所以永远不是异常。"""
    view, payload = _view(adapter, "write_poll_address", "exception")
    assert view.is_exception is False and view.exception_code is None
    assert _value(view, "帧类型").startswith("2 (STX")
    assert "response_code" not in _names(view)  # 请求侧数据里根本没有这一字节
    assert "，响应码" not in view.summary
    # 数据段只有请求参数那 2 字节，前面没有给两字节状态头留位
    assert len(framing.parse_frame(payload)["data"]) == 2

def test_publish_with_a_nonzero_status_is_an_exception(adapter):
    """发布帧的开头两字节同样是状态：非零时按异常标出，与应答一个判据。"""
    body = framing.build_pass_through(3, bytes([2, 0]) + bytes.fromhex('40800000034248000003424800001f412000001f41200000'[2:]), address=1, frame_type=framing.FRAME_TYPE_BACK, address_type=framing.ADDRESS_POLLING)
    frame = framing.build_frame(framing.TYPE_PUBLISH, framing.ID_PASS_THROUGH, body, transaction_id=TX)
    view = adapter.inspect('hartip.burst_publish', frame, CTX_hartip_inspect, 'request')
    assert view.is_exception is True
    assert view.exception_code == 2
    assert '，响应码 2' in view.summary

def test_every_operation_and_variant_previews_cleanly(adapter):
    """23 个操作 × 全部变体 × 两个方向：既不能「解析失败」，也不能带失败注记。

    组合数拆得开：62 个 (操作, 变体) 对都产帧，其中三个无应答操作共 8 对
    （`burst_publish` 2 对、两条错误报文各 3 对）没有应答 → 62 + 54 = 116 次
    预览。数字漂了说明目录或 `UNSOLICITED_OPERATIONS` 动过，得回来重数。
    """
    checked = 0
    for name, entry in adapter.catalog.operations.items():
        for variant in entry.variants:
            for direction in ('request', 'response'):
                operation = Operation(op=name, variant=Variant(variant))
                build = adapter.build if direction == 'request' else adapter.build_response
                frame = build(operation, CTX_hartip_inspect)
                if frame is None:
                    continue
                view = adapter.inspect(name, frame.payload, CTX_hartip_inspect, direction)
                assert not view.summary.startswith('解析失败'), (name, variant, direction)
                assert '解析失败' not in view.summary, (name, variant, direction)
                assert [f.name for f in view.fields[:6]] == list(HEAD_FIELDS), name
                checked += 1
    assert checked == 116, f'能预览的 (操作, 变体, 方向) 组合数变了：{checked}'

def test_the_preview_agrees_with_the_metadata_on_the_error_channel(adapter):
    """预览与适配器必须对同一件事给出同一个判断（两条通道各自的码）。"""
    for name, entry in adapter.catalog.operations.items():
        if 'exception' not in entry.variants:
            continue
        operation = Operation(op=name, variant=Variant('exception'))
        response = adapter.build_response(operation, CTX_hartip_inspect)
        if response is None:
            continue
        view = adapter.inspect(name, response.payload, CTX_hartip_inspect, 'response')
        assert view.is_exception is True, name
        assert view.exception_code == response.metadata['exception_code'], name

def test_every_operation_points_at_a_layout_that_can_explain_it(adapter):
    """catalog 的布局名全部能在 `layouts` 里取到，且形状与该层的帧一致。

    ⚠️ 「两侧都空」只允许出现在保活 / 关会话这两种真空体上：透明段的任何
    操作应答侧都要能解出 response_code + device_status，写成空布局等于预览
    放弃解释那一帧（它会退化成「该操作不应有命令数据」这种误报）。
    """
    empty_both: set[str] = set()
    for name, entry in adapter.catalog.operations.items():
        layout = get_layout(entry.layout)  # 取不到直接 KeyError，测试即失败
        if not layout.request and not layout.response:
            empty_both.add(name)
            continue
        if entry.layout not in ("empty", "error_body"):
            assert layout.response, f"{name} 的应答侧没有可解字段"
    assert empty_both == {"hartip.keep_alive", "hartip.session_close"}

@pytest.mark.parametrize(
    ("blob", "reason"),
    [
        (b"\x01\x00", "HART-IP 头过短"),
        ("01000300123400ff", "msg_length 撒谎：声明 255 字节"),
        ("0100020012340007", "msg_length 撒谎：声明 7 字节，不足 8 字节的头"),
    ],
    ids=["too-short", "length-too-big", "length-below-header"],
)
def test_structurally_impossible_frames_degrade_to_a_summary(blob, reason: str):
    payload = bytes.fromhex(blob) if isinstance(blob, str) else blob
    view = inspect_frame(get_layout("empty"), payload, "request", "empty")
    assert view.summary.startswith("解析失败："), view.summary
    assert reason in view.summary
    assert view.fields == () and view.is_exception is False

def test_a_transparent_segment_lying_about_its_length_degrades(adapter):
    """word_count 撑大：本仓判「帧在撒谎」，tshark 不判。

    ⚠️ 只有**撑大**才算撒谎：`parse_frame` 按「word_count 之后的第 word_count+1
    个字节必须是校验和」定长，声明值超出可读范围就抛 ValueError。缩小不抛 ——
    校验和被搬回数据中间，读数变成「字数 20 / 校验和 0x20（不符）」，
    而命令数据解不动时才在摘要末尾留一条失败注记。
    """
    payload = _view(adapter, 'read_message', direction='response')[1]
    offset = int(framing.parse_frame(payload)['command_offset']) + 1
    inflated = bytearray(payload)
    inflated[offset] = 40
    view = adapter.inspect('hartip.read_message', bytes(inflated), CTX_hartip_inspect, 'response')
    assert view.summary == '解析失败：word_count 撒谎：声明 40 字节数据，实际只剩 27 字节'
    assert view.fields == ()
    shrunk = bytearray(payload)
    shrunk[offset] = 20
    view = adapter.inspect('hartip.read_message', bytes(shrunk), CTX_hartip_inspect, 'response')
    assert not view.summary.startswith('解析失败')
    assert _value(view, '字数') == '20'
    assert _value(view, '校验和') == '0x20（不符）'
    assert '按 read_message 解析失败' in view.summary

def test_a_pass_through_frame_without_a_delimiter_degrades():
    frame = framing.build_frame(
        framing.TYPE_REQUEST, framing.ID_PASS_THROUGH, b"", transaction_id=TX
    )
    view = inspect_frame(get_layout("empty"), frame, "request", "empty")
    assert view.summary == "解析失败：Pass Through 的体为空（连分隔符都没有）"

def test_a_segment_of_only_preambles_degrades():
    frame = framing.build_frame(
        framing.TYPE_REQUEST,
        framing.ID_PASS_THROUGH,
        b"\xff" * 5,
        transaction_id=TX,
    )
    view = inspect_frame(get_layout("empty"), frame, "request", "empty")
    assert view.summary == "解析失败：透明段只有前导，连分隔符都没送到"

def test_a_wrong_layout_is_reported_as_such_not_as_a_broken_frame(adapter):
    """⚠️ 布局选错与帧坏了是两件事：帧本身完好，只多一句失败注记。

    拿 `read_primary_variable` 的应答（6 字节命令数据）去问 `hartip.read_message`
    （需要 26 字节）：头与骨架照样逐行给出，只是命令数据一行不补。
    """
    payload = _view(adapter, 'read_primary_variable', direction='response')[1]
    view = adapter.inspect('hartip.read_message', payload, CTX_hartip_inspect, 'response')
    assert not view.summary.startswith('解析失败')
    assert '按 read_message 解析失败：数据不足：偏移 2 需要 24 字节，实际剩余 5 字节' in view.summary
    assert _names(view) == list(HEAD_FIELDS) + list(SEGMENT_FIELDS)

def test_the_failure_note_names_the_layout_not_the_operation(adapter):
    """失败注记里写的是**布局名**：`burst_publish` 借的是 `read_dynamic_variables`。

    看着像吹毛求疵，可排查时会差一步：预览页报「按 burst_publish 解析失败」
    会让人去找一个根本不存在的布局。
    """
    body = framing.build_pass_through(3, b'\x00\x00\x01\x02\x03', address=1, frame_type=framing.FRAME_TYPE_BACK, address_type=framing.ADDRESS_POLLING)
    frame = framing.build_frame(framing.TYPE_PUBLISH, framing.ID_PASS_THROUGH, body, transaction_id=TX)
    view = adapter.inspect('hartip.burst_publish', frame, CTX_hartip_inspect, 'request')
    assert '按 read_dynamic_variables 解析失败' in view.summary
    assert 'burst_publish 解析失败' not in view.summary

def test_the_real_corpus_previews_without_raising(adapter, real_payloads_hartip_inspect):
    """190 条载荷：176 条能解，14 条降级 —— 一条都不许抛异常。"""
    assert len(real_payloads_hartip_inspect) == 190, '抓包语料变了，下面的口径要重数'
    parsed, failed = (0, 0)
    for blob in real_payloads_hartip_inspect:
        try:
            info = framing.parse_frame(blob)
        except ValueError:
            failed += 1
            view = inspect_frame(get_layout('empty'), blob, 'request', 'empty')
            assert view.summary.startswith('解析失败：') and view.fields == ()
            continue
        parsed += 1
        view = adapter.inspect('hartip.burst_publish' if info['has_transparent'] else 'hartip.keep_alive', blob, CTX_hartip_inspect, 'response' if info['is_response'] else 'request')
        assert not view.summary.startswith('解析失败：'), blob.hex()
    assert (parsed, failed) == (176, 14)

def test_the_corpus_marks_exactly_one_bad_checksum(adapter, real_payloads_hartip_inspect):
    """⚠️ 全语料只有一条坏校验和，而 tshark 对它零告警 —— 这一行是纯本仓产出。"""
    marked = []
    for blob in real_payloads_hartip_inspect:
        try:
            info = framing.parse_frame(blob)
        except ValueError:
            continue
        if not info['has_transparent']:
            continue
        view = adapter.inspect('hartip.burst_publish', blob, CTX_hartip_inspect, 'response')
        if any(('不符' in field.value for field in view.fields)):
            marked.append(blob.hex())
    assert marked == [REAL_BAD_CHECKSUM]

def test_the_corpus_frames_with_trailing_padding_are_reported(adapter, real_payloads_hartip_inspect):
    """真设备的填充字节：声明 13 字节、载荷 18 字节，多余的数出来而不截掉。"""
    padded = [blob for blob in real_payloads_hartip_inspect if _safe_trailing(blob)]
    assert len(padded) == 2, f'带填充的真帧数量变了：{len(padded)}'
    view = adapter.inspect('hartip.session_initiate', padded[0], CTX_hartip_inspect, 'response')
    extra = _safe_trailing(padded[0])
    assert _value(view, '载荷多余字节') == str(extra)

def _safe_trailing(blob: bytes) -> int:
    try:
        return int(framing.parse_frame(blob)["trailing"])
    except ValueError:
        return 0

def test_no_generated_frame_ever_carries_trailing_padding(adapter):
    """与上一条对照：本仓产的帧 msg_length 永远诚实。"""
    for name, entry in adapter.catalog.operations.items():
        for variant in entry.variants:
            operation = Operation(op=name, variant=Variant(variant))
            for frame in filter(None, (adapter.build(operation, CTX_hartip_inspect), adapter.build_response(operation, CTX_hartip_inspect))):
                assert framing.parse_frame(frame.payload)['trailing'] == 0, name

def test_unsolicited_operations_still_preview_as_one_way_frames(adapter):
    for name in sorted(UNSOLICITED_OPERATIONS):
        short = name[len("hartip.") :]
        view, _ = _view(adapter, short)
        assert not view.summary.startswith("解析失败"), short
        assert view.fields, short


# ================= 源：自研 HART-IP 现场设备（live 服务端） =================

#: ``answer_frame`` 是纯函数式的裁决核心：一帧字节进、若干帧字节出。状态挂在
#: ``DeviceState`` 上，所以每个用例自己拿一台出厂组态的设备，先后操作才看得
#: 见彼此的效果（命令 6 会把设备留在重构态就是最典型的一条）。
ASK_LOCK = threading.Lock()


def _dev_build(transport: str = "tcp", tx: int = 1) -> BuildContext:
    return BuildContext(transaction_id=tx, transport=transport, seed=tx)


def _dev_op(name: str, variant: Variant = Variant.NORMAL, **params: object) -> Operation:
    return Operation(op=f"hartip.{name}", variant=variant, params=params)


def _request(name: str, tx: int = 1, **params: object) -> bytes:
    """本仓 codec 造出的那一帧主站请求（TCP 与 UDP 上帧形状相同）。"""
    return get_adapter("hartip").build(_dev_op(name, **params), _dev_build("tcp", tx)).payload


def _open(state: server.DeviceState, *, host_type: int = framing.HOST_PRIMARY) -> bytes:
    """建会话，并把那条应答返回（后续用例常用它校字段）。"""
    reply = _ask_one(state, framing.build_session_initiate(1, host_type=host_type))
    assert state.stage == server.STAGE_OPEN
    return reply


def _ask(state: server.DeviceState, frame: bytes) -> list[bytes]:
    return server.answer_frame(frame, state, ASK_LOCK)


def _ask_one(state: server.DeviceState, frame: bytes) -> bytes:
    replies = _ask(state, frame)
    assert len(replies) == 1, [bytes(raw).hex() for raw in replies]
    return replies[0]


def _ask_code(state: server.DeviceState, name: str, tx: int = 1, **params: object) -> int:
    """一问一答里的那个响应码（命令数据的第一字节）。"""
    return _code_of(_ask_one(state, _request(name, tx, **params)))


def _facts(frame: bytes) -> dict:
    return framing.parse_frame(frame)


def _code_of(frame: bytes) -> int:
    info = _facts(frame)
    data = bytes(info["data"])
    assert data, bytes(frame).hex()
    return data[0]


def _raw_request(command: int, payload: bytes = b"", tx: int = 1, **knobs: object) -> bytes:
    """不经 catalog 直接拼一条透明段请求（测未实装的命令号与怪字节）。"""
    knobs.setdefault("address", 0x01)
    knobs.setdefault("address_type", framing.ADDRESS_POLLING)
    segment = framing.build_pass_through(command, payload, **knobs)
    return framing.build_frame(framing.TYPE_REQUEST, framing.ID_PASS_THROUGH, segment, transaction_id=tx)


def _reboot(**overrides: object) -> server.DeviceState:
    """一台刚上电的设备（会话没开、寄存器在出厂值上）。"""
    return server.DeviceState(**overrides)


def _started(**overrides: object) -> server.DeviceState:
    """已经有一个主站在会话里的设备。"""
    state = _reboot(**overrides)
    state.open_session(framing.HOST_PRIMARY)
    return state


def test_the_command_table_takes_its_numbers_from_the_catalog_layouts():
    """命令号与布局名同源，而且会话层操作不能混进来。

    ``func_code`` 在 catalog 里承载两种编号：透明段操作是命令号，会话层与错误
    操作是 message_id。Session Initiate 的 0 与「读设备类型」的命令 0 撞号，这条
    校的就是没把它当成命令 0。
    """
    assert server.COMMANDS[0] == "read_device_type"
    assert len(server.COMMANDS) == 17
    assert set(server.COMMANDS.values()).isdisjoint(server._NON_COMMAND_LAYOUTS)
    for name in ("session_initiate", "session_initiate_error", "pass_through_error"):
        entry = get_catalog("hartip").operations[f"hartip.{name}"]
        assert entry.layout in server._NON_COMMAND_LAYOUTS, name


def test_the_first_session_initiate_is_answered_with_the_devices_own_timer():
    """不活动超时回的是设备自己的配置，不是请求顶上来的那个数。"""
    state = _reboot()
    info = _facts(_ask_one(state, _request("session_initiate", inactivity_close_timer=30000)))
    assert info["message_type"] == framing.TYPE_RESPONSE
    assert info["message_id"] == framing.ID_SESSION_INITIATE
    assert info["host_type"] == framing.HOST_PRIMARY
    assert int(info["inactivity_close_timer"]) == server.DEVICE_INACTIVITY_TIMER
    assert (state.stage, state.host_type) == (server.STAGE_OPEN, framing.HOST_PRIMARY)


def test_a_second_initiate_on_an_open_session_becomes_an_error_frame():
    """地址上已经有人在会话里：整条应答降级成 Error，而不是换一个响应码。"""
    state = _started()
    reply = _facts(_ask_one(state, framing.build_session_initiate(9)))
    assert reply["is_error"] is True
    assert reply["message_id"] == framing.ID_SESSION_INITIATE
    assert int(reply["error_code"]) == framing.ERROR_PRIMARY_UNAVAILABLE
    assert reply["transaction_id"] == 9
    assert state.stage == server.STAGE_OPEN, "拒第二个主机不该顺手把会话关掉"


def test_a_secondary_host_gets_its_own_type_back_in_the_reply():
    state = _reboot()
    info = _facts(_ask_one(state, framing.build_session_initiate(1, host_type=framing.HOST_SECONDARY)))
    assert int(info["host_type"]) == framing.HOST_SECONDARY
    assert state.host_type == framing.HOST_SECONDARY


@pytest.mark.parametrize("message_id", [framing.ID_SESSION_CLOSE, framing.ID_KEEP_ALIVE])
def test_session_messages_without_a_session_answer_with_an_error(message_id: int):
    """没会话就保活/关会话：HART-IP 只有一条 Error(error_code = 0) 可说。"""
    state = _reboot()
    info = _facts(_ask_one(state, framing.build_session_message(message_id, 4)))
    assert info["is_error"] is True
    assert info["message_id"] == message_id
    assert int(info["error_code"]) == framing.ERROR_SESSION_CLOSED
    assert info["msg_length"] == 9


def test_closing_the_session_ends_the_reconstruction_and_the_burst():
    state = _started()
    _ask_one(state, _request("write_poll_address", loop_current_mode=server.MODE_BURST))
    assert (state.busy, state.burst) == (True, True)
    _ask_one(state, framing.build_session_message(framing.ID_SESSION_CLOSE, 2))
    assert (state.stage, state.busy, state.burst) == (server.STAGE_CLOSED, False, False)


def test_an_unimplemented_message_id_is_refused_as_service_unavailable():
    """没实现的消息标识只能拿「服务不可用」说这件事。"""
    state = _started()
    info = _facts(_ask_one(state, framing.build_frame(framing.TYPE_REQUEST, 7, b"\x00", transaction_id=3)))
    assert info["is_error"] is True
    assert int(info["error_code"]) == framing.ERROR_SERVICE_UNAVAILABLE
    assert info["message_id"] == 7, "错误报文得回指失败的那条报文"


@pytest.mark.parametrize(
    "message_type",
    [framing.TYPE_RESPONSE, framing.TYPE_PUBLISH, framing.TYPE_ERROR, framing.TYPE_ERROR_LEGACY],
)
def test_frames_that_are_not_requests_have_nothing_to_answer(message_type: int):
    """应答、发布与错误进来时设备不开口：它不是这一问的对方。"""
    state = _started()
    assert _ask(state, framing.build_frame(message_type, framing.ID_KEEP_ALIVE, transaction_id=1)) == []


@pytest.mark.parametrize("blob", [b"", b"\x01\x00\x02", bytes(5), bytes.fromhex("0100")])
def test_bytes_that_are_not_a_frame_get_no_answer(blob: bytes):
    assert _ask(_started(), blob) == []


def test_a_lying_length_field_is_not_answered():
    """msg_length 比整帧长：解析招不住，设备不猜这一帧到哪儿结束。"""
    raw = bytearray(_request("read_device_type"))
    raw[6:8] = (len(raw) + 40).to_bytes(2, "big")
    assert _ask(_started(), bytes(raw)) == []


def test_a_bad_checksum_is_treated_as_line_noise():
    """校验和错：真机把它当线上噪声，不回话也不报错文。"""
    raw = bytearray(_request("read_device_type"))
    raw[-1] ^= 0xFF
    state = _started()
    assert _ask(state, bytes(raw)) == []
    assert _facts(bytes(raw))["checksum_ok"] is False


def test_a_command_this_device_does_not_have_gets_silence():
    """HART 没有「未知命令」的通用响应码，真机的做法就是不回。"""
    assert 11 not in server.COMMANDS
    assert _ask(_started(), _raw_request(11)) == []


def test_writing_the_poll_address_leaves_the_device_reconfiguring():
    state = _started()
    info = _facts(_ask_one(state, _request("write_poll_address", poll_address=12, loop_current_mode=1)))
    assert _code_of(_ask_one(_started(), _request("write_poll_address"))) == server.RC_OK
    assert info["frame_type"] == framing.FRAME_TYPE_ACK
    assert (state.busy, state.poll_address, state.loop_current_mode) == (True, 12, 1)
    assert state.change_counter == 0x0003, "每改一次组态计数器加一"


def test_a_mode_code_this_device_does_not_have_is_refused():
    """catalog 的上界是 7，本设备只实装了 0..4 —— 越界的那一个拿响应码 3。"""
    assert server.VALID_MODES == frozenset({0, 1, 2, 3, 4})
    state = _started()
    reply = _ask_one(state, _request("write_poll_address", loop_current_mode=7))
    assert _code_of(reply) == server.RC_OUT_OF_RANGE
    assert (state.busy, state.change_counter, state.loop_current_mode) == (False, 0x0002, 0x04)


@pytest.mark.parametrize(
    "name",
    ["write_poll_address", "set_burst_mode", "write_final_assembly_number"],
)
def test_a_secondary_session_cannot_rewrite_the_configuration(name: str):
    """副主站想改组态 → 响应码 14（需要访问密码）。"""
    state = _reboot()
    _open(state, host_type=framing.HOST_SECONDARY)
    assert _ask_code(state, name) == server.RC_ACCESS


def test_the_burst_mode_switch_pushes_a_publish_frame_after_the_reply():
    """受理的模式 3 紧接着推一帧突发发布：一问两答，第二帧是设备主动发的。"""
    state = _started()
    replies = _ask(state, _request("set_burst_mode", loop_current_mode=server.MODE_BURST))
    assert len(replies) == 2
    assert _code_of(replies[0]) == server.RC_OK
    publish = _facts(replies[1])
    assert publish["message_type"] == framing.TYPE_PUBLISH
    assert int(publish["command"]) == server.BURST_COMMAND
    assert int(publish["address"]) == server.BURST_ADDRESS
    assert int(publish["frame_type"]) == framing.FRAME_TYPE_BACK
    assert int(publish["address_type"]) == framing.ADDRESS_POLLING
    assert state.burst is True


def test_a_refused_burst_switch_pushes_nothing():
    state = _reboot()
    _open(state, host_type=framing.HOST_SECONDARY)
    replies = _ask(state, _request("set_burst_mode", loop_current_mode=server.MODE_BURST))
    assert len(replies) == 1 and _code_of(replies[0]) == server.RC_ACCESS
    assert state.burst is False


def test_leaving_the_burst_mode_stops_the_publish():
    state = _started()
    _ask(state, _request("set_burst_mode", loop_current_mode=server.MODE_BURST))
    replies = _ask(state, _request("set_burst_mode", loop_current_mode=4))
    assert len(replies) == 1, "回到非突发模式就没有第二帧可推了"
    assert state.burst is False


@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("read_primary_variable", server.RC_STALE),
        ("read_message", server.RC_NO_RECORD),
        ("read_long_device_tag", server.RC_NO_RECORD),
        ("read_device_type", server.RC_BUSY),
        ("read_loop_current", server.RC_BUSY),
        ("read_device_status", server.RC_BUSY),
    ],
)
def test_reads_during_reconstruction_split_into_three_tiers(name: str, code: int):
    """重构期间读值：主变量未重采样 / 记录区不可访问 / 设备不在服务状态。"""
    state = _started()
    _ask_one(state, _request("write_poll_address"))
    assert state.busy is True
    assert _ask_code(state, name) == code


@pytest.mark.parametrize("name", ["read_device_type", "read_primary_variable", "read_message"])
def test_the_same_read_is_accepted_outside_reconstruction(name: str):
    assert _ask_code(_started(), name) == server.RC_OK


def test_a_re_initiate_clears_the_reconstruction_the_write_left_behind():
    """下一次建会话把重构态清掉：同一个地址换了个主机，设备重新上电式地说话。"""
    state = _started()
    _ask_one(state, _request("write_poll_address"))
    _ask_one(state, framing.build_session_message(framing.ID_SESSION_CLOSE, 2))
    _open(state)
    assert state.busy is False
    assert _ask_code(state, "read_primary_variable") == server.RC_OK


def test_statistics_naming_a_variable_the_device_does_not_have_is_refused():
    """本设备只有 4 个设备变量（0..3），选择域点到 4 就是一个非法变量号。"""
    state = _started()
    assert _ask_code(state, "read_device_variable_statistics", selection=b"\x04\x05\x06\x07") == server.RC_BAD_VARIABLE
    assert _ask_code(state, "read_device_variable_statistics", selection=b"\x00\x01\x02\x03") == server.RC_OK


def test_the_reply_mirrors_the_address_knobs_of_the_request():
    """应答照抄请求的地址形态与前导个数：这几旋钮是主站定的，设备不改。

    只有帧类型是例外：请求用 BACK 问，设备回的是 ACK 型的那一帧。
    """
    frame = _raw_request(
        0,
        b"",
        address_type=framing.ADDRESS_UNIQUE,
        address=0x264E0000D2,
        frame_type=framing.FRAME_TYPE_BACK,
        preambles=2,
        expansion_bytes=b"\x01\x02",
        physical_layer=framing.PHYSICAL_SYNC,
    )
    assert int(_facts(frame)["frame_type"]) == framing.FRAME_TYPE_BACK
    info = _facts(_ask_one(_started(), frame))
    assert int(info["address_type"]) == framing.ADDRESS_UNIQUE
    assert int(info["address"]) == 0x264E0000D2
    assert int(info["frame_type"]) == framing.FRAME_TYPE_ACK
    assert len(bytes(info["preambles"])) == 2 and len(bytes(info["expansion_bytes"])) == 2
    assert int(info["physical_layer"]) == framing.PHYSICAL_SYNC


def test_the_final_assembly_write_lands_on_the_device_register():
    """写进去的三个字节后续读得到 —— 寄存器是真存住的，不是回显。"""
    state = _started()
    _ask_one(state, _request("write_final_assembly_number", final_assembly_number=b"ABC"))
    assert state.final_assembly_number == b"ABC"
    reply = _facts(_ask_one(state, _request("read_final_assembly_number")))
    assert bytes(reply["data"]).endswith(b"ABC")


def test_the_change_counter_grows_once_per_accepted_configuration_write():
    state = _started()
    before = state.change_counter
    _ask_one(state, _request("write_poll_address", poll_address=3))
    _ask_one(state, _request("write_final_assembly_number", final_assembly_number=b"002"))
    assert state.change_counter == before + 2
    reply = _facts(_ask_one(state, _request("read_configuration_change_counter")))
    assert int.from_bytes(bytes(reply["data"])[2:4], "big") == before + 2


def test_a_refused_write_does_not_touch_the_counter():
    state = _started()
    _ask_one(state, _request("write_poll_address", loop_current_mode=7))
    assert state.change_counter == server.DeviceState().change_counter


def test_the_publish_frame_reads_the_device_table_like_every_other_reply():
    """推出去那一帧的命令 3 数据与同一条命令的正常应答同形。"""
    pushed = _ask(_started(), _request("set_burst_mode", loop_current_mode=server.MODE_BURST))[1]
    publish = _facts(pushed)
    ordinary = _facts(_ask_one(_started(), _request("read_dynamic_variables")))
    assert int(publish["word_count"]) == int(ordinary["word_count"])
    assert publish["data"][0] == ordinary["data"][0] == server.RC_OK


# ---- 真监听 ----


def _start_device(*transports: str) -> server.HartipDeviceServer:
    device = server.HartipDeviceServer(
        host="127.0.0.1", port=0, transports=transports or ("tcp",)
    )
    return device.start()


def _recv_frames(sock: socket.socket, want: int) -> list[bytes]:
    """收满 ``want`` 帧：一问两答可能进同一个段，收一帧就返回会把第二帧丢在流里。"""
    buffer = bytearray()
    frames: list[bytes] = []
    while len(frames) < want:
        chunk = sock.recv(65535)
        assert chunk, "连接被设备关掉了"
        buffer += chunk
        frames += framing.take_frames(buffer)
    return frames


def test_the_device_answers_a_real_tcp_connection():
    device = _start_device("tcp")
    try:
        with socket.create_connection(("127.0.0.1", device.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(_request("session_initiate"))
            info = _facts(_recv_frames(sock, 1)[0])
            assert info["message_type"] == framing.TYPE_RESPONSE
            assert int(info["transaction_id"]) == 1
            sock.sendall(_request("read_device_type", tx=2))
            assert _code_of(_recv_frames(sock, 1)[0]) == server.RC_OK
    finally:
        device.stop()


def test_each_tcp_connection_gets_a_session_of_its_own():
    """一条连接 = 一个主机会话：第二条连接不会看到第一条留下的会话。"""
    device = _start_device("tcp")
    try:
        with socket.create_connection(("127.0.0.1", device.port), timeout=3.0) as first:
            first.settimeout(3.0)
            first.sendall(_request("session_initiate"))
            _recv_frames(first, 1)
            with socket.create_connection(("127.0.0.1", device.port), timeout=3.0) as second:
                second.settimeout(3.0)
                second.sendall(_request("session_initiate", tx=5))
                assert _facts(_recv_frames(second, 1)[0])["message_type"] == framing.TYPE_RESPONSE
                first.sendall(_request("session_initiate", tx=6))
                assert _facts(_recv_frames(first, 1)[0])["is_error"] is True
    finally:
        device.stop()


def test_the_tcp_stream_is_cut_at_the_length_field_not_at_the_segment():
    """两帧写一次发出去：设备得按 msg_length 切开，一条也不能漏。"""
    device = _start_device("tcp")
    try:
        with socket.create_connection(("127.0.0.1", device.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(_request("session_initiate") + _request("read_device_type", tx=2))
            first, second = _recv_frames(sock, 2)
        assert _facts(first)["transaction_id"] == 1
        assert _facts(second)["transaction_id"] == 2
    finally:
        device.stop()


def test_a_half_frame_stays_buffered_until_the_rest_arrives():
    device = _start_device("tcp")
    try:
        raw = _request("session_initiate")
        with socket.create_connection(("127.0.0.1", device.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(raw[:5])
            sock.sendall(raw[5:])
            assert _facts(_recv_frames(sock, 1)[0])["message_id"] == framing.ID_SESSION_INITIATE
    finally:
        device.stop()


def test_udp_sessions_are_keyed_by_the_source_address():
    """UDP 上没连接可依：会话按源地址记，换端口就换一个主机。"""
    device = _start_device("udp")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as one, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as two:
            one.settimeout(3.0)
            two.settimeout(3.0)
            one.sendto(_request("session_initiate"), ("127.0.0.1", device.port))
            assert _facts(one.recvfrom(4096)[0])["message_type"] == framing.TYPE_RESPONSE
            two.sendto(_request("session_initiate"), ("127.0.0.1", device.port))
            assert _facts(two.recvfrom(4096)[0])["message_type"] == framing.TYPE_RESPONSE
            one.sendto(_request("session_initiate", tx=3), ("127.0.0.1", device.port))
            assert _facts(one.recvfrom(4096)[0])["is_error"] is True
    finally:
        device.stop()


def test_a_silent_client_hanging_up_does_not_take_the_listener_down():
    device = _start_device("tcp")
    try:
        rude = socket.create_connection(("127.0.0.1", device.port), timeout=3.0)
        rude.close()
        with socket.create_connection(("127.0.0.1", device.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(_request("session_initiate"))
            assert _recv_frames(sock, 1)
    finally:
        device.stop()


def test_describe_reports_the_ports_actually_listened_on():
    device = _start_device("tcp", "udp")
    try:
        facts = device.describe()
        assert facts["backend"] == "icsgen 自研"
        assert facts["transports"] == ["tcp", "udp"]
        # 传 0 时两个载体各自拿一个内核分配的端口，不必相等
        assert facts["tcp_port"] == device.port > 0 and facts["udp_port"] > 0
        assert facts["commands"] == sorted(server.COMMANDS)
        assert facts["modes"] == sorted(server.VALID_MODES)
        assert facts["device_variables"] == server.DEVICE_VARIABLES
    finally:
        device.stop()


def test_describe_before_start_reports_the_requested_port():
    device = server.HartipDeviceServer(host="127.0.0.1", port=15094)
    assert device.port == 15094
    assert device.describe()["peer_sessions"] == 0


def test_stopping_an_unstarted_device_is_harmless():
    server.HartipDeviceServer(host="127.0.0.1", port=0).stop()


def test_the_peer_table_is_cleared_when_the_device_stops():
    device = _start_device("udp")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.settimeout(3.0)
        peer.sendto(_request("session_initiate"), ("127.0.0.1", device.port))
        peer.recvfrom(4096)
    assert device.describe()["peer_sessions"] == 1
    device.stop()
    assert device.describe()["peer_sessions"] == 0


# ================= 源：HART-IP live 端点 =================


def _live_op(name: str, variant: Variant = Variant.NORMAL, **params: object) -> Operation:
    return Operation(op=f"hartip.{name}", variant=variant, params=params)


def _live_ctx(
    slot: str = "",
    transport: str = "tcp",
    dport: int = server.DEFAULT_PORT,
    first_op: Operation | None = None,
    with_adapter: bool = True,
) -> live_endpoint.LiveContext:
    """一个指向环回的真拓扑形状：端点单测不建命名空间，只校选路与记账。"""
    topo = Topology(
        netns="icsgen-test",
        host_iface="ifinstest",
        device_iface="dhartiptest",
        src_ip="127.0.0.1",
        dst_ip="127.0.0.1",
        mac_src="02:00:00:00:00:01",
        mac_dst="02:00:00:00:00:02",
    )
    spec = TransportSpec(kind=transport, dport=dport, src_ip="127.0.0.1", dst_ip="127.0.0.1")
    return live_endpoint.LiveContext(
        topology=topo,
        spec=spec,
        build=_dev_build(transport),
        adapter=get_adapter("hartip") if with_adapter else None,
        slot=slot,
        first_op=first_op,
    )


# ---- 选路与契约 ----


def test_the_endpoint_claims_both_carriers_and_nothing_else():
    endpoint = hartip_endpoint.HartipEndpoint()
    assert (endpoint.protocol, tuple(endpoint.transports)) == ("hartip", ("tcp", "udp"))
    assert endpoint.supports("tcp") is True and endpoint.supports("udp") is True
    assert endpoint.supports("serial") is False and endpoint.supports("l2") is False


def test_the_endpoint_is_registered_under_its_protocol_name():
    assert isinstance(live_endpoint.get_endpoint("hartip"), hartip_endpoint.HartipEndpoint)
    assert live_endpoint.require_endpoint("hartip", "tcp").protocol == "hartip"
    assert live_endpoint.require_endpoint("hartip", "udp").protocol == "hartip"
    with pytest.raises(live_endpoint.LiveUnavailableError, match="不覆盖传输"):
        live_endpoint.require_endpoint("hartip", "l2")


def test_the_capture_filter_narrows_by_address_and_port_only():
    """窗口过滤器只看五元组：HART-IP 的变体全在报文里，不在端口上。"""
    endpoint = hartip_endpoint.HartipEndpoint()
    for transport in ("tcp", "udp"):
        ctx = _live_ctx(transport=transport)
        text = endpoint.bpf(_live_op("read_device_type"), ctx.topology, ctx.spec)
        assert "127.0.0.1" in text and str(server.DEFAULT_PORT) in text
        assert text.startswith(transport)
        assert endpoint.bpf(None, ctx.topology, ctx.spec) == text


def test_the_session_building_operation_needs_a_connection_of_its_own():
    """建会话本身一条连接只能问一次：正常与边界各占一条没建过会话的连接。"""
    assert hartip_endpoint._slot_for(_live_op("session_initiate")) == "fresh_normal"
    assert hartip_endpoint._slot_for(_live_op("session_initiate", Variant.BOUNDARY)) == "fresh_boundary"
    assert hartip_endpoint._slot_for(_live_op("session_initiate", Variant.EXCEPTION)) == ""


@pytest.mark.parametrize(
    ("name", "variant", "slot"),
    [
        ("read_device_type", "normal", ""),
        ("read_device_type", "boundary", ""),
        ("read_device_type", "exception", "busy"),
        ("write_poll_address", "normal", "write"),
        ("write_poll_address", "exception", "write"),
        ("set_burst_mode", "exception", "secondary"),
        ("write_final_assembly_number", "exception", "secondary"),
        ("read_device_variable_statistics", "exception", ""),
        ("keep_alive", "normal", ""),
        ("keep_alive", "exception", "closed"),
        ("session_close", "normal", "closing"),
        ("session_close", "exception", "closed"),
        ("burst_publish", "normal", "write"),
        ("session_initiate_error", "normal", "write"),
        ("pass_through_error", "normal", "error"),
    ],
)
def test_every_operation_lands_on_the_connection_its_shape_needs(name: str, variant: str, slot: str):
    """同一个响应码可能来自不同的会话阶段，槽位就是为这一件事存在的。"""
    got = hartip_endpoint._slot_for(_live_op(name, Variant(variant)))
    assert got == slot, name
    assert got in hartip_endpoint._PRELUDES or got.startswith("fresh"), got


def test_the_two_empty_slots_still_need_separate_connections():
    """建会话本身与无会话转发前置都是空帧，但同一条连接上两者只能成一个。"""
    fresh = hartip_endpoint._prelude_for("fresh_normal")
    error = hartip_endpoint._prelude_for("error")
    assert fresh == error == ()
    assert hartip_endpoint.SLOT_FRESH != hartip_endpoint.SLOT_ERROR


def test_the_prelude_is_matched_by_prefix_so_numbered_reuse_keeps_it():
    """不连续复用的槽位会被改名字（busy2、r2），前置得跟着原来的那套。"""
    assert hartip_endpoint._prelude_for("busy2") == hartip_endpoint._prelude_for("busy")
    assert hartip_endpoint._prelude_for("r2") == hartip_endpoint._prelude_for("")
    assert len(hartip_endpoint._prelude_for("busy")) == 2
    assert len(hartip_endpoint._prelude_for("closed")) == 2
    assert len(hartip_endpoint._prelude_for("closing")) == 1
    assert len(hartip_endpoint._prelude_for("secondary")) == 1


def test_the_busy_prelude_is_a_real_session_plus_a_real_write():
    """重构态只能由真命令 6 铺出来：前置就是建会话 + 写轮询地址。"""
    names = [name for name, _extra in hartip_endpoint._prelude_for("busy")]
    assert names == ["hartip.session_initiate", "hartip.write_poll_address"]


# ---- 越界参数与逼问帧 ----


def test_a_normal_variant_is_not_touched_at_all():
    ctx = _live_ctx()
    op = _live_op("write_poll_address")
    moved, trigger = hartip_endpoint._exception_trigger(op, ctx)
    assert moved is op and trigger is None


@pytest.mark.parametrize("name", sorted(hartip_endpoint._TRIGGERS))
def test_the_trigger_pushes_a_value_the_device_really_refuses(name: str):
    """顶上去的那几个参数得真在 catalog 的值域里，不然构造器会直接拒。"""
    ctx = _live_ctx()
    moved, trigger = hartip_endpoint._exception_trigger(
        _live_op(name.removeprefix("hartip."), Variant.EXCEPTION), ctx
    )
    assert trigger and trigger["params"], name
    assert moved.op == name, name
    for key, change in trigger["params"].items():
        assert change["from"] != change["to"], name
        assert moved.params[key] == hartip_endpoint._TRIGGERS[name][0][key], name


def test_the_trigger_reports_the_value_the_frame_was_actually_built_with():
    """说明里的 ``from`` 取自 effective_params：那才是构造这一帧真用到的值。"""
    ctx = _live_ctx()
    declared = live_endpoint.effective_params(ctx, _live_op("write_poll_address"))
    _moved, trigger = hartip_endpoint._exception_trigger(
        _live_op("write_poll_address", Variant.EXCEPTION), ctx
    )
    assert trigger["params"]["loop_current_mode"]["from"] == declared["loop_current_mode"]
    assert trigger["params"]["loop_current_mode"]["to"] == hartip_endpoint.BAD_MODE


def test_a_byte_field_is_written_as_hex_instead_of_breaking_the_manifest():
    """命令 9 的选择域是字节串：metadata 得能进 JSON，不然整份数据集落不了盘。"""
    ctx = _live_ctx()
    _moved, trigger = hartip_endpoint._exception_trigger(
        _live_op("read_device_variable_statistics", Variant.EXCEPTION), ctx
    )
    change = trigger["params"]["selection"]
    assert change["to"] == "0x" + hartip_endpoint.BAD_SELECTION.hex()
    json.dumps(trigger, ensure_ascii=False)
    assert hartip_endpoint._jsonable(b"\x01\x02") == "0x0102"
    assert hartip_endpoint._jsonable(7) == 7


@pytest.mark.parametrize(
    "name",
    ["read_device_type", "keep_alive", "session_close", "read_primary_variable"],
)
def test_an_operation_with_nothing_to_push_names_the_slot_instead(name: str):
    """请求侧没有可顶的参数：异常形态来自会话状态，说明里得把槽位写出来。"""
    _moved, trigger = hartip_endpoint._exception_trigger(_live_op(name, Variant.EXCEPTION), _live_ctx())
    assert trigger["params"] == {}
    assert hartip_endpoint._slot_for(_live_op(name, Variant.EXCEPTION)) in trigger["reason"]


def test_the_three_device_side_frames_have_a_provoker_each():
    """catalog 把三条做成了设备侧的字节：live 里得换成真发得出去的那一问。"""
    assert set(hartip_endpoint._PROVOKERS) == {
        "hartip.burst_publish",
        "hartip.session_initiate_error",
        "hartip.pass_through_error",
    }
    catalog = get_catalog("hartip").operations
    for name, (sent, _extra, reason) in hartip_endpoint._PROVOKERS.items():
        assert sent in catalog and name in catalog
        assert reason, name
        assert hartip_endpoint._slot_for(_live_op(name)) in hartip_endpoint._PRELUDES


def test_the_provoker_shape_compares_against_the_catalog_default():
    """``from`` 取逼问操作自己在 catalog 上的缺省，不是顶完之后的值。"""
    shape = hartip_endpoint._provoking_shape(
        _live_ctx(), "hartip.set_burst_mode", {"loop_current_mode": server.MODE_BURST}
    )
    assert shape["sent_op"] == "hartip.set_burst_mode"
    assert shape["params"]["loop_current_mode"] == {"from": 4, "to": server.MODE_BURST}


def test_a_provoker_that_changes_nothing_leaves_the_parameter_table_empty():
    shape = hartip_endpoint._provoking_shape(_live_ctx(), "hartip.session_initiate", {})
    assert shape["params"] == {}


# ---- 帧事实与偏差说法 ----


def test_the_frame_facts_name_the_header_tables():
    facts = hartip_endpoint._frame_facts(_request("session_initiate", inactivity_close_timer=30000))
    assert facts["message_type"] == framing.TYPE_REQUEST
    assert facts["message_type_name"] == MESSAGE_TYPES[framing.TYPE_REQUEST]
    assert facts["message_id_name"] == MESSAGE_IDS[framing.ID_SESSION_INITIATE]
    assert facts["inactivity_close_timer"] == 30000
    assert facts["host_type"] == framing.HOST_PRIMARY
    assert facts["transaction_id"] == 1


def test_an_error_frame_is_read_as_an_error_frame():
    raw = framing.build_error(framing.ID_PASS_THROUGH, framing.ERROR_SESSION_CLOSED, 7)
    facts = hartip_endpoint._frame_facts(raw)
    assert facts["error_code"] == framing.ERROR_SESSION_CLOSED
    assert facts["error_code_name"] == ERROR_CODES[framing.ERROR_SESSION_CLOSED]
    assert "command" not in facts or facts["command"] is None
    assert "body_length" not in facts, "错误报文的体只有一个字节，没有命令数据"


def test_the_facts_survive_bytes_they_cannot_parse():
    facts = hartip_endpoint._frame_facts(b"\x01\x00")
    assert facts == {"unparsed": "0100"}


def test_the_transparent_side_facts_carry_the_command_and_the_shape():
    facts = hartip_endpoint._frame_facts(_request("read_device_type"))
    assert facts["has_transparent"] is True
    assert facts["command"] == 0
    assert facts["checksum_ok"] is True
    assert facts["word_count"] == 0
    assert facts["body_length"] == 0 and "response_code" not in facts


def test_shaving_the_transaction_number_leaves_the_shape():
    """抹掉事务号之后两帧相等 ⇔ 这一问一答的语义形状相同。"""
    first = _request("read_device_type", tx=1)
    second = _request("read_device_type", tx=257)
    assert first != second
    assert hartip_endpoint._shape_of(first) == hartip_endpoint._shape_of(second)
    assert hartip_endpoint._shape_of(first) != hartip_endpoint._shape_of(
        _request("read_loop_current", tx=1)
    )


def test_the_byte_diff_names_offsets_and_lengths():
    assert hartip_endpoint._byte_diff(b"\x01\x02", b"\x01\x02") == "逐位一致"
    assert hartip_endpoint._byte_diff(b"\x01\x02", b"\x01\x07") == "1 0x02→0x07"
    assert hartip_endpoint._byte_diff(b"\x01\x02", b"\x01") == "长度不同：2 → 1"
    assert len(hartip_endpoint._byte_diff(bytes(10), b"\xff" * 10).split("、")) == 8


def _facts_pair(expected: bytes, observed: bytes) -> tuple[dict, dict]:
    return hartip_endpoint._frame_facts(expected), hartip_endpoint._frame_facts(observed)


def test_a_publish_expected_against_a_request_observed_is_explained_as_a_provoker():
    want, got = _facts_pair(
        server.publish_frame(server.DeviceState(), 1), _request("read_device_type")
    )
    text = hartip_endpoint._deviation(want, got)
    assert "Publish" in text and "other" in text and "head_matches" not in text


@pytest.mark.parametrize(
    ("want", "got", "needle"),
    [
        ({"message_type": 2, "message_type_name": "Publish"}, {"message_type": 3, "message_type_name": "Error"}, "消息类型不同"),
        ({"message_type": 3, "message_id": 0, "message_id_name": "Session Initiate"},
         {"message_type": 3, "message_id": 3, "message_id_name": "Pass Through"}, "消息标识不同"),
        ({"message_type": 3, "message_id": 3, "error_code": None},
         {"message_type": 3, "message_id": 3, "error_code": 0}, "整条报文降级"),
        ({"message_type": 3, "message_id": 3, "error_code": 2, "error_code_name": "Service unavailable"},
         {"message_type": 3, "message_id": 3, "error_code": 0, "error_code_name": "Session closed"},
         "会话层错误码不同"),
        ({"message_type": 1, "message_id": 3, "command": 0},
         {"message_type": 1, "message_id": 3, "command": 3}, "命令号不同"),
        ({"message_type": 1, "message_id": 0, "host_type": 1, "inactivity_close_timer": 600000},
         {"message_type": 1, "message_id": 0, "host_type": 1, "inactivity_close_timer": 60000},
         "会话应答的字段不同"),
        ({"message_type": 1, "message_id": 3, "address_type": 1},
         {"message_type": 1, "message_id": 3, "address_type": 0}, "地址形态不同"),
        ({"message_type": 1, "message_id": 3, "response_code": 0},
         {"message_type": 1, "message_id": 3, "response_code": 3}, "响应码不同"),
        ({"message_type": 1, "message_id": 3, "response_code": 2},
         {"message_type": 1, "message_id": 3, "response_code": 10}, "自己的状态机上"),
        ({"message_type": 1, "message_id": 3, "response_code": 0, "word_count": 24},
         {"message_type": 1, "message_id": 3, "response_code": 0, "word_count": 26}, "命令数据长度不同"),
        ({"unparsed": "0100"}, {"message_type": 1}, "不是本仓认得的"),
    ],
)
def test_every_difference_gets_a_sentence_about_the_layer_it_lives_in(
    want: dict, got: dict, needle: str
):
    """偏差说法要先说哪一层不一样，再谈字节。"""
    assert needle in hartip_endpoint._deviation(want, got)


def test_an_accepted_read_is_called_accepted():
    want = {"message_type": 1, "message_id": 3, "response_code": 2}
    got = {"message_type": 1, "message_id": 3, "response_code": 0}
    assert "受理了" in hartip_endpoint._deviation(want, got)


def test_only_a_transaction_number_difference_is_not_a_semantic_deviation():
    """逐位只差事务号：这一问一答完全落对了，不能记成语义偏差。"""
    want = {"message_type": 1, "message_id": 3, "transaction_id": 3}
    got = {"message_type": 1, "message_id": 3, "transaction_id": 1}
    text = hartip_endpoint._deviation(want, got, same_shape=True)
    assert text.startswith("只有事务号不同") and "逐位一致" in text


def test_the_catch_all_names_the_command_and_points_at_the_offending_bytes():
    """响应码与长度都对得上：剩下的是数据内容，得把差异偏移附在后面。"""
    want = {"message_type": 1, "message_id": 3, "command": 6, "body_length": 4,
            "word_count": 4, "response_code": 3}
    got = dict(want)
    text = hartip_endpoint._deviation(want, got, diff="5 0x12→0x01")
    assert "内容不同" in text and "命令 6" in text and "5 0x12→0x01" in text
    assert hartip_endpoint._deviation(want, got) == text.replace("；差异字节 5 0x12→0x01", "")


class _FakeSock:
    """只记写了什么、按脚本回字节：这一侧要校的是端点怎么走这一问一答。"""

    def __init__(self, replies=None, error=None):
        self.written: list[bytes] = []
        self._replies = list(replies or [])
        self._error = error

    def sendall(self, data):
        self.written.append(data)

    def send(self, data):
        self.written.append(bytes(data))

    def recv(self, _size):
        if self._error is not None:
            raise self._error
        assert self._replies, "本例不该再收"
        return self._replies.pop(0)

    def recvfrom(self, _size):
        return self.recv(_size), ("127.0.0.1", server.DEFAULT_PORT)

    def settimeout(self, _timeout):
        pass

    def setsockopt(self, *args):
        pass

    def shutdown(self, _how):
        pass

    def close(self):
        pass


def _fake_client(transport: str = "tcp", sock: _FakeSock | None = None):
    """一个已经「连上」的主站客户端：不真开套接字，只看它怎么走这一问一答。"""
    client = hartip_endpoint._HartipClient(_live_ctx(transport=transport))
    client._sock = sock or _FakeSock()
    return client, client._sock


def _initiate_reply(tx: int = 1) -> bytes:
    return framing.build_session_initiate(tx, message_type=framing.TYPE_RESPONSE)


def test_exchanging_before_connecting_says_the_session_is_not_up_yet():
    client = hartip_endpoint._HartipClient(_live_ctx())
    with pytest.raises(live_endpoint.LiveUnavailableError, match="还没建立"):
        client.exchange(_live_op("read_device_type"), client.ctx)


def test_driving_before_open_says_the_same():
    endpoint = hartip_endpoint.HartipEndpoint()
    with pytest.raises(live_endpoint.LiveUnavailableError, match="还没建立"):
        endpoint.drive(_live_op("read_device_type"), _live_ctx())


def test_building_a_frame_without_an_adapter_is_refused():
    """二级降级靠本仓 codec 造请求：拿不到适配器就得说清楚，不能默默造一帧假的。"""
    with pytest.raises(live_endpoint.LiveUnavailableError, match="适配器"):
        hartip_endpoint._frame_for(_live_ctx(with_adapter=False), _live_op("read_device_type"), 1)


def test_the_slot_prelude_is_sent_before_the_window_and_read_back():
    """前置帧真发真收，但它们的字节归会话前导。"""
    client, sock = _fake_client()
    client._sock._replies = [_initiate_reply()]
    client.establish("")
    assert len(sock.written) == 1
    info = _facts(sock.written[0])
    assert info["message_id"] == framing.ID_SESSION_INITIATE
    assert info["transaction_id"] == 2, "事务号按会话内第几帧走（ctx 从 1 起）"
    assert client._round == 1


def test_the_busy_prelude_actually_walks_two_frames():
    client, sock = _fake_client()
    client._sock._replies = [_initiate_reply(), _initiate_reply()]
    client.establish("busy")
    assert len(sock.written) == 2
    assert [int(_facts(raw)["command"] or -1) for raw in sock.written[1:2]] == [6]
    assert client._round == 2


def test_the_client_puts_our_own_bytes_on_the_wire():
    """live 会话里的请求就是本仓 codec 那一份字节 —— 抓包窗口看到的必须同字。"""
    client, sock = _fake_client()
    op = _live_op("read_device_type")
    client._sock._replies = [_initiate_reply()]
    result = client.exchange(op, client.ctx)
    assert result.request == get_adapter("hartip").build(op, client.ctx.build).payload
    assert sock.written == [result.request]
    assert result.metadata["live_level"] == "codec"


def test_the_udp_carrier_sends_one_datagram_and_reads_one():
    client, sock = _fake_client("udp")
    client._sock._replies = [_initiate_reply()]
    result = client.exchange(_live_op("read_device_type"), client.ctx)
    assert client.kind == "udp"
    assert sock.written == [result.request]
    assert result.metadata["transport"] == "udp"


def test_the_publish_frame_is_collected_in_the_same_window():
    """一问两答：第二帧是设备主动推的，记成 push 而不是一条应答。"""
    client, _sock = _fake_client()
    pushed = server.publish_frame(server.DeviceState(), 1)
    client._sock._replies = [_initiate_reply(), pushed]
    result = client.exchange(_live_op("burst_publish"), client.ctx)
    assert result.request is None, "本仓这一侧的预期是设备发出的那一帧"
    assert result.note
    assert result.metadata["pushed_frames"] == 1
    assert result.metadata["push_1"]["message_type"] == framing.TYPE_PUBLISH
    assert result.metadata["live_shape"]["sent_op"] == "hartip.set_burst_mode"


def test_a_silent_device_is_recorded_without_losing_the_request():
    client, _sock = _fake_client()
    client._sock._replies = []
    client._sock._error = TimeoutError()
    result = client.exchange(_live_op("read_device_type"), client.ctx)
    assert result.metadata["server_silent"] is True
    assert result.request


def test_the_frame_reader_stops_at_the_length_field():
    """一问两答可能进同一个段：第二帧得留在待取队列里，不能丢。"""
    pushed = server.publish_frame(server.DeviceState(), 2)
    client, _sock = _fake_client()
    client._sock._replies = [_initiate_reply() + pushed]
    assert client._read_frame(1.0) == _initiate_reply()
    assert client._pending == [pushed]
    assert client._read_frame(1.0) == pushed
    assert client._pending == []


def test_a_lying_length_field_clears_the_buffer_and_says_nothing():
    """声明长度不足一个头：长度在撞谎，不猜下一条从哪儿开始，丢掉重找。"""
    raw = bytearray(_initiate_reply())
    raw[6:8] = (framing.HEADER_LEN - 2).to_bytes(2, "big")
    client, _sock = _fake_client()
    client._sock._replies = [bytes(raw)]
    assert client._read_frame(1.0) is None
    assert not client._buffer and not client._pending


def test_an_oversized_length_field_waits_for_the_rest_of_the_frame():
    """声明得比已收的长只是还没收完：留着等下一批字节，不能当坏帧丢。"""
    head = bytearray(_initiate_reply())
    head[6:8] = (len(head) + 8).to_bytes(2, "big")
    tail = bytes(8)
    client, _sock = _fake_client()
    client._sock._replies = [bytes(head), tail, b""]
    assert client._read_frame(1.0) == bytes(head) + tail
    assert not client._buffer and not client._pending


def test_the_transaction_number_counts_the_frames_before_the_window():
    """事务号按会话内第几帧走：前置帧也占号，否则整段会话同号会被当成重传。"""
    client, _sock = _fake_client()
    client._sock._replies = [_initiate_reply()]
    client.establish("")
    base = int(client.ctx.build.transaction_id)
    probe = _live_op("read_device_type")
    assert int(_facts(client._frame(probe))["transaction_id"]) == base + 1
    client._sock._replies = [_initiate_reply(), server.publish_frame(server.DeviceState(), 2)]
    client.exchange(_live_op("burst_publish"), client.ctx)
    assert int(_facts(client._frame(probe))["transaction_id"]) == base + 2


def test_the_client_close_is_idempotent():
    client, sock = _fake_client()
    client.close()
    client.close()
    assert client._sock is None
    assert sock.written == []


def test_endpoint_close_without_open_is_harmless():
    hartip_endpoint.HartipEndpoint().close()


def test_a_dead_port_names_the_address_that_was_tried():
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    dead = probe.getsockname()[1]
    probe.close()
    client = hartip_endpoint._HartipClient(_live_ctx(dport=dead))
    with pytest.raises(live_endpoint.LiveUnavailableError, match=f"连不上 127.0.0.1:{dead}"):
        client.connect()


# ---- 设备侧与整会话 ----


def test_the_live_server_only_listens_on_the_carrier_the_scene_asks_for():
    """场景说 TCP，UDP 那一边就不该有人接（否则窗口里会多出本仓没发的帧）。"""
    config = live_endpoint.DeviceConfig(
        protocol="hartip", transport="tcp", listen_ip="127.0.0.1",
        peer_ip="127.0.0.1", port=server.DEFAULT_PORT,
    )
    device = hartip_endpoint.HartipEndpoint().make_server(config)
    device.start()
    try:
        described = device.describe()
        assert described["backend"] == "icsgen 自研"
        assert described["transports"] == ["tcp"]
        with socket.create_connection(("127.0.0.1", server.DEFAULT_PORT), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(_request("session_initiate"))
            assert _facts(_recv_frames(sock, 1)[0])["message_type"] == framing.TYPE_RESPONSE
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.settimeout(0.4)
        probe.sendto(_request("session_initiate"), ("127.0.0.1", server.DEFAULT_PORT))
        with pytest.raises((TimeoutError, ConnectionRefusedError)):
            probe.recvfrom(64)
        probe.close()
    finally:
        device.stop()


def test_an_unsupported_carrier_falls_back_to_listening_on_both():
    config = live_endpoint.DeviceConfig(
        protocol="hartip", transport="serial", listen_ip="127.0.0.1",
        peer_ip="127.0.0.1", port=server.DEFAULT_PORT,
    )
    device = hartip_endpoint.HartipLiveServer(config)
    device.start()
    try:
        assert device.describe()["transports"] == ["tcp", "udp"]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.settimeout(3.0)
            peer.sendto(_request("session_initiate"), ("127.0.0.1", server.DEFAULT_PORT))
            info = _facts(peer.recvfrom(4096)[0])
        assert info["message_type"] == framing.TYPE_RESPONSE
    finally:
        device.stop()


def test_a_zero_port_in_the_config_falls_back_to_the_well_known_one():
    """5094 是 HART-IP 的 Well-Known Port：场景没给端口就用它。"""
    config = live_endpoint.DeviceConfig(
        protocol="hartip", transport="tcp", listen_ip="127.0.0.1", peer_ip="127.0.0.1", port=0
    )
    device = hartip_endpoint.HartipLiveServer(config)
    assert device.describe()["tcp_port"] == server.DEFAULT_PORT == 5094


@pytest.mark.parametrize("transport", ["tcp", "udp"])
def test_a_whole_live_session_round_trips_over_a_real_socket(transport: str):
    """open → drive → close 走一遍真套接字：不建命名空间也能跑完整条客户端路。"""
    device = _start_device(transport)
    ctx = _live_ctx(transport=transport, dport=device.port)
    endpoint = hartip_endpoint.HartipEndpoint()
    try:
        endpoint.open(ctx)
        op = _live_op("read_device_type")
        result = endpoint.drive(op, ctx)
        # 会话里的真事务号被前置帧顶过一位：拿它重造一份，字节必须与线上一致
        tx = hartip_endpoint._frame_facts(result.request)["transaction_id"]
        assert tx != ctx.build.transaction_id
        assert result.request == ctx.adapter.build(
            op, replace(ctx.build, transaction_id=tx)
        ).payload
        assert result.metadata["response_command"] == 0
        assert result.metadata["response_response_code"] == server.RC_OK
        json.dumps(result.metadata, ensure_ascii=False)
    finally:
        endpoint.close()
        device.stop()


def test_the_busy_slot_needs_a_real_write_before_the_window():
    """同一个读命令，有没有那次真受理的命令 6，设备回的是两个响应码。"""
    device = _start_device("tcp")
    try:
        plain = hartip_endpoint.HartipEndpoint()
        idle = _live_ctx(dport=device.port)
        plain.open(idle)
        try:
            ok = plain.drive(_live_op("read_primary_variable", Variant.EXCEPTION), idle)
        finally:
            plain.close()
        busy = hartip_endpoint.HartipEndpoint()
        moved = _live_ctx(slot="busy", dport=device.port)
        busy.open(moved)
        try:
            stale = busy.drive(_live_op("read_primary_variable", Variant.EXCEPTION), moved)
        finally:
            busy.close()
        assert ok.metadata["response_response_code"] == server.RC_OK
        assert stale.metadata["response_response_code"] == server.RC_STALE
        assert "busy" in stale.metadata["exception_trigger"]["reason"]
    finally:
        device.stop()


def test_the_closed_slot_gets_a_session_layer_error_back():
    device = _start_device("tcp")
    ctx = _live_ctx(slot="closed", dport=device.port)
    endpoint = hartip_endpoint.HartipEndpoint()
    try:
        endpoint.open(ctx)
        result = endpoint.drive(_live_op("keep_alive", Variant.EXCEPTION), ctx)
        facts = result.metadata
        assert facts["response_message_type"] == framing.TYPE_ERROR
        assert facts["response_error_code"] == framing.ERROR_SESSION_CLOSED
        assert facts["response_error_code_name"] == "Session closed"
        assert "closed" in facts["exception_trigger"]["reason"]
    finally:
        endpoint.close()
        device.stop()


def test_the_error_slot_turns_a_forward_into_an_error_frame():
    """无会话转发：设备回 Error 而不是一条应答，那一帧落在这条产物上。"""
    device = _start_device("tcp")
    ctx = _live_ctx(slot="error", dport=device.port)
    endpoint = hartip_endpoint.HartipEndpoint()
    try:
        endpoint.open(ctx)
        result = endpoint.drive(_live_op("pass_through_error"), ctx)
        assert result.request is None
        assert result.metadata["response_message_type"] == framing.TYPE_ERROR
        assert result.metadata["live_shape"]["sent_op"] == "hartip.read_device_type"
        json.dumps(result.metadata, ensure_ascii=False)
    finally:
        endpoint.close()
        device.stop()


def test_explaining_a_transaction_only_difference_says_so():
    endpoint = hartip_endpoint.HartipEndpoint()
    expected = _request("read_device_type", tx=18)
    observed = _request("read_device_type", tx=1)
    facts = endpoint.explain("response", expected, observed)
    assert facts["response_head_matches"] is True
    assert facts["response_deviation"].startswith("只有事务号不同")
    assert facts["response_observed"]["transaction_id"] == 1
    json.dumps(facts, ensure_ascii=False)


def test_explain_without_an_expected_frame_leaves_a_note():
    facts = hartip_endpoint.HartipEndpoint().explain("request", None, _request("read_device_type"))
    assert "没有这一侧的预期字节" in facts["request_deviation"]


def test_explain_says_nothing_when_nothing_was_observed():
    assert hartip_endpoint.HartipEndpoint().explain("response", _request("read_device_type"), None) == {}


def test_the_deviation_facts_are_json_serialisable():
    endpoint = hartip_endpoint.HartipEndpoint()
    facts = endpoint.explain(
        "response", _request("write_poll_address", loop_current_mode=1), _request("read_device_type")
    )
    json.dumps(facts, ensure_ascii=False)
    assert facts["response_deviation"]

