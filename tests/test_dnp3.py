"""DNP3 单元测试合集：framing / catalog / adapter / inspect。"""

from __future__ import annotations

from __future__ import annotations
import glob
import pytest
import struct
from pathlib import Path
from scapy.all import TCP, Raw, rdpcap
from icsgen.protocols.dnp3 import framing
from icsgen.protocols.dnp3.layouts import LAYOUTS, get_layout
from icsgen.protocols.registry import get_catalog, get_protocol, get_adapter
from icsgen.protocols.base import BuildContext
from icsgen.protocols.dnp3.adapter import DNP3_EXCEPTION_CODE, MASTER_ADDRESS, OUTSTATION_ADDRESS, Dnp3Adapter, load_dnp3_adapter
from icsgen.spec.model import Operation, Variant
from icsgen.protocols.dnp3.inspect import IIN2_BITS, IIN_ERROR_BITS, inspect_frame
import json
import socket
from icsgen.protocols.dnp3 import server
from icsgen.live import endpoint as live_endpoint
from icsgen.live.endpoints import dnp3 as dnp3_endpoint
from icsgen.live.topology import Topology
from icsgen.transport.spec import TransportSpec


# ================= 源：tests/test_dnp3_framing.py =================

ROOT = Path(__file__).resolve().parents[1]

DATASETS = ROOT / "datasets" / "pcap-samples"

#: 参与逐字节复现的真样本目录（只取 200 KB 以下的，全套 1.2 万帧没必要跑）
CAPTURE_GLOBS = (
    "emrek/DNP3/*.pcap",
    "bro/dnp3/*.pcap",
    "automayt/DNP3/**/*.pcap",
)

#: 真样本复现的帧数下限 —— 少于此说明样本没找到或切帧口径变了
MIN_REAL_FRAMES = 1500

def _objects() -> bytes:
    """一截够用的小对象体（读 class 0：g60v1 + 限定符 0x06）。"""
    return bytes([0x01, 0x3C, 0x01, 0x06])

def _capture_files() -> list[Path]:
    """真样本清单：存在且不太大的 pcap。"""
    paths = [Path(match) for pattern in CAPTURE_GLOBS for match in glob.glob(str(DATASETS / pattern), recursive=True)]
    return sorted({p for p in paths if p.stat().st_size < 200_000})

def _real_frames() -> list[bytes]:
    """真样本里「一个 TCP 段恰好一帧」的 DNP3 载荷。

    切帧只认「段长 == 长度字段 + 7」的段：这是单块帧的整帧长度，段里不
    会有第二帧，也不需要猜块数。粘连段、多块段与长度字段顶到 255 的饱和帧
    一律跳过（它们要靠 TCP 重组，不是本层的职责）。
    """
    frames: list[bytes] = []
    for path in _capture_files():
        for pkt in rdpcap(str(path)):
            if TCP not in pkt or Raw not in pkt:
                continue
            payload = bytes(pkt[Raw].load)
            if len(payload) < framing.LINK_HEADER_LEN + 2:
                continue
            if payload[:2] != framing.START_BYTES:
                continue
            if len(payload) != payload[2] + 7:
                continue
            frames.append(payload)
    return frames

def test_crc16_matches_the_catalogue_check_value():
    """CRC-16/DNP 的标准校验值：ASCII "123456789" 的 CRC 为 0xEA82。

    取自 CRC catalogue（反射算法、poly 0x3D65 ↔ 反转 0xA6BC、init 0、
    xorout 0xFFFF），与线上字节序无关，用来锚定算法本身。
    """
    assert framing.crc16(b"123456789") == 0xEA82

def test_crc16_reflected_polynomial_is_not_the_common_typo():
    """⚠️ 常见资料里的 ``0xA688`` 是**错的多项式**。

    拿真帧反推时只有 0xA6BC 能通过全部真实帧的校验；这条断言钉住那个
    写错的常数，免得有人"照教科书"改回去（改了 tshark 会满屏 CRC incorrect）。
    """
    crc = 0x0000
    for byte in b"123456789":
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA688 if crc & 1 else crc >> 1
    assert (crc ^ 0xFFFF) != framing.crc16(b"123456789")

def test_crc16_empty_is_the_xor_out():
    """初值 0、末异或 0xFFFF —— 空串的 CRC 就是 0xFFFF。"""
    assert framing.crc16(b"") == 0xFFFF

def test_crc_is_appended_low_byte_first():
    """两处 CRC 都是**低字节在前**（小端），与地址字段同序。"""
    value = framing.crc16(b"\x05\x64\x0b\xc4\x01\x00\x64\x00")
    assert value.to_bytes(2, "little") != value.to_bytes(2, "big")
    frame = framing.build_frame(_objects(), seq=0)
    assert frame[8:10] == value.to_bytes(2, "little")

def test_link_header_layout():
    """链路头 10 字节：magic、长度、控制、目的/源（均 16 位小端）、CRC。"""
    frame = framing.build_frame(_objects(), dst=1, src=100, seq=0)
    assert frame[:2] == framing.START_BYTES
    assert frame[3] == framing.DIR | framing.PRM | framing.LINK_FUNC_USER_DATA
    assert int.from_bytes(frame[4:6], "little") == 1
    assert int.from_bytes(frame[6:8], "little") == 100

def test_link_crc_covers_start_through_source_only():
    """链路 CRC 覆盖第 0-7 字节（magic + 长度 + 控制 + 目的 + 源），不含自身。"""
    frame = framing.build_frame(_objects(), seq=0)
    assert int.from_bytes(frame[8:10], "little") == framing.crc16(frame[0:8])

def test_response_link_control_clears_dir_and_prm():
    """从站应答的链路控制是 0x04（DIR=0、PRM=0）—— 方向反过来了。"""
    frame = framing.build_response_frame(_objects(), dst=100, src=1, seq=0)
    assert frame[3] == framing.LINK_FUNC_USER_DATA
    parsed = framing.parse_frame(frame)
    assert parsed["dir"] is False
    assert parsed["prm"] is False

def test_single_chunk_transport_header_is_the_app_control_byte():
    """单块帧：传输头同时是首块块头，本仓让它等于应用控制字节。

    ⚠️ 真帧里这两字节是**独立计数**（见 `test_real_frames_count_transport_and_app
    _separately`），相等是本仓的合法约定而非普遍事实；`transport_ctrl` 参数
    用来复现那些不等的真帧。
    """
    frame = framing.build_frame(_objects(), seq=5)
    assert frame[10] == frame[11] == framing.FIR | framing.FIN | 5
    assert frame[11] & framing.SEQ_MASK == 5

def test_seq_is_taken_from_the_low_four_bits_only():
    """传输/应用序号都是低 4 位 —— 上层传进来的事务号要截断。"""
    frame = framing.build_frame(_objects(), seq=0x1B)
    assert frame[10] == framing.FIR | framing.FIN | 0x0B

def test_transport_ctrl_can_differ_from_app_ctrl():
    """`transport_ctrl` 让块头独立于应用控制字节（复现真帧所必需）。

    CON 位属于**传输头**，不属于应用控制：真帧里有 3160/12050 帧的传输头
    置了 CON，而应用控制字节从不置（本仓的构造缺省也不置）。
    """
    frame = framing.build_frame(_objects(), seq=6, transport_ctrl=framing.FIR | framing.FIN | framing.CON | 6)
    parsed = framing.parse_frame(frame)
    assert parsed["transport_ctrl"] == framing.FIR | framing.FIN | framing.CON | 6
    assert parsed["con"] is True
    # CON 位不是序号的一部分：低 4 位才是
    assert parsed["transport_seq"] == 6
    assert parsed["app_ctrl"] == framing.FIR | framing.FIN | 6

def test_unsolicited_frame_sets_uns_bit():
    """非请求响应靠应用控制的 UNS 位标识（0x10），传输头不带它。"""
    app_ctrl = framing.FIR | framing.FIN | framing.UNS
    frame = framing.build_raw_frame(
        bytes([app_ctrl, framing.FUNC_UNSOLICITED_RESPONSE]) + b"\x00\x00", seq=0
    )
    parsed = framing.parse_frame(frame)
    assert parsed["unsolicited"] is True
    assert parsed["function_code"] == framing.FUNC_UNSOLICITED_RESPONSE

def test_length_field_is_user_plus_five_minus_two_chunks():
    """长度字段 = user 字节数 + 5 − 2×块数（单块即 user + 3）。

    这一换算式是从 emrek/DNP3 的 1.2 万余帧统计出来的**唯一**主峰口径，
    也是 tshark 分帧的硬要求：单块写成 user + 1 会让它把块 CRC 当成应用
    数据（只给 AL Fragment Data 而不解应用层）。
    """
    frame = framing.build_frame(_objects(), seq=0)
    user = len(frame) - framing.LINK_HEADER_LEN
    chunks = 1
    assert frame[2] == user + 5 - 2 * chunks
    assert frame[2] == user + framing.LENGTH_ADJUST
    # 整帧长度 = 长度字段 + 7（单块）
    assert len(frame) == frame[2] + 7

def test_fragment_over_one_chunk_is_split():
    """应用段超过 15 字节必须分块，块数 = ceil(段长 / 15)。"""
    frame = framing.build_frame(bytes(20), seq=0)  # 应用控制之外 20 字节 → 段长 21
    parsed = framing.parse_frame(frame)
    assert parsed["chunks"] == 2

def test_every_non_final_chunk_is_full():
    """⚠️ 除末块外每块都要填满 16 字节 —— 块边界不入帧，解析只能按此推回。

    首块还要装应用控制字节，故它的数据段比其他块少一个字节。历史上这里
    按「每块都少一个」切块，两条块相安无事，第三条起把 CRC 读成数据，
    多块帧全数解坏（`test_long_fragments_round_trip` 是那次的回归）。
    """
    frame = framing.build_frame(bytes(30), seq=0)  # 应用控制之外 30 字节 → 段长 31
    parsed = framing.parse_frame(frame)
    assert parsed["chunks"] == 3
    user = frame[framing.LINK_HEADER_LEN :]
    sizes: list[int] = []
    pos = 0
    for _ in range(parsed["chunks"]):
        size = min(framing.MAX_CHUNK_TOTAL, len(user) - pos - 2)
        sizes.append(size)
        pos += size + 2
    # 首块 1(块头)+1(应用控制)+14，次块 1+15，末块只剩 1 字节数据
    assert sizes == [16, 16, 2]
    assert pos == len(user)

def test_first_chunk_carries_both_fir_and_fin():
    """多块帧的首块块头必须 FIR|FIN 同置 —— 只置 FIR 会被当成跨段续帧。

    实测：单段 TCP 里的多块帧若首块只置 FIR，tshark 认为报文还没完，
    当场不上交应用层 dissector。真帧 ``c1 c1`` 即 FIR|FIN 同置。
    """
    frame = framing.build_frame(bytes(20), seq=1)
    assert frame[framing.LINK_HEADER_LEN] & (framing.FIR | framing.FIN) == (
        framing.FIR | framing.FIN
    )

def test_last_chunk_carries_fin_and_middle_ones_do_not():
    """中间块不带 FIN，末块带 FIN —— 这是块链的起止标记。"""
    frame = framing.build_frame(bytes(50), seq=0)  # 段长 51 → 4 块（16/16/16/7）
    parsed = framing.parse_frame(frame)
    assert parsed["chunks"] == 4
    user = frame[framing.LINK_HEADER_LEN :]
    headers = [user[0], user[18], user[36], user[54]]
    assert headers[0] & framing.FIR
    assert headers[0] & framing.FIN  # 首块同时带 FIN（见上一条）
    assert not headers[1] & framing.FIN
    assert not headers[2] & framing.FIN
    assert headers[3] & framing.FIN

@pytest.mark.parametrize("seq", [0x0D, 0x0E, 0x0F])
def test_continuation_chunk_headers_do_not_leak_reserved_bits(seq: int):
    """⚠️ 续块块头的 bit4/bit5 是保留位 —— 序号加块序越界时要回绕。

    历史上这里按 ``& 0x3F`` 截位，序号 0x0F 的两块报文会把第二个块头写成
    ``0x50``（FIN|UNS）—— tshark 把 UNS 位当「从站主动上报」，一个主站
    请求就这样被解成了上报。本仓生成的帧都是单块，但这条路径不能留雷。
    """
    frame = framing.build_frame(bytes(20), seq=seq)  # 应用控制之外 20 字节 → 2 块
    parsed = framing.parse_frame(frame)
    assert parsed["chunks"] == 2
    user = frame[framing.LINK_HEADER_LEN:]
    headers = [user[0], user[18]]
    assert headers[0] == framing.FIR | framing.FIN | seq
    assert headers[1] == framing.FIN | ((seq + 1) & framing.SEQ_MASK)
    # 块头的 UNS/CON 位一个都不许被序号进位擦出来
    assert not any(h & (framing.UNS | framing.CON) for h in headers)
    # 往返：块头回绕后应用段仍能原样拼回
    assert bytes([int(parsed["app_ctrl"]), int(parsed["function_code"])]) + bytes(
        parsed["user_data"]
    ) == bytes([framing.FIR | framing.FIN | seq]) + bytes(20)

@pytest.mark.parametrize("size", list(range(0, 120, 1)) + [150, 199])
def test_long_fragments_round_trip(size: int):
    """任意长度的应用段都要能 build→parse 原样回来（分块路径的自洽性）。

    tshark 对分块帧的对象语义没有稳定的解读口径（见 `layouts.py` 的分块
    说明），所以分块路径只能靠这里自往返还拍 —— 本仓生成的帧都是单块，
    分块是给"以后要发长报文"留的路，不能是坏路。
    """
    app_fragment = bytes([framing.FUNC_READ]) + bytes((i * 7) % 251 for i in range(size))
    frame = framing.build_frame(app_fragment, seq=size & framing.SEQ_MASK)
    parsed = framing.parse_frame(frame)
    assert parsed["chunks"] == max(1, -(-(len(app_fragment) + 1) // framing.MAX_CHUNK_DATA))
    assert bytes([int(parsed["app_ctrl"]), int(parsed["function_code"])]) + bytes(
        parsed["user_data"]
    ) == bytes([framing.FIR | framing.FIN | (size & framing.SEQ_MASK)]) + app_fragment
    # 整帧长度对得上长度字段（单块 = len + 7，每多一块再加 2 字节 CRC）
    assert len(frame) == frame[2] + 7 + 2 * (parsed["chunks"] - 1)

def test_parse_rejects_missing_magic():
    frame = bytearray(framing.build_frame(_objects(), seq=0))
    frame[1] = 0x65
    with pytest.raises(ValueError, match="起始字节"):
        framing.parse_frame(bytes(frame))

def test_parse_rejects_short_frame():
    with pytest.raises(ValueError, match="帧过短"):
        framing.parse_frame(b"\x05\x64\x0b\xc4\x01\x00")

def test_parse_rejects_bad_link_crc():
    frame = bytearray(framing.build_frame(_objects(), seq=0))
    frame[9] ^= 0xFF
    with pytest.raises(ValueError, match="链路层 CRC"):
        framing.parse_frame(bytes(frame))

def test_parse_rejects_bad_chunk_crc():
    """块 CRC 覆盖「块头 + 该块数据」，不含 CRC 自身 —— 改一个字节就该炸。"""
    frame = bytearray(framing.build_frame(_objects(), seq=0))
    frame[-1] ^= 0xFF
    with pytest.raises(ValueError, match="传输块 0 CRC"):
        framing.parse_frame(bytes(frame))

def test_parse_rejects_lying_length_field():
    """长度字段撒谎而 CRC 不动 —— 长度与内容不符必须被发现（畸形变体的形态）。

    改完长度必须**重算链路 CRC**（CRC 覆盖长度字段）—— 不重算的话先撞上
    CRC 校验，本条要钉的「长度与内容不符」这个形态就暴露不出来了。
    适配器 `_corrupt_length` 出于同一理由也是这么做的。
    """
    frame = bytearray(framing.build_frame(_objects(), seq=0))
    frame[2] += 5
    frame[8:10] = framing.crc16(bytes(frame[0:8])).to_bytes(2, "little")
    with pytest.raises(ValueError, match="长度字段与帧内容不符"):
        framing.parse_frame(bytes(frame))

def test_parse_rejects_chunk_cut_midway():
    """多块帧被砍成「剩不到一个块头」—— 必须报截断，而不是去校一个错位的 CRC。"""
    chunk = bytes([framing.FIR | framing.FIN | framing.CON]) + bytes(15)
    tail = bytes([framing.FIN, 0x01])  # 只有块头与一个数据字节，CRC 被砍掉了
    user = chunk + framing.crc16(chunk).to_bytes(2, "little") + tail
    head = bytes([0x05, 0x64, 0x44, framing.DIR | framing.PRM | 0x04, 1, 0, 100, 0])
    head += framing.crc16(head).to_bytes(2, "little")
    with pytest.raises(ValueError, match="传输块被截断"):
        framing.parse_frame(head + user)

def test_parse_reports_crc_failure_on_a_slightly_cut_frame():
    """只砍掉一个 CRC 字节时，块长还能推出来但 CRC 对不上 —— 报 CRC 失败。"""
    frame = framing.build_frame(_objects(), seq=0)
    with pytest.raises(ValueError, match="CRC 校验失败"):
        framing.parse_frame(frame[:-1])

def test_parse_rejects_fragment_too_short_for_a_function_code():
    """块里只装得下一个字节（只有应用控制）—— 连功能码都没有，无从解起。

    这整帧只有 14 字节，刚好进得了入口的长度下界（链路头 + 块头 + 1 字节
    数据 + CRC）—— 下界留得再宽一点，这个形态就会被误报成「不是 DNP3 帧」。
    """
    chunk = bytes([framing.FIR | framing.FIN, 0x01])
    user = chunk + framing.crc16(chunk).to_bytes(2, "little")
    head = bytes([0x05, 0x64, len(user) + 5 - 2, framing.DIR | framing.PRM | 0x04, 1, 0, 100, 0])
    head += framing.crc16(head).to_bytes(2, "little")
    with pytest.raises(ValueError, match="应用段过短"):
        framing.parse_frame(head + user)

def test_there_are_enough_real_capture_files():
    """样本不进 git（datasets/ 是本机采集缓存）—— 缺了就 skip，但要在场时够多。"""
    files = _capture_files()
    if not files:
        pytest.skip("本机没有 datasets/pcap-samples 下的 DNP3 抓包")
    assert len(files) >= 15, f"只有 {len(files)} 份样本，采集缓存不完整"

def test_real_frames_parse_and_rebuild_byte_for_byte():
    """第三方真帧：解出的字段重拼回去必须与原始字节**逐字节相等**。

    这是本层的定音锤。输入不是本仓造的，故下面每一项都可能错：

    * 两处 CRC 的算法与覆盖范围（覆盖差一个字节 → 重算出的 CRC 不等）；
    * 长度字段的换算式（口径不同 → 重拼的帧长度就变了）；
    * 16 位地址的小端序；
    * 块头与应用控制字节的关系（因此必须把 `transport_ctrl` 原样传回去）。

    真帧全部是单块帧（切帧口径已把多块段排除），复现时不依赖分块规则。
    """
    frames = _real_frames()
    if not frames:
        pytest.skip("本机没有 datasets/pcap-samples 下的 DNP3 抓包")
    assert len(frames) >= MIN_REAL_FRAMES, f"只取到 {len(frames)} 帧，少于门槛 {MIN_REAL_FRAMES}"
    for frame in frames:
        parsed = framing.parse_frame(frame)
        rebuilt = framing.build_raw_frame(
            bytes([int(parsed["app_ctrl"]), int(parsed["function_code"])])
            + bytes(parsed["user_data"]),
            link_ctrl=int(parsed["ctrl"]),
            dst=int(parsed["dst"]),
            src=int(parsed["src"]),
            seq=parsed["transport_seq"],
            transport_ctrl=int(parsed["transport_ctrl"]),
        )
        assert rebuilt == frame, f"复现不一致：{frame.hex()} → {rebuilt.hex()}"

def test_real_frames_use_single_byte_addresses_and_valid_crcs():
    """真帧的链路 CRC 必须逐个通过（`parse_frame` 已经校过，这里换个口径再校一次）。

    单独列一条是为了让"覆盖范围"这个知识点有一处**只讲它**的断言：直接按
    「0-7 字节」重算，不经过 parse_frame 的实现。
    """
    frames = _real_frames()
    if not frames:
        pytest.skip("本机没有 datasets/pcap-samples 下的 DNP3 抓包")
    for frame in frames:
        assert int.from_bytes(frame[8:10], "little") == framing.crc16(frame[0:8])
        chunk = frame[10:-2]
        assert int.from_bytes(frame[-2:], "little") == framing.crc16(chunk)

def test_real_frames_count_transport_and_app_separately():
    """真帧里传输头与应用控制字节**多半不相等** —— 本仓取同值是约定，不是事实。

    统计口径：两者低 4 位序号不等的帧占绝对多数（实测 emrek+bro 里 10939/12050），
    常见形态是相差 1（``c3 c2``）。这条断言不锁死比例，只钉住"不等是真帧的
    常态"，防止有人把 `transport_ctrl` 参数当成冗余删掉。
    """
    frames = _real_frames()
    if not frames:
        pytest.skip("本机没有 datasets/pcap-samples 下的 DNP3 抓包")
    differ = sum(1 for frame in frames if frame[10] != frame[11])
    assert differ > len(frames) // 2, f"真帧只差 {differ}/{len(frames)} 组，与统计不符"


# ================= 源：tests/test_dnp3_catalog.py =================

KNOWN_VARIANTS = {"normal", "boundary", "exception", "illegal_fc", "malformed"}

@pytest.fixture(scope="module")
def catalog():
    return get_catalog("dnp3")

def _field_names(layout_name: str) -> tuple[set[str], set[str]]:
    """布局的请求侧与应答侧字段名。"""
    layout = get_layout(layout_name)
    return {f.name for f in layout.request}, {f.name for f in layout.response}

def test_catalog_header(catalog):
    assert catalog.protocol == "dnp3"
    assert catalog.transports == ("tcp",)  # DNP3 只有 TCP 20000 一种（本仓范围）

def test_every_operation_name_is_namespaced(catalog):
    for name, entry in catalog.operations.items():
        assert name.startswith("dnp3.")
        assert entry.name == name
        assert entry.summary, f"{name} 没有 summary（预览页与 Web 目录都要用它）"

def test_coverage_meets_the_registered_threshold(catalog):
    """16 个操作 × 各自变体 = 45 条覆盖条目，CI 门槛 40。"""
    info = get_protocol("dnp3")
    assert catalog.count() == 16
    assert catalog.coverage_count() == 45
    assert catalog.coverage_count() >= info.coverage_threshold

def test_variants_are_known_and_normal_is_always_available(catalog):
    for name, entry in catalog.operations.items():
        assert set(entry.variants) <= KNOWN_VARIANTS, name
        assert "normal" in entry.variants, name

def test_every_layout_name_resolves(catalog):
    for name, entry in catalog.operations.items():
        assert entry.layout in LAYOUTS, f"{name} 引用了不存在的布局 {entry.layout!r}"

def test_declared_params_are_real_fields(catalog):
    """目录里声明的每个参数都必须是布局的真实字段 —— 否则它就是死参数。

    场景校验按目录的 params 放行，适配器按**字段名**取值：两边名字对不上
    时不报错，只是这个参数永远不会进帧（预览里看不见、变异也改不到）。
    """
    for name, entry in catalog.operations.items():
        request, response = _field_names(entry.layout)
        for param in entry.params:
            assert param in request | response, f"{name} 的参数 {param!r} 不是布局字段"

def test_no_param_shadows_an_object_header(catalog):
    """⚠️ 任何参数都不许叫 group / variation / qfi。

    这三个是对象头字段，取值按**字段名**灌进布局；而请求侧与应答侧各有
    一个对象（同名不同物）。类轮询曾经把等级号叫 `variation`，于是应答侧
    g1v1 的对象头把请求侧的 g60 改写掉了 —— 四个等级的轮询请求编出同一
    个字节。等级号因此叫 `class_variation`。
    """
    for name, entry in catalog.operations.items():
        for param in entry.params:
            assert param not in {"group", "variation", "qfi"}, f"{name} 的参数 {param!r} 撞对象头"

def test_class_polling_declares_only_the_class_level(catalog):
    """类轮询的四个操作靠 `class_variation` 区分等级（变体号 = 等级号 + 1）。"""
    for level, default in ((0, 1), (1, 2), (2, 3), (3, 4)):
        entry = catalog.get(f"dnp3.read_class{level}")
        assert entry.layout == "read_class"
        assert entry.func_code == framing.FUNC_READ
        spec = entry.params["class_variation"]
        assert spec["default"] == default
        assert (spec["minimum"], spec["maximum"]) == (1, 4)
    request, _ = _field_names("read_class")
    assert {"class_group", "class_variation", "class_qfi"} <= request

def test_func_codes_are_known_application_functions(catalog):
    """目录里的功能码都得是 IEEE 1815 表 A.1 上本仓认识的哪几个。"""
    known = {
        framing.FUNC_CONFIRM,
        framing.FUNC_READ,
        framing.FUNC_WRITE,
        framing.FUNC_SELECT,
        framing.FUNC_OPERATE,
        framing.FUNC_DIRECT_OPERATE,
        framing.FUNC_DIRECT_OPERATE_NO_RESPONSE,
        framing.FUNC_COLD_RESTART,
        framing.FUNC_WARM_RESTART,
    }
    for name, entry in catalog.operations.items():
        assert entry.func_code is not None, name
        assert entry.func_code in known, f"{name} 的功能码 0x{entry.func_code:02X} 未知"
    # 目录里不能出现应答侧的功能码（0x81/0x82 是从站发的）
    assert framing.FUNC_RESPONSE not in {
        entry.func_code for entry in catalog.operations.values()
    }

def test_control_ops_use_the_matching_function_codes(catalog):
    """Select / Operate / DirectOperate 是三个不同功能码，别写串。"""
    assert catalog.get("dnp3.select_binary_output").func_code == framing.FUNC_SELECT
    assert catalog.get("dnp3.operate_binary_output").func_code == framing.FUNC_OPERATE
    assert (
        catalog.get("dnp3.direct_operate_binary_output").func_code
        == framing.FUNC_DIRECT_OPERATE
    )
    assert catalog.get("dnp3.cold_restart").func_code == framing.FUNC_COLD_RESTART
    assert catalog.get("dnp3.warm_restart").func_code == framing.FUNC_WARM_RESTART
    assert catalog.get("dnp3.unsolicited_confirm").func_code == framing.FUNC_CONFIRM

def _object_head(layout_name: str, direction: str) -> tuple[int, int]:
    """某侧布局的对象头（组号, 变体号）—— 取布局里第一对 group/variation。"""
    layout = get_layout(layout_name)
    fields = layout.request if direction == "request" else layout.response
    by_name = {f.name: f for f in fields}
    if "group" not in by_name:  # 类轮询那侧带 class_ 前缀
        return int(by_name["class_group"].default), int(by_name["class_variation"].default)
    return int(by_name["group"].default), int(by_name["variation"].default)

@pytest.mark.parametrize(
    ("layout_name", "direction", "expected"),
    [
        ("binary_input", "request", (1, 1)),
        ("binary_input", "response", (1, 1)),
        # 二进制输出**读**的是状态变体 g10v2：tshark 把 g10v1 叫
        # `Binary Output`、g10v2 叫 `Binary Output Status`
        ("binary_output", "request", (10, 2)),
        ("binary_output", "response", (10, 2)),
        # 模拟量输入用 g30v5（32 位浮点）—— g30v1 是 32 位**整数**，
        # 同一批 IEEE 754 字节会被 tshark 读成 1099431936 而不报告警
        ("analog_input", "request", (30, 5)),
        ("analog_input", "response", (30, 5)),
        ("counter", "response", (22, 1)),
        # 模拟量输出**状态**用 g40v1（整数）—— g28（Analog Output —
        # Measurement）语义更贴切，但 tshark 对它的任何变体都只给
        # 「Unknown Object\Variation」
        ("analog_output", "request", (40, 1)),
        ("analog_output", "response", (40, 1)),
        # 控制命令用 g11v1（单字节控制码）而不是 g12v1（CROB）：tshark 把
        # CROB 的 Count 读在 On Time 之前，与 IEEE 1815 的字段序相反
        ("control_relay", "request", (11, 1)),
        # 设定点写入用 g43v5：规范里的 float 设定点是 g45，但 tshark 对
        # g45 一个变体都不认（只给 Unknown Object\Variation）
        ("write_analog", "request", (43, 5)),
        ("write_analog", "response", (43, 5)),
    ],
)
def test_objects_are_the_ones_tshark_recognises(
    layout_name: str, direction: str, expected: tuple[int, int]
):
    assert _object_head(layout_name, direction) == expected, (
        f"{layout_name} 的{direction}对象头不再是 g{expected[0]}v{expected[1]}"
    )

def test_class_polling_targets_group_60():
    assert _object_head("read_class", "request") == (60, 1)

def test_read_requests_use_range_code_01_not_0c():
    """⚠️ 读取请求的限定符是 0x01（16 位起止指标），不是教科书的 0x0C。

    tshark 的范围码表把 0x0C 当**未知范围码**：它会把后面的字节当作第二个
    对象头的开始，报一条 Malformed。0x06 是「无范围字段」（类轮询用），
    0x18 = 前缀码 1 + 范围码 8（16 位单字段计数，带取值的对象用）。
    """
    for layout_name in (
        "binary_input",
        "binary_output",
        "analog_input",
        "analog_output",
        "counter",
    ):
        defaults = {f.name: f.default for f in get_layout(layout_name).request}
        assert defaults["qfi"] == 0x01, (
            f"{layout_name} 的请求限定符是 0x{int(defaults['qfi']):02X}，不是 0x01"
        )
    class_defaults = {f.name: f.default for f in get_layout("read_class").request}
    assert class_defaults["class_qfi"] == 0x06

def test_no_layout_uses_an_unknown_range_code():
    """全仓布局用到的限定符都必须在 tshark 认得的集合里。"""
    recognised = {0x00, 0x01, 0x04, 0x05, 0x06, 0x08, 0x11, 0x18}
    for layout_name, layout in LAYOUTS.items():
        for fields in (layout.request, layout.response):
            for field in fields:
                if field.name in {"qfi", "class_qfi"}:
                    assert int(field.default) in recognised, (
                        f"{layout_name} 的限定符 0x{int(field.default):02X} tshark 不认"
                    )

def test_quality_precedes_the_value():
    """⚠️ 带品质的对象是**品质字节在前、取值在后**（g22v1 / g30v5 / g40v1）。

    写反了 tshark 一声不响：它照样把 5 字节读成「4 字节浮点 + 1 字节尾巴」，
    于是 17.0 被解成 37849088 —— 一个数字对不上的静默错帧。这里按字段顺序
    断言，顺序错就是在制造假数据。

    写入设定点（g43v5）的那一个字节不是品质而是**控制码**（tshark 解成
    `Control Status`），但它同样排在取值之前。
    """
    for layout_name, head in (
        ("analog_input", "flags"),
        ("analog_output", "flags"),
        ("write_analog", "code"),
    ):
        order = [f.name for f in get_layout(layout_name).response]
        assert order.index(head) < order.index("value"), layout_name
    counter = [f.name for f in get_layout("counter").response]
    assert counter.index("flags") < counter.index("value")

#: tshark 的类型表：这 4 字节读成浮点的（组号, 变体号）与读成 32 位整数的
FLOAT_OBJECTS = frozenset({(30, 5), (43, 5)})

INT32_OBJECTS = frozenset({(22, 1), (40, 1)})

def test_the_variation_matches_the_value_type():
    """⚠️ 取值的**字段类型必须与变体号同调**：`bytes` ↔ v5，`uint32` ↔ v1。

    tshark 靠变体号决定这四个字节读成整数还是浮点，而且**读错不报任何
    告警**：g30v1 装浮点字节时它照样干净地给出 1099431936。布局里浮点写
    成 `bytes,count=4`（内核的宽度表没有 float32）、整数写成 `uint32`，
    两个通道走的是不同的换算（适配器只按 `type: number` 折浮点）——
    改了变体号而不改字段类型（或反之）就是在静默地制造假过程量。
    """
    checked = 0
    for layout_name, layout in LAYOUTS.items():
        for side, fields in (("request", layout.request), ("response", layout.response)):
            by_name = {f.name: f for f in fields}
            if "value" not in by_name or "group" not in by_name:
                continue
            object_id = (int(by_name["group"].default), int(by_name["variation"].default))
            value = by_name["value"]
            if value.type == "bytes":
                assert object_id in FLOAT_OBJECTS, f"{layout_name}/{side} 的浮点取值放在 g{object_id[0]}v{object_id[1]}（整数）上"
                assert value.count == 4, f"{layout_name}/{side} 的浮点取值不是 4 字节"
            else:
                assert object_id in INT32_OBJECTS, f"{layout_name}/{side} 的整数取值放在 g{object_id[0]}v{object_id[1]}（浮点）上"
                assert value.type == "uint32", f"{layout_name}/{side} 的取值类型是 {value.type}"
            checked += 1
    assert checked == 5, f"只校了 {checked} 侧带取值的对象，布局结构变了"

def test_restart_and_confirm_have_no_request_objects():
    """冷/热重启与 Confirm 的请求体只有功能码，没有对象。"""
    assert get_layout("restart").request == ()
    assert get_layout("confirm").request == ()
    # 重启的应答把 IIN1 的「设备需要重启」位置上
    assert [f.default for f in get_layout("restart").response] == [0x80, 0x00]


# ================= 源：tests/test_dnp3_adapter.py =================

#: `read_binary_input` 的正常请求：g1v1 + 限定符 0x01 + 起止指标 1..8
GOLDEN_READ_REQUEST = "05640fc4010064002aa7c0c001010101010008001188"

#: 同一操作的正常应答：IIN 0x0000 + g1v1 + 限定符 0x18 + 条目数 1 + 指标 1 + 品质 0
GOLDEN_READ_RESPONSE = "05641104640001003ca0c0c08100000101180100010034d6"

@pytest.fixture(scope="module")
def adapter() -> Dnp3Adapter:
    return load_dnp3_adapter()

@pytest.fixture(scope="module")
def ctx() -> BuildContext:
    return BuildContext()

def test_request_is_byte_for_byte_the_golden_frame(adapter, ctx):
    frame = adapter.build(Operation(op="dnp3.read_binary_input"), ctx)
    assert frame.payload.hex() == GOLDEN_READ_REQUEST

def test_response_is_byte_for_byte_the_golden_frame(adapter, ctx):
    frame = adapter.build_response(Operation(op="dnp3.read_binary_input"), ctx)
    assert frame is not None
    assert frame.payload.hex() == GOLDEN_READ_RESPONSE

def test_golden_frame_decodes_into_the_expected_fields(adapter, ctx):
    """黄金字节不是黑盒：拆开看每个字段都对得上。"""
    parsed = framing.parse_frame(bytes.fromhex(GOLDEN_READ_REQUEST))
    assert parsed["dst"] == OUTSTATION_ADDRESS
    assert parsed["src"] == MASTER_ADDRESS
    assert parsed["prm"] is True and parsed["dir"] is True
    assert parsed["function_code"] == framing.FUNC_READ
    # 对象头 g1v1 + 16 位起止指标
    objects = bytes(parsed["user_data"])
    assert objects[:3] == bytes([1, 1, 0x01])
    assert int.from_bytes(objects[3:5], "little") == 1  # start
    assert int.from_bytes(objects[5:7], "little") == 8  # stop

def test_seq_comes_from_the_transaction_id(adapter):
    """DNP3 靠传输序号配对请求与应答，序号取事务号低 4 位。"""
    ctx = BuildContext(transaction_id=0x1D)
    request = adapter.build(Operation(op="dnp3.read_binary_input"), ctx).payload
    response = adapter.build_response(Operation(op="dnp3.read_binary_input"), ctx).payload
    assert request is not None
    assert framing.parse_frame(request)["app_seq"] == 0x0D
    assert framing.parse_frame(response)["app_seq"] == 0x0D

def test_request_and_response_swap_the_link_addresses(adapter, ctx):
    """主站 100 → 从站 1，应答反过来：链路地址是 DNP3 的「谁在说话」。"""
    request = framing.parse_frame(adapter.build(Operation(op="dnp3.read_binary_input"), ctx).payload)
    response = framing.parse_frame(
        adapter.build_response(Operation(op="dnp3.read_binary_input"), ctx).payload
    )
    assert (request["dst"], request["src"]) == (OUTSTATION_ADDRESS, MASTER_ADDRESS)
    assert (response["dst"], response["src"]) == (MASTER_ADDRESS, OUTSTATION_ADDRESS)

@pytest.mark.parametrize("unit_id", [0xFF, 0x00, 0x07])
def test_unspecified_unit_id_falls_back_to_the_default_outstation(adapter, unit_id):
    """生成器一律传 Modbus 的「未指定」0xFF，那在 DNP3 里不是合法从站地址。

    真帧的从站地址在 1..1023，故 0 与 0xFF 都回落成 1；其余值原样用作
    目的地址（要轮询别的从站就显式传 unit_id）。
    """
    ctx = BuildContext(unit_id=unit_id)
    parsed = framing.parse_frame(adapter.build(Operation(op="dnp3.read_binary_input"), ctx).payload)
    expected = OUTSTATION_ADDRESS if unit_id in (0xFF, 0x00) else unit_id
    assert parsed["dst"] == expected

def test_metadata_carries_the_link_layer_facts(adapter, ctx):
    frame = adapter.build(Operation(op="dnp3.read_binary_input"), ctx)
    assert frame.metadata["func_code"] == framing.FUNC_READ
    assert frame.metadata["dst"] == OUTSTATION_ADDRESS
    assert frame.metadata["src"] == MASTER_ADDRESS
    assert frame.metadata["transport"] == "tcp"
    assert frame.metadata["is_exception"] is False

def test_every_operation_and_variant_builds(adapter, ctx):
    """catalog 的每条覆盖条目都要能编出请求与应答，且都是**单块帧**。

    单块是个硬约束：布局的总长一旦超过一个传输块（15 字节应用数据），
    帧就要分块，而 tshark 对分块帧的对象语义没有稳定口径（见 layouts）。
    """
    catalog = get_catalog("dnp3")
    for entry in catalog.operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            request = adapter.build(op, ctx)
            assert request.payload, entry.name
            parsed = framing.parse_frame(request.payload)
            assert parsed["chunks"] == 1, f"{entry.name}/{variant} 的请求溢出成了分块帧"
            response = adapter.build_response(op, ctx)
            assert response is not None, f"{entry.name}/{variant} 没有应答"
            parsed = framing.parse_frame(response.payload)
            assert parsed["chunks"] == 1, f"{entry.name}/{variant} 的应答溢出成了分块帧"

def test_malformed_request_still_builds_but_stops_being_parseable(adapter, ctx):
    """畸形请求仍能组帧（只有长度字段撒谎），应答则干脆没有。"""
    op = Operation(op="dnp3.read_binary_input", variant=Variant.MALFORMED)
    assert adapter.build_response(op, ctx) is None
    payload = adapter.build(op, ctx).payload
    assert payload[:2] == framing.START_BYTES
    # 帧不再自洽：解析器认得出它是 DNP3，但长度与内容对不上
    with pytest.raises(ValueError, match="长度字段与帧内容不符"):
        framing.parse_frame(payload)

def test_class_polling_requests_differ_per_class(adapter, ctx):
    """⚠️ 四个等级的轮询请求**必须彼此不同**。

    曾经它们完全相同：适配器把请求与应答的取值合并成一份字典，应答侧
    g1v1 的对象头把请求侧的 g60 改写了 —— 编出来的请求带 g1v1 的限定符
    0x18 却装着起止指标，tshark 只能解成一个长度对不上的对象。
    """
    seen = {}
    for level in range(4):
        payload = adapter.build(
            Operation(op=f"dnp3.read_class{level}"), ctx
        ).payload
        objects = bytes(framing.parse_frame(payload)["user_data"])
        seen[level] = objects
    assert len({bytes(v[:3]) for v in seen.values()}) == 4, "轮询请求的对象头撞在一起了"
    for level, objects in enumerate(seen.values()):
        assert objects[:3] == bytes([0x3C, level + 1, 0x06]), f"class {level}: {objects[:3].hex()}"

def test_a_read_request_never_carries_the_response_qualifier(adapter, ctx):
    """读取请求的限定符是 0x01（起止指标），不是应答侧的 0x18。"""
    for name in (
        "dnp3.read_binary_input",
        "dnp3.read_binary_output",
        "dnp3.read_analog_input",
        "dnp3.read_analog_output",
        "dnp3.read_counter",
    ):
        objects = bytes(framing.parse_frame(adapter.build(Operation(op=name), ctx).payload)["user_data"])
        assert objects[2] == 0x01, f"{name} 的请求带了应答侧的限定符 0x{objects[2]:02X}"

def test_response_objects_match_the_operation(adapter, ctx):
    """每条操作的应答对象头与目录声明的组号变体一致（不被请求侧的对象头带跑）。"""
    expected = {
        "dnp3.read_binary_input": (1, 1),
        "dnp3.read_binary_output": (10, 2),
        # 浮点走 v5、整数走 v1（见 `test_dnp3_catalog.test_the_variation_matches_the_value_type`）
        "dnp3.read_analog_input": (30, 5),
        "dnp3.read_analog_output": (40, 1),
        "dnp3.read_counter": (22, 1),
        "dnp3.select_binary_output": (10, 2),
        "dnp3.write_analog_output": (43, 5),
    }
    for name, (group, variation) in expected.items():
        response = adapter.build_response(Operation(op=name), ctx)
        objects = bytes(framing.parse_frame(response.payload)["user_data"])
        assert objects[2:4] == bytes([group, variation]), f"{name} 的应答对象头是 {objects[2:4].hex()}"

def test_explicit_params_reach_the_frame(adapter, ctx):
    """场景里点到的指标与起止值要按小端写进对象。"""
    payload = adapter.build(
        Operation(op="dnp3.read_binary_input", params={"start": 0x0102, "stop": 0x0304}), ctx
    ).payload
    objects = bytes(framing.parse_frame(payload)["user_data"])
    assert objects[3:7] == bytes([0x02, 0x01, 0x04, 0x03])

def test_float_setpoint_is_encoded_as_ieee754_little_endian(adapter, ctx):
    """内核的字段宽度表没有 float32 —— 浮点由适配器按 catalog 的 `type: number` 换算。

    对象是 g43v5（控制码 + 32 位浮点）：那一个字节 tshark 解成 `Control
    Status`，不是品质字节；规范里的 float 设定点 g45 它一个变体都不认。
    """
    payload = adapter.build(
        Operation(op="dnp3.write_analog_output", params={"value": -12.5, "index": 5, "code": 1}),
        ctx,
    ).payload
    objects = bytes(framing.parse_frame(payload)["user_data"])
    assert objects[:3] == bytes([43, 5, 0x18])
    assert objects[5] == 5  # 指标
    assert objects[6] == 1  # 控制码在前
    assert objects[7:11] == struct.pack("<f", -12.5)
    assert struct.unpack("<f", objects[7:11])[0] == -12.5

def test_analog_input_value_is_the_float_the_layout_promises(adapter, ctx):
    """g30v5 应答里的 4 字节就是 17.0 的小端 IEEE 754（不是某个整数）。"""
    objects = bytes(
        framing.parse_frame(
            adapter.build_response(Operation(op="dnp3.read_analog_input"), ctx).payload
        )["user_data"]
    )
    assert objects[2:4] == bytes([30, 5])
    assert struct.unpack("<f", objects[9:13])[0] == 17.0

def test_analog_output_status_value_is_a_plain_int32(adapter, ctx):
    """⚠️ g40v1 的取值是 32 位**整数**，不能拿浮点那一路的字节喂它。

    写成 IEEE 754 时 tshark 一声不响：它干净地给出 Output Value (32 bit)：
    1099431936。帧看起来全对，数字却完全不是那个意思 —— 这一条把
    「整数对象 ↔ uint32」钉在生成的字节上，与 catalog 测试的两条同类断言
    一起构成类型错帧的三重拦截。0x11 小端写在偏移 9-12 就是这个 17。
    """
    objects = bytes(
        framing.parse_frame(
            adapter.build_response(Operation(op="dnp3.read_analog_output"), ctx).payload
        )["user_data"]
    )
    assert objects[2:4] == bytes([40, 1])
    assert objects[8] == 0  # 品质在前
    assert int.from_bytes(objects[9:13], "little") == 17
    assert objects[9:13] != struct.pack("<f", 17.0)

def test_boundary_variant_pushes_the_float_to_the_range_top(adapter, ctx):
    """边界变体的浮点参数自己顶上界（内核只会按整数把字节顶满，不懂 IEEE 754）。

    曾经这一步失效过：boundary 把 value 编成 0xFFFFFFFF（NaN 的字节形），
    tshark 解出一个荒谬的数，而帧看起来仍然"合法"。
    """
    expected = int(get_catalog("dnp3").get("dnp3.write_analog_output").params["value"]["maximum"])
    for direction in ("request", "response"):
        op = Operation(op="dnp3.write_analog_output", variant=Variant.BOUNDARY)
        frame = (
            adapter.build(op, ctx) if direction == "request" else adapter.build_response(op, ctx)
        )
        objects = bytes(framing.parse_frame(frame.payload)["user_data"])
        offset = 5 if direction == "request" else 7  # 应答前面多两个 IIN 字节
        value = struct.unpack("<f", objects[offset + 2 : offset + 6])[0]
        assert value == float(expected), f"{direction} 侧的边界浮点是 {value}"

def test_boundary_variant_pushes_integer_params_to_their_maxima(adapter, ctx):
    payload = adapter.build(
        Operation(op="dnp3.read_binary_input", variant=Variant.BOUNDARY), ctx
    ).payload
    objects = bytes(framing.parse_frame(payload)["user_data"])
    assert objects[3:7] == bytes([0xFF, 0xFF, 0xFF, 0xFF])  # start 与 stop 都是 65535

def test_exception_response_is_bare_iin_with_the_error_bit(adapter, ctx):
    """异常应答只有 IIN，且置 tshark 认得的那一位。

    ⚠️ 位选择有讲究：IEEE 1815 的 DEVICE_ERROR 是 IIN2 bit6（0x40），但
    tshark **只解 bit0..bit5**，0x40 落在它的位表之外 —— 用它做异常位，
    异常帧在 tshark 里是一条全「Not set」的空指示，看不出任何异常。
    本仓取 bit1（0x02，请求对象未知），异常帧才真被认成异常。
    """
    op = Operation(op="dnp3.read_binary_input", variant=Variant.EXCEPTION)
    frame = adapter.build_response(op, ctx)
    assert frame.metadata["is_exception"] is True
    parsed = framing.parse_frame(frame.payload)
    objects = bytes(parsed["user_data"])
    assert objects == bytes([0x00, DNP3_EXCEPTION_CODE])
    assert parsed["function_code"] == framing.FUNC_RESPONSE
    # 17 字节 = 链路头 10 + 块头 1 + 应用控制 1 + 功能码 1 + IIN 2 + 块 CRC 2
    assert len(frame.payload) == 17

def test_exception_requests_look_exactly_like_normal_ones(adapter, ctx):
    """DNP3 的异常是**应答侧**的事：请求侧一个字节都不该变。"""
    normal = adapter.build(Operation(op="dnp3.read_binary_input"), ctx).payload
    exception = adapter.build(
        Operation(op="dnp3.read_binary_input", variant=Variant.EXCEPTION), ctx
    ).payload
    assert normal == exception

def test_restart_response_reports_the_restart_indication(adapter, ctx):
    """冷/热重启的正常应答把 IIN1 的「设备需要重启」位置 1（0x80）。"""
    for name in ("dnp3.cold_restart", "dnp3.warm_restart"):
        objects = bytes(
            framing.parse_frame(adapter.build_response(Operation(op=name), ctx).payload)[
                "user_data"
            ]
        )
        assert objects == bytes([0x80, 0x00]), name

def test_malformed_corrupts_only_the_length_field(adapter, ctx):
    """⚠️ 畸形变体坏长度，但必须**重算链路 CRC**。

    CRC 覆盖长度字段，不重算就成两处 fault（撒谎的长度 + 对不上的 CRC），
    畸形帧反而退化成 CRC 错帧；tshark 那边更是直接不上交 dissector，
    「长度与内容不符」这个形态就永远暴露不出来。
    """
    normal = adapter.build(Operation(op="dnp3.read_binary_input"), ctx).payload
    broken = adapter.build(
        Operation(op="dnp3.read_binary_input", variant=Variant.MALFORMED), ctx
    ).payload
    assert broken[2] != normal[2]
    # 长度字节与它盖住的链路 CRC 之外，一个字节都没动
    assert broken[:2] == normal[:2]
    assert broken[3:8] == normal[3:8]
    assert broken[10:] == normal[10:]
    # 撒谎的长度之外都还自洽（含重算过的链路 CRC）
    assert int.from_bytes(broken[8:10], "little") == framing.crc16(broken[0:8])
    assert int.from_bytes(broken[8:10], "little") != int.from_bytes(normal[8:10], "little")
    with pytest.raises(ValueError, match="长度字段与帧内容不符"):
        framing.parse_frame(broken)

def test_malformed_declares_more_than_the_frame_holds(adapter, ctx):
    """长度改大到超过 TCP 载荷 —— tshark 的分帧直接放弃这帧（协议列只剩 TCP）。"""
    broken = adapter.build(
        Operation(op="dnp3.read_binary_input", variant=Variant.MALFORMED), ctx
    ).payload
    assert broken[2] + 7 > len(broken)

def test_unsolicited_response_sets_the_uns_bit(adapter, ctx):
    """`dnp3.unsolicited_confirm` 的应答侧是从站的主动上报（UNS + 功能码 0x82）。"""
    frame = adapter.build_response(Operation(op="dnp3.unsolicited_confirm"), ctx)
    parsed = framing.parse_frame(frame.payload)
    assert parsed["unsolicited"] is True
    assert parsed["function_code"] == framing.FUNC_UNSOLICITED_RESPONSE
    assert frame.metadata["unsolicited"] is True
    # 正常上报带着 g1v1 的数据对象
    objects = bytes(parsed["user_data"])
    assert objects[2:4] == bytes([1, 1])

def test_unsolicited_exception_also_reports_the_iin_error(adapter, ctx):
    """主动上报的异常变体与其他操作同口径 —— 否则这个操作的异常与正常没区别。"""
    normal = adapter.build_response(Operation(op="dnp3.unsolicited_confirm"), ctx).payload
    exception = adapter.build_response(
        Operation(op="dnp3.unsolicited_confirm", variant=Variant.EXCEPTION), ctx
    ).payload
    assert normal != exception
    parsed = framing.parse_frame(exception)
    assert parsed["unsolicited"] is True
    assert bytes(parsed["user_data"]) == bytes([0x00, DNP3_EXCEPTION_CODE])

def test_the_adapter_is_registered(adapter):
    """注册表能取到本适配器，且它满足 `ProtocolAdapter` 的契约。

    `ProtocolAdapter` 是非 runtime_checkable 的 Protocol（只在静态检查里
    约束），故这里按它声明的三个方法名做等价断言 —— 少一个就是契约破了。
    """
    assert isinstance(get_adapter("dnp3"), Dnp3Adapter)
    assert adapter.name == "dnp3"
    for method in ("build", "build_response", "inspect"):
        assert callable(getattr(adapter, method)), method
    assert set(adapter.operations) == set(get_catalog("dnp3").operations)

def test_operation_specs_expose_layout_and_variants(adapter):
    """`OperationSpec` 是 Web 目录页与预览的数据源：布局名要能解析回布局。"""
    from icsgen.protocols.dnp3.layouts import get_layout

    spec = adapter.operations["dnp3.read_binary_input"]
    assert spec.name == "dnp3.read_binary_input"
    assert spec.summary
    layout = get_layout(spec.layout)
    assert layout.request and layout.response
    assert spec.variants == ("normal", "boundary", "exception")
    assert "start" in spec.params_schema


# ================= 源：tests/test_dnp3_inspect.py =================

@pytest.fixture(scope='module')
def adapter_dnp3_inspect():
    return load_dnp3_adapter()

def _fields(view) -> dict[str, str]:
    return {field.name: field.value for field in view.fields}

def _preview(adapter_dnp3_inspect, ctx, op: str, direction: str, variant: str | None=None):
    """按「生成 → 解析」的原路走一遍，返回 FrameView。"""
    operation = Operation(op=op, variant=Variant(variant)) if variant else Operation(op=op)
    frame = adapter_dnp3_inspect.build(operation, ctx) if direction == 'request' else adapter_dnp3_inspect.build_response(operation, ctx)
    assert frame is not None
    return adapter_dnp3_inspect.inspect(op, frame.payload, ctx, direction)

def test_request_preview_reports_all_three_layers(adapter_dnp3_inspect, ctx):
    view = _preview(adapter_dnp3_inspect, ctx, 'dnp3.read_binary_input', 'request')
    assert view.summary == 'DNP3 Read'
    fields = _fields(view)
    assert fields['链路控制'] == '0xC4'
    assert (fields['目的地址'], fields['源地址']) == ('1', '100')
    assert fields['长度字段'] == '15'
    assert fields['传输块数'] == '1'
    assert fields['传输控制'] == '0xC0（FIR FIN 序号 0）'
    assert fields['应用控制'] == '0xC0（FIR FIN 序号 0）'
    assert fields['功能码'] == '0x01'
    assert (fields['group'], fields['variation']) == ('1', '1')
    assert fields['qfi'] == '1'
    assert (fields['start'], fields['stop']) == ('1', '8')
    assert view.is_exception is False

def test_response_preview_adds_the_iin_and_object_value(adapter_dnp3_inspect, ctx):
    view = _preview(adapter_dnp3_inspect, ctx, 'dnp3.read_binary_input', 'response')
    fields = _fields(view)
    assert view.summary == 'DNP3 Response'
    assert fields['功能码'] == '0x81'
    assert fields['链路控制'] == '0x04'
    assert (fields['目的地址'], fields['源地址']) == ('100', '1')
    assert fields['IIN'] == '0x00 0x00'
    assert 'IIN 指示' not in fields
    assert (fields['group'], fields['variation'], fields['qfi']) == ('1', '1', '24')
    assert fields['flags'] == '0'

def test_float_value_is_shown_as_raw_little_endian_bytes(adapter_dnp3_inspect, ctx):
    """预览不解浮点：字节按 4 字节整段给出，与布局的 `bytes,count=4` 一致。"""
    fields = _fields(_preview(adapter_dnp3_inspect, ctx, 'dnp3.read_analog_input', 'response'))
    assert fields['value'] == '00 00 88 41'
    assert struct.unpack('<f', bytes.fromhex(fields['value'].replace(' ', '')))[0] == 17.0

def test_unsolicited_marks_uns_on_the_app_control_only(adapter_dnp3_inspect, ctx):
    view = _preview(adapter_dnp3_inspect, ctx, 'dnp3.unsolicited_confirm', 'response')
    fields = _fields(view)
    assert view.summary == 'DNP3 UnsolicitedResponse'
    assert fields['应用控制'] == '0xD0（FIR FIN UNS 序号 0）'
    assert fields['传输控制'] == '0xD0（FIR FIN 序号 0）'
    assert fields['功能码'] == '0x82'

def test_transport_and_app_controls_can_be_shown_apart(adapter_dnp3_inspect, ctx):
    """真帧形态 ``c3 c2``：传输头与应用控制序号不同，预览必须分开报。"""
    payload = framing.build_frame(bytes([framing.FUNC_READ, 1, 1, 1, 1, 0, 8, 0]), seq=2, transport_ctrl=framing.FIR | framing.FIN | framing.CON | 3)
    fields = _fields(adapter_dnp3_inspect.inspect('dnp3.read_binary_input', payload, ctx, 'request'))
    assert fields['传输控制'] == '0xE3（FIR FIN CON 序号 3）'
    assert fields['应用控制'] == '0xC2（FIR FIN 序号 2）'

def test_chunked_frame_reports_the_chunk_count(adapter_dnp3_inspect, ctx):
    """分块帧仍能预览：块数取实际块数，应用段跨块重拼。"""
    payload = framing.build_frame(bytes([framing.FUNC_READ]) + bytes(20), seq=0)
    fields = _fields(adapter_dnp3_inspect.inspect('dnp3.read_binary_input', payload, ctx, 'request'))
    assert fields['传输块数'] == '2'

def test_exception_response_is_flagged_with_the_error_bit(adapter_dnp3_inspect, ctx):
    view = _preview(adapter_dnp3_inspect, ctx, 'dnp3.read_binary_input', 'response', Variant.EXCEPTION)
    fields = _fields(view)
    assert view.is_exception is True
    assert view.exception_code == DNP3_EXCEPTION_CODE
    assert fields['IIN'] == '0x00 0x02'
    assert fields['IIN 指示'] == '无；请求对象未知'
    assert '字段解析失败' not in view.summary

def test_restart_response_explains_its_empty_object_area(adapter_dnp3_inspect, ctx):
    """重启应答只有 IIN：置位要念出来，空对象区不算解析失败。"""
    view = _preview(adapter_dnp3_inspect, ctx, 'dnp3.cold_restart', 'response')
    fields = _fields(view)
    assert fields['IIN'] == '0x80 0x00'
    assert fields['IIN 指示'] == '设备需要重启；无'
    assert '字段解析失败' not in view.summary
    assert view.is_exception is False

@pytest.mark.parametrize(('iin2', 'sets'), [(1, '功能码未实现'), (2, '请求对象未知'), (4, '参数非法或越界'), (8, '事件缓冲溢出'), (16, '操作已在执行'), (32, '配置损坏')])
def test_each_iin2_bit_the_tool_flags_is_recognised(adapter_dnp3_inspect, ctx, iin2: int, sets: str):
    """⚠️ tshark 归入「IIN Abnormality」的 bit0..bit5 逐个都要认出来。

    位名照 tshark 的 `dnp3.al.iin.*` 写；漏一位或写错位，预览就会对着一
    条工具报警的帧说「无异常」。
    """
    payload = framing.build_response_frame(bytes([framing.FUNC_RESPONSE, 0, iin2]), seq=0)
    view = inspect_frame(get_layout('binary_input'), payload, ctx, 'response')
    fields = _fields(view)
    assert fields['IIN 指示'] == f'无；{sets}'
    assert view.is_exception is True
    assert view.exception_code == iin2

def test_bits_the_tool_does_not_decode_are_not_treated_as_exceptions(adapter_dnp3_inspect, ctx):
    """⚠️ IIN2 的 bit6/bit7 在 tshark 的位表之外：置了也不判异常。

    IEEE 1815 的 DEVICE_ERROR 正是 bit6（0x40），语义上是错的，但工具解不
    出来 —— 若按它判异常，预览与 tshark 的结论就会互相矛盾；本仓因此把
    异常位选在 bit1。掩码本身也钉一下，免得有人「照规范」扩到 0xFF。
    """
    assert IIN_ERROR_BITS == 63
    assert 64 & IIN_ERROR_BITS == 0
    payload = framing.build_response_frame(bytes([framing.FUNC_RESPONSE, 0, 64]), seq=0)
    view = inspect_frame(get_layout('binary_input'), payload, ctx, 'response')
    assert _fields(view)['IIN 指示'].startswith('无；设备错误')
    assert view.is_exception is False
    assert view.exception_code is None

def test_iin1_bits_are_named_independently_of_the_error_mask(adapter_dnp3_inspect, ctx):
    """IIN1 的 class 数据位与接管位不是错误，但要念得出名字。"""
    payload = framing.build_response_frame(bytes([framing.FUNC_RESPONSE, 32 | 4, 0, 1, 1, 24, 1, 0, 1, 0]), seq=0)
    view = inspect_frame(get_layout('binary_input'), payload, ctx, 'response')
    fields = _fields(view)
    assert fields['IIN 指示'] == '数字输出被就地接管、有 class 2 数据；无'
    assert view.is_exception is False

def test_unknown_function_code_is_named_as_unknown(adapter_dnp3_inspect, ctx):
    """目录外的功能码：摘要不编名字，但对象照样解。"""
    payload = framing.build_frame(bytes([99, 1, 1, 1, 1, 0, 8, 0]), seq=0)
    view = adapter_dnp3_inspect.inspect('dnp3.read_binary_input', payload, ctx, 'request')
    assert view.summary == 'DNP3 未知功能码'
    assert _fields(view)['功能码'] == '0x63'

@pytest.mark.parametrize(('payload', 'reason'), [(b'', '不是 DNP3 帧'), (b'\x05d\x0b\xc4', '不是 DNP3 帧'), (b'MZ' * 8, '起始字节')])
def test_garbage_degrades_to_a_failure_summary(adapter_dnp3_inspect, ctx, payload: bytes, reason: str):
    view = adapter_dnp3_inspect.inspect('dnp3.read_binary_input', payload, ctx, 'request')
    assert view.summary.startswith('解析失败')
    assert reason in view.summary
    assert view.fields == ()
    assert view.is_exception is False

def test_bad_link_crc_is_reported(adapter_dnp3_inspect, ctx):
    frame = bytearray(adapter_dnp3_inspect.build(Operation(op='dnp3.read_binary_input'), ctx).payload)
    frame[9] ^= 255
    view = adapter_dnp3_inspect.inspect('dnp3.read_binary_input', bytes(frame), ctx, 'request')
    assert '链路层 CRC' in view.summary
    assert view.fields == ()

def test_malformed_variant_previews_as_a_lying_length(adapter_dnp3_inspect, ctx):
    """畸形变体：magic 与 CRC 都对，只有长度字段撒谎 —— 摘要必须点出这一处。"""
    payload = adapter_dnp3_inspect.build(Operation(op='dnp3.read_binary_input', variant=Variant.MALFORMED), ctx).payload
    view = adapter_dnp3_inspect.inspect('dnp3.read_binary_input', payload, ctx, 'request')
    assert '长度字段与帧内容不符' in view.summary
    assert view.fields == ()

def test_every_operation_and_variant_previews_cleanly(adapter_dnp3_inspect, ctx):
    """目录里每条覆盖条目的请求与应答都能预览出字段，且不带失败提示。

    预览是数据集的出口：任何一条红了，Web 上那一行就只剩一句错误。
    """
    catalog = get_catalog('dnp3')
    for entry in catalog.operations.values():
        for variant in entry.variants:
            for direction in ('request', 'response'):
                view = _preview(adapter_dnp3_inspect, ctx, entry.name, direction, variant)
                assert not view.summary.startswith('解析失败'), (entry.name, variant, direction)
                assert '字段解析失败' not in view.summary, (entry.name, variant, direction)
                assert view.fields, (entry.name, variant, direction)
                assert '功能码' in _fields(view)
        exc = _preview(adapter_dnp3_inspect, ctx, entry.name, 'response', Variant.EXCEPTION)
        assert exc.is_exception is True, entry.name


# ================= 源：自研 DNP3 从站（live 服务端） =================

#: 一次正常交互里真从站的应答与 ``adapter.build_response`` **逐字节相同**的操作。
#: 挑这几条不是因为它们简单，而是因为偏差恰好为零：读取区间只覆盖一个点、
#: 命令状态与布局缺省重合、重启只带 IIN1 的复位位。
BYTE_IDENTICAL_CASES = (
    ("dnp3.read_analog_input", {"start": 1, "stop": 1}),
    ("dnp3.read_analog_output", {"start": 1, "stop": 1}),
    ("dnp3.read_counter", {"start": 1, "stop": 1}),
    ("dnp3.direct_operate_binary_output", {"index": 2, "op_type": 1}),
    ("dnp3.write_analog_output", {"index": 1, "value": 42.5}),
    ("dnp3.cold_restart", {}),
    ("dnp3.warm_restart", {}),
)


def _ctx(tx: int = 1) -> BuildContext:
    return BuildContext(transaction_id=tx, unit_id=1, transport="tcp", seed=tx)


def _app(frame: bytes) -> bytes:
    """一帧的应用段（功能码 + IIN + 对象），逐字节比对时看的就是这一段。"""
    parsed = framing.parse_frame(frame)
    return bytes([parsed["function_code"]]) + bytes(parsed["user_data"])


def _ask(name: str, tx: int = 1, **params) -> bytes:
    """让一台出厂字典的从站处理本仓 codec 造的这一帧请求。"""
    frame = get_adapter("dnp3").build(Operation(op=name, params=params), _ctx(tx)).payload
    reply = server.Dnp3OutstationServer().handle_frame(frame)
    assert reply is not None, name
    return reply


def _points(frame: bytes) -> list:
    """应答里那一个对象的 ``(组, 变体, 点数, 逐点取值)``。

    取值那一栏转成列表，形状与进了 ``manifest.json`` 的那一份对齐 ——
    :func:`server.dump_objects` 给的是元组，直接比会让每条断言多写一遍括号。
    """
    body = bytes(framing.parse_frame(frame)["user_data"])
    objects = server.dump_objects(body[2:])
    assert len(objects) == 1, objects
    entry = objects[0]
    return [entry["group"], entry["variation"], entry["count"],
            [list(point) for point in entry.get("points") or []]]


def test_slice_frames_keeps_a_single_chunk_frame_whole():
    frame = framing.build_response_frame(bytes([framing.FUNC_RESPONSE, 0x00, 0x02]))
    frames, rest = framing.slice_frames(frame)
    assert frames == [frame]
    assert bytes(rest) == b""


def test_slice_frames_keeps_the_chunks_of_a_long_frame_together():
    """多块报文的块边界不入帧：切在半块上就等于把一帧拆成两问。"""
    many = server.object_bytes(1, 1, [(index, b"\x00") for index in range(1, 9)])
    frame = framing.build_response_frame(bytes([framing.FUNC_RESPONSE, 0, 0]) + many)
    assert framing.parse_frame(frame)["chunks"] > 1
    frames, rest = framing.slice_frames(frame)
    assert frames == [frame]
    assert bytes(rest) == b""


def test_slice_frames_splits_two_frames_glued_into_one_segment():
    """Nagle 关掉也挡不住对端把两帧并进一个段里。"""
    first = server.build_read_request(server.GROUP_ANALOG_INPUT, 5, 1, 1)
    second = server.build_read_request(server.GROUP_COUNTER, 1, 1, 1)
    frames, rest = framing.slice_frames(first + second)
    assert frames == [first, second]
    assert bytes(rest) == b""


def test_slice_frames_holds_a_frame_that_has_not_fully_arrived():
    frame = server.build_read_request(server.GROUP_BINARY_INPUT, 1, 1, 3)
    frames, rest = framing.slice_frames(frame[: len(frame) - 3])
    assert frames == []
    assert bytes(rest) == frame[: len(frame) - 3]


def test_slice_frames_reports_bytes_that_match_no_chunk_count():
    """宁可抛错也不能静默吞字节：吞掉就查不出「从站收了但没答」。"""
    frame = bytearray(server.build_read_request(server.GROUP_BINARY_INPUT, 1, 1, 3))
    frame[9] ^= 0xFF  # 坏掉链路 CRC：16 个块数候选全对不上
    with pytest.raises(ValueError, match="不是 DNP3 帧"):
        framing.slice_frames(bytes(frame) + b"\x00" * 64)


def test_the_point_capacity_is_set_by_the_single_chunk_budget():
    """一组装得下几个点是算出来的，不是拍的：单块只剩 6 字节给对象。"""
    assert server._POINT_BUDGET == 6
    assert server.OBJECT_FORMS[server.GROUP_BINARY_INPUT].max_points == 3
    assert server.OBJECT_FORMS[server.GROUP_BINARY_OUTPUT].max_points == 3
    for group in (server.GROUP_COUNTER, server.GROUP_ANALOG_INPUT, server.GROUP_ANALOG_OUTPUT):
        assert server.OBJECT_FORMS[group].max_points == 1, group


def test_the_default_dictionary_matches_the_layout_defaults():
    """出厂值与本仓布局的缺省值对齐，正常读下来的偏差才只剩「点数」。"""
    data = server.OutstationData.with_defaults()
    assert data.binary_input == {1: 0x00, 2: 0x00, 3: 0x00}
    assert data.binary_output == {1: 0x01, 2: 0x01, 3: 0x01}
    assert data.analog_input == {1: 17.0}
    assert data.analog_output == {1: 17}
    assert data.counter == {1: 1000}
    described = server.describe_dictionary(data)
    assert described["capacity"] == {1: 3, 10: 3, 22: 1, 30: 1, 40: 1}


@pytest.mark.parametrize(("name", "params"), BYTE_IDENTICAL_CASES)
def test_the_outstation_answers_these_exactly_as_the_synthetic_path(name, params):
    """live 与合成的第一档：同一问，答出来的字节一模一样。"""
    adapter = get_adapter("dnp3")
    expected = adapter.build_response(Operation(op=name, params=params), _ctx())
    assert expected is not None
    assert _ask(name, **params) == expected.payload


def test_a_refusal_from_the_device_is_byte_identical_to_the_synthetic_exception():
    """异常应答由设备产生，但形态与本仓合成侧的异常分支同字：``81 00 02``。"""
    adapter = get_adapter("dnp3")
    for name, params in (
        ("dnp3.read_binary_input", {"start": 200, "stop": 201}),
        ("dnp3.read_binary_output", {"start": 200, "stop": 201}),
        ("dnp3.read_analog_input", {"start": 200, "stop": 201}),
        ("dnp3.read_analog_output", {"start": 200, "stop": 201}),
        ("dnp3.read_counter", {"start": 200, "stop": 201}),
        ("dnp3.read_class0", {"class_variation": 5}),
        ("dnp3.select_binary_output", {"index": 200, "op_type": 3}),
        ("dnp3.write_analog_output", {"index": 200, "value": 3.0}),
    ):
        expected = adapter.build_response(
            Operation(op=name, params=params, variant=Variant.EXCEPTION), _ctx()
        )
        assert _app(_ask(name, **params)) == _app(expected.payload), name


def test_an_unknown_function_code_refuses_on_iin2_bit0():
    """没实现的功能码 → 「功能码未实现」，与「对象未知」不是同一位。"""
    frame = framing.build_frame(bytes([0x40, 1, 1, 0x01, 1, 0, 3, 0]), dst=1, src=100, seq=2)
    reply = server.Dnp3OutstationServer().handle_frame(frame)
    assert _app(reply) == bytes([framing.FUNC_RESPONSE, 0x00, server.IIN2_NO_FUNCTION])


def test_an_unparsable_qualifier_is_refused_as_invalid_parameters():
    """本从站只认得 catalog 会用的那几个限定符；教科书式写法一律按参数非法拒。"""
    frame = framing.build_frame(bytes([framing.FUNC_READ, 1, 1, 0x0C]), dst=1, src=100, seq=2)
    reply = server.Dnp3OutstationServer().handle_frame(frame)
    assert _app(reply) == bytes([framing.FUNC_RESPONSE, 0x00, server.IIN2_PARAM_INVALID])


def test_two_object_groups_in_one_read_are_refused_not_half_answered():
    """单块预算装不下两组：与其悄悄丢后一组，不如整次拒掉。"""
    body = bytes([1, 1, 0x01, 1, 0, 3, 0]) + bytes([30, 5, 0x01, 1, 0, 1, 0])
    frame = framing.build_frame(bytes([framing.FUNC_READ]) + body, dst=1, src=100, seq=2)
    reply = server.Dnp3OutstationServer().handle_frame(frame)
    assert _app(reply) == bytes([framing.FUNC_RESPONSE, 0x00, server.IIN2_PARAM_INVALID])


def test_a_read_outside_the_dictionary_is_refused():
    """字典里只有 1..3：顶到 200/201 一个点都不命中，只剩一句拒绝。"""
    assert _app(_ask("dnp3.read_binary_input", start=1, stop=3)) != bytes(
        [framing.FUNC_RESPONSE, 0x00, server.IIN2_OBJECT_UNKNOWN]
    )
    assert _app(_ask("dnp3.read_binary_input", start=200, stop=201)) == bytes(
        [framing.FUNC_RESPONSE, 0x00, server.IIN2_OBJECT_UNKNOWN]
    )


def test_a_class_poll_reports_the_polled_class_in_iin1():
    """等级指示位写在 IIN1 上，tshark 逐位解且不带告警 —— 这不是拒绝。"""
    for class_no, bit in ((1, 0x00), (2, 0x02), (3, 0x04), (4, 0x08)):
        body = bytes(_app(_ask("dnp3.read_class0", class_variation=class_no)))
        assert body[1] == bit, class_no
        assert body[2] == 0x00, class_no


def test_a_class_variation_beyond_four_is_not_in_the_dictionary():
    """g60 只有 v1..v4：顶到 5 就是本从站没这个变体（boundary 顶到 4 仍正常）。"""
    assert _app(_ask("dnp3.read_class0", class_variation=4)) != bytes(
        [framing.FUNC_RESPONSE, 0x00, server.IIN2_OBJECT_UNKNOWN]
    )
    assert _app(_ask("dnp3.read_class3", class_variation=5)) == bytes(
        [framing.FUNC_RESPONSE, 0x00, server.IIN2_OBJECT_UNKNOWN]
    )


def test_the_outstation_reports_every_point_inside_the_requested_range():
    """这是与合成布局的主要偏差：布局写死一点，真从站把 1..3 全报出来。"""
    assert _points(_ask("dnp3.read_binary_input", start=1, stop=3)) == [
        1, 1, 3, [[1, "00"], [2, "00"], [3, "00"]]
    ]
    assert _points(_ask("dnp3.read_binary_output", start=1, stop=3)) == [
        10, 2, 3, [[1, "01"], [2, "01"], [3, "01"]]
    ]


def test_a_partly_out_of_range_read_answers_the_points_it_has():
    """区间一半在字典里：命中的点照报，越界由 IIN2 bit1 记一笔。"""
    frame = _ask("dnp3.read_binary_input", start=2, stop=8)
    assert framing.parse_frame(frame)["user_data"][1] == server.IIN2_OBJECT_UNKNOWN
    assert _points(frame)[3] == [[2, "00"], [3, "00"]]


def test_a_written_setpoint_survives_until_a_cold_restart():
    """设定点真的落进点表：读回的是写进去的值，冷重启后又回到出厂值。"""
    outstation = server.Dnp3OutstationServer()
    adapter = get_adapter("dnp3")

    def ask(step, name, **params):
        payload = adapter.build(
            Operation(op=name, params=params), _ctx(step)
        ).payload
        reply = outstation.handle_frame(payload)
        assert reply is not None, name
        return reply

    assert _points(ask(1, "dnp3.read_analog_output", start=1, stop=1))[3] == [[1, "0011000000"]]
    ask(2, "dnp3.write_analog_output", index=1, value=42.5, code=0)
    assert outstation.data.analog_output[1] == 42
    assert _points(ask(3, "dnp3.read_analog_output", start=1, stop=1))[3] == [[1, "002a000000"]]
    ask(4, "dnp3.cold_restart")
    assert _points(ask(5, "dnp3.read_analog_output", start=1, stop=1))[3] == [[1, "0011000000"]]


def test_select_then_operate_leaves_the_output_in_the_dictionary():
    """选中态与执行结果都是从站自己记的，不是从请求里回显的。"""
    outstation = server.Dnp3OutstationServer()
    adapter = get_adapter("dnp3")

    def ask(step, name, **params):
        payload = adapter.build(Operation(op=name, params=params), _ctx(step)).payload
        reply = outstation.handle_frame(payload)
        assert reply is not None, name
        return reply

    selected = _points(ask(1, "dnp3.select_binary_output", index=1, op_type=server.CODE_TRIP))
    assert selected[:3] == [10, 2, 1]
    assert selected[3] == [[1, "06"]], "已选中 = 0x04 | 动作码（断开 → 0x06）"
    assert outstation.selections == {1: server.CODE_TRIP}
    operated = _points(ask(2, "dnp3.operate_binary_output", index=1, op_type=server.CODE_STOP))
    assert operated[3] == [[1, "03"]], "执行取的是 select 时记下的码（已执行 0x01 | 断开 0x02）"
    assert outstation.selections == {}
    assert outstation.data.binary_output[1] == server.OUTPUT_OPEN


def test_an_unselected_operate_still_executes_the_code_it_carries():
    """没选中过就按这一次给的码直接执行 —— 与本仓 catalog 的 direct 语义一致。"""
    outstation = server.Dnp3OutstationServer()
    outstation.data.binary_output[2] = server.OUTPUT_CLOSED
    adapter = get_adapter("dnp3")
    payload = adapter.build(
        Operation(op="dnp3.operate_binary_output",
                  params={"index": 2, "op_type": server.CODE_TRIP}),
        _ctx(3),
    ).payload
    assert _points(outstation.handle_frame(payload))[3] == [[2, "03"]]
    assert outstation.data.binary_output[2] == server.OUTPUT_OPEN


def test_a_stop_code_leaves_the_output_where_it_was():
    outstation = server.Dnp3OutstationServer()
    outstation.data.binary_output[1] = server.OUTPUT_CLOSED
    outstation._apply(1, server.CODE_STOP)
    assert outstation.data.binary_output[1] == server.OUTPUT_CLOSED


def test_a_frame_addressed_to_another_outstation_is_not_answered():
    """听见发给别人的帧就闭嘴 —— 这才有「从站不回话」这一档可记。"""
    frame = server.build_read_request(server.GROUP_BINARY_INPUT, 1, 1, 3)
    assert server.Dnp3OutstationServer(address=7).handle_frame(frame) is None


def test_direct_operate_no_response_applies_without_answering():
    """点名不要回话的功能码：命令落下，但一个字节都不回。"""
    outstation = server.Dnp3OutstationServer()
    body = server.object_bytes(11, 1, [(1, bytes([server.CODE_TRIP]))])
    frame = framing.build_frame(bytes([framing.FUNC_DIRECT_OPERATE_NO_RESPONSE]) + body,
                                dst=1, src=100, seq=4)
    assert outstation.handle_frame(frame) is None
    assert outstation.data.binary_output[1] == server.OUTPUT_OPEN


def test_a_confirm_is_answered_by_an_unsolicited_response():
    """Confirm 的回话是 0x82 + UNS 位，不是普通应答。"""
    frame = _ask("dnp3.unsolicited_confirm")
    parsed = framing.parse_frame(frame)
    assert parsed["function_code"] == framing.FUNC_UNSOLICITED_RESPONSE
    assert parsed["unsolicited"] is True
    assert _points(frame)[:3] == [1, 1, 3]


def test_restarts_only_report_the_restart_bit():
    for name in ("dnp3.cold_restart", "dnp3.warm_restart"):
        assert _app(_ask(name)) == bytes(
            [framing.FUNC_RESPONSE, server.IIN1_DEVICE_RESTART, 0x00]
        ), name


def test_dump_objects_reads_back_both_directions_of_shapes():
    one = server.object_bytes(30, 5, [(1, bytes([0x00]) + b"\x00\x00\x88\x41")])
    assert server.dump_objects(one) == [
        {"group": 30, "variation": 5, "qfi": 0x18, "count": 1, "points": [(1, "0000008841")]}
    ]


def test_dump_objects_keeps_the_raw_bytes_for_shapes_it_does_not_know():
    """字典外的组/变体：说清「线上有这一段」比编一个取值有用。"""
    unknown = server.dump_objects(bytes([99, 9, 0x18, 1, 0, 1, 0x00]))
    assert unknown[0]["group"] == 99 and "points" not in unknown[0]
    assert unknown[0]["raw"] == "01000100"
    truncated = server.dump_objects(bytes([1, 1, 0x18, 3, 0, 1, 0x00]))
    assert truncated[0]["count"] == 3 and "raw" in truncated[0]


def test_dump_objects_tolerates_an_empty_object_section():
    assert server.dump_objects(b"") == []


def test_parse_objects_reads_commands_and_setpoints():
    commands = server.parse_objects(bytes([11, 1, 0x18, 2, 0, 1, 0x02, 2, 0x01]))
    assert [(item.group, item.variation, item.qfi) for item in commands] == [(11, 1, 0x18)]
    assert commands[0].indices == (1, 2)
    assert [(c.index, c.code) for c in commands[0].commands] == [(1, 0x02), (2, 0x01)]
    sets = server.parse_objects(bytes([43, 5, 0x17, 1, 1, 0x00, 0x00, 0x00, 0x20, 0x41]))
    assert [(s.index, s.code, s.value) for s in sets[0].setpoints] == [(1, 0x00, 10.0)]


def test_parse_objects_refuses_a_qualifier_range_code_it_does_not_know():
    with pytest.raises(ValueError, match="不支持的限定符"):
        server.parse_objects(bytes([1, 1, 0x0C]))


def test_build_read_request_matches_the_adapter_frame():
    """给非本仓 codec 调用方的构造函数，必须与 adapter 造出来的同一帧。"""
    built = get_adapter("dnp3").build(
        Operation(op="dnp3.read_binary_input", params={"start": 1, "stop": 3}), _ctx(1)
    ).payload
    assert built == framing.build_frame(
        bytes([framing.FUNC_READ, 1, 1, 0x01, 1, 0, 3, 0]), dst=1, src=100, seq=1
    )


def test_the_outstation_answers_on_a_real_socket():
    """真监听、真三次握手、真按长度字段切帧 —— 纯函数那套判定得能架上去。"""
    outstation = server.Dnp3OutstationServer(host="127.0.0.1", port=0)
    outstation.start()
    try:
        assert outstation.port > 0, "port=0 时得把内核真分的号报回去"
        assert outstation.address_pair == (OUTSTATION_ADDRESS, MASTER_ADDRESS)
        with socket.create_connection(("127.0.0.1", outstation.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(server.build_read_request(server.GROUP_ANALOG_INPUT, 5, 1, 1))
            reply = _read_one_frame(sock)
        assert framing.parse_frame(reply)["dst"] == MASTER_ADDRESS
        assert _points(reply) == [30, 5, 1, [[1, "0000008841"]]]
    finally:
        outstation.stop()


def test_the_listener_splits_a_segment_that_carries_two_requests():
    outstation = server.Dnp3OutstationServer(host="127.0.0.1", port=0)
    outstation.start()
    try:
        with socket.create_connection(("127.0.0.1", outstation.port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(
                server.build_read_request(server.GROUP_ANALOG_INPUT, 5, 1, 1)
                + server.build_read_request(server.GROUP_COUNTER, 1, 1, 1)
            )
            buffer = b""
            frames: list[bytes] = []
            while len(frames) < 2:
                chunk = sock.recv(65535)
                assert chunk, "从站只回了一帧就闭嘴了"
                frames, _rest = framing.slice_frames(buffer + chunk)
                buffer += chunk
        assert [_points(frame)[0] for frame in frames] == [30, 22]
    finally:
        outstation.stop()


def test_stopping_an_unstarted_outstation_is_harmless():
    server.Dnp3OutstationServer(host="127.0.0.1", port=0).stop()


def _read_one_frame(sock: socket.socket) -> bytes:
    """从套接字收满一整帧（与 live 端点里那份同样的切帧口径）。"""
    buffer = b""
    while True:
        chunk = sock.recv(65535)
        assert chunk, "连接被从站关掉了"
        buffer += chunk
        frames, _rest = framing.slice_frames(buffer)
        if frames:
            return frames[0]


# ================= 源：DNP3 live 端点 =================


def _op(name: str, variant: Variant = Variant.NORMAL, **params) -> Operation:
    return Operation(op=name, variant=variant, params=params)


def _live_context(slot: str = "", dport: int = server.DEFAULT_PORT) -> live_endpoint.LiveContext:
    """一个指向环回的真拓扑形状：端点单测不建命名空间，只校选路与记账。"""
    topo = Topology(
        netns="icsgen-test",
        host_iface="idnp3test",
        device_iface="ddnp3test",
        src_ip="127.0.0.1",
        dst_ip="127.0.0.1",
        mac_src="02:00:00:00:00:01",
        mac_dst="02:00:00:00:00:02",
    )
    spec = TransportSpec(kind="tcp", dport=dport, src_ip="127.0.0.1", dst_ip="127.0.0.1")
    return live_endpoint.LiveContext(
        topology=topo,
        spec=spec,
        build=BuildContext(transaction_id=1, unit_id=1, transport="tcp", seed=1),
        adapter=get_adapter("dnp3"),
        slot=slot,
    )


def _answer(objects: bytes = b"", iin1: int = 0x00, iin2: int = 0x00,
            func: int = framing.FUNC_RESPONSE, seq: int = 1, dst: int = MASTER_ADDRESS,
            src: int = OUTSTATION_ADDRESS, unsolicited: bool = False) -> bytes:
    """一帧从站应答（应用段自己拼，偏差用例要的是可控的差异项）。"""
    app_ctrl = framing.FIR | framing.FIN | (seq & framing.SEQ_MASK)
    if unsolicited:
        app_ctrl |= framing.UNS
    return framing.build_raw_frame(
        bytes([app_ctrl, func, iin1, iin2]) + objects,
        link_ctrl=framing.LINK_FUNC_USER_DATA, dst=dst, src=src, seq=seq,
    )


def _request(objects: bytes, func: int = framing.FUNC_READ, seq: int = 1) -> bytes:
    return framing.build_frame(bytes([func]) + objects, dst=OUTSTATION_ADDRESS,
                              src=MASTER_ADDRESS, seq=seq)


def test_the_endpoint_only_claims_tcp():
    endpoint = dnp3_endpoint.Dnp3Endpoint()
    assert (endpoint.protocol, tuple(endpoint.transports)) == ("dnp3", ("tcp",))
    assert endpoint.supports("tcp") is True
    assert endpoint.supports("udp") is False


def test_the_endpoint_is_registered_under_its_protocol_name():
    assert isinstance(live_endpoint.get_endpoint("dnp3"), dnp3_endpoint.Dnp3Endpoint)
    assert live_endpoint.require_endpoint("dnp3", "tcp").protocol == "dnp3"


def test_the_capture_filter_narrows_by_address_and_port_only():
    """按协议内容筛会把真从站自己的 ACK / 握手 / 拆连挡在窗口外。"""
    ctx = _live_context()
    expr = dnp3_endpoint.Dnp3Endpoint().bpf(None, ctx.topology, ctx.spec)
    assert f"tcp and port {server.DEFAULT_PORT}" in expr
    assert "host 127.0.0.1" in expr
    assert "dnp3" not in expr


def test_one_client_mechanism_needs_no_session_slot():
    """只有一套客户端机制：给不出槽位就是不给，而不是默默编一个。"""
    endpoint = dnp3_endpoint.Dnp3Endpoint()
    spec = TransportSpec(kind="tcp", dport=server.DEFAULT_PORT)
    assert live_endpoint.endpoint_slot(endpoint, _op("dnp3.read_class0"), spec) == ""


def test_no_operation_in_the_catalog_claims_an_illegal_function_code():
    """catalog 只有 normal / boundary / exception：illegal_fc 在 DNP3 上没活干。"""
    catalog = get_catalog("dnp3")
    assert all("illegal_fc" not in entry.variants for entry in catalog.operations.values())


# ---- 异常触发表 ----


def test_a_normal_variant_is_not_touched_at_all():
    ctx = _live_context()
    op = _op("dnp3.read_binary_input", start=1, stop=3)
    assert dnp3_endpoint._exception_trigger(op, ctx) == (op, None)


@pytest.mark.parametrize("name", sorted(dnp3_endpoint._TRIGGERS))
def test_every_trigger_buys_a_refusal_that_matches_the_synthetic_exception(name):
    """触发表不能只停在 params 上：顶完得真让从站拒绝，且拒绝的字节同形。"""
    ctx = _live_context()
    moved, trigger = dnp3_endpoint._exception_trigger(_op(name, Variant.EXCEPTION), ctx)
    frame = ctx.adapter.build(moved, ctx.build).payload
    reply = server.Dnp3OutstationServer().handle_frame(frame)
    body = bytes(framing.parse_frame(reply)["user_data"])
    assert body[:2] == bytes([0x00, server.IIN2_OBJECT_UNKNOWN]), name
    assert reply == ctx.adapter.build_response(_op(name, Variant.EXCEPTION), ctx.build).payload
    assert "IIN2 bit1" in trigger["reason"] and "设备产生" in trigger["reason"]


@pytest.mark.parametrize(
    ("name", "pushed"),
    [
        ("dnp3.read_binary_input", ("start", "stop")),
        ("dnp3.read_analog_output", ("start", "stop")),
        ("dnp3.read_class1", ("class_variation",)),
        ("dnp3.select_binary_output", ("index",)),
        ("dnp3.write_analog_output", ("index",)),
    ],
)
def test_the_trigger_moves_the_parameter_named_for_this_shape_of_request(name, pushed):
    """读取顶起止、轮询顶等级、命令顶指标 —— 按请求侧布局来，不是按名字猜。"""
    ctx = _live_context()
    moved, trigger = dnp3_endpoint._exception_trigger(_op(name, Variant.EXCEPTION), ctx)
    assert set(pushed) <= set(moved.params)
    for key in pushed:
        assert trigger["params"][key]["to"] == moved.params[key]


def test_the_trigger_reports_the_value_the_frame_was_actually_built_with():
    """``from`` 取 catalog 缺省与场景参数合并后的那份，不是场景没写时的一片空白。"""
    ctx = _live_context()
    _moved, trigger = dnp3_endpoint._exception_trigger(
        _op("dnp3.read_binary_input", Variant.EXCEPTION, start=1, stop=8), ctx
    )
    assert trigger["params"]["start"]["from"] == 1
    assert trigger["params"]["stop"]["from"] == 8
    assert trigger["params"]["stop"]["to"] == dnp3_endpoint.OUT_OF_RANGE_STOP


@pytest.mark.parametrize(
    "name", ["dnp3.cold_restart", "dnp3.warm_restart", "dnp3.unsolicited_confirm"]
)
def test_an_operation_with_nothing_to_push_is_recorded_instead_of_invented(name):
    ctx = _live_context()
    op = _op(name, Variant.EXCEPTION)
    moved, trigger = dnp3_endpoint._exception_trigger(op, ctx)
    assert moved is op
    assert trigger["params"] == {}
    assert "没有可顶的参数" in trigger["reason"]


def test_a_pushed_range_actually_changes_the_request_bytes():
    ctx = _live_context()
    plain = ctx.adapter.build(_op("dnp3.read_binary_input", start=1, stop=3), ctx.build).payload
    moved, _trigger = dnp3_endpoint._exception_trigger(
        _op("dnp3.read_binary_input", Variant.EXCEPTION), ctx
    )
    pushed = ctx.adapter.build(moved, ctx.build).payload
    assert plain != pushed
    top = dnp3_endpoint._frame_facts(pushed)["request_objects"][0]
    assert top["stop"] == dnp3_endpoint.OUT_OF_RANGE_STOP


# ---- 帧事实 ----


def test_the_frame_facts_keep_the_request_side_objects_apart_from_the_answer_side():
    """请求侧没有 IIN：把对象段前两字节当 IIN 读会凭空多出一处偏差。"""
    facts = dnp3_endpoint._frame_facts(
        _request(bytes([1, 1, 0x01, 1, 0, 3, 0]))
    )
    assert facts["function_code"] == framing.FUNC_READ
    assert facts["function_name"] == "Read"
    assert "iin1" not in facts and "objects" not in facts
    assert facts["request_objects"][0]["group"] == 1
    assert facts["request_objects"][0]["start"] == 1


def test_the_frame_facts_read_the_points_out_of_an_answer():
    facts = dnp3_endpoint._frame_facts(
        _answer(server.object_bytes(10, 2, [(1, b"\x01"), (2, b"\x00")]), iin2=0x02)
    )
    assert facts["iin1"] == 0 and facts["iin2"] == 2
    assert facts["function_name"] == "Response"
    assert facts["objects"][0]["count"] == 2


def test_the_frame_facts_name_an_unsolicited_answer():
    facts = dnp3_endpoint._frame_facts(
        _answer(server.object_bytes(1, 1, [(1, b"\x00")]),
                func=framing.FUNC_UNSOLICITED_RESPONSE, unsolicited=True)
    )
    assert facts["function_name"] == "UnsolicitedResponse"
    assert facts["unsolicited"] is True


def test_the_frame_facts_survive_bytes_they_cannot_parse():
    """畸形式样本本就是数据集的一部分：读到一帧怪东西不能抹掉整次生成。"""
    assert dnp3_endpoint._frame_facts(b"\x05d\x99") == {"unparsed": "056499"}


def test_the_frame_facts_are_json_serialisable():
    """这些事实要进 ``manifest.json``：dataclass 没转字典就写不出去。

    一趟 json 往返后元组会变成列表，所以断言落在「过完 json 还剩什么」上，
    而不是拿它跟原始 facts 比相等 —— 后者永远不成立。
    """
    commands = bytes([11, 1, 0x17, 1, 2, 0x01])
    setpoints = bytes([43, 5, 0x17, 1, 1, 0x00, 0x00, 0x00, 0x20, 0x41])
    facts = dnp3_endpoint._frame_facts(_request(commands + setpoints))
    dumped = json.loads(json.dumps(facts))
    assert dumped["function_name"] == "Read"
    first, second = dumped["request_objects"]
    assert first["indices"] == [2]
    assert first["commands"] == [{"index": 2, "code": 1}]
    assert second["setpoints"] == [{"index": 1, "code": 0, "value": 10.0}]


# ---- 偏差说明 ----


def test_identical_answer_bytes_get_one_sentence():
    frame = _answer(server.object_bytes(1, 1, [(1, b"\x00")]))
    explained = dnp3_endpoint.Dnp3Endpoint().explain("response", frame, frame)
    assert explained["response_deviation"] == "应答一字不差"
    assert explained["response_link_matches"] is True
    assert explained["response_app_matches"] is True


def test_identical_request_bytes_say_so_too():
    frame = _request(bytes([1, 1, 0x01, 1, 0, 3, 0]))
    explained = dnp3_endpoint.Dnp3Endpoint().explain("request", frame, frame)
    assert explained["request_deviation"] == "请求帧一字不差"


def test_explain_without_an_expected_frame_leaves_a_note():
    """畸形帧没有预期应答：留一句话，而不是造一个假预期。"""
    observed = _answer(server.object_bytes(1, 1, [(1, b"\x00")]))
    explained = dnp3_endpoint.Dnp3Endpoint().explain("response", None, observed)
    assert explained == {"response_deviation": "本仓没有这一侧的预期字节，只记录链路上实际抓到的"}


def test_explain_says_nothing_when_nothing_was_observed():
    assert dnp3_endpoint.Dnp3Endpoint().explain("response", b"\x05d", None) == {}


def test_a_point_count_difference_is_blamed_on_the_synthetic_layout():
    want = _answer(server.object_bytes(1, 1, [(1, b"\x00")]))
    got = _answer(server.object_bytes(1, 1, [(1, b"\x00"), (2, b"\x00"), (3, b"\x00")]))
    deviation = dnp3_endpoint.Dnp3Endpoint().explain("response", want, got)["response_deviation"]
    assert "点数不同" in deviation and "quantity=1" in deviation


def test_a_refusal_names_the_iin_bit_with_the_preview_table_name():
    want = _answer(server.object_bytes(1, 1, [(1, b"\x00")]))
    got = _answer(iin2=server.IIN2_OBJECT_UNKNOWN)
    deviation = dnp3_endpoint.Dnp3Endpoint().explain("response", want, got)["response_deviation"]
    assert deviation.startswith("IIN 不同：预期 0x00 0x00，线上 0x00 0x02")
    assert "请求对象未知" in deviation


def test_a_class_indication_is_reported_without_being_called_a_refusal():
    """IIN1 的等级位不是拒绝：那句话里不能出现「从站拒绝」。"""
    deviation = dnp3_endpoint.Dnp3Endpoint().explain(
        "response", _answer(server.object_bytes(1, 1, [(1, b"\x00")])),
        _answer(server.object_bytes(1, 1, [(1, b"\x00")]), iin1=0x08),
    )["response_deviation"]
    assert "IIN 不同" in deviation and "拒绝" not in deviation


def test_a_command_status_difference_is_left_to_the_device():
    want = _answer(server.object_bytes(10, 2, [(1, b"\x01")]))
    got = _answer(server.object_bytes(10, 2, [(1, b"\x06")]))
    deviation = dnp3_endpoint.Dnp3Endpoint().explain("response", want, got)["response_deviation"]
    assert "点数一致而取值不同" in deviation and "实际执行结果" in deviation


def test_an_answer_that_will_not_split_into_points_keeps_its_raw_bytes():
    """点数对得上但后面不够长：只能报「解不出完整点表」，不能编取值。"""
    want = _answer(server.object_bytes(1, 1, [(1, b"\x00"), (2, b"\x00"), (3, b"\x00")]))
    got = _answer(bytes([1, 1, 0x18, 3, 0, 1, 0x00, 2, 0x00]))
    deviation = dnp3_endpoint.Dnp3Endpoint().explain("response", want, got)["response_deviation"]
    assert "解不出一份完整的点表" in deviation


def test_a_different_object_group_is_named_before_anything_else():
    want = _answer(server.object_bytes(1, 1, [(1, b"\x00")]))
    got = _answer(server.object_bytes(10, 2, [(1, b"\x01")]))
    deviation = dnp3_endpoint.Dnp3Endpoint().explain("response", want, got)["response_deviation"]
    assert deviation.startswith("对象组不同")


def test_a_wrong_link_address_wins_over_the_object_detail():
    """地址都不对就谈不上「同一问一答」，后面的细节不用再列。"""
    want = _answer(server.object_bytes(1, 1, [(1, b"\x00")]))
    got = _answer(server.object_bytes(1, 1, [(1, b"\x99")]), dst=7)
    explained = dnp3_endpoint.Dnp3Endpoint().explain("response", want, got)
    assert explained["response_link_matches"] is False
    assert explained["response_deviation"].startswith("链路地址不同")


def test_a_chunk_count_difference_explains_why_it_matters():
    """分块不是风格问题：同一 TCP 段里的多块报文 tshark 不做应用层续接。"""
    many = server.object_bytes(1, 1, [(index, b"\x00") for index in range(1, 9)])
    want = _answer(server.object_bytes(1, 1, [(1, b"\x00")]))
    got = _answer(many)
    assert framing.parse_frame(got)["chunks"] > 1
    deviation = dnp3_endpoint.Dnp3Endpoint().explain("response", want, got)["response_deviation"]
    assert "传输块数不同" in deviation and "续接" in deviation


def test_a_different_function_code_is_named_not_dumped():
    want = _answer(func=framing.FUNC_RESPONSE)
    got = _answer(func=framing.FUNC_UNSOLICITED_RESPONSE)
    deviation = dnp3_endpoint.Dnp3Endpoint().explain("response", want, got)["response_deviation"]
    assert deviation == "功能码不同：预期 Response，线上 UnsolicitedResponse"


def test_an_application_sequence_difference_points_at_the_counter():
    want = _answer(server.object_bytes(1, 1, [(1, b"\x00")]), seq=1)
    got = _answer(server.object_bytes(1, 1, [(1, b"\x00")]), seq=2)
    deviation = dnp3_endpoint.Dnp3Endpoint().explain("response", want, got)["response_deviation"]
    assert deviation.startswith("应用序号不同") and "低 4 位" in deviation


def test_a_request_difference_is_named_on_the_objects():
    want = _request(bytes([1, 1, 0x01, 1, 0, 3, 0]))
    got = _request(bytes([30, 5, 0x01, 1, 0, 1, 0]))
    deviation = dnp3_endpoint.Dnp3Endpoint().explain("request", want, got)["request_deviation"]
    assert deviation.startswith("请求对象不同")


def test_bytes_the_parser_does_not_know_are_compared_whole():
    deviation = dnp3_endpoint.Dnp3Endpoint().explain(
        "response", _answer(), b"not a dnp3 frame at all"
    )["response_deviation"]
    assert deviation == "有一侧不是本仓认得的 DNP3 帧，只能整帧比"


def test_the_iin_words_come_from_the_same_table_the_preview_uses():
    """同一位，预览与偏差说明不能给出两个名字。"""
    for mask, label in IIN2_BITS:
        if mask > 0x20:  # 「设备错误」那一位本从站不置，也不归入异常
            continue
        assert label in dnp3_endpoint._iin_reason(mask), hex(mask)
    assert dnp3_endpoint._iin_reason(0x00) == ""
    assert dnp3_endpoint._iin_reason(0x80) == ""  # tshark 不解的高位不翻名


# ---- 主站客户端 ----


class _FakeSock:
    """只记写了什么：这一侧要校的是端点怎么走这一问一答。"""

    def __init__(self):
        self.written: list[bytes] = []

    def sendall(self, data):
        self.written.append(data)

    def recv(self, size):
        raise AssertionError("本例不该等到应答")

    def setsockopt(self, *args):
        pass

    def shutdown(self, how):
        pass

    def close(self):
        pass


def _master_client() -> tuple:
    """一个已经「连上」的主站客户端：不真开套接字，只看它怎么走这一问一答。"""
    ctx = _live_context()
    client = dnp3_endpoint._MasterClient(ctx)
    client._sock = _FakeSock()
    return client, client._sock


def test_driving_before_open_says_the_session_is_not_up_yet():
    endpoint = dnp3_endpoint.Dnp3Endpoint()
    with pytest.raises(live_endpoint.LiveUnavailableError, match="还没建立"):
        endpoint.drive(_op("dnp3.read_class0"), _live_context())


def test_exchanging_before_connecting_says_the_same():
    client = dnp3_endpoint._MasterClient(_live_context())
    with pytest.raises(live_endpoint.LiveUnavailableError, match="还没建立"):
        client.exchange(_op("dnp3.read_class0"), client.ctx)


def test_the_client_puts_our_own_bytes_on_the_wire(monkeypatch):
    """live 会话里的请求就是本仓 codec 那一份字节 —— 抓包窗口看到的必须同字。"""
    client, sock = _master_client()
    frame = client.ctx.adapter.build(_op("dnp3.read_class0"), client.ctx.build).payload
    monkeypatch.setattr(dnp3_endpoint, "_recv_frame", lambda _sock: _answer())
    result = client.exchange(_op("dnp3.read_class0"), client.ctx)
    assert sock.written == [frame]
    assert result.request == frame
    assert result.metadata["live_level"] == "codec"
    assert result.metadata["response_function_name"] == "Response"


def test_a_silent_outstation_is_recorded_without_losing_the_request(monkeypatch):
    """等满上限就是从站对这一帧不回话，而不是链路慢。"""

    def silence(sock):
        raise TimeoutError("timed out")

    client, sock = _master_client()
    monkeypatch.setattr(dnp3_endpoint, "_recv_frame", silence)
    result = client.exchange(_op("dnp3.read_class0"), client.ctx)
    assert result.request == sock.written[0]
    assert result.metadata["server_silent"] is True
    assert "没给出可解析的应答" in result.note


def test_a_peer_that_hangs_up_is_recorded_the_same_way(monkeypatch):
    def hang_up(sock):
        raise ValueError("连接被对端关闭，没有等到应答")

    client, _sock = _master_client()
    monkeypatch.setattr(dnp3_endpoint, "_recv_frame", hang_up)
    result = client.exchange(_op("dnp3.read_class0"), client.ctx)
    assert result.metadata["server_silent"] is True


def test_an_operation_that_should_not_be_answered_is_not_waited_for(monkeypatch):
    """``expect_response: false`` 的操作不能拿 RESPONSE_TIMEOUT 去堵会话。"""
    client, _sock = _master_client()
    monkeypatch.setattr(dnp3_endpoint, "_recv_frame", lambda _s: AssertionError("不该等应答"))
    op = Operation(op="dnp3.read_class0", variant=Variant.NORMAL, params={}, expect_response=False)
    result = client.exchange(op, client.ctx)
    assert result.metadata.get("server_silent") is None
    assert "response_function_code" not in result.metadata


def test_the_exception_trigger_is_recorded_on_the_metadata(monkeypatch):
    client, _sock = _master_client()
    monkeypatch.setattr(dnp3_endpoint, "_recv_frame", lambda _sock: _answer(iin2=0x02))
    result = client.exchange(_op("dnp3.read_binary_input", Variant.EXCEPTION), client.ctx)
    assert result.metadata["exception_trigger"]["params"]["stop"]["to"] == 201
    assert result.metadata["response_iin2"] == 2


def test_the_client_close_is_idempotent():
    client, _sock = _master_client()
    client.close()
    client.close()


def test_endpoint_close_without_open_is_harmless():
    dnp3_endpoint.Dnp3Endpoint().close()


def test_a_dead_port_names_the_address_that_was_tried():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    dead = probe.getsockname()[1]
    probe.close()
    client = dnp3_endpoint._MasterClient(_live_context(dport=dead))
    with pytest.raises(live_endpoint.LiveUnavailableError, match=f"连不上 127.0.0.1:{dead}"):
        client.connect()


def test_recv_frame_stops_at_the_link_layer_boundary():
    class _Pump:
        def __init__(self, chunks):
            self._chunks = list(chunks)

        def recv(self, size):
            assert self._chunks, "不该再收了"
            return self._chunks.pop(0)

    first = _request(bytes([1, 1, 0x01, 1, 0, 3, 0]))
    second = _request(bytes([30, 5, 0x01, 1, 0, 1, 0]))
    pump = _Pump([first + second[:4], second[4:]])
    assert dnp3_endpoint._recv_frame(pump) == first


def test_recv_frame_does_not_invent_a_frame_from_a_closed_connection():
    class _Closed:
        def recv(self, size):
            return b""

    with pytest.raises(ValueError, match="连接被对端关闭"):
        dnp3_endpoint._recv_frame(_Closed())


# ---- 设备侧 ----


def test_the_device_server_is_the_builtin_one_and_really_listens():
    """``describe`` 得说清后端是谁；起了监听就得真能连上并拿到应答。"""
    config = live_endpoint.DeviceConfig(
        protocol="dnp3", transport="tcp", listen_ip="127.0.0.1", peer_ip="127.0.0.1", port=0
    )
    device = dnp3_endpoint.Dnp3Endpoint().make_server(config)
    device.start()
    try:
        described = device.describe()
        assert described["backend"] == "icsgen 自研"
        assert described["link_addresses"] == [OUTSTATION_ADDRESS, MASTER_ADDRESS]
        assert described["port"] > 0, "port=0 时得把内核真分的号报回去"
        assert described["dictionary"]["capacity"] == {1: 3, 10: 3, 22: 1, 30: 1, 40: 1}
        with socket.create_connection(("127.0.0.1", described["port"]), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(_request(bytes([30, 5, 0x01, 1, 0, 1, 0])))
            facts = dnp3_endpoint._frame_facts(_read_one_frame(sock))
        assert facts["iin1"] == 0 and facts["iin2"] == 0
        assert facts["objects"][0]["group"] == 30
    finally:
        device.stop()


def test_the_scene_unit_id_becomes_the_link_address():
    """适配器把请求目的地址算成同一个值，从站的链路地址就得跟着它。"""
    for unit_id, wanted in ((1, 1), (7, 7), (0xFF, OUTSTATION_ADDRESS), (0, OUTSTATION_ADDRESS)):
        config = live_endpoint.DeviceConfig(
            protocol="dnp3", transport="tcp", listen_ip="127.0.0.1", peer_ip="127.0.0.1",
            port=0, unit_id=unit_id,
        )
        assert dnp3_endpoint.Dnp3LiveServer(config).describe()["link_addresses"][0] == wanted


def test_a_whole_live_session_round_trips_over_loopback():
    """open → drive → close 走一遍真 TCP：不建命名空间也要能跑完整条客户端路。"""
    outstation = server.Dnp3OutstationServer(host="127.0.0.1", port=0)
    outstation.start()
    ctx = _live_context(dport=outstation.port)
    endpoint = dnp3_endpoint.Dnp3Endpoint()
    try:
        endpoint.open(ctx)
        result = endpoint.drive(_op("dnp3.read_binary_input", start=1, stop=3), ctx)
        assert result.request == ctx.adapter.build(
            _op("dnp3.read_binary_input", start=1, stop=3), ctx.build
        ).payload
        meta = result.metadata
        assert meta["response_iin1"] == 0 and meta["response_iin2"] == 0
        assert meta["response_chunks"] == 1, "legit 层的应答必须落在单块里"
        assert meta["response_objects"][0]["count"] == 3
        moved = endpoint.drive(_op("dnp3.read_class0", Variant.EXCEPTION), ctx)
        assert moved.metadata["response_iin2"] == server.IIN2_OBJECT_UNKNOWN
    finally:
        endpoint.close()
        outstation.stop()

