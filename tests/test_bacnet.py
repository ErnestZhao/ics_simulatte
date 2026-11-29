"""BACnet 单元测试合集：framing / catalog / adapter / inspect。"""

from __future__ import annotations

from __future__ import annotations
import glob
import pytest
import struct
from pathlib import Path
from scapy.all import UDP, rdpcap
from icsgen.codec.decoder import DecodeError, decode
from icsgen.codec.encoder import encode
from icsgen.protocols.bacnet import framing, inspect as bacnet_inspect, layouts
from icsgen.protocols.bacnet.layouts import APDU_CONFIRMED_REQUEST, APDU_NONE, SHAPES, get_layout, APDU_UNCONFIRMED_REQUEST, LAYOUTS, RESPONSE_BVLC, RESPONSE_NONE, RESPONSE_UNCONFIRMED, TAG_OBJECT_ID, PROPERTY_COV_INCREMENT, PROPERTY_OBJECT_IDENTIFIER, PROPERTY_PRESENT_VALUE, get_shape
from icsgen.protocols.registry import get_catalog, get_protocol, get_adapter
from icsgen.protocols.bacnet.adapter import BacnetAdapter, _corrupt_bvlc_length, load_bacnet_adapter
from icsgen.protocols.base import BuildContext
from icsgen.spec.model import Operation, Variant
from icsgen.protocols.bacnet.inspect import APDU_TYPE_NAMES, CONFIRMED_SERVICE_NAMES, ERROR_CLASS_NAMES, ERROR_CODE_NAMES, UNCONFIRMED_SERVICE_NAMES


# ================= 源：tests/test_bacnet_framing.py =================

ROOT = Path(__file__).resolve().parents[1]

DATASETS = ROOT / "datasets" / "pcap-samples"

#: 参与真帧对拍的目录（MS/TP 的抓包没有 UDP，天然被端口过滤掉）
CAPTURE_GLOBS = (
    "emrek/BacNET/*.pcap",
    "BACnet/*.pcap",
    "automayt/BACNET/**/*.pcap",
)

#: 真帧条数下限 —— 少于此说明样本没找到或过滤口径变了
MIN_REAL_FRAMES = 7000

#: 真帧里出现的「(BVLC 功能码, APDU 类型, 服务码)」组合数下限（实测 32 种）
MIN_REAL_FORMS = 25

def _with_length(function: int, body: bytes) -> bytes:
    """手搓一帧管理/外壳字节，并把 BVLC 长度写对。

    ⚠️ 边界形态的用例必须先算对长度再喂解析器：长度不符会被**更早**的
    检查拦下，报错文本就成了「长度字段与内容不符」，测不到真正想测的那条边界。
    """
    length = framing.BVLC_HEADER + len(body)
    return bytes([framing.BVLC_VERSION, function]) + length.to_bytes(2, "big") + body

def _capture_files() -> list[Path]:
    paths = {
        Path(match)
        for pattern in CAPTURE_GLOBS
        for match in glob.glob(str(DATASETS / pattern), recursive=True)
    }
    return sorted(paths)

def _real_payloads() -> list[bytes]:
    """真帧的 UDP 载荷，**按 UDP 长度字段裁剪过**。

    ⚠️ 裁剪这一步不能省：这些抓包按以太帧存盘，不足 60 字节的帧尾部是
    **链路层填充**（`810a000d … 0f0f0f0f0f0f` 末尾那 6 个 0x0f 就是填充）。
    不裁剪时 110 条帧会伪装成「BVLC 长度与内容不符」，看着像解析器漏了
    一种形态，实则是把以太填充当成了 BACnet 字节。BVLC 长度的口径是
    UDP 数据报，tshark 也这么切。
    """
    payloads: list[bytes] = []
    for path in _capture_files():
        for pkt in rdpcap(str(path)):
            if UDP not in pkt:
                continue
            udp = pkt[UDP]
            if 47808 not in (udp.sport, udp.dport):
                continue
            body = bytes(udp.payload)[: max(int(udp.len) - 8, 0)]
            if body:
                payloads.append(body)
    return payloads

def test_bvlc_header_counts_itself_in_length():
    """长度字段含 4 字节 BVLC 头 —— 这是 BVLC 与 Modbus MBAP 最大的口径差。"""
    frame = framing.build_bvlc(framing.BVLC_RESULT, b"\x00\x00")
    assert frame == bytes([0x81, 0x00, 0x00, 0x06, 0x00, 0x00])
    parsed = framing.parse_frame(frame)
    assert parsed["bvlc_length"] == len(frame) == 6
    assert parsed["management_data"] == b"\x00\x00"

def test_bvlc_without_body_is_four_bytes():
    assert framing.build_bvlc(framing.BVLC_READ_BDT) == bytes([0x81, 0x02, 0x00, 0x04])

def test_bvlc_rejects_out_of_range_function():
    with pytest.raises(ValueError, match="功能码"):
        framing.build_bvlc(0x100)

def test_parse_rejects_foreign_magic_and_short_frames():
    for payload in (b"", b"\x81\x0a\x00", b"\x82\x0a\x00\x06\x00\x00"):
        with pytest.raises(ValueError, match="不是 BACnet 帧"):
            framing.parse_frame(payload)

def test_parse_rejects_unknown_function():
    """值表外的功能码要报错，不能默默当成链路管理报文交出一个空解析结果。"""
    with pytest.raises(ValueError, match="未知的 BVLC 功能码"):
        framing.parse_frame(_with_length(0x7E, b""))

def test_frame_builder_refuses_management_functions():
    """`build_frame` 只会拼带 NPDU 的外壳；管理报文得用 `build_bvlc`。

    这一条拦的是「把 0x00 当单播功能码发」—— 真帧里 0x00 是 BVLC-Result，
    写成它会让 APDU 根本不进 dissector（探过：tshark 的 Protocol 列只剩 BVLC）。
    """
    with pytest.raises(ValueError, match="不携带 NPDU"):
        framing.build_frame(b"\x00", bvlc_function=framing.BVLC_RESULT)

def test_plain_npdu_carries_only_the_expect_reply_bit():
    assert framing.build_npdu() == bytes([0x01, 0x00])
    assert framing.build_npdu(expecting_reply=True) == bytes([0x01, 0x04])

def test_routed_npdu_puts_the_hop_count_after_the_address_specifier():
    """路由形式是 `control | DNET | DLEN | Hop`：DLEN 在前，Hop 在说明符**之后**。

    ⚠️ 顺序不是想当然 —— 真帧 `81090012 0120 ffff00 ff 10…` 与本机 craft 出来
    喂 tshark 的 control 0x28 / 0x3c 形式都按这个顺序解（Wireshark 把 Hop 放在
    SADR 之后）。放错位置会得到一个「Hop Count: 16」的转发帧。
    """
    npdu = framing.build_npdu(destination_network=framing.GLOBAL_NETWORK)
    assert npdu == bytes([0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF])

def test_routed_npdu_does_not_combine_with_expect_reply():
    """路由形式只给广播分发类报文用，它们的内层是非确认服务。"""
    with pytest.raises(ValueError, match="不配 Expecting-Reply"):
        framing.build_npdu(expecting_reply=True, destination_network=1)

def test_destination_network_is_bounded_by_the_16_bit_field():
    with pytest.raises(ValueError, match="16 位上限"):
        framing.build_npdu(destination_network=0x10000)

def test_forwarded_frame_inserts_the_origin_before_the_npdu():
    apdu = framing.build_unconfirmed_request(8, b"\x01\x02")
    frame = framing.build_frame(
        apdu, bvlc_function=framing.BVLC_FORWARDED, expecting_reply=False, routed=True
    )
    parsed = framing.parse_frame(frame)
    assert parsed["origin_ip"] == b"\x0a\x00\x01\x0a"
    assert parsed["origin_port"] == framing.BACNET_PORT
    assert parsed["destination_network"] == framing.GLOBAL_NETWORK
    assert parsed["service"] == 8

def test_forwarded_origin_must_be_four_bytes():
    with pytest.raises(ValueError, match="必须是 4 字节"):
        framing.build_frame(
            b"\x10\x08", bvlc_function=framing.BVLC_FORWARDED, origin_ip=b"\x0a\x00"
        )

def test_apdu_headers_differ_by_type_and_that_is_where_the_service_lives():
    """确认请求的服务码在第 4 字节、非确认在第 2 字节（相对 APDU 起点）。

    这个错位是变异白名单必须按形态分派偏移的根因（见 `mutation.py`）。
    最大 APDU 尺寸取 0x05（1024 字节）—— 真帧确认请求就是这个字节。
    """
    confirmed = framing.build_confirmed_request(12, b"\xAA", invoke_id=3)
    unconfirmed = framing.build_unconfirmed_request(8, b"\xAA")
    assert confirmed == bytes([0x00, 0x05, 0x03, 12, 0xAA])
    assert unconfirmed == bytes([0x10, 8, 0xAA])
    assert framing.APDU_HEADERS[framing.APDU_CONFIRMED] == 4
    assert framing.APDU_HEADERS[framing.APDU_UNCONFIRMED] == 2
    assert framing.APDU_HEADERS[framing.APDU_SEGMENT_ACK] == 3

def test_simple_ack_has_no_parameters():
    frame = framing.build_frame(framing.build_simple_ack(12, 7), expecting_reply=False)
    parsed = framing.parse_frame(frame)
    assert parsed["apdu_type"] == framing.APDU_SIMPLE_ACK
    assert parsed["invoke_id"] == 7
    assert parsed["service"] == 12
    assert parsed["params"] == b""
    assert parsed["body_offset"] == len(frame)

def test_complex_ack_echoes_the_service_and_keeps_the_body():
    frame = framing.build_frame(
        framing.build_complex_ack(12, b"\x0c\x00\x00\x00\x01", invoke_id=9),
        expecting_reply=False,
    )
    parsed = framing.parse_frame(frame)
    assert parsed["apdu_type"] == framing.APDU_COMPLEX_ACK
    assert parsed["service"] == 12
    assert parsed["params"] == b"\x0c\x00\x00\x00\x01"

def test_error_pdu_carries_the_two_enumerations():
    """错误的两个枚举是应用标签 9 的 1 字节 Enumerated（真帧 `91 02 91 2a`）。"""
    frame = framing.build_frame(
        framing.build_error(12, 1, 2, 42), expecting_reply=False
    )
    parsed = framing.parse_frame(frame)
    assert parsed["apdu_type"] == framing.APDU_ERROR
    assert parsed["error_class"] == 2  # property
    assert parsed["error_code"] == 42  # invalid-array-index
    assert frame[-4:] == bytes([0x91, 0x02, 0x91, 0x2A])

def test_reject_pdu_reports_the_reason_without_a_service():
    frame = framing.build_frame(framing.build_reject(1, 3), expecting_reply=False)
    parsed = framing.parse_frame(frame)
    assert parsed["apdu_type"] == framing.APDU_REJECT
    assert parsed["reject_reason"] == 3
    assert parsed["service"] is None

def test_segment_ack_reports_a_sequence_number_not_a_service():
    """分段确认（真帧的路由形式里常见）头三字节是 类型 | Invoke | 序列号。"""
    frame = framing.build_frame(
        bytes([framing.APDU_SEGMENT_ACK | 0x01, 0x05, 0x02]), expecting_reply=False
    )
    parsed = framing.parse_frame(frame)
    assert parsed["apdu_type"] == framing.APDU_SEGMENT_ACK
    assert parsed["sequence_number"] == 2
    assert parsed["service"] is None

def test_network_layer_message_is_refused_with_its_own_reason():
    """control 的 0x80 位表示 NSDU 是网络层消息（I-Am-Router-To-Network 等）。

    本仓不产这类帧，也不解 —— 报错文本必须说清是**形态边界**，
    不能与「帧坏了」混成一句话（预览页据此区分「不认得」与「畸形」）。
    """
    payload = _with_length(framing.BVLC_UNICAST, bytes([0x01, 0x80, 0xCC, 0x01]))
    with pytest.raises(ValueError, match="网络层消息"):
        framing.parse_frame(payload)

def test_npdu_address_longer_than_the_spec_allows_is_an_error():
    """DLEN 上界是 7 字节（MAC 地址最长 7 octets）。

    越界一律报错而不是顺着解：Wireshark 的覆盖样本里就有 DLEN=8/18 的
    **故意畸形**帧，把越界长度当合法只会让畸形帧混进自洽测试。
    """
    npdu = bytes([0x01, 0x20, 0x00, 0x01, 0x08]) + b"\x00" * 4
    with pytest.raises(ValueError, match="超出 7 字节上限"):
        framing.parse_frame(_with_length(framing.BVLC_UNICAST, npdu))

def test_source_specifier_without_destination_has_no_hop_count():
    """Hop 只在 DNET 存在时存在 —— 真帧 `810a000d 0108 0003 010a 208c14` 就是这个形状。"""
    parsed = framing.parse_frame(bytes.fromhex("810a000d01080003010a208c14"))
    assert parsed["source_network"] == 3
    assert parsed["source_address"] == b"\x0a"
    assert parsed["destination_network"] is None
    assert parsed["hop_count"] is None
    assert parsed["apdu_type"] == framing.APDU_SIMPLE_ACK
    assert parsed["service"] == 20

def test_npdu_version_other_than_one_is_an_error():
    with pytest.raises(ValueError, match="NPDU 版本号"):
        framing.parse_frame(_with_length(framing.BVLC_UNICAST, bytes([0x02, 0x00, 0x00, 0x00])))

def test_truncated_frames_are_refused_at_every_layer():
    """三段头（BVLC / NPDU / APDU）任意一处被截都必须是 ValueError。

    循环只走到服务参数的起点为止：再往后的字节是 tagged value，
    :func:`framing.parse_frame` 有意不校验它们的内部结构 —— 那一层的
    截断由布局解码器负责，见 :func:`test_truncated_parameters_are_refused_by_the_decoder`。
    """
    full = framing.build_frame(
        framing.build_confirmed_request(12, b"\x0c\x00\x00\x00\x01", invoke_id=1),
        expecting_reply=True,
    )
    head_end = (
        framing.BVLC_HEADER + framing.NPDU_HEADER + framing.APDU_HEADERS[framing.APDU_CONFIRMED]
    )
    for cut in range(framing.BVLC_HEADER + 1, head_end):
        truncated = full[:cut]
        broken = _with_length(framing.BVLC_UNICAST, truncated[framing.BVLC_HEADER:])
        with pytest.raises(ValueError, match=r"截断|不符|不完整|缺|没有"):
            framing.parse_frame(broken)

def test_truncated_parameters_are_refused_by_the_decoder():
    """参数被截时帧外壳照旧解得出来，报错的是字段解码器。

    这个分工不是偷懒：外壳层只管分帧，tagged value 的长度由标签字段自己声明，
    所以「少了几字节」只在按字段读的时候才暴露 —— 两层都参与才谈得上各自负责。
    """
    layout = get_layout("read_property")
    params = encode(layout.request, {})
    # NPDU 两字节 + 确认请求的 APDU 头四字节，与 build_frame 发的一致
    head = bytes([framing.NPDU_VERSION, 0x00, framing.APDU_CONFIRMED, framing.MAX_APDU_SIZE, 1, 12])
    for cut in range(1, len(params)):
        body = params[: len(params) - cut]
        frame = _with_length(framing.BVLC_UNICAST, head + body)
        parsed = framing.parse_frame(frame)
        assert bytes(parsed["params"]) == body
        with pytest.raises(DecodeError):
            decode(layout.request, body)

def test_declared_length_must_match_the_datagram():
    """BVLC 长度是这一层唯一的分帧依据 —— 本仓的畸形变体坏的就是它。"""
    frame = framing.build_bvlc(framing.BVLC_RESULT, b"\x00\x00")
    broken = frame[:2] + (len(frame) + 8).to_bytes(2, "big") + frame[4:]
    with pytest.raises(ValueError, match="长度字段与帧内容不符"):
        framing.parse_frame(broken)

def test_object_identifier_packs_type_and_instance():
    """高 10 位类型、低 22 位实例；实例 4194303 是「所有实例」。"""
    oid = framing.object_identifier(8, 108)
    assert framing.split_object_identifier(oid) == (8, 108)
    assert oid.to_bytes(4, "big").hex() == "0200006c"
    with pytest.raises(ValueError, match="22 位上限"):
        framing.object_identifier(8, framing.MAX_OBJECT_INSTANCE + 1)
    with pytest.raises(ValueError, match="10 位上限"):
        framing.object_identifier(1024, 0)

def test_tag_byte_encodes_number_class_and_length():
    # 上下文标签 0、4 字节 → 0x0C；应用标签 4（REAL）→ 0x44
    assert framing.context_tag(0, 4) == b"\x0C"
    assert framing.application_tag(4, 4) == b"\x44"
    # 第二个位置参数是 **LVT**（长度/类型），不是长度：类位由 application 决定
    assert framing.tag_byte(3, 1) == 0x39  # 上下文标签 3、1 字节
    assert framing.tag_byte(3, 1, application=True) == 0x31  # 应用标签 3、1 字节
    with pytest.raises(ValueError, match="标签号"):
        framing.tag_byte(15, 1)

def test_long_values_use_the_extended_form_and_the_opening_closing_tags_are_lvt_five_to_seven():
    """LVT 5/6/7 对应用标签是「后面 N 字节才是长度」，对上下文标签是开/闭标签。"""
    assert framing.context_tag(3, 9) == bytes([0x3D, 0x09])  # 上下文标签带 1 字节扩展长度
    assert framing.application_tag(3, 9) == bytes([0x35, 0x09])  # 同一 LVT，应用标签的类位为 0
    assert framing.TAG_OPENING == 6
    assert framing.TAG_CLOSING == 7
    assert framing.tag_byte(3, framing.TAG_OPENING) == 0x3E  # 开标签
    assert framing.tag_byte(3, framing.TAG_CLOSING) == 0x3F  # 闭标签

def test_real_bytes_is_big_endian_ieee754():
    """⚠️ 语料的 REAL 是**最高位字节在前**：50.0 → `42 48 00 00`。

    与 DNP3 的浮点端序相反，而写错时 tshark 一声不响（只会把数值解成
    2.59e-41 这一类极小数），所以本仓的 REAL 字节必须钉在真帧上。
    """
    assert framing.real_bytes(50.0) == bytes.fromhex("42480000")
    assert framing.real_bytes(21.5) == bytes.fromhex("41ac0000")

def test_the_real_write_property_frame_is_what_our_layout_encodes():
    """`bacnet-services.pcap` 第 3 帧的服务参数 = 本仓布局缺省值的编码。

    这一条是 REAL 端序的**真帧锤**：黄金字节自身只能证明「没改坏」，
    不能证明「改对了」；设定点 50.0 + 优先权 10 那四字节就取自设备发的帧，
    tshark 对它打 `Present Value (real): 50`（见 `framing.real_bytes` 的 ⚠️）。
    外层 NPDU 是源路由的，不属于本布局，故只比服务参数。
    """
    real_params = bytes.fromhex("0c0040006519553e44424800003f490a")
    layout = get_layout("write_property_real")
    assert encode(layout.request, {}) == real_params
    assert decode(layout.request, real_params)["value"] == framing.real_bytes(50.0)

@pytest.fixture(scope="module")
def real_payloads() -> list[bytes]:
    return _real_payloads()

def test_the_capture_corpus_is_present(real_payloads):
    assert len(_capture_files()) >= 20, "真样本目录没找到，后面的对拍全是空跑"
    assert len(real_payloads) >= MIN_REAL_FRAMES

def test_the_parser_understands_almost_every_real_frame(real_payloads):
    """8300 余条真帧载荷里只有 4 条解不出来，且全是已登记边界的网络层消息。

    阈值留 0.1% 余量：路由器抓包的 DLEN/源路由形式一旦解析口径回退，
    失败率会跳到百分之几十，而不是刚好卡在边界上。
    """
    failures: list[str] = []
    parsed_count = 0
    for payload in real_payloads:
        try:
            framing.parse_frame(payload)
        except ValueError as exc:
            failures.append(str(exc))
        else:
            parsed_count += 1
    assert parsed_count >= MIN_REAL_FRAMES
    assert parsed_count / len(real_payloads) > 0.999, failures
    assert all("网络层消息" in message for message in failures), failures

def test_parsed_offsets_agree_with_the_bytes(real_payloads):
    """逐条核对「解出的偏移」与「字节本身」—— 不是自证，输入是设备发的。

    五条不变式：BVLC 长度就是载荷长度；NPDU 版本恒 1；功能码在值表里；
    服务参数一直延伸到载荷末尾（body_offset + len(params) == 长度）；
    控制位与说明符字段**必须同时**成立或同时缺失（Hop 只跟着 DNET 出现）。
    """
    checked = 0
    forms: set[tuple[int, int | None, int | None]] = set()
    for payload in real_payloads:
        try:
            parsed = framing.parse_frame(payload)
        except ValueError:
            continue
        checked += 1
        assert parsed["bvlc_length"] == len(payload)
        assert parsed["bvlc_function"] in framing.BVLC_FUNCTIONS
        if not parsed["has_npdu"]:
            assert framing.BVLC_HEADER + len(bytes(parsed["management_data"])) == len(payload)
            continue

        control = int(parsed["npdu_control"])
        assert parsed["npdu_version"] == framing.NPDU_VERSION
        assert parsed["expecting_reply"] is bool(control & framing.NPDU_EXPECTING_REPLY)
        assert (parsed["destination_network"] is not None) is bool(
            control & framing.NPDU_DESTINATION
        )
        assert (parsed["source_network"] is not None) is bool(control & framing.NPDU_SOURCE)
        if parsed["hop_count"] is not None:
            assert control & framing.NPDU_DESTINATION
        assert len(bytes(parsed["destination_address"])) <= framing.MAX_NPDU_ADDRESS
        assert len(bytes(parsed["source_address"])) <= framing.MAX_NPDU_ADDRESS
        assert parsed["body_offset"] + len(bytes(parsed["params"])) == len(payload)
        assert parsed["apdu_type"] in framing.APDU_HEADERS
        forms.add((int(parsed["bvlc_function"]), parsed["apdu_type"], parsed["service"]))
    assert checked >= MIN_REAL_FRAMES
    assert len(forms) >= MIN_REAL_FORMS

def test_real_frames_cover_every_shape_this_repository_emits(real_payloads):
    """本仓发出的每种「BVLC 功能码 + APDU 类型」组合，真帧里都得有先例。

    这是「不发自证形态」的机器可读版本：若某个操作发明了真帧里从未出现
    的外壳组合，这条测试会指名道姓地把它挑出来。

    ⚠️ Read-BDT 的两个功能码（0x02 请求 / 0x03 应答）是**已知例外** ——
    整个语料里没有任何广播表/外部设备表的管理真帧（0x01/0x03/0x06/0x07/0x08
    一条都没有，探过），它的口径只能来自 dissector 的零告警与解码文本
    （见 `layouts._READ_BDT` 的 ⚠️ 段）。例外写成集合而不是 `pass`，
    这样「又多了一个没先例的形态」仍会被抓出来。
    """
    witnessed: set[tuple[int, int | None]] = set()
    for payload in real_payloads:
        try:
            parsed = framing.parse_frame(payload)
        except ValueError:
            continue
        witnessed.add((int(parsed["bvlc_function"]), parsed["apdu_type"]))

    unwitnessed = {
        (framing.BVLC_READ_BDT, None),
        (framing.BVLC_READ_BDT_ACK, None),
    }

    built: set[tuple[int, int | None]] = set()
    for shape in SHAPES.values():
        if shape.apdu == APDU_NONE:
            built.add((shape.service, None))
            if shape.response_service is not None:
                built.add((shape.response_service, None))
        elif shape.apdu == APDU_CONFIRMED_REQUEST:
            built.add((shape.bvlc_function, framing.APDU_CONFIRMED))
        else:
            built.add((shape.bvlc_function, framing.APDU_UNCONFIRMED))
    missing = built - witnessed - unwitnessed
    assert not missing, f"本仓发出了真帧里没出现过的帧外壳：{missing}"

#: 「布局名, APDU 类型, 服务码, 同长候选下限」。
#: 家族由 (APDU 类型, 服务码) 决定，**是否参与对拍由布局自己的定长决定** ——
#: 那个长度是 `encode(布局, {})` 的字节数，从布局声明算出来，不是从被测真帧
#: 里凑出来的，所以「等长」这个前提不构成自我证明。
#: 下限取实测值往下留一档：语料里 readProperty 家族占绝对多数，其余家族本来
#: 就只有几条，写死「必须等于 N」会被换一批抓包轻易碰翻。
ROUNDTRIP_FAMILIES: tuple[tuple[str, int, int, int], ...] = (
    ("read_property", framing.APDU_CONFIRMED, 12, 3000),
    ("read_property_array", framing.APDU_CONFIRMED, 12, 500),
    ("write_property_real", framing.APDU_CONFIRMED, 15, 3),
    ("write_property_state", framing.APDU_CONFIRMED, 15, 4),
    ("device_communication_control", framing.APDU_CONFIRMED, 17, 2),
    ("who_is", framing.APDU_UNCONFIRMED, 8, 4),
    ("i_am", framing.APDU_UNCONFIRMED, 0, 20),
    ("who_has", framing.APDU_UNCONFIRMED, 7, 2),
)

@pytest.mark.parametrize(
    "layout_name, apdu_type, service, min_candidates",
    ROUNDTRIP_FAMILIES,
    ids=[row[0] for row in ROUNDTRIP_FAMILIES],
)
def test_frames_shaped_like_a_layout_are_reproduced_byte_for_byte(
    real_payloads, layout_name, apdu_type, service, min_candidates
):
    """真帧的服务参数只要与本仓布局**等长**，`decode → encode` 就必须原样吐出它。

    这是比「解得出来」硬一级的口径：解得出来只证明解析器不抛异常，
    逐字节相同才证明**字段宽度、端序与标签位置全对**。长度不等的帧一律跳过 ——
    那是本仓明确不建模的形态（带口令的变长字符串、属性个数不定的 RPM、
    把值写窄的设备），布局是定长的，硬套只会得到错位的结果。

    八个家族合计 3600 余条候选，当前**零例外**。若哪天某个布局的字段宽度被改错
    一个字节，这里会直接点名，而不是等到 tshark 或预览层才发现。
    """
    layout = get_layout(layout_name)
    width = len(encode(layout.request, {}))
    candidates = 0
    mismatched: list[str] = []
    for payload in real_payloads:
        try:
            parsed = framing.parse_frame(payload)
        except ValueError:
            continue
        if parsed["apdu_type"] != apdu_type or parsed["service"] != service:
            continue
        body = bytes(parsed["params"])
        if len(body) != width:
            continue
        candidates += 1
        if encode(layout.request, decode(layout.request, body)) != body:
            mismatched.append(body.hex())
    assert candidates >= min_candidates, f"{layout_name} 的同长真帧只剩 {candidates} 条"
    assert not mismatched, f"{layout_name} 复现不出这些真帧参数：{mismatched[:5]}"

def _walk_tagged_values(params: bytes) -> list[tuple[int, int, int, bytes]] | None:
    """按 VLOR 走完一段 tagged value，产出 `(标签号, 类位, 值长, 值)`。

    ⚠️ 这个函数**只认标签字节自己声明的长度**，不认任何字段语义 ——
    它是「真设备怎么写就怎么读」的第三方口径，与本仓的布局无关。
    上下文类的 LVT 6/7 是开/闭标签（没有值），应用类的 LVT 5/6/7 后面跟
    1/2/3 字节的长度。长度越界时返回 None，调用方按「这段不是纯 VLOR 序列」处理。
    """
    entries: list[tuple[int, int, int, bytes]] = []
    offset = 0
    while offset < len(params):
        head = params[offset]
        offset += 1
        number, control_class, lvt = head >> 4, head & 0x08, head & 0x07
        if control_class and lvt in (framing.TAG_OPENING, framing.TAG_CLOSING):
            entries.append((number, control_class, 0, b""))
            continue
        if lvt <= 4:
            length = lvt
        else:
            size = lvt - 4
            if offset + size > len(params):
                return None
            length = int.from_bytes(params[offset : offset + size], "big")
            offset += size
        if offset + length > len(params):
            return None
        entries.append((number, control_class, length, params[offset : offset + length]))
        offset += length
    return entries

def test_real_devices_write_the_smallest_tag_width_that_holds_the_value(real_payloads):
    """真设备给 UNSIGNED 写**放得下的最小宽度**，本仓的定长是有意偏离。

    这条测试不为难自己（本仓的字节压根不参与），它钉的是 `layouts` 模块文档里
    那段 ⚠️ 的依据：全语料可走完的 4200 余帧里应用标签 2 共 600 余条样本，
    例外只有「把 0 多写成一字节 `00`」这一种，**没有**把大数写窄的。
    也就是说 VLOR 的长度字段是真设备逐值算出来的，不是查表写死的 ——
    于是本仓焊死宽度必然与部分真帧不等宽，这是取舍而不是 bug。

    顺手钉住 who-Is 区间边界的三种宽度在语料里**都有先例**（1/2/3 字节），
    本仓取 3 字节那一档是为了让边界变体能顶到 22 位实例号上界。
    """
    walked = unfollowable = 0
    samples = 0
    oversized: list[tuple[int, int]] = []
    who_is_widths: set[int] = set()
    for payload in real_payloads:
        try:
            parsed = framing.parse_frame(payload)
        except ValueError:
            continue
        if parsed["apdu_type"] not in (framing.APDU_CONFIRMED, framing.APDU_UNCONFIRMED):
            continue
        body = bytes(parsed["params"])
        if parsed["apdu_type"] == framing.APDU_UNCONFIRMED and parsed["service"] == 8:
            # who-Is：记下区间边界实际用了几字节（0 = 不带参数的「查全部」）
            who_is_widths.add(len(body))
        entries = _walk_tagged_values(body)
        if entries is None:
            unfollowable += 1
            continue
        walked += 1
        for number, control_class, length, value in entries:
            if control_class or number != 2:
                continue  # 只看应用标签 2（UNSIGNED）
            samples += 1
            unsigned = int.from_bytes(value, "big") if value else 0
            needed = (unsigned.bit_length() + 7) // 8
            if needed != length:
                oversized.append((length, needed))
    assert walked >= 4000, f"能按 VLOR 走完的帧只剩 {walked} 条"
    assert samples >= 500, f"UNSIGNED 样本只剩 {samples} 条"
    assert len(oversized) <= samples // 100, f"非最小宽度的样本变多了：{oversized[:5]}"
    # 唯一的例外形态：值 0 多写了一个字节（宽度 1、其实 0 字节就够）
    assert all(width == 1 and needed == 0 for width, needed in oversized), oversized[:5]
    # who-Is 的区间实测有 1/2/3 字节三档（总长 4/6/8）与「不带参数」（总长 0）
    assert who_is_widths >= {0, 4, 6, 8}, f"who-Is 只剩这些宽度：{sorted(who_is_widths)}"
    assert 8 in who_is_widths, "本仓那档 3 字节宽度没有真帧先例了"
    assert unfollowable * 20 < walked, "VLOR 走不完的帧多过 5%，参数区的口径已经变了"


# ================= 源：tests/test_bacnet_catalog.py =================

KNOWN_VARIANTS = {"normal", "boundary", "exception", "illegal_fc", "malformed"}

@pytest.fixture(scope="module")
def catalog():
    return get_catalog("bacnet")

def _field_names(layout_name: str) -> tuple[set[str], set[str]]:
    """布局的请求侧与应答侧字段名。"""
    layout = get_layout(layout_name)
    return {f.name for f in layout.request}, {f.name for f in layout.response}

def _oid_field_names(layout_name: str) -> set[str]:
    """形态表声明的合成目标（oid 字段名）。"""
    return {field for _t, _i, field in SHAPES[layout_name].oids}

def _oid_param_names(layout_name: str) -> set[str]:
    """形态表声明的合成来源（场景参数名）。"""
    return {name for pair in SHAPES[layout_name].oids for name in pair[:2]}

def test_catalog_header(catalog):
    assert catalog.protocol == "bacnet"
    assert catalog.transports == ("udp",)  # BACnet/IP 只有 UDP 47808（MS/TP 不在本仓）
    assert framing.BACNET_PORT == 47808

def test_every_operation_name_is_namespaced(catalog):
    for name, entry in catalog.operations.items():
        assert name.startswith("bacnet.")
        assert entry.name == name
        assert entry.summary, f"{name} 没有 summary（预览页与 Web 目录都要用它）"

def test_coverage_meets_the_registered_threshold(catalog):
    """16 个操作 × 各自变体 = 41 条覆盖条目，CI 门槛 36。"""
    info = get_protocol("bacnet")
    assert catalog.count() == 16
    assert catalog.coverage_count() == 41
    assert catalog.coverage_count() >= info.coverage_threshold

def test_variants_are_known_and_normal_is_always_available(catalog):
    for name, entry in catalog.operations.items():
        assert set(entry.variants) <= KNOWN_VARIANTS, name
        assert "normal" in entry.variants, name

def test_every_layout_name_resolves(catalog):
    for name, entry in catalog.operations.items():
        assert entry.layout in LAYOUTS, f"{name} 引用了不存在的布局 {entry.layout!r}"

def test_layout_and_shape_tables_are_the_same_set():
    """布局表与形态表必须一一对应 —— 少一条就是适配器取形态时 KeyError。"""
    assert set(LAYOUTS) == set(SHAPES)

def test_declared_params_are_real_fields(catalog):
    """目录里声明的每个参数都必须是布局的真实字段（或 oid 的合成来源）。

    场景校验按目录的 params 放行，适配器按**字段名**取值：两边名字对不上
    时不报错，只是这个参数永远不会进帧（预览里看不见、变异也改不到）。

    oid 的合成来源不算在内（`element_type` / `device_instance` 这些名字
    本来就不是字段，它们在形态表里声明），那一层的契约见下一条。
    """
    for name, entry in catalog.operations.items():
        request, response = _field_names(entry.layout)
        synthetic = _oid_field_names(entry.layout)
        sources = _oid_param_names(entry.layout)
        for param in entry.params:
            if param in sources:
                continue
            assert param in request | response, f"{name} 的参数 {param!r} 不是布局字段"
        assert not synthetic & set(entry.params), f"{name} 把合成出来的 oid 字段又声明成参数"

def test_oid_composition_params_are_paired(catalog):
    """每个 oid 字段都恰有一对类型/实例参数，且两个都在目录里。

    适配器按 (类型参数名, 实例参数名, oid 字段名) 三元组合成 32 位线上值；
    少声明一个参数时合成会退回缺省 0 —— 帧照发，场景里那个数被吞掉。
    """
    for name, entry in catalog.operations.items():
        pairs = SHAPES[entry.layout].oids
        for type_param, instance_param, oid_field in pairs:
            assert type_param in entry.params, f"{name} 缺 {type_param!r}"
            assert instance_param in entry.params, f"{name} 缺 {instance_param!r}"
            sides = _field_names(entry.layout)
            assert any(oid_field in side for side in sides), f"{name} 的 {oid_field!r} 不是布局字段"
        # 合成的字段不能同时在 params 里被当普通整数声明（会与合成结果争同一个字节）
        for type_param, instance_param, oid_field in pairs:
            assert oid_field not in entry.params, f"{name} 同时声明了 {oid_field!r} 与它的来源"

@pytest.mark.parametrize(
    ("op", "param", "default"),
    [
        ("bacnet.read_property", "object_type", 2),  # analog-value
        ("bacnet.read_property", "property_id", 85),  # present-value
        ("bacnet.read_property_array", "object_type", 8),  # device
        ("bacnet.read_property_array", "property_id", 76),  # objectList
        ("bacnet.write_property_real", "object_type", 1),  # analog-output
        ("bacnet.write_property_state", "object_type", 5),  # binary-value
        ("bacnet.i_am", "object_type", 8),
    ],
)
def test_object_type_defaults_follow_the_tshark_table(catalog, op, param, default):
    """⚠️ 对象类型号按 tshark 的 1995 年那套编号（device=8），不是规范的 20。

    写成规范编号时 tshark 会把这个对象解成别的名目，与真帧逐字节对拍时
    「设备」那条 I-Am 会被读成别的类型 —— 编号错一位不会报错，只会解错名。
    """
    assert catalog.get(op).params[param]["default"] == default

def test_no_service_takes_a_password_param(catalog):
    """带口令的字段一律不做成参数：CHARACTER STRING 是变长的。

    本仓的布局全定长 —— 口令一旦成为参数，「标签里的长度」与「实际字节数」
    就变成两处事实，而变长字段是变异白名单算不出偏移的那一类。
    """
    for name, entry in catalog.operations.items():
        assert "password" not in entry.params, name
        for fields in (get_layout(entry.layout).request, get_layout(entry.layout).response):
            assert "password" not in {f.name for f in fields}, name

def test_func_code_matches_the_shape_service(catalog):
    """APDU 类操作比的是 BACnet 服务码，链路管理类比的是 BVLC 功能码。"""
    for name, entry in catalog.operations.items():
        shape = SHAPES[entry.layout]
        assert entry.func_code == shape.service, (
            f"{name} 的 func_code {entry.func_code} 与形态表服务码 {shape.service} 分叉"
        )
        if shape.apdu == APDU_NONE:
            assert entry.func_code in framing.BVLC_FUNCTIONS, name

def test_confirmed_services_use_the_confirming_apdu(catalog):
    """读/写/DCC/重新初始化是确认服务：有 Invoke ID、有对应答。"""
    confirmed = {
        "bacnet.read_property",
        "bacnet.read_property_array",
        "bacnet.read_property_multiple",
        "bacnet.write_property_real",
        "bacnet.write_property_state",
        "bacnet.device_communication_control",
        "bacnet.reinitialize_device",
    }
    for name in confirmed:
        entry = catalog.get(name)
        assert SHAPES[entry.layout].apdu != APDU_UNCONFIRMED_REQUEST, name
        assert SHAPES[entry.layout].response != RESPONSE_NONE, name
        assert "exception" in entry.variants, f"{name} 是确认服务却没有异常变体"

def test_unconfirmed_services_have_no_exception_variant(catalog):
    """⚠️ 非确认服务不许有异常变体。

    没有 Invoke ID 就没有可以被拒绝/报错的请求，硬造出来的 Error PDU 是一条
    「用 readProperty 的应答形式回显 who-Is 的参数」的自造帧，tshark 解不出。
    """
    for name, entry in catalog.operations.items():
        shape = SHAPES[entry.layout]
        if shape.apdu == APDU_UNCONFIRMED_REQUEST:
            assert "exception" not in entry.variants, name
            assert shape.response in (RESPONSE_NONE, RESPONSE_UNCONFIRMED), name

def test_who_is_answers_with_another_unconfirmed_request(catalog):
    """who-Is 的回话是 I-Am（非确认服务 0），不是 ComplexACK。"""
    shape = SHAPES[catalog.get("bacnet.who_is").layout]
    assert shape.response == RESPONSE_UNCONFIRMED
    assert shape.response_service == 0

def test_register_foreign_device_answers_with_bvlc_result(catalog):
    """⚠️ 注册外部设备的应答**换用 BVLC 0x00**，不是同功能码的 Ack。

    真帧（`BACnet-BBMD-on-same-subnet.pcap` 第 1、3 帧）：
    `81050006ea60` → `810000060000`。原实现回的是 `81 05 ...`，tshark 会把它
    解成一条又长了一遍的注册请求。
    """
    entry = catalog.get("bacnet.register_foreign_node")
    shape = SHAPES[entry.layout]
    assert shape.apdu == APDU_NONE
    assert entry.func_code == framing.BVLC_REGISTER_FOREIGN
    assert shape.response == RESPONSE_BVLC
    assert shape.response_service == framing.BVLC_RESULT
    assert shape.reject_service is None  # 异常同构，只把结果码换成非 0
    assert shape.bvlc_reject == framing.BVLC_RESULT_REGISTER_NAK

def test_read_bdt_rejection_switches_to_bvlc_result(catalog):
    """Read-BDT 的 Ack（0x03）载荷是 BDT 表项、没有结果码字段可写非 0。

    故它的拒绝整条换成 BVLC-Result 带 0x0020 —— 真帧 `81000006 0020`
    （`bacnet_test.pcap` 第 22 帧）。
    """
    entry = catalog.get("bacnet.read_broadcast_distribution_table")
    shape = SHAPES[entry.layout]
    assert entry.func_code == framing.BVLC_READ_BDT
    assert shape.response_service == framing.BVLC_READ_BDT_ACK
    assert shape.reject_service == framing.BVLC_RESULT
    assert shape.bvlc_reject == framing.BVLC_RESULT_READ_BDT_NAK

def test_bdt_entry_has_no_result_prefix():
    """⚠️ Read-BDT-Ack 的表项是 `IP(4) | Port(2) | Mask(4)`，前面没有结果码。

    语料里没有 0x03 的真帧，口径只能来自 dissector：craft 三种字节序喂
    tshark 4.4，只有这一种解出 `IP: 192.168.0.1 / Port: 47808 / Mask:
    ffffff00`；把结果码放前面时它把 `0000` 当地址头，Port 解成 1。
    """
    fields = [f.name for f in get_layout("read_broadcast_distribution_table").response]
    assert fields == ["bdt_ip", "bdt_port", "bdt_mask"], fields
    assert "result" not in fields

def test_bvlc_result_codes_follow_the_dissector_table():
    """⚠️ 六个 NAK 码的编号按 tshark 的原文表：0x0000 起每隔 0x10 一档。不是连续自编。

    写成 0/1/2/3 时 tshark 只会给出 `Unknown`，异常变体的结果码与名字全丢；
    而且 ≥ 0x0070 也解不出名字，故本仓只会用这张表上的码。
    """
    assert sorted(framing.BVLC_RESULTS) == [0x0000, 0x0010, 0x0020, 0x0030, 0x0040, 0x0050, 0x0060]
    assert framing.BVLC_RESULTS[0x0000] == "Successful completion"
    for code, text in framing.BVLC_RESULTS.items():
        if code:
            assert text.endswith("NAK"), f"0x{code:04X} 的名字不是 NAK：{text}"
    assert framing.BVLC_RESULT_READ_BDT_NAK == 0x0020
    assert framing.BVLC_RESULT_REGISTER_NAK == 0x0030
    # 异常变体实际使的两个码必须在这张表上
    for shape in SHAPES.values():
        if shape.apdu == APDU_NONE:
            assert shape.bvlc_reject in framing.BVLC_RESULTS
    # 结果码是 2 字节，布局里那个字段必须装得下 0x0060
    fields = {f.name: f for f in get_layout("bvlc_result").request}
    assert fields["result"].type == "uint16"

def test_tag_constants_are_the_framing_encoding():
    """每个标签常量都必须等于 `framing` 现拼的结果 —— 两处只能有一个事实。

    标签字节 = 标签号 << 4 | 类位 | LVT。手写的常量抄错一位，tshark 会
    照样解出**另一个**槽位（0x19 与 0x29 都是 1 字节整数），帧不报错、
    字段全错位。
    """
    expected = {
        "TAG_UINT8_0": framing.tag_byte(0, 1),
        "TAG_UINT24_0": framing.tag_byte(0, 3),
        "TAG_OBJECT_ID": framing.tag_byte(0, 4),
        "TAG_UINT8_1": framing.tag_byte(1, 1),
        "TAG_UINT24_1": framing.tag_byte(1, 3),
        "TAG_UINT8_2": framing.tag_byte(2, 1),
        "TAG_UINT32_2": framing.tag_byte(2, 4),
        "TAG_PRIORITY": framing.tag_byte(4, 1),
        "TAG_LIST_OPEN": framing.tag_byte(1, framing.TAG_OPENING),
        "TAG_LIST_CLOSE": framing.tag_byte(1, framing.TAG_CLOSING),
        "TAG_VALUE_OPEN": framing.tag_byte(3, framing.TAG_OPENING),
        "TAG_VALUE_CLOSE": framing.tag_byte(3, framing.TAG_CLOSING),
        "TAG_RESULT_OPEN": framing.tag_byte(4, framing.TAG_OPENING),
        "TAG_RESULT_CLOSE": framing.tag_byte(4, framing.TAG_CLOSING),
    }
    from icsgen.protocols.bacnet import layouts

    for const, value in expected.items():
        assert getattr(layouts, const) == value, const
    # 应用标签走另一条路（类位为 0）
    assert framing.tag_byte(2, 2, application=True) == layouts.TAG_UNSIGNED_16
    assert framing.tag_byte(4, 4, application=True) == layouts.TAG_REAL
    assert framing.tag_byte(9, 1, application=True) == layouts.TAG_ENUMERATED
    assert framing.tag_byte(12, 4, application=True) == layouts.TAG_APP_OBJECT_ID
    assert framing.tag_byte(7, framing.TAG_EXTENDED, application=True) == (
        layouts.TAG_STRING_EXTENDED
    )
    assert TAG_OBJECT_ID == 0x0C

def test_real_constants_are_big_endian_ieee754():
    """⚠️ REAL 是**最高位字节在前**的 IEEE 754：50.0 → `42 48 00 00`。

    按小端写出的 50.0 会被 tshark 解成 2.59e-41 附近的一个数，而且**不报错**：
    帧的结构、标签、长度全对，只有数值是垃圾。真帧锤见
    `test_bacnet_framing.test_the_real_write_property_frame_is_what_our_layout_encodes`。
    """
    from icsgen.protocols.bacnet.layouts import REAL_21_5, REAL_50

    assert REAL_50 == bytes.fromhex("42480000")
    assert REAL_21_5 == bytes.fromhex("41ac0000")
    assert framing.real_bytes(50.0) == REAL_50
    assert framing.real_bytes(21.5) == REAL_21_5

def test_number_params_land_on_four_byte_real_fields(catalog):
    """⚠️ catalog 里 `type: number` 的参数必须落在一个 4 字节 `bytes` 字段上。

    内核的宽度表没有 float32，适配器只按 catalog 的 `number` 决定「这个值要
    按 IEEE 754 单精度写」。参数是 number 而字段是 uint32 时不报错：50.0 会被
    截成整数 50 写进帧，tshark 照旧把它当 REAL 解（类型由标签字节说），
    于是得到一帧全程零告警、数值全错的数据。

    这一条同时钉住 REAL 缺省值与 catalog 缺省值必须同步：两者不同时，
    「不带参数的帧」与「参数写成缺省值的帧」会长得不一样。
    """
    checked = 0
    for name, entry in catalog.operations.items():
        layout = get_layout(entry.layout)
        for param, spec in entry.params.items():
            if not isinstance(spec, dict) or spec.get("type") != "number":
                continue
            fields = {
                f.name: f
                for side in (layout.request, layout.response)
                for f in side
                if f.name == param
            }
            assert fields, f"{name} 的 number 参数 {param!r} 不是布局字段"
            field = fields[param]
            assert (field.type, field.count) == ("bytes", 4), (
                f"{name} 的 {param!r} 是 {field.type}，装不下 float32"
            )
            assert field.default == framing.real_bytes(float(spec["default"])), (
                f"{name} 的 {param!r} 缺省值与布局的 REAL 常量对不上"
            )
            checked += 1
    assert checked == 2, f"只校了 {checked} 个 number 参数，catalog 的参数声明变了"

@pytest.mark.parametrize(
    ("op", "error_class", "error_code"),
    [
        # readProperty 的错误在真帧里是 `91 02 91 2a`（property 类）
        ("bacnet.read_property", 2, 32),
        ("bacnet.write_property_real", 4, 40),  # security / write-access-denied
        ("bacnet.device_communication_control", 5, 26),  # services / password-failure
        ("bacnet.reinitialize_device", 5, 26),
    ],
)
def test_error_pairs_are_per_operation(catalog, op, error_class, error_code):
    """「读不存在的属性」与「口令不对」不是同一个错，(类, 码) 按操作给。"""
    assert SHAPES[catalog.get(op).layout].errors == (error_class, error_code)

def test_error_class_and_code_are_single_bytes(catalog):
    """两个枚举都是应用标签 9 的 1 字节 Enumerated（真帧 `91 xx 91 yy`）。"""
    for name, entry in catalog.operations.items():
        error_class, error_code = SHAPES[entry.layout].errors
        assert 0 <= error_class <= 0xFF and 0 <= error_code <= 0xFF, name


# ================= 源：tests/test_bacnet_adapter.py =================

#: 前缀，用于把表里的短操作名拼成 catalog 里的全名
PREFIX = "bacnet."

#: 会话标识用事务号：低 8 位是 Invoke ID（0x12A & 0xFF = 42 = 0x2A）
CTX = BuildContext(transaction_id=0x12A, transport="udp")

#: catalog 每条覆盖条目的请求/应答黄金字节（应答为 None 表示该形式没有应答）。
#: 全部由 `adapter.build` / `build_response` 在 ``CTX`` 下生成后逐条与 tshark
#: 4.4 对拍确认（`Present Value (real): 50`、对象类型名、错误类/码名都对得上）。
GOLDEN: tuple[tuple[str, str, str, str | None], ...] = (
    # ---- 读属性（确认服务 12 / 14）----
    (
        "read_property",
        "normal",
        "810a0011010400052a0c0c008000011955",
        "810a00170100302a0c0c0080000119553e44424800003f",
    ),
    (
        "read_property",
        "boundary",
        "810a0011010400052a0c0c00bfffff19ff",
        "810a00170100302a0c0c00bfffff19ff3e44447a00003f",
    ),
    (
        "read_property",
        "exception",
        "810a0011010400052a0c0c008000011955",
        "810a000d0100502a0c91029120",
    ),
    (
        "read_property_array",
        "normal",
        "810a0013010400052a0c0c0200006c194c2901",
        "810a00190100302a0c0c0200006c194c29013ec4000000013f",
    ),
    (
        "read_property_array",
        "boundary",
        "810a0013010400052a0c0c023fffff19ff29ff",
        "810a00190100302a0c0c023fffff19ff29ff3ec4003fffff3f",
    ),
    (
        "read_property_array",
        "exception",
        "810a0013010400052a0c0c0200006c194c2901",
        "810a000d0100502a0c91029120",
    ),
    (
        "read_property_multiple",
        "normal",
        "810a0017010400052a0e0c004000651e194b195519161f",
        "810a002b0100302a0e0c004000651e294b4ec4004000654f29554e44424800004f29164e4441ac00004f1f",
    ),
    (
        "read_property_multiple",
        "boundary",
        "810a0017010400052a0e0c007fffff1e19ff19ff19ff1f",
        "810a002b0100302a0e0c007fffff1e29ff4ec4007fffff4f29ff4e44424800004f29ff4e4441ac00004f1f",
    ),
    (
        "read_property_multiple",
        "exception",
        "810a0017010400052a0e0c004000651e194b195519161f",
        "810a000d0100502a0e91029120",
    ),
    # ---- 写属性（确认服务 15，应答是简单应答）----
    (
        "write_property_real",
        "normal",
        "810a001a010400052a0f0c0040006519553e44424800003f490a",
        "810a00090100202a0f",
    ),
    (
        "write_property_real",
        "boundary",
        "810a001a010400052a0f0c007fffff19ff3e44447a00003f4910",
        "810a00090100202a0f",
    ),
    (
        "write_property_real",
        "exception",
        "810a001a010400052a0f0c0040006519553e44424800003f490a",
        "810a000d0100502a0f91049128",
    ),
    (
        "write_property_state",
        "normal",
        "810a0017010400052a0f0c0140000119553e91013f490a",
        "810a00090100202a0f",
    ),
    (
        "write_property_state",
        "boundary",
        "810a0017010400052a0f0c017fffff19ff3e91023f4910",
        "810a00090100202a0f",
    ),
    (
        "write_property_state",
        "exception",
        "810a0017010400052a0f0c0140000119553e91013f490a",
        "810a000d0100502a0f91049128",
    ),
    # ---- 设备管理（确认服务 17 / 20，应答是简单应答）----
    (
        "device_communication_control",
        "normal",
        "810a000e010400052a11093c1900",
        "810a00090100202a11",
    ),
    (
        "device_communication_control",
        "boundary",
        "810a000e010400052a1109ff1902",
        "810a00090100202a11",
    ),
    (
        "device_communication_control",
        "exception",
        "810a000e010400052a11093c1900",
        "810a000d0100502a119105911a",
    ),
    (
        "reinitialize_device",
        "normal",
        "810a000c010400052a140900",
        "810a00090100202a14",
    ),
    (
        "reinitialize_device",
        "boundary",
        "810a000c010400052a140904",
        "810a00090100202a14",
    ),
    (
        "reinitialize_device",
        "exception",
        "810a000c010400052a140900",
        "810a000d0100502a149105911a",
    ),
    # ---- 非确认服务（发现与通告：广播外壳，无 Invoke ID）----
    (
        "who_is",
        "normal",
        "810b0010010010080b00006c1b00006c",
        "810b001501001000c40200006c2201e09100220104",
    ),
    (
        "who_is",
        "boundary",
        "810b0010010010080b3fffff1b3fffff",
        "810b001501001000c4023fffff2201e09100220104",
    ),
    ("i_am", "normal", "810b001501001000c40200006c2201e09100220104", None),
    ("i_am", "boundary", "810b001501001000c4023fffff22ffff910322ffff", None),
    ("who_has", "normal", "810b000d010010072c0200006c", None),
    ("who_has", "boundary", "810b000d010010072c023fffff", None),
    (
        "i_have",
        "normal",
        "810b001b01001001c4023fffffc40140000175070050554d502d31",
        None,
    ),
    (
        "i_have",
        "boundary",
        "810b001b01001001c4023fffffc4017fffff75070050554d502d31",
        None,
    ),
    # ---- 链路管理（BVLC，无 APDU）----
    ("register_foreign_node", "normal", "81050006ea60", "810000060000"),
    ("register_foreign_node", "boundary", "81050006ffff", "810000060000"),
    ("register_foreign_node", "exception", "81050006ea60", "810000060030"),
    ("read_broadcast_distribution_table", "normal", "81020004", "8103000ec0a80001bac0ffffff00"),
    (
        "read_broadcast_distribution_table",
        "boundary",
        "81020004",
        "8103000ec0a80001ffffffffff00",
    ),
    ("read_broadcast_distribution_table", "exception", "81020004", "810000060020"),
    ("bvlc_result", "normal", "810000060000", None),
    ("bvlc_result", "exception", "810000060010", None),
    # ---- 广播分发形式（路由 NPDU 里装一个 who-Is，无应答）----
    (
        "distribute_broadcast_to_network",
        "normal",
        "810900140120ffff00ff10080b00006c1b00006c",
        None,
    ),
    (
        "distribute_broadcast_to_network",
        "boundary",
        "810900140120ffff00ff10080b3fffff1b3fffff",
        None,
    ),
    (
        "forwarded_npdu",
        "normal",
        "8104001a0a00010abac00120ffff00ff10080b00006c1b00006c",
        None,
    ),
    (
        "forwarded_npdu",
        "boundary",
        "8104001a0a00010abac00120ffff00ff10080b3fffff1b3fffff",
        None,
    ),
)

@pytest.fixture(scope="module")
def adapter() -> BacnetAdapter:
    return load_bacnet_adapter()

def test_golden_table_covers_the_catalog_exactly():
    """黄金表与 catalog 的覆盖条目**一一对应**，不多不少。

    少了就有条目从没被逐字节看过；多了说明表在钉一个目录里不存在的组合
    （那会随 catalog 演化悄悄失效，红的时候还不知道是表旧了还是代码坏了）。
    """
    catalog = get_catalog("bacnet")
    declared = {
        (entry.name[len(PREFIX) :], variant)
        for entry in catalog.operations.values()
        for variant in entry.variants
    }
    assert {(op, variant) for op, variant, _, _ in GOLDEN} == declared
    assert len(GOLDEN) == 41

@pytest.mark.parametrize("op,variant,request_hex,response_hex", GOLDEN)
def test_frames_are_byte_for_byte_the_golden_ones(adapter, op, variant, request_hex, response_hex):
    built = adapter.build(Operation(op=PREFIX + op, variant=Variant(variant)), CTX)
    assert built.payload.hex() == request_hex, f"{op}/{variant} 的请求"
    answered = adapter.build_response(Operation(op=PREFIX + op, variant=Variant(variant)), CTX)
    if response_hex is None:
        assert answered is None, f"{op}/{variant} 本不该有应答"
    else:
        assert answered is not None
        assert answered.payload.hex() == response_hex, f"{op}/{variant} 的应答"

def test_golden_request_lands_in_the_layers_it_claims(adapter):
    """黄金字节不是黑盒：拆开看每一层的字段都对得上。"""
    payload = adapter.build(Operation(op="bacnet.read_property"), CTX).payload
    parsed = framing.parse_frame(payload)
    assert parsed["bvlc_function"] == framing.BVLC_UNICAST
    assert parsed["bvlc_length"] == len(payload)
    assert parsed["npdu_control"] == framing.NPDU_EXPECTING_REPLY
    assert parsed["apdu_type"] == framing.APDU_CONFIRMED
    assert parsed["max_apdu"] == framing.MAX_APDU_SIZE
    assert parsed["invoke_id"] == 0x2A
    assert parsed["service"] == 12  # readProperty
    # 服务参数：[0] 对象标识符 + [1] 属性号 = analog-value 1 的 present-value
    assert bytes(parsed["params"]) == bytes.fromhex("0c008000011955")
    assert parsed["body_offset"] == 10

def test_invoke_id_is_the_low_byte_of_the_transaction_id(adapter):
    """BACnet 靠 Invoke ID 配对请求与应答，它取事务号的低 8 位。"""
    for transaction_id in (0x12A, 0x0301, 0xFF):
        ctx = BuildContext(transaction_id=transaction_id, transport="udp")
        op = Operation(op="bacnet.read_property")
        request = framing.parse_frame(adapter.build(op, ctx).payload)
        response = framing.parse_frame(adapter.build_response(op, ctx).payload)
        expected = transaction_id & 0xFF
        assert request["invoke_id"] == expected, hex(transaction_id)
        assert response["invoke_id"] == expected, hex(transaction_id)

def test_only_confirmed_requests_ask_for_a_reply(adapter):
    """NPDU 的 Expecting-Reply 位只在确认请求置 1 —— 应答与非确认服务都 0。

    非确认服务没有 Invoke ID，置了这一位就是在向空气要应答。
    """
    for entry in get_catalog("bacnet").operations.values():
        shape = get_shape(entry.layout)
        request = framing.parse_frame(adapter.build(Operation(op=entry.name), CTX).payload)
        expected = shape.apdu == APDU_CONFIRMED_REQUEST
        assert request["expecting_reply"] is expected, f"{entry.name} 的请求"
        answered = adapter.build_response(Operation(op=entry.name), CTX)
        if answered is not None:
            parsed = framing.parse_frame(answered.payload)
            if parsed["has_npdu"]:
                assert parsed["expecting_reply"] is False, f"{entry.name} 的应答"

def test_metadata_records_the_shape_facts(adapter):
    frame = adapter.build(Operation(op="bacnet.read_property"), CTX)
    assert frame.metadata["service"] == 12
    assert frame.metadata["bvlc_function"] == framing.BVLC_UNICAST
    assert frame.metadata["apdu"] == "confirmed"
    assert frame.metadata["invoke_id"] == 0x2A
    assert frame.metadata["transport"] == "udp"
    assert frame.metadata["is_exception"] is False
    answered = adapter.build_response(Operation(op="bacnet.read_property"), CTX)
    assert answered.metadata["invoke_id"] == frame.metadata["invoke_id"]
    assert answered.metadata["transport"] == "udp"

def test_every_operation_and_variant_builds_a_parseable_frame(adapter):
    """每条覆盖条目都组得出帧，且除畸形变体外都能被自己的解析器读回。

    「读回」不是多余的：BVLC 长度、NPDU 说明符与 APDU 头长度三处任一算错，
    帧看起来仍是 0x81 开头的一串字节，而 tshark 只会沉默地不给 dissector。
    """
    for entry in get_catalog("bacnet").operations.values():
        for variant in entry.variants:
            op = Operation(op=entry.name, variant=Variant(variant))
            payload = adapter.build(op, CTX).payload
            if variant == "malformed":
                continue
            parsed = framing.parse_frame(payload)
            assert parsed["bvlc_length"] == len(payload), f"{entry.name}/{variant} 的长度"
            answered = adapter.build_response(op, CTX)
            if answered is not None:
                framing.parse_frame(answered.payload)

def test_who_is_answer_is_an_i_am_frame(adapter):
    """⚠️ who-Is 的回话是那台设备的 I-Am —— 一条**非确认请求**，不是 ComplexACK。

    正常变体下它与 `i_am` 操作的请求帧逐字节相同（同一个布局、同一批缺省
    值），这正是「应答侧字段带 ``iam_`` 前缀但仍拼出同样字节」的证据。
    """
    answer = adapter.build_response(Operation(op="bacnet.who_is"), CTX)
    announcement = adapter.build(Operation(op="bacnet.i_am"), CTX)
    assert answer.payload == announcement.payload
    parsed = framing.parse_frame(answer.payload)
    assert parsed["apdu_type"] == framing.APDU_UNCONFIRMED
    assert parsed["service"] == 0  # i-Am
    assert parsed["bvlc_function"] == framing.BVLC_BROADCAST
    assert answer.metadata["service"] == 0

def test_who_is_request_is_not_rewritten_by_the_answer(adapter):
    """I-Am 那批字段（对象标识符、maxApdu、vendor）不能漏进 who-Is 的请求。

    曾经适配器把两侧取值合并成一份字典，应答侧的同名字段就把广播查询改写了
    —— 编出来的请求带着 I-Am 的参数却写着 who-Is 的服务码。
    """
    params = framing.parse_frame(adapter.build(Operation(op="bacnet.who_is"), CTX).payload)["params"]
    assert bytes(params) == bytes.fromhex("0b00006c1b00006c")

def test_complex_ack_echoes_the_requested_object_and_property(adapter):
    """复杂应答回显**请求问的那个**对象与属性，不是布局的缺省值。"""
    op = Operation(
        op="bacnet.read_property",
        params={"object_type": 0, "object_instance": 42, "property_id": 25},
    )
    asked = bytes.fromhex("0c0000002a1919")  # [0] analog-input 42 + [1] 属性 25
    request = bytes(framing.parse_frame(adapter.build(op, CTX).payload)["params"])
    answer = bytes(framing.parse_frame(adapter.build_response(op, CTX).payload)["params"])
    assert request.startswith(asked)
    assert answer.startswith(asked), "应答答的不是请求问的那个点"
    assert answer[len(asked) :] == bytes.fromhex("3e44424800003f")

def test_rpm_answer_for_object_identifier_names_the_requested_object(adapter):
    """readPropertyMultiple 里属性 75 的应答值**就是被问的对象本身**。

    边界变体把实例顶到 4194303，若应答侧的 ``value_1`` 不跟着走，就会出现
    「请求问对象 4194303、应答说它的标识符是 101」—— tshark 一声不响，
    人一眼看出不对。
    """
    op = Operation(op="bacnet.read_property_multiple", params={"object_instance": 7})
    oid = framing.object_identifier(1, 7).to_bytes(4, "big")
    answer = bytes(framing.parse_frame(adapter.build_response(op, CTX).payload)["params"])
    assert oid in answer
    # 三个属性的应答槽：75 → 对象标识符（`29 4b 4e c4 <oid> 4f`），85 / 22 → REAL
    assert bytes.fromhex("294b4ec4") + oid + bytes.fromhex("4f") in answer
    assert framing.real_bytes(50.0) in answer
    assert framing.real_bytes(21.5) in answer

def test_boundary_rpm_answer_does_not_name_the_default_object(adapter):
    """边界变体的风险点：实例被顶满后，应答侧还在说布局缺省的那个对象。

    与上一条分开写是因为两者的失效方式不同：顶满由形态表的 ``oids`` 传播到
    应答侧，而缺省值不会 —— 少了那一条声明，只有边界变体会露馅。
    """
    op = Operation(op="bacnet.read_property_multiple", variant=Variant.BOUNDARY)
    boundary = adapter.build_response(op, CTX)
    normal = adapter.build_response(Operation(op="bacnet.read_property_multiple"), CTX)
    asked = framing.object_identifier(1, framing.MAX_OBJECT_INSTANCE).to_bytes(4, "big")
    assert asked in bytes(framing.parse_frame(boundary.payload)["params"])
    assert asked not in bytes(framing.parse_frame(normal.payload)["params"])

def test_simple_ack_carries_no_service_parameters(adapter):
    """写与设备管理的应答是简单应答：只有类型、Invoke ID、服务码三字节。"""
    for name in (
        "bacnet.write_property_real",
        "bacnet.write_property_state",
        "bacnet.device_communication_control",
        "bacnet.reinitialize_device",
    ):
        payload = adapter.build_response(Operation(op=name), CTX).payload
        parsed = framing.parse_frame(payload)
        assert parsed["apdu_type"] == framing.APDU_SIMPLE_ACK, name
        assert bytes(parsed["params"]) == b"", name
        assert parsed["body_offset"] == len(payload), name
        # 第三个字节回显被应答的服务码（真设备的形式，写 0 会被解成别的服务）
        assert parsed["service"] == adapter.build(Operation(op=name), CTX).metadata["service"]

def test_real_values_are_written_most_significant_byte_first(adapter):
    """⚠️ REAL 的端序不是风格问题。

    真设备写的 50.0 是 `42 48 00 00`（`bacnet-services.pcap` 第 3 帧，tshark 打
    `Present Value (real): 50`）；写成小端时帧结构全对、tshark 零告警，只是
    数值变成 2.59e-41 —— 最难发现的一类错帧。这条与 DNP3 的浮点测试**端序
    相反**，两边各自钉死才能防止照抄。
    """
    op = Operation(op="bacnet.write_property_real", params={"value": -12.5})
    request = bytes(framing.parse_frame(adapter.build(op, CTX).payload)["params"])
    # 参数次序：[0] oid + [1] 属性号 + <3> REAL + [4] 优先权 —— 取值在第 9..13 字节
    assert request[9:13] == struct.pack(">f", -12.5)
    assert request[9:13] != struct.pack("<f", -12.5)
    assert struct.unpack(">f", request[9:13])[0] == -12.5
    # 读取应答里的缺省值 50.0 也是同一端序
    answer = bytes(
        framing.parse_frame(
            adapter.build_response(Operation(op="bacnet.read_property"), CTX).payload
        )["params"]
    )
    assert answer.endswith(bytes.fromhex("3e44424800003f"))
    # 去掉尾部的闭标签 `3f` 与前头的 REAL 标签 `44`，那四字节才是取值
    assert struct.unpack(">f", answer[-5:-1])[0] == 50.0

def test_boundary_variant_uses_the_float_maximum_not_nan_bytes(adapter):
    """边界变体的浮点自己顶到量程上界，不是 0xFFFFFFFF（那是 NaN 的字节形）。

    浮点检查落在哪一侧随操作而变：读请求不带值（值在应答里），写应答是
    简单应答（值在请求里）—— 两处各查一半，合起来才是「两端都换算过」。
    """
    maximum = float(get_catalog("bacnet").get("bacnet.read_property").params["value"]["maximum"])
    encoded = framing.real_bytes(maximum)
    assert encoded == bytes.fromhex("447a0000")  # 1000.0
    for name, carrier in (
        ("bacnet.read_property", "response"),
        ("bacnet.write_property_real", "request"),
    ):
        op = Operation(op=name, variant=Variant.BOUNDARY)
        frames = {
            "request": adapter.build(op, CTX).payload,
            "response": adapter.build_response(op, CTX).payload,
        }
        bodies = {side: bytes(framing.parse_frame(payload)["params"]) for side, payload in frames.items()}
        assert encoded in bodies[carrier], f"{name} 的边界浮点没顶到量程上界"
        for side, body in bodies.items():
            assert b"\xff\xff\xff\xff" not in body, f"{name} 的{side}侧把浮点顶成了 NaN 的字节形"

def test_boundary_variant_raises_the_instance_but_not_the_type(adapter):
    """边界只顶实例号：类型顶到 1023 会得到一个 tshark 认不出名目的对象。"""
    params = bytes(
        framing.parse_frame(
            adapter.build(
                Operation(op="bacnet.read_property", variant=Variant.BOUNDARY), CTX
            ).payload
        )["params"]
    )
    object_type, instance = framing.split_object_identifier(int.from_bytes(params[1:5], "big"))
    assert object_type == 2  # 缺省的 analog-value
    assert instance == framing.MAX_OBJECT_INSTANCE

def test_boundary_variant_differs_from_normal_on_at_least_one_side(adapter):
    """每个边界样本都得真的动了字节，否则它只是白占一条覆盖条目。"""
    for entry in get_catalog("bacnet").operations.values():
        if "boundary" not in entry.variants:
            continue
        normal = (
            adapter.build(Operation(op=entry.name), CTX).payload,
            getattr(adapter.build_response(Operation(op=entry.name), CTX), "payload", None),
        )
        boundary = (
            adapter.build(Operation(op=entry.name, variant=Variant.BOUNDARY), CTX).payload,
            getattr(
                adapter.build_response(Operation(op=entry.name, variant=Variant.BOUNDARY), CTX),
                "payload",
                None,
            ),
        )
        assert normal != boundary, f"{entry.name} 的边界变体与正常变体逐字节相同"

def test_response_only_params_reach_the_boundary_variant(adapter):
    """⚠️ 只在应答侧出现的参数得由适配器补顶。

    Read-BDT 的请求没有载荷，端口号只在应答的 BDT 表项里 —— `_apply_boundary`
    只走请求布局，不补就会让这个操作的边界与正常两条样本完全相同。
    """
    normal = adapter.build_response(
        Operation(op="bacnet.read_broadcast_distribution_table"), CTX
    ).payload
    boundary = adapter.build_response(
        Operation(op="bacnet.read_broadcast_distribution_table", variant=Variant.BOUNDARY), CTX
    ).payload
    assert normal[8:10] == bytes.fromhex("bac0")  # 47808
    assert boundary[8:10] == b"\xff\xff"
    # 前 8 字节（BVLC 头 + 表项的 IP 地址）未动：被顶满的只有紧跟其后的端口
    assert normal[:8] == boundary[:8]

def test_rpm_property_numbers_match_the_answer_value_types(adapter):
    """三个属性号与应答的三个值槽一一对应（75 回 oid、85 / 22 回 REAL）。

    曾经这里用的是 objectName(77) 而应答回 REAL —— tshark 按 CHARACTER STRING
    解它，解出一个**空字符串**：无告警，但答非所问。
    """
    entry = get_catalog("bacnet").get("bacnet.read_property_multiple")
    assert (
        entry.params["property_1"]["default"],
        entry.params["property_2"]["default"],
        entry.params["property_3"]["default"],
    ) == (PROPERTY_OBJECT_IDENTIFIER, PROPERTY_PRESENT_VALUE, PROPERTY_COV_INCREMENT)
    request = bytes(
        framing.parse_frame(
            adapter.build(Operation(op="bacnet.read_property_multiple"), CTX).payload
        )["params"]
    )
    # 参数 = [0] oid + <1> 列表开标签 + 三个 [1] 属性号 + <1> 闭标签
    assert request[5:] == bytes.fromhex("1e") + bytes(
        [0x19, PROPERTY_OBJECT_IDENTIFIER, 0x19, PROPERTY_PRESENT_VALUE, 0x19, PROPERTY_COV_INCREMENT]
    ) + bytes.fromhex("1f")

@pytest.mark.parametrize(
    "name,error_class,error_code",
    [
        ("bacnet.read_property", 2, 32),  # property / unknown-property（真帧同族）
        ("bacnet.read_property_array", 2, 32),
        ("bacnet.read_property_multiple", 2, 32),
        ("bacnet.write_property_real", 4, 40),  # security / write-access-denied
        ("bacnet.write_property_state", 4, 40),
        ("bacnet.device_communication_control", 5, 26),  # services / password-failure
        ("bacnet.reinitialize_device", 5, 26),
    ],
)
def test_error_pdu_uses_the_operation_error_pair(adapter, name, error_class, error_code):
    """错误对按操作取 —— 「读一个不存在的属性」与「口令不对」不是同一个错。"""
    op = Operation(op=name, variant=Variant.EXCEPTION)
    frame = adapter.build_response(op, CTX)
    assert frame.metadata["is_exception"] is True
    parsed = framing.parse_frame(frame.payload)
    assert parsed["apdu_type"] == framing.APDU_ERROR
    assert parsed["error_class"] == error_class, name
    assert parsed["error_code"] == error_code, name
    # 两个码都是应用标签 9 的 1 字节 Enumerated（真帧的形式）
    assert bytes(parsed["params"]) == bytes([0x91, error_class, 0x91, error_code])
    assert adapter.build(op, CTX).metadata["exception_code"] == error_code
    # 错误应答回显被拒绝的那个服务码，否则配对不上请求
    assert parsed["service"] == adapter.build(Operation(op=name), CTX).metadata["service"]

def test_exception_requests_are_untouched(adapter):
    """BACnet 的异常是**应答侧**的事：请求侧一个字节都不该变。"""
    for entry in get_catalog("bacnet").operations.values():
        if "exception" not in entry.variants:
            continue
        normal = adapter.build(Operation(op=entry.name), CTX).payload
        exception = adapter.build(Operation(op=entry.name, variant=Variant.EXCEPTION), CTX).payload
        if entry.name == "bacnet.bvlc_result":
            # 这条报文根本没有应答，非 0 结果码只能写在它自己那一条里
            assert exception != normal
            assert exception == bytes.fromhex("810000060010")
            continue
        assert normal == exception, entry.name

def test_link_management_exceptions_are_bvlc_results(adapter):
    """链路管理报文没有 APDU，异常形式是一条 BVLC-Result 带 NAK 结果码。"""
    register = adapter.build_response(
        Operation(op="bacnet.register_foreign_node", variant=Variant.EXCEPTION), CTX
    ).payload
    assert register == bytes.fromhex("810000060030")
    read_bdt = adapter.build_response(
        Operation(op="bacnet.read_broadcast_distribution_table", variant=Variant.EXCEPTION), CTX
    ).payload
    # Read-BDT-Ack 的载荷是表项、没有结果码字段可写非 0 —— 整个换成 BVLC-Result
    assert read_bdt == bytes.fromhex("810000060020")
    assert framing.parse_frame(read_bdt)["bvlc_function"] == framing.BVLC_RESULT
    for payload in (register, read_bdt):
        assert framing.parse_frame(payload)["has_npdu"] is False

def test_unconfirmed_services_never_answer_with_an_error(adapter):
    """⚠️ 非确认服务硬配异常也不产帧。

    没有 Invoke ID 就没有可以拒绝的请求；造一条 Error PDU 会被 tshark 报成
    「应答找不到对应的请求」，是一条自造的异常帧。请求侧照旧正常组帧，
    只有 metadata 记下这次请求了异常变体。
    """
    for name in (
        "bacnet.who_is",
        "bacnet.i_am",
        "bacnet.who_has",
        "bacnet.i_have",
        "bacnet.distribute_broadcast_to_network",
        "bacnet.forwarded_npdu",
    ):
        op = Operation(op=name, variant=Variant.EXCEPTION)
        assert adapter.build_response(op, CTX) is None, name
        frame = adapter.build(op, CTX)
        assert frame.metadata["is_exception"] is True, name
        assert frame.payload == adapter.build(Operation(op=name), CTX).payload, name

def test_malformed_corrupts_only_the_bvlc_length(adapter):
    """畸形变体只把 BVLC 长度改大 8，其余一字节不动。

    BACnet/IP 的载荷没有 CRC 可坏，长度是这一层唯一的分帧依据；改**大**
    而不是改小，是为了不让截断伪装成「帧变短了」。
    """
    normal = adapter.build(Operation(op="bacnet.read_property"), CTX).payload
    broken = adapter.build(
        Operation(op="bacnet.read_property", variant=Variant.MALFORMED), CTX
    ).payload
    assert broken[4:] == normal[4:]
    assert broken[2:4] != normal[2:4]
    assert struct.unpack(">H", broken[2:4])[0] == len(normal) + 8
    assert struct.unpack(">H", broken[2:4])[0] > len(broken)
    with pytest.raises(ValueError, match="BVLC 长度字段与帧内容不符"):
        framing.parse_frame(broken)

def test_malformed_has_no_response_and_is_flagged(adapter):
    for entry in get_catalog("bacnet").operations.values():
        op = Operation(op=entry.name, variant=Variant.MALFORMED)
        assert adapter.build_response(op, CTX) is None, entry.name
        frame = adapter.build(op, CTX)
        assert frame.metadata["malformed"] is True, entry.name
        assert frame.metadata["is_exception"] is False, entry.name

def test_malformed_length_is_capped_at_two_bytes():
    """长度字段只有 2 字节：封顶而不是回绕，回绕会把撒谎变成「帧变短了」。"""
    assert _corrupt_bvlc_length(bytes.fromhex("810affffff0104"))[2:4] == b"\xff\xff"

def test_the_adapter_is_registered(adapter):
    assert isinstance(get_adapter("bacnet"), BacnetAdapter)
    assert adapter.name == "bacnet"
    for method in ("build", "build_response", "inspect"):
        assert callable(getattr(adapter, method)), method
    assert set(adapter.operations) == set(get_catalog("bacnet").operations)
    assert get_catalog("bacnet").transports == ("udp",)

def test_operation_specs_expose_layout_and_variants(adapter):
    """`OperationSpec` 是 Web 目录页与预览的数据源：布局名要能解析回布局。"""
    spec = adapter.operations["bacnet.read_property"]
    assert spec.name == "bacnet.read_property"
    assert spec.summary
    layout = get_layout(spec.layout)
    assert layout.request and layout.response
    assert spec.variants == ("normal", "boundary", "exception")
    assert "object_instance" in spec.params_schema

def test_inspect_reads_back_the_built_frame(adapter):
    """预览走的是同一个解析器：应答里的 4 字节要能显示成那个十进制数。"""
    payload = adapter.build_response(Operation(op="bacnet.read_property"), CTX).payload
    view = adapter.inspect("bacnet.read_property", payload, CTX, "response")
    assert not view.summary.startswith("解析失败")
    assert any("= 50" in field.value for field in view.fields)
    broken = adapter.build(
        Operation(op="bacnet.read_property", variant=Variant.MALFORMED), CTX
    ).payload
    assert adapter.inspect("bacnet.read_property", broken, CTX, "request").summary.startswith(
        "解析失败"
    )


# ================= 源：tests/test_bacnet_inspect.py =================

@pytest.fixture(scope='module')
def adapter_bacnet_inspect():
    return load_bacnet_adapter()

@pytest.fixture(scope="module")
def ctx() -> BuildContext:
    return BuildContext()

def _fields(view) -> dict[str, str]:
    return {field.name: field.value for field in view.fields}

def _preview(adapter_bacnet_inspect, ctx, op: str, direction: str, variant: str | None=None, **params):
    """按「生成 → 解析」的原路走一遍，返回 FrameView。"""
    operation = Operation(op=op, variant=Variant(variant), params=params) if variant else Operation(op=op, params=params)
    frame = adapter_bacnet_inspect.build(operation, ctx) if direction == 'request' else adapter_bacnet_inspect.build_response(operation, ctx)
    assert frame is not None
    return adapter_bacnet_inspect.inspect(op, frame.payload, ctx, direction)

def test_confirmed_request_shows_all_four_layers(adapter_bacnet_inspect, ctx):
    view = _preview(adapter_bacnet_inspect, ctx, 'bacnet.read_property', 'request')
    assert view.summary == 'BACnet readProperty'
    fields = _fields(view)
    assert fields['BVLC 功能'] == '0x0A Original-Unicast-NPDU'
    assert fields['NPDU 版本'] == '1'
    assert fields['NPDU 控制'] == '0x04（期望应答、无地址说明符）'
    assert fields['APDU 类型'] == 'Confirmed-REQ'
    assert fields['服务'] == '12 readProperty'
    assert fields['Invoke ID'] == '0'
    assert fields['obj_tag'] == '12'
    assert fields['oid'] == '类型 2 / 实例 1'
    assert (fields['prop_tag'], fields['property_id']) == ('25', '85')
    assert view.is_exception is False

def test_bvlc_length_equals_the_datagram(adapter_bacnet_inspect, ctx):
    """预览里的长度行就是 BVLC 的第 2-3 字节，也是这一层唯一的分帧依据。"""
    view = _preview(adapter_bacnet_inspect, ctx, 'bacnet.write_property_real', 'request')
    frame = adapter_bacnet_inspect.build(Operation(op='bacnet.write_property_real'), ctx)
    assert _fields(view)['BVLC 长度'] == str(len(frame.payload))

def test_complex_ack_echoes_the_request_and_shows_the_real_value(adapter_bacnet_inspect, ctx):
    view = _preview(adapter_bacnet_inspect, ctx, 'bacnet.read_property', 'response')
    fields = _fields(view)
    assert fields['APDU 类型'] == 'Complex-ACK'
    assert fields['NPDU 控制'] == '0x00（无地址说明符）'
    assert fields['real_tag'] == '68'
    assert fields['value'] == '42 48 00 00 = 50'
    assert (fields['val_open'], fields['val_close']) == ('62', '63')

def test_simple_ack_has_no_service_parameters(adapter_bacnet_inspect, ctx):
    """⚠️ 简单应答没有参数 —— 不能因为布局里有请求字段就报「解析失败」。

    writeProperty 的正常应答就是 `20 | invoke | 服务码` 三个字节，那一侧的
    布局是空的；拿请求布局去解它会得到一句假错。
    """
    view = _preview(adapter_bacnet_inspect, ctx, 'bacnet.write_property_real', 'response')
    fields = _fields(view)
    assert fields['APDU 类型'] == 'Simple-ACK'
    assert view.summary == 'BACnet writeProperty'
    assert '字段解析失败' not in view.summary
    assert not {'obj_tag', 'oid', 'value'} & set(fields)

def test_simple_ack_echoes_the_answered_service_code(adapter_bacnet_inspect, ctx):
    """简单应答第三个字节写的是**被应答的服务码**（真设备的行为）。

    tshark 据此念服务名：写成 0 会被解成 `acknowledgeAlarm`。
    """
    for op, expected in (('bacnet.device_communication_control', '17 deviceCommunicationControl'), ('bacnet.reinitialize_device', '20 reinitializeDevice')):
        fields = _fields(_preview(adapter_bacnet_inspect, ctx, op, 'response'))
        assert fields['服务'] == expected, op

def test_unconfirmed_request_names_are_the_other_table(adapter_bacnet_inspect, ctx):
    """⚠️ 同一个数字在非确认侧是另一个服务：8 在确认侧是 addListElement。"""
    fields = _fields(_preview(adapter_bacnet_inspect, ctx, 'bacnet.who_is', 'request'))
    assert fields['服务'] == '8 who-Is'
    assert fields['APDU 类型'] == 'Unconfirmed-REQ'
    assert fields['BVLC 功能'] == '0x0B Original-Broadcast-NPDU'
    assert 'Invoke ID' not in fields
    assert '最大 APDU 尺寸' not in fields
    assert CONFIRMED_SERVICE_NAMES[8] == 'addListElement'

def test_object_identifier_display_follows_the_tag_not_the_field_name(adapter_bacnet_inspect, ctx):
    """readPropertyMultiple 应答里的对象标识符字段名叫 `value_1`，仍要拆开。

    依据是它前面的标签字节（0xC4），不是布局里的写法。按名字判的话这一行
    会变成 `4194405` —— 与 tshark 的 `analog-output, 101` 完全不同名。
    """
    fields = _fields(_preview(adapter_bacnet_inspect, ctx, 'bacnet.read_property_multiple', 'response'))
    assert fields['value_tag_1'] == '196'
    assert fields['value_1'] == '类型 1 / 实例 101'
    assert fields['value_2'] == '42 48 00 00 = 50'
    assert fields['value_3'] == '41 ac 00 00 = 21.5'

def test_oid_and_real_tag_constants_match_the_layouts():
    """预览自己写的那两个标签字节必须与布局层同源，否则两处显示会分叉。"""
    assert bacnet_inspect._REAL_TAG == layouts.TAG_REAL
    assert set(bacnet_inspect._OID_TAGS) == {
        layouts.TAG_OBJECT_ID,
        layouts.TAG_UINT32_2,
        layouts.TAG_APP_OBJECT_ID,
    }

def test_enum_and_unsigned_values_stay_plain_decimals(adapter_bacnet_inspect, ctx):
    """非 oid、非 REAL 的整数不打折：0x91 的 Enumerated 与 0x22 的 UNSIGNED。"""
    fields = _fields(_preview(adapter_bacnet_inspect, ctx, 'bacnet.i_am', 'request'))
    assert fields['segmentation'] == '0'
    assert (fields['maxapdu_tag'], fields['max_apdu_length']) == ('34', '480')
    assert (fields['seg_tag'], fields['vendor_tag']) == ('145', '34')
    assert fields['vendor'] == '260'

def test_character_string_is_shown_as_hex_bytes(adapter_bacnet_inspect, ctx):
    """变长字符串不猜内容：给出字节，长度字段与标签各归一行。"""
    fields = _fields(_preview(adapter_bacnet_inspect, ctx, 'bacnet.i_have', 'request'))
    assert fields['name_tag'] == '117'
    assert fields['name_length'] == '7'
    assert fields['name_encoding'] == '0'
    assert fields['name'] == '50 55 4d 50 2d 31'

def test_boundary_variant_reaches_the_instance_ceiling(adapter_bacnet_inspect, ctx):
    """边界变体顶的是实例号（类型号顶满会得到 tshark 认不出的对象）。"""
    fields = _fields(_preview(adapter_bacnet_inspect, ctx, 'bacnet.read_property', 'request', 'boundary'))
    assert fields['oid'] == '类型 2 / 实例 4194303'

def test_routed_npdu_shows_destination_network_and_hop(adapter_bacnet_inspect, ctx):
    view = _preview(adapter_bacnet_inspect, ctx, 'bacnet.distribute_broadcast_to_network', 'request')
    fields = _fields(view)
    assert fields['NPDU 控制'] == '0x20（带目标网络）'
    assert fields['目标网络'] == '65535（0xFFFF=全局广播）'
    assert fields['Hop Count'] == '255'
    assert '源网络' not in fields

def test_forwarded_frame_shows_the_original_broadcast_address(adapter_bacnet_inspect, ctx):
    view = _preview(adapter_bacnet_inspect, ctx, 'bacnet.forwarded_npdu', 'request')
    fields = _fields(view)
    assert fields['BVLC 功能'] == '0x04 Forwarded-NPDU'
    assert fields['原始广播地址'] == '10.0.1.10:47808'
    assert fields['目标网络'].startswith('65535')

def test_source_routed_real_frame_shows_both_specifiers():
    """真帧的路由形式（control 0x0C = 源说明符 + 期望应答）必须拆得开。

    这一帧出自 `emrek/BacNET`（互联网路由器发的 readProperty），它不是本仓
    发出去的任何形式 —— 只认自己发的形式会让「对拍」退化成自证。
    """
    payload = bytes.fromhex("810a0015010c000d013d0203000c0c00000016196f")
    view = load_bacnet_adapter().inspect("bacnet.read_property", payload, BuildContext(), "request")
    fields = _fields(view)
    assert fields["NPDU 控制"] == "0x0C（期望应答、带源网络）"
    assert fields["源网络"] == "13 / 地址 3d"
    # 没有 DNET 就没有 Hop Count（Hop 是目标说明符的尾字节，不是固定位置）
    assert "目标网络" not in fields
    assert "Hop Count" not in fields
    assert fields["APDU 类型"] == "Confirmed-REQ"
    assert fields["服务"] == "12 readProperty"
    assert fields["最大 APDU 尺寸"] == "0x03"
    assert fields["oid"] == "类型 0 / 实例 22"

def test_management_frame_has_no_apdu_layers(adapter_bacnet_inspect, ctx):
    """BVLC 0x05 / 0x02 / 0x00 之后直接是管理载荷，预览不该冒出 APDU 行。"""
    fields = _fields(_preview(adapter_bacnet_inspect, ctx, 'bacnet.register_foreign_node', 'request'))
    assert fields['BVLC 功能'] == '0x05 Register-Foreign-Device'
    assert fields['管理载荷'] == 'ea 60'
    assert fields['ttl'] == '60000'
    assert not {'APDU 类型', '服务', 'NPDU 控制'} & set(fields)

def test_register_foreign_answer_is_a_bvlc_result_with_code_zero(adapter_bacnet_inspect, ctx):
    """注册的回话是 BVLC-Result 0x0000 —— 名字与「不是异常」都要对。"""
    view = _preview(adapter_bacnet_inspect, ctx, 'bacnet.register_foreign_node', 'response')
    fields = _fields(view)
    assert fields['BVLC 功能'] == '0x00 BVLC-Result'
    assert fields['结果'] == '0x0000 Successful completion'
    assert view.summary == 'BACnet BVLC-Result Successful completion'
    assert view.is_exception is False and view.exception_code is None

def test_register_foreign_rejection_is_the_same_frame_with_a_nak(adapter_bacnet_inspect, ctx):
    view = _preview(adapter_bacnet_inspect, ctx, 'bacnet.register_foreign_node', 'response', 'exception')
    fields = _fields(view)
    assert fields['结果'] == '0x0030 Register-Foreign-Device NAK'
    assert view.is_exception is True
    assert view.exception_code == 48

def test_read_bdt_rejection_switches_the_whole_frame_type(adapter_bacnet_inspect, ctx):
    """Read-BDT 的拒绝不是「0x03 + 非 0 结果码」，而是整条换成 BVLC-Result。"""
    view = _preview(adapter_bacnet_inspect, ctx, 'bacnet.read_broadcast_distribution_table', 'response', 'exception')
    fields = _fields(view)
    assert fields['BVLC 功能'] == '0x00 BVLC-Result'
    assert fields['结果'] == '0x0020 Read-Broadcast-Distribution-Table NAK'
    assert view.is_exception is True

def test_read_bdt_ack_table_entry_is_ip_port_mask(adapter_bacnet_inspect, ctx):
    """⚠️ 表项按「地址 + 端口 + 掩码」显示：前面没有结果码。

    这一条钉的是本轮定的字节序 —— 带 result 前缀时 tshark 会把 `0000`
    当成地址头，Port 解成 1、Mask 解成 bac0ffff。
    """
    fields = _fields(_preview(adapter_bacnet_inspect, ctx, 'bacnet.read_broadcast_distribution_table', 'response'))
    assert fields['BVLC 功能'] == '0x03 Read-Broadcast-Distribution-Table-Ack'
    assert fields['bdt_ip'] == '192.168.0.1（c0 a8 00 01）'
    assert fields['bdt_port'] == '47808'
    assert fields['bdt_mask'] == '255.255.255.0（ff ff ff 00）'

def test_read_bdt_boundary_variant_moves_the_port(adapter_bacnet_inspect, ctx):
    """只在应答侧出现的参数也得被边界变体顶到 —— 否则白占一条覆盖条目。"""
    normal = _fields(_preview(adapter_bacnet_inspect, ctx, 'bacnet.read_broadcast_distribution_table', 'response'))
    edge = _fields(_preview(adapter_bacnet_inspect, ctx, 'bacnet.read_broadcast_distribution_table', 'response', 'boundary'))
    assert (normal['bdt_port'], edge['bdt_port']) == ('47808', '65535')

def test_bvlc_result_operation_is_not_an_exception_when_accepted(adapter_bacnet_inspect, ctx):
    view = _preview(adapter_bacnet_inspect, ctx, 'bacnet.bvlc_result', 'request')
    assert _fields(view)['结果'] == '0x0000 Successful completion'
    assert view.is_exception is False
    edge = _preview(adapter_bacnet_inspect, ctx, 'bacnet.bvlc_result', 'request', 'exception')
    assert edge.is_exception is True
    assert edge.exception_code == 16

def test_error_pdu_reports_class_and_code(adapter_bacnet_inspect, ctx):
    view = _preview(adapter_bacnet_inspect, ctx, 'bacnet.read_property', 'response', 'exception')
    fields = _fields(view)
    assert fields['APDU 类型'] == 'Error'
    assert fields['错误类'] == '2 property'
    assert fields['错误码'] == '32 unknown-property'
    assert view.is_exception is True
    assert view.exception_code == 32
    assert '字段解析失败' not in view.summary

def test_password_failure_pair_is_used_where_a_password_exists(adapter_bacnet_inspect, ctx):
    for op in ('bacnet.device_communication_control', 'bacnet.reinitialize_device'):
        fields = _fields(_preview(adapter_bacnet_inspect, ctx, op, 'response', 'exception'))
        assert (fields['错误类'], fields['错误码']) == ('5 services', '26 password-failure'), op

def test_written_property_denied_is_a_security_error(adapter_bacnet_inspect, ctx):
    fields = _fields(_preview(adapter_bacnet_inspect, ctx, 'bacnet.write_property_state', 'response', 'exception'))
    assert (fields['错误类'], fields['错误码']) == ('4 security', '40 write-access-denied')

def test_reject_pdu_shows_the_reason_without_a_service_field():
    """拒绝应答的第三个字节是拒绝原因，不是服务码（`build_reject` 的口径）。"""
    apdu = framing.build_reject(invoke_id=7, reason=4)
    payload = framing.build_frame(apdu, expecting_reply=False)
    view = load_bacnet_adapter().inspect("bacnet.read_property", payload, BuildContext(), "response")
    fields = _fields(view)
    assert fields["APDU 类型"] == "Reject"
    assert fields["拒绝原因"] == "4"
    assert view.is_exception is True and view.exception_code == 4
    assert "Invoke ID" in fields

def test_segment_ack_is_named_without_a_service_choice():
    """路由器抓包里的分段确认只说「这一段的序号是 N」，没有服务码可念。"""
    apdu = bytes([framing.APDU_SEGMENT_ACK, 0x03, 0x02])
    payload = framing.build_frame(apdu, expecting_reply=False)
    view = load_bacnet_adapter().inspect("bacnet.read_property", payload, BuildContext(), "response")
    fields = _fields(view)
    assert view.summary == "BACnet Segment-ACK"
    assert fields["序列号"] == "2"
    assert "服务" not in fields

def test_error_pdu_with_unexpected_tag_form_is_not_faked(adapter_bacnet_inspect, ctx):
    """⚠️ 解不出的错误码显示为空，而不是编一个 0 假装解出来了。

    错误应答的两个枚举有固定形式（`91 xx 91 yy`）；形式不对时
    `parse_frame` 返回 (None, None)，预览既不给错误类也不标异常 ——
    工具不能把「读不懂」报成「没有错」。
    """
    apdu = bytes([framing.APDU_ERROR, 1, 12, 0, 0, 0, 0])
    payload = framing.build_frame(apdu, expecting_reply=False)
    view = adapter_bacnet_inspect.inspect('bacnet.read_property', payload, BuildContext(), 'response')
    fields = _fields(view)
    assert '错误类' not in fields and '错误码' not in fields
    assert view.is_exception is False and view.exception_code is None

def test_service_name_tables_are_the_two_numberings():
    """确认与非确认各一张表，条目数与 tshark 解得出的范围一致。"""
    assert CONFIRMED_SERVICE_NAMES[12] == "readProperty"
    assert CONFIRMED_SERVICE_NAMES[14] == "readPropertyMultiple"
    assert CONFIRMED_SERVICE_NAMES[15] == "writeProperty"
    assert UNCONFIRMED_SERVICE_NAMES[0] == "i-Am"
    assert UNCONFIRMED_SERVICE_NAMES[8] == "who-Is"
    # 确认侧 0..31 连续，非确认侧只到 14（15 起 tshark 报 unknown service）
    assert sorted(CONFIRMED_SERVICE_NAMES) == list(range(32))
    assert sorted(UNCONFIRMED_SERVICE_NAMES) == list(range(15))

def test_error_code_table_stops_where_the_abort_enum_starts():
    """⚠️ 错误码表不收 51 及以上：那几个在 tshark 里属于 Abort/Reject 的另一套枚举。

    混进来会让拒绝应答的原因号被念成错误码名，两套编号互相污染。
    """
    assert max(ERROR_CODE_NAMES) < 51
    assert len(ERROR_CLASS_NAMES) == 8
    assert ERROR_CLASS_NAMES == {
        0: "device",
        1: "object",
        2: "property",
        3: "resources",
        4: "security",
        5: "services",
        6: "vt",
        7: "communication",
    }
    assert set(APDU_TYPE_NAMES) == {
        framing.APDU_CONFIRMED,
        framing.APDU_UNCONFIRMED,
        framing.APDU_SIMPLE_ACK,
        framing.APDU_COMPLEX_ACK,
        framing.APDU_SEGMENT_ACK,
        framing.APDU_ERROR,
        framing.APDU_REJECT,
    }

def test_malformed_variant_degrades_to_a_parse_failure(adapter_bacnet_inspect, ctx):
    """畸形变体坏的是 BVLC 长度 —— 预览必须报「解不出」而不是硬解。"""
    view = _preview(adapter_bacnet_inspect, ctx, 'bacnet.read_property', 'request', 'malformed')
    assert view.summary.startswith('解析失败：')
    assert '长度字段与帧内容不符' in view.summary
    assert view.is_exception is False

@pytest.mark.parametrize('payload', [b'', b'\x81', b'\x81\n\x00\x04', b'\x81\xfe\x00\x06\x00\x00', b'\x00\n\x00\x06\x01\x04\x10', b'\x81\n\x00\x07\x01\x04\xee\x10\x05\x00\x0c', bytes.fromhex('810a000e0180' + '00' * 8)])
def test_unparsable_frames_return_a_view_instead_of_raising(adapter_bacnet_inspect, ctx, payload):
    """畸形帧与别的协议的帧都是数据集的一部分 —— 这一层只降级、不抛错。"""
    view = adapter_bacnet_inspect.inspect('bacnet.read_property', payload, ctx, 'request')
    assert view.summary.startswith('解析失败：')
    assert view.fields == ()

def test_every_operation_previews_without_a_parse_failure(adapter_bacnet_inspect, ctx):
    """16 个操作 × 各自变体 × 两侧：预览里不许出现「解析失败」或「字段解析失败」。

    自洽性的最低要求 —— 生成器自己发的帧自己解不出，数据集就没法核对。
    """
    catalog = get_catalog('bacnet')
    for name, entry in catalog.operations.items():
        for variant in entry.variants:
            if variant == 'malformed':
                continue
            for direction in ('request', 'response'):
                operation = Operation(op=name, variant=Variant(variant))
                frame = adapter_bacnet_inspect.build(operation, ctx) if direction == 'request' else adapter_bacnet_inspect.build_response(operation, ctx)
                if frame is None:
                    continue
                view = adapter_bacnet_inspect.inspect(name, frame.payload, ctx, direction)
                assert not view.summary.startswith('解析失败'), (name, variant, direction)
                assert '字段解析失败' not in view.summary, (name, variant, direction)
