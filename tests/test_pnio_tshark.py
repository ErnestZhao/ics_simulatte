"""PROFINET IO 真样本 & tshark 交叉验证：parser_consistency / real_captures。"""

from __future__ import annotations

import re
import shutil
import subprocess
import uuid
import pytest
from pathlib import Path
from scapy.all import Ether, IP, UDP, Raw, wrpcap, Dot1Q, rdpcap
from icsgen.protocols.base import BuildContext
from icsgen.protocols.pnio import dcp, rpc, rt
from icsgen.protocols.pnio.adapter import load_pnio_adapter
from icsgen.protocols.pnio.layouts import LAYER_DCP, LAYER_RPC, LAYER_RT, get_layout
from icsgen.protocols.registry import get_catalog
from icsgen.spec.model import Operation, Variant


# ================= 源：tests/test_pnio_parser_consistency.py =================

PNIO_ETHER_TYPE = 0x8892

RPC_PORT = 34964

MAC_CTRL = "02:00:00:00:00:01"

MAC_DEV = "02:00:00:00:00:02"

IP_CTRL = "192.168.1.30"

IP_DEV = "192.168.1.40"

#: tshark `-E separator=` 用 ASCII Unit Separator，任何字段值里都不会出现
_SEP = "\x1f"

#: 二层 tshark 侧要抽的字段 —— RT 循环 + DCP + 分片 / 报警 / PTCP 并集，一次跑完
_L2_FIELDS = [
    "pn_rt.frame_id",
    "pn_rt.cycle_counter",
    "pn_rt.ds",
    "pn_rt.transfer_status",
    "pn_dcp.service_id",
    "pn_dcp.service_type",
    "pn_dcp.xid",
    "pn_dcp.data_length",
    # P5 Task 4：分片（FRAG_PDU）字段级交叉
    "pn_rt.frag_data_length",
    "pn_rt.frag_status.more_follows",
    "pn_rt.frag_status.error",
    "pn_rt.frag_status.fragment_number",
    # P5 Task 4：报警（PN-RTA）头部四字段（Data / ACK 都可观测）
    "pn_io.alarm_dst_endpoint",
    "pn_io.alarm_src_endpoint",
    "pn_io.send_seq_num",
    "pn_io.ack_seq_num",
    # P5 Task 4：PTCP 时钟同步 sequence_id（P5-F4 订正：PTCP 有可读字段）
    "pn_ptcp.sequence_id",
]

#: tshark 字段名 → 我们 dict 里的键
_L2_MAP = {
    "pn_rt.frame_id": "frame_id",
    "pn_rt.cycle_counter": "cycle_counter",
    "pn_rt.ds": "data_status",
    "pn_rt.transfer_status": "transfer_status",
    "pn_dcp.service_id": "service_id",
    "pn_dcp.service_type": "service_type",
    "pn_dcp.xid": "xid",
    "pn_dcp.data_length": "data_length",
    "pn_rt.frag_data_length": "frag_data_length",
    "pn_rt.frag_status.more_follows": "more_follows",
    "pn_rt.frag_status.error": "frag_error",
    "pn_rt.frag_status.fragment_number": "fragment_number",
    "pn_io.alarm_dst_endpoint": "alarm_dst_endpoint",
    "pn_io.alarm_src_endpoint": "alarm_src_endpoint",
    "pn_io.send_seq_num": "alarm_send_seq",
    "pn_io.ack_seq_num": "alarm_ack_seq",
    "pn_ptcp.sequence_id": "ptcp_sequence_id",
}

#: UDP / RPC 层要抽的字段
_RPC_FIELDS = [
    "dcerpc.ver",
    "dcerpc.pkt_type",
    "dcerpc.opnum",
    "dcerpc.dg_frag_len",
    # P5 Task 3：IOConnect 顶层两字段的「跨协议间接观察」（尾巴 #3）——
    # PROFINET 无专属字段，但通用 DCE/RPC 层可读 sequence / object 槽。
    "dcerpc.dg_seqnum",
    "dcerpc.obj_id",
    "pn_io.seq_number",
    "pn_io.api",
    "pn_io.slot_nr",
    "pn_io.subslot_nr",
    "pn_io.index",
    "pn_io.record_data_length",
]

_RPC_MAP = {
    "dcerpc.ver": "rpc_vers",
    "dcerpc.pkt_type": "ptype",
    "dcerpc.opnum": "opnum",
    "dcerpc.dg_frag_len": "fragment_length",
    "dcerpc.dg_seqnum": "sequence_number",
    "dcerpc.obj_id": "object_id",
    "pn_io.seq_number": "seq_number",
    "pn_io.api": "api",
    "pn_io.slot_nr": "slot_nr",
    "pn_io.subslot_nr": "subslot_nr",
    "pn_io.index": "index",
    "pn_io.record_data_length": "record_data_length",
}

pytestmark = pytest.mark.skipif(
    shutil.which("tshark") is None,
    reason="CI 无 tshark —— 由 test_pnio_end_to_end 的自洽断言兜底（尾巴 #2）",
)

@pytest.fixture(scope="module")
def adapter():
    return load_pnio_adapter()

@pytest.fixture(scope="module")
def catalog():
    return get_catalog("pnio")

def _build_pair(adapter, entry, variant: str):
    """一次 (op, variant) 的 (请求帧, 应答帧或 None)。"""
    op = Operation(op=entry.name, variant=Variant(variant))
    request = adapter.build(op, BuildContext()).payload
    response = adapter.build_response(op, BuildContext())
    return request, (response.payload if response is not None else None)

def _layer_of(entry):
    return get_layout(entry.layout).layer

def _collect_l2(adapter, catalog):
    """二层 op × variant → [(name, variant, entry, request_bytes)]。"""
    out = []
    for entry in catalog.operations.values():
        if "l2" not in entry.transports:
            continue
        for variant in entry.variants:
            req, _ = _build_pair(adapter, entry, variant)
            out.append((entry.name, variant, entry, req))
    return out

def _collect_rpc(adapter, catalog):
    """UDP 上的 RPC 事务 → [(name, variant, entry, req, resp_or_None)]。

    ⚠️ 排除 `rt_class_udp`（udp 传输但布局是 RT，tshark 在 UDP 34964 上
    没 pn_rt 分派，本测试拿不到它的 `pn_rt.frame_id`）。
    """
    out = []
    for entry in catalog.operations.values():
        if "udp" not in entry.transports or _layer_of(entry) != LAYER_RPC:
            continue
        for variant in entry.variants:
            req, resp = _build_pair(adapter, entry, variant)
            out.append((entry.name, variant, entry, req, resp))
    return out

def _write_l2_pcap(path: Path, requests: list[bytes]) -> None:
    packets = [
        Ether(src=MAC_CTRL, dst=MAC_DEV, type=PNIO_ETHER_TYPE) / Raw(load=p)
        for p in requests
    ]
    wrpcap(str(path), packets)

def _write_rpc_pcap(path: Path, transactions: list[tuple[bytes, bytes | None]]) -> None:
    """事务配对：请求紧跟响应、共用 sport、事务间换 sport。

    与 `test_pnio_end_to_end._write_udp_pcap` 同一份口径 —— tshark 的
    DCE/RPC 靠启发式认 UDP 34964 上的 PN-IO；请求与响应必须成对、方向相反、
    独占端口对才能被配为一次调用。
    """
    packets: list = []
    for i, (req, resp) in enumerate(transactions):
        sport = 40000 + i
        packets.append(
            Ether(src=MAC_CTRL, dst=MAC_DEV)
            / IP(src=IP_CTRL, dst=IP_DEV)
            / UDP(sport=sport, dport=RPC_PORT)
            / Raw(load=req)
        )
        if resp is not None:
            packets.append(
                Ether(src=MAC_DEV, dst=MAC_CTRL)
                / IP(src=IP_DEV, dst=IP_CTRL)
                / UDP(sport=RPC_PORT, dport=sport)
                / Raw(load=resp)
            )
    wrpcap(str(path), packets)

def _run_tshark_fields(pcap: Path, fields: list[str]) -> dict[int, dict[str, str]]:
    """跑 `tshark -T fields`，返回 {frame_number → {field_name: 首值原样}}。

    `-E occurrence=f` 保证多值字段（块序列里的多个 block）同一 frame 只取
    一次，一行一帧。
    """
    args = [
        "tshark",
        "-r",
        str(pcap),
        "-T",
        "fields",
        "-E",
        f"separator={_SEP}",
        "-E",
        "occurrence=f",
        "-e",
        "frame.number",
    ]
    for f in fields:
        args += ["-e", f]
    result = subprocess.run(args, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    out: dict[int, dict[str, str]] = {}
    for line in result.stdout.splitlines():
        parts = line.split(_SEP)
        if not parts or not parts[0]:
            continue
        try:
            num = int(parts[0])
        except ValueError:
            continue
        if num in out:  # 只保留每组首行 —— occurrence=f 已经限死，这里是防御性的
            continue
        out[num] = dict(zip(fields, parts[1:]))
    return out

def _norm_int(value: str) -> int | None:
    """tshark 输出可能是 `256`（BASE_DEC）、`0x00000000`（BASE_HEX）、或空
    —— 统一归到 int；空或解析不出返回 None（表示 tshark 没解出这个字段）。
    """
    s = (value or "").strip()
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None

_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")

def _norm_field(value: str) -> int | None:
    """归一化 tshark 的字段值：整数或 UUID 串都折成 int；解不出返回 None。

    P5 Task 3 需要比 `dcerpc.obj_id`（tshark 给 `dea00000-6c97-…-…` 形式的
    UUID 串）—— `_norm_int` 对它会返回 None（跳过），这里把它转成 128-bit int
    后才能与 `_our_rpc_fields` 里的 `object_id`（int）对齐。
    """
    s = (value or "").strip()
    if not s:
        return None
    if _UUID_RE.fullmatch(s):
        return int(s.replace("-", ""), 16)
    return _norm_int(s)

def _peek_rw_block(stub_body: bytes) -> dict[str, int] | None:
    """从 RPC body 块序列里找首个 IOD 读写块（type 0x0008 / 0x0009）的字段。

    块内布局（**大端**）：`seq(2) | ARUUID(16) | API(4) | Slot(2) | Subslot(2)
    | padding(2) | Index(2) | recordDataLength(4) | RWPadding(24)` —— 与
    `server._parse_rw_block` / `adapter._io_rw_body` 同一份事实源。

    读写请求才有 rw 块；Connect / Release / Control 请求与所有响应的 body
    装的是 AR Res / IOCR Res / Control Res → 返回 None。
    """
    for blk in rpc._split_blocks(stub_body):
        if blk["block_type"] in (0x0008, 0x0009):
            inner = blk["body"]
            if len(inner) < 34:
                continue
            return {
                "seq_number": int.from_bytes(inner[0:2], "big"),
                "api": int.from_bytes(inner[18:22], "big"),
                "slot_nr": int.from_bytes(inner[22:24], "big"),
                "subslot_nr": int.from_bytes(inner[24:26], "big"),
                "index": int.from_bytes(inner[28:30], "big"),
                "record_data_length": int.from_bytes(inner[30:34], "big"),
            }
    return None

def _our_l2_fields(entry, payload: bytes) -> dict[str, int]:
    """从一条二层帧抽「我们的 inspector 应看到的字段字典」。

    分派口径：
      · LAYER_DCP：解外层 frame_id + `parse_dcp_header`；
      · LAYER_RT 循环（RTC1 / RTC3）：`parse_rt_frame` 抽 frame_id /
        cycle_counter / data_status / transfer_status；
      · LAYER_RT 分片（P5 Task 4）：`parse_rt_frag_frame` 抽 frag_data_length /
        more_follows / error / fragment_number；
      · LAYER_RT 报警（P5 Task 4）：`parse_rt_alarm_frame` 抽 RTA 头部
        dst_ep / src_ep / send_seq / ack_seq；
      · LAYER_RT PTCP（P5 Task 4）：`parse_ptcp_frame` 抽 sequence_id；
      · 帧太短（不够该类别的最小头）或未识别类别 → 只回 frame_id。
    """
    if len(payload) < 2:
        return {}
    fid = int.from_bytes(payload[:2], "big")
    layer = _layer_of(entry)
    if layer == LAYER_DCP:
        header = dcp.parse_dcp_header(payload[2:])
        return {
            "frame_id": fid,
            "service_id": header["service_id"],
            "service_type": header["service_type"],
            "xid": header["xid"],
            "data_length": header["data_length"],
        }
    if layer == LAYER_RT:
        cls = rt.frame_id_class(fid)
        if cls in ("RT_CLASS_1", "RT_CLASS_3") and len(payload) >= 7:
            parsed = rt.parse_rt_frame(payload)
            return {
                "frame_id": parsed["frame_id"],
                "cycle_counter": parsed["cycle_counter"],
                "data_status": parsed["data_status"],
                "transfer_status": parsed["transfer_status"],
            }
        if cls == "FRAGMENTATION" and len(payload) >= 4:
            parsed = rt.parse_rt_frag_frame(payload)
            return {
                "frame_id": parsed["frame_id"],
                "frag_data_length": parsed["frag_data_length"],
                "more_follows": int(parsed["more_follows"]),
                "frag_error": int(parsed["error"]),
                "fragment_number": parsed["fragment_number"],
            }
        if cls == "ALARM" and len(payload) >= 14:
            parsed = rt.parse_rt_alarm_frame(payload)
            return {
                "frame_id": parsed["frame_id"],
                "alarm_dst_endpoint": parsed["dst_ep"],
                "alarm_src_endpoint": parsed["src_ep"],
                "alarm_send_seq": parsed["send_seq"],
                "alarm_ack_seq": parsed["ack_seq"],
            }
        if cls == "PTCP" and len(payload) >= 16:
            parsed = rt.parse_ptcp_frame(payload)
            return {
                "frame_id": parsed["frame_id"],
                "ptcp_sequence_id": parsed["sequence_id"],
            }
        return {"frame_id": fid}
    return {}

def _our_rpc_fields(payload: bytes) -> dict[str, int]:
    """从一条 RPC 帧抽「我们的 inspector 应看到的字段字典」。

    P5 Task 3：额外回 `sequence_number`（头里的 sequence 槽）与
    `object_id`（头里的 object UUID 槽，转 128-bit int）—— 让 IOConnect 顶层
    两字段能被通用 DCE/RPC 层的 `dcerpc.dg_seqnum` / `dcerpc.obj_id` 间接观察。
    """
    stub = rpc.parse_dce_rpc_stub(payload)
    out = {
        "rpc_vers": stub["rpc_vers"],
        "ptype": stub["ptype"],
        "opnum": stub["opnum"],
        "fragment_length": stub["fragment_length"],
        "sequence_number": stub["sequence_number"],
        "object_id": uuid.UUID(stub["object_id"]).int,
    }
    if stub["opnum"] in (rpc.OPNUM_READ, rpc.OPNUM_WRITE, rpc.OPNUM_READ_IMPLICIT):
        rw = _peek_rw_block(stub["body"])
        if rw is not None:
            out.update(rw)
    return out

def _assert_row_agrees(
    tshark_row: dict[str, str],
    ours: dict[str, int],
    field_map: dict[str, str],
    *,
    label: str,
) -> int:
    """逐字段比对，返回被实际比对的字段数（任一侧缺席则跳过）。

    「一侧缺席」是合法的：tshark 对 ptcp / alarm / frag 不给 cycle_counter，
    我们的 inspector 也只回 frame_id —— 两侧同时缺席就是「一致地没有」。
    但只要**两侧都有值**就必须相等，否则报错。
    """
    compared = 0
    for ts_field, our_key in field_map.items():
        ts_val = _norm_field(tshark_row.get(ts_field, ""))
        our_val = ours.get(our_key)
        if ts_val is None or our_val is None:
            continue
        assert ts_val == our_val, (
            f"{label}：字段 {ts_field} 不一致 —— tshark={ts_val!r} (0x{ts_val:x}) "
            f"vs 我们={our_val!r} (0x{our_val:x})"
        )
        compared += 1
    return compared

def test_l2_frames_tshark_and_our_inspector_agree(tmp_path, adapter, catalog):
    """二层 op × variant：tshark 与我们 inspector 的关键字段逐个一致。

    覆盖字段：
      · RT 循环（RTC1 / RTC3）：frame_id / cycle_counter / ds / transfer_status；
      · DCP：frame_id / service_id / service_type / xid / data_length；
      · PTCP / 报警 / 分片：只比 frame_id（详见 `_our_l2_fields` 的分派说明）。
    """
    entries = _collect_l2(adapter, catalog)
    assert entries, "catalog 里没有二层条目？"
    payloads = [req for _, _, _, req in entries]
    pcap = tmp_path / "pnio_l2.pcap"
    _write_l2_pcap(pcap, payloads)
    rows = _run_tshark_fields(pcap, _L2_FIELDS)
    assert len(rows) == len(payloads), (
        f"tshark 只解出 {len(rows)} 帧，应为 {len(payloads)}"
    )

    total_compared = 0
    for idx, (name, variant, entry, req) in enumerate(entries):
        row = rows[idx + 1]
        ours = _our_l2_fields(entry, req)
        total_compared += _assert_row_agrees(row, ours, _L2_MAP, label=f"{name}/{variant}")

    # 覆盖度门槛：30 条 l2 事务里，
    #   · RTC1/RTC3 循环 3 op × 变体数（3,3,2）= 8 × 4 字段 = 32
    #   · DCP 8 op × 变体数（平均 2.75）≈ 22 × 5 字段 = 110
    #   · PTCP/alarm/frag 只比 frame_id 也贡献十几项
    # 合计远高于 60 —— 用 60 兜底防「全 skip」假通过。
    assert total_compared >= 60, (
        f"l2 侧字段级比对过少：{total_compared} —— 覆盖没落到实处"
    )

def test_ptcp_alarm_fragmentation_agree_with_tshark_field_by_field(tmp_path, adapter, catalog):
    """P5 Task 4：PTCP / Alarm ACK / 分片从「零告警」升级到字段级 tshark 交叉。

    只筛 `frame_id_class` 为 PTCP / ALARM / FRAGMENTATION 的二层 op × variant，
    逐帧比与我们 inspector 与 tshark 的同名字段：

      · 分片：`pn_rt.frag_data_length` / `frag_status.more_follows` /
        `frag_status.error` / `frag_status.fragment_number`；
      · 报警（PN-RTA 头部，Data 与 ACK 都可观测）：`pn_io.alarm_dst_endpoint`
        / `alarm_src_endpoint` / `send_seq_num` / `ack_seq_num`；
      · PTCP：`pn_ptcp.sequence_id`。

    门槛：三类的 our_key **至少各命中一次**（防止「映射表写了但从未真正
    比对」的假通过）。
    """
    wanted = ("PTCP", "ALARM", "FRAGMENTATION")
    entries = []
    for entry in catalog.operations.values():
        if "l2" not in entry.transports or _layer_of(entry) != LAYER_RT:
            continue
        for variant in entry.variants:
            req, _ = _build_pair(adapter, entry, variant)
            cls = rt.frame_id_class(int.from_bytes(req[:2], "big"))
            if cls in wanted:
                entries.append((entry.name, variant, entry, req, cls))
    assert entries, "catalog 里没有 PTCP / Alarm / 分片条目？"

    payloads = [req for _, _, _, req, _ in entries]
    pcap = tmp_path / "pnio_paf.pcap"
    _write_l2_pcap(pcap, payloads)
    rows = _run_tshark_fields(pcap, _L2_FIELDS)
    assert len(rows) == len(payloads), (
        f"tshark 只解出 {len(rows)} 帧，应为 {len(payloads)}"
    )

    # 只比与三类相关的 our_key（跳过 frame_id / DCP / 循环字段）
    class_keys = {
        "PTCP": {"ptcp_sequence_id"},
        "ALARM": {"alarm_dst_endpoint", "alarm_src_endpoint", "alarm_send_seq", "alarm_ack_seq"},
        "FRAGMENTATION": {"frag_data_length", "more_follows", "frag_error", "fragment_number"},
    }
    paf_map = {k: v for k, v in _L2_MAP.items() if v in set().union(*class_keys.values())}
    hit = {"PTCP": 0, "ALARM": 0, "FRAGMENTATION": 0}
    for idx, (name, variant, entry, req, cls) in enumerate(entries):
        row = rows[idx + 1]
        ours = _our_l2_fields(entry, req)
        filtered = {k: ours[k] for k in class_keys[cls] if k in ours}
        compared = _assert_row_agrees(row, filtered, paf_map, label=f"{name}/{variant}")
        hit[cls] += compared

    for cls in wanted:
        assert hit[cls] >= 1, (
            f"{cls} 侧字段级比对为 0 —— 升级未落到实处（映射表或分派失效）"
        )

def test_rpc_frames_tshark_and_our_inspector_agree(tmp_path, adapter, catalog):
    """RPC / CM 事务（请求 + 响应）：tshark 与我们 inspector 关键字段一致。

    覆盖字段：
      · RPC 桩头：dcerpc.ver / pkt_type / opnum / dg_frag_len；
      · 读写块（opnum ∈ {Read, Write, Read Implicit} 的请求）：
        pn_io.seq_number / api / slot_nr / subslot_nr / index /
        record_data_length —— 尾巴 #3 里的 **SequenceNumber** 由这条
        从「单重校验」升级为「tshark 交叉校验」。
    """
    transactions = _collect_rpc(adapter, catalog)
    assert transactions, "catalog 里没有 RPC 条目？"
    pcap = tmp_path / "pnio_rpc.pcap"
    _write_rpc_pcap(pcap, [(req, resp) for _, _, _, req, resp in transactions])
    rows = _run_tshark_fields(pcap, _RPC_FIELDS)

    expected_frames = sum(1 + (1 if resp is not None else 0) for *_, resp in transactions)
    assert len(rows) == expected_frames, (
        f"tshark 解出 {len(rows)} 帧，应为 {expected_frames}"
    )

    total_compared = 0
    frame_idx = 1
    for name, variant, _entry, req, resp in transactions:
        row = rows[frame_idx]
        frame_idx += 1
        total_compared += _assert_row_agrees(
            row, _our_rpc_fields(req), _RPC_MAP, label=f"{name}/{variant} 请求"
        )
        if resp is not None:
            row = rows[frame_idx]
            frame_idx += 1
            total_compared += _assert_row_agrees(
                row, _our_rpc_fields(resp), _RPC_MAP, label=f"{name}/{variant} 响应"
            )

    # 覆盖度门槛：9 RPC op × 变体（平均 2.86）≈ 26 事务 × 2 帧 × ≥4 字段
    # = 200+；门槛 200 兜底「全 skip」。
    assert total_compared >= 200, (
        f"RPC 侧字段级比对过少：{total_compared} —— 覆盖没落到实处"
    )

def test_the_field_map_values_really_appear(adapter, catalog):
    """sanity：字段映射表里每个 our_key 都至少被我们解析出来过一次。

    防的是「映射表写错名字 → 双侧永远缺席 → 前两个测试零失败但也没比对」。
    """
    seen_l2: set[str] = set()
    seen_rpc: set[str] = set()
    for entry in catalog.operations.values():
        for variant in entry.variants:
            req, resp = _build_pair(adapter, entry, variant)
            if "l2" in entry.transports:
                seen_l2.update(_our_l2_fields(entry, req).keys())
            if "udp" in entry.transports and _layer_of(entry) == LAYER_RPC:
                seen_rpc.update(_our_rpc_fields(req).keys())
                if resp is not None:
                    seen_rpc.update(_our_rpc_fields(resp).keys())

    missing_l2 = set(_L2_MAP.values()) - seen_l2
    missing_rpc = set(_RPC_MAP.values()) - seen_rpc
    assert not missing_l2, f"l2 映射里这些 our_key 从未被我们解析出来：{sorted(missing_l2)}"
    assert not missing_rpc, f"rpc 映射里这些 our_key 从未被我们解析出来：{sorted(missing_rpc)}"

def test_the_field_map_ts_names_exist_in_tshark():
    """sanity：映射表里的 tshark 字段名都在 `tshark -G fields` 里注册过。

    防的是「字段名打错字 → tshark 静默给空值 → 比对全被跳过」。
    """
    tshark = shutil.which("tshark")
    assert tshark is not None
    result = subprocess.run(
        [tshark, "-G", "fields"], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    # `-G fields` 的列布局（制表符分隔）：
    #   [0] 短名 F   [1] 描述   [2] 全限定字段名   [3] 类型 FT_*
    #   [4] 父协议  [5] 基数    [6] mask         [7] 值串表名
    # 我们只认第 3 列（下标 2）里的字段名 —— 早期实现拿第 2 列是取到了描述。
    registered = set()
    for line in result.stdout.splitlines():
        cols = line.split("\t")
        if len(cols) >= 3 and cols[2]:
            registered.add(cols[2])
    wanted = set(_L2_FIELDS) | set(_RPC_FIELDS)
    missing = wanted - registered
    assert not missing, f"tshark 未注册这些字段：{sorted(missing)}"


# ================= 源：tests/test_pnio_real_captures.py =================

#: PROFINET 在以太网二层上的 EtherType
PROFINET_ETHERTYPE = 0x8892

ROOT = Path(__file__).resolve().parents[1]

DATASETS = ROOT / "datasets" / "pcap-samples"

#: 参与反向自证的真样本清单（本仓解析器能吃下）—— 存在才跑。
#: P5 Task 1 起，RPC 真样本（LE-DREP + 混合端序 UUID）已并入主清单：
#: `rpc.parse_dce_rpc_stub` 现在按 DREP 自动分流端序，能吃下真设备字节。
_REAL_CAPTURES: list[tuple[str, Path]] = [
    ("PROFINET-RT.pcap", DATASETS / "profinet/PROFINET-RT-DCP/PROFINET-RT.pcap"),
    ("ChangeIPUsingDCP.pcap", DATASETS / "profinet/PROFINET-RT-DCP/ChangeIPUsingDCP.pcap"),
    ("profinet-wireshark-bug.pcap", DATASETS / "profinet/profinet-wireshark-bug.pcap"),
    ("emrek/pro1.pcap", DATASETS / "emrek/Profinet/pro1.pcap"),
    ("emrek/pro5.pcap", DATASETS / "emrek/Profinet/pro5.pcap"),
    ("emrek/pro6.pcap", DATASETS / "emrek/Profinet/pro6.pcap"),
    # ── P5 Task 1 并入的 RPC 真样本（LE-DREP）──
    ("profinet.pcap", DATASETS / "profinet/profinet.pcap"),
    ("emrek/pro.pcap", DATASETS / "emrek/Profinet/pro.pcap"),
    ("emrek/pro3.pcap", DATASETS / "emrek/Profinet/pro3.pcap"),
]

#: 明确排除的文件与理由（本文件另设一条测试反向确证它们的确无 PROFINET 载荷）
_EXCLUDED_REASON = {
    "profinet/Profinet_Failed.pcap": "内容是 ARP / LLDP / SMB browser，不含 PROFINET",
    "emrek/Profinet/pro4.pcap": "与 Profinet_Failed.pcap 同内容（重命名版）",
    "emrek/Profinet/pro2.pcap": "ISO-on-TCP / S7comm —— 属 P3 范畴，本文件不越界",
}

#: 一次性抽全部字段（DCP + RT 循环 + RPC 桩 + 读写块）
_TS_FIELDS = [
    "pn_rt.frame_id",
    "pn_rt.cycle_counter",
    "pn_rt.ds",
    "pn_rt.transfer_status",
    "pn_dcp.service_id",
    "pn_dcp.service_type",
    "pn_dcp.xid",
    "pn_dcp.data_length",
    "dcerpc.ver",
    "dcerpc.pkt_type",
    "dcerpc.opnum",
    "dcerpc.dg_frag_len",
    "dcerpc.dg_seqnum",
    "dcerpc.obj_id",
    "pn_io.seq_number",
    "pn_io.api",
    "pn_io.slot_nr",
    "pn_io.subslot_nr",
    "pn_io.index",
    "pn_io.record_data_length",
]

#: tshark 字段名 → 我们 dict 里的键（合并 `test_pnio_parser_consistency` 的
#: `_L2_MAP` + `_RPC_MAP`）
_FIELD_MAP = {
    "pn_rt.frame_id": "frame_id",
    "pn_rt.cycle_counter": "cycle_counter",
    "pn_rt.ds": "data_status",
    "pn_rt.transfer_status": "transfer_status",
    "pn_dcp.service_id": "service_id",
    "pn_dcp.service_type": "service_type",
    "pn_dcp.xid": "xid",
    "pn_dcp.data_length": "data_length",
    "dcerpc.ver": "rpc_vers",
    "dcerpc.pkt_type": "ptype",
    "dcerpc.opnum": "opnum",
    "dcerpc.dg_frag_len": "fragment_length",
    "dcerpc.dg_seqnum": "sequence_number",
    "dcerpc.obj_id": "object_id",
    "pn_io.seq_number": "seq_number",
    "pn_io.api": "api",
    "pn_io.slot_nr": "slot_nr",
    "pn_io.subslot_nr": "subslot_nr",
    "pn_io.index": "index",
    "pn_io.record_data_length": "record_data_length",
}

def _available_captures() -> list[tuple[str, Path]]:
    return [(label, path) for label, path in _REAL_CAPTURES if path.exists()]

def _l2_payload(pkt) -> bytes | None:
    """从 Ethernet / Dot1Q 帧里剥 PROFINET 二层载荷（含 frameID，不含 Ether）。"""
    eth = pkt.getlayer(Ether)
    if eth is None:
        return None
    if eth.type == PROFINET_ETHERTYPE:
        return bytes(eth.payload)
    if eth.type == 0x8100:
        inner = eth.payload
        if isinstance(inner, Dot1Q) and inner.type == PROFINET_ETHERTYPE:
            return bytes(inner.payload)
    return None

def _rpc_payload(pkt) -> bytes | None:
    """从 UDP 34964（任一方向）里剥 RPC 桩字节。"""
    udp = pkt.getlayer(UDP)
    if udp is None:
        return None
    if RPC_PORT not in (udp.sport, udp.dport):
        return None
    return bytes(udp.payload)

def _our_l2_fields_pnio_real_captures(payload: bytes) -> dict[str, int]:
    """不依赖 catalog entry —— 按 frameID 自己判层。

    分派：
      · DCP 类（0xFEFC–0xFEFF）→ `dcp.parse_dcp_header`；
      · RTC1 / RTC3 循环（0x0100 / 0x8000 段）→ `rt.parse_rt_frame`；
      · 其他（PTCP / 报警 / 分片）→ 只回 frame_id（`parse_rt_frame` 的帧尾
        4 字节读法对它们不适用，见 `test_pnio_parser_consistency` 同类口径）。
    """
    if len(payload) < 2:
        return {}
    fid = int.from_bytes(payload[:2], 'big')
    cls = rt.frame_id_class(fid)
    if cls == 'DCP':
        try:
            header = dcp.parse_dcp_header(payload[2:])
        except ValueError:
            return {'frame_id': fid}
        return {'frame_id': fid, 'service_id': header['service_id'], 'service_type': header['service_type'], 'xid': header['xid'], 'data_length': header['data_length']}
    if cls in ('RT_CLASS_1', 'RT_CLASS_3') and len(payload) >= 7:
        parsed = rt.parse_rt_frame(payload)
        return {'frame_id': parsed['frame_id'], 'cycle_counter': parsed['cycle_counter'], 'data_status': parsed['data_status'], 'transfer_status': parsed['transfer_status']}
    return {'frame_id': fid}

def _peek_rw_block_pnio_real_captures(body: bytes) -> dict[str, int] | None:
    """读写块的 6 个关键字段（`test_pnio_parser_consistency` 里同名函数的镜像）。"""
    for blk in rpc._split_blocks(body):
        if blk['block_type'] in (8, 9):
            inner = blk['body']
            if len(inner) < 34:
                continue
            return {'seq_number': int.from_bytes(inner[0:2], 'big'), 'api': int.from_bytes(inner[18:22], 'big'), 'slot_nr': int.from_bytes(inner[22:24], 'big'), 'subslot_nr': int.from_bytes(inner[24:26], 'big'), 'index': int.from_bytes(inner[28:30], 'big'), 'record_data_length': int.from_bytes(inner[30:34], 'big')}
    return None

def _our_rpc_fields_pnio_real_captures(payload: bytes) -> dict[str, int]:
    """真样本可能带我们不发的 opnum / block 变体 —— 只回能解析的部分。"""
    if len(payload) < 16 or payload[0] != 4:
        return {}
    try:
        stub = rpc.parse_dce_rpc_stub(payload)
    except ValueError:
        return {}
    out = {'rpc_vers': stub['rpc_vers'], 'ptype': stub['ptype'], 'opnum': stub['opnum'], 'fragment_length': stub['fragment_length'], 'sequence_number': stub['sequence_number'], 'object_id': uuid.UUID(stub['object_id']).int}
    if stub['opnum'] in (rpc.OPNUM_READ, rpc.OPNUM_WRITE, rpc.OPNUM_READ_IMPLICIT):
        try:
            rw = _peek_rw_block_pnio_real_captures(stub['body'])
        except ValueError:
            rw = None
        if rw is not None:
            out.update(rw)
    return out

def _norm_int_pnio_real_captures(value: str) -> int | None:
    s = (value or '').strip()
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None

def _norm_field_pnio_real_captures(value: str) -> int | None:
    """归一 tshark 字段：整数与 UUID 串都折成 int；解不出返回 None。

    `dcerpc.obj_id` 给的是 `dea00000-6c97-…` 形式的 UUID 串，`_norm_int`
    对它会返回 None（于是被跳过）—— 必须转成 128-bit int 才能与
    `_our_rpc_fields` 里的 `object_id` 对上。
    """
    s = (value or '').strip()
    if not s:
        return None
    if _UUID_RE.fullmatch(s):
        return int(s.replace('-', ''), 16)
    return _norm_int_pnio_real_captures(s)

def _run_tshark_fields_pnio_real_captures(pcap: Path, fields: list[str]) -> dict[int, dict[str, str]]:
    args = ['tshark', '-r', str(pcap), '-T', 'fields', '-E', f'separator={_SEP}', '-E', 'occurrence=f', '-e', 'frame.number']
    for f in fields:
        args += ['-e', f]
    result = subprocess.run(args, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    out: dict[int, dict[str, str]] = {}
    for line in result.stdout.splitlines():
        parts = line.split(_SEP)
        if not parts or not parts[0]:
            continue
        try:
            num = int(parts[0])
        except ValueError:
            continue
        if num in out:
            continue
        out[num] = dict(zip(fields, parts[1:]))
    return out

def test_the_real_capture_dataset_is_present():
    """登记：本机 `datasets/pcap-samples/` 下确实有可用的 PROFINET 真样本。

    CI 上目录缺失 → skip；本机若无 → 提示 `git pull` 或 `icsgen fetch-samples`。
    """
    caps = _available_captures()
    if not caps:
        pytest.skip(
            "datasets/pcap-samples 下没有 PROFINET 样本 —— CI 上正常，"
            "本机请拉样本后再跑"
        )
    assert len(caps) >= 5, f"至少应有 5 份可用真样本，只找到 {len(caps)}"

def test_real_profinet_captures_agree_between_tshark_and_our_inspector():
    """真样本：tshark 与我们 inspector 关键字段必须逐个一致。

    与 `test_pnio_parser_consistency.py` 的差别：那里的输入是**我们自己**
    按 catalog 造的字节（只证「解析器无偏差」）；这里的输入是**别人的
    抓包**（能证「我们的解读对未知 PROFINET 输入与 tshark 一致」）——
    两份合起来才是尾巴 #1 的完整闭合。

    门槛：
      · 至少 **15 帧** PROFINET 载荷参与比对（当前样本 49 帧）；
      · 至少 **260 处**字段级一致（当前样本 262：44 帧 DCP 头部 5 字段 +
        5 帧真设备 RPC 的桩头 / 读写块 / 两个顶层槽）；
      · `dcerpc.dg_seqnum` / `dcerpc.obj_id` 在真字节上至少交叉 **10** 处；
      · 每帧比对里 tshark 与我们的读值必须**逐个相等**，否则 assert 报错
        指名 label / 帧号 / 字段名 / 两侧数值。
    """
    caps = _available_captures()
    if not caps:
        pytest.skip('datasets 下暂无 PROFINET 样本')
    total_compared = 0
    frames_compared = 0
    slot_compared = 0
    per_capture_frames: dict[str, int] = {}
    for label, pcap in caps:
        rows = _run_tshark_fields_pnio_real_captures(pcap, _TS_FIELDS)
        packets = rdpcap(str(pcap))
        hit = 0
        for idx, pkt in enumerate(packets, start=1):
            l2 = _l2_payload(pkt)
            udp = _rpc_payload(pkt)
            if l2 is not None:
                ours = _our_l2_fields_pnio_real_captures(l2)
            elif udp is not None:
                ours = _our_rpc_fields_pnio_real_captures(udp)
            else:
                continue
            if not ours:
                continue
            tshark_row = rows.get(idx, {})
            row_matched_any = False
            for ts_field, our_key in _FIELD_MAP.items():
                tv = _norm_field_pnio_real_captures(tshark_row.get(ts_field, ''))
                ov = ours.get(our_key)
                if tv is None or ov is None:
                    continue
                assert tv == ov, f'{label} 帧 {idx}：字段 {ts_field} 不一致 —— tshark={tv!r} (0x{tv:x}) vs 我们={ov!r} (0x{ov:x})'
                total_compared += 1
                if ts_field in ('dcerpc.dg_seqnum', 'dcerpc.obj_id'):
                    slot_compared += 1
                row_matched_any = True
            if row_matched_any:
                hit += 1
        frames_compared += hit
        per_capture_frames[label] = hit
    assert frames_compared >= 15, f'参与比对的 PROFINET 帧太少：{frames_compared} —— 每帧命中数：{per_capture_frames}'
    assert total_compared >= 260, f'字段级一致总数不足 260：{total_compared} —— 每帧命中数：{per_capture_frames}'
    assert slot_compared >= 10, f'dg_seqnum / obj_id 在真设备 RPC 上交叉过少：{slot_compared}（应 ≥ 10）'

def test_vlan_tagged_profinet_frames_are_still_parsed():
    """VLAN 封装（`profinet-wireshark-bug.pcap` / `emrek/pro6.pcap`）必须被剥掉再喂解析器。

    真实设备里 DCP 常打在 VLAN 上（本仓的 sample 就来自 Wireshark bug 单）；
    `_l2_payload` 不处理 Dot1Q 会静默丢帧 → 反向自证漏掉整份样本。
    """
    vlan_caps = [
        (label, p)
        for label, p in _available_captures()
        if "wireshark-bug" in label or "pro6" in label
    ]
    if not vlan_caps:
        pytest.skip("VLAN 样本不在位")
    total_l2_frames = 0
    for label, pcap in vlan_caps:
        packets = rdpcap(str(pcap))
        hits = [p for p in packets if _l2_payload(p) is not None]
        assert hits, f"{label} 里没剥出任何 PROFINET 二层载荷 —— Dot1Q 处理有问题"
        total_l2_frames += len(hits)
    assert total_l2_frames >= 4, f"VLAN 侧至少应剥出 4 帧，只得到 {total_l2_frames}"

def test_dcp_identify_requests_from_real_devices_are_readable():
    """真设备的 DCP Identify 请求（PROFINET-RT.pcap 那 14 帧）：xid 与 service
    类字段我们和 tshark 都要能读到 —— 这些字节由第三方采集，本仓无从「造得
    对自己」，是最能说明「解读一致」的一群。
    """
    pcap = DATASETS / 'profinet/PROFINET-RT-DCP/PROFINET-RT.pcap'
    if not pcap.exists():
        pytest.skip('PROFINET-RT.pcap 不在位')
    rows = _run_tshark_fields_pnio_real_captures(pcap, _TS_FIELDS)
    packets = rdpcap(str(pcap))
    xid_hits = 0
    for idx, pkt in enumerate(packets, start=1):
        payload = _l2_payload(pkt)
        if payload is None:
            continue
        ours = _our_l2_fields_pnio_real_captures(payload)
        if 'service_id' not in ours:
            continue
        assert ours['service_id'] == 5, f"帧 {idx}：真样本里的 DCP service_id 应为 5 (Identify)，读到 {ours['service_id']}"
        row = rows.get(idx, {})
        tv = _norm_int_pnio_real_captures(row.get('pn_dcp.xid', ''))
        if tv is not None:
            assert tv == ours['xid'], f"帧 {idx}：xid 不一致 —— tshark=0x{tv:08x} vs 我们=0x{ours['xid']:08x}"
            xid_hits += 1
    assert xid_hits >= 10, f'DCP Identify 的 xid 交叉验证过少：{xid_hits}（应 ≥ 10）'

def _run_tshark_dcp_set_rows(pcap: Path) -> dict[int, tuple[list[int], list[int]]]:
    """DCP Set 请求帧 → {帧号: (option 逐块, block_qualifier 逐块)}。

    只取 `service_id==4 && service_type==0`（Set 请求）；同一字段多块的
    值用 `aggregator=,` 连起来，故列间分隔符用 `_SEP`、块间用 `,`。
    """
    args = [
        "tshark", "-r", str(pcap),
        "-Y", "pn_dcp.service_id==4 && pn_dcp.service_type==0",
        "-T", "fields",
        "-E", f"separator={_SEP}",
        "-E", "aggregator=,",
        "-E", "occurrence=a",
        "-e", "frame.number",
        "-e", "pn_dcp.option",
        "-e", "pn_dcp.block_qualifier",
    ]
    result = subprocess.run(args, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    rows: dict[int, tuple[list[int], list[int]]] = {}
    for line in result.stdout.splitlines():
        parts = line.split(_SEP)
        if len(parts) < 3 or not parts[0]:
            continue
        try:
            num = int(parts[0])
        except ValueError:
            continue
        opts = [int(x) for x in parts[1].split(",") if x != ""]
        quals = [int(x) for x in parts[2].split(",") if x != ""]
        if quals:
            rows[num] = (opts, quals)
    return rows

def test_dcp_set_block_qualifier_agrees_with_tshark_on_real_frames():
    """P5 Task 5（尾巴 #4 逐字节确证）：真样本里的 DCP Set 请求，本仓
    `parse_dcp_message` 逐块读到的 `block_info` 必须与 tshark 的
    `pn_dcp.block_qualifier` **逐个相等**，`option` 也对齐。

    这补上 P4 尾巴 #4「block_qualifier 语义未逐字节验证」：tshark 不仅把那
    2 字节解成数，还解成语义串（**1=「Save the value permanent」、0=「Use
    the value temporary」**，与规范 §7.3 一致）—— 本仓 catalog 的
    `pnio.dcp_set_request.block_qualifier` 缺省 1（永久保存）由此被真设备
    字节**确证**。同时多块 Set（如 pro6 的 NameOfStation 奇数长值）需要
    `parse_dcp_message` 的字对齐 pad 跳过（本任务一并修好）。
    """
    set_caps = []
    for label, pcap in _available_captures():
        rows = _run_tshark_dcp_set_rows(pcap)
        if rows:
            set_caps.append((label, pcap, rows))
    if len(set_caps) < 2:
        pytest.skip("真样本里含 DCP Set 请求的不足 2 份")

    compared = 0
    seen_values: set[int] = set()
    for label, pcap, rows in set_caps:
        packets = rdpcap(str(pcap))
        for num, (opts, quals) in rows.items():
            payload = _l2_payload(packets[num - 1])
            assert payload is not None, f"{label} 帧 {num}：Set 帧却剥不出二层载荷"
            assert rt.frame_id_class(int.from_bytes(payload[:2], "big")) == "DCP"
            msg = dcp.parse_dcp_message(payload[2:])
            blocks = msg["blocks"]
            assert len(blocks) == len(quals), (
                f"{label} 帧 {num}：块数不一致 —— tshark {len(quals)} vs 我们 {len(blocks)}"
            )
            for i, (block, tq, topt) in enumerate(zip(blocks, quals, opts)):
                assert block["block_info"] == tq, (
                    f"{label} 帧 {num} 块 {i}：block_qualifier 不一致 —— "
                    f"tshark={tq} vs 我们的 block_info={block['block_info']}"
                )
                assert block["option"] == topt, (
                    f"{label} 帧 {num} 块 {i}：option 不一致 —— "
                    f"tshark={topt} vs 我们={block['option']}"
                )
                seen_values.add(tq)
                compared += 1
    assert compared >= 3, f"block_qualifier 逐块交叉过少：{compared}（应 ≥ 3）"
    assert 1 in seen_values, (
        f"未在真样本里观察到 qualifier=1（永久保存）—— catalog 缺省 1 失去实证：{seen_values}"
    )

def test_real_rpc_le_drep_captures_now_parse_and_agree_with_tshark():
    """P5 Task 1：真设备 RPC 帧（LE-DREP）本仓解析器已能吃下，与 tshark 对拍。

    这补上 P4 尾巴 #1a：以前 `parse_dce_rpc_stub` 假设大端，对 LE-DREP 真

    字节直接报错；现在按 DREP 自动分流后：
      1. 本仓 parser 不再抛异常，`drep_mode` 应为 `"little"`；
      2. `opnum` / `fragment_length` 与 tshark 的 `dcerpc.opnum` /
         `dcerpc.dg_frag_len` **逐个相等**；
      3. 真字节的 DREP byte0 确为 `0x10`（小端声明）——把根因摆进断言。
    """
    rpc_caps = [(label, p) for label, p in _available_captures() if p.name in {'profinet.pcap', 'pro.pcap', 'pro3.pcap'}]
    if not rpc_caps:
        pytest.skip('RPC 真样本不在位')
    checked = 0
    for label, pcap in rpc_caps:
        rows = _run_tshark_fields_pnio_real_captures(pcap, _TS_FIELDS)
        packets = rdpcap(str(pcap))
        for idx, pkt in enumerate(packets, start=1):
            payload = _rpc_payload(pkt)
            if payload is None or len(payload) < 100 or payload[0] != 4:
                continue
            stub = rpc.parse_dce_rpc_stub(payload)
            assert stub['drep_mode'] == 'little', f"{label} 帧 {idx}：真设备 RPC 应为 LE-DREP，读到 {stub['drep_mode']}"
            row = rows.get(idx, {})
            tv_opnum = _norm_int_pnio_real_captures(row.get('dcerpc.opnum', ''))
            tv_frag = _norm_int_pnio_real_captures(row.get('dcerpc.dg_frag_len', ''))
            if tv_opnum is not None:
                assert tv_opnum == stub['opnum'], f"{label} 帧 {idx}：opnum 不一致 —— tshark={tv_opnum} vs 我们={stub['opnum']}"
            if tv_frag is not None:
                assert tv_frag == stub['fragment_length'], f"{label} 帧 {idx}：fragment_length 不一致 —— tshark={tv_frag} vs 我们={stub['fragment_length']}"
            checked += 1
    assert checked >= 5, f'至少应交叉验证 5 帧 LE-DREP RPC，实际 {checked}'

def test_the_excluded_files_really_have_no_profinet_payload():
    """反向确证 `_EXCLUDED_REASON` 里的文件的确不含 PROFINET 载荷。

    防「偷偷少跑」—— 将来若有人往这些文件里补了真 PROFINET 字节，本测试
    会 fail，提醒作者把它归回 `_REAL_CAPTURES`。

    断言方式：tshark 的 `-Y` 过滤器同时试 `pn_rt` / `pn_dcp` / `pn_io` 与
    `dcerpc && udp.port==34964`，命中帧数为 0。
    """
    checked = 0
    for relative, reason in _EXCLUDED_REASON.items():
        path = DATASETS / relative
        if not path.exists():
            continue
        result = subprocess.run(
            [
                "tshark", "-r", str(path),
                "-Y", "pn_rt || pn_dcp || pn_io || (dcerpc && udp.port==34964)",
                "-T", "fields", "-e", "frame.number",
            ],
            capture_output=True, text=True, check=False,
        )
        assert result.returncode == 0, f"{relative}: tshark 失败 —— {result.stderr}"
        hits = [ln for ln in result.stdout.splitlines() if ln.strip()]
        assert not hits, (
            f"{relative} 本该无 PROFINET 载荷（理由：{reason}），"
            f"却解出帧号 {hits} —— 请重审排除列表"
        )
        checked += 1
    assert checked >= 2, f"至少应反向确证 2 个排除文件，实际 {checked}"
