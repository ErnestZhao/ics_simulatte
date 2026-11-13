"""PROFINET 真样本的反向自证 —— 闭合 P4 尾巴 #1 的「与真实设备对拍」那一重。

`datasets/pcap-samples/profinet/` 与 `datasets/pcap-samples/emrek/Profinet/`
下的 pcap 是**第三方**（cloudshark 用户样本 + Wireshark 官方样例集）产生的
原始字节，输入不再由本仓构造 —— 把它们喂给 tshark 4.4.14 与我们的解析器
（`rt.parse_rt_frame` / `dcp.parse_dcp_header` / `rpc.parse_dce_rpc_stub` +
读写块 `_peek_rw_block`），**两侧同时有值就必须相等**。

这补上了 `test_pnio_parser_consistency.py` 缺的那一重：那里的字节**是我
们自己造的**，只能证明「解析器无偏差」；这里的字节来自**别人的抓包**，
能证明「我们的解析器对未知 PROFINET 输入的解读，与 tshark 一致」。两
份合起来才是尾巴 #1 的完整闭合。

── DCP 侧覆盖 6 份**（本仓解析器能直接吃下真设备字节的样本）：

  · `profinet/PROFINET-RT-DCP/PROFINET-RT.pcap` —— cloudshark 76038eaa4a3b
    的 DCP Identify 请求（14 帧）；
  · `profinet/PROFINET-RT-DCP/ChangeIPUsingDCP.pcap` —— DCP + ARP 混合；
  · `profinet/profinet-wireshark-bug.pcap` —— **VLAN 封装**的 DCP
    Identify 请求 / 响应 + Get/Set 请求 / 响应（4 帧）；
  · `emrek/Profinet/pro1.pcap` / `pro5.pcap` / `pro6.pcap` —— Wireshark
    用户样本里的 DCP（含 VLAN 变体）。

── RPC 侧覆盖 3 份（P5 Task 1 起已并入主清单）：
  · `profinet/profinet.pcap` / `emrek/Profinet/pro.pcap` / `pro3.pcap`
    的真设备 RPC 帧用 **小端 DREP（`10 00 00 00`）+ RFC 4122 混合端序
    UUID**；P5 Task 1 把 `rpc.build_dce_rpc_stub` / `parse_dce_rpc_stub`
    改成**按 DREP 自动分流端序**（默认仍大端，保 P4 黄金快照不变），现在
    能吃下这些真字节 —— `test_real_rpc_le_drep_captures_now_parse_and_agree_with_tshark`
    逐帧比对 opnum / fragment_length 与 tshark 一致；主对拍也会把这些帧
    的读写块字段（pn_io.seq_number / index / record_data_length …）纳入。

**明确排除**（`_EXCLUDED_REASON`，本文件另设一条测试反向确证它们的确
不含 PROFINET 载荷，防「偷偷少跑」）：

  · `profinet/Profinet_Failed.pcap` 与 `emrek/Profinet/pro4.pcap`
    —— 内容是 ARP / LLDP / SMB browser，没有 PROFINET 载荷（文件名
    是采集者标注的「PROFINET 尝试连接失败」场景）；
  · `emrek/Profinet/pro2.pcap` —— ISO-on-TCP / S7comm，属 P3 范畴。

⚠️ **一侧缺席是合法的**：真实 DCP 里包含我们不发的服务类型与块（NameOfStation
+ DeviceID + All Selector 组合），我们的 header 解析器只回**共同能解析**的
字段。这**不**是「双侧永远缺席」的假通过 —— 那种情况由
`test_pnio_parser_consistency` 的两个 sanity 门槛（our_key 至少被我们解出
过一次 / tshark 侧字段名必须在 `-G fields` 里注册）在**合成侧**已经堵掉；
本文件在**真实侧**另设「至少 15 帧、260 字段」的门槛（P5 结项清单 #9）。

本机跑；CI 无 tshark 或无样本时 skip。样本本身不进 git（`datasets/` 属
本机的采集缓存），CI 上此路空跑不阻塞 P4。
"""

from __future__ import annotations

import re
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest
from scapy.all import Dot1Q, Ether, UDP, rdpcap

from icsgen.protocols.pnio import dcp, rpc, rt

#: PROFINET 在以太网二层上的 EtherType
PROFINET_ETHERTYPE = 0x8892
#: PROFINET IO / CM 与参数服务器层的 UDP 端口
RPC_PORT = 34964

_SEP = "\x1f"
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

# ---------------------------------------------------------------- 字段映射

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

pytestmark = pytest.mark.skipif(
    shutil.which("tshark") is None,
    reason="CI 无 tshark —— 真样本比对在 CI 上无意义（样本目录也不进 git）",
)


# ---------------------------------------------------------------- 载荷抽取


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


# ---------------------------------------------------------------- 我们的解析器


def _our_l2_fields(payload: bytes) -> dict[str, int]:
    """不依赖 catalog entry —— 按 frameID 自己判层。

    分派：
      · DCP 类（0xFEFC–0xFEFF）→ `dcp.parse_dcp_header`；
      · RTC1 / RTC3 循环（0x0100 / 0x8000 段）→ `rt.parse_rt_frame`；
      · 其他（PTCP / 报警 / 分片）→ 只回 frame_id（`parse_rt_frame` 的帧尾
        4 字节读法对它们不适用，见 `test_pnio_parser_consistency` 同类口径）。
    """
    if len(payload) < 2:
        return {}
    fid = int.from_bytes(payload[:2], "big")
    cls = rt.frame_id_class(fid)
    if cls == "DCP":
        try:
            header = dcp.parse_dcp_header(payload[2:])
        except ValueError:
            return {"frame_id": fid}
        return {
            "frame_id": fid,
            "service_id": header["service_id"],
            "service_type": header["service_type"],
            "xid": header["xid"],
            "data_length": header["data_length"],
        }
    if cls in ("RT_CLASS_1", "RT_CLASS_3") and len(payload) >= 7:
        parsed = rt.parse_rt_frame(payload)
        return {
            "frame_id": parsed["frame_id"],
            "cycle_counter": parsed["cycle_counter"],
            "data_status": parsed["data_status"],
            "transfer_status": parsed["transfer_status"],
        }
    return {"frame_id": fid}


def _peek_rw_block(body: bytes) -> dict[str, int] | None:
    """读写块的 6 个关键字段（`test_pnio_parser_consistency` 里同名函数的镜像）。"""
    for blk in rpc._split_blocks(body):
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


def _our_rpc_fields(payload: bytes) -> dict[str, int]:
    """真样本可能带我们不发的 opnum / block 变体 —— 只回能解析的部分。"""
    if len(payload) < 16 or payload[0] != 4:  # 不是 rpc_vers=4 的桩，不硬解
        return {}
    try:
        stub = rpc.parse_dce_rpc_stub(payload)
    except ValueError:
        return {}
    out = {
        "rpc_vers": stub["rpc_vers"],
        "ptype": stub["ptype"],
        "opnum": stub["opnum"],
        "fragment_length": stub["fragment_length"],
        # P5 结项 #9：把 Task 3 的「跨协议间接观察」从自造字节扩到**真设备
        # 字节** —— IOConnect 顶层 sequence / object UUID 槽由通用 DCE/RPC 层的
        # `dcerpc.dg_seqnum` / `dcerpc.obj_id` 观察（UUID 折成 128-bit int，
        # 与 `test_pnio_parser_consistency` 同约定）。
        "sequence_number": stub["sequence_number"],
        "object_id": uuid.UUID(stub["object_id"]).int,
    }
    if stub["opnum"] in (rpc.OPNUM_READ, rpc.OPNUM_WRITE, rpc.OPNUM_READ_IMPLICIT):
        try:
            rw = _peek_rw_block(stub["body"])
        except ValueError:
            rw = None
        if rw is not None:
            out.update(rw)
    return out


# ---------------------------------------------------------------- tshark 侧


def _norm_int(value: str) -> int | None:
    s = (value or "").strip()
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")


def _norm_field(value: str) -> int | None:
    """归一 tshark 字段：整数与 UUID 串都折成 int；解不出返回 None。

    `dcerpc.obj_id` 给的是 `dea00000-6c97-…` 形式的 UUID 串，`_norm_int`
    对它会返回 None（于是被跳过）—— 必须转成 128-bit int 才能与
    `_our_rpc_fields` 里的 `object_id` 对上。
    """
    s = (value or "").strip()
    if not s:
        return None
    if _UUID_RE.fullmatch(s):
        return int(s.replace("-", ""), 16)
    return _norm_int(s)


def _run_tshark_fields(pcap: Path, fields: list[str]) -> dict[int, dict[str, str]]:
    args = [
        "tshark", "-r", str(pcap),
        "-T", "fields",
        "-E", f"separator={_SEP}",
        "-E", "occurrence=f",
        "-e", "frame.number",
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
        if num in out:
            continue
        out[num] = dict(zip(fields, parts[1:]))
    return out


# --------------------------------------------------------------------- 测试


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
        pytest.skip("datasets 下暂无 PROFINET 样本")

    total_compared = 0
    frames_compared = 0
    slot_compared = 0  # dg_seqnum / obj_id 的命中数（真设备 RPC 桩的两槽）
    per_capture_frames: dict[str, int] = {}

    for label, pcap in caps:
        rows = _run_tshark_fields(pcap, _TS_FIELDS)
        packets = rdpcap(str(pcap))
        hit = 0
        for idx, pkt in enumerate(packets, start=1):
            l2 = _l2_payload(pkt)
            udp = _rpc_payload(pkt)
            if l2 is not None:
                ours = _our_l2_fields(l2)
            elif udp is not None:
                ours = _our_rpc_fields(udp)
            else:
                continue  # ARP / LLDP / S7 等非 PROFINET 帧
            if not ours:
                continue
            tshark_row = rows.get(idx, {})
            row_matched_any = False
            for ts_field, our_key in _FIELD_MAP.items():
                tv = _norm_field(tshark_row.get(ts_field, ""))
                ov = ours.get(our_key)
                if tv is None or ov is None:
                    continue
                assert tv == ov, (
                    f"{label} 帧 {idx}：字段 {ts_field} 不一致 —— "
                    f"tshark={tv!r} (0x{tv:x}) vs 我们={ov!r} (0x{ov:x})"
                )
                total_compared += 1
                if ts_field in ("dcerpc.dg_seqnum", "dcerpc.obj_id"):
                    slot_compared += 1
                row_matched_any = True
            if row_matched_any:
                hit += 1
        frames_compared += hit
        per_capture_frames[label] = hit

    # 门槛兜底：不许「全 skip 但 0 失败」蒙过
    assert frames_compared >= 15, (
        f"参与比对的 PROFINET 帧太少：{frames_compared} —— 每帧命中数：{per_capture_frames}"
    )
    # P5 结项清单 #9 的硬门槛：字段级一致数 ≥ **260**（当前实测 262）。
    # 组成：44 帧 DCP（头部 5 字段）+ 5 帧真设备 RPC（含 LE-DREP 桩头、
    # 读写块、以及 `dg_seqnum` / `obj_id` 两个顶层槽）。
    assert total_compared >= 260, (
        f"字段级一致总数不足 260：{total_compared} —— 每帧命中数：{per_capture_frames}"
    )
    # 新增的两个顶层槽必须在**真字节**上真被比对到（2 字段 × 5 RPC 帧），
    # 否则上面的 260 会靠旧字段凑数、Task 3 的跨协议观察并未落到真样本。
    assert slot_compared >= 10, (
        f"dg_seqnum / obj_id 在真设备 RPC 上交叉过少：{slot_compared}（应 ≥ 10）"
    )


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
    pcap = DATASETS / "profinet/PROFINET-RT-DCP/PROFINET-RT.pcap"
    if not pcap.exists():
        pytest.skip("PROFINET-RT.pcap 不在位")
    rows = _run_tshark_fields(pcap, _TS_FIELDS)
    packets = rdpcap(str(pcap))
    xid_hits = 0
    for idx, pkt in enumerate(packets, start=1):
        payload = _l2_payload(pkt)
        if payload is None:
            continue
        ours = _our_l2_fields(payload)
        if "service_id" not in ours:
            continue
        assert ours["service_id"] == 5, (
            f"帧 {idx}：真样本里的 DCP service_id 应为 5 (Identify)，读到 {ours['service_id']}"
        )
        row = rows.get(idx, {})
        tv = _norm_int(row.get("pn_dcp.xid", ""))
        if tv is not None:
            assert tv == ours["xid"], f"帧 {idx}：xid 不一致 —— tshark=0x{tv:08x} vs 我们=0x{ours['xid']:08x}"
            xid_hits += 1
    assert xid_hits >= 10, f"DCP Identify 的 xid 交叉验证过少：{xid_hits}（应 ≥ 10）"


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
    rpc_caps = [
        (label, p)
        for label, p in _available_captures()
        if p.name in {"profinet.pcap", "pro.pcap", "pro3.pcap"}
    ]
    if not rpc_caps:
        pytest.skip("RPC 真样本不在位")

    checked = 0
    for label, pcap in rpc_caps:
        rows = _run_tshark_fields(pcap, _TS_FIELDS)
        packets = rdpcap(str(pcap))
        for idx, pkt in enumerate(packets, start=1):
            payload = _rpc_payload(pkt)
            if payload is None or len(payload) < 100 or payload[0] != 4:
                continue
            # 1) 本仓 parser 现在能吃下 LE-DREP
            stub = rpc.parse_dce_rpc_stub(payload)
            assert stub["drep_mode"] == "little", (
                f"{label} 帧 {idx}：真设备 RPC 应为 LE-DREP，读到 {stub['drep_mode']}"
            )
            # 2) 与 tshark 的 dcerpc 头字段逐个对拍
            row = rows.get(idx, {})
            tv_opnum = _norm_int(row.get("dcerpc.opnum", ""))
            tv_frag = _norm_int(row.get("dcerpc.dg_frag_len", ""))
            if tv_opnum is not None:
                assert tv_opnum == stub["opnum"], (
                    f"{label} 帧 {idx}：opnum 不一致 —— tshark={tv_opnum} vs 我们={stub['opnum']}"
                )
            if tv_frag is not None:
                assert tv_frag == stub["fragment_length"], (
                    f"{label} 帧 {idx}：fragment_length 不一致 —— "
                    f"tshark={tv_frag} vs 我们={stub['fragment_length']}"
                )
            checked += 1
    assert checked >= 5, f"至少应交叉验证 5 帧 LE-DREP RPC，实际 {checked}"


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
