"""PROFINET IO Device 侧服务端 —— 自研的发现、连接管理与记录读写。

⚠️ **没有现成的 Python 实现可复用**（这是与 P3 的 snap7 驱动最大的不同）：
本服务端与生成器**共用同一套字节层**（`rpc.py` / `dcp.py`）—— 服务端报文即
生成器产物，编码 ⇄ 解码双向自证。

收帧方式按裁定 P4-17 分两种：

  · **RPC / CM 走普通 UDP socket**（默认 34964）—— 跨平台、无需特权，本模块
    的 `PnioIoDeviceServer.start()` 起的就是这一层，也是互通验收的最低覆盖；
  · **DCP 与 RT 走二层**（AF_PACKET，需 `CAP_NET_RAW`）—— `run_pnio_server`
    对 `transport="l2"` 起的是 :meth:`PnioIoDeviceServer.start_l2` 那个**真**
    二层收发循环（只答 DCP，RT / PTCP 的循环帧本来就没有应答），**无权限时
    明确报错**（不静默降级），相关测试在没有权限时 skip 并登记。

## 错误应答由**请求参数**触发，不做 AR 状态机

真设备对一条请求报错，要么是因为参数本身越界（记录不存在、槽位不存在、
ARType 不认），要么是因为状态不对（没连接就读写）。本服务端**只实现前者**：
每一条应答只看这一帧里写了什么，不记得上一帧建立过什么 AR。

WHY：目录把每个操作当独立的一问一答（与 :mod:`icsgen.live.endpoints.s7` 登记
的「下载三件套有状态」同一口径）—— 一旦把状态机加上去，一个 boundary 变体
的 Connect 就会把 AR 顶坏，连累同一会话里后面所有操作全部拿错误应答，数据集
反而失真。真设备的「未连接就读写」那一类拒答，在 live 路径里交给参数越界
（不存在的记录 / 槽位）来表达。

PROFINET 全链路**大端** —— 本模块解析走的都是 `rpc.py` / `dcp.py` 的大端解码器。
"""

from __future__ import annotations

import socket
import struct
import threading
from typing import TYPE_CHECKING, Callable, Iterable

from . import dcp, rpc, rt

if TYPE_CHECKING:  # pragma: no cover - 只为类型标注，不在运行时拉起 live
    from ...live.l2 import L2Channel

#: RPC / CM 层的 UDP 端口（与生成器侧同一个事实源）
RPC_PORT = rpc.RPC_PORT
#: 二层 PROFINET EtherType
PROFINET_ETHERTYPE = 0x8892

#: 设备认下来的 ARType —— 取 tshark `pn_io.ar_type` 值表里**非 reserved** 的
#: 那几个（0x01 IO Controller AR / 0x03 IOCARCIR / 0x06 IO Supervisor AR /
#: 0x10 RT_CLASS_3 / 0x20 sysred·CiR）；目录缺省的 1 在里面
AR_TYPES_VALID = (0x01, 0x03, 0x06, 0x10, 0x20)
#: ControlCommand 的已知位（Scapy `pnio_rpc.py:379-386` 用的是 bit 0..6）——
#: 高位置上了就是设备不认的命令
CONTROL_COMMAND_BITS_VALID = 0x007F
#: Control 块的块类型集合（`build_iocd_control_block` 按命令位选其一）
CONTROL_BLOCK_TYPES = frozenset(
    {
        rpc.CONTROL_BLOCK_TYPE_PRM_END,
        rpc.CONTROL_BLOCK_TYPE_PLUG,
        rpc.CONTROL_BLOCK_TYPE_APPLICATION_READY,
        rpc.CONTROL_BLOCK_TYPE_APPLICATION_READY_PLUG,
        rpc.CONTROL_BLOCK_TYPE_RELEASE,
        rpc.CONTROL_BLOCK_TYPE_READY_FOR_COMPANION,
        rpc.CONTROL_BLOCK_TYPE_READY_FOR_RT_CLASS_3,
        rpc.CONTROL_BLOCK_TYPE_PRM_BEGIN,
    }
)
#: DCP 的四个二层 frameID —— **只有这几个才交给 DCP 处理器**。RT / PTCP 的
#: 帧同样跑在 0x8892 上，先按 DCP 头去解会把循环数据的某个字节当成
#: service_id，答出一段无意义的报文
DCP_FRAME_IDS = frozenset(
    {
        rt.DCP_GET_SET,
        rt.DCP_IDENTIFY_REQUEST,
        rt.DCP_IDENTIFY_RESPONSE,
        rt.DCP_HELLO_REQUEST,
    }
)
#: WriteMultiple（批量参数化写）用的通配定位：api / slot / subslot 全 1，
#: 具体写给谁只看那个 index（0xE040 / 0xE041）。这种请求设备收下但**不逐条
#: 落到记录集** —— 落下去会让后面一次单条读到批量写的字节
WILDCARD_ADDRESS = (0xFFFFFFFF, 0xFFFF, 0xFFFF)

_ON_READY = Callable[["PnioIoDeviceServer"], None]


def _live_l2() -> tuple[type["L2Channel"], type[Exception]]:
    """惰性拿 :class:`icsgen.live.l2.L2Channel` 与它的报错类型。

    WHY 惰性：拉一下 :mod:`icsgen.live` 会连带把 scapy 与抓包依赖都 import
    进来（它的 `__init__` 还引了 runner），而本模块要在**任何**平台被 import
    —— UDP 路径与全部字节测试不该因此依赖 live 包。与
    :func:`icsgen.live.endpoints.s7._import_snap7` 同一条理由。
    """
    from ...live.errors import LiveUnavailableError
    from ...live.l2 import L2Channel

    return L2Channel, LiveUnavailableError


def _parse_rw_block(body: bytes) -> dict:
    """从读写块的体里取出定位四元组（`_io_rw_body` 的逆运算）。

    体布局（58 字节，**全大端**）：`seqNum(2) | ARUUID(16) | API(4) |
    Slot(2) | Subslot(2) | padding(2) | index(2) | recordDataLength(4) |
    RWPadding(24)`。
    """
    block = rpc.parse_rpc_block(body)
    inner = block["body"]
    if len(inner) < 34:
        raise ValueError(f"读写块体不足 34 字节：{len(inner)}")
    api = struct.unpack(">I", inner[18:22])[0]
    slot, subslot = struct.unpack(">HH", inner[22:26])
    index = struct.unpack(">H", inner[28:30])[0]
    record_data_length = struct.unpack(">I", inner[30:34])[0]
    return {
        "block_type": block["block_type"],
        "api": api,
        "slot": slot,
        "subslot": subslot,
        "index": index,
        "record_data_length": record_data_length,
    }


class PnioIoDeviceServer:
    """PROFINET IO Device 模拟端。

    同进程的 `handle_rpc_request` / `handle_dcp_request` 是互通校验的主体
    （编一次码、解一次码、读回同样的值）；`start` / `stop` 把它架在真实
    UDP socket 上。
    """

    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = RPC_PORT,
        device_name: str = "device1",
        records: Iterable[tuple[int, int, int, int]] | None = None,
    ) -> None:
        self.host = host
        self._requested_port = port
        self.device_name = device_name
        #: 过程映像：记录四元组 -> 记录数据
        self._records: dict[tuple[int, int, int, int], bytes] = {}
        #: 设备**真的持有**的记录集。`None` = 不设限（既有互通校验的口径：
        #: 写即存、读未写过的返回空）；给了具体集合就是真设备的记账：
        #: 越界的读写直接拿 PNIORW 错误应答，不再默默收下
        self._declared: frozenset[tuple[int, int, int, int]] | None = (
            None if records is None else frozenset(tuple(int(v) for v in key) for key in records)
        )
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._l2: "L2Channel | None" = None
        self._l2_thread: threading.Thread | None = None
        self._running = threading.Event()

    # -------------------------------------------------------------- 地址

    @property
    def port(self) -> int:
        """实际绑定端口（传 0 时由内核分配，供测试取用）。"""
        if self._sock is not None:
            return self._sock.getsockname()[1]
        return self._requested_port

    @property
    def address(self) -> tuple[str, int]:
        return (self.host, self.port)

    # ---------------------------------------------------- RPC / CM 处理

    def handle_rpc_request(self, payload: bytes) -> bytes:
        """解一帧 RPC / CM 请求 → 存 / 取过程映像 → 造响应帧。

        错误应答走 NDR 的 `status` 四字节（见 :func:`icsgen.protocols.pnio.rpc.ndr_status`），
        **应答体仍然带 ARBlockRes**：实测空体会让 tshark 报
        `[Malformed Packet]`，真设备的错误应答也是带 AR 块的。
        """
        stub = rpc.parse_dce_rpc_stub(payload)
        opnum = stub["opnum"]
        ar_res = rpc.build_ar_block_res()
        status = rpc.STATUS_OK

        if opnum == rpc.OPNUM_CONNECT:
            if self._ar_type(stub["body"]) not in AR_TYPES_VALID:
                # ARType 不认：只回 AR 块，不再往下进参数化阶段
                return self._rpc_response(opnum, ar_res, b"", rpc.STATUS_CONNECT_FAULTY_AR)
            body = (
                ar_res
                + rpc.build_iocr_block_res()
                + rpc.build_alarm_cr_block_res()
                + rpc.build_module_diff_block(apis=[])
            )
            record_data = b""
        elif opnum == rpc.OPNUM_RELEASE:
            body, record_data = ar_res, b""
        elif opnum == rpc.OPNUM_CONTROL:
            command = self._control_command(stub["body"])
            if command is None or command & ~CONTROL_COMMAND_BITS_VALID:
                return self._rpc_response(
                    opnum, ar_res, b"", rpc.STATUS_CONTROL_FAULTY_BLOCK
                )
            body, record_data = ar_res, b""
        elif opnum in (rpc.OPNUM_READ, rpc.OPNUM_READ_IMPLICIT):
            key = self._key(_parse_rw_block(stub["body"]))
            status = self._access_status(key)
            # 报错时不返数据：真设备不会先把没分配的记录读出来给你
            record_data = b"" if status else self._records.get(key, b"")
            body = ar_res
        elif opnum == rpc.OPNUM_WRITE:
            rw = _parse_rw_block(stub["body"])
            key = self._key(rw)
            if key[:3] == WILDCARD_ADDRESS:
                # 批量参数化：通配地址不是「这条记录没配」，设备照单收下
                body, record_data = ar_res, b""
            else:
                status = self._access_status(key)
                if not status:
                    self._records[key] = stub["record_data"]
                body, record_data = ar_res, b""
        else:
            raise ValueError(f"服务端暂不支持的 opnum：{opnum}")

        return self._rpc_response(opnum, body, record_data, status)

    @staticmethod
    def _rpc_response(opnum: int, body: bytes, record_data: bytes, status: int) -> bytes:
        """按请求的 opnum 造应答，NDR `status` 放在它该在的位置。"""
        return rpc.build_dce_rpc_stub(
            opnum=opnum,
            ptype=rpc.PTYPE_RESPONSE,
            interface_id=rpc.UUID_IO_CONTROLLER_INTERFACE,
            body=body,
            record_data=record_data,
            status=status,
        )

    @staticmethod
    def _ar_type(body: bytes) -> int | None:
        """从请求的第一个块里取 ARType（ARBlockReq 体的头两字节）。"""
        try:
            block = rpc.parse_rpc_block(body)
        except ValueError:
            return None
        if block["block_type"] != rpc.BLOCK_TYPE_AR_BLOCK_REQ:
            return None
        inner = block["body"]
        if len(inner) < 2:
            return None
        return struct.unpack(">H", inner[:2])[0]

    @staticmethod
    def _control_command(body: bytes) -> int | None:
        """取 ControlCommand —— 块体偏移 22 的那两字节。

        布局（`build_iocd_control_block`）：`padding(2) | ARUUID(16) |
        SessionKey(2) | AlarmSequenceNumber(2) | ControlCommand(2) | 属性(2)`。
        不是 Control 块返回 None（调用方把它当错误处理，而不是当合法命令）。
        """
        try:
            block = rpc.parse_rpc_block(body)
        except ValueError:
            return None
        if block["block_type"] not in CONTROL_BLOCK_TYPES:
            return None
        inner = block["body"]
        if len(inner) < 24:
            return None
        return struct.unpack(">H", inner[22:24])[0]

    def _access_status(self, key: tuple[int, int, int, int]) -> int:
        """这条记录访问该不该报错（没给记录集时恒为 OK，保持既有行为）。"""
        if self._declared is None or key in self._declared:
            return rpc.STATUS_OK
        # 同一个槽/子槽下还有别的记录 → 是索引错；否则整个位置都不存在
        same_place = [other for other in self._declared if other[:3] == key[:3]]
        return rpc.STATUS_ACCESS_INVALID_INDEX if same_place else rpc.STATUS_ACCESS_INVALID_SLOT

    @staticmethod
    def _key(rw: dict) -> tuple[int, int, int, int]:
        return (rw["api"], rw["slot"], rw["subslot"], rw["index"])

    # --------------------------------------------------------- DCP 处理

    def handle_dcp_request(self, payload: bytes) -> bytes | None:
        """解一帧二层 DCP 请求 → 造 DCP 响应（含二层 frameID）。

        只答四个**请求**形态：Identify / Hello 直接答，Get / Set 按设备
        真的有的块答。不该答的两类直接返回 None：

        · frameID 不在 DCP 名单里（RT / PTCP 的循环帧本来就没有应答）；
        · `service_type != 0`（那是响应形态的帧，不是发给设备的）。

        不支持的 option / 服务回 :data:`icsgen.protocols.pnio.dcp.DCP_RESPONSE_NOT_SUPPORTED`
        且**不带 Error 块** —— 两套 dissector 都不解那个块，带上只会多一条
        `Warning/Undecoded`（实测裁定见 `dcp.py` 里的常量注释）。
        """
        if len(payload) < 2:
            return None
        frame_id = int.from_bytes(payload[:2], "big")
        if frame_id not in DCP_FRAME_IDS:
            return None
        message = payload[2:]  # 去掉二层 frameID(2)
        try:
            header = dcp.parse_dcp_header(message)
        except ValueError:
            return None
        if header["service_type"] != dcp.DCP_REQUEST:
            return None
        service_id = header["service_id"]
        xid = header["xid"]

        if service_id == dcp.DCP_SERVICE_IDENTIFY:
            # Identify 不分 option：真设备就是把自己能报的都报上去
            return self._dcp_reply(rt.DCP_IDENTIFY_RESPONSE, service_id, xid, self._all_blocks())
        if service_id == dcp.DCP_SERVICE_HELLO:
            return self._dcp_reply(rt.DCP_HELLO_REQUEST, service_id, xid, b"")
        if service_id == dcp.DCP_SERVICE_GET:
            return self._dcp_get_reply(header, message)
        if service_id == dcp.DCP_SERVICE_SET:
            return self._dcp_set_reply(header, message)
        return None

    def _dcp_reply(
        self,
        frame_id: int,
        service_id: int,
        xid: int,
        blocks: bytes,
        service_type: int = dcp.DCP_RESPONSE,
    ) -> bytes:
        """拼一个 DCP 应答：二层 frameID + DCP 报文。"""
        message = dcp.build_dcp_message(
            service_id=service_id, service_type=service_type, xid=xid, blocks=blocks
        )
        return frame_id.to_bytes(2, "big") + message

    def _dcp_not_supported(self, frame_id: int, service_id: int, xid: int) -> bytes:
        """「不支持」应答：只置 service_type=0x05，报文体空。"""
        return self._dcp_reply(
            frame_id,
            service_id,
            xid,
            b"",
            service_type=dcp.DCP_RESPONSE_NOT_SUPPORTED,
        )

    def _name_block(self) -> bytes:
        """NameOfStation 块（值以 NUL 结尾，真设备同样）。"""
        return dcp.build_block(
            option=dcp.DCP_BLOCK_DEVICE_NAME_OF_STATION[0],
            sub_option=dcp.DCP_BLOCK_DEVICE_NAME_OF_STATION[1],
            value=self.device_name.encode("ascii") + b"\x00",
        )

    def _device_id_block(self) -> bytes:
        """DeviceID 块：VendorID(2) | DeviceID(2) | Version(2)。"""
        return dcp.build_block(
            option=dcp.DCP_BLOCK_DEVICE_ID[0],
            sub_option=dcp.DCP_BLOCK_DEVICE_ID[1],
            value=struct.pack(">HHH", 0, 0, 0x0001),
        )

    def _all_blocks(self) -> bytes:
        """全选（0xFF/0xFF）时设备能交出的块。

        IP 参数块（0x01/0x02）不在列 —— 二层拓扑里设备接口本来就没配 IP，
        编一个地址回去就是构造了。
        """
        return self._name_block() + self._device_id_block()

    def _dcp_get_reply(self, header: dict, message: bytes) -> bytes:
        """Get 请求：认识的 option/sub_option 回对应块，其余回「不支持」。"""
        try:
            body = dcp.parse_dcp_get_request(message)
        except ValueError:
            return self._dcp_not_supported(rt.DCP_GET_SET, header["service_id"], header["xid"])
        option, sub_option = int(body["option"]), int(body["sub_option"])
        xid = header["xid"]
        if (option, sub_option) == (0xFF, 0xFF):
            blocks = self._all_blocks()
        elif (option, sub_option) == dcp.DCP_BLOCK_DEVICE_NAME_OF_STATION:
            blocks = self._name_block()
        elif (option, sub_option) == dcp.DCP_BLOCK_DEVICE_ID:
            blocks = self._device_id_block()
        else:
            return self._dcp_not_supported(rt.DCP_GET_SET, header["service_id"], xid)
        return self._dcp_reply(rt.DCP_GET_SET, header["service_id"], xid, blocks)

    def _dcp_set_reply(self, header: dict, message: bytes) -> bytes:
        """Set 请求：认识 NameOfStation 就真的改名并回 Ok，否则「不支持」。

        真设备接受 Set 后名字**会变**，后续 Get / Identify 就回新名 —— 这里
        跟着改（不改动才是与真设备不一致）；会话里后面的应答因此可能与
        场景声明的 `device_name` 不同，这是真实往来的结果，不是偏差。
        """
        xid = header["xid"]
        try:
            parsed = dcp.parse_dcp_message(message)
        except ValueError:
            return self._dcp_not_supported(rt.DCP_GET_SET, header["service_id"], xid)
        blocks = parsed.get("blocks") or []
        if not blocks:
            return self._dcp_not_supported(rt.DCP_GET_SET, header["service_id"], xid)
        for block in blocks:
            location = (int(block["option"]), int(block["sub_option"]))
            if location == dcp.DCP_BLOCK_DEVICE_NAME_OF_STATION:
                self.device_name = self._block_text(block["value"]) or self.device_name
            elif location not in (dcp.DCP_BLOCK_DEVICE_ID,):
                return self._dcp_not_supported(rt.DCP_GET_SET, header["service_id"], xid)
        return self._dcp_reply(rt.DCP_GET_SET, header["service_id"], xid, b"")

    @staticmethod
    def _block_text(value: object) -> str:
        """块值 → 名字文本：解析器交回来的是 **bytes**。

        直接 ``str(b"device1\\x00")`` 得到的是 ``"b'device1\\\\x00'"`` ——
        设备会把自己的名字改成一段 repr（实测抓包里 NameOfStation 就是
        ``b'device1\\x00'``）。非 ASCII 字节丢掉而不是报错：名字本来就是个
        受 ASCII 约束的 DNS 形名字。
        """
        if isinstance(value, (bytes, bytearray)):
            return bytes(value).rstrip(b"\x00").decode("ascii", "ignore")
        return str(value).rstrip("\x00")

    # ------------------------------------------------------ UDP socket 循环

    def start(self) -> "PnioIoDeviceServer":
        """在 UDP socket 上起一个后台应答循环（RPC / CM 层）。"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((self.host, self._requested_port))
        self._sock = sock
        self._running.set()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        return self

    def _serve_loop(self) -> None:
        assert self._sock is not None
        self._sock.settimeout(0.5)
        while self._running.is_set():
            try:
                data, addr = self._sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                break
            if not data or data[0] != 4:  # 只有 rpc_vers==4 才是 RPC / CM
                continue
            try:
                response = self.handle_rpc_request(data)
            except ValueError:
                continue
            try:
                self._sock.sendto(response, addr)
            except OSError:
                break

    def stop(self) -> None:
        self._running.clear()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._l2 is not None:
            self._l2.close()
            self._l2 = None
        if self._l2_thread is not None:
            self._l2_thread.join(timeout=2.0)
            self._l2_thread = None

    # -------------------------------------------------------- 二层 socket 循环

    def start_l2(
        self,
        *,
        iface: str,
        local_mac: str | None = None,
        peer_mac: str = "",
        ether_type: int = PROFINET_ETHERTYPE,
        vlan_id: int | None = None,
    ) -> "PnioIoDeviceServer":
        """在二层接口上起一个 DCP 应答循环（需 CAP_NET_RAW）。

        ``local_mac`` 缺省取那个接口自己的硬件地址；live 拓扑里则显式传场景
        声明的 ``mac_dst``（AF_PACKET 发出时内核不会改我们写好的源 MAC，所
        以接口地址与帧里的地址可以不一致，但应答要发给对端真正在用的那一个）。
        ``peer_mac`` 留空表示「谁发来就回给谁」—— 真网卡上服务未知控制器时用。
        """
        channel_cls = _live_l2()[0]
        if local_mac is None:
            from ...live.l2 import interface_mac

            local_mac = interface_mac(iface)
        channel = channel_cls(
            iface=iface,
            ether_type=ether_type,
            local_mac=local_mac,
            peer_mac=peer_mac,
            vlan_id=vlan_id,
        ).open()
        self._l2 = channel
        self._running.set()
        self._l2_thread = threading.Thread(target=self._serve_l2_loop, daemon=True)
        self._l2_thread.start()
        return self

    def _serve_l2_loop(self) -> None:
        channel = self._l2
        if channel is None:  # pragma: no cover —— 只有 start_l2 会起这个线程
            return
        error = _live_l2()[1]
        while self._running.is_set():
            try:
                request = channel.recv_request(0.5)
            except (error, OSError):
                break
            if request is None:
                continue
            try:
                reply = self.handle_dcp_request(request.payload)
            except ValueError:
                continue
            if reply is None:
                continue  # RT / PTCP 的循环帧：设备本来就不答
            try:
                channel.send(reply, dst_mac=request.src_mac)
            except (error, OSError):
                break


def l2_capture_available() -> bool:
    """本机有没有 AF_PACKET（CAP_NET_RAW）权限。"""
    if not hasattr(socket, "AF_PACKET"):
        return False
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(PROFINET_ETHERTYPE))
    except OSError:
        return False
    sock.close()
    return True


def run_pnio_server(
    *,
    transport: str = "udp",
    host: str = "0.0.0.0",
    port: int = RPC_PORT,
    iface: str = "lo",
    local_mac: str | None = None,
    peer_mac: str = "",
    vlan_id: int | None = None,
    device_name: str = "device1",
    on_ready: _ON_READY | None = None,
    block: bool = True,
) -> PnioIoDeviceServer:
    """起一个 PROFINET IO Device 服务端。

    `transport` 只认 `udp`（RPC / CM，普通 socket）与 `l2`（DCP / RT，需
    CAP_NET_RAW）—— 串口与 ISO-on-TCP 不是 PROFINET 的传输，明确报错。
    两条路各自只跑自己的循环：选 `l2` 就**只**答二层 DCP，不在背后
    悄悄再开一个 UDP 监听（那样报错现场会变成「发了不应、换个口又应了」）。
    """
    if transport == "udp":
        server = PnioIoDeviceServer(host=host, port=port, device_name=device_name)
        server.start()
    elif transport == "l2":
        if not l2_capture_available():
            raise RuntimeError(
                f"PROFINET 二层服务端（{iface}）需要 CAP_NET_RAW 权限 —— 无权限时"
                "不静默降级，请改用 --transport udp（RPC / CM 层）"
            )
        server = PnioIoDeviceServer(device_name=device_name)
        server.start_l2(
            iface=iface, local_mac=local_mac, peer_mac=peer_mac, vlan_id=vlan_id
        )
    else:
        raise ValueError(
            f"PROFINET 不支持传输 {transport!r} —— 只有 udp（RPC / CM）与 l2（DCP / RT）"
        )

    if on_ready is not None:
        on_ready(server)

    if block:
        try:
            threading.Event().wait()
        except KeyboardInterrupt:  # pragma: no cover —— 交互式 Ctrl-C
            server.stop()
    return server
