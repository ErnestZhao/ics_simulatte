"""ENIP / CIP 设备侧服务端 —— 自研的封装层应答与 CIP 对象字典。

⚠️ **外部没有可当服务端用的纯 Python EtherNet/IP 栈**（本机逐个核验过）：
``cpppo`` 装不上 —— 它声明 ``greenery>=2.0,<3.0``，而 2.1 既无 wheel、sdist 又
在元数据生成阶段失败；3.3.7 能装，装上后 ``cpppo/automata.py`` 报
``'pattern' object has no attribute 'fsm'``。``pycomm3`` 只有客户端。所以服务
端落在计划第四节的「自研对端复用本仓 codec」那一档，与
:mod:`icsgen.protocols.pnio.server` 同一条路；客户端另有 pycomm3 可用（见
:mod:`icsgen.live.endpoints.enip`）。

错误码**由本服务端按自己的对象字典判定**产生，不是在调用方手里编的：路径指
到没有的类 / 实例 → 0x05，属性没定义 → 0x14，服务没实现 → 0x08，标签不存在
→ 0x16，请求数据不足 → 0x13，封装命令不认 → 封装状态 0x0001。要让某个操作真
回异常，就把它的参数顶到本模型之外（见端点里的触发表）。本服务端只会照本模
型答，答出什么是它自己算的。

## 明确不做的事（与 :mod:`icsgen.live.endpoints.s7` /
## :mod:`icsgen.protocols.pnio.server` 同一口径）

1. **不做会话状态机** —— 没 RegisterSession 也照答 SendRRData，会话句柄原样
   回显。catalog 把每个操作当独立的一问一答，一旦加上状态机，一个异常变体就
   会把后面所有操作连累成「无效会话」。真设备在这里会回 0x0064（Invalid
   Session Handle —— 取自本机 ``tshark -G values`` 的 ``enip.status`` 值表）。
2. **不实现标签掩码代数** —— ``enip.read_modify_write_tag`` 与
   ``enip.write_tag_structured`` 的数据块是 :data:`icsgen.protocols.enip.
   layouts.LAYOUTS` 里 ``cip_tag_rmw`` 的 mask / or_mask / and_mask 三字段，
   本仓**没有**这套运算的规范依据（:mod:`icsgen.protocols.enip.cip` 关于 0x4F
   的注释登记过同一件事）。没有依据就不发明语义：本服务端对这两个服务回
   0x08（服务未实现），而不是假装算了一个值。
3. **UnregisterSession 不回应答** —— pycomm3 的
   ``UnRegisterSessionRequestPacket.no_response`` 就是 ``True``，一个跑在真设备
   上的成熟实现认定这一帧没有回。场景里对应写 ``expect_response: false``。
4. **只实现五个 CIP 服务** —— 见 :data:`IMPLEMENTED_SERVICES`。对象字典里的东
   西是「属性 = 1 的三个对象 + 一条标签」，本模型里没有可复位的设备状态，所以
   连规范里最正当的 Reset 也答 0x08 —— 答成功却什么都不复位，那是假的成功。

## 于是 live 会暴露 catalog 的两处应答布局

这两条不是本服务端造成的偏差，而是真设备的行为把布局顶出来了，登记在这儿以
免被误读成字节漂移：

* ``cip_write_attribute`` 的应答布局里有一个 ``value`` 字段，而 Set_Attribute
  _Single 的响应**没有响应数据**（ODVA CIP Vol 1 的通用服务表）；
* ``cip_no_data`` 的应答布局是空的，而 Get_Attributes_All 的响应**带着全部属
  性值**。

CIP 与 ENIP 的封装层**全程小端**（身份项里的 16 位修订字除外，见
:func:`icsgen.protocols.enip.framing.build_list_identity_reply`），本模块只
复用 ``framing`` / ``cip`` / ``epath`` 的编解码，不另起一套字节口径。
"""

from __future__ import annotations

import contextlib
import socket
import struct
import threading
from typing import Mapping, Sequence

from . import cip, epath, framing

#: ENIP 的默认端口（与生成器同一个事实源）
DEFAULT_PORT = framing.DEFAULT_PORT

# ---- 封装状态码（本机 tshark 的 enip.status 值表里都有对名）----
#: 0x0001 Invalid Command
ENIP_STATUS_INVALID_COMMAND = 0x0001
#: 0x0003 Incorrect Data —— 封装数据块解不出 CIP 项
ENIP_STATUS_INCORRECT_DATA = 0x0003
#: 0x0064 Invalid Session Handle（本服务端不检查会话，留着备说明用）
ENIP_STATUS_INVALID_SESSION = 0x0064
#: 0x0065 Invalid Length —— 数据块长度不足该命令所需
ENIP_STATUS_INVALID_LENGTH = 0x0065
#: 0x0069 Unsupported Protocol Revision —— RegisterSession 的版本不是 1
ENIP_STATUS_UNSUPPORTED_REVISION = 0x0069

# ---- CIP 通用状态码（本服务端会答的那几个）----
#: 0x04 路径段错（缺属性段、路径解不开）
GS_PATH_SEGMENT_ERROR = 0x04
#: 0x05 路径指到的类 / 实例不存在
GS_PATH_DESTINATION_UNKNOWN = 0x05
#: 0x08 该服务在本对象上没实现
GS_SERVICE_NOT_SUPPORTED = 0x08
#: 0x13 请求数据不足
GS_NOT_ENOUGH_DATA = 0x13
#: 0x14 这条属性对象字典里没有
GS_ATTRIBUTE_NOT_SUPPORTED = 0x14
#: 0x16 对象不存在（标签表里没有这条标签）
GS_OBJECT_DOES_NOT_EXIST = 0x16
#: 0x24 消息格式错（CIP 体连服务码 + 路径长度都凑不齐）
GS_INVALID_MESSAGE_FORMAT = 0x24

#: 承载 CIP 消息的两个项类型（SendRRData 的第 0 项常是 0x0000 空地址项，
#: 所以**不能**按位置取项，必须按类型码找 —— 实测 pycomm3 就是两项布局）
CIP_ITEM_TYPES = frozenset({framing.ITEM_UNCONNECTED_DATA, framing.ITEM_CONNECTED_DATA})

#: 本服务端真实现的 CIP 服务码。其余一律 0x08 —— 理由见模块开头的第 4 条
IMPLEMENTED_SERVICES = frozenset({0x01, 0x0E, 0x10, 0x4C, 0x4D})
#: 按请求数据里的标签身份寻址的两个服务（0x4C / 0x4D）
TAG_SERVICES = frozenset({0x4C, 0x4D})


def default_objects() -> dict[tuple[int, int], dict[int, int]]:
    """设备持有的对象字典：``{(类, 实例): {属性: 值}}``。

    三个对象正是 catalog 三条默认路径的落点 —— 标识（类 1）、消息路由器
    （类 2）、连接管理器（类 6），每个都只有实例 1，属性 1..7 全为 1。取 1 是
    为了与 ``cip_read_attribute`` 应答布局的缺省值对齐（否则每个正常读都多出
    一处与语义无关的偏差）；越到这些之外的类 / 实例 / 属性，就是本模型里没有
    的东西，服务端据此判错。
    """
    return {(class_id, 0x0001): {n: 1 for n in range(1, 8)} for class_id in (0x01, 0x02, 0x06)}


def default_tags() -> dict[tuple[int, int], int]:
    """标签表：``{(标签类型, 标签 id): 16 位值}``。

    只有 ``(13, 1)`` 这一条 —— 与 ``cip_tag_read`` / ``cip_tag_write`` 布局的
    缺省 ``tag_type=13`` / ``tag_id=1`` 对上；``tag_id`` 顶到别处就是这条标签
    设备没有，服务端按 0x16 答。
    """
    return {(13, 1): 1}


def build_send_data_payload(
    items: Sequence[tuple[int, bytes]], interface: int, timeout: int
) -> bytes:
    """SendRRData / SendUnitData 的数据块：接口句柄 + 超时 + 若干项。

    与 :func:`icsgen.protocols.enip.framing.build_send_data_payload` 同构，但要
    支持**多项** —— 应答得按请求的项布局回：客户端给了空地址项 + CIP 项，就两
    项一起回，而 framing 那个只造单项。
    """
    out = struct.pack("<IHH", interface & 0xFFFFFFFF, timeout & 0xFFFF, len(items))
    for type_id, data in items:
        if len(data) > 0xFFFF:
            raise ValueError(f"CIP 消息过长：{len(data)} 字节（上限 65535）")
        out += struct.pack("<HH", type_id & 0xFFFF, len(data)) + data
    return out


def build_sockaddr(ip: str, port: int) -> bytes:
    """16 字节的 sockaddr_in：族(2) + 端口(2，网络序) + 地址(4) + 补零(8)。

    ListIdentity 的身份项要写设备**自己的**监听地址 —— 真设备不会报
    ``0.0.0.0:0``，而 :func:`icsgen.protocols.enip.framing.build_list_identity_reply`
    的缺省是全零。长度不足 16 字节会让整个身份项错位（framing 那边已拦），这
    里按构造保证正好 16。
    """
    return struct.pack(">HH", 2, port & 0xFFFF) + socket.inet_aton(ip) + b"\x00" * 8


def _logical_segments(path: bytes) -> dict[str, int]:
    """把路径拆成 ``{class, instance, attribute, ...}``；解不开就抛 ValueError。"""
    out: dict[str, int] = {}
    for segment in epath.parse_path(path):
        if segment.get("family") != "logical":
            continue
        kind = str(segment["kind"])
        if kind not in out:
            out[kind] = int(segment["value"])
    return out


class EnipDeviceServer:
    """ENIP / CIP 设备（Target）模拟端。

    :meth:`handle_frame` 是纯函数式的核心：一帧进、一帧出（``None`` = 不该
    答），互通校验直接测它；:meth:`start` 把它架在真 TCP 监听上。
    """

    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = DEFAULT_PORT,
        objects: Mapping[tuple[int, int], Mapping[int, int]] | None = None,
        tags: Mapping[tuple[int, int], int] | None = None,
        product_name: bytes = b"icsgen",
        vendor_id: int = 0x0043,
        device_type: int = 0x000C,
    ) -> None:
        self.host = host
        self._requested_port = port
        self.product_name = product_name
        self.vendor_id = vendor_id
        self.device_type = device_type
        #: 对象字典与标签表：写服务会真改它们，所以同一连接里的后续读能看见
        self._objects: dict[tuple[int, int], dict[int, int]] = {
            key: dict(value) for key, value in (objects or default_objects()).items()
        }
        self._tags: dict[tuple[int, int], int] = dict(tags or default_tags())
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._handlers: list[threading.Thread] = []
        self._running = threading.Event()
        self._next_handle = framing.SESSION_HANDLE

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

    # ------------------------------------------------------ 封装层处理

    def handle_frame(self, frame: bytes) -> bytes | None:
        """一帧封装报文 → 应答帧；``None`` 表示这一帧本服务端**不该答**。"""
        head = framing.parse_frame(frame)
        command = int(head["command"])
        context = bytes(head["context"])
        payload = bytes(head["payload"])[: int(head["length"])]

        if command == framing.COMMAND_REGISTER_SESSION:
            return self._reply_register(command, context, payload)
        session = int(head["session"]) or self._fresh_handle()
        if command == framing.COMMAND_UNREGISTER_SESSION:
            # pycomm3 认定这一帧没有应答（模块开头第 3 条）
            return None
        if command in framing.LIST_REPLY_BUILDERS:
            body = framing.LIST_REPLY_BUILDERS[command]()
            if command == framing.COMMAND_LIST_IDENTITY:
                body = framing.build_list_identity_reply(
                    vendor_id=self.vendor_id,
                    device_type=self.device_type,
                    product_name=self.product_name,
                    socket_address=build_sockaddr(self.host, self.port),
                )
            return framing.build_frame(command, body, session=session, context=context)
        if command in (framing.COMMAND_SEND_RR_DATA, framing.COMMAND_SEND_UNIT_DATA):
            return self._reply_send_data(command, session, context, payload)
        # 不认的封装命令：数据块空着，错误在封装状态上
        return framing.build_frame(
            command, b"", session=session, context=context,
            status=ENIP_STATUS_INVALID_COMMAND,
        )

    def _fresh_handle(self) -> int:
        """下一个会话句柄。

        本端不维护会话（模块开头第 1 条）：请求带了句柄就原样回显，没带才给
        一个新号 —— 回显是为了让抓下来的这一对帧在 ``enip.session`` 上对得上，
        而不是假造一个真设备的号码。
        """
        with self._lock:
            handle = self._next_handle
            self._next_handle += 1
        return handle

    def _reply_register(
        self, command: int, context: bytes, payload: bytes
    ) -> bytes:
        """RegisterSession：版本必须是 1，否则封装状态 0x0069。"""
        if len(payload) < 4:
            return framing.build_frame(
                command, b"", session=0, context=context,
                status=ENIP_STATUS_INVALID_LENGTH,
            )
        version, options = struct.unpack("<HH", payload[:4])
        if version != 1:
            # 失败应答仍按 Register Session Response 的固定形状给 8 字节（回显请求
            # 里的版本与选项，句柄置 0）：ODVA Vol 2 表 2-3.4 的响应数据就是这个
            # 形状，错误只体现在 Status 上。给 0 长度也读得通（Nil Response），但
            # Wireshark 的 ENIP 解析器不看 Status 就先读 8 字节，会把整帧标成
            # Malformed —— 抓包验收里就成了「我们的字节有问题」。
            # 与上面那条的区别：那一支的请求本身就不成帧，回 Nil 才是对的。
            body = struct.pack("<HHI", version, options, 0)
            return framing.build_frame(
                command, body, session=0, context=context,
                status=ENIP_STATUS_UNSUPPORTED_REVISION,
            )
        handle = self._fresh_handle()
        body = struct.pack("<HHI", version, options, handle)
        return framing.build_frame(command, body, session=handle, context=context)

    def _reply_send_data(
        self, command: int, session: int, context: bytes, payload: bytes
    ) -> bytes:
        """把请求里的 CIP 项换成应答，其余项原样回送。"""
        try:
            info = framing.parse_send_data(payload)
        except ValueError:
            return framing.build_frame(
                command, b"", session=session, context=context,
                status=ENIP_STATUS_INCORRECT_DATA,
            )
        cip_item = next(
            (item for item in info["items"] if int(item["type_id"]) in CIP_ITEM_TYPES), None
        )
        if cip_item is None:
            return framing.build_frame(
                command, b"", session=session, context=context,
                status=ENIP_STATUS_INCORRECT_DATA,
            )
        cip_reply = self.handle_cip(bytes(cip_item["data"]))
        items = [
            (
                int(item["type_id"]),
                cip_reply if item is cip_item else bytes(item["data"]),
            )
            for item in info["items"]
        ]
        body = build_send_data_payload(items, int(info["interface"]), int(info["timeout"]))
        return framing.build_frame(command, body, session=session, context=context)

    # ---------------------------------------------------------- CIP 处理

    def handle_cip(self, message: bytes) -> bytes:
        """一条 CIP 消息 → 应答消息。

        封装状态恒为 0：CIP 的错误走响应里的通用状态，不走封装层 —— 与
        :meth:`icsgen.protocols.enip.adapter.EnipAdapter.build_response` 对
        ``carries_cip`` 操作的口径一致。
        """
        try:
            request = cip.parse_request(message)
        except ValueError:
            # 连服务码 / 路径长度都凑不齐，或声明的路径比实际长：格式错。
            # 服务码能摸到一个字节就照它回（响应得带请求那个服务码），摸不到才
            # 落回 0
            service = message[0] & cip.CIP_SC_MASK if message else 0
            return cip.build_reply(service, GS_INVALID_MESSAGE_FORMAT)
        service = int(request["service"])
        general, data = self.handle_service(
            service, bytes(request["path"]), bytes(request["data"])
        )
        return cip.build_reply(service, general, b"", data)

    def handle_service(self, service: int, path: bytes, data: bytes) -> tuple[int, bytes]:
        """按对象字典判定一次 CIP 请求，返回（通用状态，响应数据）。

        检查顺序就是真路由器的顺序：**先解路径**（类 / 实例存不存在），**再看
        这个对象支不支持该服务**，最后才看属性与请求数据。顺序反了会让一个不存
        在的类拿到 0x08，而它该拿 0x05。
        """
        try:
            segments = _logical_segments(path)
        except ValueError:
            return GS_PATH_SEGMENT_ERROR, b""
        class_id = segments.get("class")
        instance_id = segments.get("instance")
        attribute_id = segments.get("attribute")
        if class_id is None or instance_id is None:
            return GS_PATH_SEGMENT_ERROR, b""
        key = (class_id, instance_id)
        with self._lock:
            if key not in self._objects:
                return GS_PATH_DESTINATION_UNKNOWN, b""
            if service not in IMPLEMENTED_SERVICES:
                return GS_SERVICE_NOT_SUPPORTED, b""
            return self._dispatch(service, key, attribute_id, data)

    def _dispatch(
        self, service: int, key: tuple[int, int], attribute_id: int | None, data: bytes
    ) -> tuple[int, bytes]:
        """已定址、已确认支持的服务的取值 / 落值逻辑（调用方须持锁）。"""
        if service == 0x01:
            obj = self._objects[key]
            if data:
                # Get_Attributes_All 的请求数据必须是空的
                return GS_INVALID_MESSAGE_FORMAT, b""
            values = [obj[attribute] for attribute in sorted(obj)]
            return 0, b"".join(struct.pack("<H", value & 0xFFFF) for value in values)
        if service in TAG_SERVICES:
            return self._tag_service(service, data)
        if attribute_id is None:
            # Get / Set_Attribute_Single 的路径必须到属性那一层
            return GS_PATH_SEGMENT_ERROR, b""
        obj = self._objects[key]
        if attribute_id not in obj:
            return GS_ATTRIBUTE_NOT_SUPPORTED, b""
        if service == 0x0E:
            return 0, struct.pack("<H", obj[attribute_id] & 0xFFFF)
        if len(data) < 2:
            return GS_NOT_ENOUGH_DATA, b""
        obj[attribute_id] = int.from_bytes(data[:2], "little")
        return 0, b""

    def _tag_service(self, service: int, data: bytes) -> tuple[int, bytes]:
        """Read_Tag / Write_Tag：寻址看请求数据里的（类型, id），不看路径。

        数据块布局与本仓 ``cip_tag_read`` / ``cip_tag_write`` 一致 —— 这是
        自研对端与 catalog 共用的一份口径，**不是** ODVA 的 ANSI 扩展符号路径
        （:mod:`icsgen.protocols.enip.cip` 关于 0x4C–0x4F 的注释登记过这个取舍）。
        """
        if len(data) < 6:
            # 类型 2 字节 + id 4 字节是寻址的下限，读与写都少不了
            return GS_NOT_ENOUGH_DATA, b""
        tag_type, tag_id = struct.unpack("<HI", data[:6])
        key = (tag_type, tag_id)
        if key not in self._tags:
            return GS_OBJECT_DOES_NOT_EXIST, b""
        if service == 0x4C:
            return 0, struct.pack("<HHH", 1, tag_type, self._tags[key] & 0xFFFF)
        if len(data) < 8:
            return GS_NOT_ENOUGH_DATA, b""
        self._tags[key] = int.from_bytes(data[6:8], "little")
        return 0, struct.pack("<HH", 1, tag_type)

    # -------------------------------------------------------- 真监听循环

    def start(self) -> "EnipDeviceServer":
        """起一个真 TCP 监听，逐连接切帧应答。"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self._requested_port))
        sock.listen(4)
        self._sock = sock
        self._running.set()
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()
        return self

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while self._running.is_set():
            try:
                conn, _addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            conn.settimeout(0.5)
            thread = threading.Thread(target=self._serve_conn, args=(conn,), daemon=True)
            self._handlers.append(thread)
            thread.start()

    def _serve_conn(self, conn: socket.socket) -> None:
        """一条连接上的帧循环：按封装头的 length 切帧，粘包与半包都吃得下。

        连接套接字必须由本线程关掉：:meth:`stop` 只关得住监听套接字，已
        accept 的那些留在线程手里 —— 不关就会在垃圾回收时报
        ResourceWarning（``filterwarnings = error`` 下直接变成测试错误）。
        """
        buffer = bytearray()
        with contextlib.closing(conn):
            while self._running.is_set():
                try:
                    chunk = conn.recv(65535)
                except (TimeoutError, OSError):
                    continue
                if not chunk:
                    break
                buffer += chunk
                frames, buffer = _slice_frames(bytes(buffer))
                for frame in frames:
                    try:
                        response = self.handle_frame(frame)
                    except ValueError:
                        continue
                    if response is None:
                        continue
                    try:
                        conn.sendall(response)
                    except OSError:
                        return

    def stop(self) -> None:
        self._running.clear()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None
        for thread in self._handlers:
            thread.join(timeout=1.0)
        self._handlers.clear()


def _slice_frames(data: bytes) -> tuple[list[bytes], bytes]:
    """按 ``24 + length`` 切出完整帧，返回（帧列表，剩下的半包）。"""
    frames: list[bytes] = []
    offset = 0
    while len(data) - offset >= framing.HEADER_LEN:
        length = int.from_bytes(data[offset + 2 : offset + 4], "little")
        total = framing.HEADER_LEN + length
        if len(data) - offset < total:
            break
        frames.append(data[offset : offset + total])
        offset += total
    return frames, bytearray(data[offset:])
