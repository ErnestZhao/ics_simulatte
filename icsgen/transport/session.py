"""TCP 会话：三次握手、数据交换、四次挥手。

一条 TCP 连接的序号是连续推进的：SYN 与 FIN 各占一个序号，数据段按载荷
长度推进。序号状态机收在这里，生成器与变异命令共用同一套记账。

初始序号固定 —— 构造路径上同一场景必得同一份字节。live 流水线不走这里，
那边可复现的只是 PDU 序列（见 :mod:`icsgen.live.runner`）。
"""

from __future__ import annotations

from .link import encapsulate
from .spec import TransportSpec

#: 客户端初始序号
CLIENT_ISN = 0x1000
#: 服务端初始序号
SERVER_ISN = 0x2000

#: TCP 序列号占 4 字节，按 2**32 取模 —— 超界要回绕而不是崩掉。
#: Scapy 用 struct.pack("!I") 打包 seq/ack，越界直接报错，所以握手、挥手
#: 与数据段一样都要取模，「seq 差 == 消耗的序号数」的不变式在回绕点才成立。
_SEQUENCE_MODULO = 2**32


def _check_isn(value: int, name: str) -> int:
    """校验初始序号。

    初始序号必须是 32 位无符号整数 —— 越界的值一路带到 Scapy 才炸成
    struct.error，在那里看不出是谁给的。构造时就拦住，错误信息才说得清
    是哪个序号、越界多少。
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} 必须是整数，收到 {value!r}")
    if not 0 <= value < _SEQUENCE_MODULO:
        raise ValueError(
            f"{name} 必须在 0..{_SEQUENCE_MODULO - 1} 之间，收到 {value}"
        )
    return value


class TcpSession:
    """一条 TCP 连接的序号状态机。

    客户端与服务端各维护一个「下一个要发的序号」；每包的 ack 是对端当前
    序号，也就是对端下一个期望收到的字节。
    """

    def __init__(
        self,
        spec: TransportSpec,
        *,
        client_isn: int = CLIENT_ISN,
        server_isn: int = SERVER_ISN,
    ) -> None:
        self.spec = spec
        self._client_seq = _check_isn(client_isn, "client_isn")
        self._server_seq = _check_isn(server_isn, "server_isn")
        self._server_spoke = False
        self._handshaked = False

    @property
    def client_seq(self) -> int:
        """客户端下一个要发的序号。"""
        return self._client_seq

    @property
    def server_seq(self) -> int:
        """服务端下一个要发的序号。"""
        return self._server_seq

    def handshake(self) -> list[bytes]:
        """三次握手：SYN、SYN-ACK、ACK。"""
        if self._handshaked:
            raise RuntimeError("会话已握手，不能重复握手")
        packets: list[bytes] = []
        # SYN 占用客户端一个序号；服务端此时还没发过东西，ack 为 0
        packets.append(
            encapsulate(b"", self.spec, seq=self._client_seq, ack=self._client_ack(), flags="S")
        )
        self._client_seq = (self._client_seq + 1) % _SEQUENCE_MODULO
        # SYN-ACK 同样占用服务端一个序号
        packets.append(
            encapsulate(
                b"",
                self.spec.reversed(),
                seq=self._server_seq,
                ack=self._client_seq,
                flags="SA",
            )
        )
        self._server_seq = (self._server_seq + 1) % _SEQUENCE_MODULO
        self._server_spoke = True
        # ACK 确认服务端的序号
        packets.append(
            encapsulate(b"", self.spec, seq=self._client_seq, ack=self._server_seq, flags="A")
        )
        self._handshaked = True
        return packets

    def data(self, payload: bytes, *, outgoing: bool) -> bytes:
        """一个数据段。outgoing 为 True 表示客户端发出。"""
        if outgoing:
            packet = encapsulate(
                payload, self.spec, seq=self._client_seq, ack=self._client_ack(), flags="PA"
            )
            self._client_seq = (self._client_seq + len(payload)) % _SEQUENCE_MODULO
            return packet
        packet = encapsulate(
            payload, self.spec.reversed(), seq=self._server_seq, ack=self._client_seq, flags="PA"
        )
        self._server_seq = (self._server_seq + len(payload)) % _SEQUENCE_MODULO
        self._server_spoke = True
        return packet

    def teardown(self) -> list[bytes]:
        """四次挥手：客户端 FIN、服务端 ACK、服务端 FIN、客户端 ACK。"""
        packets: list[bytes] = []
        # 客户端 FIN 占用一个序号
        packets.append(
            encapsulate(b"", self.spec, seq=self._client_seq, ack=self._server_seq, flags="FA")
        )
        self._client_seq = (self._client_seq + 1) % _SEQUENCE_MODULO
        packets.append(
            encapsulate(b"", self.spec.reversed(), seq=self._server_seq, ack=self._client_seq, flags="A")
        )
        # 服务端 FIN 同样占用一个序号
        packets.append(
            encapsulate(b"", self.spec.reversed(), seq=self._server_seq, ack=self._client_seq, flags="FA")
        )
        self._server_seq = (self._server_seq + 1) % _SEQUENCE_MODULO
        packets.append(
            encapsulate(b"", self.spec, seq=self._client_seq, ack=self._server_seq, flags="A")
        )
        return packets

    def _client_ack(self) -> int:
        """客户端方向包里要填的 ack：服务端还没发过东西时是 0。

        只有客户端方向需要这个标志：服务端在客户端发出第一个数据段之前没发过
        任何东西，此时客户端的 ack 必须是 0（TCP 规定：未收到任何段的确认号
        为 0）；一旦服务端发过 SYN-ACK，客户端的 ack 就是服务端当前序号。
        服务端方向不需要对称标志 —— 服务端的 ack 恒为客户端当前序号。
        """
        return self._server_seq if self._server_spoke else 0
