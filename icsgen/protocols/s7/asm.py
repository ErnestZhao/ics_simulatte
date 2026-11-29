"""S7 报文里几处「布局表达不了」的整块字节：块地址、会话口令、PLC 时刻、下载长度表。

这四处的共同点是：它们是**线上格式的一整块**，静态字段布局表达不了（长度是
运行时才知道的），而 catalog 给的又是十进制分量（块号、两位年、口令字符码）。
适配器里若各写一遍拼装，写歪了没人拦得住 —— 故本模块把它们落成**带 snap7
出处**的可测函数。

事实依据（python-snap7 3.5.0）：

  · `snap7/s7protocol.py` 第 494-495 行 —— 开始上传的块地址（尾符 `A`）；
  · `snap7/s7protocol.py` 第 649-650 行 —— 请求下载的块地址（尾符 `P`）；
  · `snap7/s7protocol.py` 第 651 行 —— 请求下载的长度表（13 字节 ASCII）；
  · `snap7/server/__init__.py` 第 2668 行 —— 服务端索要下载片段时的块地址（`P`）；
  · `snap7/s7protocol.py` 第 1333-1349 行 —— `encode_password`（8 字节会话口令）；
  · `snap7/s7protocol.py` 第 1226-1253 行 —— `build_set_clock_request` 的
    10 字节 BCD 时刻。

⚠️ **块地址的尾符有别**：下载三件套（请求下载 / 下载块 / 下载结束）是 `P`，
开始上传是 `A` —— 弄反了 PLC 认不出要哪个块。
"""

from __future__ import annotations

import datetime

#: 块地址长度（字节）—— `_0` + 块类型(1) + 5 位 ASCII 块号 + 尾符
BLOCK_ADDRESS_LEN = 9

#: 会话口令长度（字节）
PASSWORD_LEN = 8

#: PLC 时刻长度（字节）—— 10 字节 BCD
CLOCK_LEN = 10

#: 请求下载的长度表长度（字节）—— `1` + 6 位长度 + 6 位 MC7 长度
DOWNLOAD_SIZES_LEN = 13

#: 下载三件套的块地址尾符
BLOCK_SUFFIX_DOWNLOAD = "P"

#: 开始上传的块地址尾符
BLOCK_SUFFIX_UPLOAD = "A"

#: 两位年 → 完整年的分界：90 以下算 2000 年代，90..99 算 1990 年代
#: （snap7 `build_set_clock_request` 的同一条规则）。
_YEAR_PIVOT = 90


def _check_int(name: str, value: int) -> None:
    """字段必须是整数 —— 类型不对抛 TypeError，不许漏出 struct.error。

    与 `icsgen/protocols/s7/s7.py` 同一惯例：类型错用 TypeError、取值越界
    用 ValueError（调用方 `except (TypeError, ValueError)` 两种都能抓住）。
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name}必须是整数，收到 {value!r}（{type(value).__name__}）")


def build_block_address(block_type: int, block_number: int, suffix: str) -> bytes:
    """块地址 —— 恒 9 字节。

    布局：`_0` + 块类型(1) + 5 位 ASCII 块号 + 尾符(1)。

      · `_0` 是固定前缀（snap7 每处构造都写死它）；
      · 块类型是 snap7 的块类型码（0x41 = DB、0x38 = OB、0x43 = FC …）；
      · 块号是 **5 位十进制 ASCII**（左补零），不是二进制；
      · 尾符：下载是 `P`、上传是 `A`。

    字节依据：snap7 `s7protocol.py` 第 494-495 行（上传，`A`）与第 649-650 行
    （下载，`P`），服务端 `server/__init__.py` 第 2668 行同样是 `P`。
    """
    _check_int("块类型", block_type)
    _check_int("块号", block_number)
    if not 0 <= block_type <= 0xFF:
        raise ValueError(f"块类型越界：{block_type}（取值 0..255）")
    if not 0 <= block_number <= 99999:
        raise ValueError(f"块号越界：{block_number}（5 位十进制，取值 0..99999）")
    if suffix not in (BLOCK_SUFFIX_DOWNLOAD, BLOCK_SUFFIX_UPLOAD):
        raise ValueError(
            f"块地址尾符非法：{suffix!r}（只能是 "
            f"{BLOCK_SUFFIX_DOWNLOAD!r} / {BLOCK_SUFFIX_UPLOAD!r}）"
        )
    return (
        b"_0"
        + bytes((block_type,))
        + f"{block_number:05d}".encode("ascii")
        + suffix.encode("ascii")
    )


def encode_password(password: str) -> bytes:
    """会话口令的 8 字节线上编码。

    snap7 的 `encode_password`（`s7protocol.py` 第 1333-1349 行）三步：

      1. ASCII 编码后**补空格**到 8 字节；
      2. 每字节 `^ 0x55`；
      3. 再与**前第 2 字节**的编码结果链式异或（`i >= 2` 时）。

    「a」的黄金值：`34 75 41 00 34 75 41 00` —— 与布局的缺省值一致。

    ⚠️ 口令只收 1..8 个 ASCII 字符（snap7 同一条限制）：空口令与超长口令
    都报错，不静默截断 —— 截断出来的口令是对端解不出来的另一个口令。
    """
    if not isinstance(password, str):
        raise TypeError(f"口令必须是字符串，收到 {password!r}（{type(password).__name__}）")
    try:
        raw = password.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"口令必须是 ASCII 字符：{password!r}") from exc
    if not 1 <= len(raw) <= PASSWORD_LEN:
        raise ValueError(
            f"口令长度非法：{len(raw)} 字节（只能是 1..{PASSWORD_LEN} 个 ASCII 字符）"
        )
    raw = raw.ljust(PASSWORD_LEN, b" ")
    encoded = bytearray(PASSWORD_LEN)
    for index in range(PASSWORD_LEN):
        encoded[index] = raw[index] ^ 0x55 ^ (encoded[index - 2] if index >= 2 else 0)
    return bytes(encoded)


def _bcd(name: str, value: int) -> int:
    """十进制 → BCD（高半字节是十位，低半字节是个位）。"""
    _check_int(name, value)
    if not 0 <= value <= 99:
        raise ValueError(f"{name}越界：{value}（BCD 只能表示 0..99）")
    return ((value // 10) << 4) | (value % 10)


def build_clock(
    year: int,
    month: int,
    day: int,
    hour: int = 0,
    minute: int = 0,
    second: int = 0,
    *,
    millisecond: int = 0,
) -> bytes:
    """PLC 时刻的 10 字节 BCD。

    布局：`00 | 19 | 年 | 月 | 日 | 时 | 分 | 秒 | 毫秒十位 | 毫秒个位<<4|星期`

      · 前两字节是西门子的日期/时间前缀 `00 19`（snap7 写死）；
      · 年月日时分秒都是 BCD；
      · 毫秒拆成两半：十位进倒数第二个字节，个位进最后一个字节的高半字节；
      · 最后一个字节的低半字节是**星期**：1 = 周日 … 7 = 周六
        （snap7 的 `dt.isoweekday() % 7 + 1`）。

    ⚠️ **两位年**：90..99 → 1990..1999，00..89 → 2000..2089（snap7 同一条
    规则）。catalog 的 `year` 参数给的就是这个两位年。

    字节依据：snap7 `s7protocol.py` 第 1226-1253 行（`build_set_clock_request`）。
    """
    _check_int("年", year)
    if not 0 <= year <= 99:
        raise ValueError(f"年越界：{year}（两位年，取值 0..99）")
    full_year = 2000 + year if year < _YEAR_PIVOT else 1900 + year
    try:
        date = datetime.date(full_year, month, day)
    except ValueError as exc:
        raise ValueError(
            f"日期非法：{full_year}-{month}-{day}（{exc}）"
        ) from exc
    _check_int("毫秒", millisecond)
    if not 0 <= millisecond <= 999:
        raise ValueError(f"毫秒越界：{millisecond}（取值 0..999）")
    weekday = date.isoweekday() % 7 + 1
    return bytes(
        (
            0x00,
            0x19,
            _bcd("年", year),
            _bcd("月", month),
            _bcd("日", day),
            _bcd("时", hour),
            _bcd("分", minute),
            _bcd("秒", second),
            _bcd("毫秒十位", millisecond // 10),
            ((millisecond % 10) << 4) | weekday,
        )
    )


def build_download_sizes(length: int, mc7_length: int) -> bytes:
    """请求下载的长度表 —— 恒 13 字节 ASCII。

    布局：`1` + 6 位十进制总长 + 6 位十进制 MC7 长度。

    空块时两个长度都是 0，即 `1000000000000`（布局的缺省值）。

    字节依据：snap7 `s7protocol.py` 第 651 行（`build_download_request`）：
    `sizes = b"1" + f"{len(block_data):06d}{mc7_size:06d}".encode("ascii")`。
    """
    _check_int("块长度", length)
    _check_int("MC7 长度", mc7_length)
    if not 0 <= length <= 999999:
        raise ValueError(f"块长度越界：{length}（6 位十进制，取值 0..999999）")
    if not 0 <= mc7_length <= 999999:
        raise ValueError(f"MC7 长度越界：{mc7_length}（6 位十进制，取值 0..999999）")
    return b"1" + f"{length:06d}{mc7_length:06d}".encode("ascii")
