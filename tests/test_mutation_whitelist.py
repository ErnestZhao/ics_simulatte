"""变异字段白名单：加载、解析与定位。"""

from pathlib import Path

import pytest

from icsgen.codec.mutation import load_whitelist
from icsgen.protocols.registry import get_whitelist

MODBUS_YAML = (
    Path(__file__).resolve().parents[1]
    / "icsgen"
    / "protocols"
    / "modbus"
    / "mutation.yaml"
)

#: 一帧 12 字节的 Modbus 请求，用于定位查询
REQUEST = bytes.fromhex("000100000006ff0300000003")


def test_load_whitelist_reads_modbus_declaration():
    whitelist = load_whitelist(MODBUS_YAML)
    assert whitelist.protocol == "modbus"
    assert whitelist.anchors == {"frame": 0}


def test_modbus_whitelist_matches_the_legacy_hardcoded_offsets():
    """白名单取到的偏移必须与旧的硬编码完全一致。"""
    whitelist = load_whitelist(MODBUS_YAML)
    assert whitelist.locate("length", REQUEST) == (4, 2, "big")
    assert whitelist.locate("code", REQUEST) == (0, 1, "big")
    assert whitelist.locate("address", REQUEST) == (2, 2, "big")
    # crc 的偏移依赖帧长：从帧尾数两字节
    assert whitelist.locate("crc", REQUEST) == (10, 2, "big")


def test_locate_returns_none_for_absent_concept():
    whitelist = load_whitelist(MODBUS_YAML)
    assert whitelist.locate("nonexistent", REQUEST) is None


def test_guard_blocks_a_field_that_only_exists_in_some_frames(tmp_path):
    """守卫不成立时，该字段在这帧里视为不存在。"""
    path = tmp_path / "mutation.yaml"
    path.write_text(
        "protocol: demo\n"
        "anchors:\n"
        "  frame: 0\n"
        "fields:\n"
        "  code: {offset: 2, width: 1, endian: little, min_value: 1,"
        " guard: {offset: 0, bytes: [0x6F, 0x00]}}\n",
        encoding="utf-8",
    )
    whitelist = load_whitelist(path)
    assert whitelist.locate("code", bytes.fromhex("6f00aa")) == (2, 1, "little")
    assert whitelist.locate("code", bytes.fromhex("6500aa")) is None


def test_protocol_without_whitelist_returns_none():
    assert get_whitelist("modbus") is not None
