"""Modbus 变异产物的字节级黄金快照。

变异规则从硬编码偏移改成查白名单之后，Modbus 的变异产物必须逐字节
不变 —— 这里的期望值是改写前抄下来的。
"""

from icsgen.mutate.engine import mutate_frames
from icsgen.protocols.registry import get_whitelist

MODBUS = get_whitelist("modbus")

REQUEST = bytes.fromhex("000100000006ff0300000003")
RESPONSE = bytes.fromhex("000100000009ff0306000000000000")


def test_length_field_corrupt_bytes():
    result = mutate_frames([REQUEST, RESPONSE], ["length_field_corrupt"], 42, MODBUS)
    assert result[0].frames[0] == bytes.fromhex("000100009cd0ff0300000003")


def test_func_code_corrupt_bytes():
    result = mutate_frames([REQUEST, RESPONSE], ["func_code_corrupt"], 42, MODBUS)
    assert result[0].frames[0] == bytes.fromhex("ee0100000006ff0300000003")


def test_address_corrupt_bytes():
    result = mutate_frames([REQUEST, RESPONSE], ["address_corrupt"], 42, MODBUS)
    assert result[0].frames[0] == bytes.fromhex("000105880006ff0300000003")


def test_crc_corrupt_bytes():
    result = mutate_frames([REQUEST, RESPONSE], ["crc_corrupt"], 42, MODBUS)
    assert result[0].frames[0] == bytes.fromhex("000100000006ff03000000fc")


def test_other_frames_are_untouched():
    result = mutate_frames([REQUEST, RESPONSE], ["func_code_corrupt"], 42, MODBUS)
    assert result[0].frames[1] == RESPONSE
