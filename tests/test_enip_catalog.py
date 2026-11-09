"""ENIP 操作目录：条目数、覆盖条目数、服务码唯一性与布局引用。"""

import pytest

from icsgen.protocols.enip.layouts import LAYOUTS, get_layout
from icsgen.spec.catalog import load_catalog
from pathlib import Path

CATALOG = (
    Path(__file__).resolve().parents[1]
    / "icsgen"
    / "protocols"
    / "enip"
    / "catalog.yaml"
)

#: 规格 §6.1 的 48 个操作名
EXPECTED_OPERATIONS = {
    "enip.list_services",
    "enip.list_identity",
    "enip.list_interfaces",
    "enip.register_session",
    "enip.unregister_session",
    "enip.send_rr_data",
    "enip.get_attributes_all",
    "enip.set_attributes_all",
    "enip.get_attribute_single",
    "enip.set_attribute_single",
    "enip.reset",
    "enip.start",
    "enip.stop",
    "enip.create",
    "enip.delete",
    "enip.multiple_service_request",
    "enip.apply_attributes",
    "enip.get_attribute_single_set",
    "enip.set_attribute_single_set",
    "enip.get_attribute_single_all",
    "enip.set_attribute_single_all",
    "enip.enter_set_attribute_mode",
    "enip.exit_set_attribute_mode",
    "enip.start_application",
    "enip.start_session",
    "enip.start_session_all",
    "enip.get_instance_attribute_list",
    "enip.set_instance_attribute_list",
    "enip.get_instance_attribute_list_all",
    "enip.read_tag",
    "enip.write_tag",
    "enip.read_modify_write_tag",
    "enip.read_modify_write_tag_fragmented",
    "enip.forward_open",
    "enip.forward_close",
    "enip.unconnected_send",
    "enip.unconnected_send_rru",
    "enip.set_config_parameter",
    "enip.get_config_parameter",
    "enip.cim_list_identity",
    "enip.cim_list_services",
    "enip.cim_list_interfaces",
    "enip.cim_register_session",
    "enip.cim_unregister_session",
    "enip.cim_list_identity_all",
    "enip.cim_list_interfaces_all",
    "enip.close_forward_open",
    "enip.unconnected_send_common",
}


@pytest.fixture(scope="module")
def catalog():
    return load_catalog(CATALOG)


def test_catalog_declares_the_forty_eight_operations(catalog):
    """规格 §6.1 的清单是权威的 —— 48 个（裁定 R1）。"""
    assert set(catalog.operations) == EXPECTED_OPERATIONS
    assert catalog.count() == 48


def test_coverage_count_reaches_the_p2_threshold(catalog):
    """16 个带参数的操作 3 变体 + 32 个无参数的 2 变体 = 112（裁定 R2）。"""
    assert catalog.coverage_count() == 112
    assert catalog.coverage_count() >= 110


def test_variant_assignment_matches_the_parameter_count(catalog):
    """带参数的操作类型有 boundary 变体，无参数的没有。"""
    with_boundary = [
        name
        for name, entry in catalog.operations.items()
        if "boundary" in entry.variants
    ]
    assert len(with_boundary) == 16
    for name, entry in catalog.operations.items():
        expected = ["normal", "boundary", "exception"] if entry.params else ["normal", "exception"]
        assert entry.variants == expected, name


def test_cip_service_codes_are_unique(catalog):
    """1 字节空间的 CIP 服务码不能互相撞车。"""
    codes = [
        entry.func_code
        for entry in catalog.operations.values()
        if entry.code_width == 1
    ]
    assert len(codes) == 42
    assert len(set(codes)) == 42


def test_encapsulation_commands_use_two_byte_codes(catalog):
    """6 个封装层操作的命令码是 2 字节。"""
    two_byte = [
        entry for entry in catalog.operations.values() if entry.code_width == 2
    ]
    assert {entry.func_code for entry in two_byte} == {0x0004, 0x0063, 0x0064, 0x0065, 0x0066, 0x006F}


def test_every_operation_references_an_existing_layout(catalog):
    for name, entry in catalog.operations.items():
        assert entry.layout in LAYOUTS, name
        assert get_layout(entry.layout) is LAYOUTS[entry.layout]


def test_params_declare_an_upper_bound(catalog):
    """边界变体靠 catalog 的 maximum 定上界 —— 每个参数都要有。"""
    for name, entry in catalog.operations.items():
        for param, schema in entry.params.items():
            assert "maximum" in schema, f"{name}.{param}"


def test_instance_id_upper_bound_fits_the_sixteen_bit_segment(catalog):
    """16 位实例段装不下 0xFFFFFFFF —— 上界必须是 0xFFFF（裁定 R12）。"""
    for name, entry in catalog.operations.items():
        schema = entry.params.get("instance_id")
        if schema is not None:
            assert schema["maximum"] == 0xFFFF, name
