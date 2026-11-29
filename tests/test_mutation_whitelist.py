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


def test_modbus_declares_a_whitelist():
    assert get_whitelist("modbus") is not None


def test_protocol_without_a_whitelist_file_returns_none(tmp_path, monkeypatch):
    """协议没声明白名单文件时返回 None —— 字段类规则随之不适用。"""
    from icsgen.protocols.registry import ProtocolInfo, _REGISTRY, get_whitelist

    catalog = tmp_path / "catalog.yaml"
    catalog.write_text("protocol: demo\n", encoding="utf-8")
    monkeypatch.setitem(
        _REGISTRY,
        "demo-no-whitelist",
        ProtocolInfo(
            name="demo-no-whitelist",
            summary="没有白名单文件的假协议",
            transports=("tcp",),
            catalog_path=catalog,
            adapter_factory=lambda: None,
        ),
    )
    try:
        assert get_whitelist("demo-no-whitelist") is None
    finally:
        # 白名单查找带 lru_cache —— 假协议这一条会留在缓存里，测完清掉。
        get_whitelist.cache_clear()


def test_whitelist_is_a_required_argument():
    """不给白名单就报错 —— 静默拿别的协议的偏移去改帧是错的位置。"""
    from icsgen.mutate.engine import mutate, mutate_frames

    payload = b"\x01\x02\x00\x00\x00\x06\x01\x03\x00\x00\x00\x03"
    with pytest.raises(TypeError):
        mutate(payload, ["all"], seed=42)
    with pytest.raises(TypeError):
        mutate_frames([payload], ["all"], 42)


def test_modbus_whitelist_declares_the_code_lower_bound():
    """Modbus 的 code 下界是 1 —— 0 不是有效值。"""
    whitelist = load_whitelist(MODBUS_YAML)
    assert whitelist.min_value("code") == 1


def test_min_value_bounds_the_candidates():
    """篡改后的取值必须落在白名单声明的下界之上。

    用下界 250 的假白名单：下界若没被尊重，候选会掉回 0 附近。
    """
    from icsgen.codec.mutation import FieldLocation, MutationWhitelist
    from icsgen.mutate.engine import mutate_frames

    whitelist = MutationWhitelist(
        protocol="demo",
        anchors={"frame": 0},
        fields={
            "code": FieldLocation(
                offset=0, width=1, endian="big", anchor="frame", min_value=250
            )
        },
    )
    for seed in range(100):
        results = mutate_frames([b"\xff\x01\x03"], ["func_code_corrupt"], seed, whitelist)
        assert results, f"seed {seed} 没有产生变异"
        assert results[0].frames[0][0] >= 250


def test_field_that_does_not_fit_in_the_frame_is_not_applicable():
    """帧放不下字段时规则不适用 —— 不能硬改越界。"""
    from icsgen.mutate.engine import mutate_frames

    whitelist = load_whitelist(MODBUS_YAML)
    # length 字段在第 4-5 字节，3 字节的帧放不下
    assert mutate_frames([b"\x01\x02\x03"], ["length_field_corrupt"], 1, whitelist) == []


def test_crc_corrupt_needs_a_byte_before_the_checksum():
    """校验字段前面至少还要有 1 字节 —— 校验字段得有被校验的本体。"""
    from icsgen.mutate.engine import mutate_frames

    whitelist = load_whitelist(MODBUS_YAML)
    # crc 在帧尾两字节；2 字节的帧里它前面没有字节可校验
    assert mutate_frames([b"\x01\x02"], ["crc_corrupt"], 1, whitelist) == []
    assert mutate_frames([b"\x01\x02\x03"], ["crc_corrupt"], 1, whitelist)


def test_code_wider_than_one_byte_still_changes_the_frame():
    """code 宽度大于 1 时也要真的改掉字节。

    写回的首字节与原值相同的候选必须排除 —— 否则「变异」没改字节，
    引擎会把它当作「没有变化」丢弃，这条规则等于没生效。

    候选区间收窄到 250..255、帧的第 0 字节取 0xFF：写回 0xFF 时帧没变，
    规则就白跑了。下界宽到 0..255 时这个概率只有 1/256，测不出来。
    """
    from icsgen.codec.mutation import FieldLocation, MutationWhitelist
    from icsgen.mutate.engine import mutate_frames

    whitelist = MutationWhitelist(
        protocol="demo",
        anchors={"frame": 0},
        fields={
            "code": FieldLocation(
                offset=0, width=2, endian="big", anchor="frame", min_value=250
            )
        },
    )
    for seed in range(100):
        results = mutate_frames([b"\xff\x01\x03"], ["func_code_corrupt"], seed, whitelist)
        assert results, f"seed {seed} 没有产生变异"
        assert results[0].frames[0] != b"\xff\x01\x03"


def test_undeclared_anchor_is_rejected_at_load_time(tmp_path):
    """锚点没声明就在加载期报错 —— 不能拖到运行时才炸。"""
    path = tmp_path / "mutation.yaml"
    path.write_text(
        "protocol: demo\n"
        "anchors:\n"
        "  frame: 0\n"
        "fields:\n"
        "  code: {offset: 0, width: 1, endian: big, anchor: payload}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="锚点"):
        load_whitelist(path)


def test_malformed_whitelist_reports_the_file_path(tmp_path):
    """内容非法时报错要带上文件路径 —— 否则看不出是哪份白名单坏了。"""
    path = tmp_path / "mutation.yaml"
    path.write_text(
        "protocol: demo\nfields:\n  code: {offset: 'x'}\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="mutation.yaml"):
        load_whitelist(path)
