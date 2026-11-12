"""ENIP 操作目录：条目数、覆盖条目数、服务码唯一性与布局引用。"""

import inspect
import re
import pytest
import yaml
from jsonschema import Draft202012Validator

from icsgen.protocols.enip import cip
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

#: 合成码的服务名与操作名不对应的少数几处 —— 服务名带族前缀（CM_），
#: 操作名用的是规格 §6.1 的清单名。
SYNTHETIC_SERVICE_NAMES = {
    "CM_Forward_Close_Synthetic": "forward_close",
}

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
    "enip.write_tag_structured",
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


def test_cip_service_codes_match_the_service_table(catalog):
    """catalog 的 CIP 服务码集合必须等于 cip.SERVICE_ALL 的键集合。

    6 个封装层命令是 ENIP 命令（2 字节），不在这条集合里，另算。
    光断言「服务码唯一」不够 —— 改错一个码（0x4C → 0x4B）照样唯一。
    """
    codes = {
        entry.func_code
        for entry in catalog.operations.values()
        if entry.code_width == 1
    }
    assert codes == set(cip.SERVICE_ALL)
    assert len(codes) == 42


def test_cip_operation_names_follow_their_service_names(catalog):
    """CIP 操作名的后半段必须是 CIP 服务表里的服务名。

    服务码改了而操作名没改（或反过来），目录与协议层就对不上了。
    """
    for name, entry in catalog.operations.items():
        if entry.code_width != 1:
            continue
        service = cip.service_name(entry.func_code)
        suffix = name.removeprefix("enip.")
        if service in SYNTHETIC_SERVICE_NAMES:
            assert suffix == SYNTHETIC_SERVICE_NAMES[service], name
            continue
        assert suffix.replace("_", "") == service.lower().replace("_", ""), name


def test_param_defaults_satisfy_their_schema():
    """每个参数的缺省值都要满足自己声明的 schema。

    **直接读 YAML**、不走 load_catalog：加载期的守卫会把越界的缺省值变成
    一次**加载失败**（fixture error），那不是断言失败。这条测试要给出的是
    断言失败 —— 值域与类型两条都要当场咬住。
    """
    raw = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    for entry in raw["operations"]:
        for param, schema in entry["params"].items():
            where = f"{entry['name']}.{param}"
            assert "default" in schema, where
            value = schema["default"]
            # 先过类型：类型不对时后面的值域比较会拿字符串跟整数比，
            # 报出来的是 TypeError 而不是「缺省值不合法」。
            errors = list(Draft202012Validator(schema).iter_errors(value))
            assert not errors, f"{where}: {errors[0].message if errors else ''}"
            minimum = schema.get("minimum")
            maximum = schema.get("maximum")
            if minimum is not None:
                assert value >= minimum, where
            if maximum is not None:
                assert value <= maximum, where


#: 一条只含单个越界参数的最小 catalog —— 用来在**用例体内**对着守卫本身
#: 越界一次。它不碰仓库里的真实 catalog，因此守卫被摘掉时红的是这条断言，
#: 而不是别的测试模块的 collection error。
def _catalog_with_a_broken_default(broken_default, **overrides):
    param = {
        "type": "integer",
        "minimum": 0,
        "maximum": 5,
        "default": 10,
    }
    param.update(overrides)
    param["default"] = broken_default
    return {
        "protocol": "enip",
        "transports": ["tcp"],
        "operations": [
            {
                "name": "enip.probe",
                "summary": "探针操作",
                "layout": "cip_cm_no_data",
                "func_code": 1,
                "code_width": 1,
                "variants": ["normal"],
                "params": {"priority_tick": param},
            }
        ],
    }


def _error_detail(message):
    """报错消息里 **jsonschema 说的那一句**（全角冒号之后的 detail 部分）。

    只看整条消息的话，数值断言可能被**路径**里的数字偶然满足
    （``tmp_path`` 落在 ``/tmp/pytest-of-root/pytest-20/…``）—— 那是路径，
    不是**越界的那个值**。
    """
    return message.rsplit("：", 1)[-1]

def test_load_catalog_rejects_a_default_above_its_own_maximum(tmp_path):
    """守卫的**断言失败形态**：缺省值越过自己声明的上界必须被拒收。

    加载期的守卫（``icsgen/spec/catalog.py`` 的 ``_check_default``）确实会
    拒收越界的缺省值，但那条路径是从 ``load_catalog`` 抛出的 ValueError ——
    在真实 catalog 上它发生于**模块导入期**，炸掉一批测试模块（collection
    error），断言一次都没跑过。

    这条用例走**另一条路径**：在用例体内写一个临时 catalog，直接对着守卫
    越界一次，用 ``pytest.raises`` 把 ValueError 接住。于是守卫被摘掉
    （或上界比较被改坏）时，红的是**这条断言**（``DID NOT RAISE``），
    而不是别的模块的 collection error —— 这正是本项目「只有断言失败
    才算红」的判据要的形态。
    """
    path = tmp_path / "broken_catalog.yaml"
    path.write_text(
        yaml.safe_dump(
            _catalog_with_a_broken_default(10), allow_unicode=True, sort_keys=False
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as excinfo:
        load_catalog(path)
    message = str(excinfo.value)
    assert "priority_tick" in message, message
    detail = _error_detail(message)
    assert "maximum" in detail, detail
    assert "10" in detail and "5" in detail, detail


def test_load_catalog_rejects_a_default_below_its_own_minimum(tmp_path):
    """缺省值越过自己声明的**下界**同样必须被拒收。

    与「上界」那条成对 —— 守卫是把整个 schema 交给 jsonschema 校验的，
    上下界都在其中。只钉上界的话，把下界检查摘掉的变异体会存活：
    越界下界的缺省值会一路走进帧里，在最下游变成一个说不清来源的字节。
    """
    path = tmp_path / "broken_catalog.yaml"
    path.write_text(
        yaml.safe_dump(
            _catalog_with_a_broken_default(-1), allow_unicode=True, sort_keys=False
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as excinfo:
        load_catalog(path)
    message = str(excinfo.value)
    assert "priority_tick" in message, message
    detail = _error_detail(message)
    assert "minimum" in detail, detail
    assert "-1" in detail and "0" in detail, detail


def test_load_catalog_rejects_a_default_of_the_wrong_type(tmp_path):
    """缺省值类型不对同样必须被拒收（整数写成字符串是最常见的手写错）。

    与上一条同源：守卫的红点形态必须是**断言失败**，不是 collection error。
    """
    path = tmp_path / "broken_catalog.yaml"
    path.write_text(
        yaml.safe_dump(
            _catalog_with_a_broken_default("10", maximum=100),
            allow_unicode=True,
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as excinfo:
        load_catalog(path)
    message = str(excinfo.value)
    assert "priority_tick" in message, message
    assert "not of type" in _error_detail(message), message


def test_write_tag_structured_keeps_the_repo_rmw_data_block(catalog):
    """0x4F 的**服务名**是 ODVA 的 Write_Tag_Structured，**数据块**沿用本仓 RMW 结构。

    这是**已知且刻意**的口径差（见 ``icsgen/protocols/enip/cip.py`` 的
    SERVICE_TAG 口径注释）：名字取 ODVA 有出处的那个，数据块沿用本仓
    ``cip_tag_rmw`` 的 5 字段 —— 本仓没有 ODVA 那个结构的协议依据，
    另造一个就是编造。这条断言把「沿用哪个布局、哪 5 个字段」钉死，
    免得日后有人悄悄换掉布局而没人发现。
    """
    entry = catalog.get("enip.write_tag_structured")
    assert entry.layout == "cip_tag_rmw"
    request = get_layout("cip_tag_rmw").layout.request
    assert [field.name for field in request] == [
        "tag_type",
        "tag_id",
        "mask",
        "or_mask",
        "and_mask",
    ]


def _cip_comment_sentences():
    """``cip.py`` 里所有注释的**句子**列表（连续注释行拼成段，再断句）。

    口径登记在注释里，所以断言只能对着注释的**文本**做。这条辅助函数把注释
    切成句子，让断言能要求「**同一句**里既点名 0x4F 又点名 cip_tag_rmw」——
    注释怎么换行都不影响判定。
    """
    sentences = []
    paragraph: list[str] = []

    def flush() -> None:
        if not paragraph:
            return
        for part in re.split(r"[。；]", " ".join(paragraph)):
            part = part.strip()
            if part:
                sentences.append(part)
        paragraph.clear()

    for line in inspect.getsource(cip).splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            paragraph.append(stripped.lstrip("#").strip())
        else:
            flush()
    flush()
    return sentences


def test_cip_documents_the_0x4f_rmw_caveat():
    """0x4F 的口径差必须**登记在案**，且登记必须**落在 0x4F 身上**。

    仓里没有可断言的机器可读字段承载这条口径（catalog 的 ``summary``
    与布局名都表达不了「非 ODVA 结构」），所以口径以 ``cip.py`` 的注释
    登记；注释被删 = 口径丢失。这条断言把注释的**存在性与要点**守住。

    两处写法各踩过一次坑，都记在这里（复评的变异体 V10 / V13）：

    ① 口径行**必须点名 0x4F**。只按关键词筛（「含 RMW 且含 cip_tag_rmw」）
       会让一句**与 0x4F 无关**的诱饵注释冒充口径 —— 而那时 0x4F 的口径其实
       已经从注释里消失了（V10 存活）。
    ② 要点按**语义关键词集合**判（「ODVA」+ 一个否定词），不钉逐字措辞 ——
       钉死 `非 ODVA 结构` 的话，改成「不是 ODVA 结构」就假红（V13）。
    """
    sentences = _cip_comment_sentences()
    caveat = [s for s in sentences if "0x4F" in s and "cip_tag_rmw" in s]
    assert caveat, (
        "cip.py 必须登记：0x4F 的数据块沿用本仓 RMW 结构（布局 cip_tag_rmw）—— "
        "登记必须写在**同一句**里同时点名 0x4F 与 cip_tag_rmw"
    )
    text = caveat[0]
    assert "ODVA" in text, "cip.py 必须点明：0x4F 的**服务名**取自 ODVA 口径"
    assert any(word in text for word in ("非", "不是", "并非")), (
        "cip.py 必须点明 0x4F 的数据块**不是** ODVA 结构"
        "（本仓没有 ODVA 那个结构的协议依据，名字与数据块结构对不上是已知且刻意的）"
    )
