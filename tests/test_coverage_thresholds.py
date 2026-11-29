"""各协议的覆盖条目数不得低于规格 §15 的门槛。

覆盖条目数是丰富度指标的唯一度量口径 —— CI 靠这个测试防退化。
"""

from icsgen.protocols.registry import available_protocols, get_catalog


def test_every_registered_protocol_meets_its_threshold():
    for info in available_protocols():
        catalog = get_catalog(info.name)
        assert catalog.coverage_count() >= info.coverage_threshold, (
            f"协议 {info.name} 的覆盖条目数 {catalog.coverage_count()} "
            f"低于门槛 {info.coverage_threshold}"
        )


def test_thresholds_are_positive():
    """门槛是 0 等于没设门槛 —— 那是漏填，不是「不限」。"""
    for info in available_protocols():
        assert info.coverage_threshold > 0, info.name
