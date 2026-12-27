"""Integration tests for the bundled Kaggle data and the review overlay."""
from datetime import date

import pytest

from src.catalog import Catalog, Flows
from src.network_data import NAMES, original_row


@pytest.fixture(scope="module")
def flows():
    return Flows()


def test_capture_sizes_and_distribution(flows):
    assert flows.size == 2_830_743
    assert list(flows.starts[1:] - flows.starts[:-1]) == [
        529918, 445909, 692703, 170366, 288602, 191033, 286467, 225745
    ]
    assert list(flows.counts) == [
        2273097, 158930, 7938, 5897, 1507, 1966, 128027, 231073, 10293,
        5796, 5499, 652, 21, 11, 36,
    ]
    assert (flows.arrays["duration"] < 0).sum() == 115


def test_boundaries_and_source_links(flows):
    assert flows.position("FRI-PS-000000") is None
    assert flows.position("FRI-PS-286468") is None
    for start, end in zip(flows.starts[:-1], flows.starts[1:]):
        for index in (start, end - 1):
            assert flows.position(flows.alert_id(index)) == index
        record = flows.record(start)
        assert record["source_row"] == 1
        fields = original_row(NAMES.index(record["source"]), 1)
        assert len(fields) == 79
        assert fields[-1][1] == record["event_type"]
        assert int(fields[0][1]) == record["destination_port"]


def test_capture_vs_label_and_port(flows):
    catalog = Catalog(flows, [], [])
    assert catalog.search(sources=[NAMES[6]]).total == 286467
    assert catalog.search(events=["PortScan"]).total == 158930
    assert catalog.search(scope="Benign", sources=[NAMES[6]]).total == 127537
    assert catalog.search(scope="Attack labels").total == 557646
    key = "FRI-PS-001464"
    assert catalog.search(query=key.lower(), port=80).page(1) == [key]
    assert catalog.search(query=key, port=81).total == 0
    assert catalog.search(dates=[date(2017, 7, 1)]).total == 0
    assert catalog.record(key)["classification"] == "Unreviewed"
    fields = original_row(6, 1464)
    assert [v for _, v in fields[:6]] == ["80", "5021059", "6", "5", "703", "1414"]
    assert fields[-1][1] == "PortScan"


def test_overlay_and_import_pagination(flows):
    key = "FRI-PS-001464"
    notes = [dict(alert_id=key, severity="Critical", classification="Needs Review", status="Closed")]
    imports = [dict(alert_id="A1", event_type="Notice", source="IDS", description="Hello",
                    timestamp="2026-01-15", severity_hint="High")]
    cat = Catalog(flows, notes, imports)
    assert cat.search().total == 2830744
    assert cat.search(status=["Closed"], severity=["Critical"]).page(1) == [key]
    assert cat.search(classification=["Needs Review"]).total == 1
    assert cat.record(key)["severity_hint"] == "Medium"
    assert cat.record(key)["severity"] == "Critical"
    assert cat.search(query="hello").page(1) == ["A1"]
    assert cat.search(dates=[date(2026, 1, 1)]).page(1) == ["A1"]
    assert cat.search().page(1, 2) == ["A1", "TUE-011348"]
    assert cat.search().page(2, 2)[0] == "TUE-011349"
    assert cat.search().page(557648, 1) == ["MON-000001"]
    assert cat.search().page(28308, 100)[-1] == "FRI-DD-225745"

