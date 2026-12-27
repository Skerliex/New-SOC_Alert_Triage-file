"""Verify that every panel uses the same filtered network rows."""
from pathlib import Path
import pytest
from src.catalog import Flows, Catalog
from src.console import parse_filter, overview


@pytest.fixture(scope="module")
def catalog():
    return Catalog(Flows(), [], [])


def test_overview_totals_and_ranking(catalog):
    data = overview(catalog)
    total, attacks, benign, critical = data["series"]
    assert [sum(x) for x in data["series"]] == [2830743, 557646, 2273097, 68]
    assert total == [a+b for a,b in zip(attacks,benign)]
    assert sum(x["count"] for x in data["labels"]) == sum(attacks)
    assert data["ports"][0] == {"port":80, "count":383239}
    assert len(data["samples"]) == 15


def test_donut_filter_and_port_drilldown(catalog):
    result = overview(catalog, 'label="PortScan" port=80')
    assert [sum(x) for x in result["series"]] == [373,373,0,0]
    assert result["samples"][0]["id"] == "FRI-PS-001464"
    assert result["ports"] == [{"port":80, "count":373}]
    assert sum(overview(catalog,"PortScan")["series"][0]) == 158930
    assert sum(overview(catalog,"","FRI-PS")["series"][0]) == 286467


def test_empty_charts_and_no_attacks(catalog):
    result = overview(catalog, "severity=Critical", "MON")
    assert not result["samples"] and not result["labels"] and not result["ports"]
    assert all(sum(x) == 0 for x in result["series"])
    assert not overview(catalog, "traffic=benign")["labels"]


def test_analyst_overlay(catalog):
    other = Catalog(catalog.flows, [dict(alert_id="FRI-PS-001464", classification="Needs Review",
                                         severity="Critical")], [])
    result = overview(other, 'classification="Needs Review" severity=critical')
    assert sum(result["series"][3]) == 1
    assert result["samples"][0]["severity"] == "Critical"


@pytest.mark.parametrize("value",["port=65536","port=-1",'label="x', "severity=bad", "index=invalid"])
def test_invalid_filters(value):
    with pytest.raises(ValueError):
        parse_filter(value)

