"""Splunk integration tests use local data and a simulated HTTP event collector."""
import json
from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlsplit
from xml.etree import ElementTree as ET

import pytest

from src import splunk
from src.catalog import Catalog, Flows
from src.data_loader import AlertDataError


@pytest.fixture(scope="module")
def catalog():
    return Catalog(Flows(), [dict(alert_id="FRI-PS-001464", classification="Needs Review",
                                  severity="High", notes="confidential")], [])


def test_counts_and_dashboard(catalog):
    tables = splunk.summaries(catalog)
    assert sum(row["flows"] for row in tables["Attack labels"]) == 557646
    assert sum(row["benign_flows"] for row in tables["Capture files"]) == 2273097
    assert sum(row["flows"] for row in tables["Current severity"]) == 2830743
    assert tables["Analyst classifications"][-1]["flows"] == 1
    xml = ET.fromstring(splunk.dashboard_xml(tables))
    assert len(xml.findall(".//panel")) == 5
    for q, rows in zip(xml.findall(".//query"), tables.values(), strict=True):
        assert q.text == splunk.inline_search(rows)
        assert parse_qs(urlsplit(splunk.search_url(q.text)).query)["q"] == [q.text]


def test_individual_flow_and_no_notes(catalog):
    data = splunk.flow_event(catalog.record("FRI-PS-001464"))
    assert data["destination_port"] == 80 and data["classification"] == "Needs Review"
    query = splunk.inline_search([data])
    assert "confidential" not in query and "PortScan" in query
    assert "timestamp" not in data and "analyst" not in data
    with pytest.raises(ValueError):
        splunk.flow_event({"alert_id": "imported"})


@pytest.mark.parametrize("value", ['bad" | test', 'a\nb', 'a,b', '$var$', 'a|b'])
def test_safe_query_fields(value):
    with pytest.raises(ValueError):
        splunk.inline_search([{"label": value}])


def test_csv_mapping():
    content = b"_time,host,sourcetype,src_ip,user,severity,_raw\n" + (
        b'1700000000,srv1,firewall,192.0.2.1,analyst,high,"Alert, sample"\n'*2)
    df, total = splunk.from_splunk_csv(content)
    assert total == 2 and len(df) == 1
    row = df.iloc[0]
    assert row.alert_id == splunk.from_splunk_csv(content)[0].iloc[0].alert_id
    assert row.source_ip == "192.0.2.1" and row.description == "Alert, sample"
    assert row.timestamp.year == 2023 and row.severity_hint == "High"
    assert row.username == "analyst" and row.host == "srv1"
    df, _ = splunk.from_splunk_csv(b"alert_id,message\nA1,Example\n")
    assert df.iloc[0].alert_id == "A1" and df.timestamp.isna().all()
    assert df.iloc[0].severity_hint == "Medium"


def test_invalid_splunk_csv():
    with pytest.raises(AlertDataError):
        splunk.from_splunk_csv(b"_time,host\n2026-01-01,box\n")
    with pytest.raises(AlertDataError):
        splunk.from_splunk_csv(b"alert_id,message\nA,first\nA,second\n")


def test_collector_batch_and_error(catalog, monkeypatch):
    client = MagicMock()
    monkeypatch.setattr(splunk.http.client, "HTTPSConnection", client)
    monkeypatch.setattr(splunk.ssl, "create_default_context", MagicMock())
    con = client.return_value
    res = con.getresponse.return_value
    res.status = 200
    res.read.return_value = b'{"code":0}'
    events = [splunk.flow_event(catalog.record(key)) for key in ("FRI-PS-001464", "MON-000001")]
    splunk.send_local(events, "test-token")
    assert client.call_args.args == ("localhost", 8088)
    args, kw = con.request.call_args
    assert args[:2] == ("POST", "/services/collector/event")
    assert kw["headers"]["Authorization"] == "Splunk test-token"
    assert [json.loads(r)["event"] for r in args[2].splitlines()] == events
    assert b"test-token" not in args[2]
    res.read.return_value = b'{"code":4}'
    with pytest.raises(ValueError):
        splunk.send_local(events, "test-token")
    with pytest.raises(ValueError):
        splunk.send_local(events * 51, "test-token")
    assert con.request.call_count == 2

