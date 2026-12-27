"""The Splunk REST client must be bounded, authenticated and read-only."""
from unittest.mock import MagicMock
from urllib.parse import parse_qs
import json
import ssl

import pytest

from src import database, splunk


@pytest.fixture
def connection(monkeypatch):
    con = MagicMock()
    monkeypatch.setattr(splunk.http.client, "HTTPSConnection", con)
    monkeypatch.setattr(splunk.ssl, "create_default_context", MagicMock())
    monkeypatch.delenv("SOC_SPLUNK_REST_TOKEN", raising=False)
    res = con.return_value.getresponse.return_value
    res.status = 200
    res.read.return_value = b""
    return con, res


def test_live_search_and_repeated_import(connection, tmp_path, monkeypatch):
    con, res = connection
    record = {"_time": "1700000000.5", "host": "server", "sourcetype": "test",
              "_raw": "A test message", "severity": "high", "src_ip": "192.0.2.20"}
    row = json.dumps({"preview": False, "result": record}).encode()
    res.read.return_value = b'{"preview":true,"result":{"_raw":"skip"}}\n' + row + b"\n" + row
    frame, count = splunk.fetch_events("main", "type:one", "1 hour", 5, "dummy.token")
    assert count == 2 and len(frame) == 1
    assert frame.iloc[0].severity_hint == "High"
    assert frame.iloc[0].timestamp.isoformat() == "2023-11-14T22:13:20.500000+00:00"
    assert frame.iloc[0].source_ip == "192.0.2.20"
    assert con.call_args.args == ("localhost", 8089)
    args, kw = con.return_value.request.call_args
    assert args == ("POST", "/services/search/v2/jobs/export")
    assert kw["headers"]["Authorization"] == "Bearer dummy.token"
    body = parse_qs(kw["body"])
    assert "dummy.token" not in kw["body"]
    assert body["output_mode"] == ["json"] and body["earliest_time"] == ["-1h"]
    assert 'sourcetype="type:one" | head 5' in body["search"][0]
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "events.db")
    database.initialize_database()
    batch = dict(zip(frame.alert_id,frame.raw_record))
    assert database.save_imported_alerts(batch) == 1
    assert database.save_imported_alerts(batch) == 0
    assert database.get_imported_alerts()[0]["description"] == "A test message"


@pytest.mark.parametrize("index,kind,limit", [
    ('main" | anything', "", 1), ("main", "foo | anything", 3), ("*", "", 1),
    ("main", "", 501), ("main", "", 0),
])
def test_search_rejects_invalid_parameters(connection, index, kind, limit):
    con, _ = connection
    with pytest.raises(splunk.SplunkSearchError):
        splunk.fetch_events(index, kind, "1 hour", limit, "dummy")
    con.assert_not_called()


def test_tls_check_and_api_access(connection):
    con, res = connection
    res.status = 401
    splunk.check_api()
    con.return_value.request.assert_called_once_with("GET", "/services/server/info?output_mode=json")
    with pytest.raises(splunk.SplunkSearchError, match="Access denied"):
        splunk.fetch_events("main", "", "15 minutes", 1, "dummy")
    con.return_value.request.side_effect = ssl.SSLCertVerificationError("example")
    with pytest.raises(splunk.SplunkSearchError, match="certificate"):
        splunk.check_api()
    assert con.return_value.close.call_count == 3


def test_missing_token_empty_and_bad_responses(connection, monkeypatch):
    con, res = connection
    with pytest.raises(splunk.SplunkSearchError, match="token"):
        splunk.fetch_events("main", "", "1 hour", 10)
    con.assert_not_called()
    monkeypatch.setenv("SOC_SPLUNK_REST_TOKEN", "dummy")
    assert splunk.fetch_events("main", "", "1 hour", 10) == (None, 0)
    for payload in (b"invalid", b'{"messages":[{"type":"ERROR","text":"private"}]}',
                    b'{"results":[{"bad":"row"}]}', b"x" * (splunk.MAX_BYTES+1)):
        res.read.return_value = payload
        with pytest.raises(splunk.SplunkSearchError) as err:
            splunk.fetch_events("main", "", "1 hour", 10)
        assert "private" not in str(err.value) and "dummy" not in str(err.value)

