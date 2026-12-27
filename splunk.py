"""Splunk Enterprise REST search, Web reports, result imports and HEC delivery."""
import hashlib
import http.client
import io
import json
import os
import re
import ssl
from urllib.parse import urlencode
from xml.etree import ElementTree as ET

import numpy as np
import pandas as pd

from .catalog import EVENTS, PREFIXES, CLASSIFICATIONS
from .data_loader import AlertDataError, validate_alerts
from .network_data import LEVELS

WEB = "http://localhost:8000/en-US"
SEARCH = WEB + "/app/search/search"
HEC_PATH = "/services/collector/event"
INDEXED_SEARCH = ('search index=* source="soc_triage" sourcetype="_json" '
                  '| spath | dedup alert_id | stats count by event_type severity classification '
                  '| sort - count')
FLOW_FIELDS = (
    "alert_id", "event_type", "destination_port", "duration_us",
    "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes",
    "severity", "classification", "status", "source_row",
)


def web_available():
    """Check the local Web route without following a login redirect."""
    con = http.client.HTTPConnection("127.0.0.1", 8000, timeout=2)
    try:
        con.request("GET", "/en-US/app/search/search")
        response = con.getresponse()
        return response.status == 200 or (
            response.status in (301, 302, 303, 307, 308)
            and "/account/login" in response.getheader("Location", "")
        )
    except (OSError, http.client.HTTPException):
        return False
    finally:
        con.close()


def summaries(catalog):
    f = catalog.flows
    ports = np.bincount(f.arrays["port"][f.attacks].astype(np.int32), minlength=65536)
    port_ids = np.argsort(-ports, kind="stable")[:10]
    sizes = np.diff(f.starts)
    attacks = np.bincount(f.capture[f.attacks], minlength=len(PREFIXES))
    decisions = np.bincount(catalog.classification, minlength=len(CLASSIFICATIONS))
    levels = np.bincount(catalog.severity, minlength=len(LEVELS))
    return {
        "Attack labels": [{"label": EVENTS[i], "flows": int(f.counts[i])}
                          for i in sorted(range(1, len(EVENTS)), key=lambda i: -f.counts[i])],
        "Capture files": [{"capture": name, "attack_flows": int(attacks[i]),
                           "benign_flows": int(sizes[i] - attacks[i])}
                          for i, name in enumerate(PREFIXES)],
        "Top destination ports in attack flows": [
            {"destination_port": int(i), "flows": int(ports[i])} for i in port_ids if ports[i]],
        "Current severity": [{"severity": label, "flows": int(levels[i])}
                             for i, label in enumerate(LEVELS)],
        "Analyst classifications": [{"classification": label, "flows": int(decisions[i])}
                                    for i, label in enumerate(CLASSIFICATIONS)],
    }


def flow_event(record):
    """Export only Kaggle flow fields. Keep analyst notes and identity private."""
    if "source_row" not in record:
        raise ValueError("Only bundled network flows can be sent.")
    return {k: record[k] for k in FLOW_FIELDS} | {"capture_file": record["source"]}


def inline_search(rows):
    # No free text, uploaded events, or analyst notes may become executable SPL.
    if not rows:
        raise ValueError("No rows selected.")
    fields = list(rows[0])
    if not all(re.fullmatch(r"[a-z_]+", k) for k in fields):
        raise ValueError("Invalid field name.")
    lines = [",".join(fields)]
    for row in rows:
        values = [str(row[k]) for k in fields]
        if not all(re.fullmatch(r"[a-zA-Z0-9 ._-]+", value) for value in values):
            raise ValueError("Unsupported value for inline search.")
        lines.append(",".join(values))
    query = '| makeresults format=csv data="' + "\n".join(lines) + '"'
    return query + " | table " + " ".join(fields)


def search_url(query, earliest="0"):
    return SEARCH + "?" + urlencode({"q": query, "earliest": earliest, "latest": "now"})


def dashboard_xml(tables):
    """Build a standalone Classic dashboard snapshot for Splunk Web."""
    root = ET.Element("dashboard", version="1.1")
    ET.SubElement(root, "label").text = "SOC Alert Triage"
    ET.SubElement(root, "description").text = (
        "Network flow snapshot from eight Kaggle files. Re-export to refresh counts and decisions."
    )
    for i, (name, records) in enumerate(tables.items()):
        if i in (0, 1, 3):
            row = ET.SubElement(root, "row")
        panel = ET.SubElement(row, "panel")
        ET.SubElement(panel, "title").text = name
        view = ET.SubElement(panel, "chart" if i != 4 else "table")
        ET.SubElement(ET.SubElement(view, "search"), "query").text = inline_search(records)
        if view.tag == "chart":
            ET.SubElement(view, "option", name="charting.chart").text = "bar" if i == 0 else "column"
    ET.indent(root)
    return ET.tostring(root, encoding="unicode")


def from_splunk_csv(content):
    if len(content) > 10_000_000:
        raise AlertDataError("Choose a Splunk CSV smaller than 10 MB.")
    frame = pd.read_csv(io.BytesIO(content), encoding="utf-8-sig", dtype=str,
                        keep_default_na=False, nrows=10001)
    if frame.empty or len(frame) > 10000:
        raise AlertDataError("Export between 1 and 10,000 search results at a time.")
    frame.columns = frame.columns.str.strip().str.lower()
    if not frame.columns.is_unique:
        raise AlertDataError("The CSV has conflicting field names.")
    return map_results(frame.to_dict("records"))


def map_results(rows):
    """Apply the same validation and alert schema to API and file results."""
    records = []
    for row in rows:
        def pick(*names):
            return next((row[n].strip() for n in names if row.get(n, "").strip()), "")

        description = pick("description", "message", "_raw", "signature", "rule_name", "event_type")
        if not description:
            raise AlertDataError("Include _raw, message, description, signature, rule_name or event_type.")
        timestamp = pick("_time", "timestamp")
        if re.fullmatch(r"\d{10}(?:\.\d+)?", timestamp):
            timestamp = pd.to_datetime(float(timestamp), unit="s", utc=True).isoformat()
        level = pick("severity_hint", "severity", "urgency").title()
        if level not in LEVELS:
            level = {"Informational": "Low", "Info": "Low", "Fatal": "Critical"}.get(level, "Medium")
        identity = json.dumps(row, sort_keys=True, ensure_ascii=False).encode()
        key = pick("alert_id") or "SPL-" + hashlib.sha256(identity).hexdigest()[:24]
        records.append(dict(
            alert_id=key, timestamp=timestamp, severity_hint=level,
            source="Splunk / " + (pick("sourcetype", "source") or "Search"),
            event_type=pick("event_type", "rule_name", "signature", "action", "sourcetype") or "Splunk event",
            description=description, host=pick("host", "dest_host", "dest"),
            username=pick("user", "username", "src_user"), source_ip=pick("src_ip", "source_ip", "src"),
        ))
    mapped = pd.DataFrame(records).drop_duplicates()
    return validate_alerts(mapped), len(rows)


class SplunkSearchError(Exception):
    """Safe error message for display, with no authorization headers or raw data."""


WINDOWS = {"15 minutes": "-15m", "1 hour": "-1h", "24 hours": "-24h", "7 days": "-7d"}
EXPORT_PATH = "/services/search/v2/jobs/export"
MAX_BYTES = 8_000_000


def event_search(index, sourcetype, limit):
    """Build only bounded, read-only event searches from literal field values."""
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,99}", index):
        raise SplunkSearchError("Enter one index name, such as main.")
    if sourcetype and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}", sourcetype):
        raise SplunkSearchError("Enter a single source type, or leave it blank.")
    if type(limit) is not int or not 1 <= limit <= 500:
        raise SplunkSearchError("Choose between 1 and 500 events.")
    query = f'search index="{index}"'
    if sourcetype:
        query += f' sourcetype="{sourcetype}"'
    return (query + f" | head {limit} | table _time index _cd host sourcetype source "
            "alert_id severity urgency src_ip src user username event_type signature "
            "rule_name action message description _raw")


def _results(payload, limit):
    rows = []
    for line in payload.splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except (ValueError, RecursionError):
            raise SplunkSearchError("Splunk returned an invalid search response.") from None
        if not isinstance(item, dict):
            raise SplunkSearchError("Unexpected Splunk search response.")
        messages = item.get("messages") or []
        if any(isinstance(m, dict) and m.get("type") in ("ERROR", "FATAL") for m in messages):
            raise SplunkSearchError("Splunk could not run the search. Check index access and search permissions.")
        if item.get("preview") in (True, "true"):
            continue
        batch = [item["result"]] if "result" in item else item.get("results", [])
        if not isinstance(batch, list) or len(rows) + len(batch) > limit:
            raise SplunkSearchError("Unexpected Splunk result count.")
        for record in batch:
            if not isinstance(record, dict):
                raise SplunkSearchError("Unexpected Splunk event format.")
            rows.append({k: str(v) for k, v in record.items() if v is not None})
    if not rows:
        return None, 0
    try:
        return map_results(rows)
    except (AlertDataError, ValueError, OverflowError):
        raise SplunkSearchError("Splunk results contain invalid times, conflicting IDs or missing event details.") from None


def _request(token=None, params=None):
    """Talk only to the local Splunk management API using verified HTTPS."""
    con = None
    try:
        context = ssl.create_default_context(cafile=os.environ.get("SOC_SPLUNK_CA") or None)
        con = http.client.HTTPSConnection("localhost", 8089, timeout=20 if params else 4, context=context)
        if params is None:
            con.request("GET", "/services/server/info?output_mode=json")
        else:
            con.request("POST", EXPORT_PATH, body=urlencode(params), headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": "Bearer " + token,
            })
        response = con.getresponse()
        if params is None and response.status in (200, 401, 403):
            return b""
        if response.status in (401, 403):
            raise SplunkSearchError("Access denied. Use a Splunk REST token with permission to search this index.")
        if response.status != 200:
            raise SplunkSearchError(f"Splunk API returned HTTP {response.status}. Check the local API and index.")
        data = response.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise SplunkSearchError("Result exceeds 8 MB. Reduce the event limit.")
        return data
    except ssl.SSLCertVerificationError:
        raise SplunkSearchError(
            "The Splunk API certificate could not be verified. No token was sent. "
            "Use a trusted localhost certificate and set SOC_SPLUNK_CA to its CA bundle if needed."
        ) from None
    except FileNotFoundError:
        raise SplunkSearchError("The SOC_SPLUNK_CA file could not be found.") from None
    except (OSError, http.client.HTTPException):
        raise SplunkSearchError("Cannot reach the local Splunk HTTPS API on port 8089. Check the service and TLS configuration.") from None
    finally:
        if con is not None:
            con.close()


def check_api():
    _request()


def fetch_events(index, sourcetype, window, limit, token=""):
    query = event_search(index, sourcetype, limit)
    if window not in WINDOWS:
        raise SplunkSearchError("Choose a supported time range.")
    token = token.strip() or os.environ.get("SOC_SPLUNK_REST_TOKEN", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9._~+/=-]+", token):
        raise SplunkSearchError("A Splunk REST bearer token is required. HEC tokens are for forwarding only.")
    data = _request(token, {
        "search": query, "earliest_time": WINDOWS[window], "latest_time": "now",
        "output_mode": "json", "preview": "false",
    })
    return _results(data, limit)


def send_local(events, token):
    """One explicit batch to local HTTPS HEC only. No redirects, retries or token storage."""
    if not 1 <= len(events) <= 100:
        raise ValueError("Select between 1 and 100 flows.")
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,256}", token):
        raise ValueError("Enter a valid HEC token.")
    body = "\n".join(json.dumps({"source": "soc_triage", "sourcetype": "_json",
                                "event": event}, allow_nan=False) for event in events).encode()
    context = ssl.create_default_context(cafile=os.environ.get("SOC_SPLUNK_CA") or None)
    con = http.client.HTTPSConnection("localhost", 8088, timeout=8, context=context)
    try:
        con.request("POST", HEC_PATH, body, headers={
            "Authorization": "Splunk " + token, "Content-Type": "application/json"})
        response = con.getresponse()
        payload = json.loads(response.read(65536))
        if response.status != 200 or not isinstance(payload, dict) or payload.get("code") != 0:
            raise ValueError("HEC did not confirm acceptance. Check the token, index and collector settings.")
    finally:
        con.close()

