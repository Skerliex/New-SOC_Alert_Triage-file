"""Small aggregates for the Splunk-style dashboard. Raw flows stay on the server."""
from pathlib import Path
import re
import shlex

import numpy as np
import streamlit as st

from .catalog import EVENTS, PREFIXES, CLASSIFICATIONS
from .network_data import NAMES, LEVELS

ASSETS = Path(__file__).with_name("console")
PAGES = ["Dashboard", "Alert Review", "Incident Cases", "Import Alerts", "Splunk", "Evaluation"]
ROUTES = ["dashboard", "review", "cases", "import", "splunk", "evaluation"]
CAPTURES = ["Monday", "Tuesday", "Wednesday", "Thursday AM", "Thursday PM",
            "Friday AM", "Friday PortScan", "Friday DDoS"]
PANEL = st.components.v2.component(
    "soc_security_overview",
    html='<div id="console"></div>',
    css=(ASSETS / "console.css").read_text(encoding="utf-8"),
    js=(ASSETS / "console.js").read_text(encoding="utf-8"),
)


def parse_filter(query, capture=""):
    """Accept a deliberately small set of local filters without executing SPL."""
    if len(query) > 350:
        raise ValueError("Use a shorter filter.")
    if capture and capture not in PREFIXES:
        raise ValueError("Choose a capture file.")
    options = {"sources": [NAMES[PREFIXES.index(capture)]] if capture else []}
    words = []
    try:
        parts = shlex.split(query)
    except ValueError:
        raise ValueError("Close the quotation marks in your filter.") from None
    for part in parts:
        if "=" not in part:
            words.append(part)
            continue
        field, value = part.split("=", 1)
        field = field.lower()
        if field == "index" and value.lower() == "network":
            continue
        if field in ("port", "dest_port", "destination_port"):
            if not re.fullmatch(r"[0-9]{1,5}", value) or int(value) > 65535:
                raise ValueError("Enter a port between 0 and 65535.")
            options["port"] = int(value)
        elif field in ("label", "event_type", "severity", "classification"):
            key, choices = {"severity": ("severity", LEVELS),
                            "classification": ("classification", CLASSIFICATIONS)}.get(
                                field, ("events", EVENTS))
            found = [v for v in choices if v.casefold() == value.casefold()]
            if not found:
                raise ValueError(f"Unknown {field}. Put values with spaces in double quotes.")
            options.setdefault(key, []).extend(found)
        elif field in ("id", "alert_id") and value:
            words.append(value)
        elif field == "traffic" and value.lower() in ("attack", "benign"):
            options["scope"] = "Benign" if value.lower() == "benign" else "Attack labels"
        else:
            raise ValueError("Use label, port, severity, traffic, classification or an event ID.")
    if words:
        options["query"] = " ".join(words)
    return options


def overview(catalog, query="", capture=""):
    f = catalog.flows
    options = parse_filter(query, capture)
    # Give label fragments priority over capture filenames, e.g. PortScan.
    term = options.get("query", "").casefold()
    matches = [v for v in EVENTS if term and term in v.casefold()]
    if matches:
        options.pop("query")
        allowed = set(options.get("events", EVENTS))
        options["events"] = [v for v in matches if v in allowed] or ["-"]
    mask = catalog.search(**options).mask
    attack = mask & f.attacks
    def group(m):
        return np.bincount(f.capture[m], minlength=len(NAMES))
    all_counts = group(mask)
    attacks = group(attack)
    critical = group(mask & (catalog.severity == LEVELS.index("Critical")))
    counts = np.bincount(f.label[mask], minlength=len(EVENTS))
    ranking = [int(i) for i in np.argsort(-counts, kind="stable") if counts[i] and i != 0]
    labels = [{"name": EVENTS[i], "count": int(counts[i])} for i in ranking]
    ports = np.bincount(f.arrays["port"][attack].astype(np.int32), minlength=65536)
    top_ports = [{"port": int(i), "count": int(ports[i])}
                 for i in np.argsort(-ports, kind="stable")[:6] if ports[i]]
    examples = []
    for code in ranking + ([0] if counts[0] else []):
        pos = int(np.argmax(mask & (f.label == code)))
        record = catalog.record(f.alert_id(pos))
        examples.append({
            "id": record["alert_id"], "label": record["event_type"],
            "severity": record["severity"], "port": record["destination_port"],
            "capture": CAPTURES[f.capture[pos]], "count": int(counts[code]),
        })
    return dict(series=[a.tolist() for a in (all_counts, attacks, all_counts-attacks, critical)],
                ports=top_ports, labels=labels, samples=examples)


def _action():
    state = st.session_state
    command = state.security_console.get("command") or {}
    if not isinstance(command, dict):
        return
    page = command.get("page")
    if page in PAGES:
        state.route = page
        state.pop("review_id", None)
        if page == "Alert Review":
            key = command.get("event", "")
            if isinstance(key, str) and re.fullmatch(r"[A-Z-]+-\d{6}", key):
                state.review_id = key
                state["review_search"] = key
                state.pop("last_filters", None)
        return
    if command.get("op") == "search":
        query, capture = command.get("query", ""), command.get("capture", "")
        if isinstance(query, str) and isinstance(capture, str):
            state.local_query = query[:351]
            state.local_capture = capture if capture in PREFIXES else ""


def render(catalog, open_cases):
    state = st.session_state
    route = st.query_params.get("page", "")
    page = state.setdefault("route", PAGES[ROUTES.index(route)] if route in ROUTES else PAGES[0])
    st.html("<style>" + (ASSETS / "shell.css").read_text(encoding="utf-8") + "</style>")
    payload = dict(page=page, pages=PAGES, cases=open_cases, imports=len(catalog.imports),
                   captures=CAPTURES, codes=PREFIXES, query=state.get("local_query", ""),
                   capture=state.get("local_capture", ""))
    if page == "Dashboard":
        try:
            payload.update(overview(catalog, payload["query"], payload["capture"]))
        except ValueError as exc:
            payload["error"] = str(exc)
    PANEL(key="security_console", data=payload, on_command_change=_action)
    return page

