"""Query the immutable capture index and overlay local analyst decisions."""
from zipfile import ZipFile

import numpy as np
import pandas as pd

from .data_loader import validate_alerts, REQUIRED_COLUMNS, OPTIONAL_COLUMNS
from .network_data import ARCHIVE, INDEX, FILES, NAMES, LABELS, LEVELS, HINTS, signature
from .alert_filters import filter_alerts

CLASSIFICATIONS = ["Unreviewed", "True Positive", "False Positive", "Needs Review"]
STATUSES = ["New", "In Progress", "Escalated", "Closed"]
PREFIXES = list(FILES)
EVENTS = list(LABELS)


class Flows:
    def __init__(self, archive=ARCHIVE, index=INDEX):
        with np.load(index, allow_pickle=False) as data, ZipFile(archive) as z:
            if not np.array_equal(data["archive_info"], signature(z)):
                raise ValueError("Archive changed. Rebuild the index with python -m src.network_data")
            self.arrays = {k: data[k] for k in data.files if k != "archive_info"}
        self.label = self.arrays["label"]
        self.capture = self.arrays["capture"]
        self.size = len(self.label)
        self.starts = np.r_[0, np.bincount(self.capture).cumsum()]
        self.counts = np.bincount(self.label, minlength=len(EVENTS))
        self.hints = HINTS[self.label]
        self.attacks = self.label != 0

    def position(self, alert_id):
        prefix, _, row = alert_id.rpartition("-")
        if prefix not in FILES or len(row) != 6 or not row.isascii() or not row.isdigit():
            return None
        file_id = PREFIXES.index(prefix)
        pos = int(self.starts[file_id]) + int(row) - 1
        if int(row) > 0 and pos < self.starts[file_id + 1]:
            return pos
        return None

    def alert_id(self, pos):
        c = self.capture[pos]
        return f"{PREFIXES[c]}-{pos - self.starts[c] + 1:06d}"

    def record(self, pos):
        a = self.arrays
        c = self.capture[pos]
        event = EVENTS[self.label[pos]]
        port = int(a["port"][pos])
        duration = int(a["duration"][pos])
        fwd, bwd = int(a["fwd"][pos]), int(a["bwd"][pos])
        sent, received = int(a["fbytes"][pos]), int(a["bbytes"][pos])
        return dict(
            alert_id=self.alert_id(pos), event_type=event, destination_port=port,
            duration_us=duration, fwd_packets=fwd, bwd_packets=bwd,
            fwd_bytes=sent, bwd_bytes=received, source=NAMES[c],
            source_row=int(pos - self.starts[c] + 1),
            description=(f"Destination port {port} · Duration {duration:,} µs · "
                         f"Forward {fwd:,} packets ({sent:,} bytes) · "
                         f"Backward {bwd:,} packets ({received:,} bytes)"),
            severity_hint=LABELS[event], timestamp=pd.NaT,
            host="Unknown", source_ip="Unknown", username="Unknown",
        )


class Catalog:
    def __init__(self, flows, reviews, imports):
        self.flows = flows
        self.reviews = {r["alert_id"]: r for r in reviews}
        self.severity = flows.hints.copy()
        self.classification = np.zeros(flows.size, dtype="u1")
        self.status = np.zeros(flows.size, dtype="u1")
        for key, review in self.reviews.items():
            pos = flows.position(key)
            if pos is not None:
                if review.get("severity"):
                    self.severity[pos] = LEVELS.index(review["severity"])
                self.classification[pos] = CLASSIFICATIONS.index(review["classification"])
                self.status[pos] = STATUSES.index(review.get("status") or "New")
        self.imports = pd.DataFrame(columns=[*REQUIRED_COLUMNS, *OPTIONAL_COLUMNS,
                                            "severity", "classification", "status"])
        if imports:
            frame = validate_alerts(pd.DataFrame(imports))
            self.imports = pd.DataFrame([
                self._review({k: r[k] for k in REQUIRED_COLUMNS + OPTIONAL_COLUMNS})
                for r in frame.to_dict("records")
            ]).set_index("alert_id", drop=False)

    def _review(self, record):
        review = self.reviews.get(record["alert_id"], {})
        return dict(record, severity=review.get("severity") or record["severity_hint"],
                    classification=review.get("classification") or "Unreviewed",
                    status=review.get("status") or "New")

    def record(self, key):
        pos = self.flows.position(key)
        if pos is not None:
            return self._review(self.flows.record(pos))
        return self.imports.loc[key].to_dict()

    def search(self, scope="All", events=(), sources=(), severity=(), classification=(),
               status=(), port=None, query="", hostname=(), username=(), dates=()):
        f = self.flows
        query = query.strip()
        mask = np.ones(f.size, dtype=bool)
        if scope == "Imported alerts" or dates or (hostname and "Unknown" not in hostname) or (
                username and "Unknown" not in username):
            mask[:] = False
        elif scope == "Attack labels":
            mask &= f.attacks
        elif scope == "Benign":
            mask &= ~f.attacks
        for column, choices, selected in (
            (f.label, EVENTS, events), (f.capture, NAMES, sources),
            (self.severity, LEVELS, severity),
            (self.classification, CLASSIFICATIONS, classification),
            (self.status, STATUSES, status),
        ):
            if selected:
                mask &= np.array([x in selected for x in choices])[column]
        if port is not None:
            mask &= f.arrays["port"] == port
        if query:
            # Exact flow ID or a substring of a label or capture filename.
            term = query.casefold()
            match = np.array([term in s.casefold() for s in EVENTS])[f.label]
            match |= np.array([term in s.casefold() for s in NAMES])[f.capture]
            pos = f.position(query.upper())
            if pos is not None:
                match[pos] = True
            mask &= match
        extra = self.imports
        if scope not in ("All", "Imported alerts") or port is not None:
            extra = extra.iloc[:0]
        elif not extra.empty:
            extra = filter_alerts(extra, severity, sources, hostname, username,
                                  dates[0] if dates else None, dates[1] if len(dates) > 1 else None,
                                  query, classification)
            if events:
                extra = extra[extra.event_type.isin(events)]
            if status:
                extra = extra[extra.status.isin(status)]
        return Results(f, extra.index.tolist(), mask)


class Results:
    """Only materialize IDs for the visible page. Keep attacks ahead of benign traffic."""
    def __init__(self, flows, imports, mask):
        self.flows = flows
        self.imports = imports
        self.mask = mask
        self.total = int(mask.sum()) + len(imports)

    def page(self, number, size=100):
        start = (number - 1) * size
        ids = self.imports[start:start + size]
        start = max(0, start - len(self.imports))
        for attacks in (True, False):
            if len(ids) >= size:
                break
            matching = np.flatnonzero(self.mask & (self.flows.attacks == attacks))
            ids.extend(self.flows.alert_id(i) for i in matching[start:start + size - len(ids)])
            start = max(0, start - len(matching))
        return ids

