# Network flow data dictionary

Each row is one flow. The source ZIP contains all eight original files and 79 columns per file. The app caches a compact numeric index, then reads the original row on request. It preserves records that have identical values.

| Prefix | Capture | Flows |
| --- | --- | ---: |
| MON | Monday | 529,918 |
| TUE | Tuesday | 445,909 |
| WED | Wednesday | 692,703 |
| THU-WEB | Thursday morning web attacks | 170,366 |
| THU-PM | Thursday afternoon infiltration | 288,602 |
| FRI-AM | Friday morning | 191,033 |
| FRI-PS | Friday afternoon PortScan | 286,467 |
| FRI-DD | Friday afternoon DDoS | 225,745 |

## Record fields

| Application field | Origin |
| --- | --- |
| alert_id | Capture prefix and six-digit data row, starting at 1 after the header |
| source, source_row | Exact CSV filename and data row |
| event_type | Label, with the damaged separator in three web attack names displayed as a hyphen |
| destination_port | Destination Port |
| duration_us | Flow Duration in microseconds. The app flags 115 negative values and keeps them unchanged. |
| fwd_packets, bwd_packets | Total Fwd Packets and Total Backward Packets |
| fwd_bytes, bwd_bytes | Total Length of Fwd Packets and Total Length of Bwd Packets |
| description | Summary of port, duration, packet counts and byte counts |
| timestamp | Missing. Records appear separately from timed case activity. |
| username, host, source_ip | Unknown. The original files omit these fields. |

The original-field viewer preserves column order, including both occurrences of Fwd Header Length. Values such as Infinity and NaN remain available in the source. A capture filename gives context but cannot supply a per-flow event time.

## Editable severity suggestions

| Initial severity | Labels |
| --- | --- |
| Low | BENIGN |
| Medium | PortScan, FTP-Patator, SSH-Patator, Web Attack - Brute Force |
| High | Bot, DDoS, DoS Hulk, DoS GoldenEye, DoS slowloris, DoS Slowhttptest, Web Attack - XSS |
| Critical | Infiltration, Heartbleed, Web Attack - Sql Injection |

These are local defaults for triage. The dataset supplies no severity. Analyst decisions override the defaults. All records start as New and Unreviewed. Analysts may classify a record as True Positive, False Positive or Needs Review. Status options are New, In Progress, Escalated and Closed.

The SQLite tables are alert_reviews, incident_cases, case_alerts, incident_timeline, notes and imported_alerts. Saved reviews, notes and cases leave the original ZIP unchanged.
