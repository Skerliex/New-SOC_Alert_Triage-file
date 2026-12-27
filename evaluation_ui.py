"""Evaluation tab for local network captures."""
from hashlib import sha256
from html import escape
import json
from pathlib import Path

import pandas as pd
import streamlit as st

from .evaluation import BATCH, csv_report, evaluate
from .network_data import INDEX


@st.cache_data(show_spinner=False)
def index_digest(version):
    return sha256(INDEX.read_bytes()).hexdigest()


def saved_run(digest):
    path = INDEX.with_name("evaluation.json")
    if path.is_file():
        result = json.loads(path.read_text(encoding="utf-8"))
        if result.get("index_digest") == digest:
            return result
    return None


def tiles(values):
    cards = []
    for label, (number, unit) in values.items():
        digits = 0 if unit == "flows/s" else 1 if unit == "MiB" else 2
        value = "N/A" if number is None else f"{number:,.{digits}f}"
        suffix = "" if number is None else escape(unit)
        cards.append(f"<div><dt>{escape(label)}</dt><dd>{value}<small>{suffix}</small></dd></div>")
    st.html('<div class="soc-stat-wrap"><dl class="soc-stats">' + "".join(cards) + '</dl></div>')


def render(flows):
    st.html("<style>" + Path(__file__).with_name("console").joinpath(
        "evaluation.css").read_text(encoding="utf-8") + "</style>")
    digest = index_digest(INDEX.stat().st_mtime_ns)
    state = st.session_state
    current = state.get("evaluation_run", {})
    if current.get("index_digest") != digest:
        current = None
    result = current or saved_run(digest)
    title, action, download = st.columns([4, 1.25, 1.25], vertical_alignment="center")
    title.header("Evaluation & performance")
    if action.button("Run on this PC", type="primary", width="stretch",
                     help="Train and evaluate five decision trees. Allow several minutes."):
        progress = st.progress(0, text="Preparing network measurements…")

        def update(done, total):
            progress.progress(done / total, text=f"Completed {done} of {total} folds")

        try:
            fresh = evaluate(flows, update)
            fresh["index_digest"] = digest
            current = result = state["evaluation_run"] = fresh
        except (ValueError, MemoryError, OSError) as exc:
            st.error(f"Evaluation stopped. {exc or 'Check available memory.'}")
        finally:
            progress.empty()

    if result is None:
        st.info("Run the evaluation to measure detection and performance for the current dataset.")
        return
    download.download_button("Download CSV", csv_report(result).encode("utf-8-sig"),
                             "SOC_Evaluation.csv", "text/csv", width="stretch", on_click="ignore")
    origin = "This session" if current else "Saved benchmark"
    stamp = result["details"]["Completed UTC"][:19].replace("T", " ")
    st.caption(f"{origin} · {stamp} UTC · {flows.size:,} flows across all eight captures · "
               "Offline decision tree · Dashboard filters, analyst reviews and Splunk events are excluded.")
    st.subheader("Detection evaluation")
    tiles({key: (v, "%") for key, v in result["rates"].items()})
    left, right = st.columns([1, 1.45], gap="large")
    m = result["matrix"]
    with left:
        st.subheader("Confusion matrix")
        st.html(f"""
        <table class="soc-matrix" aria-label="Actual labels compared with predicted classes">
          <thead><tr><th>Actual label</th><th>Flagged</th><th>Passed</th></tr></thead>
          <tbody>
            <tr><th scope="row">Attack</th>
              <td class="hit">{m['TP']:,}<small>True positive</small></td>
              <td>{m['FN']:,}<small>False negative</small></td></tr>
            <tr><th scope="row">Benign</th>
              <td>{m['FP']:,}<small>False positive</small></td>
              <td class="hit">{m['TN']:,}<small>True negative</small></td></tr>
          </tbody>
        </table>""")
        worst = min(result["attacks"], key=lambda r: r["Recall"])
        st.caption(f"Lowest recall · {worst['Attack']} · {worst['Detected']:,} of "
                   f"{worst['Flows']:,} detected ({worst['Recall']:.2f}%).")
    with right:
        st.subheader("System performance")
        tiles(result["performance"])
        st.caption(f"Processing and throughput cover predictions. Response time is the 95th percentile "
                   f"for {BATCH:,} flows per batch. CPU and memory cover the full evaluation.")
    st.subheader("Detection by attack type")
    st.caption("Recall shows the share flagged as an attack within each dataset label. Select a column heading to sort.")
    st.dataframe(pd.DataFrame(result["attacks"]), hide_index=True, width="stretch",
                 height="content", column_config={
                     "Recall": st.column_config.ProgressColumn("Recall", format="%.2f%%",
                                                             min_value=0, max_value=100),
                     **{col: st.column_config.NumberColumn(format="localized")
                        for col in ("Flows", "Detected", "Missed")}
                 })
    with st.expander("How the benchmark works"):
        st.write("A decision tree predicts attack or benign from destination port, duration, "
                 "packet counts and byte counts in both directions. Identical inputs stay together. "
                 "Each flow is tested once in a group excluded from training. Related traffic can "
                 "still appear across groups, so these results only describe the bundled captures.")
        st.write("The timer measures local predictions, including selecting and storing each batch. "
                 "Browser rendering, network latency and analyst response are excluded. CPU is the "
                 "average share of total logical CPU capacity used by the Python process. Memory is "
                 "its highest sampled resident size. Other work in that process can affect both.")
        st.caption(result["details"]["Estimator"])
        st.caption(result["details"]["Response time definition"])
        st.caption(result["details"]["CPU and memory"])
