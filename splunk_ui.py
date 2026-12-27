"""Streamlit views for the local Splunk integration."""
import http.client
import os
import ssl

import pandas as pd
import streamlit as st

from . import splunk
from .database import save_imported_alerts
from .data_loader import AlertDataError


def flow_link(record):
    query = splunk.inline_search([splunk.flow_event(record)])
    st.link_button("Open flow in Splunk", splunk.search_url(query),
                   help="Open a temporary search in local Splunk Web. The URL includes this flow's fields.")


def import_results(catalog):
    st.subheader("Bring Splunk results into Alert Review")
    st.write("Export search results as CSV from Splunk Web. Include a message or _raw. "
             "The importer also recognizes _time, host, sourcetype, user, src_ip and severity.")
    st.caption("Up to 10,000 rows and 10 MB per file. Missing or unfamiliar severities default to Medium. "
               "Review the preview before saving. Messages may contain sensitive information.")
    upload = st.file_uploader("Splunk results CSV", type=["csv"], key="splunk_csv")
    if upload is None:
        return
    try:
        frame, total = splunk.from_splunk_csv(upload.getvalue())
    except (AlertDataError, ValueError, OverflowError) as exc:
        st.error(f"Could not read Splunk results. {exc}")
        return
    fresh = frame[~frame["alert_id"].isin(catalog.imports.index)
                  & frame["alert_id"].map(lambda key: catalog.flows.position(key.upper()) is None)]
    st.caption(f"{len(fresh):,} new alerts · {total - len(fresh):,} duplicate or existing IDs")
    st.dataframe(fresh.drop(columns="raw_record").head(25), hide_index=True, width="stretch")
    if st.button("Save to Alert Review", disabled=fresh.empty):
        save_imported_alerts(dict(zip(fresh["alert_id"], fresh["raw_record"])))
        st.session_state["splunk_imported"] = len(fresh)
        st.rerun()


def export_flows(catalog, queue):
    st.subheader("Export network flows")
    groups = {
        "Alert Review page": st.session_state.get("splunk_page", []),
        "Case selection": queue,
        "Reviewed flows": list(catalog.reviews),
    }
    source = st.selectbox("Record selection", list(groups))
    ids = [key for key in groups[source] if catalog.flows.position(key) is not None]
    if not ids:
        st.info("In Alert Review, filter the network flows and choose Select page for Splunk. "
                "You can also use case selections or reviewed flows.")
        return
    if len(ids) > 100:
        st.caption(f"Showing the first 100 of {len(ids):,} network flows. Filter in Alert Review to select others.")
    preview = [splunk.flow_event(catalog.record(key)) for key in ids[:100]]
    st.caption("Only the fields shown here are included. Source timestamps are unavailable. "
               "Splunk assigns ingestion time when accepting these records.")
    st.dataframe(preview, hide_index=True, width="stretch")
    st.download_button("Download flows as CSV", pd.DataFrame(preview).to_csv(index=False),
                       "soc_flows.csv", "text/csv")
    with st.expander("Send this batch to the local HTTP Event Collector"):
        st.write("Destination **https://localhost:8088/services/collector/event**. "
                 "Use an enabled HEC token with a default index and a trusted HTTPS certificate. "
                 "Sending a batch again may duplicate events.")
        st.caption("Use the SOC_SPLUNK_HEC_TOKEN environment variable or enter the token below. "
                   "The app does not save tokens to disk.")
        with st.form("splunk_delivery", clear_on_submit=True):
            token = st.text_input("HEC token", type="password", autocomplete="off")
            unit = "flow" if len(preview) == 1 else "flows"
            submitted = st.form_submit_button(f"Send {len(preview)} {unit} to local Splunk")
        if submitted:
            try:
                splunk.send_local(preview, token.strip() or os.environ.get("SOC_SPLUNK_HEC_TOKEN", ""))
            except ssl.SSLError:
                st.error("Unable to verify local HEC TLS. Check the localhost certificate and SOC_SPLUNK_CA.")
            except (OSError, http.client.HTTPException):
                st.error("HEC delivery unconfirmed. Check the local service, port 8088 and certificate. "
                         "Check Splunk for events before retrying.")
            except ValueError as exc:
                st.error(str(exc))
            else:
                st.success(f"HEC accepted {len(preview)} {unit}. Check indexing in Search.")
        st.link_button("Find forwarded events in Splunk", splunk.search_url(splunk.INDEXED_SEARCH))
        st.code(splunk.INDEXED_SEARCH, language="text")


def render(catalog, queue, live_search):
    st.header("Splunk Enterprise")
    left, right = st.columns([3, 1], vertical_alignment="center")
    if splunk.web_available():
        left.success("Splunk Web is reachable on localhost:8000. Sign in through Splunk if prompted.")
    else:
        left.warning("Splunk Web did not respond on localhost:8000. You can still export or import files.")
    right.link_button("Open Splunk Web", splunk.SEARCH, width="stretch")
    action = st.radio("Splunk workflow", ["Live search", "Search and dashboards", "Export flows", "Import results"],
                      index=1 if st.query_params.get("view") == "reports" else 0,
                      horizontal=True, key="splunk_action")
    if st.session_state.get("splunk_imported"):
        st.success(f"Saved {st.session_state.pop('splunk_imported'):,} alerts. Open Alert Review → Imported alerts.")
    if action == "Live search":
        live_search(catalog)
    elif action == "Import results":
        import_results(catalog)
    elif action == "Export flows":
        export_flows(catalog, queue)
    else:
        tables = splunk.summaries(catalog)
        st.subheader("Explore network traffic in Splunk")
        st.caption(f"{catalog.flows.size:,} bundled flows · Imported alerts excluded · "
                   "Search links put the displayed summary in the URL and browser history. "
                   "They create temporary results without indexing the dataset.")
        view = st.selectbox("Report", list(tables))
        rows = tables[view]
        query = splunk.inline_search(rows)
        st.dataframe(rows, hide_index=True, width="stretch")
        a, b = st.columns(2)
        a.link_button("Open report in Splunk", splunk.search_url(query), type="primary", width="stretch")
        b.download_button("Download Splunk dashboard XML", splunk.dashboard_xml(tables),
                          "soc_triage.xml", "application/xml", width="stretch")
        with st.expander("Search query and dashboard instructions"):
            st.write("If Splunk asks for sign-in, sign in locally and reopen the report. "
                     "You can also paste this SPL into Search & Reporting.")
            st.code(query, language="text")
            st.write("To keep all five reports, create a Classic dashboard in Splunk Web. "
                     "In the Source editor, replace the new dashboard's XML with the downloaded XML and save. "
                     "Download again after changes to refresh this snapshot.")

