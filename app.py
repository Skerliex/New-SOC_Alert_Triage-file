"""Run the complete SOC project, including when launched with Run Python File."""
from pathlib import Path
import sys


def launch_windows(project):
    import subprocess

    print(f"Starting SOC Alert Triage from {project}", flush=True)
    result = subprocess.run(
        ["cmd.exe", "/d", "/c", "Run_Windows.bat", "--from-python"],
        cwd=project,
    )
    if result.returncode:
        print("Startup failed. Check the launcher message above for details.", file=sys.stderr)


def main():
    project = Path(__file__).resolve().parent
    direct = sys.platform == "win32" and "streamlit" not in sys.modules
    required = ["src/catalog.py", "data/flows.npz", "data/network-intrusion-dataset.zip"]
    if direct:
        required += ["Run_Windows.bat", "prepare_runtime.py", "requirements.txt"]
    missing = [name for name in required if not (project / name).is_file()]
    if missing:
        message = (
            f"Incomplete SOC project in {project}. Missing files include {missing[0]}. "
            "Right-click SOC_Alert_Triage_Kaggle.zip in File Explorer, choose Extract All, "
            "then open the extracted SOC_Alert_Triage folder and double-click Run_Windows.bat."
        )
        if "streamlit" in sys.modules:
            import streamlit as st
            st.error(message)
        else:
            print(message, file=sys.stderr, flush=True)
        return
    if direct:
        launch_windows(project)
    else:
        render_app()


def render_live_splunk(catalog):
    """Search local Splunk Enterprise and bring selected events into the SOC database."""
    import streamlit as st
    from src import splunk
    from src.database import save_imported_alerts

    st.subheader("Search live Splunk events")
    st.caption("Local Splunk Enterprise · HTTPS port 8089 · Results stay in this session until you save them.")
    a, b, c, d = st.columns(4)
    index = a.text_input("Splunk index", value="main", key="rest_index").strip()
    sourcetype = b.text_input("Source type", placeholder="All types", key="rest_type").strip()
    window = c.selectbox("Time range", list(splunk.WINDOWS), index=2, key="rest_window")
    limit = d.number_input("Event limit", 1, 500, 50, key="rest_limit")
    filters = (index, sourcetype, window, limit)
    if filters != st.session_state.get("last_splunk_filter"):
        st.session_state.pop("live_splunk_results", None)
        st.session_state["last_splunk_filter"] = filters
    if st.session_state.get("rest_saved"):
        st.success(f"Saved {st.session_state.pop('rest_saved')} new alerts. Open Alert Review → Imported alerts.")
    try:
        query = splunk.event_search(index, sourcetype, limit)
    except splunk.SplunkSearchError as exc:
        st.warning(str(exc))
        return
    left, right = st.columns(2)
    if left.button("Check API connection", width="stretch"):
        try:
            splunk.check_api()
            st.success("Verified HTTPS connection to Splunk. Run a search to check token access.")
        except splunk.SplunkSearchError as exc:
            st.warning(str(exc))
    right.link_button("Run this search in Splunk Web",
                      splunk.search_url(query, splunk.WINDOWS[window]), width="stretch")
    with st.form("live_splunk_search", clear_on_submit=True):
        token = st.text_input("Splunk REST token", type="password", autocomplete="off",
                              help="Use a search token here or set SOC_SPLUNK_REST_TOKEN locally. "
                                   "Leave blank to use that environment variable.")
        search = st.form_submit_button("Fetch events from Splunk", type="primary")
    if search:
        st.session_state.pop("live_splunk_results", None)
        try:
            with st.spinner("Searching Splunk…"):
                frame, count = splunk.fetch_events(index, sourcetype, window, limit, token)
        except splunk.SplunkSearchError as exc:
            st.error(str(exc))
        else:
            if count:
                st.session_state["live_splunk_results"] = frame
            else:
                st.info("No events matched. Try a wider time range or a different index.")
    frame = st.session_state.get("live_splunk_results")
    if frame is None:
        return
    fresh = frame[~frame["alert_id"].isin(catalog.imports.index)
                  & frame["alert_id"].map(lambda key: catalog.flows.position(key.upper()) is None)]
    st.caption(f"{len(frame):,} distinct results · {len(fresh):,} new · {len(frame)-len(fresh):,} already present")
    if not fresh.empty:
        st.write("Select the alerts to save. Event descriptions can contain sensitive log data.")
        cols = ["alert_id", "timestamp", "severity_hint", "event_type", "host", "source_ip", "description"]
        chosen = st.dataframe(fresh[cols], hide_index=True, width="stretch",
                              selection_mode="multi-row", on_select="rerun", key="rest_preview")
        selected = chosen.selection.rows
        one, all_rows = st.columns(2)
        save_selected = one.button(f"Save selected ({len(selected)})", disabled=not selected)
        save_all = all_rows.button(f"Save all new ({len(fresh)})")
        if save_selected or save_all:
            batch = fresh.iloc[selected] if save_selected else fresh
            added = save_imported_alerts(dict(zip(batch["alert_id"], batch["raw_record"])))
            st.session_state["rest_saved"] = added
            st.session_state.pop("live_splunk_results", None)
            st.rerun()
    if st.button("Clear search results"):
        st.session_state.pop("live_splunk_results", None)
        st.rerun()


def render_app():
    import streamlit as st
    from src.catalog import Catalog, Flows, CLASSIFICATIONS, STATUSES, EVENTS
    from src.network_data import ARCHIVE, INDEX, NAMES, LEVELS, original_row
    import numpy as np
    import pandas as pd
    import tempfile

    from src.report_generator import generate_incident_report
    from src.data_loader import load_alert_file, AlertDataError
    from src.timeline import build_timeline
    from src import splunk_ui
    from src.console import render as render_console


    from src.database import (
        initialize_database,
        save_alert_review,
        get_alert_review,
        get_all_reviews,
        create_incident_case,
        add_alert_to_case,
        get_all_cases,
        get_case_alerts,
        update_case_status,
        get_case_timeline,
        save_imported_alerts,
        get_imported_alerts,
        add_case_note,
        get_case_notes,
        update_case_details,
    )


    # --------------------------------------------------
    # PAGE CONFIGURATION
    # --------------------------------------------------

    st.set_page_config(
        page_title="SOC Alert Triage | Security overview",
        page_icon="🛡️",
        layout="wide"
    )

    # --------------------------------------------------
    # INITIALIZE DATABASE AND LOAD ALERTS
    # --------------------------------------------------

    @st.cache_resource
    def load_flows(version):
        return Flows()


    try:
        initialize_database()
        flows = load_flows((ARCHIVE.stat().st_mtime_ns, INDEX.stat().st_mtime_ns))
        reviews = get_all_reviews()
        cases = get_all_cases()
        catalog = Catalog(flows, reviews, get_imported_alerts())
    except Exception as error:
        st.error(f"Application initialization failed: {error}")
        st.stop()

    imports = catalog.imports
    open_cases = sum(c["status"] == "Open" for c in cases)
    queue = st.session_state.setdefault("case_queue", [])
    case_choices = list(dict.fromkeys(queue + [r["alert_id"] for r in reviews]))


    def display_records(ids):
        frame = pd.DataFrame([catalog.record(key) for key in ids])
        for col in ("destination_port", "duration_us", "fwd_packets", "bwd_packets",
                    "fwd_bytes", "bwd_bytes", "source_row"):
            if col in frame:
                frame[col] = frame[col].astype("Int64")
        first = ["alert_id", "event_type", "destination_port", "severity", "classification",
                 "status", "duration_us", "fwd_packets", "bwd_packets", "source"]
        cols = [c for c in first if c in frame]
        if set(ids).intersection(imports.index):
            cols += ["timestamp", "host", "username", "source_ip"]
        st.dataframe(frame[cols], width="stretch", hide_index=True)


    page = render_console(catalog, open_cases)
    if queue and page != "Dashboard":
        if st.button(f"Clear case selection ({len(queue)})"):
            queue.clear()
            st.rerun()

    if page == "Dashboard":
        with st.container(key="dashboard_tail"):
            splunk_count = int(imports["source"].str.startswith("Splunk / ", na=False).sum())
            with st.expander(f"Splunk Enterprise · {splunk_count:,} saved alerts", expanded=False):
                render_live_splunk(catalog)
            with st.expander("Dataset details and analyst decisions"):
                st.caption("Flows come from eight Kaggle Network Intrusion Dataset files. The charts exclude imported alerts. "
                           "The files have no individual timestamps. 115 negative durations are flagged in Alert Review.")
                a,b = st.columns(2)
                a.dataframe(pd.DataFrame({"Classification": CLASSIFICATIONS,
                                          "Flows": np.bincount(catalog.classification, minlength=4)}),
                            hide_index=True, width="stretch")
                b.dataframe(pd.DataFrame({"Severity": LEVELS, "Flows": np.bincount(catalog.severity, minlength=4)}),
                            hide_index=True, width="stretch")
                st.caption("Severity starts as a suggestion based on the label. Analyst overrides are reflected in the dashboard.")
    elif page == "Splunk":
        splunk_ui.render(catalog, queue, render_live_splunk)

    elif page == "Evaluation":
        from src.evaluation_ui import render
        render(flows)

    elif page == "Import Alerts":
        st.header("Import alerts")
        st.info("All eight Kaggle files are already loaded. Use this page for additional SOC alerts.")
        st.caption("Required columns: alert_id, timestamp, source, event_type, description, "
                   "severity_hint. Timestamps may be blank. See README for the full schema.")


        upload = st.file_uploader(
            "Upload an additional CSV or JSON alert file",
            type=["csv", "json"]
        )

        if upload is not None and st.button("Import"):

            try:
                with tempfile.TemporaryDirectory() as folder:
                    path = Path(folder) / f"upload{Path(upload.name).suffix.lower()}"
                    path.write_bytes(upload.getvalue())
                    new_df = load_alert_file(path)

                added = new_df[
                    ~new_df["alert_id"].isin(imports.index)
                    & new_df["alert_id"].map(lambda key: flows.position(key.upper()) is None)
                ]

                save_imported_alerts(
                    dict(zip(added["alert_id"], added["raw_record"]))
                )

                st.session_state["import_success_message"] = (
                    f"Read {len(new_df)} records: {len(added)} imported, "
                    f"{len(new_df) - len(added)} skipped because the ID already exists."
                )

                undated = added[
                    added["timestamp"].isna()
                ]["alert_id"].tolist()

                st.session_state["import_undated"] = undated

                st.rerun()

            except AlertDataError as error:
                st.error(f"Import failed: {error}")

        if "import_success_message" in st.session_state:
            st.success(st.session_state.pop("import_success_message"))

        if "import_undated" in st.session_state:
            undated = st.session_state.pop("import_undated")

            if undated:
                st.warning(f"Missing timestamp: {', '.join(undated)}")



    # ==================================================
    # ALERT REVIEW
    # ==================================================


    elif page == "Alert Review":

        st.header("Alert review")

        st.caption("All includes benign traffic. Imported alerts appear first, followed by "
                   "attack-labeled flows and benign flows in source order.")
        a, b, c = st.columns([1, 2, 2])
        scope = a.selectbox("View", ["All", "Attack labels", "Benign", "Imported alerts"])
        source = b.multiselect("Capture file or source", sorted(set(NAMES) | set(imports.source)))
        events = c.multiselect("Label or event type", sorted(set(EVENTS) | set(imports.event_type)))
        a, b, c, d = st.columns(4)
        port = a.number_input("Destination port", 0, 65535, value=None, placeholder="Any port")
        severity_filter = b.multiselect("Severity", LEVELS)
        class_filter = c.multiselect("Classification", CLASSIFICATIONS)
        status_filter = d.multiselect("Status", STATUSES)
        search = st.text_input("Search by exact flow ID, label or filename", key="review_search",
                               placeholder="e.g. FRI-PS-001464 or Heartbleed")
        hosts, users, dates = [], [], ()
        if len(imports):
            with st.expander("Additional filters for imported alerts"):
                st.caption("Search also checks imported descriptions, IPs, usernames and hosts. "
                           "Date filters exclude undated records.")
                hosts = st.multiselect("Host", sorted({"Unknown"} | set(imports.host)))
                users = st.multiselect("User", sorted({"Unknown"} | set(imports.username)))
                dates = st.date_input("Date range (UTC)", value=())
        filters = dict(scope=scope, sources=source, events=events, severity=severity_filter,
                       classification=class_filter, status=status_filter, port=port, query=search,
                       hostname=hosts, username=users, dates=dates)
        results = catalog.search(**filters)
        page_size = 100
        last = max(1, (results.total + page_size - 1) // page_size)
        if filters != st.session_state.get("last_filters"):
            st.session_state["last_filters"] = filters
            st.session_state["page_num"] = 1
        if st.session_state.get("page_num", 1) > last:
            st.session_state["page_num"] = last
        unit = "record" if results.total == 1 else "records"
        st.write(f"**{results.total:,} matching {unit}**")
        if not results.total:
            st.info("No records match these filters.")
        else:
            back, num, forward, info = st.columns([1, 2, 1, 4], vertical_alignment="bottom")
            def turn_page(delta):
                st.session_state["page_num"] += delta

            page_number = num.number_input("Page", 1, last, key="page_num")
            back.button("Previous", disabled=page_number == 1, on_click=turn_page, args=(-1,))
            forward.button("Next", disabled=page_number == last, on_click=turn_page, args=(1,))
            ids = results.page(page_number, page_size)
            first = (page_number - 1) * page_size + 1
            info.caption(f"Rows {first:,}–{first + len(ids) - 1:,} · Page {page_number:,} of {last:,}")
            display_records(ids)
            network_ids = [key for key in ids if flows.position(key) is not None]
            if network_ids and st.button("Select page for Splunk"):
                st.session_state["splunk_page"] = network_ids
                st.success(f"Selected {len(network_ids)} flows. Open Splunk → Export flows to review them.")
            st.subheader("Investigate a record")
            selected_alert_id = st.selectbox("Select an ID from this page", ids)
            selected_alert = catalog.record(selected_alert_id)
            if selected_alert_id in queue:
                if st.button("Remove from case selection"):
                    queue.remove(selected_alert_id)
                    st.rerun()
            elif st.button("Select for incident case"):
                queue.append(selected_alert_id)
                st.rerun()
            st.write(f"**{selected_alert['event_type']}** · {selected_alert['severity']} "
                     f"· {selected_alert['status']} · {selected_alert['classification']}")
            st.info(selected_alert["description"])
            st.write("Source", selected_alert["source"])
            if "source_row" in selected_alert:
                splunk_ui.flow_link(selected_alert)
                if selected_alert["duration_us"] < 0:
                    st.warning("The source reports a negative duration. Treat this value as a data quality issue.")
                st.caption(f"Data row {selected_alert['source_row']:,} · The capture has no "
                           "timestamp, username, host or source IP for individual flows.")
                if st.button("Show all 79 source fields", key=f"raw_{selected_alert_id}"):
                    pairs = original_row(NAMES.index(selected_alert["source"]), selected_alert["source_row"])
                    st.dataframe(pd.DataFrame(pairs, columns=["CSV field", "Original value"]),
                                 hide_index=True, width="stretch")
            else:
                st.write({k: str(selected_alert[k]) for k in ("timestamp", "host", "source_ip", "username")})


            existing_review = get_alert_review(selected_alert_id)

            if existing_review:
                st.success(
                    "This alert has already been reviewed. "
                    "You can update its classification below."
                )

            classifications = [
                "True Positive",
                "False Positive",
                "Needs Review"
            ]

            default_classification = (
                existing_review["classification"]
                if existing_review
                else "Needs Review"
            )

            if default_classification not in classifications:
                default_classification = "Needs Review"

            severities = ["Low", "Medium", "High", "Critical"]

            current_severity = selected_alert["severity"]

            if current_severity not in severities:
                current_severity = "Medium"

            statuses = ["New", "In Progress", "Escalated", "Closed"]

            current_status = selected_alert["status"]

            if current_status not in statuses:
                current_status = "New"

            with st.form(f"alert_review_form_{selected_alert_id}"):

                classification = st.selectbox(
                    "Classification",
                    classifications,
                    index=classifications.index(default_classification)
                )

                severity = st.selectbox(
                    "Severity",
                    severities,
                    index=severities.index(current_severity),
                    key=f"severity_{selected_alert_id}"
                )

                status = st.selectbox(
                    "Investigation status",
                    statuses,
                    index=statuses.index(current_status),
                    key=f"status_{selected_alert_id}"
                )

                analyst = st.text_input(
                    "Analyst name",
                    value=(
                        existing_review["analyst"]
                        if existing_review
                        else "abdelrahman"
                    )
                )

                notes = st.text_area(
                    "Investigation notes",
                    value=(
                        (existing_review["notes"] or "")
                        if existing_review
                        else ""
                    ),
                    placeholder="Enter your investigation findings..."
                )

                save_review = st.form_submit_button(
                    "Save Alert Review"
                )

                if save_review:
                    try:
                        if not analyst.strip():
                            st.error("Please enter an analyst name.")

                        else:
                            save_alert_review(
                                selected_alert_id,
                                classification,
                                analyst,
                                notes,
                                severity=severity,
                                status=status
                            )

                            st.success("Alert review saved successfully!")
                            st.rerun()

                    except ValueError as error:
                        st.error(f"Invalid review information: {error}")

                    except Exception as error:
                        st.error(f"Could not save review: {error}")

        st.divider()

        st.subheader("Saved Reviews")

        if reviews:
            st.dataframe(
                pd.DataFrame(reviews),
                width="stretch",
                hide_index=True
            )
        else:
            st.info("No alerts have been reviewed yet.")



    # ==================================================
    # INCIDENT CASE MANAGEMENT
    # ==================================================

    elif page == "Incident Cases":

        st.header("Incident cases")

        st.write(
            "Create incident cases, attach related alerts "
            "and track investigation progress."
        )

        # --------------------------------------------------
        # CREATE INCIDENT CASE
        # --------------------------------------------------

        st.info("Use Select for incident case in Alert Review to collect records across pages. "
                "Selected IDs and saved reviews are available below.")
        st.subheader("Create a New Incident Case")

        with st.form("create_incident_form"):

            case_title = st.text_input(
                "Incident title",
                placeholder="Example: Suspicious Login Investigation"
            )

            case_description = st.text_area(
                "Incident description",
                placeholder="Describe the incident..."
            )

            created_by = st.text_input(
                "Created by",
                value="abdelrahman"
            )

            case_owner = st.text_input(
                "Case owner",
                value="abdelrahman"
            )

            available_alerts = case_choices

            selected_case_alerts = st.multiselect(
                "Attach alerts to this case",
                available_alerts, default=queue
            )

            create_case = st.form_submit_button(
                "Create Incident Case"
            )

            if create_case:

                if not case_title.strip():
                    st.error("Please enter an incident title.")

                else:
                    try:
                        new_case_id = create_incident_case(
                            case_title,
                            case_description,
                            created_by,
                            case_owner
                        )

                        for alert_id in selected_case_alerts:
                            add_alert_to_case(
                                new_case_id,
                                alert_id
                            )

                        st.success(
                            f"Incident case #{new_case_id} created successfully!"
                        )

                        st.rerun()

                    except Exception as error:
                        st.error(f"Could not create case: {error}")

        st.divider()

        # --------------------------------------------------
        # EXISTING INCIDENT CASES
        # --------------------------------------------------

        st.subheader("Existing Incident Cases")

        cases = get_all_cases()

        if not cases:

            st.info("No incident cases have been created yet.")

        else:

            cases_df = pd.DataFrame(cases)

            st.dataframe(
                cases_df,
                width="stretch",
                hide_index=True
            )

            st.divider()

            st.subheader("Manage an Incident")

            selected_case_id = st.selectbox(
                "Select an incident case",
                [case["case_id"] for case in cases],
                format_func=lambda case_id: next(
                    (
                        f"#{case['case_id']} - {case['title']}"
                        for case in cases
                        if case["case_id"] == case_id
                    ),
                    str(case_id)
                )
            )

            selected_case = next(
                case for case in cases
                if case["case_id"] == selected_case_id
            )

            st.write(f"**Title:** {selected_case['title']}")
            st.write(f"**Description:** {selected_case['description']}")
            st.write(f"**Created by:** {selected_case['created_by']}")
            st.write(f"**Current status:** {selected_case['status']}")
            st.write(f"**Owner:** {selected_case['owner']}")
            st.write(
                f"**Next review action:** {selected_case['next_action'] or '-'}"
            )

            # --------------------------------------------------
            # ATTACHED ALERTS
            # --------------------------------------------------

            st.divider()

            st.subheader("🚨 Attached Alerts")

            attached_alert_ids = get_case_alerts(selected_case_id)

            if attached_alert_ids:
                st.write(", ".join(attached_alert_ids))
            else:
                st.info("No alerts attached to this case.")

            # --------------------------------------------------
            # CASE TIMELINE (alerts and notes)
            # --------------------------------------------------

            st.divider()

            st.subheader("🗓️ Chronological Case Timeline")

            case_alert_records = [catalog.record(key) for key in attached_alert_ids]

            case_notes = get_case_notes(selected_case_id)

            case_events, undated_events = build_timeline(
                case_alert_records, case_notes
            )

            if case_events:
                st.dataframe(
                    pd.DataFrame(case_events),
                    width="stretch",
                    hide_index=True
                )
            else:
                st.info("No alerts or notes for this incident yet.")

            if undated_events:
                st.caption("Undated records · Kaggle flows have no individual timestamps.")
                st.dataframe(
                    pd.DataFrame(undated_events),
                    width="stretch",
                    hide_index=True
                )

            # --------------------------------------------------
            # INCIDENT TIMELINE
            # --------------------------------------------------

            st.divider()

            st.subheader("🕒 Incident Activity Timeline")

            timeline = get_case_timeline(selected_case_id)

            if timeline:

                for event in timeline:

                    with st.container(border=True):

                        event_col1, event_col2 = st.columns([1, 4])

                        with event_col1:
                            st.caption(event["event_time"])

                        with event_col2:
                            st.markdown(f"**{event['event_type']}**")
                            st.write(event["description"])
                            st.caption(
                                f"Recorded by: {event['analyst']}"
                            )

            else:
                st.info(
                    "No timeline events recorded for this incident yet."
                )

            # --------------------------------------------------
            # PDF INCIDENT REPORT EXPORT
            # --------------------------------------------------

            st.divider()

            st.subheader("📄 Export Incident Report")

            if st.button(
                "Generate PDF Report",
                key="generate_pdf_report"
            ):

                try:

                    # Convert attached alert IDs into full alert records.
                    report_alerts = case_alert_records

                    report_timeline = get_case_timeline(selected_case_id)

                    report_path = generate_incident_report(
                        case=selected_case,
                        alerts=report_alerts,
                        timeline=report_timeline,
                        notes=case_notes,
                        events=case_events,
                        undated=undated_events
                    )

                    st.success("Incident report generated successfully!")

                    with open(report_path, "rb") as pdf_file:

                        st.download_button(
                            label="⬇️ Download Incident Report",
                            data=pdf_file.read(),
                            file_name=f"incident_report_{selected_case_id}.pdf",
                            mime="application/pdf",
                            key=f"download_report_{selected_case_id}"
                        )

                except Exception as error:
                    st.error(f"Could not generate report: {error}")

            # --------------------------------------------------
            # UPDATE INCIDENT
            # --------------------------------------------------

            st.divider()

            st.subheader("Update Incident")

            unattached_alerts = [
                alert_id
                for alert_id in case_choices
                if alert_id not in attached_alert_ids
            ]

            with st.form("update_incident_form"):

                new_alerts = st.multiselect(
                    "Add additional alerts",
                    unattached_alerts
                )

                new_status = st.selectbox(
                    "Update case status",
                    ["Open", "In Progress", "Closed"],
                    index=[
                        "Open",
                        "In Progress",
                        "Closed"
                    ].index(selected_case["status"])
                )

                update_case = st.form_submit_button(
                    "Update Incident Case"
                )

                if update_case:

                    try:

                        for alert_id in new_alerts:
                            add_alert_to_case(
                                selected_case_id,
                                alert_id
                            )

                        update_case_status(
                            selected_case_id,
                            new_status
                        )

                        st.success("Incident case updated successfully!")
                        st.rerun()

                    except Exception as error:
                        st.error(f"Could not update case: {error}")

            # --------------------------------------------------
            # OWNER, NEXT ACTION AND CASE NOTES
            # --------------------------------------------------

            with st.form(f"case_details_{selected_case_id}"):

                new_owner = st.text_input(
                    "Case owner",
                    value=selected_case["owner"] or "",
                    key=f"owner_{selected_case_id}"
                )

                next_action = st.text_area(
                    "Next review action",
                    value=selected_case["next_action"] or "",
                    key=f"next_{selected_case_id}"
                )
                case_analyst = st.text_input(
                    "Analyst name",
                    value="abdelrahman",
                    key=f"details_analyst_{selected_case_id}"
                )

                if st.form_submit_button("Save Case Details"):
                    try:
                        if not case_analyst.strip():
                            st.error("Analyst name is required.")
                        else:
                            update_case_details(
                                selected_case_id,
                                new_owner,
                                next_action,
                                case_analyst
                            )
                            st.success("Case details updated successfully.")
                            st.rerun()

                    except Exception as error:
                        st.error(f"Could not save case details: {error}")

            with st.form(f"case_note_{selected_case_id}", clear_on_submit=True):

                note_analyst = st.text_input(
                    "Analyst name",
                    value="abdelrahman",
                    key=f"note_analyst_{selected_case_id}"
                )

                case_note = st.text_area(
                    "Case note",
                    key=f"note_text_{selected_case_id}"
                )

                if st.form_submit_button("Add Case Note"):
                    try:
                        add_case_note(selected_case_id, note_analyst, case_note)
                        st.rerun()

                    except Exception as error:
                        st.error(f"Could not add note: {error}")


if __name__ == "__main__":
    main()
