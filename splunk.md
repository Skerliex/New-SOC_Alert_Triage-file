# Splunk Enterprise in SOC Alert Triage

Open **Splunk** in the sidebar. The app checks [Splunk Web](http://localhost:8000/en-US/app/search/search) on port 8000. Its sign-in page can be reachable while REST access on port 8089 is unavailable.

## Direct API search

1. Open **Live search** or expand **Splunk Enterprise** on the main dashboard. Choose **Check API connection**. This checks the local HTTPS endpoint without any credentials. A successful connection still requires authorization to search.
2. The endpoint must present a valid certificate for localhost from a trusted issuer. If an administrator supplies a private CA bundle, set SOC_SPLUNK_CA to its PEM file path before starting the app. This setting also applies to HEC. If verification fails, use **Run this search in Splunk Web** while the certificate is being resolved.
3. Choose one index, an optional source type, a time range and up to 500 results. Enter a Splunk REST bearer token with search access to that index in the masked field or use the SOC_SPLUNK_REST_TOKEN environment variable. Use a dedicated search token. Keep it out of project files, chat, screenshots and URLs.
4. **Fetch events from Splunk** requests JSON from the [Splunk REST search export endpoint](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/10.2/search-endpoints/search-endpoint-descriptions). No CSV or HEC is needed. The app uses a bounded event search with no arbitrary SPL commands. Reduce the event limit if a response exceeds 8 MB.
5. Review the preview and save selected rows or all new alerts. The app stores the mapped fields, which may include sensitive log messages, in the local SQLite database. IDs already present are skipped. Open **Alert Review → Imported alerts** to classify the saved events or attach them to a case. Clearing the preview leaves saved records in the database.

The Python entry point is render_live_splunk in app.py. The client and field mapping are in src/splunk.py. The [authentication guide](https://help.splunk.com/en/splunk-enterprise/leverage-rest-apis/rest-api-user-manual/10.0/rest-api-user-manual/basic-concepts-about-the-splunk-platform-rest-api) describes token authentication.

## Open a report

Choose **Search and dashboards**, pick a report, then click **Open report in Splunk**. The search contains the visible counts for the eight bundled network captures. For one record, open **Alert Review**, search for FRI-PS-001464 and click **Open flow in Splunk**. This passes only the displayed network measurements, source reference and review state, excluding analyst names and notes. These search URLs can remain in browser history.

If a sign-in screen interrupts the search, sign in to Splunk and reopen the link. The report expander also contains the SPL query for manual use. The searches use [makeresults](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.2/search-commands/makeresults) with inline CSV, so a live event collector is optional.

## Save a dashboard in Splunk

1. Download the XML from **Splunk → Search and dashboards**. A baseline snapshot is also provided in **docs/soc_triage.xml**.
2. In Splunk Search & Reporting, create a new **Classic** dashboard. Open the Source editor and replace the blank dashboard XML with the downloaded contents.
3. Save the dashboard. The five panels cover attack labels, capture files, the ten most frequent attack destination ports, severity and analyst classifications. The XML contains a snapshot of the counts. Export a new snapshot after reviews change.

See the [Splunk Simple XML reference](https://help.splunk.com/en/splunk-enterprise/create-dashboards-and-reports/simple-xml-dashboards/9.1/simple-xml-reference/simple-xml-reference).

## Bring Splunk results into the SOC project

Export a search as a UTF-8 CSV. Choose **Splunk → Import results**, preview the mapped fields and select **Save to Alert Review**. In **Alert Review**, select **Imported alerts**. The file limit is 10 MB and 10,000 rows. Only mapped fields are saved. Messages and raw log text may contain private data.

| SOC field | Splunk columns in order of preference |
| --- | --- |
| Identifier | alert_id, otherwise a stable ID derived from the CSV row |
| Timestamp | _time, timestamp. Use ISO 8601 with timezone or Unix seconds. Blank is allowed. |
| Description | description, message, _raw, signature, rule_name, event_type |
| Event type | event_type, rule_name, signature, action, sourcetype |
| Severity | severity_hint, severity, urgency. Unrecognized values default to Medium. |
| Host | host, dest_host, dest |
| User | user, username, src_user |
| Source IP | src_ip, source_ip, src |

Repeated rows and existing IDs are skipped. Resolve conflicting rows with the same ID before importing.

## Send a selected batch

From **Alert Review**, filter to the intended records and choose **Select page for Splunk**. In **Splunk → Export flows**, inspect the fields. Download a CSV or send up to 100 bundled flows with an explicit button click. Case selections and reviewed flows are also available. The export contains no analyst notes, identities or imported alerts.

Live delivery requires a separately configured HTTPS HTTP Event Collector on localhost port 8088. Use a token for an allowed default index with indexer acknowledgment disabled. Supply it in the password field or through SOC_SPLUNK_HEC_TOKEN before starting the app. Keep credentials out of source files. The certificate must be valid for localhost. If the local CA is private, SOC_SPLUNK_CA can point to its trusted PEM bundle. Restart the app after changing environment variables.

The receiver gets JSON events with source soc_triage and sourcetype _json. Source timestamps are unavailable. Splunk assigns ingestion time. Acceptance is not a guarantee of indexing. Check **Find forwarded events in Splunk** before resending a failed or interrupted batch, because repeated sends can duplicate events. See [Splunk HEC event format](https://help.splunk.com/en/data-management/collect-http-event-data/use-hec-in-splunk-enterprise/format-events-for-http-event-collector).

