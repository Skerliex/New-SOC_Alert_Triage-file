# SOC Alert Triage and Incident Case Manager

The **All** view starts with all 2,830,743 network flows from the eight CSVs in
[chethuhn's Network Intrusion Dataset on Kaggle](https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset/data).
The download and its local index are bundled. Keep the ZIP inside the data folder intact.
There are 557,646 attack-labeled flows and 2,273,097 benign flows. Analyst reviews start empty.

## Start on Windows

1. In File Explorer, right-click the project ZIP and choose **Extract All**. Open the extracted SOC_Alert_Triage folder. Opening app.py inside the ZIP extracts only that file to a temporary folder. Use Python 3.11 or newer.
2. Double-click **Run_Windows.bat**. The first run creates a local .venv and needs internet access to install the packages. Keep the terminal open while using the app.
3. Open **Alert Review**. Choose **PortScan** under **Label or event type** for the 158,930 scan flows. Choosing the Friday PortScan capture file alone includes all 286,467 rows in that file.
4. Try searching for **FRI-PS-001464**. Open **Show all 79 source fields** to see the original CSV values. Save a review or click **Select for incident case** to collect IDs across pages.
5. In **Incident Cases**, choose IDs from your selection or saved reviews, create a case and generate the PDF. The selection lasts for this session. Saved work persists in database/soc_alerts.db.

## Security overview

The main dashboard uses a Splunk-style interface for local network data. The four cards, capture chart, attack breakdown, port ranking and event samples use the selected capture and local filters. Only the eight bundled files contribute to these panels. Imported alerts and case totals appear separately.

* Try `label=PortScan port=80`, `severity=Critical`, `traffic=attack`, `classification="Needs Review"` or a flow ID. The index=network prompt identifies this local filter syntax.
* Select a port, attack type or capture point to filter. Choose the chart icons to alternate between lines and bars. **Reset** restores all captures.
* Each sample is the first matching record for that label. Click a row to open it in **Alert Review**. **Export CSV** downloads the counts by capture for the selected filters.
* The capture axis follows the source files in order. It does not imply timestamps or a live feed. Fri PS identifies Friday PortScan.

## Evaluation & performance

Open **Evaluation** in the top navigation. The page loads the saved run for the bundled index. **Run on this PC** trains and scores five decision trees locally and can take several minutes. Stay on the page until the progress bar closes. The latest run stays in this Streamlit session. **Download CSV** saves the displayed run, including counts, rates, performance and recall for each attack type.

The offline benchmark uses all eight captures. The detector predicts attack or benign from destination port, duration, and packet and byte totals in both directions. Negative durations become zero for modeling only. Each tree trains on four groups and predicts the fifth. Identical model inputs always share a group. Each flow contributes one prediction. The model never uses filenames, row numbers, severity or analyst decisions. The dataset labels supply training targets and are used to check held-out predictions. Related traffic can occur in different groups. Results describe these captures and do not establish performance on new networks or live Splunk events.

Attack is the positive class. Precision measures how many flagged flows were attacks. Recall measures how many attacks were flagged. F1 is their harmonic mean. False positive and false negative rates measure errors among benign flows and attacks respectively. Accuracy counts all correct decisions. Undefined rates show as N/A. Per-attack recall measures detection of those attacks, regardless of subtype.

Processing time sums prediction batches, including input selection and output storage. Throughput divides tested flows by that time. Response time is the 95th percentile for full 4,096-flow batches. It excludes browser and network delays. Total evaluation time includes feature preparation, training and scoring after library and data loading. CPU usage measures average process CPU time as a percentage of total logical CPU capacity. Memory usage shows peak process RSS sampled every 50 ms. Results vary with hardware and concurrent work.

## Splunk Enterprise

Choose **Splunk Search → Live search** or expand **Splunk Enterprise** on the dashboard. Select an index, optional source type, time range and result limit. Check the connection and use a REST token with search permission to fetch events directly into the app. Select rows to save for triage. The [Splunk guide](docs/splunk.md) covers verified HTTPS on port 8089, Splunk Web reports on port 8000, CSV import and optional forwarding.

## Debug on Windows with VS Code

You can open **app.py** and click **Run Python File** or run `python app.py` in the project folder. Both use the Windows launcher to start Streamlit in the local .venv, even when the selected Python interpreter has no Streamlit package.

Open **SOC Alert Triage.code-workspace** in VS Code. In **Run and Debug**, select **SOC Alert Triage** and press **F5**. Use **Shift+F5** to stop. The configuration runs Streamlit with app.py even when an extension output panel is active.

The setup task uses the project environment in .venv. On a Python 3.14 installation with a missing SystemRandom import in secrets.py, prepare_runtime.py restores that import in a private copy inside .venv/stdlib-fix. The Windows launcher and VS Code use that folder for this project only. The system Python installation stays untouched.

## Manual setup

From the extracted folder, create and activate a virtual environment. On macOS or Linux, use `source .venv/bin/activate` for the activation step.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m streamlit run app.py --server.address=localhost
```

## Data and storage

* The local app displays historical labeled flows. A dataset label is separate from an analyst's assessment. Severity hints are editable defaults. See [the data dictionary](docs/data_dictionary.md).
* **Import Alerts** accepts additional SOC-format CSV or JSON files. Required columns are `alert_id`, `timestamp`, `source`, `event_type`, `description` and `severity_hint`. Blank timestamps are allowed. Optional columns are `host`, `username` and `source_ip`. Duplicate IDs are skipped when already stored. The bundled raw CSVs are loaded through the index, so uploading them here is unnecessary.
* The 24 synthetic examples are in tests/fixtures for regression tests only. The original project ZIP retains the old database, backups and reports. This copy creates a clean database on first use. Keep it separate from the old database.
* The source is data/network-intrusion-dataset.zip. To regenerate data/flows.npz from the same archive, stop the app and run `python -m src.network_data`. Row order determines IDs. Replacing or reordering the source can invalidate existing review links.
* Run `python -m pytest -q` to test the project. See [verification notes](docs/test_results.md).
