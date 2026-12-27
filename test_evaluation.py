"""Regression checks for independent prediction, scores, reporting and navigation."""
import csv
import gc
from hashlib import sha256
from io import StringIO
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest
from streamlit.testing.v1 import AppTest

from src import database
from src.evaluation import FEATURES, FOLDS, csv_report, detection, evaluate, features, fold_ids
from src.evaluation_ui import saved_run
from src.network_data import INDEX


def test_detection_denominators():
    matrix, rates, detail = detection(np.array([0,0,0,0,1,1,2]),
                                      np.array([1,0,0,0,1,0,0], dtype=bool))
    assert matrix == dict(TP=1, FN=2, TN=3, FP=1)
    assert rates == pytest.approx({"Precision": 50, "Recall / Detection Rate": 100/3,
                                   "F1-score": 40, "Accuracy": 400/7,
                                   "False Positive Rate": 25, "False Negative Rate": 200/3})
    assert detail[0] == dict(Attack="PortScan", Flows=2, Detected=1, Missed=1, Recall=50)
    assert detail[1]["Recall"] == 0


def test_undefined_rates():
    _, rates, _ = detection(np.array([0]), np.array([False]))
    assert rates["Precision"] is rates["Recall / Detection Rate"] is rates["F1-score"] is None
    assert rates["False Positive Rate"] == 0
    assert rates["Accuracy"] == 100


def test_split_is_independent_of_label_capture_and_position():
    arrays = {key: np.arange(300) for key in FEATURES}
    arrays["duration"][0] = -1
    x = features(arrays)
    assert x[0,1] == 0 and arrays["duration"][0] == -1
    arrays.update(label=np.ones(300), capture=np.arange(300), severity=np.ones(300))
    np.testing.assert_array_equal(x, features(arrays))
    groups = fold_ids(np.vstack([x, x[::-1]]))
    np.testing.assert_array_equal(groups[:300], groups[300:][::-1])
    assert len(set(groups)) == FOLDS


def test_live_run_and_csv():
    rows = np.arange(30000)
    dataset = SimpleNamespace(arrays={key: rows for key in FEATURES},
                              label=(rows > 15000).astype("u1"))
    completed = []
    result = evaluate(dataset, lambda done, total: completed.append(done))
    assert completed == list(range(1, FOLDS + 1))
    assert sum(result["matrix"].values()) == len(rows)
    assert result["rates"]["Accuracy"] > 99
    perf = result["performance"]
    assert perf["Throughput"][0] * perf["Processing Time"][0] == pytest.approx(len(rows))
    assert perf["Total evaluation time"][0] >= perf["Processing Time"][0]
    assert perf["Response Time"][0] > 0 and perf["Memory Usage"][0] > 0
    assert perf["CPU Usage"][0] >= 0
    csv_rows = list(csv.DictReader(StringIO(csv_report(result))))
    assert len([r for r in csv_rows if r["Section"] == "Detection"]) == 6
    assert csv_rows[-1]["Measure"] == "PortScan"
    assert int(csv_rows[-1]["Flows"]) == 14999


def test_saved_benchmark_matches_archive():
    assert saved_run("different index") is None
    result = saved_run(sha256(INDEX.read_bytes()).hexdigest())
    matrix = result["matrix"]
    assert matrix["TP"] + matrix["FN"] == 557646
    assert matrix["TN"] + matrix["FP"] == 2273097
    assert len(result["attacks"]) == 14
    assert sum(r["Missed"] for r in result["attacks"]) == matrix["FN"]
    assert sum(r["Detected"] for r in result["attacks"]) == matrix["TP"]


def test_evaluation_page(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "eval.db")
    app = AppTest.from_file(str(Path(__file__).parents[1] / "app.py"), default_timeout=90)
    app.query_params["page"] = "evaluation"
    app.run()
    assert not app.exception and not app.error
    assert app.header[0].value == "Evaluation & performance"
    assert app.caption[0].value.startswith("Saved benchmark")
    assert len(app.dataframe[0].value) == 14
    assert len(app.get("download_button")) == 1
    calls = []
    def rerun(flows, progress):
        calls.append(flows.size)
        progress(5, 5)
        return saved_run(sha256(INDEX.read_bytes()).hexdigest())
    monkeypatch.setattr("src.evaluation_ui.evaluate", rerun)
    app.button[0].click().run()
    app.run()
    assert not app.exception and calls == [2830743]
    assert app.caption[0].value.startswith("This session")
    gc.collect()
