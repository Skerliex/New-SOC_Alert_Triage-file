"""Offline binary detection benchmark over the bundled, labeled network flows."""
import csv
from datetime import datetime, timezone
from io import StringIO
import os
from threading import Event, Thread
from time import perf_counter, process_time

import numpy as np
import pandas as pd
import psutil

from .network_data import LABELS

FEATURES = ("port", "duration", "fwd", "bwd", "fbytes", "bbytes")
FOLDS = 5
BATCH = 4096
MODEL = dict(max_depth=14, min_samples_leaf=5, random_state=42)


def features(arrays):
    """Only measurements available at the end of a flow may enter the model."""
    x = np.empty((len(arrays["port"]), len(FEATURES)), dtype=np.float32)
    for j, field in enumerate(FEATURES):
        x[:, j] = arrays[field]
    np.maximum(x[:, 1], 0, out=x[:, 1])
    return x


def fold_ids(x):
    # Group on the exact representation seen by the tree, independent of row order.
    hashes = pd.util.hash_pandas_object(pd.DataFrame(x), index=False).to_numpy()
    return (hashes % FOLDS).astype(np.uint8)


def percent(n, d):
    return 100 * n / d if d else None


def detection(labels, predicted):
    if labels.shape != predicted.shape or labels.ndim != 1 or predicted.dtype != bool:
        raise ValueError("Expected one binary prediction per flow.")
    counts = np.bincount(labels, minlength=len(LABELS))
    flagged = np.bincount(labels[predicted], minlength=len(LABELS))
    fp, tp = int(flagged[0]), int(flagged[1:].sum())
    tn, fn = int(counts[0]) - fp, int(counts[1:].sum()) - tp
    matrix = dict(TP=tp, FN=fn, FP=fp, TN=tn)
    rates = {
        "Precision": percent(tp, tp + fp),
        "Recall / Detection Rate": percent(tp, tp + fn),
        "F1-score": percent(2 * tp, 2 * tp + fp + fn),
        "Accuracy": percent(tp + tn, len(labels)),
        "False Positive Rate": percent(fp, fp + tn),
        "False Negative Rate": percent(fn, fn + tp),
    }
    attacks = []
    for i, name in enumerate(LABELS):
        if i and counts[i]:
            total, hits = int(counts[i]), int(flagged[i])
            attacks.append(dict(Attack=name, Flows=total, Detected=hits, Missed=total-hits,
                                Recall=percent(hits, total)))
    return matrix, rates, sorted(attacks, key=lambda r: -r["Flows"])


def _predict(x, labels, progress):
    from sklearn.tree import DecisionTreeClassifier

    groups = fold_ids(x)
    target = labels != 0
    predicted = np.empty(len(x), dtype=bool)
    batches = []
    for i in range(FOLDS):
        train = groups != i
        test = np.flatnonzero(~train)
        if not len(test) or not train.any():
            raise ValueError("Insufficient distinct inputs for grouped cross-validation.")
        model = DecisionTreeClassifier(**MODEL)
        model.fit(x[train], target[train])
        for start in range(0, len(test), BATCH):
            rows = test[start:start+BATCH]
            begin = perf_counter()
            predicted[rows] = model.predict(x[rows])
            batches.append((len(rows), perf_counter() - begin))
        if progress:
            progress(i + 1, FOLDS)
    return predicted, batches


def evaluate(flows, progress=None):
    """Re-train all folds for each run. CPU and memory cover the entire process."""
    import sklearn
    import sklearn.tree

    process = psutil.Process()
    cores = os.cpu_count() or 1
    stop = Event()
    peak = process.memory_info().rss

    def sample():
        nonlocal peak
        while not stop.wait(0.05):
            peak = max(peak, process.memory_info().rss)

    monitor = Thread(target=sample, daemon=True)
    monitor.start()
    try:
        start, cpu = perf_counter(), process_time()
        predicted, batches = _predict(features(flows.arrays), flows.label, progress)
        matrix, rates, attacks = detection(flows.label, predicted)
        elapsed, used = perf_counter() - start, process_time() - cpu
    finally:
        stop.set()
        monitor.join()
    processing = sum(seconds for _, seconds in batches)
    full = [seconds for size, seconds in batches if size == BATCH]
    performance = {
        "Processing Time": (processing, "s"),
        "Response Time": (float(np.percentile(full, 95)) * 1000 if full else None, "ms"),
        "Throughput": (len(predicted) / processing, "flows/s"),
        "CPU Usage": (100 * used / (elapsed * cores), "%"),
        "Memory Usage": (max(peak, process.memory_info().rss) / 2**20, "MiB"),
        "Total evaluation time": (elapsed, "s"),
    }
    details = {
        "Completed UTC": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "Dataset": "CIC-IDS2017 (all eight local captures)",
        "Evaluated flows": len(predicted),
        "Estimator": f"scikit-learn {sklearn.__version__} DecisionTreeClassifier {MODEL}",
        "Features": ", ".join(FEATURES),
        "Validation": f"{FOLDS} folds grouped by model inputs, attack vs benign",
        "Processing and throughput": "Prediction batches only, including input selection and output storage",
        "Response time definition": f"95th percentile of {len(full)} full {BATCH}-flow prediction batches",
        "CPU and memory": f"Average process CPU over {cores} logical CPUs and sampled peak process RSS (50 ms) during evaluation",
    }
    return dict(matrix=matrix, rates=rates, attacks=attacks, performance=performance, details=details)


def csv_report(result):
    stream = StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(["Section", "Measure", "Value", "Unit", "Flows", "Detected", "Missed"])
    def row(section, key, value, unit="", *extra):
        writer.writerow([section, key, value if value is not None else "N/A", unit,
                         *extra, *([""] * (3 - len(extra)))])
    for key, value in result["details"].items():
        row("Run", key, value)
    for key, value in result["matrix"].items():
        row("Confusion matrix", key, value, "flows")
    for key, value in result["rates"].items():
        row("Detection", key, value, "%")
    for key, (value, unit) in result["performance"].items():
        row("Performance", key, value, unit)
    for attack in result["attacks"]:
        row("Attack recall", attack["Attack"], attack["Recall"], "%",
            attack["Flows"], attack["Detected"], attack["Missed"])
    return stream.getvalue()
