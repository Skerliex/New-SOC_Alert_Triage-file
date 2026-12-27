"""Build and read a small column index over the original Kaggle archive."""
import csv

from itertools import islice
from pathlib import Path
from zipfile import ZipFile

import numpy as np
import pandas as pd

DATA = Path(__file__).resolve().parents[1] / "data"
ARCHIVE = DATA / "network-intrusion-dataset.zip"
INDEX = DATA / "flows.npz"
# Fixed prefixes and one-based data row numbers make IDs independent of sorting.
FILES = {
    "MON": "Monday-WorkingHours",
    "TUE": "Tuesday-WorkingHours",
    "WED": "Wednesday-workingHours",
    "THU-WEB": "Thursday-WorkingHours-Morning-WebAttacks",
    "THU-PM": "Thursday-WorkingHours-Afternoon-Infilteration",
    "FRI-AM": "Friday-WorkingHours-Morning",
    "FRI-PS": "Friday-WorkingHours-Afternoon-PortScan",
    "FRI-DD": "Friday-WorkingHours-Afternoon-DDos",
}
NAMES = [f"{name}.pcap_ISCX.csv" for name in FILES.values()]
LABELS = {
    "BENIGN": "Low",
    "PortScan": "Medium",
    "FTP-Patator": "Medium",
    "SSH-Patator": "Medium",
    "Web Attack - Brute Force": "Medium",
    "Bot": "High",
    "DDoS": "High",
    "DoS Hulk": "High",
    "DoS GoldenEye": "High",
    "DoS slowloris": "High",
    "DoS Slowhttptest": "High",
    "Web Attack - XSS": "High",
    "Web Attack - Sql Injection": "Critical",
    "Heartbleed": "Critical",
    "Infiltration": "Critical",
}
LEVELS = ["Low", "Medium", "High", "Critical"]
HINTS = np.array([LEVELS.index(v) for v in LABELS.values()], dtype=np.uint8)


def signature(z):
    return np.array([(z.getinfo(n).CRC, z.getinfo(n).file_size) for n in NAMES])


def build_index(archive=ARCHIVE, index=INDEX):
    parts = []
    with ZipFile(archive) as z:
        if sorted(n for n in z.namelist() if n.endswith(".csv")) != sorted(NAMES):
            raise ValueError("Expected the eight network-intrusion-dataset CSV files.")
        for i, name in enumerate(NAMES):
            with z.open(name) as f:
                df = pd.read_csv(f, usecols=[0, 1, 2, 3, 4, 5, 78], skip_blank_lines=False)
            df.columns = df.columns.str.strip()
            if list(df.columns) != [
                "Destination Port", "Flow Duration", "Total Fwd Packets",
                "Total Backward Packets", "Total Length of Fwd Packets",
                "Total Length of Bwd Packets", "Label",
            ] or df.isna().any().any():
                raise ValueError(f"Unexpected schema or missing indexed value in {name}")
            labels = df["Label"].str.strip().str.replace("\ufffd", "-", regex=False)
            codes = pd.Categorical(labels, categories=list(LABELS)).codes
            if (codes < 0).any():
                raise ValueError(f"Unmapped label in {name}")
            if not df["Destination Port"].between(0, 65535).all():
                raise ValueError(f"Invalid destination port in {name}")
            part = dict(capture=np.full(len(df), i, dtype="u1"), label=codes.astype("u1"))
            for key, col in zip(("port", "duration", "fwd", "bwd", "fbytes", "bbytes"), df):
                values = df[col].to_numpy()
                small = values.astype("u2" if key == "port" else "i4")
                part[key] = small if np.array_equal(small, values) else values
            parts.append(part)
            print(f"{name}: {len(df):,}", flush=True)
        arrays = {key: np.concatenate([p[key] for p in parts]) for key in parts[0]}
        np.savez_compressed(index, archive_info=signature(z), **arrays)
        print(f"Indexed {len(arrays['capture']):,} flows")


def original_row(file_id, row_num, archive=ARCHIVE):
    """Return ordered pairs so both occurrences of Fwd Header Length survive."""
    with ZipFile(archive) as z, z.open(NAMES[file_id]) as f:
        header = next(csv.reader([f.readline().decode("utf-8-sig")]))
        # This export has exactly one CSV record per physical line.
        values = next(csv.reader([next(islice(f, row_num - 1, None)).decode("utf-8")]))
        return list(zip((s.strip() for s in header), values, strict=True))


if __name__ == "__main__":
    build_index()


