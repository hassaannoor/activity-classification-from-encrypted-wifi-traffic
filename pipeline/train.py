"""Train a Random Forest VPN/Non-VPN classifier and persist artifacts.

Drop-in for the user's notebook cells 5+6: same drops, same model,
same CV. Difference: persists model, label encoder, AND the exact
column order of the trained feature matrix to artifacts/. The live
classifier reads feature_names back so column order can never drift.

Usage:
    python -m pipeline.train --csv path/to/TimeBasedFeatures-Dataset-15s-VPN.arff.csv \\
                             --label-col 'class1'

If the file is .arff, convert it first or drop in a CSV equivalent.
"""

from __future__ import annotations
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold, cross_val_score
from sklearn.preprocessing import LabelEncoder

DROP_COLS = [
    "Flow ID", "Source IP", "Destination IP", "Timestamp",
    "Source Port", "Destination Port",
]

ARTIFACTS_DIR = Path(__file__).resolve().parent.parent / "artifacts"


def _read_arff(path: Path) -> pd.DataFrame:
    """Minimal ARFF reader for the ISCXVPN2016 files. Trailing commas
    on header lines (an artifact of the published files) are ignored."""
    columns: list[str] = []
    data_idx: int | None = None
    with path.open("r") as f:
        lines = f.readlines()
    for i, line in enumerate(lines):
        s = line.strip().rstrip(",").strip()
        if not s or s.startswith("%"):
            continue
        head = s.split()[0].upper() if s else ""
        if head == "@ATTRIBUTE":
            # @ATTRIBUTE name TYPE  → take token #2
            parts = s.split(None, 2)
            if len(parts) >= 2:
                columns.append(parts[1].strip("'\""))
        elif head == "@DATA":
            data_idx = i + 1
            break
    if data_idx is None:
        raise SystemExit(f"No @DATA section in {path}")
    if not columns:
        raise SystemExit(f"No @ATTRIBUTE lines parsed from {path}")
    from io import StringIO
    body = "".join(lines[data_idx:])
    df = pd.read_csv(StringIO(body), header=None, names=columns)
    return df


def _read_any(path: Path) -> pd.DataFrame:
    if path.suffix.lower() == ".arff":
        return _read_arff(path)
    return pd.read_csv(path)


def load_xy(csv_path: Path, label_col: str) -> tuple[pd.DataFrame, pd.Series]:
    df = _read_any(csv_path)
    if label_col not in df.columns:
        raise SystemExit(f"label column '{label_col}' not in dataset. "
                         f"Available columns: {list(df.columns)}")

    drop_present = [c for c in DROP_COLS if c in df.columns]
    X_df = df.drop(columns=drop_present + [label_col])
    y_raw = df[label_col]

    X_df = X_df.apply(pd.to_numeric, errors="coerce")
    X_df.replace([np.inf, -np.inf], np.nan, inplace=True)
    mask = X_df.notna().all(axis=1)
    return X_df[mask], y_raw[mask]


def save_artifacts(clf, label_encoder, feature_names: list[str],
                   outdir: Path = ARTIFACTS_DIR) -> None:
    """Reusable from a notebook: pass in your trained clf + le + columns
    and it persists the same files train.py does.

    Example (paste at the end of your notebook):
        from pipeline.train import save_artifacts
        save_artifacts(clf, le, list(X_df.columns))
    """
    outdir.mkdir(parents=True, exist_ok=True)
    joblib.dump(clf, outdir / "model.joblib")
    joblib.dump(label_encoder, outdir / "label_encoder.joblib")
    (outdir / "feature_names.json").write_text(json.dumps(feature_names, indent=2))
    print(f"Saved → {outdir}/model.joblib, label_encoder.joblib, feature_names.json")


def train(csv_path: Path, label_col: str, outdir: Path = ARTIFACTS_DIR) -> None:
    X_df, y_raw = load_xy(csv_path, label_col)
    feature_names = list(X_df.columns)

    le = LabelEncoder()
    y = le.fit_transform(y_raw)

    print(f"Classes:        {list(le.classes_)}")
    print(f"Feature matrix: {X_df.shape}")
    print(f"Feature names:  {feature_names}")

    clf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    scores = cross_val_score(clf, X_df.values, y, cv=cv, scoring="f1_macro")
    print(f"5-fold CV F1 (macro): {scores.mean():.3f} ± {scores.std():.3f}")

    clf.fit(X_df.values, y)
    save_artifacts(clf, le, feature_names, outdir)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--csv", required=True, type=Path,
                   help="Training CSV (ISCXVPN2016 TimeBasedFeatures format)")
    p.add_argument("--label-col", default="class1",
                   help="Name of the label column (default: class1)")
    p.add_argument("--outdir", default=ARTIFACTS_DIR, type=Path)
    return p.parse_args()


if __name__ == "__main__":
    args = parse_args()
    train(args.csv, args.label_col, args.outdir)
