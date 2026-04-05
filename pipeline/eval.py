"""Detailed classifier evaluation on the training dataset.

Reports:
  - Held-out test split: accuracy + per-class precision/recall/F1
  - Confusion matrix
  - 5-fold cross-validated accuracy & F1 (mean ± std)
  - Top-15 feature importances
  - ROC-AUC (binary)
"""

from __future__ import annotations
import argparse
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (classification_report, confusion_matrix,
                              roc_auc_score)
from sklearn.model_selection import (StratifiedKFold, cross_val_score,
                                      train_test_split)
from sklearn.preprocessing import LabelEncoder

from .train import load_xy, ARTIFACTS_DIR


def evaluate(csv_path: Path, label_col: str, test_size: float = 0.2,
             seed: int = 42) -> None:
    X_df, y_raw = load_xy(csv_path, label_col)
    feature_names = list(X_df.columns)
    X = X_df.values
    le = LabelEncoder()
    y = le.fit_transform(y_raw)
    classes = list(le.classes_)

    print(f"Dataset:  {csv_path}")
    print(f"Shape:    X={X.shape}  classes={classes}  "
          f"counts={dict(zip(*np.unique(y_raw, return_counts=True)))}")
    print()

    # Held-out split
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=test_size, random_state=seed, stratify=y)
    clf = RandomForestClassifier(n_estimators=100, random_state=seed, n_jobs=-1)
    clf.fit(X_tr, y_tr)
    y_pred = clf.predict(X_te)

    print(f"== Held-out split ({int((1-test_size)*100)}/{int(test_size*100)}) ==")
    print(classification_report(y_te, y_pred, target_names=classes, digits=3))

    cm = confusion_matrix(y_te, y_pred)
    print("Confusion matrix (rows = true, cols = pred):")
    header = "        " + "  ".join(f"{c:>9}" for c in classes)
    print(header)
    for i, c in enumerate(classes):
        row = "  ".join(f"{v:>9d}" for v in cm[i])
        print(f"  {c:>5}  {row}")
    print()

    if len(classes) == 2:
        proba = clf.predict_proba(X_te)[:, 1]
        auc = roc_auc_score(y_te, proba)
        print(f"ROC-AUC: {auc:.4f}")
        print()

    # Cross-validation
    print("== 5-fold CV on full dataset ==")
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    full_clf = RandomForestClassifier(n_estimators=100, random_state=seed, n_jobs=-1)
    for scoring in ("accuracy", "f1_macro", "roc_auc"):
        try:
            s = cross_val_score(full_clf, X, y, cv=cv, scoring=scoring, n_jobs=-1)
            print(f"  {scoring:10s}: {s.mean():.4f} ± {s.std():.4f}")
        except ValueError as e:
            print(f"  {scoring:10s}: skipped ({e})")
    print()

    # Feature importances (from held-out-fit model)
    print("== Top 15 feature importances ==")
    order = np.argsort(clf.feature_importances_)[::-1][:15]
    for i in order:
        print(f"  {feature_names[i]:>22s}  {clf.feature_importances_[i]:.4f}")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--csv", required=True, type=Path)
    p.add_argument("--label-col", default="class1")
    p.add_argument("--test-size", type=float, default=0.2)
    p.add_argument("--seed", type=int, default=42)
    return p.parse_args()


if __name__ == "__main__":
    args = parse_args()
    evaluate(args.csv, args.label_col, args.test_size, args.seed)
