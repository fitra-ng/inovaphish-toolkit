"""Binary classification metrics for phishing-detector evaluation."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Metrics:
    true_positive: int
    false_positive: int
    true_negative: int
    false_negative: int
    accuracy: float
    precision: float
    recall: float
    f1: float
    false_positive_rate: float

    def to_dict(self) -> dict:
        return asdict(self)


def binary_metrics(y_true: list[int], y_pred: list[int]) -> Metrics:
    """Compute metrics where 1 = phishing and 0 = legitimate."""
    if len(y_true) != len(y_pred):
        raise ValueError("y_true and y_pred must have the same length")
    if not y_true:
        raise ValueError("cannot evaluate an empty dataset")
    if any(v not in (0, 1) for v in y_true + y_pred):
        raise ValueError("labels must be 0 or 1")

    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)

    accuracy = (tp + tn) / len(y_true)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return Metrics(tp, fp, tn, fn, accuracy, precision, recall, f1, fpr)


def threshold_sweep(
    y_true: list[int], scores: list[float], thresholds: list[float] | None = None
) -> list[dict]:
    """Evaluate metrics at several score thresholds (score >= threshold)."""
    if len(y_true) != len(scores):
        raise ValueError("y_true and scores must have the same length")
    thresholds = thresholds if thresholds is not None else [float(t) for t in range(0, 101, 10)]
    rows = []
    for threshold in thresholds:
        y_pred = [1 if score >= threshold else 0 for score in scores]
        row = binary_metrics(y_true, y_pred).to_dict()
        row["threshold"] = threshold
        rows.append(row)
    return rows
