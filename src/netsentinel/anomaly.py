"""Machine learning-based network anomaly detection."""
from dataclasses import dataclass
from math import isfinite
from sklearn.ensemble import IsolationForest
from netsentinel.features import (
    FEATURE_COLUMNS,
    extract_window_features,
)

MIN_BASELINE_WINDOWS = 30
MAX_BASELINE_WINDOWS = 1000
RANDOM_STATE = 42

@dataclass
class AnomalyModel:
    estimator: IsolationForest
    window_seconds: int
    baseline_windows: int

def prepare_feature_matrix(
    records: list[dict],
    window_seconds: int = 10,
) -> list[list[float]]:
    """Convert feature records into an ordered numeric matrix."""
    if type(window_seconds) is not int or window_seconds <= 0:
        raise ValueError("Window size must be a positive integer.")

    matrix = []

    for record in records:
        if record.get("window_seconds") != window_seconds:
            raise ValueError("Inconsistent feature window size.")

        row = []

        for column in FEATURE_COLUMNS:
            value = record.get(column)
            if (
                type(value) not in (int, float)
                or not isfinite(value)
                or value < 0
            ):
                raise ValueError(f"Invalid feature: {column}.")

            if column == "syn_ratio" and value > 1:
                raise ValueError("SYN ratio must be between 0 and 1.")

            row.append(float(value))

        matrix.append(row)

    return matrix

def train_anomaly_model(
    baseline_records: list[dict],
    window_seconds: int = 10,
) -> AnomalyModel:
    """Train an Isolation Forest using reference traffic features."""
    baseline_count = len(baseline_records)

    if not MIN_BASELINE_WINDOWS <= baseline_count <= MAX_BASELINE_WINDOWS:
        raise ValueError(
            f"Baseline must contain between "
            f"{MIN_BASELINE_WINDOWS} and "
            f"{MAX_BASELINE_WINDOWS} windows."
        )

    matrix = prepare_feature_matrix(
        baseline_records,
        window_seconds
    )

    if len({tuple(row) for row in matrix}) < 2:
        raise ValueError(
            "Baseline must contain varied behavioral observations."
        )

    estimator = IsolationForest(
        n_estimators=100,
        contamination="auto",
        random_state=RANDOM_STATE,
        n_jobs=1,
    )

    estimator.fit(matrix)

    return AnomalyModel(
        estimator=estimator,
        window_seconds=window_seconds,
        baseline_windows=baseline_count,
    )

def score_anomalies(
    model: AnomalyModel,
    records: list[dict],
) -> list[dict]:
    """Score behavioral windows using a trained anomaly model."""

    if not records:
        return []

    matrix = prepare_feature_matrix(
        records,
        model.window_seconds,
    )

    scores = model.estimator.decision_function(matrix)

    results = []

    for record, score in zip(records, scores, strict=True):
        decision_score = float(score)

        results.append({
            "src_ip": record["src_ip"],
            "window_start": record["window_start"],
            "window_seconds": record["window_seconds"],
            "decision_score": decision_score,
            "is_anomaly": decision_score < 0,
            "features": {
                column: record[column]
                for column in FEATURE_COLUMNS
            },
        })

    return results

def analyze_behavior(
    baseline_packets: list[dict],
    target_packets: list[dict],
    window_seconds: int = 10,
) -> dict:
    """Train and apply an anomaly detection model."""
    baseline_features = extract_window_features(
        baseline_packets,
        window_seconds,
    )

    target_features = extract_window_features(
        target_packets,
        window_seconds,
    )

    model = train_anomaly_model(
        baseline_features,
        window_seconds,
    )

    results = score_anomalies(
        model,
        target_features,
    )

    return {
        "model": "IsolationForest",
        "baseline_windows": model.baseline_windows,
        "window_seconds": model.window_seconds,
        "scored_windows": len(results),
        "anomaly_count": sum(
            result["is_anomaly"] for result in results
        ),
        "results": results,
    }