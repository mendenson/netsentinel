"""Tests for anomaly model training."""
import pytest
import json
from netsentinel.anomaly import score_anomalies
from netsentinel.anomaly import (
    prepare_feature_matrix,
    train_anomaly_model,
)

def make_feature(**overrides):
    record = {
        "src_ip": "192.0.2.10",
        "window_start": "2026-12-21T18:00:00+00:00",
        "window_seconds": 10,
        "packet_count": 10,
        "unique_destination_ips": 2,
        "unique_destination_ports": 3,
        "syn_ratio": 0.2,
        "average_packet_size": 150.0,
    }

    record.update(overrides)

    return record

def make_baseline(count=40):
    return [
        make_feature(
            packet_count=5 + index % 8,
            average_packet_size=100.0 + index * 2,
        )
        for index in range(count)
    ]

def test_prepare_feature_matrix():
    matrix = prepare_feature_matrix([make_feature()])

    assert matrix == [
        [10.0, 2.0, 3.0, 0.2, 150.0]
    ]

def test_train_anomaly_model():
    model = train_anomaly_model(make_baseline())

    assert model.baseline_windows == 40
    assert model.window_seconds == 10
    assert model.estimator.n_features_in_ == 5
    assert len(model.estimator.estimators_) == 100

@pytest.mark.parametrize("count", [0, 29, 1001])
def test_invalid_baseline_size(count):
    with pytest.raises(ValueError, match="Baseline must contain"):
        train_anomaly_model(make_baseline(count))

def test_identical_baseline():
    baseline = [make_feature() for _ in range(40)]

    with pytest.raises(ValueError, match="varied"):
        train_anomaly_model(baseline)

def test_inconsistent_window_size():
    records = [make_feature(window_seconds=5)]

    with pytest.raises(ValueError, match="Inconsistent"):
        prepare_feature_matrix(records)

@pytest.mark.parametrize("window_seconds", [0, True])
def test_invalid_window_size(window_seconds):
    with pytest.raises(ValueError, match="Window size"):
        prepare_feature_matrix([], window_seconds)

@pytest.mark.parametrize(
    "overrides",
    [
        {"packet_count": True},
        {"packet_count": -1},
        {"packet_count": float("nan")},
        {"syn_ratio": 1.5},
        {"average_packet_size": None},
    ]
)

def test_invalid_feature_values(overrides):
    records = [make_feature(**overrides)]

    with pytest.raises(ValueError):
        prepare_feature_matrix(records)

def test_score_anomalies(monkeypatch):
    model = train_anomaly_model(make_baseline())

    records = [
        make_feature(),
        make_feature(),
        make_feature(),
    ]

    monkeypatch.setattr(
        model.estimator,
        "decision_function",
        lambda matrix: [-0.2, 0.0, 0.15],
    )

    results = score_anomalies(model, records)

    assert len(results) == 3

    assert results[0]["decision_score"] == -0.2
    assert results[0]["is_anomaly"] is True

    assert results[1]["is_anomaly"] is False
    assert results[2]["is_anomaly"] is False

    assert results[0]["src_ip"] == records[0]["src_ip"]
    assert results[0]["features"]["packet_count"] == 10

def test_score_empty_records():
    model = train_anomaly_model(make_baseline())

    assert score_anomalies(model, []) == []

def test_score_inconsistent_window_size():
    model = train_anomaly_model(make_baseline())

    with pytest.raises(ValueError, match="Inconsistent"):
        score_anomalies(
            model,
            [make_feature(window_seconds=5)],
        )

def test_score_with_trained_estimator():
    model = train_anomaly_model(make_baseline())

    records = [
        make_feature(),
        make_feature(
            packet_count=100,
            syn_ratio=1.0,
            average_packet_size=54.0,
        ),
    ]

    results = score_anomalies(model, records)

    matrix = prepare_feature_matrix(records)
    predictions = model.estimator.predict(matrix)

    assert len(results) == 2

    assert [
        result["is_anomaly"]
        for result in results
    ] == [
        int(prediction) == -1
        for prediction in predictions
    ]

    assert json.loads(json.dumps(results)) == results