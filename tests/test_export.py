"""Tests for structured metadata exports."""
import csv
import json
import pytest
from netsentinel.export import (
    export_json,
    export_csv,
)


@pytest.fixture
def packet_record():
    return {
        "timestamp": "2026-12-21T15:00:00+00:00",
        "ip_version": 4,
        "src_ip": "192.0.2.10",
        "dst_ip": "192.0.2.20",
        "src_port": 49152,
        "dst_port": 443,
        "protocol_number": 6,
        "protocol": "TCP",
        "packet_size": 60,
        "tcp_flags": "S",
        "payload": "synthetic_private_data",
    }


def test_json_export(tmp_path, packet_record):
    path = tmp_path / "metadata.json"

    assert export_json([packet_record], path) == path

    data = json.loads(path.read_text(encoding="utf-8"))

    assert len(data) == 1
    assert data[0]["src_ip"] == "192.0.2.10"
    assert data[0]["dst_port"] == 443
    assert "payload" not in data[0]
    assert "synthetic_private_data" not in str(data)


def test_csv_export(tmp_path, packet_record):
    path = tmp_path / "metadata.csv"

    assert export_csv([packet_record], path) == path

    with path.open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["src_ip"] == "192.0.2.10"
    assert rows[0]["dst_port"] == "443"
    assert "payload" not in rows[0]
    assert "synthetic_private_data" not in str(rows)


@pytest.mark.parametrize(
    "exporter, extension",
    [
        (export_json, "json"),
        (export_csv, "csv"),
    ],
)
def test_export_does_not_overwrite_existing_file(
    tmp_path, packet_record, exporter, extension
):
    path = tmp_path / f"metadata.{extension}"

    path.write_text("original data", encoding="utf-8")

    with pytest.raises(FileExistsError):
        exporter([packet_record], path)

    assert path.read_text(encoding="utf-8") == "original data"


def test_empty_json_export(tmp_path):
    path = tmp_path / "empty.json"

    export_json([], path)

    assert json.loads(path.read_text(encoding="utf-8")) == []


def test_empty_csv_export(tmp_path):
    path = tmp_path / "empty.csv"

    export_csv([], path)

    with path.open(encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)

        assert reader.fieldnames is not None
        assert list(reader) == []


@pytest.mark.parametrize(
    "exporter, extension",
    [
        (export_json, "json"),
        (export_csv, "csv"),
    ],
)
def test_export_rejects_missing_metadata(
    tmp_path, packet_record, exporter, extension
):
    path = tmp_path / f"metadata.{extension}"
    del packet_record["timestamp"]

    with pytest.raises(KeyError):
        exporter([packet_record], path)

    assert not path.exists()