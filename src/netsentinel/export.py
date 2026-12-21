"""Export network packet metadata to structured file formats."""
import csv
import json
from pathlib import Path

METADATA_FIELDS = (
    "timestamp",
    "ip_version",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol_number",
    "protocol",
    "packet_size",
    "tcp_flags",
)

def _select_metadata(records: list[dict]) -> list[dict]:
    """Select only approved packet metadata fields."""
    return [
        {
            field: record[field]
            for field in METADATA_FIELDS
        }
        for record in records
    ]

def _write_json(
    data: list[dict] | dict,
    output_path: str | Path,
) -> Path:
    """Write a JSON document without overwriting existing files."""

    path = Path(output_path)

    with path.open("x", encoding="utf-8") as file:
        json.dump(data, file, indent=2)
        file.write("\n")

    return path


def export_json(
    records: list[dict],
    output_path: str | Path,
) -> Path:
    """Export approved packet metadata to a JSON file."""

    return _write_json(_select_metadata(records), output_path)


def export_investigation_report(
    report: dict,
    output_path: str | Path,
) -> Path:
    """Export a structured investigation report."""

    return _write_json(report, output_path)

def export_csv(
    records: list[dict],
    output_path: str | Path,
) -> Path:
    """Export packet metadata to a CSV file."""
    path = Path(output_path)
    metadata = _select_metadata(records)

    with path.open("x", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=METADATA_FIELDS
        )

        writer.writeheader()
        writer.writerows(metadata)

    return path

