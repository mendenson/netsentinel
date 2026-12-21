"""Tests for offline network capture analysis."""
import pytest
import sys
import json
import csv
from scapy.all import Ether, IP, TCP, ARP, Raw
from scapy.utils import wrpcap, wrpcapng
from netsentinel import capture
from netsentinel.capture import read_capture_file
from unittest.mock import Mock

@pytest.fixture
def synthetic_packets():
    packets = [
        Ether(
            src="02:00:00:00:00:01",
            dst="02:00:00:00:00:02",
        )
        / IP(src="192.0.2.10", dst="192.0.2.20")
        / TCP(sport=49152, dport=443, flags="S")
        / Raw(load=b"synthetic_private_payload"),

        Ether(
            src="02:00:00:00:00:01",
            dst="02:00:00:00:00:02",
        )
        / ARP(psrc="192.0.2.10", pdst="192.0.2.20"),
    ]

    for packet in packets:
        packet.time = 1704067200.0

    return packets

@pytest.mark.parametrize(
    "writer, extension",
    [
        (wrpcap, "pcap"),
        (wrpcapng, "pcapng"),
    ],
)
def test_read_capture_file(
    tmp_path, synthetic_packets, writer, extension
):
    path = tmp_path / f"capture.{extension}"

    writer(str(path), synthetic_packets)

    total, records = read_capture_file(path)

    assert total == 2
    assert len(records) == 1
    assert records[0]["src_ip"] == "192.0.2.10"
    assert records[0]["dst_port"] == 443
    assert records[0]["protocol"] == "TCP"
    assert "synthetic_private_payload" not in str(records)

def test_offline_packet_limit(tmp_path, synthetic_packets):
    path = tmp_path / "capture.pcap"

    wrpcap(str(path), synthetic_packets)

    total, records = read_capture_file(path, count=1)

    assert total == 1
    assert len(records) == 1

def test_missing_capture_file(tmp_path):
    path = tmp_path / "missing.pcap"

    with pytest.raises(FileNotFoundError):
        read_capture_file(path)

@pytest.mark.parametrize("count", [0, 1001, True, 1.5])
def test_invalid_offline_packet_count(tmp_path, count):
    with pytest.raises(ValueError, match="Packet count"):
        read_capture_file(
            tmp_path / "capture.pcap",
            count=count,
        )

def test_capture_file_size_limit(
    tmp_path, synthetic_packets, monkeypatch
):
    path = tmp_path / "capture.pcap"

    wrpcap(str(path), synthetic_packets)

    monkeypatch.setattr(
        capture, "MAX_CAPTURE_FILE_SIZE", 1
    )

    with pytest.raises(ValueError, match="maximum allowed size"):
        read_capture_file(path)

def test_unsupported_capture_format(tmp_path):
    path = tmp_path / "invalid.pcap"
    path.write_bytes(b"not a capture file")

    with pytest.raises(ValueError, match="Unsupported"):
        read_capture_file(path)

def test_invalid_capture_header(tmp_path):
    path = tmp_path / "invalid.pcap"
    path.write_bytes(b"\xd4\xc3\xb2\xa1")

    with pytest.raises(ValueError, match="Unable to read"):
        read_capture_file(path)

def test_offline_cli_integration(
    tmp_path, synthetic_packets, monkeypatch, capsys
):
    capture_path = tmp_path / "capture.pcap"
    json_path = tmp_path / "metadata.json"
    csv_path = tmp_path / "metadata.csv"

    wrpcap(str(capture_path), synthetic_packets)

    mock_interfaces = Mock()
    mock_capture = Mock()

    monkeypatch.setattr(
        capture, "list_interfaces", mock_interfaces
    )

    monkeypatch.setattr(
        capture, "capture_packets", mock_capture
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "netsentinel",
            "--read", str(capture_path),
            "--analyze",
            "--detect",
            "--export-json", str(json_path),
            "--export-csv", str(csv_path),
        ]
    )

    capture.main()

    output = capsys.readouterr()

    assert "Total packets read: 2" in output.out
    assert "Non-IP packets skipped: 1" in output.out
    assert "Traffic Analysis Report" in output.out
    assert "Threat Detection Report" in output.out
    assert "Alerts generated: 0" in output.out
    assert output.err == ""

    mock_interfaces.assert_not_called()
    mock_capture.assert_not_called()

    records = json.loads(json_path.read_text(encoding="utf-8"))

    assert len(records) == 1
    assert records[0]["dst_port"] == 443

    with csv_path.open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["dst_port"] == "443"

    assert "synthetic_private_payload" not in json_path.read_text()
    assert "synthetic_private_payload" not in csv_path.read_text()

@pytest.mark.parametrize(
    "extra_arguments",
    [
        ["--interface", "lo"],
        ["--timeout", "15"],
        ["--count", "0"],
    ]
)
def test_invalid_offline_arguments(
    monkeypatch, extra_arguments
):
    monkeypatch.setattr(
        sys,
        "argv",
        ["netsentinel", "--read", "capture.pcap"]
        + extra_arguments
    )

    with pytest.raises(SystemExit) as error:
        capture.parse_arguments()

    assert error.value.code == 2

@pytest.mark.parametrize("existing_file", [False, True])
def test_offline_cli_read_error(
    tmp_path, monkeypatch, capsys, existing_file
):
    path = tmp_path / "invalid.pcap"

    if existing_file:
        path.write_bytes(b"invalid capture file")

    monkeypatch.setattr(
        sys,
        "argv",
        ["netsentinel", "--read", str(path)]
    )

    with pytest.raises(SystemExit) as error:
        capture.main()

    output = capsys.readouterr()

    assert error.value.code == 1
    assert "Capture error:" in output.err

def test_cli_prevents_export_overwrite(
    tmp_path, synthetic_packets, monkeypatch, capsys
):
    capture_path = tmp_path / "capture.pcap"
    output_path = tmp_path / "metadata.json"

    wrpcap(str(capture_path), synthetic_packets)

    output_path.write_text("existing content", encoding="utf-8")

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "netsentinel",
            "--read", str(capture_path),
            "--export-json", str(output_path),
        ]
    )

    with pytest.raises(SystemExit) as error:
        capture.main()

    assert error.value.code == 1
    assert "Export error:" in capsys.readouterr().err
    assert output_path.read_text() == "existing content"