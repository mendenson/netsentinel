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

@pytest.mark.parametrize("show_detection", [False, True])
def test_investigation_report_and_log(
    tmp_path, synthetic_packets, monkeypatch, capsys,
    show_detection,
):
    capture_path = tmp_path / "capture.pcap"
    report_path = tmp_path / "investigation.json"
    log_path = tmp_path / "run.jsonl"

    packets = []

    for index in range(10):
        packet = synthetic_packets[0].copy()
        packet[TCP].dport = 443 + index
        packet.time = 1704067200.0
        packets.append(packet)

    packets.append(synthetic_packets[1])

    wrpcap(str(capture_path), packets)

    arguments = [
        "netsentinel",
        "--read", str(capture_path),
        "--report", str(report_path),
        "--log-file", str(log_path),
    ]

    if show_detection:
        arguments.append("--detect")

    monkeypatch.setattr(sys, "argv", arguments)

    capture.main()

    report = json.loads(report_path.read_text(encoding="utf-8"))

    events = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
    ]

    assert report["schema_version"] == 1
    assert report["source"]["mode"] == "offline"
    assert report["summary"]["total_packets"] == 11
    assert report["summary"]["ip_packets"] == 10
    assert report["summary"]["non_ip_packets"] == 1

    assert report["alert_count"] == 1
    assert report["alerts"][0]["rule_id"] == "NS-001"

    assert len(events) == 2
    assert events[0]["event"] == "run_started"
    assert events[1]["event"] == "run_completed"
    assert events[1]["details"]["exit_code"] == 0

    assert all(
        event["run_id"] == report["run_id"]
        for event in events
    )

    assert "synthetic_private_payload" not in report_path.read_text()
    assert "192.0.2.10" not in log_path.read_text()
    assert "synthetic_private_payload" not in log_path.read_text()

    output = capsys.readouterr()

    if show_detection:
        assert "Alerts generated: 1" in output.out

def test_failed_execution_log(tmp_path, monkeypatch):
    log_path = tmp_path / "failed.jsonl"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "netsentinel",
            "--read", str(tmp_path / "missing.pcap"),
            "--log-file", str(log_path),
        ]
    )

    with pytest.raises(SystemExit) as error:
        capture.main()

    events = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
    ]

    assert error.value.code == 1
    assert events[0]["event"] == "run_started"
    assert events[1]["event"] == "run_failed"
    assert events[1]["details"]["exit_code"] == 1

@pytest.mark.parametrize(
    "argument, filename",
    [
        ("--report", "investigation.json"),
        ("--log-file", "run.jsonl"),
    ]
)

def test_prevent_report_and_log_overwrite(
    tmp_path, synthetic_packets, monkeypatch,
    argument, filename,
):
    capture_path = tmp_path / "capture.pcap"
    output_path = tmp_path / filename

    wrpcap(str(capture_path), synthetic_packets)
    output_path.write_text("existing content", encoding="utf-8")

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "netsentinel",
            "--read", str(capture_path),
            argument, str(output_path),
        ]
    )

    with pytest.raises(SystemExit) as error:
        capture.main()

    assert error.value.code == 1
    assert output_path.read_text() == "existing content"

@pytest.fixture
def ml_baseline_path(tmp_path, synthetic_packets):
    path = tmp_path / "baseline.pcap"
    packets = []

    for window in range(40):
        for index in range(1 + window % 3):
            packet = synthetic_packets[0].copy()

            packet[TCP].dport = 443 + index
            packet.time = 1704066600 + window * 10 + index / 10

            packets.append(packet)

    wrpcap(str(path), packets)

    return path

@pytest.mark.parametrize("hybrid", [False, True])
def test_ml_cli_integration(
    tmp_path,
    synthetic_packets,
    ml_baseline_path,
    monkeypatch,
    capsys,
    hybrid,
):
    target_path = tmp_path / "target.pcap"
    report_path = tmp_path / "hybrid.json"
    log_path = tmp_path / "hybrid.jsonl"

    packets = []

    for index in range(12):
        packet = synthetic_packets[0].copy()
        packet[TCP].dport = 443 + index
        packets.append(packet)

    wrpcap(str(target_path), packets)

    arguments = [
        "netsentinel",
        "--read", str(target_path),
        "--baseline", str(ml_baseline_path),
    ]

    if hybrid:
        arguments.extend([
            "--detect",
            "--report", str(report_path),
            "--log-file", str(log_path),
        ])

    monkeypatch.setattr(sys, "argv", arguments)

    capture.main()

    output = capsys.readouterr()

    assert "ML Anomaly Detection Report" in output.out
    assert "Baseline windows: 40" in output.out
    assert "Windows analyzed: 1" in output.out
    assert "Captured Packet Details:" not in output.out
    assert output.err == ""

    if hybrid:
        assert "Threat Detection Report" in output.out

        report = json.loads(
            report_path.read_text(encoding="utf-8")
        )

        assert report["schema_version"] == 2
        assert report["alert_count"] == 1
        assert report["alerts"][0]["rule_id"] == "NS-001"

        ml = report["anomaly_analysis"]

        assert ml["model"] == "IsolationForest"
        assert ml["baseline_windows"] == 40
        assert ml["scored_windows"] == 1

        assert ml["anomaly_count"] == sum(
            result["is_anomaly"]
            for result in ml["results"]
        )

        events = [
            json.loads(line)
            for line in log_path.read_text(
                encoding="utf-8"
            ).splitlines()
        ]

        assert events[-1]["event"] == "run_completed"
        assert events[-1]["details"]["anomaly_count"] == (
            ml["anomaly_count"]
        )

        assert "synthetic_private_payload" not in (
            report_path.read_text(encoding="utf-8")
        )

    else:
        assert "Threat Detection Report" not in output.out

@pytest.mark.parametrize(
    "scenario",
    ["missing", "same", "insufficient"],
)
def test_invalid_ml_baseline(
    tmp_path,
    synthetic_packets,
    monkeypatch,
    capsys,
    scenario,
):
    target = tmp_path / "target.pcap"
    baseline = tmp_path / "baseline.pcap"

    wrpcap(str(target), synthetic_packets)

    if scenario == "same":
        baseline = target

    elif scenario == "insufficient":
        wrpcap(str(baseline), synthetic_packets)

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "netsentinel",
            "--read", str(target),
            "--baseline", str(baseline),
        ],
    )

    with pytest.raises(SystemExit) as error:
        capture.main()

    assert error.value.code == 1
    assert "ML analysis error:" in capsys.readouterr().err

def test_ml_empty_target(
    tmp_path,
    synthetic_packets,
    ml_baseline_path,
    monkeypatch,
    capsys,
):
    target_path = tmp_path / "empty.pcap"

    wrpcap(str(target_path), [synthetic_packets[1]])

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "netsentinel",
            "--read", str(target_path),
            "--baseline", str(ml_baseline_path),
        ],
    )

    capture.main()

    output = capsys.readouterr()

    assert "Windows analyzed: 0" in output.out
    assert "Anomalies detected: 0" in output.out
    assert output.err == ""

@pytest.mark.parametrize(
    "writer, extension",
    [
        (wrpcap, "pcap"),
        (wrpcapng, "pcapng"),
    ],
)

def test_read_capture_bytes(
    tmp_path, synthetic_packets, writer, extension
):
    path = tmp_path / f"capture.{extension}"

    writer(str(path), synthetic_packets)

    total, records = capture.read_capture_bytes(
        path.read_bytes()
    )

    assert total == 2
    assert len(records) == 1
    assert records[0]["protocol"] == "TCP"
    assert records[0]["dst_port"] == 443

    assert (total, records) == read_capture_file(path)
    assert "synthetic_private_payload" not in str(records)

def test_capture_bytes_packet_limit(
    tmp_path, synthetic_packets
):
    path = tmp_path / "capture.pcap"

    wrpcap(str(path), synthetic_packets)

    total, records = capture.read_capture_bytes(
        path.read_bytes(),
        count=1,
    )

    assert total == 1
    assert len(records) == 1

@pytest.mark.parametrize("count", [0, 1001, True, 1.5])
def test_invalid_capture_bytes_packet_count(count):
    with pytest.raises(ValueError, match="Packet count"):
        capture.read_capture_bytes(b"", count=count)

def test_capture_bytes_size_limit(monkeypatch):
    monkeypatch.setattr(
        capture, "MAX_CAPTURE_FILE_SIZE", 1
    )

    with pytest.raises(
        ValueError,
        match="maximum allowed size",
    ):
        capture.read_capture_bytes(b"invalid")

@pytest.mark.parametrize(
    "data",
    [b"", b"not a capture file"],
)
def test_unsupported_capture_bytes_format(data):
    with pytest.raises(ValueError, match="Unsupported"):
        capture.read_capture_bytes(data)

def test_invalid_capture_bytes_header():
    with pytest.raises(ValueError, match="Unable to read"):
        capture.read_capture_bytes(b"\xd4\xc3\xb2\xa1")

def test_invalid_capture_bytes_type():
    with pytest.raises(TypeError, match="must be bytes"):
        capture.read_capture_bytes("invalid")