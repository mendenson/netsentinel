"""Validate sensitive payload handling."""
from scapy.all import IP, TCP, Raw
from netsentinel.capture import extract_metadata, display_metadata
from netsentinel.reporting import generate_analysis_report

def test_metadata_excludes_sensitive_payload():
    sensitive_payload = b"password=DEMO_SECRET_123"

    packet = (
        IP(
            src="192.0.2.10",
            dst="192.0.2.20"
        )
        / TCP(sport=49152, dport=80)
        / Raw(load=sensitive_payload)
    )

    metadata = extract_metadata(packet)

    assert "payload" not in metadata
    assert "raw" not in metadata
    assert "DEMO_SECRET_123" not in str(metadata)

    assert metadata["protocol"] == "TCP"
    assert metadata["dst_port"] == 80
    assert metadata["packet_size"] == len(packet)

def test_report_excludes_sensitive_payload():
    sensitive_payload = b"private_message=DEMO_PRIVATE_456"

    packet = (
        IP(
            src="192.0.2.10",
            dst="192.0.2.20"
        )
        / TCP(sport=49152, dport=80)
        / Raw(load=sensitive_payload)
    )

    metadata = extract_metadata(packet)

    report = generate_analysis_report([metadata])

    assert "DEMO_PRIVATE_456" not in report
    assert "private_message" not in report

    assert "Packets analyzed: 1" in report
    assert "192.0.2.10" in report
    assert "192.0.2.20" in report


def test_terminal_output_excludes_sensitive_payload(capsys):
    packet = (
        IP(
            src="192.0.2.10",
            dst="192.0.2.20"
        )
        / TCP(sport=49152, dport=80)
        / Raw(load=b"synthetic_confidential_message")
    )

    metadata = extract_metadata(packet)

    display_metadata(metadata)

    output = capsys.readouterr()

    assert "synthetic_confidential_message" not in output.out

    assert "Source: 192.0.2.10:49152" in output.out
    assert "Destination: 192.0.2.20:80" in output.out

    assert "Protocol: TCP" in output.out
    assert output.err == ""

