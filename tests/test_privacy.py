"""Validate sensitive payload handling."""
import sys
import pytest
from scapy.all import IP, IPv6, UDP, TCP, Raw, DNS, DNSQR
from netsentinel import capture
from netsentinel.capture import extract_metadata, display_metadata
from netsentinel.reporting import generate_analysis_report

EXPECTED_METADATA_FIELDS = {
    "timestamp",
    "ip_version",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol_number",
    "protocol",
    "packet_size",
    "tcp_flags"
}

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


@pytest.mark.parametrize(
    "packet",
    [
        IP(src="192.0.2.10", dst="192.0.2.20")
        / TCP(sport=49152, dport=80)
        / Raw(load=b"synthetic_confidential_data"),

        IPv6(src="2001:db8::10", dst="2001:db8::20")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="private.example"))
    ]
)
def test_metadata_field_allowlist(packet):

    metadata = extract_metadata(packet)

    assert set(metadata.keys()) == EXPECTED_METADATA_FIELDS


@pytest.mark.parametrize(
    "analyze",
    [False, True]
)
def test_end_to_end_privacy(monkeypatch, capsys, analyze):

    packets = [
        IP(src="192.0.2.10", dst="192.0.2.20")
        / TCP(sport=49152, dport=80)
        / Raw(load=b"synthetic_private_message_789"),

        IP(src="192.0.2.10", dst="192.0.2.53")
        / UDP(sport=53000, dport=53)
        / DNS(
            rd=1,
            qd=DNSQR(qname="confidential.example")
        )
    ]

    def fake_sniff(**kwargs):

        assert kwargs["store"] is False

        for packet in packets:
            kwargs["prn"](packet)

        return []

    arguments = [
        "netsentinel",
        "--interface", "lo"
    ]

    if analyze:
        arguments.append("--analyze")

    monkeypatch.setattr(sys, "argv", arguments)

    monkeypatch.setattr(
        capture,
        "list_interfaces",
        lambda: ["lo"]
    )

    monkeypatch.setattr(
        capture,
        "sniff",
        fake_sniff
    )

    capture.main()

    output = capsys.readouterr()

    combined_output = output.out + output.err

    assert "synthetic_private_message_789" not in combined_output
    assert "confidential.example" not in combined_output

    assert "Total packets captured: 2" in output.out
    assert output.err == ""

    if analyze:
        assert "Packets analyzed: 2" in output.out
    else:
        assert "Captured Packet Details:" in output.out
        assert output.out.count("Protocol:") == 2
