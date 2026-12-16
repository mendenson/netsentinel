import sys
import pytest

from unittest.mock import Mock, ANY
from netsentinel import capture
from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, Raw

def mock_packet_source(monkeypatch, packets):
    """Simulate Scapy delivering packets through a callback."""

    def fake_sniff(**kwargs):
        callback = kwargs["prn"]

        for packet in packets:
            callback(packet)

        return []

    mock_sniff = Mock(side_effect=fake_sniff)

    monkeypatch.setattr(
        capture,
        "sniff",
        mock_sniff
    )

    return mock_sniff

# Test packet capture configuration

def test_capture_parameters(monkeypatch):
    ip_packet = (
        IP(
            src="192.0.2.10",
            dst="192.0.2.20"
        )
        / TCP(sport=49152, dport=443)
        / Raw(load=b"synthetic_private_content")
    )

    fake_packets = [
        ip_packet,
        ARP()
    ]

    mock_sniff = mock_packet_source(
        monkeypatch,
        fake_packets
    )

    total_packets, records = capture.capture_packets(
        interface="lo",
        count=50,
        timeout=30
    )

    mock_sniff.assert_called_once_with(
        iface="lo",
        count=50,
        timeout=30,
        chainCC=True,
        store=False,
        prn=ANY
    )

    assert total_packets == 2
    assert len(records) == 1

    assert records[0] == capture.extract_metadata(ip_packet)

    assert isinstance(records[0], dict)

    assert "synthetic_private_content" not in str(records)


# Test runtime exception handling
@pytest.mark.parametrize(
    "exception, expected_code, expected_message",
    [
        (
            PermissionError(),
            1,
            "Error: Insufficient permissions to capture packets."
        ),
        (
            KeyboardInterrupt(),
            130,
            "Capture cancelled by user."
        ),
        (
            OSError("Network unavailable"),
            1,
            "Capture error: Network unavailable"
        )
        
    ]
)

def test_runtime_exceptions(
    monkeypatch,
    capsys,
    exception,
    expected_code,
    expected_message
):
    monkeypatch.setattr(
        sys,
        "argv",
        ["netsentinel", "--interface", "lo"]
    )

    monkeypatch.setattr(
        capture,
        "list_interfaces",
        lambda: ["lo"]
    )

    mock_capture = Mock(side_effect=exception)

    monkeypatch.setattr(
        capture,
        "capture_packets",
        mock_capture
    )

    with pytest.raises(SystemExit) as error:
        capture.main()

    output = capsys.readouterr()

    assert error.value.code == expected_code
    assert expected_message in output.err
    assert "Capture complete!" not in output.out

def test_list_interfaces(monkeypatch):
    fake_interfaces = ["lo", "eth0", "wlan0"]

    mock_get_interfaces = Mock(return_value=fake_interfaces)

    monkeypatch.setattr(
        capture,
        "get_if_list",
        mock_get_interfaces
    )

    interfaces = capture.list_interfaces()

    assert interfaces == fake_interfaces

    mock_get_interfaces.assert_called_once()

def test_main_success(monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        ["netsentinel", "--interface", "lo"]
    )

    monkeypatch.setattr(
        capture,
        "list_interfaces",
        lambda: ["lo"]
    )

    fake_packets = [
        IP(src="192.0.2.10", dst="192.0.2.20")
        / TCP(sport=51500, dport=443, flags="S"),

        IPv6(src="2001:db8::10", dst="2001:db8::20")
        / UDP(sport=53000, dport=53),

        IP(src="192.0.2.10", dst="192.0.2.20") / ICMP(),

        ARP()
    ]

    mock_sniff = mock_packet_source(
        monkeypatch,
        fake_packets
    )

    capture.main()

    output = capsys.readouterr()

    mock_sniff.assert_called_once_with(
        iface="lo",
        count=10,
        timeout=15,
        chainCC=True,
        store=False,
        prn=ANY
    )

    assert "Capture complete!" in output.out
    assert "Total packets captured: 4" in output.out

    assert "Protocol: TCP" in output.out
    assert "Protocol: UDP" in output.out
    assert "Protocol: ICMP" in output.out

    assert "Source: 192.0.2.10:51500" in output.out
    assert "Destination: 192.0.2.20:443" in output.out
    assert "Source: [2001:db8::10]:53000" in output.out
    assert "Destination: [2001:db8::20]:53" in output.out

    assert "Flags: S" in output.out
    assert "Flags: N/A" in output.out

    assert output.out.count("Protocol:") == 3
    assert output.err == ""


def test_main_analysis_mode(monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        ["netsentinel", "--interface", "lo", "--analyze"]
    )

    monkeypatch.setattr(
        capture,
        "list_interfaces",
        lambda: ["lo"]
    )

    fake_packets = [
        IP(src="192.0.2.10", dst="192.0.2.20")
        / TCP(sport=51500, dport=443),
        ARP()
    ]

    mock_packet_source(
        monkeypatch,
        fake_packets
    )

    capture.main()

    output = capsys.readouterr()

    assert "Total packets captured: 2" in output.out
    assert "Non-IP packets skipped: 1" in output.out
    assert "Packets analyzed: 1" in output.out

    assert "NetSentinel - Traffic Analysis Report" in output.out
    assert "PROTOCOL DISTRIBUTION" in output.out
    assert "TIME-WINDOW ANALYSIS" in output.out

    assert "Captured Packet Details:" not in output.out
    assert output.err == ""

@pytest.mark.parametrize(
    "fake_packets, expected_skipped",
    [
        ([], 0),
        ([ARP()], 1)
    ]
)

def test_main_analysis_without_ip(
    monkeypatch, capsys, fake_packets, expected_skipped
):
    monkeypatch.setattr(
        sys,
        "argv",
        ["netsentinel", "--interface", "lo", "--analyze"]
    )

    monkeypatch.setattr(
        capture,
        "list_interfaces",
        lambda: ["lo"]
    )

    mock_packet_source(
        monkeypatch,
        fake_packets
    )

    capture.main()

    output = capsys.readouterr()

    assert f"Non-IP packets skipped: {expected_skipped}" in output.out
    assert "Packets analyzed: 0" in output.out
    assert "No IP packets available for analysis." in output.out
    assert output.err == ""

@pytest.mark.parametrize("analyze", [False, True])
def test_main_detection_mode(monkeypatch, capsys, analyze):
    arguments = [
        "netsentinel", "--interface", "lo",
        "--count", "200", "--detect",
    ]

    if analyze:
        arguments.append("--analyze")

    monkeypatch.setattr(sys, "argv", arguments)
    monkeypatch.setattr(
        capture, "list_interfaces", lambda: ["lo"]
    )

    packets = [
        IP(src="192.0.2.10", dst="192.0.2.20")
        / TCP(dport=port, flags="S")
        / Raw(load=b"synthetic_confidential_payload")
        for port in range(20, 30)
    ]

    packets += [
        IP(src="192.0.2.30", dst="192.0.2.40")
        / UDP(dport=53)
        for _ in range(100)
    ]

    packets += [
        IP(src="192.0.2.50", dst=f"192.0.2.{host}")
        / TCP(dport=443, flags="S")
        for host in range(60, 70)
    ]

    for packet in packets:
        packet.time = 1704067200.0

    mock_packet_source(monkeypatch, packets)

    capture.main()

    output = capsys.readouterr()

    assert "NetSentinel - Threat Detection Report" in output.out
    assert "Alerts generated: 3" in output.out
    assert "NS-001" in output.out
    assert "NS-002" in output.out
    assert "NS-003" in output.out
    assert "Captured Packet Details:" not in output.out
    assert "synthetic_confidential_payload" not in output.out

    if analyze:
        assert "NetSentinel - Traffic Analysis Report" in output.out
    else:
        assert "NetSentinel - Traffic Analysis Report" not in output.out

    assert output.err == ""


@pytest.mark.parametrize(
    "packets, expected_message",
    [
        ([], "No IP packets available for detection."),
        ([ARP()], "No IP packets available for detection."),
        ([IP() / UDP()], "No suspicious patterns detected."),
    ],
)
def test_main_detection_without_alerts(
    monkeypatch, capsys, packets, expected_message
):
    monkeypatch.setattr(
        sys, "argv",
        ["netsentinel", "--interface", "lo", "--detect"]
    )

    monkeypatch.setattr(
        capture, "list_interfaces", lambda: ["lo"]
    )

    mock_packet_source(monkeypatch, packets)

    capture.main()

    output = capsys.readouterr()

    assert "Alerts generated: 0" in output.out
    assert expected_message in output.out
    assert output.err == ""