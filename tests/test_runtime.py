import sys
import pytest

from unittest.mock import Mock
from netsentinel import capture
from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP

# Test packet capture configuration
def test_capture_parameters(monkeypatch):
    fake_packets = ["packet_1", "packet_2"]

    mock_sniff = Mock(return_value=fake_packets)

    monkeypatch.setattr(
        capture, "sniff", mock_sniff
    )

    packets = capture.capture_packets(
        interface="lo", count=50, timeout=30
    )

    mock_sniff.assert_called_once_with(
        iface="lo",
        count=50,
        timeout=30,
        chainCC=True
    )

    assert packets == fake_packets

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

    mock_capture = Mock(return_value=fake_packets)

    monkeypatch.setattr(
        capture,
        "capture_packets",
        mock_capture
    )

    capture.main()

    output = capsys.readouterr()

    mock_capture.assert_called_once_with(
        interface="lo",
        count=10,
        timeout=15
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