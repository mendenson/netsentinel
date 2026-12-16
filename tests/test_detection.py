"""Tests for rule-based threat detection."""
import pytest
from netsentinel.detection import detect_port_scan


def make_packets(ports, **overrides):
    return [
        {
            "timestamp": "2026-12-10T18:00:01+00:00",
            "src_ip": "192.0.2.10",
            "dst_ip": "192.0.2.20",
            "protocol": "TCP",
            "tcp_flags": "S",
            "dst_port": port,
            **overrides,
        }
        for port in ports
    ]


def test_detect_port_scan():
    packets = make_packets(range(20, 32))

    alerts = detect_port_scan(packets)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "NS-001"
    assert alerts[0]["severity"] == "MEDIUM"
    assert alerts[0]["distinct_ports"] == 12
    assert alerts[0]["window_seconds"] == 10
    assert alerts[0]["destination_ports"] == list(range(20, 32))


def test_threshold_boundary():
    packets = make_packets(range(20, 30))

    assert len(detect_port_scan(packets)) == 1


def test_below_threshold():
    packets = make_packets(range(20, 25))

    assert detect_port_scan(packets) == []


def test_repeated_destination_port():
    packets = make_packets([80] * 100)

    assert detect_port_scan(packets) == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"protocol": "UDP"},
        {"tcp_flags": "A"},
        {"tcp_flags": "SA"},
    ],
)
def test_ignore_non_matching_packets(overrides):
    packets = make_packets(range(20, 32), **overrides)

    assert detect_port_scan(packets) == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"src_ip": "192.0.2.30"},
        {"dst_ip": "192.0.2.40"},
        {"timestamp": "2026-12-10T18:00:11+00:00"},
    ],
)
def test_separate_detection_groups(overrides):
    packets = make_packets(range(20, 26))
    packets += make_packets(range(26, 32), **overrides)

    assert detect_port_scan(packets) == []