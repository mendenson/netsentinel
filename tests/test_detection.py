"""Tests for rule-based threat detection."""
import pytest
from netsentinel.detection import (detect_port_scan, detect_traffic_burst, detect_host_sweep)
from netsentinel.detection import filter_alerts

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
        {"dst_port": None},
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

def test_detect_traffic_burst():
    packets = make_packets([80] * 60)
    packets += make_packets([53] * 40, protocol="UDP")

    alerts = detect_traffic_burst(packets)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "NS-002"
    assert alerts[0]["severity"] == "LOW"
    assert alerts[0]["packet_count"] == 100
    assert alerts[0]["window_seconds"] == 1

def test_traffic_burst_below_threshold():
    packets = make_packets([80] * 99)

    assert detect_traffic_burst(packets) == []

@pytest.mark.parametrize(
    "overrides",
    [
        {"src_ip": "192.0.2.30"},
        {"timestamp": "2026-12-10T18:00:02+00:00"},
    ],
)
def test_separate_traffic_burst_groups(overrides):
    packets = make_packets([80] * 50)
    packets += make_packets([80] * 50, **overrides)

    assert detect_traffic_burst(packets) == []

def test_custom_traffic_burst_threshold():
    packets = make_packets([80] * 3)
    packets += make_packets(
        [80] * 2,
        timestamp="2026-12-10T18:00:02+00:00",
    )

    alerts = detect_traffic_burst(
        packets,
        threshold=5,
        window_seconds=5,
    )

    assert len(alerts) == 1
    assert alerts[0]["packet_count"] == 5

@pytest.mark.parametrize(
    "detector",
    [
        detect_port_scan,
        detect_traffic_burst,
        detect_host_sweep,
    ],
)
@pytest.mark.parametrize(
    "parameters",
    [
        {"threshold": 1},
        {"threshold": True},
        {"window_seconds": 0},
        {"window_seconds": 1.5},
    ],
)
def test_invalid_detection_parameters(detector, parameters):
    with pytest.raises(ValueError):
        detector([], **parameters)

@pytest.mark.parametrize(
    "detector",
    [
        detect_port_scan,
        detect_traffic_burst,
        detect_host_sweep,
    ],
)
def test_detection_timestamp_without_timezone(detector):
    packets = make_packets(
        [80],
        timestamp="2026-12-10T18:00:01",
    )

    with pytest.raises(ValueError):
        detector(packets)

def make_host_sweep_packets(host_count):
    packets = make_packets([443] * host_count)

    for index, packet in enumerate(packets, start=21):
        packet["dst_ip"] = f"192.0.2.{index}"

    return packets

def test_detect_host_sweep():
    packets = make_host_sweep_packets(12)

    alerts = detect_host_sweep(packets)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "NS-003"
    assert alerts[0]["distinct_hosts"] == 12
    assert alerts[0]["dst_port"] == 443
    assert alerts[0]["severity"] == "MEDIUM"

def test_host_sweep_below_threshold():
    packets = make_host_sweep_packets(9)

    assert detect_host_sweep(packets) == []

def test_host_sweep_repeated_destination():
    packets = make_packets([443] * 100)

    assert detect_host_sweep(packets) == []

@pytest.mark.parametrize(
    "overrides",
    [
        {"protocol": "UDP"},
        {"tcp_flags": "A"},
        {"tcp_flags": "SA"},
        {"dst_port": None},
    ],
)
def test_ignore_non_matching_host_sweep_packets(overrides):
    packets = make_host_sweep_packets(12)

    for packet in packets:
        packet.update(overrides)

    assert detect_host_sweep(packets) == []

@pytest.mark.parametrize(
    "overrides",
    [
        {"src_ip": "192.0.2.50"},
        {"dst_port": 80},
        {"timestamp": "2026-12-10T18:00:11+00:00"},
    ],
)
def test_separate_host_sweep_groups(overrides):
    packets = make_host_sweep_packets(12)

    for packet in packets[6:]:
        packet.update(overrides)

    assert detect_host_sweep(packets) == []

@pytest.fixture
def alert_records():
    return [
        {
            "rule_id": "NS-001",
            "severity": "MEDIUM",
            "src_ip": "192.0.2.10",
        },
        {
            "rule_id": "NS-002",
            "severity": "LOW",
            "src_ip": "192.0.2.11",
        },
        {
            "rule_id": "NS-003",
            "severity": "MEDIUM",
            "src_ip": "192.0.2.12",
        },
    ]

@pytest.mark.parametrize(
    "filters, expected",
    [
        ({}, ["NS-001", "NS-002", "NS-003"]),
        (
            {
                "severities": [],
                "rule_ids": [],
                "source_ips": [],
            },
            ["NS-001", "NS-002", "NS-003"],
        ),
        ({"severities": ["LOW"]}, ["NS-002"]),
        (
            {"severities": ["MEDIUM"]},
            ["NS-001", "NS-003"],
        ),
        ({"rule_ids": ["NS-003"]}, ["NS-003"]),
        (
            {"source_ips": ["192.0.2.10"]},
            ["NS-001"],
        ),
        (
            {"rule_ids": ["NS-001", "NS-003"]},
            ["NS-001", "NS-003"],
        ),
        (
            {
                "severities": ["MEDIUM"],
                "rule_ids": ["NS-003"],
                "source_ips": ["192.0.2.12"],
            },
            ["NS-003"],
        ),
        (
            {
                "severities": ["LOW"],
                "rule_ids": ["NS-001"],
            },
            [],
        ),
    ],
)
def test_filter_alerts(alert_records, filters, expected):
    original = [
        alert.copy()
        for alert in alert_records
    ]

    filtered = filter_alerts(
        alert_records,
        **filters,
    )

    assert [
        alert["rule_id"]
        for alert in filtered
    ] == expected

    assert alert_records == original

def test_filter_empty_alerts():
    assert filter_alerts([]) == []
