"""Tests for network behavioral feature extraction."""
import pytest
from netsentinel.features import extract_window_features

def make_packet(**overrides):
    packet = {
        "timestamp": "2026-12-21T18:00:01+00:00",
        "src_ip": "192.0.2.10",
        "dst_ip": "192.0.2.20",
        "dst_port": 443,
        "protocol": "TCP",
        "tcp_flags": "S",
        "packet_size": 100,
    }

    packet.update(overrides)

    return packet

def test_extract_window_features():
    packets = [
        make_packet(),
        make_packet(tcp_flags="SA"),
        make_packet(
            protocol="UDP",
            tcp_flags=None,
            dst_port=53,
        ),
        make_packet(
            protocol="ICMP",
            tcp_flags=None,
            dst_port=None,
            dst_ip="192.0.2.30",
        ),
    ]

    records = extract_window_features(packets)

    assert len(records) == 1

    record = records[0]

    assert record["packet_count"] == 4
    assert record["unique_destination_ips"] == 2
    assert record["unique_destination_ports"] == 2
    assert record["syn_ratio"] == 0.25
    assert record["average_packet_size"] == 100.0
    assert record["window_seconds"] == 10

def test_separate_feature_groups():
    packets = [
        make_packet(),
        make_packet(src_ip="192.0.2.11"),
        make_packet(
            timestamp="2026-12-21T18:00:10+00:00"
        ),
    ]

    records = extract_window_features(packets)

    assert len(records) == 3

    assert records[0]["window_start"] == (
        "2026-12-21T18:00:00+00:00"
    )

    assert records[2]["window_start"] == (
        "2026-12-21T18:00:10+00:00"
    )

def test_empty_feature_extraction():
    assert extract_window_features([]) == []

@pytest.mark.parametrize("window_seconds", [0, -1, True])
def test_invalid_feature_window(window_seconds):
    with pytest.raises(ValueError, match="Window size"):
        extract_window_features([], window_seconds)

def test_feature_timestamp_without_timezone():
    packets = [
        make_packet(timestamp="2026-12-21T18:00:01")
    ]

    with pytest.raises(ValueError, match="timezone"):
        extract_window_features(packets)