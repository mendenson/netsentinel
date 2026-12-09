"""Validate statistical consistency across analysis functions."""

import pytest

from netsentinel.analysis import (
    count_protocols,
    count_endpoints,
    packet_size_statistics,
    traffic_volume_by,
    aggregate_flows,
    aggregate_time_windows
)


@pytest.fixture
def sample_packets():
    """Provide a reusable dataset for integrity tests."""

    return [
        {
            "timestamp": "2026-12-09T15:00:00+00:00",
            "src_ip": "192.0.2.10",
            "dst_ip": "192.0.2.100",
            "src_port": 49152,
            "dst_port": 443,
            "protocol": "TCP",
            "protocol_number": 6,
            "packet_size": 100
        },
        {
            "timestamp": "2026-12-09T15:00:01+00:00",
            "src_ip": "192.0.2.10",
            "dst_ip": "192.0.2.100",
            "src_port": 49152,
            "dst_port": 443,
            "protocol": "TCP",
            "protocol_number": 6,
            "packet_size": 500
        },
        {
            "timestamp": "2026-12-09T15:00:02+00:00",
            "src_ip": "192.0.2.100",
            "dst_ip": "192.0.2.10",
            "src_port": 443,
            "dst_port": 49152,
            "protocol": "TCP",
            "protocol_number": 6,
            "packet_size": 200
        },
        {
            "timestamp": "2026-12-09T15:00:05+00:00",
            "src_ip": "2001:db8::1",
            "dst_ip": "2001:db8::2",
            "src_port": 53000,
            "dst_port": 53,
            "protocol": "UDP",
            "protocol_number": 17,
            "packet_size": 80
        },
        {
            "timestamp": "2026-12-09T15:00:12+00:00",
            "src_ip": "2001:db8::1",
            "dst_ip": "2001:db8::2",
            "src_port": None,
            "dst_port": None,
            "protocol": "ICMPv6",
            "protocol_number": 58,
            "packet_size": 64
        }
    ]

def test_protocol_count_integrity(sample_packets):
    counts = count_protocols(sample_packets)

    assert sum(counts.values()) == len(sample_packets)

def test_endpoint_count_integrity(sample_packets):
    endpoints = count_endpoints(sample_packets)

    expected = len(sample_packets)

    assert sum(endpoints["source"].values()) == expected

    assert sum(endpoints["destination"].values()) == expected


@pytest.mark.parametrize(
    "field",
    ["protocol", "src_ip", "dst_ip"]
)
def test_traffic_volume_integrity(sample_packets, field):

    expected_bytes = sum(
        packet["packet_size"]
        for packet in sample_packets
    )

    volumes = traffic_volume_by(sample_packets, field)

    statistics = packet_size_statistics(sample_packets)

    assert sum(volumes.values()) == expected_bytes

    assert statistics["total_bytes"] == expected_bytes

def test_network_flow_integrity(sample_packets):

    flows = aggregate_flows(sample_packets)

    total_packets = sum(
        flow["packet_count"]
        for flow in flows.values()
    )

    total_bytes = sum(
        flow["total_bytes"]
        for flow in flows.values()
    )

    assert total_packets == len(sample_packets)

    assert total_bytes == sum(
        packet["packet_size"]
        for packet in sample_packets
    )

def test_time_window_integrity(sample_packets):

    windows = aggregate_time_windows(
        sample_packets,
        window_seconds=5
    )

    total_packets = sum(
        window["packet_count"]
        for window in windows.values()
    )

    total_bytes = sum(
        window["total_bytes"]
        for window in windows.values()
    )

    assert total_packets == len(sample_packets)

    assert total_bytes == sum(
        packet["packet_size"]
        for packet in sample_packets
    )

