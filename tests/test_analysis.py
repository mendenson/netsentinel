import pytest
from netsentinel.analysis import (
    count_protocols,
    count_endpoints,
    top_endpoints,
    packet_size_statistics,
    traffic_volume_by,
    build_flow_key,
    aggregate_flows,
    aggregate_time_windows
)

def test_count_protocols():
    packets = [
        {"protocol": "TCP"},
        {"protocol": "UDP"},
        {"protocol": "TCP"},
        {"protocol": "ICMP"}
    ]

    result = count_protocols(packets)

    assert result == {
        "TCP": 2,
        "UDP": 1,
        "ICMP": 1
    }

def test_count_protocols_empty():
    assert count_protocols([]) == {}

def test_count_endpoints():
    packets = [
        {"src_ip": "192.0.2.10", "dst_ip": "192.0.2.100"},
        {"src_ip": "192.0.2.20", "dst_ip": "192.0.2.100"},
        {"src_ip": "192.0.2.10", "dst_ip": "192.0.2.200"}
    ]

    result = count_endpoints(packets)

    assert result == {
        "source": {
            "192.0.2.10": 2,
            "192.0.2.20": 1
        },
        "destination": {
            "192.0.2.100": 2,
            "192.0.2.200": 1
        }
    }

def test_count_endpoints_empty():
    assert count_endpoints([]) == {
        "source": {},
        "destination": {}
    }

def test_count_endpoints_ipv6():
    packets = [
        {"src_ip": "2001:db8::1", "dst_ip": "2001:db8::2"},
        {"src_ip": "2001:db8::1", "dst_ip": "2001:db8::3"}
    ]

    result = count_endpoints(packets)

    assert result["source"] == {"2001:db8::1": 2}

    assert result["destination"] == {
        "2001:db8::2": 1,
        "2001:db8::3": 1
    }

def test_top_endpoints():
    counts = {
        "192.0.2.20": 30,
        "192.0.2.10": 50,
        "192.0.2.30": 20
    }

    result = top_endpoints(counts, 2)

    assert result == [
        ("192.0.2.10", 50),
        ("192.0.2.20", 30)
    ]

def test_top_endpoints_empty():
    assert top_endpoints({}) == []

def test_top_endpoints_default_limit():
    counts = {
        "192.0.2.10": 60,
        "192.0.2.20": 50,
        "192.0.2.30": 40,
        "192.0.2.40": 30,
        "192.0.2.50": 20,
        "192.0.2.60": 10
    }

    result = top_endpoints(counts)

    assert len(result) == 5
    assert ("192.0.2.60", 10) not in result

def test_packet_size_statistics():
    packets = [
        {"packet_size": 100},
        {"packet_size": 1200},
        {"packet_size": 100},
        {"packet_size": 200}
    ]

    assert packet_size_statistics(packets) == {
        "total_bytes": 1600,
        "average_size": 400.0,
        "min_size": 100,
        "max_size": 1200
    }

def test_packet_size_statistics_empty():
    assert packet_size_statistics([]) == {
        "total_bytes": 0,
        "average_size": None,
        "min_size": None,
        "max_size": None
    }

def test_packet_size_statistics_single():
    packets = [{"packet_size": 500}]

    assert packet_size_statistics(packets) == {
        "total_bytes": 500,
        "average_size": 500.0,
        "min_size": 500,
        "max_size": 500
    }


@pytest.mark.parametrize(
    "field, expected",
    [
        ("protocol", {"TCP": 1200, "UDP": 300}),
        ("src_ip", {"192.0.2.10": 300, "192.0.2.20": 1200}),
        ("dst_ip", {"192.0.2.100": 1500})
    ]
)
def test_traffic_volume_by(field, expected):
    packets = [
        {
            "protocol": "UDP",
            "src_ip": "192.0.2.10",
            "dst_ip": "192.0.2.100",
            "packet_size": 100
        },
        {
            "protocol": "TCP",
            "src_ip": "192.0.2.20",
            "dst_ip": "192.0.2.100",
            "packet_size": 1200
        },
        {
            "protocol": "UDP",
            "src_ip": "192.0.2.10",
            "dst_ip": "192.0.2.100",
            "packet_size": 200
        }
    ]

    assert traffic_volume_by(packets, field) == expected

def test_traffic_volume_by_empty():
    assert traffic_volume_by([], "protocol") == {}

def test_traffic_volume_by_invalid_field():
    with pytest.raises(
        ValueError,
        match="Unsupported traffic aggregation field"
    ):
        traffic_volume_by([], "password")


def make_flow_packet(**overrides):
    """Create synthetic packet metadata for flow tests."""

    packet = {
        "src_ip": "192.0.2.10",
        "dst_ip": "192.0.2.100",
        "src_port": 49152,
        "dst_port": 443,
        "protocol_number": 6,
        "packet_size": 100
    }

    packet.update(overrides)

    return packet

def test_build_flow_key():
    packet = make_flow_packet()

    assert build_flow_key(packet) == (
        "192.0.2.10",
        "192.0.2.100",
        49152,
        443,
        6
    )

def test_aggregate_same_flow():
    packets = [
        make_flow_packet(packet_size=100),
        make_flow_packet(packet_size=1200),
        make_flow_packet(packet_size=500)
    ]

    result = aggregate_flows(packets)

    assert len(result) == 1

    assert result[build_flow_key(packets[0])] == {
        "packet_count": 3,
        "total_bytes": 1800
    }

def test_aggregate_reverse_flow():
    packets = [
        make_flow_packet(),
        make_flow_packet(
            src_ip="192.0.2.100",
            dst_ip="192.0.2.10",
            src_port=443,
            dst_port=49152,
            packet_size=800
        )
    ]

    result = aggregate_flows(packets)

    assert len(result) == 2

    assert result[build_flow_key(packets[0])] == {
        "packet_count": 1,
        "total_bytes": 100
    }

    assert result[build_flow_key(packets[1])] == {
        "packet_count": 1,
        "total_bytes": 800
    }

def test_aggregate_distinct_flows():
    packets = [
        make_flow_packet(),
        make_flow_packet(src_port=49153),
        make_flow_packet(dst_port=80),
        make_flow_packet(protocol_number=17)
    ]

    result = aggregate_flows(packets)

    assert len(result) == 4

    assert all(
        statistics["packet_count"] == 1
        for statistics in result.values()
    )

def test_aggregate_ipv6_portless_flow():
    packets = [
        make_flow_packet(
            src_ip="2001:db8::1",
            dst_ip="2001:db8::2",
            src_port=None,
            dst_port=None,
            protocol_number=58,
            packet_size=64
        )
    ]

    result = aggregate_flows(packets)

    assert result == {
        ("2001:db8::1", "2001:db8::2", None, None, 58): {
            "packet_count": 1,
            "total_bytes": 64
        }
    }

def test_aggregate_flows_empty():
    assert aggregate_flows([]) == {}


def test_aggregate_time_windows():
    packets = [
        {
            "timestamp": "2026-12-09T15:00:00+00:00",
            "packet_size": 100
        },
        {
            "timestamp": "2026-12-09T15:00:04.999999+00:00",
            "packet_size": 200
        },
        {
            "timestamp": "2026-12-09T15:00:05+00:00",
            "packet_size": 300
        },
        {
            "timestamp": "2026-12-09T15:00:09+00:00",
            "packet_size": 400
        },
        {
            "timestamp": "2026-12-09T15:00:10+00:00",
            "packet_size": 500
        }
    ]

    assert aggregate_time_windows(packets) == {
        0: {"packet_count": 2, "total_bytes": 300},
        5: {"packet_count": 2, "total_bytes": 700},
        10: {"packet_count": 1, "total_bytes": 500}
    }

def test_aggregate_time_windows_unordered():
    packets = [
        {
            "timestamp": "2026-12-09T15:00:12+00:00",
            "packet_size": 500
        },
        {
            "timestamp": "2026-12-09T15:00:00+00:00",
            "packet_size": 100
        }
    ]

    result = aggregate_time_windows(packets)

    assert result == {
        0: {"packet_count": 1, "total_bytes": 100},
        10: {"packet_count": 1, "total_bytes": 500}
    }

    assert list(result) == [0, 10]

def test_aggregate_time_windows_empty():
    assert aggregate_time_windows([]) == {}

@pytest.mark.parametrize(
    "window_seconds",
    [0, -5, 2.5, True]
)
def test_invalid_window_size(window_seconds):
    with pytest.raises(
        ValueError,
        match="Window size must be a positive integer"
    ):
        aggregate_time_windows([], window_seconds)

def test_timestamp_without_timezone():
    packets = [
        {
            "timestamp": "2026-12-09T15:00:00",
            "packet_size": 100
        }
    ]

    with pytest.raises(
        ValueError,
        match="Packet timestamps must include a timezone"
    ):
        aggregate_time_windows(packets)

def test_invalid_timestamp():
    packets = [
        {
            "timestamp": "invalid-timestamp",
            "packet_size": 100
        }
    ]

    with pytest.raises(ValueError):
        aggregate_time_windows(packets)

def test_time_windows_timezone_offsets():
    packets = [
        {
            "timestamp": "2026-12-09T15:00:00+00:00",
            "packet_size": 100
        },
        {
            "timestamp": "2026-12-09T08:00:02-07:00",
            "packet_size": 200
        }
    ]

    assert aggregate_time_windows(packets) == {
        0: {"packet_count": 2, "total_bytes": 300}
    }

