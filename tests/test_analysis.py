import pytest
from netsentinel.analysis import (
    count_protocols,
    count_endpoints,
    top_endpoints,
    packet_size_statistics,
    traffic_volume_by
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