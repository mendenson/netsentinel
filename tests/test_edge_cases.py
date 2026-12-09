"""Validate network analysis under unusual conditions."""
from scapy.all import IP, IPv6, TCP, UDP, ICMP, Raw
from netsentinel.capture import extract_metadata
from netsentinel.analysis import (
    count_protocols,
    aggregate_flows,
    aggregate_time_windows
)
from netsentinel.reporting import generate_analysis_report

def test_ipv6_udp_metadata():
    packet = IPv6(
        src="2001:db8::1",
        dst="2001:db8::2"
    ) / UDP(
        sport=53000,
        dport=53
    )

    metadata = extract_metadata(packet)

    assert metadata["ip_version"] == 6
    assert metadata["protocol_number"] == 17
    assert metadata["protocol"] == "UDP"
    assert metadata["src_port"] == 53000
    assert metadata["dst_port"] == 53
    assert metadata["tcp_flags"] is None
    assert metadata["packet_size"] == 48

def test_unknown_protocols_remain_distinct():
    packets = [
        IP(
            src="192.0.2.10",
            dst="192.0.2.20",
            proto=number
        ) / Raw(load=b"test")
        for number in (253, 254)
    ]

    metadata = [
        extract_metadata(packet)
        for packet in packets
    ]

    assert count_protocols(metadata) == {"OTHER": 2}

    assert metadata[0]["protocol_number"] == 253
    assert metadata[1]["protocol_number"] == 254

    for record in metadata:
        assert record["src_port"] is None
        assert record["dst_port"] is None
        assert record["tcp_flags"] is None

    flows = aggregate_flows(metadata)

    assert len(flows) == 2

def test_icmp_with_embedded_tcp():
    packet = (
        IP(
            src="192.0.2.20",
            dst="192.0.2.10"
        )
        / ICMP(type=3, code=3)
        / IP(
            src="192.0.2.10",
            dst="192.0.2.20"
        )
        / TCP(sport=49152, dport=443)
    )

    metadata = extract_metadata(packet)

    assert metadata["protocol"] == "ICMP"
    assert metadata["protocol_number"] == 1

    assert metadata["src_ip"] == "192.0.2.20"
    assert metadata["dst_ip"] == "192.0.2.10"

    assert metadata["src_port"] is None
    assert metadata["dst_port"] is None
    assert metadata["tcp_flags"] is None

def test_time_windows_across_midnight():
    packets = [
        {
            "timestamp": "2026-12-09T23:59:58+00:00",
            "packet_size": 100
        },
        {
            "timestamp": "2026-12-10T00:00:01+00:00",
            "packet_size": 200
        },
        {
            "timestamp": "2026-12-10T00:00:16+00:00",
            "packet_size": 300
        }
    ]

    result = aggregate_time_windows(
        packets,
        window_seconds=5
    )

    assert result == {
        0: {
            "packet_count": 2,
            "total_bytes": 300
        },
        15: {
            "packet_count": 1,
            "total_bytes": 300
        }
    }

def test_duplicate_observations_are_preserved():
    packet = IP(
        src="192.0.2.10",
        dst="192.0.2.20"
    ) / TCP(
        sport=49152,
        dport=443
    )

    metadata = extract_metadata(packet)

    records = [
        metadata.copy()
        for _ in range(3)
    ]

    assert count_protocols(records) == {"TCP": 3}

    flows = aggregate_flows(records)

    assert len(flows) == 1

    statistics = next(iter(flows.values()))

    assert statistics["packet_count"] == 3
    assert statistics["total_bytes"] == 120

def test_duplicate_observations_are_preserved():
    packet = IP(
        src="192.0.2.10",
        dst="192.0.2.20"
    ) / TCP(
        sport=49152,
        dport=443
    )

    metadata = extract_metadata(packet)

    records = [
        metadata.copy()
        for _ in range(3)
    ]

    assert count_protocols(records) == {"TCP": 3}

    flows = aggregate_flows(records)

    assert len(flows) == 1

    statistics = next(iter(flows.values()))

    assert statistics["packet_count"] == 3
    assert statistics["total_bytes"] == 120


def test_report_ranking_limits():
    records = []

    for index in range(1, 7):
        packet = IP(
            src=f"192.0.2.{index}",
            dst=f"198.51.100.{index}"
        ) / TCP(
            sport=49152,
            dport=443
        )

        metadata = extract_metadata(packet)

        for _ in range(7 - index):
            records.append(metadata.copy())

    report = generate_analysis_report(records)

    assert "Packets analyzed: 21" in report
    assert "Total captured bytes: 840" in report
    assert "Unique source IPs: 6" in report
    assert "Unique destination IPs: 6" in report
    assert "Directional flows: 6" in report

    sections = report.split("\n\n")

    source_section = next(
        section for section in sections
        if section.startswith("TOP SOURCE ENDPOINTS")
    )

    destination_section = next(
        section for section in sections
        if section.startswith("TOP DESTINATION ENDPOINTS")
    )

    flow_section = next(
        section for section in sections
        if section.startswith("TOP DIRECTIONAL FLOWS")
    )

    assert len(source_section.splitlines()) == 6
    assert len(destination_section.splitlines()) == 6
    assert len(flow_section.splitlines()) == 6

    assert "192.0.2.1: 6 packets" in source_section
    assert "192.0.2.5: 2 packets" in source_section
    assert "192.0.2.6:" not in source_section

    assert "198.51.100.6:" not in destination_section
    assert "192.0.2.6 (port" not in flow_section
