from netsentinel.reporting import generate_analysis_report


def make_report_packet(**overrides):
    """Create synthetic metadata for reporting tests."""

    packet = {
        "timestamp": "2026-12-09T15:00:00+00:00",
        "src_ip": "192.0.2.10",
        "dst_ip": "192.0.2.100",
        "src_port": 49152,
        "dst_port": 443,
        "protocol_number": 6,
        "protocol": "TCP",
        "packet_size": 100
    }

    packet.update(overrides)

    return packet

def test_generate_analysis_report():
    packets = [
        make_report_packet(),
        make_report_packet(
            timestamp="2026-12-09T15:00:06+00:00",
            packet_size=500
        )
    ]

    report = generate_analysis_report(packets)

    assert "Packets analyzed: 2" in report
    assert "Total captured bytes: 600" in report
    assert "Average packet size: 300.00 bytes" in report
    assert "Minimum packet size: 100 bytes" in report
    assert "Maximum packet size: 500 bytes" in report

    assert "Unique source IPs: 1" in report
    assert "Unique destination IPs: 1" in report
    assert "Directional flows: 1" in report

    assert "PROTOCOL DISTRIBUTION" in report
    assert "TCP: 2 packets (100.0%) | 600 bytes" in report

    assert "TOP SOURCE ENDPOINTS" in report
    assert "TOP DESTINATION ENDPOINTS" in report
    assert "TOP DIRECTIONAL FLOWS" in report

    assert "192.0.2.10 (port 49152)" in report
    assert "192.0.2.100 (port 443)" in report

    assert "0-5s: 1 packets | 100 bytes" in report
    assert "5-10s: 1 packets | 500 bytes" in report

    assert "Analysis complete." in report

def test_generate_analysis_report_empty():
    report = generate_analysis_report([])

    assert "Packets analyzed: 0" in report
    assert "Total captured bytes: 0" in report
    assert "No IP packets available for analysis." in report

def test_generate_analysis_report_portless():
    packets = [
        make_report_packet(
            src_ip="2001:db8::1",
            dst_ip="2001:db8::2",
            src_port=None,
            dst_port=None,
            protocol_number=58,
            protocol="ICMPv6",
            packet_size=64
        )
    ]

    report = generate_analysis_report(packets)

    assert "ICMPv6: 1 packets (100.0%)" in report
    assert "2001:db8::1 (port N/A)" in report
    assert "2001:db8::2 (port N/A)" in report

