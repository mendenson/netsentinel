from scapy.all import IP, IPv6, TCP, UDP, ICMP, ICMPv6EchoRequest, ARP, Raw
from netsentinel.capture import extract_metadata

# Test IPv4 TCP metadata extraction
def test_ipv4_tcp_metadata():
    packet = IP(
        src="192.0.2.10",
        dst="192.0.2.20"
    ) / TCP(
        sport=51500,
        dport=443,
        flags="S"
    )

    metadata = extract_metadata(packet)

    assert metadata["ip_version"] == 4
    assert metadata["src_ip"] == "192.0.2.10"
    assert metadata["dst_ip"] == "192.0.2.20"
    assert metadata["src_port"] == 51500
    assert metadata["dst_port"] == 443
    assert metadata["protocol_number"] == 6
    assert metadata["protocol"] == "TCP"
    assert metadata["tcp_flags"] == "S"
    assert metadata["packet_size"] == 40

# Test IPv6 TCP metadata extraction
def test_ipv6_tcp_metadata():
    packet = IPv6(
        src="2001:db8::10",
        dst="2001:db8::20"
    ) / TCP(
        sport=51500,
        dport=443,
        flags="S"
    )

    metadata = extract_metadata(packet)

    assert metadata["ip_version"] == 6
    assert metadata["protocol_number"] == 6
    assert metadata["src_port"] == 51500
    assert metadata["dst_port"] == 443
    assert metadata["protocol"] == "TCP"
    assert metadata["tcp_flags"] == "S"
    assert metadata["packet_size"] == 60

def test_ipv4_udp_metadata():
    packet = IP(
        src="192.0.2.10",
        dst="192.0.2.20"
    ) / UDP(
        sport=53000,
        dport=53
    )

    metadata = extract_metadata(packet)

    assert metadata["ip_version"] == 4
    assert metadata["src_ip"] == "192.0.2.10"
    assert metadata["dst_ip"] == "192.0.2.20"
    assert metadata["src_port"] == 53000
    assert metadata["dst_port"] == 53
    assert metadata["protocol_number"] == 17
    assert metadata["protocol"] == "UDP"
    assert metadata["tcp_flags"] is None
    assert metadata["packet_size"] == 28

# Test IPv4 ICMP metadata extraction
def test_ipv4_icmp_metadata():
    packet = IP(
        src="192.0.2.10",
        dst="192.0.2.20"
    ) / ICMP(
        type=8,
        code=0
    )

    metadata = extract_metadata(packet)

    assert metadata["ip_version"] == 4
    assert metadata["src_ip"] == "192.0.2.10"
    assert metadata["dst_ip"] == "192.0.2.20"
    assert metadata["protocol_number"] == 1
    assert metadata["protocol"] == "ICMP"
    assert metadata["src_port"] is None
    assert metadata["dst_port"] is None
    assert metadata["tcp_flags"] is None
    assert metadata["packet_size"] == 28

# Test IPv6 ICMPv6 metadata extraction
def test_ipv6_icmp_metadata():
    packet = IPv6(
        src="2001:db8::10",
        dst="2001:db8::20"
    ) / ICMPv6EchoRequest()

    metadata = extract_metadata(packet)

    assert metadata["ip_version"] == 6
    assert metadata["src_ip"] == "2001:db8::10"
    assert metadata["dst_ip"] == "2001:db8::20"
    assert metadata["protocol_number"] == 58
    assert metadata["protocol"] == "ICMPv6"
    assert metadata["src_port"] is None
    assert metadata["dst_port"] is None
    assert metadata["tcp_flags"] is None
    assert metadata["packet_size"] == 48

# Test handling of non-IP packets
def test_non_ip_packet():
    packet = ARP(
        psrc="192.0.2.10",
        pdst="192.0.2,20"
    )

    metadata = extract_metadata(packet)

    assert metadata is None

# Test UTC timestamp conversion
def test_timestamp_format():
    packet = IP() / TCP()

    packet.time = 1704067200.0

    metadata = extract_metadata(packet)

    assert metadata["timestamp"] == "2024-01-01T00:00:00+00:00"

# Test non-initial IPv4 fragment handling
def test_ipv4_fragment_metadata():
    packet = IP(
        src="192.0.1.10",
        dst="192.0.1.20",
        proto=6,
        frag=1
    ) / Raw(load=b"fragment data")

    metadata = extract_metadata(packet)

    assert metadata["ip_version"] == 4
    assert metadata["protocol_number"] == 6
    assert metadata["protocol"] == "TCP"
    assert metadata["src_port"] is None
    assert metadata["dst_port"] is None
    assert metadata["tcp_flags"] is None