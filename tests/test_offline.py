"""Tests for offline network capture analysis."""
import pytest
from scapy.all import Ether, IP, TCP, ARP, Raw
from scapy.utils import wrpcap, wrpcapng
from netsentinel import capture
from netsentinel.capture import read_capture_file

@pytest.fixture
def synthetic_packets():
    packets = [
        Ether(
            src="02:00:00:00:00:01",
            dst="02:00:00:00:00:02",
        )
        / IP(src="192.0.2.10", dst="192.0.2.20")
        / TCP(sport=49152, dport=443, flags="S")
        / Raw(load=b"synthetic_private_payload"),

        Ether(
            src="02:00:00:00:00:01",
            dst="02:00:00:00:00:02",
        )
        / ARP(psrc="192.0.2.10", pdst="192.0.2.20"),
    ]

    for packet in packets:
        packet.time = 1704067200.0

    return packets

@pytest.mark.parametrize(
    "writer, extension",
    [
        (wrpcap, "pcap"),
        (wrpcapng, "pcapng"),
    ],
)
def test_read_capture_file(
    tmp_path, synthetic_packets, writer, extension
):
    path = tmp_path / f"capture.{extension}"

    writer(str(path), synthetic_packets)

    total, records = read_capture_file(path)

    assert total == 2
    assert len(records) == 1
    assert records[0]["src_ip"] == "192.0.2.10"
    assert records[0]["dst_port"] == 443
    assert records[0]["protocol"] == "TCP"
    assert "synthetic_private_payload" not in str(records)

def test_offline_packet_limit(tmp_path, synthetic_packets):
    path = tmp_path / "capture.pcap"

    wrpcap(str(path), synthetic_packets)

    total, records = read_capture_file(path, count=1)

    assert total == 1
    assert len(records) == 1

def test_missing_capture_file(tmp_path):
    path = tmp_path / "missing.pcap"

    with pytest.raises(FileNotFoundError):
        read_capture_file(path)

@pytest.mark.parametrize("count", [0, 1001, True, 1.5])
def test_invalid_offline_packet_count(tmp_path, count):
    with pytest.raises(ValueError, match="Packet count"):
        read_capture_file(
            tmp_path / "capture.pcap",
            count=count,
        )

def test_capture_file_size_limit(
    tmp_path, synthetic_packets, monkeypatch
):
    path = tmp_path / "capture.pcap"

    wrpcap(str(path), synthetic_packets)

    monkeypatch.setattr(
        capture, "MAX_CAPTURE_FILE_SIZE", 1
    )

    with pytest.raises(ValueError, match="maximum allowed size"):
        read_capture_file(path)

def test_unsupported_capture_format(tmp_path):
    path = tmp_path / "invalid.pcap"
    path.write_bytes(b"not a capture file")

    with pytest.raises(ValueError, match="Unsupported"):
        read_capture_file(path)

def test_invalid_capture_header(tmp_path):
    path = tmp_path / "invalid.pcap"
    path.write_bytes(b"\xd4\xc3\xb2\xa1")

    with pytest.raises(ValueError, match="Unable to read"):
        read_capture_file(path)