"""Tests for the interactive NetSentinel dashboard."""
from pathlib import Path
import pytest
from scapy.all import Ether, IP, ICMP, TCP, ARP, Raw
from scapy.utils import wrpcap, wrpcapng
pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest

DASHBOARD_PATH = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "netsentinel"
    / "dashboard.py"
)

@pytest.fixture
def synthetic_packets():
    packets = [
        Ether()
        / IP(src="192.0.2.10", dst="192.0.2.20")
        / TCP(sport=49152, dport=443, flags="S")
        / Raw(load=b"synthetic_private_payload"),

        Ether()
        / ARP(psrc="192.0.2.10", pdst="192.0.2.20"),
    ]

    for packet in packets:
        packet.time = 1704067200.0

    return packets

@pytest.fixture
def app():
    return AppTest.from_file(
        str(DASHBOARD_PATH),
        default_timeout=20,
    ).run()

def upload_capture(app, name, content):
    app.file_uploader(key="capture_file").set_value(
        (name, content, "application/octet-stream")
    )

    app.run()

def analyze_capture(app):
    app.button(key="analyze_capture").click().run()

def test_dashboard_initial_state(app):
    assert not app.exception
    assert app.title[0].value == "NetSentinel"
    assert len(app.metric) == 0
    assert len(app.info) == 1

@pytest.mark.parametrize(
    "writer, extension",
    [
        (wrpcap, "pcap"),
        (wrpcapng, "pcapng"),
    ],
)

def test_dashboard_capture_upload(
    app, tmp_path, synthetic_packets, writer, extension
):
    path = tmp_path / f"capture.{extension}"

    writer(str(path), synthetic_packets)

    upload_capture(app, path.name, path.read_bytes())
    analyze_capture(app)

    assert not app.exception
    assert not app.error

    assert [str(metric.value) for metric in app.metric] == [
        "2",
        "1",
        "1",
        str(len(synthetic_packets[0])),
        "1",
        "1",
        "1",
    ]

    records = app.session_state["capture_result"]["records"]

    assert len(records) == 1
    assert records[0]["protocol"] == "TCP"
    assert "synthetic_private_payload" not in str(records)

    assert len(app.dataframe) == 1

def test_dashboard_packet_limit(
    app, tmp_path, synthetic_packets
):
    path = tmp_path / "capture.pcap"
    wrpcap(str(path), synthetic_packets)

    upload_capture(app, path.name, path.read_bytes())
    analyze_capture(app)

    assert len(app.metric) == 7

    app.number_input(key="packet_limit").set_value(1).run()

    assert len(app.metric) == 0

    analyze_capture(app)

    assert not app.exception

    assert [str(metric.value) for metric in app.metric] == [
        "1",
        "1",
        "0",
        str(len(synthetic_packets[0])),
        "1",
        "1",
        "1",
    ]

    assert len(app.warning) == 1

def test_dashboard_invalid_capture(app):
    upload_capture(
        app,
        "invalid.pcap",
        b"not a capture file",
    )

    analyze_capture(app)

    assert not app.exception
    assert len(app.error) == 1
    assert "Unable to process" in app.error[0].value
    assert len(app.metric) == 0

def test_dashboard_non_ip_capture(
    app, tmp_path, synthetic_packets
):
    path = tmp_path / "arp.pcap"

    wrpcap(str(path), [synthetic_packets[1]])

    upload_capture(app, path.name, path.read_bytes())
    analyze_capture(app)

    assert not app.exception

    assert [str(metric.value) for metric in app.metric] == [
        "1", "0", "1"
    ]

    assert len(app.dataframe) == 0
    assert app.info[0].value == (
        "No IP packets found in this capture."
    )

def test_dashboard_remove_capture(
    app, tmp_path, synthetic_packets
):
    path = tmp_path / "capture.pcap"
    wrpcap(str(path), synthetic_packets)

    upload_capture(app, path.name, path.read_bytes())
    analyze_capture(app)

    assert len(app.metric) == 7

    app.file_uploader(key="capture_file").clear()
    app.run()

    assert not app.exception
    assert len(app.metric) == 0
    assert len(app.dataframe) == 0

def test_dashboard_replace_capture(
    app, tmp_path, synthetic_packets
):
    path = tmp_path / "capture.pcap"
    wrpcap(str(path), synthetic_packets)

    upload_capture(app, path.name, path.read_bytes())
    analyze_capture(app)

    assert len(app.metric) == 7

    upload_capture(
        app,
        "different.pcap",
        b"invalid capture",
    )

    assert not app.exception
    assert len(app.metric) == 0

    analyze_capture(app)

    assert len(app.error) == 1
    assert len(app.metric) == 0

def test_dashboard_traffic_filters(
    app,
    synthetic_packets,
    tmp_path,
):
    first = synthetic_packets[0]
    second = first.copy()

    second[IP].src = "192.0.2.11"
    second[TCP].dport = 80

    path = tmp_path / "filters.pcap"

    wrpcap(
        str(path),
        [first, second, synthetic_packets[1]],
    )

    upload_capture(app, path.name, path.read_bytes())
    analyze_capture(app)

    assert not app.exception

    assert [m.value for m in app.metric[:3]] == [
        "3", "2", "1"
    ]

    assert len(app.dataframe[0].value) == 2

    app.multiselect(
        key="filter_destination_ports"
    ).set_value([443]).run()

    assert not app.exception

    assert [m.value for m in app.metric[:3]] == [
        "3", "2", "1"
    ]

    assert app.dataframe[0].value[
        "dst_port"
    ].tolist() == [443]

    app.multiselect(
        key="filter_source_ips"
    ).set_value(["192.0.2.11"]).run()

    assert not app.exception
    assert len(app.metric) == 3
    assert len(app.dataframe) == 0

    assert any(
        info.value == (
            "No IP packets match the selected filters."
        )
        for info in app.info
    )

    app.button(
        key="clear_traffic_filters"
    ).click().run()

    assert not app.exception
    assert len(app.metric) == 7
    assert len(app.dataframe[0].value) == 2

    assert app.multiselect(
        key="filter_destination_ports"
    ).value == []

    assert app.multiselect(
        key="filter_source_ips"
    ).value == []

def test_dashboard_filters_reset_on_new_capture(
    app,
    synthetic_packets,
    tmp_path,
):
    first_path = tmp_path / "first.pcap"

    wrpcap(str(first_path), synthetic_packets)

    upload_capture(
        app,
        first_path.name,
        first_path.read_bytes(),
    )

    analyze_capture(app)

    app.multiselect(
        key="filter_destination_ports"
    ).set_value([443]).run()

    second = synthetic_packets[0].copy()
    second[TCP].dport = 8080

    second_path = tmp_path / "second.pcap"

    wrpcap(str(second_path), [second])

    upload_capture(
        app,
        second_path.name,
        second_path.read_bytes(),
    )

    analyze_capture(app)

    assert not app.exception

    assert app.multiselect(
        key="filter_destination_ports"
    ).value == []

    assert app.dataframe[0].value[
        "dst_port"
    ].tolist() == [8080]

def test_dashboard_capture_without_ports(
    app,
    tmp_path,
):
    packet = (
        Ether()
        / IP(
            src="192.0.2.10",
            dst="192.0.2.20",
        )
        / ICMP()
    )

    packet.time = 1704067200.0

    path = tmp_path / "icmp.pcap"

    wrpcap(str(path), [packet])

    upload_capture(app, path.name, path.read_bytes())
    analyze_capture(app)

    assert not app.exception

    assert len(app.dataframe[0].value) == 1

    assert any(
        info.value == "No destination ports available."
        for info in app.info
    )