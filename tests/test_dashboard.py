"""Tests for the interactive NetSentinel dashboard."""
from pathlib import Path
import pytest
from scapy.all import Ether, IP, ICMP, TCP, ARP, Raw
from scapy.utils import wrpcap, wrpcapng
pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest
from copy import deepcopy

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

@pytest.mark.parametrize(
    "destinations, ports, rule_id, evidence_key, expected",
    [
        (
            ["192.0.2.20"] * 12,
            list(range(20, 32)),
            "NS-001",
            "distinct_ports",
            12,
        ),
        (
            ["192.0.2.20"] * 100,
            [443] * 100,
            "NS-002",
            "packet_count",
            100,
        ),
        (
            [
                f"192.0.2.{i}"
                for i in range(20, 32)
            ],
            [443] * 12,
            "NS-003",
            "distinct_hosts",
            12,
        ),
    ],
)

def test_dashboard_rule_based_detection(
    app,
    tmp_path,
    destinations,
    ports,
    rule_id,
    evidence_key,
    expected,
):
    packets = []

    for destination, port in zip(
        destinations, ports
    ):
        packet = (
            Ether()
            / IP(
                src="192.0.2.10",
                dst=destination,
            )
            / TCP(
                sport=49152,
                dport=port,
                flags="S",
            )
        )

        packet.time = 1704067200.0

        packets.append(packet)

    path = tmp_path / "detection.pcap"

    wrpcap(str(path), packets)

    upload_capture(
        app,
        path.name,
        path.read_bytes(),
    )

    analyze_capture(app)

    assert not app.exception
    assert not app.error

    alerts = app.session_state[
        "capture_result"
    ]["alerts"]

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == rule_id
    assert alerts[0][evidence_key] == expected

    assert any(
        rule_id in element.value
        for element in app.markdown
    )

    assert any(
        element.value == "## :orange[1]"
        for element in app.markdown
    )

def test_dashboard_detection_independent_of_filters(
    app,
    tmp_path,
):
    packets = []

    for port in range(20, 32):
        packet = (
            Ether()
            / IP(
                src="192.0.2.10",
                dst="192.0.2.20",
            )
            / TCP(
                sport=49152,
                dport=port,
                flags="S",
            )
        )

        packet.time = 1704067200.0

        packets.append(packet)

    normal_packet = (
        Ether()
        / IP(
            src="192.0.2.11",
            dst="192.0.2.20",
        )
        / TCP(
            sport=49152,
            dport=443,
            flags="S",
        )
    )

    normal_packet.time = 1704067200.0

    packets.append(normal_packet)

    path = tmp_path / "filters-detection.pcap"

    wrpcap(str(path), packets)

    upload_capture(
        app,
        path.name,
        path.read_bytes(),
    )

    analyze_capture(app)

    original_alerts = app.session_state[
        "capture_result"
    ]["alerts"]

    assert len(original_alerts) == 1

    app.multiselect(
        key="filter_destination_ports"
    ).set_value([22]).run()

    assert not app.exception
    assert len(app.dataframe[0].value) == 1

    assert app.session_state[
        "capture_result"
    ]["alerts"] == original_alerts

    app.multiselect(
        key="filter_source_ips"
    ).set_value(["192.0.2.11"]).run()

    assert not app.exception
    assert len(app.dataframe) == 0

    assert app.session_state[
        "capture_result"
    ]["alerts"] == original_alerts

    assert any(
        element.value == "## :orange[1]"
        for element in app.markdown
    )

    assert any(
        "NS-001" in element.value
        for element in app.markdown
    )

def test_dashboard_no_threats(
    app,
    synthetic_packets,
    tmp_path,
):
    path = tmp_path / "normal.pcap"

    wrpcap(str(path), synthetic_packets)

    upload_capture(
        app,
        path.name,
        path.read_bytes(),
    )

    analyze_capture(app)

    assert not app.exception
    assert not app.error

    assert app.session_state[
        "capture_result"
    ]["alerts"] == []

    assert any(
        element.value == "## :green[0]"
        for element in app.markdown
    )

    assert any(
        info.value == (
            "No suspicious patterns detected."
        )
        for info in app.info
    )

def make_ml_capture(
    path,
    template,
    window_counts,
    start_time,
):
    """Generate a synthetic behavioral capture."""

    packets = []

    for window, count in enumerate(window_counts):

        for index in range(count):

            packet = template.copy()

            packet[TCP].dport = 443 + index

            packet.time = (
                start_time
                + window * 10
                + index / 10
            )

            packets.append(packet)

    wrpcap(str(path), packets)

    return path

@pytest.fixture
def dashboard_ml_baseline(
    tmp_path,
    synthetic_packets,
):
    return make_ml_capture(
        tmp_path / "ml-baseline.pcap",
        synthetic_packets[0],
        [2] * 32 + [1] * 4 + [3] * 4,
        1704066600,
    )

def upload_baseline(app, name, content):

    app.file_uploader(
        key="baseline_file"
    ).set_value(
        (name, content, "application/octet-stream")
    )

    app.run()

def run_ml_analysis(app):

    app.button(
        key="run_ml_analysis"
    ).click().run()

def test_dashboard_ml_integration(
    app,
    tmp_path,
    synthetic_packets,
    dashboard_ml_baseline,
):
    target = make_ml_capture(
        tmp_path / "ml-target.pcap",
        synthetic_packets[0],
        [12, 2, 1],
        1704067200,
    )

    upload_capture(
        app,
        target.name,
        target.read_bytes(),
    )

    analyze_capture(app)

    upload_baseline(
        app,
        dashboard_ml_baseline.name,
        dashboard_ml_baseline.read_bytes(),
    )

    run_ml_analysis(app)

    assert not app.exception
    assert not app.error

    analysis = deepcopy(
        app.session_state["anomaly_analysis"]
    )

    assert analysis["model"] == "IsolationForest"
    assert analysis["baseline_windows"] == 40
    assert analysis["baseline"]["ip_packets"] == 80
    assert analysis["scored_windows"] == 3
    assert analysis["anomaly_count"] == 2

    assert len(analysis["results"]) == 3

    assert analysis["anomaly_count"] == sum(
        result["is_anomaly"]
        for result in analysis["results"]
    )

    assert "synthetic_private_payload" not in str(
        analysis
    )

    assert any(
        "Decision Score Distribution" == item.value
        for item in app.subheader
    )

    assert any(
        "Anomaly Details" == item.value
        for item in app.subheader
    )

    app.selectbox(
        key="ml_anomaly_index"
    ).set_value(1).run()

    assert not app.exception

    anomalies = sorted(
        [
            result
            for result in analysis["results"]
            if result["is_anomaly"]
        ],
        key=lambda result: result["decision_score"],
    )

    selected_score = anomalies[1]["decision_score"]

    assert any(
        item.value == f"## :red[{selected_score:.6f}]"
        for item in app.markdown
    )

    app.multiselect(
        key="filter_destination_ports"
    ).set_value([443]).run()

    assert not app.exception

    assert app.session_state[
        "anomaly_analysis"
    ] == analysis

def test_dashboard_ml_no_anomalies(
    app,
    tmp_path,
    synthetic_packets,
    dashboard_ml_baseline,
):
    target = make_ml_capture(
        tmp_path / "normal-target.pcap",
        synthetic_packets[0],
        [2],
        1704067200,
    )

    upload_capture(
        app,
        target.name,
        target.read_bytes(),
    )

    analyze_capture(app)

    upload_baseline(
        app,
        dashboard_ml_baseline.name,
        dashboard_ml_baseline.read_bytes(),
    )

    run_ml_analysis(app)

    assert not app.exception

    analysis = app.session_state[
        "anomaly_analysis"
    ]

    assert analysis["scored_windows"] == 1
    assert analysis["anomaly_count"] == 0

    assert any(
        item.value == (
            "No anomalous behavioral windows detected."
        )
        for item in app.info
    )

@pytest.mark.parametrize(
    "scenario, expected_error",
    [
        ("duplicate", "must have different content"),
        ("invalid", "Unable to process the baseline"),
        ("insufficient", "Baseline must contain between"),
        ("identical_features", "varied behavioral observations"),
    ],
)
def test_dashboard_ml_invalid_baseline(
    app,
    tmp_path,
    synthetic_packets,
    scenario,
    expected_error,
):
    target = make_ml_capture(
        tmp_path / "target.pcap",
        synthetic_packets[0],
        [12],
        1704067200,
    )

    upload_capture(
        app,
        target.name,
        target.read_bytes(),
    )

    analyze_capture(app)

    if scenario == "duplicate":

        content = target.read_bytes()

    elif scenario == "invalid":

        content = b"not a capture file"

    else:

        counts = (
            [2] * 40
            if scenario == "identical_features"
            else [2]
        )

        baseline = make_ml_capture(
            tmp_path / "invalid-baseline.pcap",
            synthetic_packets[0],
            counts,
            1704066600,
        )

        content = baseline.read_bytes()

    upload_baseline(
        app,
        "reference.pcap",
        content,
    )

    run_ml_analysis(app)

    assert not app.exception

    assert any(
        expected_error in error.value
        for error in app.error
    )

    assert "anomaly_analysis" not in app.session_state

    assert len(
        app.session_state["capture_result"]["alerts"]
    ) == 1

@pytest.mark.parametrize(
    "action",
    [
        "remove_baseline",
        "replace_baseline",
        "replace_target",
        "change_packet_limit",
    ],
)
def test_dashboard_ml_state_reset(
    app,
    tmp_path,
    synthetic_packets,
    dashboard_ml_baseline,
    action,
):
    target = make_ml_capture(
        tmp_path / "target.pcap",
        synthetic_packets[0],
        [12],
        1704067200,
    )

    upload_capture(
        app,
        target.name,
        target.read_bytes(),
    )

    analyze_capture(app)

    upload_baseline(
        app,
        dashboard_ml_baseline.name,
        dashboard_ml_baseline.read_bytes(),
    )

    run_ml_analysis(app)

    assert not app.exception
    assert "anomaly_analysis" in app.session_state

    if action == "remove_baseline":

        app.file_uploader(
            key="baseline_file"
        ).clear()

        app.run()

    elif action == "replace_baseline":

        upload_baseline(
            app,
            "replacement.pcap",
            target.read_bytes(),
        )

    elif action == "replace_target":

        upload_capture(
            app,
            "new-target.pcap",
            dashboard_ml_baseline.read_bytes(),
        )

    elif action == "change_packet_limit":

        app.number_input(
            key="packet_limit"
        ).set_value(500).run()

    assert not app.exception

    assert "anomaly_analysis" not in app.session_state

    assert "ml_anomaly_index" not in app.session_state

@pytest.fixture
def alert_filter_capture(tmp_path):
    packets = []

    def add_packet(src, dst, port):
        packet = (
            Ether(
                src="02:00:00:00:00:01",
                dst="02:00:00:00:00:02",
            )
            / IP(src=src, dst=dst)
            / TCP(
                sport=49152,
                dport=port,
                flags="S",
            )
        )

        packet.time = 1704067200.0

        packets.append(packet)

    for port in range(20, 32):
        add_packet(
            "192.0.2.10",
            "192.0.2.20",
            port,
        )

    for _ in range(100):
        add_packet(
            "192.0.2.11",
            "192.0.2.20",
            443,
        )

    for host in range(20, 32):
        add_packet(
            "192.0.2.12",
            f"192.0.2.{host}",
            443,
        )

    path = tmp_path / "alert-filters.pcap"

    wrpcap(str(path), packets)

    return path

def test_dashboard_alert_filters(
    app,
    alert_filter_capture,
):
    upload_capture(
        app,
        alert_filter_capture.name,
        alert_filter_capture.read_bytes(),
    )

    analyze_capture(app)

    assert not app.exception

    original_alerts = deepcopy(
        app.session_state["capture_result"]["alerts"]
    )

    assert len(original_alerts) == 3

    assert any(
        item.value == "Showing 3 of 3 alerts."
        for item in app.caption
    )

    app.multiselect(
        key="alert_filter_severities"
    ).set_value(["LOW"]).run()

    assert not app.exception

    assert any(
        item.value == "Showing 1 of 3 alerts."
        for item in app.caption
    )

    assert any(
        "**NS-002**" in item.value
        for item in app.markdown
    )

    assert not any(
        "**NS-001**" in item.value
        for item in app.markdown
    )

    app.multiselect(
        key="alert_filter_rules"
    ).set_value(["NS-001"]).run()

    assert not app.exception

    assert any(
        item.value == "Showing 0 of 3 alerts."
        for item in app.caption
    )

    assert any(
        item.value == (
            "No alerts match the selected filters."
        )
        for item in app.info
    )

    app.button(
        key="clear_alert_filters"
    ).click().run()

    assert not app.exception

    assert any(
        item.value == "Showing 3 of 3 alerts."
        for item in app.caption
    )

    app.multiselect(
        key="alert_filter_source_ips"
    ).set_value(["192.0.2.10"]).run()

    assert not app.exception

    assert any(
        "**NS-001**" in item.value
        for item in app.markdown
    )

    assert app.session_state[
        "capture_result"
    ]["alerts"] == original_alerts

    assert len(app.dataframe[0].value) == 124

def test_dashboard_alert_filters_reset(
    app,
    alert_filter_capture,
    synthetic_packets,
    tmp_path,
):
    upload_capture(
        app,
        alert_filter_capture.name,
        alert_filter_capture.read_bytes(),
    )

    analyze_capture(app)

    app.multiselect(
        key="alert_filter_severities"
    ).set_value(["LOW"]).run()

    packets = []

    for port in range(20, 32):
        packet = synthetic_packets[0].copy()
        packet[TCP].dport = port
        packets.append(packet)

    new_capture = tmp_path / "replacement.pcap"

    wrpcap(str(new_capture), packets)

    upload_capture(
        app,
        new_capture.name,
        new_capture.read_bytes(),
    )

    analyze_capture(app)

    assert not app.exception

    for key in (
        "alert_filter_severities",
        "alert_filter_rules",
        "alert_filter_source_ips",
    ):
        assert app.multiselect(key=key).value == []

    assert any(
        item.value == "Showing 1 of 1 alerts."
        for item in app.caption
    )

def test_dashboard_report_export(
    app,
    alert_filter_capture,
):
    upload_capture(
        app,
        alert_filter_capture.name,
        alert_filter_capture.read_bytes(),
    )

    analyze_capture(app)

    assert not app.exception

    report = deepcopy(
        app.session_state["investigation_report"]
    )

    assert report["schema_version"] == 1
    assert report["summary"]["total_packets"] == 124
    assert report["summary"]["ip_packets"] == 124
    assert report["alert_count"] == 3

    assert "anomaly_analysis" not in report
    assert report["run_id"]
    assert report["generated_at"]

    assert len(app.get("download_button")) == 1

    app.multiselect(
        key="alert_filter_severities"
    ).set_value(["LOW"]).run()

    app.multiselect(
        key="filter_destination_ports"
    ).set_value([443]).run()

    assert not app.exception

    assert app.session_state[
        "investigation_report"
    ] == report

@pytest.mark.parametrize(
    "action",
    ["remove", "invalid"],
)
def test_dashboard_hybrid_report(
    app,
    tmp_path,
    synthetic_packets,
    dashboard_ml_baseline,
    action,
):
    target = make_ml_capture(
        tmp_path / "hybrid-target.pcap",
        synthetic_packets[0],
        [12],
        1704067200,
    )

    upload_capture(
        app,
        target.name,
        target.read_bytes(),
    )

    analyze_capture(app)

    report = deepcopy(
        app.session_state["investigation_report"]
    )

    assert report["schema_version"] == 1

    upload_baseline(
        app,
        dashboard_ml_baseline.name,
        dashboard_ml_baseline.read_bytes(),
    )

    run_ml_analysis(app)

    assert not app.exception

    hybrid = deepcopy(
        app.session_state["investigation_report"]
    )

    assert hybrid["schema_version"] == 2
    assert hybrid["run_id"] == report["run_id"]
    assert hybrid["alert_count"] == 1

    assert hybrid[
        "anomaly_analysis"
    ]["baseline_windows"] == 40

    assert hybrid[
        "anomaly_analysis"
    ]["anomaly_count"] == 1

    assert "synthetic_private_payload" not in str(
        hybrid
    )

    if action == "remove":

        app.file_uploader(
            key="baseline_file"
        ).clear()

        app.run()

    else:

        upload_baseline(
            app,
            "invalid-baseline.pcap",
            b"invalid capture",
        )

        run_ml_analysis(app)

    assert not app.exception

    updated = app.session_state[
        "investigation_report"
    ]

    assert updated["schema_version"] == 1
    assert updated["run_id"] == report["run_id"]

    assert "anomaly_analysis" not in updated

def test_dashboard_report_non_ip_capture(
    app,
    tmp_path,
    synthetic_packets,
):
    path = tmp_path / "non-ip.pcap"

    wrpcap(str(path), [synthetic_packets[1]])

    upload_capture(
        app,
        path.name,
        path.read_bytes(),
    )

    analyze_capture(app)

    assert not app.exception

    report = app.session_state[
        "investigation_report"
    ]

    assert report["schema_version"] == 1
    assert report["summary"]["total_packets"] == 1
    assert report["summary"]["ip_packets"] == 0
    assert report["summary"]["non_ip_packets"] == 1
    assert report["alert_count"] == 0

    assert len(app.get("download_button")) == 1

def test_dashboard_report_reset(
    app,
    tmp_path,
    synthetic_packets,
):
    path = tmp_path / "first.pcap"

    wrpcap(str(path), synthetic_packets)

    upload_capture(
        app,
        path.name,
        path.read_bytes(),
    )

    analyze_capture(app)

    original_id = app.session_state[
        "investigation_report"
    ]["run_id"]

    replacement = tmp_path / "second.pcap"

    wrpcap(
        str(replacement),
        [synthetic_packets[0]],
    )

    upload_capture(
        app,
        replacement.name,
        replacement.read_bytes(),
    )

    assert "investigation_report" not in app.session_state

    analyze_capture(app)

    assert not app.exception

    report = app.session_state[
        "investigation_report"
    ]

    assert report["run_id"] != original_id
    assert report["source"]["name"] == "second.pcap"
    assert report["summary"]["total_packets"] == 1

def test_dashboard_navigation_layout(
    app,
    tmp_path,
    synthetic_packets,
):
    path = tmp_path / "navigation.pcap"

    wrpcap(str(path), synthetic_packets)

    upload_capture(
        app,
        path.name,
        path.read_bytes(),
    )

    analyze_capture(app)

    assert not app.exception
    assert not app.error

    assert [tab.label for tab in app.tabs] == [
        "Overview",
        "Threat Detection",
        "Packet Explorer",
        "Reports",
    ]

    overview, detection, packets, reports = app.tabs

    overview_headers = {
        item.value for item in overview.subheader
    }

    assert {
        "Traffic Overview",
        "Protocol Distribution",
        "Top Source Endpoints",
        "Top Destination Endpoints",
        "Top Destination Ports",
        "Traffic Timeline",
    }.issubset(overview_headers)

    detection_headers = {
        item.value for item in detection.subheader
    }

    assert {
        "Rule-Based Threat Detection",
        "ML Anomaly Detection",
    }.issubset(detection_headers)

    assert any(
        item.value == "Packet Metadata"
        for item in packets.subheader
    )

    assert len(packets.dataframe) == 1
    assert not overview.dataframe

    assert any(
        item.value == "Investigation Report"
        for item in reports.subheader
    )

def test_dashboard_sidebar_controls(
    app,
    tmp_path,
    synthetic_packets,
):
    path = tmp_path / "sidebar.pcap"

    wrpcap(str(path), synthetic_packets)

    upload_capture(
        app,
        path.name,
        path.read_bytes(),
    )

    analyze_capture(app)

    assert not app.exception

    assert app.sidebar.file_uploader(
        key="capture_file"
    ).key == "capture_file"

    assert app.sidebar.number_input(
        key="packet_limit"
    ).value == 1000

    assert app.sidebar.button(
        key="analyze_capture"
    ).label == "Analyze capture"

    expected_filters = {
        "filter_protocols",
        "filter_source_ips",
        "filter_destination_ips",
        "filter_destination_ports",
    }

    sidebar_filters = {
        widget.key
        for widget in app.sidebar.multiselect
    }

    assert expected_filters.issubset(
        sidebar_filters
    )

    assert app.sidebar.button(
        key="clear_traffic_filters"
    ).label == "Clear filters"

    detection = app.tabs[1]

    assert detection.file_uploader(
        key="baseline_file"
    ).key == "baseline_file"

