"""Tests for the Flask-based NetSentinel dashboard."""
from netsentinel.capture import MAX_CAPTURE_FILE_SIZE
from netsentinel.dashboard_web import create_app
import pytest
from scapy.all import Ether, IP, TCP, ARP, Raw
from scapy.utils import wrpcap, wrpcapng

def test_dashboard_initial_page():
    app = create_app()

    with app.test_client() as client:
        response = client.get("/")

    assert response.status_code == 200
    assert b"NetSentinel" in response.data

def test_dashboard_security_configuration():
    app = create_app()

    assert app.config["DEBUG"] is False

    assert (
        app.config["MAX_CONTENT_LENGTH"]
        == MAX_CAPTURE_FILE_SIZE
    )

    assert app.config["TRUSTED_HOSTS"] == [
        "127.0.0.1",
        "localhost",
    ]

def test_dashboard_security_headers():
    app = create_app()

    with app.test_client() as client:
        response = client.get("/")

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Cache-Control"] == "no-store"

def test_dashboard_rejects_untrusted_host():
    app = create_app()

    with app.test_client() as client:
        response = client.get(
            "/",
            headers={"Host": "untrusted.example"},
        )

    assert response.status_code == 400

@pytest.fixture
def capture_packets():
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

@pytest.mark.parametrize(
    "writer, extension",
    [
        (wrpcap, "pcap"),
        (wrpcapng, "pcapng"),
    ],
)
def test_capture_api(
    tmp_path, capture_packets, writer, extension
):
    path = tmp_path / f"capture.{extension}"
    writer(str(path), capture_packets)

    app = create_app()

    with app.test_client() as client:
        response = client.post(
            "/api/capture",
            data=path.read_bytes(),
            content_type="application/octet-stream",
            headers={"Origin": "http://localhost"},
        )

    assert response.status_code == 200

    result = response.get_json()

    assert result["capture"]["total_packets"] == 2
    assert result["capture"]["ip_packets"] == 1
    assert result["capture"]["non_ip_packets"] == 1

    assert result["overview"]["protocol_distribution"] == {
        "TCP": 1
    }

    assert result["overview"]["directional_flows"] == 1
    assert result["overview"]["captured_ip_bytes"] == len(
        capture_packets[0]
    )

    assert b"synthetic_private_payload" not in response.data

def test_capture_api_packet_limit(tmp_path, capture_packets):
    path = tmp_path / "capture.pcap"
    wrpcap(str(path), capture_packets)

    app = create_app()

    with app.test_client() as client:
        response = client.post(
            "/api/capture?packet_limit=1",
            data=path.read_bytes(),
            content_type="application/octet-stream",
            headers={"Origin": "http://localhost"},
        )

    assert response.status_code == 200

    result = response.get_json()

    assert result["capture"]["total_packets"] == 1
    assert result["capture"]["packet_limit_reached"] is True

@pytest.mark.parametrize(
    "limit",
    ["0", "1001", "abc", "1.5"],
)

def test_capture_api_invalid_limit(limit):
    app = create_app()

    with app.test_client() as client:
        response = client.post(
            f"/api/capture?packet_limit={limit}",
            data=b"test",
            content_type="application/octet-stream",
            headers={"Origin": "http://localhost"},
        )

    assert response.status_code == 400

def test_capture_api_invalid_capture():
    app = create_app()

    with app.test_client() as client:
        response = client.post(
            "/api/capture",
            data=b"invalid capture",
            content_type="application/octet-stream",
            headers={"Origin": "http://localhost"},
        )

    assert response.status_code == 400

def test_capture_api_non_ip(tmp_path, capture_packets):
    path = tmp_path / "arp.pcap"
    wrpcap(str(path), [capture_packets[1]])

    app = create_app()

    with app.test_client() as client:
        response = client.post(
            "/api/capture",
            data=path.read_bytes(),
            content_type="application/octet-stream",
            headers={"Origin": "http://localhost"},
        )

    assert response.status_code == 200

    result = response.get_json()

    assert result["capture"]["ip_packets"] == 0
    assert result["capture"]["non_ip_packets"] == 1
    assert result["overview"]["protocol_distribution"] == {}

@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Origin": "http://untrusted.example"},
    ],
)
def test_capture_api_untrusted_origin(headers):
    app = create_app()

    with app.test_client() as client:
        response = client.post(
            "/api/capture",
            data=b"test",
            content_type="application/octet-stream",
            headers=headers,
        )

    assert response.status_code == 403


def test_capture_api_invalid_content_type():
    app = create_app()

    with app.test_client() as client:
        response = client.post(
            "/api/capture",
            data=b"test",
            content_type="text/plain",
            headers={"Origin": "http://localhost"},
        )

    assert response.status_code == 415


def test_capture_api_file_too_large():
    app = create_app()
    app.config["MAX_CONTENT_LENGTH"] = 16

    with app.test_client() as client:
        response = client.post(
            "/api/capture",
            data=b"x" * 17,
            content_type="application/octet-stream",
            headers={"Origin": "http://localhost"},
        )

    assert response.status_code == 413

def test_dashboard_frontend_resources():
    app = create_app()

    with app.test_client() as client:
        response = client.get("/")

    assert response.status_code == 200
    assert b"capture-form" in response.data
    assert b"protocol-chart" in response.data
    assert b"timeline-chart" in response.data
    assert b"/assets/plotly.js" in response.data
    assert b"/static/js/dashboard.js" in response.data


def test_dashboard_local_plotly():
    app = create_app()

    with app.test_client() as client:
        response = client.get("/assets/plotly.js")

    assert response.status_code == 200
    assert response.mimetype == "application/javascript"
    assert b"plotly.js" in response.data[:1000].lower()

@pytest.mark.parametrize(
    "path",
    [
        "/static/css/dashboard.css",
        "/static/js/dashboard.js",
    ],
)
def test_dashboard_static_assets(path):
    app = create_app()

    with app.test_client() as client:
        response = client.get(path)

    assert response.status_code == 200
    assert len(response.data) > 0

@pytest.fixture
def active_investigation(tmp_path, capture_packets):
    path = tmp_path / "capture.pcap"

    wrpcap(str(path), capture_packets)

    app = create_app()
    client = app.test_client()

    response = client.post(
        "/api/capture",
        data=path.read_bytes(),
        content_type="application/octet-stream",
        headers={"Origin": "http://localhost"},
    )

    assert response.status_code == 200

    result = response.get_json()

    return client, result["investigation_id"]

def test_overview_filters(active_investigation):
    client, investigation_id = active_investigation

    response = client.post(
        "/api/overview",
        json={"protocols": ["TCP"]},
        headers={
            "Origin": "http://localhost",
            "X-NetSentinel-Investigation": investigation_id,
        },
    )

    assert response.status_code == 200
    assert response.get_json()["filtered_ip_packets"] == 1

@pytest.mark.parametrize(
    "filters",
    [
        {"protocols": "TCP"},
        {"protocols": ["INVALID"]},
        {"destination_ports": [True]},
        {"unsupported": []},
        {"source_ips": ["unknown"]},
    ],
)
def test_overview_invalid_filters(
    active_investigation, filters
):
    client, investigation_id = active_investigation

    response = client.post(
        "/api/overview",
        json=filters,
        headers={
            "Origin": "http://localhost",
            "X-NetSentinel-Investigation": investigation_id,
        },
    )

    assert response.status_code == 400

def test_overview_invalid_investigation():
    app = create_app()

    with app.test_client() as client:
        response = client.post(
            "/api/overview",
            json={},
            headers={
                "Origin": "http://localhost",
                "X-NetSentinel-Investigation": "invalid",
            },
        )

    assert response.status_code == 404

def test_clear_investigation(active_investigation):
    client, investigation_id = active_investigation

    headers = {
        "Origin": "http://localhost",
        "X-NetSentinel-Investigation": investigation_id,
    }

    response = client.delete(
        "/api/investigation",
        headers=headers,
    )

    assert response.status_code == 204

    response = client.post(
        "/api/overview",
        json={},
        headers=headers,
    )

    assert response.status_code == 404

def test_dashboard_traffic_filter_controls():
    app = create_app()

    with app.test_client() as client:
        response = client.get("/")

    assert response.status_code == 200

    html = response.get_data(as_text=True)

    expected_elements = [
        'id="traffic-filters"',
        'id="filter-form"',
        'id="filter-protocols"',
        'id="filter-source-ips"',
        'id="filter-destination-ips"',
        'id="filter-destination-ports"',
        'id="apply-filters"',
        'id="clear-filters"',
        'id="clear-investigation"',
        'id="filter-summary"',
    ]

    for element in expected_elements:
        assert element in html

    assert "Traffic Filters" in html
    assert "Apply filters" in html
    assert "Clear filters" in html
    assert "Clear investigation" in html