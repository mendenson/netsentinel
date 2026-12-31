"""Tests for the Flask-based NetSentinel dashboard."""
from netsentinel.capture import MAX_CAPTURE_FILE_SIZE
from netsentinel.dashboard_web import create_app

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