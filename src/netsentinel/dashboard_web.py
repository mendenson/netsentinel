"""Flask-based dashboard for offline network investigations."""
from flask import Flask, render_template
from netsentinel.capture import MAX_CAPTURE_FILE_SIZE

def create_app() -> Flask:
    """Create and configure the NetSentinel web application."""

    app = Flask(__name__)

    app.config.update(
        DEBUG=False,
        MAX_CONTENT_LENGTH=MAX_CAPTURE_FILE_SIZE,
        TRUSTED_HOSTS=["127.0.0.1", "localhost"],
    )

    @app.get("/")
    def index():
        """Render the dashboard home page."""

        return render_template("dashboard.html")

    @app.after_request
    def security_headers(response):
        """Apply basic security and privacy headers."""

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"

        return response

    return app

def main():
    """Start the local dashboard development server."""

    app = create_app()

    app.run(
        host="127.0.0.1",
        port=8501,
        debug=False,
        use_reloader=False,
    )


if __name__ == "__main__":
    main()