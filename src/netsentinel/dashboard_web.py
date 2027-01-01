"""Flask-based dashboard for offline network investigations."""
import struct
from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    abort,
    Response
)
from plotly.offline import get_plotlyjs
from netsentinel.capture import (
    MAX_CAPTURE_FILE_SIZE,
    MAX_PACKET_COUNT,
)
from netsentinel.dashboard_service import (
    process_capture,
    build_traffic_overview,
    build_filter_options,
    filter_capture_records,
)
from netsentinel.investigation_store import InvestigationStore

def create_app() -> Flask:
    """Create and configure the NetSentinel web application."""
    app = Flask(__name__)

    app.config.update(
        DEBUG=False,
        MAX_CONTENT_LENGTH=MAX_CAPTURE_FILE_SIZE,
        TRUSTED_HOSTS=["127.0.0.1", "localhost"],
    )

    investigations = InvestigationStore()

    @app.get("/")
    def index():
        """Render the dashboard home page."""
        return render_template(
            "dashboard.html",
            max_file_size=MAX_CAPTURE_FILE_SIZE,
            max_packet_count=MAX_PACKET_COUNT,
        )

    @app.get("/assets/plotly.js")
    def plotly_script():
        """Serve the locally installed Plotly JavaScript bundle."""

        return Response(
            get_plotlyjs(),
            mimetype="application/javascript",
        )

    @app.post("/api/capture")
    def analyze_capture():
        """Analyze a binary capture uploaded by the local browser."""
        if request.headers.get("Origin") != request.host_url.rstrip("/"):
            return jsonify({
                "error": "Untrusted request origin."
            }), 403

        if request.mimetype != "application/octet-stream":
            return jsonify({
                "error": "Unsupported content type."
            }), 415

        if request.content_length is None:
            return jsonify({
                "error": "Content length is required."
            }), 411

        if request.content_length > app.config["MAX_CONTENT_LENGTH"]:
            abort(413)

        try:
            packet_limit = int(
                request.args.get("packet_limit", MAX_PACKET_COUNT)
            )

            if not 1 <= packet_limit <= MAX_PACKET_COUNT:
                raise ValueError

        except ValueError:
            return jsonify({
                "error": "Invalid packet processing limit."
            }), 400

        capture_data = request.get_data(cache=False)

        try:
            result = process_capture(
                capture_data,
                packet_limit,
            )

            records = result["records"]
            overview = build_traffic_overview(records)

        except (
            ValueError,
            OSError,
            EOFError,
            OverflowError,
            struct.error,
        ):
            return jsonify({
                "error": "Unable to process the capture file."
            }), 400

        total_packets = result["total_packets"]
        ip_packets = len(records)

        investigation_id = investigations.put(result)

        return jsonify({
            "investigation_id": investigation_id,

            "capture": {
                "total_packets": total_packets,
                "ip_packets": ip_packets,
                "non_ip_packets": total_packets - ip_packets,
                "packet_limit_reached": total_packets >= packet_limit,
            },

            "filter_options": build_filter_options(records),

            "overview": overview,
        })

    @app.post("/api/overview")
    def filtered_overview():
        """Return overview statistics for selected filters."""

        if request.headers.get("Origin") != request.host_url.rstrip("/"):
            return jsonify({
                "error": "Untrusted request origin."
            }), 403

        investigation_id = request.headers.get(
            "X-NetSentinel-Investigation",
            "",
        )

        result = investigations.get(investigation_id)

        if result is None:
            return jsonify({
                "error": "Investigation not found or expired."
            }), 404

        if request.mimetype != "application/json":
            return jsonify({
                "error": "Unsupported content type."
            }), 415

        request.max_content_length = 256 * 1024

        filters = request.get_json(silent=True)

        try:
            records = result["records"]

            filtered = filter_capture_records(
                records,
                filters,
            )

        except ValueError:
            return jsonify({
                "error": "Invalid traffic filters."
            }), 400

        return jsonify({
            "filtered_ip_packets": len(filtered),
            "total_ip_packets": len(records),
            "overview": build_traffic_overview(filtered),
        })

    @app.delete("/api/investigation")
    def clear_investigation():
        """Remove investigation metadata from memory."""

        if request.headers.get("Origin") != request.host_url.rstrip("/"):
            return jsonify({
                "error": "Untrusted request origin."
            }), 403

        investigation_id = request.headers.get(
            "X-NetSentinel-Investigation",
            "",
        )

        investigations.remove(investigation_id)

        return "", 204

    @app.errorhandler(413)
    def capture_too_large(error):
        return jsonify({
            "error": "Request exceeds the maximum allowed size."
        }), 413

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