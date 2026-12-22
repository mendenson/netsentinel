"""Generate human-readable network traffic analysis reports."""
from datetime import datetime, timezone
from netsentinel.analysis import (
    count_protocols,
    count_endpoints,
    top_endpoints,
    packet_size_statistics,
    traffic_volume_by,
    aggregate_flows,
    aggregate_time_windows
)
from netsentinel.detection import detect_threats

def generate_analysis_report(packets: list[dict]) -> str:
    """Generate a consolidated traffic analysis report."""

    sizes = packet_size_statistics(packets)

    lines = [
        "NetSentinel - Traffic Analysis Report",
        "=" * 40,
        "",
        "GENERAL STATISTICS",
        f"Packets analyzed: {len(packets)}",
        f"Total captured bytes: {sizes['total_bytes']:,}"
    ]

    if not packets:
        lines.append("No IP packets available for analysis.")
        return "\n".join(lines)

    endpoints = count_endpoints(packets)
    flows = aggregate_flows(packets)

    lines.extend([
        f"Average packet size: {sizes['average_size']:.2f} bytes",
        f"Minimum packet size: {sizes['min_size']} bytes",
        f"Maximum packet size: {sizes['max_size']} bytes",
        f"Unique source IPs: {len(endpoints['source'])}",
        f"Unique destination IPs: {len(endpoints['destination'])}",
        f"Directional flows: {len(flows)}"
    ])

    protocol_counts = count_protocols(packets)
    protocol_bytes = traffic_volume_by(packets, "protocol")

    lines.extend([
        "",
        "PROTOCOL DISTRIBUTION"
    ])

    for protocol, count in top_endpoints(
        protocol_counts, len(protocol_counts)
    ):
        percentage = count / len(packets) * 100

        lines.append(
            f"{protocol}: {count} packets "
            f"({percentage:.1f}%) | "
            f"{protocol_bytes[protocol]:,} bytes"
        )

    for direction, field in (
        ("source", "src_ip"),
        ("destination", "dst_ip")
    ):
        endpoint_bytes = traffic_volume_by(packets, field)

        lines.extend([
            "",
            f"TOP {direction.upper()} ENDPOINTS"
        ])

        for address, count in top_endpoints(
            endpoints[direction]
        ):
            lines.append(
                f"{address}: {count} packets | "
                f"{endpoint_bytes[address]:,} bytes"
            )

    lines.extend([
        "",
        "TOP DIRECTIONAL FLOWS"
    ])

    ranked_flows = sorted(
        flows.items(),
        key=lambda item: item[1]["packet_count"],
        reverse=True
    )

    for flow_key, statistics in ranked_flows[:5]:

        src_ip, dst_ip, src_port, dst_port, protocol = flow_key

        source_port = src_port if src_port is not None else "N/A"
        destination_port = dst_port if dst_port is not None else "N/A"

        lines.append(
            f"{src_ip} (port {source_port}) -> "
            f"{dst_ip} (port {destination_port}) | "
            f"Protocol: {protocol} | "
            f"{statistics['packet_count']} packets | "
            f"{statistics['total_bytes']:,} bytes"
        )

    window_seconds = 5

    windows = aggregate_time_windows(
        packets, window_seconds
    )

    lines.extend([
        "",
        "TIME-WINDOW ANALYSIS",
        "Relative to the earliest analyzed packet."
    ])

    for start, statistics in windows.items():
        end = start + window_seconds

        lines.append(
            f"{start}-{end}s: "
            f"{statistics['packet_count']} packets | "
            f"{statistics['total_bytes']:,} bytes"
        )

    lines.extend([
        "",
        "Analysis complete."
    ])

    return "\n".join(lines)

def generate_detection_report(
    packets: list[dict],
    *,
    alerts: list[dict] | None = None,
) -> str:
    """Generate a human-readable threat detection report."""

    if alerts is None:
        alerts = detect_threats(packets)

    lines = [
        "NetSentinel - Threat Detection Report",
        "=" * 40,
        f"Packets inspected: {len(packets)}",
        f"Alerts generated: {len(alerts)}",
    ]

    if not packets:
        lines.append("No IP packets available for detection.")
        return "\n".join(lines)

    if not alerts:
        lines.append("No suspicious patterns detected.")
        return "\n".join(lines)

    for alert in alerts:
        lines.extend([
            "",
            f"[{alert['severity']}] {alert['rule_id']} - {alert['type']}",
            f"Source IP: {alert['src_ip']}",
            f"Window start: {alert['window_start']}",
            f"Window duration: {alert['window_seconds']} seconds",
            f"Threshold: {alert['threshold']}",
        ])

        evidence_fields = {
            "dst_ip": "Destination IP",
            "dst_port": "Destination port",
            "distinct_ports": "Distinct ports",
            "destination_ports": "Destination ports",
            "packet_count": "Packet count",
            "distinct_hosts": "Distinct hosts",
            "destination_ips": "Destination IPs",
        }

        for field, label in evidence_fields.items():
            if field in alert:
                value = alert[field]

                if isinstance(value, list):
                    value = ", ".join(map(str, value))

                lines.append(f"{label}: {value}")

    lines.extend([
        "",
        "Alerts indicate potential threats, not confirmed attacks."
    ])

    return "\n".join(lines)

def generate_investigation_report(
    packets: list[dict],
    alerts: list[dict],
    *,
    run_id: str,
    source_mode: str,
    source_name: str,
    packet_limit: int,
    total_packets: int,
    anomaly_analysis: dict | None = None,
) -> dict:
    """Build a structured network investigation report."""
    sizes = packet_size_statistics(packets)
    endpoints = count_endpoints(packets)

    report = {
        "schema_version": 2 if anomaly_analysis is not None else 1,
        "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": {
            "mode": source_mode,
            "name": source_name,
            "packet_limit": packet_limit,
            "packet_limit_reached": total_packets >= packet_limit,
        },
        "summary": {
            "total_packets": total_packets,
            "ip_packets": len(packets),
            "non_ip_packets": total_packets - len(packets),
            "total_ip_bytes": sizes["total_bytes"],
            "protocol_distribution": count_protocols(packets),
            "unique_source_ips": len(endpoints["source"]),
            "unique_destination_ips": len(endpoints["destination"]),
            "directional_flows": len(aggregate_flows(packets)),
        },
        "alert_count": len(alerts),
        "alerts": alerts,
        "limitations": [
            "Detection is heuristic-based.",
            "Alerts represent potential threats, not confirmed attacks.",
            "Results are limited to the packets processed.",
        ],
    }

    if anomaly_analysis is not None:
        report["anomaly_analysis"] = anomaly_analysis

        report["limitations"].append(
            "ML results depend on the quality and "
            "representativeness of the reference baseline."
        )

                    
    return report

def generate_anomaly_report(analysis: dict) -> str:
    """Generate a human-readable ML anomaly report."""
    lines = [
        "NetSentinel - ML Anomaly Detection Report",
        "=" * 40,
        f"Model: {analysis['model']}",
        f"Baseline windows: {analysis['baseline_windows']}",
        f"Window duration: {analysis['window_seconds']} seconds",
        f"Windows analyzed: {analysis['scored_windows']}",
        f"Anomalies detected: {analysis['anomaly_count']}",
    ]

    for result in analysis["results"]:
        if result["is_anomaly"]:
            lines.extend([
                "",
                "[ANOMALY] Unusual network behavior",
                f"Source IP: {result['src_ip']}",
                f"Window start: {result['window_start']}",
                f"Decision score: {result['decision_score']:.6f}",
            ])

    lines.extend([
        "",
        "Anomalies indicate deviations from the baseline, "
        "not confirmed attacks.",
    ])

    return "\n".join(lines)