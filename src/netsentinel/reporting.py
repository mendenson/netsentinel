"""Generate human-readable network traffic analysis reports."""

from netsentinel.analysis import (
    count_protocols,
    count_endpoints,
    top_endpoints,
    packet_size_statistics,
    traffic_volume_by,
    aggregate_flows,
    aggregate_time_windows
)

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