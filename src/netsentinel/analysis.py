"""Network traffic analysis and statistical aggregation."""
from collections import Counter
from datetime import datetime, timedelta

FlowKey = tuple[str, str, int | None, int | None, int]

def count_protocols(packets: list[dict]) -> dict[str, int]:
    """Count packet observations by network protocol."""
    protocol_counts = {}

    for packet in packets:
        protocol = packet["protocol"]

        protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1

    return protocol_counts

def count_endpoints(packets: list[dict]) -> dict[str, dict[str, int]]:
    source_counts = Counter()
    destination_counts = Counter()

    for packet in packets:
        source_counts[packet["src_ip"]] += 1
        destination_counts[packet["dst_ip"]] += 1

    return {
        "source": dict(source_counts),
        "destination": dict(destination_counts)
    }

def top_endpoints(
        counts: dict[str, int],
        limit: int = 5
) -> list[tuple[str, int]]:
    """Return the most active endpoints by packet count."""
    return Counter(counts).most_common(limit)

def packet_size_statistics(
        packets: list[dict]
) -> dict[str, int | float | None]:
    """Aggregate captured bytes by a supported metadata field."""

    sizes = [packet["packet_size"] for packet in packets]

    total_bytes = sum(sizes)

    return {
        "total_bytes": total_bytes,
        "average_size": total_bytes / len(sizes) if sizes else None,
        "min_size": min(sizes) if sizes else None,
        "max_size": max(sizes) if sizes else None
    }

def traffic_volume_by(
        packets: list[dict],
        field: str
) -> dict[str, int]:
    """Aggregate captured bytes a supported metadata field."""

    allowed_fields = {"protocol", "src_ip", "dst_ip"}

    if field not in allowed_fields:
        raise ValueError("Unsupported traffic aggregation field.")

    byte_counts = Counter()

    for packet in packets:
        byte_counts[packet[field]] += packet["packet_size"]

    return dict(byte_counts)

def build_flow_key(packet: dict) -> FlowKey:
    """Build a directional flow key from packet metadata."""

    return (
        packet["src_ip"],
        packet["dst_ip"],
        packet["src_port"],
        packet["dst_port"],
        packet["protocol_number"]
    )

def aggregate_flows(
    packets: list[dict]
) -> dict[FlowKey, dict[str, int]]:
    """Aggregate packet counts and captured bytes by directional flow."""

    flows = {}

    for packet in packets:
        flow_key = build_flow_key(packet)

        if flow_key not in flows:
            flows[flow_key] = {
                "packet_count": 0,
                "total_bytes": 0
            }

        flows[flow_key]["packet_count"] += 1
        flows[flow_key]["total_bytes"] += packet["packet_size"]

    return flows

def aggregate_time_windows(
    packets: list[dict],
    window_seconds: int = 5
) -> dict[int, dict[str, int]]:
    """Aggregate packet observations into fixed time windows."""

    if type(window_seconds) is not int or window_seconds <= 0:
        raise ValueError("Window size must be a positive integer.")

    if not packets:
        return {}

    timestamps = [
        datetime.fromisoformat(packet["timestamp"])
        for packet in packets
    ]

    if any(ts.utcoffset() is None for ts in timestamps):
        raise ValueError("Packet timestamps must include a timezone.")

    start_time = min(timestamps)
    window_duration = timedelta(seconds=window_seconds)

    windows = {}

    for packet, timestamp in zip(packets, timestamps):
        elapsed = timestamp - start_time

        window_index = elapsed // window_duration
        window_start = window_index * window_seconds

        if window_start not in windows:
            windows[window_start] = {
                "packet_count": 0,
                "total_bytes": 0
            }

        windows[window_start]["packet_count"] += 1
        windows[window_start]["total_bytes"] += packet["packet_size"]

    return dict(sorted(windows.items()))

def count_destination_ports(
    packets: list[dict],
) -> dict[str, int]:
    """Count destination ports by transport protocol."""

    counts = Counter()

    for packet in packets:
        port = packet["dst_port"]

        if port is not None:
            key = f"{packet['protocol']}/{port}"
            counts[key] += 1

    return dict(counts) 

def filter_packets(
    packets: list[dict],
    *,
    protocols: list[str] | None = None,
    source_ips: list[str] | None = None,
    destination_ips: list[str] | None = None,
    destination_ports: list[int] | None = None,
) -> list[dict]:
    """Filter packet metadata without modifying the original records."""

    protocols = set(protocols or [])
    source_ips = set(source_ips or [])
    destination_ips = set(destination_ips or [])
    destination_ports = set(destination_ports or [])

    return [
        packet
        for packet in packets
        if (
            (not protocols or packet["protocol"] in protocols)
            and (
                not source_ips
                or packet["src_ip"] in source_ips
            )
            and (
                not destination_ips
                or packet["dst_ip"] in destination_ips
            )
            and (
                not destination_ports
                or packet["dst_port"] in destination_ports
            )
        )
    ]