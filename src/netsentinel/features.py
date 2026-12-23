"""Feature extraction for network anomaly detection."""
from collections import defaultdict
from datetime import datetime, timezone
from netsentinel.analysis import packet_size_statistics

FEATURE_COLUMNS = (
    "packet_count",
    "unique_destination_ips",
    "unique_destination_ports",
    "syn_ratio",
    "average_packet_size",
)

def extract_window_features(
    packets: list[dict],
    window_seconds: int = 10,
) -> list[dict]:
    """Extract behavioral features per source IP and time window."""

    if type(window_seconds) is not int or window_seconds <= 0:
        raise ValueError("Window size must be a positive integer.")

    groups = defaultdict(list)

    for packet in packets:
        timestamp = datetime.fromisoformat(packet["timestamp"])

        if timestamp.utcoffset() is None:
            raise ValueError("Packet timestamps must include a timezone.")

        window_start = (
            int(timestamp.timestamp() // window_seconds)
            * window_seconds
        )

        key = (window_start, packet["src_ip"])

        groups[key].append(packet)

    features = []

    for (window_start, src_ip), group in sorted(groups.items()):

        packet_count = len(group)

        destination_ips = {
            packet["dst_ip"]
            for packet in group
        }

        destination_ports = {
            packet["dst_port"]
            for packet in group
            if packet["dst_port"] is not None
        }

        syn_count = 0

        for packet in group:
            flags = packet["tcp_flags"] or ""

            if (
                packet["protocol"] == "TCP"
                and "S" in flags
                and "A" not in flags
            ):
                syn_count += 1

        sizes = packet_size_statistics(group)

        features.append({
            "src_ip": src_ip,
            "window_start": datetime.fromtimestamp(
                window_start,
                tz=timezone.utc
            ).isoformat(),
            "window_seconds": window_seconds,
            "packet_count": packet_count,
            "unique_destination_ips": len(destination_ips),
            "unique_destination_ports": len(destination_ports),
            "syn_ratio": syn_count / packet_count,
            "average_packet_size": sizes["average_size"],
        })

    return features