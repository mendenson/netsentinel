"""Network traffic analysis and statistical aggregation."""
from collections import Counter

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