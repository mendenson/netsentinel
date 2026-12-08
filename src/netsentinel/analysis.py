"""Network traffic analysis and statistical aggregation."""

def count_protocols(packets: list[dict]) -> dict[str, int]:
    """Count packet observations by network protocol."""
    protocol_counts = {}

    for packet in packets:
        protocol = packet["protocol"]

        protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1

    return protocol_counts