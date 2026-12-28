"""Rule-based network threat detection."""
from collections import defaultdict
from datetime import datetime, timezone

def detect_port_scan(
    packets: list[dict],
    threshold: int = 10,
    window_seconds: int = 10
) -> list[dict]:
    """Detect potential TCP port scans."""

    if type(threshold) is not int or threshold < 2:
        raise ValueError(
            "Threshold must be an integer greater than 1."
        )

    if type(window_seconds) is not int or window_seconds <= 0:
        raise ValueError(
            "Window size must be a positive integer."
        )

    groups = defaultdict(set)
    alerts = []

    for packet in packets:
        if packet["protocol"] != "TCP":
            continue

        flags = packet["tcp_flags"] or ""

        if "S" not in flags or "A" in flags:
            continue

        destination_port = packet["dst_port"]

        if destination_port is None:
            continue

        timestamp = datetime.fromisoformat(packet["timestamp"])

        if timestamp.utcoffset() is None:
            raise ValueError("Packet timestamp must include a timezone.")

        window_start = int(
            timestamp.timestamp() // window_seconds
        ) * window_seconds

        key = (
            packet["src_ip"],
            packet["dst_ip"],
            window_start
        )

        groups[key].add(destination_port)

    for (src_ip, dst_ip, window_start), ports in groups.items():
        if len(ports) >= threshold:
            alerts.append({
                "rule_id": "NS-001",
                "type": "Potential TCP Port Scan",
                "severity": "MEDIUM",
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "window_start": datetime.fromtimestamp(
                    window_start,
                    tz=timezone.utc
                ).isoformat(),
                "window_seconds": window_seconds,
                "distinct_ports": len(ports),
                "destination_ports": sorted(ports),
                "threshold": threshold
            })

    return alerts

def detect_traffic_burst(
    packets: list[dict],
    threshold: int = 100,
    window_seconds: int = 1,
) -> list[dict]:
    """Detect potential traffic bursts from individual source IPs."""
    if type(threshold) is not int or threshold < 2:
        raise ValueError("Threshold must be an integer greater than 1.")

    if type(window_seconds) is not int or window_seconds <= 0:
        raise ValueError("Window size must be a positive integer.")

    groups = defaultdict(int)
    alerts = []

    for packet in packets:
        timestamp = datetime.fromisoformat(packet["timestamp"])

        if timestamp.utcoffset() is None:
            raise ValueError("Packet timestamps must include a timezone.")

        window_start = (
            int(timestamp.timestamp() // window_seconds)
            * window_seconds
        )

        key = (packet["src_ip"], window_start)

        groups[key] += 1

    for (src_ip, window_start), packet_count in groups.items():
        if packet_count >= threshold:
            alerts.append({
                "rule_id": "NS-002",
                "type": "Potential Traffic Burst",
                "severity": "LOW",
                "src_ip": src_ip,
                "window_start": datetime.fromtimestamp(
                    window_start, tz=timezone.utc
                ).isoformat(),
                "window_seconds": window_seconds,
                "packet_count": packet_count,
                "threshold": threshold,
            })

    return alerts

def detect_host_sweep(
    packets: list[dict],
    threshold: int = 10,
    window_seconds: int = 10,
) -> list[dict]:
    """Detect potential horizontal TCP port scans."""

    if type(threshold) is not int or threshold < 2:
        raise ValueError("Threshold must be an integer greater than 1.")

    if type(window_seconds) is not int or window_seconds <= 0:
        raise ValueError("Window size must be a positive integer.")

    groups = defaultdict(set)
    alerts = []

    for packet in packets:
        if packet["protocol"] != "TCP":
            continue

        flags = packet["tcp_flags"] or ""

        if "S" not in flags or "A" in flags:
            continue

        destination_port = packet["dst_port"]

        if destination_port is None:
            continue

        timestamp = datetime.fromisoformat(packet["timestamp"])

        if timestamp.utcoffset() is None:
            raise ValueError("Packet timestamps must include a timezone.")

        window_start = (
            int(timestamp.timestamp() // window_seconds)
            * window_seconds
        )

        key = (
            packet["src_ip"],
            destination_port,
            window_start,
        )

        groups[key].add(packet["dst_ip"])

    for (src_ip, dst_port, window_start), hosts in groups.items():
        if len(hosts) >= threshold:
            alerts.append({
                "rule_id": "NS-003",
                "type": "Potential TCP Host Sweep",
                "severity": "MEDIUM",
                "src_ip": src_ip,
                "dst_port": dst_port,
                "window_start": datetime.fromtimestamp(
                    window_start, tz=timezone.utc
                ).isoformat(),
                "window_seconds": window_seconds,
                "distinct_hosts": len(hosts),
                "destination_ips": sorted(hosts),
                "threshold": threshold,
            })

    return alerts

def detect_threats(packets: list[dict]) -> list[dict]:
    """Run all imported threat detection rules."""

    return (
        detect_port_scan(packets)
        + detect_traffic_burst(packets)
        + detect_host_sweep(packets)
    )

def filter_alerts(
    alerts: list[dict],
    *,
    severities: list[str] | None = None,
    rule_ids: list[str] | None = None,
    source_ips: list[str] | None = None,
) -> list[dict]:
    """Filter alerts without modifying detection results."""

    severities = set(severities or [])
    rule_ids = set(rule_ids or [])
    source_ips = set(source_ips or [])

    return [
        alert
        for alert in alerts
        if (
            (
                not severities
                or alert["severity"] in severities
            )
            and (
                not rule_ids
                or alert["rule_id"] in rule_ids
            )
            and (
                not source_ips
                or alert["src_ip"] in source_ips
            )
        )
    ]