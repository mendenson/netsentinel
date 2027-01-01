"""Services for offline dashboard investigations."""
from hashlib import sha256
from netsentinel.capture import (
    MAX_PACKET_COUNT,
    read_capture_bytes,
)
from netsentinel.analysis import (
    count_protocols,
    count_endpoints,
    top_endpoints,
    packet_size_statistics,
    aggregate_flows,
    aggregate_time_windows,
    count_destination_ports,
    filter_packets
)

def process_capture(
    data: bytes,
    packet_limit: int = MAX_PACKET_COUNT,
) -> dict:
    """Process an offline capture without retaining raw packets."""

    total_packets, records = read_capture_bytes(
        data,
        count=packet_limit,
    )

    return {
        "total_packets": total_packets,
        "records": records,
        "packet_limit": packet_limit,
        "capture_sha256": sha256(data).hexdigest(),
    }

def build_traffic_overview(records: list[dict]) -> dict:
    """Build serializable traffic statistics for the dashboard."""

    sizes = packet_size_statistics(records)
    endpoints = count_endpoints(records)
    flows = aggregate_flows(records)
    windows = aggregate_time_windows(
        records,
        window_seconds=5,
    )

    return {
        "captured_ip_bytes": sizes["total_bytes"],
        "unique_source_ips": len(endpoints["source"]),
        "unique_destination_ips": len(endpoints["destination"]),
        "directional_flows": len(flows),

        "protocol_distribution": count_protocols(records),

        "top_source_endpoints": top_endpoints(
            endpoints["source"]
        ),

        "top_destination_endpoints": top_endpoints(
            endpoints["destination"]
        ),

        "top_destination_ports": top_endpoints(
            count_destination_ports(records),
            limit=10,
        ),

        "traffic_timeline": [
            {
                "window_start": start,
                "packet_count": stats["packet_count"],
            }
            for start, stats in windows.items()
        ],
    }

def build_filter_options(records: list[dict]) -> dict:
    """Build available traffic filter values."""

    return {
        "protocols": sorted({
            record["protocol"]
            for record in records
        }),

        "source_ips": sorted({
            record["src_ip"]
            for record in records
        }),

        "destination_ips": sorted({
            record["dst_ip"]
            for record in records
        }),

        "destination_ports": sorted({
            record["dst_port"]
            for record in records
            if record["dst_port"] is not None
        }),
    }


def filter_capture_records(
    records: list[dict],
    filters: dict,
) -> list[dict]:
    """Validate filters and select matching packet metadata."""

    options = build_filter_options(records)

    if not isinstance(filters, dict):
        raise ValueError("Invalid traffic filters.")

    if set(filters) - set(options):
        raise ValueError("Unsupported traffic filter.")

    validated = {}

    for field, allowed_values in options.items():
        values = filters.get(field, [])

        if not isinstance(values, list):
            raise ValueError("Filter values must be lists.")

        if len(values) > MAX_PACKET_COUNT:
            raise ValueError("Too many filter values.")

        expected_type = (
            int if field == "destination_ports" else str
        )

        allowed = set(allowed_values)

        for value in values:
            if type(value) is not expected_type:
                raise ValueError("Invalid filter value type.")

            if value not in allowed:
                raise ValueError("Unknown filter value.")

        validated[field] = values

    return filter_packets(
        records,
        **validated,
    )