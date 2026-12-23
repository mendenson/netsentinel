"""Interactive dashboard for offline network investigations."""
import struct
import streamlit as st
from netsentinel.detection import detect_threats
from netsentinel.capture import (
    MAX_PACKET_COUNT,
    MAX_CAPTURE_FILE_SIZE,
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
    filter_packets,
)

def clear_traffic_filters():
    """Reset every traffic filter."""

    for key in (
        "filter_protocols",
        "filter_source_ips",
        "filter_destination_ips",
        "filter_destination_ports",
    ):
        st.session_state[key] = []

def clear_capture_result():
    """Remove previous results and filters."""

    st.session_state.pop("capture_result", None)
    clear_traffic_filters()

def render_traffic_filters(
    records: list[dict],
) -> list[dict]:
    """Render widgets and return filtered packet metadata."""

    st.subheader("Traffic Filters")

    col1, col2 = st.columns(2)

    protocols = col1.multiselect(
        "Protocols",
        options=sorted({
            record["protocol"] for record in records
        }),
        key="filter_protocols",
    )

    source_ips = col2.multiselect(
        "Source IPs",
        options=sorted({
            record["src_ip"] for record in records
        }),
        key="filter_source_ips",
    )

    col3, col4 = st.columns(2)

    destination_ips = col3.multiselect(
        "Destination IPs",
        options=sorted({
            record["dst_ip"] for record in records
        }),
        key="filter_destination_ips",
    )

    destination_ports = col4.multiselect(
        "Destination ports",
        options=sorted({
            record["dst_port"]
            for record in records
            if record["dst_port"] is not None
        }),
        key="filter_destination_ports",
    )

    st.button(
        "Clear filters",
        key="clear_traffic_filters",
        on_click=clear_traffic_filters,
    )

    filtered_records = filter_packets(
        records,
        protocols=protocols,
        source_ips=source_ips,
        destination_ips=destination_ips,
        destination_ports=destination_ports,
    )

    st.caption(
        f"Showing {len(filtered_records)} "
        f"of {len(records)} IP packets."
    )

    return filtered_records

def render_traffic_overview(records: list[dict]):
    """Render interactive network traffic statistics."""
    sizes = packet_size_statistics(records)
    protocols = count_protocols(records)
    endpoints = count_endpoints(records)
    flows = aggregate_flows(records)

    st.subheader("Traffic Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Captured IP bytes",
        sizes["total_bytes"],
    )

    col2.metric(
        "Unique source IPs",
        len(endpoints["source"]),
    )

    col3.metric(
        "Unique destination IPs",
        len(endpoints["destination"]),
    )

    col4.metric(
        "Directional flows",
        len(flows),
    )

    # Protocol distribution
    st.subheader("Protocol Distribution")

    st.bar_chart(
        {
            "Protocol": list(protocols),
            "Packets": list(protocols.values()),
        },
        x="Protocol",
        y="Packets",
        color="#38BDF8",
        height=250,
    )

    # Endpoint rankings
    source_rank = top_endpoints(endpoints["source"])
    destination_rank = top_endpoints(
        endpoints["destination"]
    )

    source_col, destination_col = st.columns(2)

    with source_col:
        st.subheader("Top Source Endpoints")

        st.bar_chart(
            [
                {
                    "IP address": address,
                    "Packets": count,
                }
                for address, count in source_rank
            ],
            x="IP address",
            y="Packets",
            horizontal=True,
            sort="-Packets",
            color="#38BDF8",
            height=250,
        )

    with destination_col:
        st.subheader("Top Destination Endpoints")

        st.bar_chart(
            [
                {
                    "IP address": address,
                    "Packets": count,
                }
                for address, count in destination_rank
            ],
            x="IP address",
            y="Packets",
            horizontal=True,
            sort="-Packets",
            color="#14B8A6",
            height=250,
        )

    # Destination port distribution
    st.subheader("Top Destination Ports")

    port_counts = count_destination_ports(records)

    if port_counts:
        port_rank = top_endpoints(
            port_counts,
            limit=10,
        )

        st.bar_chart(
            [
                {
                    "Destination port": port,
                    "Packets": count,
                }
                for port, count in port_rank
            ],
            x="Destination port",
            y="Packets",
            horizontal=True,
            sort="-Packets",
            color="#818CF8",
            height=300,
        )
    else:
        st.info("No destination ports available.")

    # Time-window analysis
    st.subheader("Traffic Timeline")

    window_seconds = 5

    windows = aggregate_time_windows(
        records,
        window_seconds=window_seconds,
    )

    st.caption(
        "Five-second windows relative to the earliest "
        "displayed IP packet. Only occupied windows "
        "are shown."
    )

    st.bar_chart(
        [
            {
                "Window start (s)": start,
                "Packets": stats["packet_count"],
            }
            for start, stats in windows.items()
        ],
        x="Window start (s)",
        y="Packets",
        color="#38BDF8",
        height=250,
    )

def render_rule_based_detection(
    records: list[dict],
    alerts: list[dict],
):
    """Render rule-based threat detection results."""

    st.subheader("Rule-Based Threat Detection")

    st.caption(
        "Detection is performed on the complete "
        "processed capture, independently of traffic filters."
    )

    col1, col2 = st.columns(2)

    col1.caption("Packets inspected")
    col1.markdown(f"## {len(records)}")

    col2.caption("Alerts generated")

    if alerts:
        col2.markdown(f"## :orange[{len(alerts)}]")
    else:
        col2.markdown("## :green[0]")

    severity_colors = {
        "LOW": "blue",
        "MEDIUM": "orange",
        "HIGH": "red",
        "CRITICAL": "red",
    }

    if not alerts:
        st.info("No suspicious patterns detected.")

    for alert in alerts:
        severity = alert["severity"]
        rule_id = alert["rule_id"]
        alert_type = alert["type"]

        color = severity_colors.get(severity, "gray")

        with st.container(border=True):

            st.markdown(
                f":{color}-badge[{severity}] "
                f"**{rule_id}**"
            )

            st.markdown(f"#### {alert_type}")

            st.divider()

            fields = {
                "src_ip": "Source IP",
                "dst_ip": "Destination IP",
                "dst_port": "Destination port",
                "distinct_ports": "Distinct ports",
                "distinct_hosts": "Distinct hosts",
                "packet_count": "Packet count",
                "threshold": "Detection threshold",
                "window_seconds": "Window duration (s)",
                "window_start": "Window start (UTC)",
            }

            details = [
                (label, alert[key])
                for key, label in fields.items()
                if key in alert
            ]

            for index in range(0, len(details), 2):

                columns = st.columns(2)

                for column, (label, value) in zip(
                    columns,
                    details[index:index + 2],
                ):
                    column.caption(label)
                    column.text(str(value))

            if "destination_ports" in alert:
                st.divider()
                st.caption("Destination ports")

                ports = " ".join(
                    f":blue-badge[{port}]"
                    for port in alert["destination_ports"]
                )

                st.markdown(ports)

            if "destination_ips" in alert:
                st.divider()
                st.caption("Destination IPs")

                st.text(
                    ", ".join(
                        alert["destination_ips"]
                    )
                )

    st.caption(
        "Alerts indicate potential threats, "
        "not confirmed attacks."
    )

def main():
    """Render the NetSentinel dashboard."""
    st.set_page_config(
        page_title="NetSentinel",
        page_icon="🛡️",
        layout="wide",
    )

    st.title("NetSentinel")
    st.caption("Network Security Analysis Dashboard")

    st.header("Offline Investigation")

    uploaded_file = st.file_uploader(
        "Upload a capture file",
        type=["pcap", "pcapng"],
        accept_multiple_files=False,
        key="capture_file",
        on_change=clear_capture_result,
    )

    st.caption(
        f"Maximum file size: "
        f"{MAX_CAPTURE_FILE_SIZE // (1024 * 1024)} MB"
    )

    packet_limit = st.number_input(
        "Maximum packets to process",
        min_value=1,
        max_value=MAX_PACKET_COUNT,
        value=MAX_PACKET_COUNT,
        step=1,
        key="packet_limit",
        on_change=clear_capture_result,
    )

    analyze = st.button(
        "Analyze capture",
        type="primary",
        disabled=uploaded_file is None,
        key="analyze_capture",
    )

    if analyze and uploaded_file is not None:
        clear_capture_result()

        try:
            with st.spinner("Processing capture..."):
                total_packets, records = read_capture_bytes(
                    uploaded_file.getvalue(),
                    count=packet_limit,
                )
                alerts = detect_threats(records)

        except (
            ValueError,
            OSError,
            EOFError,
            OverflowError,
            struct.error,
        ):
            st.error(
                "Unable to process the capture file. "
                "Verify its format, size and integrity."
            )
            return

        st.session_state["capture_result"] = {
            "name": uploaded_file.name,
            "total_packets": total_packets,
            "records": records,
            "packet_limit": packet_limit,
            "alerts": alerts,
        }

    result = st.session_state.get("capture_result")

    if result is None:
        st.info("Choose a capture file and select Analyze capture.")
        return

    records = result["records"]
    total_packets = result["total_packets"]
    ip_packets = len(records)
    non_ip_packets = total_packets - ip_packets

    st.success("Capture processing completed.")

    st.text(f"Capture: {result['name']}")

    col1, col2, col3 = st.columns(3)

    col1.metric("Total packets", total_packets)
    col2.metric("IP packets", ip_packets)
    col3.metric("Non-IP packets", non_ip_packets)

    if total_packets >= result["packet_limit"]:
        st.warning(
            "Packet processing limit reached. "
            "Additional packets may exist in the capture."
        )

    if not records:
        st.info("No IP packets found in this capture.")
        return

    render_rule_based_detection(
        records,
        result["alerts"],
    )

    filtered_records = render_traffic_filters(records)

    if not filtered_records:
        st.info("No IP packets match the selected filters.")
        return

    render_traffic_overview(filtered_records)

    st.subheader("Packet Metadata")

    st.dataframe(
        filtered_records,
        hide_index=True,
    )

if __name__ == "__main__":
    main()