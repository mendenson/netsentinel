"""Interactive dashboard for offline network investigations."""
import struct
import streamlit as st
import json
from netsentinel.detection import (
    detect_threats,
    filter_alerts,
)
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
from hashlib import sha256
from netsentinel.anomaly import (
    MIN_BASELINE_WINDOWS,
    analyze_behavior,
)
from uuid import uuid4
from netsentinel.reporting import (
    generate_investigation_report,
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

def clear_anomaly_result():
    """Remove previous machine learning results."""

    st.session_state.pop("anomaly_analysis", None)
    st.session_state.pop("ml_anomaly_index", None)
    st.session_state.pop("investigation_report", None)

def clear_alert_filters():
    """Reset all alert filters."""

    for key in (
        "alert_filter_severities",
        "alert_filter_rules",
        "alert_filter_source_ips",
    ):
        st.session_state[key] = []

def clear_capture_result():
    """Remove previous capture results and filters."""

    st.session_state.pop(
        "capture_result",
        None,
    )

    clear_anomaly_result()
    clear_traffic_filters()
    clear_alert_filters()

def render_traffic_filters(
    records: list[dict],
) -> list[dict]:
    """Render widgets and return filtered packet metadata."""
    st.subheader("Traffic Filters")

    protocols = st.multiselect(
        "Protocols",
        options=sorted({
            record["protocol"]
            for record in records
        }),
        key="filter_protocols",
    )

    source_ips = st.multiselect(
        "Source IPs",
        options=sorted({
            record["src_ip"]
            for record in records
        }),
        key="filter_source_ips",
    )

    destination_ips = st.multiselect(
        "Destination IPs",
        options=sorted({
            record["dst_ip"]
            for record in records
        }),
        key="filter_destination_ips",
    )

    destination_ports = st.multiselect(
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
        width="stretch",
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

    st.caption(
        "Traffic filters affect Overview and "
        "Packet Explorer only."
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
        border=True,
    )

    col2.metric(
        "Unique source IPs",
        len(endpoints["source"]),
        border=True,
    )

    col3.metric(
        "Unique destination IPs",
        len(endpoints["destination"]),
        border=True,
    )

    col4.metric(
        "Directional flows",
        len(flows),
        border=True,
    )

    # Protocol and destination port distribution
    protocol_col, ports_col = st.columns(
        2,
        gap="medium",
        border=True,
    )

    with protocol_col:
        st.subheader("Protocol Distribution")

        st.bar_chart(
            {
                "Protocol": list(protocols),
                "Packets": list(protocols.values()),
            },
            x="Protocol",
            y="Packets",
            color="#38BDF8",
            height=280,
        )

    with ports_col:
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
                height=280,
            )
        else:
            st.info("No destination ports available.")

    # Endpoint rankings
    source_rank = top_endpoints(endpoints["source"])

    destination_rank = top_endpoints(
        endpoints["destination"]
    )

    source_col, destination_col = st.columns(
        2,
        gap="medium",
        border=True,
    )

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
            height=220,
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
            height=220,
        )

    # Time-window analysis
    with st.container(border=True):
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
            height=200,
        )

def render_alert_filters(
    alerts: list[dict],
) -> list[dict]:
    """Render interactive alert filtering controls."""

    st.markdown("#### Alert Filters")

    col1, col2, col3 = st.columns(3)

    severities = col1.multiselect(
        "Severity",
        options=sorted({
            alert["severity"]
            for alert in alerts
        }),
        key="alert_filter_severities",
    )

    rule_ids = col2.multiselect(
        "Detection rule",
        options=sorted({
            alert["rule_id"]
            for alert in alerts
        }),
        key="alert_filter_rules",
    )

    source_ips = col3.multiselect(
        "Alert source IP",
        options=sorted({
            alert["src_ip"]
            for alert in alerts
        }),
        key="alert_filter_source_ips",
    )

    st.button(
        "Clear alert filters",
        key="clear_alert_filters",
        on_click=clear_alert_filters,
    )

    filtered_alerts = filter_alerts(
        alerts,
        severities=severities,
        rule_ids=rule_ids,
        source_ips=source_ips,
    )

    st.caption(
        f"Showing {len(filtered_alerts)} "
        f"of {len(alerts)} alerts."
    )

    return filtered_alerts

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

    visible_alerts = alerts

    if not alerts:
        st.info("No suspicious patterns detected.")

    else:
        visible_alerts = render_alert_filters(alerts)

        if not visible_alerts:
            st.info(
                "No alerts match the selected filters."
            )

    for alert in visible_alerts:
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

def render_decision_scores(analysis: dict):
    """Visualize ML decision scores."""

    st.subheader("Decision Score Distribution")

    results = analysis["results"]

    if not results:
        st.info("No behavioral windows available.")
        return

    chart_data = [
        {
            "Window": index,
            "Decision score": result["decision_score"],
            "Color": (
                "#F87171"
                if result["is_anomaly"]
                else "#38BDF8"
            ),
        }
        for index, result in enumerate(
            results,
            start=1,
        )
    ]

    st.bar_chart(
        chart_data,
        x="Window",
        y="Decision score",
        color="Color",
        height=280,
    )

    st.markdown(
        ":red-badge[Anomaly] "
        ":blue-badge[Normal]"
    )

    st.caption(
        "Negative scores indicate anomalous behavior. "
        "Non-negative scores indicate normal behavior "
        "according to the trained model."
    )

def render_anomaly_details(analysis: dict):
    """Render behavioral details of detected anomalies."""

    st.subheader("Anomaly Details")

    anomalies = [
        result
        for result in analysis["results"]
        if result["is_anomaly"]
    ]

    if not anomalies:
        st.info("No anomalous behavioral windows detected.")
        return

    anomalies.sort(
        key=lambda result: result["decision_score"]
    )

    selected_index = st.selectbox(
        "Select an anomalous window",
        options=list(range(len(anomalies))),
        format_func=lambda index: (
            f"{anomalies[index]['src_ip']} | "
            f"{anomalies[index]['window_start']} | "
            f"{anomalies[index]['decision_score']:.6f}"
        ),
        key="ml_anomaly_index",
    )

    anomaly = anomalies[selected_index]

    with st.container(border=True):

        st.markdown(
            ":red-badge[ANOMALY] "
            "**Unusual Network Behavior**"
        )

        col1, col2 = st.columns(2)

        col1.caption("Source IP")
        col1.text(anomaly["src_ip"])

        col2.caption("Decision score")
        col2.markdown(
            f"## :red[{anomaly['decision_score']:.6f}]"
        )

        st.caption("Window start (UTC)")
        st.text(anomaly["window_start"])

        st.caption(
            f"Window duration: "
            f"{anomaly['window_seconds']} seconds."
        )

        st.divider()

        st.markdown("#### Behavioral Features")

        features = anomaly["features"]

        details = [
            (
                "Packet count",
                str(features["packet_count"]),
            ),
            (
                "Unique destination IPs",
                str(features["unique_destination_ips"]),
            ),
            (
                "Unique destination ports",
                str(features["unique_destination_ports"]),
            ),
            (
                "SYN ratio",
                f"{features['syn_ratio']:.1%}",
            ),
            (
                "Average packet size",
                f"{features['average_packet_size']:.2f} bytes",
            ),
        ]

        for index in range(0, len(details), 2):

            columns = st.columns(2)

            for column, (label, value) in zip(
                columns,
                details[index:index + 2],
            ):
                column.caption(label)
                column.text(value)

def render_ml_summary(analysis: dict):
    """Render machine learning summary metrics."""

    st.success(
        "ML analysis completed successfully."
    )

    baseline = analysis["baseline"]

    with st.container(border=True):

        st.text(
            f"Model: {analysis['model']}"
        )

        st.text(
            f"Baseline: {baseline['name']}"
        )

        st.divider()

        col1, col2 = st.columns(2)

        col1.caption("Baseline IP packets")
        col1.markdown(
            f"## {baseline['ip_packets']}"
        )

        col2.caption("Baseline windows")
        col2.markdown(
            f"## {analysis['baseline_windows']}"
        )

        col3, col4 = st.columns(2)

        col3.caption("Windows analyzed")
        col3.markdown(
            f"## {analysis['scored_windows']}"
        )

        col4.caption("Anomalies detected")

        anomaly_count = analysis["anomaly_count"]

        if anomaly_count:
            col4.markdown(
                f"## :red[{anomaly_count}]"
            )
        else:
            col4.markdown("## :green[0]")

        st.caption(
            f"Window duration: "
            f"{analysis['window_seconds']} seconds."
        )

        if baseline["packet_limit_reached"]:
            st.warning(
                "Baseline packet processing limit reached. "
                "Additional packets may exist."
            )

    st.caption(
        "Anomalies indicate deviations from the "
        "baseline, not confirmed attacks."
    )

    st.caption(
        "Results depend on the quality and "
        "representativeness of the reference baseline."
    )

def render_ml_detection(result: dict):
    """Render baseline upload and ML analysis."""

    st.subheader("ML Anomaly Detection")

    st.caption(
        "Compare the investigated traffic "
        "against a representative baseline."
    )

    baseline_file = st.file_uploader(
        "Upload a baseline capture",
        type=["pcap", "pcapng"],
        accept_multiple_files=False,
        key="baseline_file",
        on_change=clear_anomaly_result,
    )

    st.caption(
        f"Maximum file size: "
        f"{MAX_CAPTURE_FILE_SIZE // (1024 * 1024)} MB. "
        f"Minimum baseline windows: "
        f"{MIN_BASELINE_WINDOWS}."
    )

    run_analysis = st.button(
        "Run ML analysis",
        type="primary",
        key="run_ml_analysis",
        disabled=baseline_file is None,
    )

    if run_analysis and baseline_file is not None:

        clear_anomaly_result()

        baseline_data = baseline_file.getvalue()

        baseline_sha256 = sha256(
            baseline_data
        ).hexdigest()

        if baseline_sha256 == result["capture_sha256"]:
            st.error(
                "Baseline and target captures "
                "must have different content."
            )
            return

        try:
            with st.spinner(
                "Processing baseline capture..."
            ):
                baseline_total, baseline_records = (
                    read_capture_bytes(
                        baseline_data,
                        count=MAX_PACKET_COUNT,
                    )
                )

        except (
            ValueError,
            OSError,
            EOFError,
            OverflowError,
            struct.error,
        ):
            st.error(
                "Unable to process the baseline "
                "capture. Verify its format, "
                "size and integrity."
            )
            return

        try:
            with st.spinner(
                "Training and evaluating Isolation Forest..."
            ):
                analysis = analyze_behavior(
                    baseline_records,
                    result["records"],
                )

        except ValueError as error:
            st.error(
                f"ML analysis failed: {error}"
            )
            return

        analysis["baseline"] = {
            "name": baseline_file.name,
            "total_packets": baseline_total,
            "ip_packets": len(baseline_records),
            "packet_limit": MAX_PACKET_COUNT,
            "packet_limit_reached": (
                baseline_total >= MAX_PACKET_COUNT
            ),
        }

        st.session_state[
            "anomaly_analysis"
        ] = analysis

    analysis = st.session_state.get(
        "anomaly_analysis"
    )

    if analysis is None:
        return

    render_ml_summary(analysis)
    render_decision_scores(analysis)
    render_anomaly_details(analysis)

def render_report_export(result: dict):
    """Render investigation report download."""

    st.subheader("Investigation Report")

    st.caption(
        "Export the complete investigation results, "
        "independently of active filters."
    )

    report = st.session_state.get(
        "investigation_report"
    )

    if report is None:

        anomaly_analysis = st.session_state.get(
            "anomaly_analysis"
        )

        report = generate_investigation_report(
            result["records"],
            result["alerts"],
            run_id=result["run_id"],
            source_mode="offline",
            source_name=result["name"],
            packet_limit=result["packet_limit"],
            total_packets=result["total_packets"],
            anomaly_analysis=anomaly_analysis,
        )

        st.session_state[
            "investigation_report"
        ] = report

    report_data = json.dumps(
        report,
        indent=2,
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

    with st.container(border=True):

        st.markdown("#### JSON Investigation Report")

        col1, col2 = st.columns(2)

        col1.caption("Packets analyzed")
        col1.markdown(
            f"## {report['summary']['ip_packets']}"
        )

        col2.caption("Rule-based alerts")
        col2.markdown(
            f"## {report['alert_count']}"
        )

        col3, col4 = st.columns(2)

        col3.caption("ML anomalies")

        if "anomaly_analysis" in report:

            anomaly_count = report[
                "anomaly_analysis"
            ]["anomaly_count"]

            col3.markdown(f"## {anomaly_count}")

        else:
            col3.markdown("## N/A")

        col4.caption("Schema version")
        col4.markdown(
            f"## {report['schema_version']}"
        )

        st.divider()

        st.download_button(
            label="Download investigation report (JSON)",
            data=report_data,
            file_name=(
                f"netsentinel-investigation-"
                f"{report['run_id']}.json"
            ),
            mime="application/json",
            key="download_investigation_report",
            type="primary",
            on_click="ignore",
        )

    st.caption(
        "Reports may contain sensitive network metadata. "
        "Share them only with authorized recipients."
    )

def main():
    """Render the NetSentinel dashboard."""
    st.set_page_config(
        page_title="NetSentinel",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    st.title("NetSentinel")
    st.caption("Network Security Analysis Dashboard")

    with st.sidebar:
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
            width="stretch",
        )

    if analyze and uploaded_file is not None:
        clear_capture_result()

        try:
            with st.spinner("Processing capture..."):
                capture_data = uploaded_file.getvalue()

                total_packets, records = read_capture_bytes(
                    capture_data,
                    count=packet_limit,
                )

                alerts = detect_threats(records)

                capture_sha256 = sha256(
                    capture_data
                ).hexdigest()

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
            "run_id": str(uuid4()),
            "name": uploaded_file.name,
            "total_packets": total_packets,
            "records": records,
            "packet_limit": packet_limit,
            "alerts": alerts,
            "capture_sha256": capture_sha256,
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

    col1.metric("Total packets", total_packets, border=True,)
    col2.metric("IP packets", ip_packets, border=True,)
    col3.metric("Non-IP packets", non_ip_packets, border=True,)

    if total_packets >= result["packet_limit"]:
        st.warning(
            "Packet processing limit reached. "
            "Additional packets may exist in the capture."
        )

    filtered_records = []

    if records:

        with st.sidebar:

            st.divider()

            filtered_records = render_traffic_filters(
                records
            )

    (
        overview_tab,
        detection_tab,
        packets_tab,
        reports_tab,
    ) = st.tabs([
        "Overview",
        "Threat Detection",
        "Packet Explorer",
        "Reports",
    ])

    # Overview
    with overview_tab:

        if not records:

            st.info(
                "No IP packets found in this capture."
            )

        elif not filtered_records:

            st.info(
                "No IP packets match the selected filters."
            )

        else:

            st.caption(
                f"Traffic overview based on "
                f"{len(filtered_records)} of "
                f"{len(records)} IP packets."
            )

            render_traffic_overview(
                filtered_records
            )

    # Threat Detection
    with detection_tab:
        if records:

            render_rule_based_detection(
                records,
                result["alerts"],
            )

            render_ml_detection(result)

        else:

            st.caption(
                "No IP packets available for threat detection."
            )
            
    # Packet Explorer
    with packets_tab:

        st.subheader("Packet Metadata")

        if filtered_records:

            st.dataframe(
                filtered_records,
                hide_index=True,
            )

        else:

            st.caption(
                "No packet metadata available."
            )

    # Reports
    with reports_tab:

        render_report_export(result)

if __name__ == "__main__":
    main()