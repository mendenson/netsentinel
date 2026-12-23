"""Interactive dashboard for offline network investigations."""
import struct
import streamlit as st
from netsentinel.capture import (
    MAX_PACKET_COUNT,
    MAX_CAPTURE_FILE_SIZE,
    read_capture_bytes,
)

def clear_capture_result():
    """Remove previous results when capture settings change."""

    st.session_state.pop("capture_result", None)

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

    st.subheader("Packet Metadata")

    if records:
        st.dataframe(
            records,
            hide_index=True,
        )
    else:
        st.info("No IP packets found in this capture.")

if __name__ == "__main__":
    main()