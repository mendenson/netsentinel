import argparse
import sys
from datetime import datetime, timezone
from scapy.all import get_if_list, sniff, IP, IPv6, TCP, UDP
from netsentinel.reporting import (generate_analysis_report, generate_detection_report)
from netsentinel.export import export_json, export_csv
from itertools import islice
from pathlib import Path
from scapy.utils import PcapReader
from scapy.error import Scapy_Exception
from uuid import uuid4
from netsentinel.detection import detect_threats
from netsentinel.reporting import generate_investigation_report
from netsentinel.export import export_investigation_report
from netsentinel.runlog import write_run_event
from netsentinel.anomaly import analyze_behavior
from netsentinel.reporting import generate_anomaly_report
from io import BytesIO
from typing import BinaryIO

# Network protocol mapping
PROTOCOLS = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
    58: "ICMPv6"
}

# Capture safety limits
MAX_PACKET_COUNT = 1000
MAX_CAPTURE_TIMEOUT = 300

MAX_CAPTURE_FILE_SIZE = 50 * 1024 * 1024

SUPPORTED_CAPTURE_SIGNATURES = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
}

def validate_capture_limits(count: int, timeout: int) -> None:
    """Validate capture limits before accessing network resources."""

    if type(count) is not int or not 1 <= count <= MAX_PACKET_COUNT:
        raise ValueError(
            f"Packet count must be between 1 and {MAX_PACKET_COUNT}."
        )

    if type(timeout) is not int or not 1 <= timeout <= MAX_CAPTURE_TIMEOUT:
        raise ValueError(
            f"Timeout must be between 1 and {MAX_CAPTURE_TIMEOUT} seconds."
        )

# Retrieve available network interfaces
def list_interfaces():
    interfaces = get_if_list()
    return interfaces

# Capture packets from a network interface
def capture_packets(
    interface: str,
    count: int = 10,
    timeout: int = 15
) -> tuple[int, list[dict]]:
    """Capture traffic while retaining only packet metadata."""

    validate_capture_limits(count, timeout)

    metadata_records = []
    total_packets = 0

    def process_packet(packet):
        nonlocal total_packets

        total_packets += 1

        metadata = extract_metadata(packet)

        if metadata is not None:
            metadata_records.append(metadata)

    sniff(
        iface=interface,
        count=count,
        timeout=timeout,
        chainCC=True,
        store=False,
        prn=process_packet
    )

    return total_packets, metadata_records


# Extract metadata from IPv4 and IPv6 packets
def extract_metadata(packet):

    # Identify the outer IP layer
    ip_layer = None

    for layer in packet.layers():
        if layer in (IP, IPv6):
            ip_layer = packet[layer]
            break

    if ip_layer is None:
        return None

    # Identify IP version and protocol
    if isinstance(ip_layer, IP):
        ip_version = 4
        protocol_number = ip_layer.proto
    else:
        ip_version = 6
        protocol_number = ip_layer.nh

    # Convert capture timestamp to UTC
    timestamp = datetime.fromtimestamp(
        float(packet.time),
        tz=timezone.utc
    ).isoformat()

    src_ip = ip_layer.src
    dst_ip = ip_layer.dst
    protocol = PROTOCOLS.get(protocol_number, "OTHER")
    packet_size = len(packet)

    # Default transport layer values
    src_port = None
    dst_port = None
    tcp_flags = None

    # Inspect the immediate transport layer
    transport = ip_layer.payload

    if ip_version == 4 and ip_layer.frag != 0:
        transport = None

    if protocol_number == 6 and isinstance(transport, TCP):
        src_port = transport.sport
        dst_port = transport.dport
        tcp_flags = str(transport.flags)
    
    elif protocol_number == 17 and isinstance(transport, UDP):
        src_port = transport.sport
        dst_port = transport.dport
    
    return{
        "timestamp": timestamp,
        "ip_version": ip_version,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol_number": protocol_number,
        "protocol": protocol,
        "packet_size": packet_size,
        "tcp_flags": tcp_flags
    } 

def _validate_offline_packet_count(count: int) -> None:
    """Validate the offline packet processing limit."""

    if type(count) is not int or not 1 <= count <= MAX_PACKET_COUNT:
        raise ValueError(
            f"Packet count must be between 1 and {MAX_PACKET_COUNT}."
        )


def _read_capture_stream(
    file: BinaryIO,
    count: int,
) -> tuple[int, list[dict]]:
    """Extract packet metadata from a validated binary stream."""

    signature = file.read(4)

    if signature not in SUPPORTED_CAPTURE_SIGNATURES:
        raise ValueError("Unsupported capture file format.")

    file.seek(0)

    metadata_records = []
    total_packets = 0

    try:
        with PcapReader(file) as reader:
            for packet in islice(reader, count):
                total_packets += 1

                metadata = extract_metadata(packet)

                if metadata is not None:
                    metadata_records.append(metadata)

    except Scapy_Exception as error:
        raise ValueError(
            "Unable to read capture file."
        ) from error

    return total_packets, metadata_records

def read_capture_file(
    file_path: str | Path,
    count: int = MAX_PACKET_COUNT,
) -> tuple[int, list[dict]]:
    """Read packet metadata from a bounded offline capture file."""

    _validate_offline_packet_count(count)

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(
            f"Capture file does not exist or is not a regular file: {path}"
        )

    if path.stat().st_size > MAX_CAPTURE_FILE_SIZE:
        raise ValueError(
            "Capture file exceeds the maximum allowed size."
        )

    with path.open("rb") as file:
        return _read_capture_stream(file, count)

def read_capture_bytes(
    data: bytes,
    count: int = MAX_PACKET_COUNT,
) -> tuple[int, list[dict]]:
    """Read packet metadata from an in-memory capture."""

    _validate_offline_packet_count(count)

    if not isinstance(data, bytes):
        raise TypeError("Capture data must be bytes.")

    if len(data) > MAX_CAPTURE_FILE_SIZE:
        raise ValueError(
            "Capture file exceeds the maximum allowed size."
        )

    with BytesIO(data) as file:
        return _read_capture_stream(file, count)

# Display packet metadata in a readable format
def display_metadata(metadata):
    src_ip = metadata["src_ip"]
    dst_ip = metadata["dst_ip"]
    src_port = metadata["src_port"]
    dst_port = metadata["dst_port"]
    tcp_flags = metadata["tcp_flags"]

    if metadata["ip_version"] == 6:
        src_ip = f"[{src_ip}]"
        dst_ip = f"[{dst_ip}]"

    if src_port is None:
        src_port = "N/A"

    if dst_port is None:
        dst_port = "N/A"

    if tcp_flags is None:
        tcp_flags = "N/A"
    
    print(
        f"Time: {metadata['timestamp']} | "
        f"IPv{metadata['ip_version']} | "
        f"Source: {src_ip}:{src_port} | "
        f"Destination: {dst_ip}:{dst_port} | "
        f"Protocol: {metadata['protocol']} | "
        f"Size: {metadata['packet_size']} bytes | "
        f"Flags: {tcp_flags}"
    )

# Parse command-line arguments
def parse_arguments():
    parser = argparse.ArgumentParser(
        prog="NetSentinel",
        description="A lightweight network security monitoring tool."
    )

    source = parser.add_mutually_exclusive_group()

    source.add_argument(
        "--interface",
        type=str,
        default="lo",
        help="Network interface to capture packets from."
    )

    source.add_argument(
        "--read",
        type=Path,
        help="Read packets from a PCAP or PCAPNG file."
    )

    parser.add_argument(
        "--count",
        type=int,
        help="Maximum packets to process (live: 10, offline: 1000)."
    )

    parser.add_argument(
        "--timeout",
        type=int,
        help="Maximum live capture duration in seconds (default: 15)."
    )

    parser.add_argument(
        "--analyze",
        action="store_true",
        help="Generate a consolidated traffic analysis report."
    )

    parser.add_argument(
        "--detect",
        action="store_true",
        help="Inspect captured traffic for suspicious patterns."
    )

    parser.add_argument(
        "--export-json",
        type=Path,
        help="Export packet metadata to a JSON file."
    )

    parser.add_argument(
        "--export-csv",
        type=Path,
        help="Export packet metadata to a CSV file."
    )

    parser.add_argument(
        "--report",
        type=Path,
        help="Save a structured investigation report in JSON format."
    )

    parser.add_argument(
        "--log-file",
        type=Path,
        help="Save structured operational events in JSON Lines format."
    )

    parser.add_argument(
        "--baseline",
        type=Path,
        help=(
            "Train an anomaly detection model using "
            "a reference PCAP or PCAPNG file."
        ),
    )

    args = parser.parse_args()

    if args.read is not None and args.timeout is not None:
        parser.error("--timeout is only available for live capture.")

    if args.count is None:
        args.count = MAX_PACKET_COUNT if args.read is not None else 10

    if args.timeout is None:
        args.timeout = 15

    try:
        validate_capture_limits(args.count, args.timeout)

    except ValueError as error:
        parser.error(str(error))

    if args.read is None:
        if args.interface not in list_interfaces():
            parser.error(
                f"Network interface '{args.interface}' does not exist."
            )

    return args

def run_analysis(args, run_id: str) -> dict:
    """Execute the configured network analysis workflow."""
    # Capture or read target packets
    try:
        if args.read is not None:
            print("NetSentinel - Offline Analysis")
            print(f"Capture file: {args.read}")
            print(f"Packet limit: {args.count}")

            print("\nReading capture file...")

            total_packets, metadata_records = read_capture_file(
                file_path=args.read,
                count=args.count,
            )

            print("Offline capture analysis complete!")
            print("Total packets read:", total_packets)

        else:
            print("NetSentinel - Network Interfaces")

            for interface in list_interfaces():
                print(interface)

            print("\nCapture configuration:")
            print(f"Interface: {args.interface}")
            print(f"Packet limit: {args.count}")
            print(f"Timeout: {args.timeout} seconds")

            print("\nStarting packet capture...")

            total_packets, metadata_records = capture_packets(
                interface=args.interface,
                count=args.count,
                timeout=args.timeout,
            )

            print("Capture complete!")
            print("Total packets captured:", total_packets)

    except PermissionError as error:
        if args.read is not None:
            print(
                f"Capture file access error: {error}",
                file=sys.stderr,
            )
        else:
            print(
                "Error: Insufficient permissions to capture packets.",
                file=sys.stderr,
            )

        sys.exit(1)

    except KeyboardInterrupt:
        print("\nCapture cancelled by user.", file=sys.stderr)
        sys.exit(130)

    except (OSError, ValueError) as error:
        print(f"Capture error: {error}", file=sys.stderr)
        sys.exit(1)

    # Execute machine learning analysis when requested
    anomaly_analysis = None

    if args.baseline is not None:
        try:
            if (
                args.read is not None
                and args.read.samefile(args.baseline)
            ):
                raise ValueError(
                    "Baseline and target captures must be different files."
                )

            baseline_total, baseline_records = read_capture_file(
                args.baseline,
                count=MAX_PACKET_COUNT,
            )

            anomaly_analysis = analyze_behavior(
                baseline_records,
                metadata_records,
            )

            anomaly_analysis["baseline"] = {
                "name": args.baseline.name,
                "total_packets": baseline_total,
                "ip_packets": len(baseline_records),
                "packet_limit": MAX_PACKET_COUNT,
                "packet_limit_reached": (
                    baseline_total >= MAX_PACKET_COUNT
                ),
            }

        except KeyboardInterrupt:
            print(
                "ML analysis cancelled by user.",
                file=sys.stderr,
            )
            sys.exit(130)

        except (OSError, ValueError) as error:
            print(
                f"ML analysis error: {error}",
                file=sys.stderr,
            )
            sys.exit(1)

    # Execute threat detection only when requested
    alerts = None

    if args.detect or args.report is not None:
        alerts = detect_threats(metadata_records)

    # Display skipped non-IP packets
    if (
        args.analyze
        or args.detect
        or args.report is not None
        or anomaly_analysis is not None
    ):
        skipped = total_packets - len(metadata_records)
        print(f"Non-IP packets skipped: {skipped}")

    # Generate traffic analysis report
    if args.analyze:
        print()
        print(generate_analysis_report(metadata_records))

    # Generate threat detection report
    if args.detect:
        print()
        print(
            generate_detection_report(
                metadata_records,
                alerts=alerts,
            )
        )

    # Generate machine learning report
    if anomaly_analysis is not None:
        print()
        print(generate_anomaly_report(anomaly_analysis))

    # Display individual packet details when no report is requested
    if (
        not args.analyze
        and not args.detect
        and args.report is None
        and anomaly_analysis is None
    ):
        print("\nCaptured Packet Details:")

        for metadata in metadata_records:
            display_metadata(metadata)

    # Export metadata and investigation reports
    try:
        if args.export_json is not None:
            path = export_json(
                metadata_records,
                args.export_json,
            )

            print(f"\nJSON export saved to: {path}")

        if args.export_csv is not None:
            path = export_csv(
                metadata_records,
                args.export_csv,
            )

            print(f"\nCSV export saved to: {path}")

        if args.report is not None:
            report = generate_investigation_report(
                metadata_records,
                alerts or [],
                run_id=run_id,
                source_mode=(
                    "offline" if args.read is not None else "live"
                ),
                source_name=(
                    args.read.name
                    if args.read is not None
                    else args.interface
                ),
                packet_limit=args.count,
                total_packets=total_packets,
                anomaly_analysis=anomaly_analysis,
            )

            path = export_investigation_report(
                report,
                args.report,
            )

            print(f"\nInvestigation report saved to: {path}")

    except OSError as error:
        print(f"Export error: {error}", file=sys.stderr)
        sys.exit(1)

    # Return operational statistics for structured logging
    summary = {
        "total_packets": total_packets,
        "ip_packets": len(metadata_records),
        "alert_count": (
            len(alerts) if alerts is not None else None
        ),
    }

    if anomaly_analysis is not None:
        summary["anomaly_count"] = anomaly_analysis["anomaly_count"]
        summary["scored_windows"] = anomaly_analysis["scored_windows"]

    return summary


def main():
    """Initialize and manage the application execution."""

    args = parse_arguments()

    run_id = str(uuid4())

    # Execute without operational logging when not requested
    if args.log_file is None:
        run_analysis(args, run_id)
        return

    # Execute with structured operational logging
    try:
        with args.log_file.open("x", encoding="utf-8") as file:
            write_run_event(
                file,
                run_id,
                "run_started",
                mode="offline" if args.read is not None else "live"
            )

            try:
                summary = run_analysis(args, run_id)

            except SystemExit as error:
                write_run_event(
                    file,
                    run_id,
                    "run_failed",
                    exit_code=error.code
                )

                raise

            else:
                write_run_event(
                    file,
                    run_id,
                    "run_completed",
                    exit_code=0,
                    **summary
                )

    except OSError as error:
        print(f"Log error: {error}", file=sys.stderr)
        sys.exit(1)


# Application entry point
if __name__ == "__main__":
    main()