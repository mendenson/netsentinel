"""Benchmark NetSentinel traffic analysis performance."""
import tracemalloc
import platform
from datetime import datetime, timedelta, timezone
from time import perf_counter
from statistics import median
from netsentinel.reporting import generate_analysis_report


def generate_dataset(packet_count: int) -> list[dict]:
    """Generate deterministic synthetic packet metadata."""

    packets = []

    start_time = datetime(
        2026, 1, 1,
        tzinfo=timezone.utc
    )

    for index in range(packet_count):

        is_tcp = index % 2 == 0

        packet = {
            "timestamp": (
                start_time
                + timedelta(milliseconds=index * 10)
            ).isoformat(),

            "ip_version": 4,

            "src_ip": f"192.0.2.{index % 20 + 1}",

            "dst_ip": f"198.51.100.{index % 10 + 1}",

            "src_port": 49152 + index % 1000,

            "dst_port": 443 if is_tcp else 53,

            "protocol_number": 6 if is_tcp else 17,

            "protocol": "TCP" if is_tcp else "UDP",

            "packet_size": 64 + index % 1437,

            "tcp_flags": "A" if is_tcp else None
        }

        packets.append(packet)

    return packets


def benchmark_execution_time(
    packets: list[dict],
    repetitions: int = 5
) -> float:
    """Measure median report generation time."""

    # Warm-up execution
    generate_analysis_report(packets)

    execution_times = []

    for _ in range(repetitions):

        start = perf_counter()

        generate_analysis_report(packets)

        end = perf_counter()

        execution_times.append(end - start)

    return median(execution_times)


def benchmark_memory(packets: list[dict]) -> float:
    """Measure peak traced Python memory in MiB."""

    tracemalloc.start()

    try:
        generate_analysis_report(packets)

        _, peak = tracemalloc.get_traced_memory()

    finally:
        tracemalloc.stop()

    return peak / (1024 ** 2)


def main():
    """Run the benchmark suite."""

    workloads = [100, 1000, 10000]

    print("NetSentinel - Performance Benchmark")
    print("=" * 65)

    print(f"Python: {platform.python_version()}")
    print(f"Platform: {platform.system()}")
    print(f"Architecture: {platform.machine()}")

    print()

    print(
        f"{'Records':>10}"
        f"{'Time (ms)':>15}"
        f"{'Records/s':>18}"
        f"{'Peak (MiB)':>15}"
    )

    print("-" * 65)

    for workload in workloads:

        packets = generate_dataset(workload)

        elapsed = benchmark_execution_time(packets)

        peak_memory = benchmark_memory(packets)

        throughput = workload / elapsed

        print(
            f"{workload:>10,}"
            f"{elapsed * 1000:>15.3f}"
            f"{throughput:>18,.0f}"
            f"{peak_memory:>15.3f}"
        )

    print("-" * 65)


if __name__ == "__main__":
    main()
