"""Evaluate the anomaly detection model using synthetic traffic."""

from collections import Counter
from datetime import datetime, timedelta, timezone
from random import Random

from netsentinel.anomaly import analyze_behavior


BASE_TIME = datetime(2024, 1, 1, tzinfo=timezone.utc)

SCENARIOS = (
    ("Routine traffic", 0, 20),
    ("Legitimate busy traffic", 0, 10),
    ("Vertical scan-like traffic", 1, 8),
    ("Horizontal scan-like traffic", 1, 8),
    ("Suspicious traffic burst", 1, 4),
)


def window_start(window_id):
    return BASE_TIME + timedelta(seconds=window_id * 10)


def make_window(
    window_id,
    rng,
    packet_count,
    host_count,
    ports,
    syn_count,
    size_range,
):
    """Generate synthetic packet metadata without network activity."""

    records = []
    start = window_start(window_id)

    for index in range(packet_count):
        timestamp = start + timedelta(milliseconds=index * 100)

        records.append({
            "timestamp": timestamp.isoformat(),
            "ip_version": 4,
            "src_ip": "192.0.2.10",
            "dst_ip": f"192.0.2.{20 + index % host_count}",
            "src_port": 49152,
            "dst_port": ports[index % len(ports)],
            "protocol_number": 6,
            "protocol": "TCP",
            "tcp_flags": "S" if index < syn_count else "PA",
            "packet_size": rng.randint(*size_range),
        })

    return records


def make_routine_window(window_id, rng):
    """Generate routine network behavior."""

    return make_window(
        window_id,
        rng,
        packet_count=rng.randint(6, 14),
        host_count=rng.randint(1, 3),
        ports=[443, 80, 8080, 8443][:rng.randint(1, 4)],
        syn_count=rng.randint(0, 3),
        size_range=(90, 250),
    )


def make_busy_window(window_id, rng):
    """Generate high-volume network behavior."""

    return make_window(
        window_id,
        rng,
        packet_count=rng.randint(25, 40),
        host_count=rng.randint(2, 4),
        ports=[443, 80, 8080, 8443],
        syn_count=rng.randint(1, 4),
        size_range=(90, 250),
    )


def make_suspicious_window(window_id, rng, scenario):
    """Generate predefined suspicious traffic patterns."""

    if scenario == "Vertical scan-like traffic":
        count = rng.randint(12, 18)

        return make_window(
            window_id,
            rng,
            packet_count=count,
            host_count=1,
            ports=list(range(10000, 10000 + count)),
            syn_count=count,
            size_range=(54, 64),
        )

    if scenario == "Horizontal scan-like traffic":
        count = rng.randint(12, 18)

        return make_window(
            window_id,
            rng,
            packet_count=count,
            host_count=count,
            ports=[443],
            syn_count=count,
            size_range=(54, 64),
        )

    return make_busy_window(window_id, rng)


def build_datasets():
    """Create independent training and evaluation datasets."""

    training_rng = Random(42)
    evaluation_rng = Random(123)

    baseline = []
    target = []
    labels = {}

    for window_id in range(60):
        baseline.extend(
            make_routine_window(window_id, training_rng)
        )

    window_id = 100

    for scenario, expected, count in SCENARIOS:
        for _ in range(count):

            if scenario == "Routine traffic":
                records = make_routine_window(
                    window_id,
                    evaluation_rng,
                )

            elif scenario == "Legitimate busy traffic":
                records = make_busy_window(
                    window_id,
                    evaluation_rng,
                )

            else:
                records = make_suspicious_window(
                    window_id,
                    evaluation_rng,
                    scenario,
                )

            target.extend(records)

            key = (
                records[0]["src_ip"],
                window_start(window_id).isoformat(),
            )

            labels[key] = (scenario, expected)

            window_id += 1

    return baseline, target, labels


def safe_divide(numerator, denominator):
    return numerator / denominator if denominator else 0.0


def main():
    baseline, target, labels = build_datasets()

    analysis = analyze_behavior(baseline, target)

    results = analysis["results"]

    result_keys = {
        (result["src_ip"], result["window_start"])
        for result in results
    }

    if len(results) != len(labels) or result_keys != set(labels):
        raise RuntimeError(
            "Evaluation windows do not match the expected labels."
        )

    confusion = Counter()
    scenario_totals = Counter()
    scenario_flags = Counter()

    for result in results:
        key = (
            result["src_ip"],
            result["window_start"],
        )

        scenario, expected = labels[key]

        predicted = int(result["is_anomaly"])

        confusion[(expected, predicted)] += 1
        scenario_totals[scenario] += 1
        scenario_flags[scenario] += predicted

    tn = confusion[(0, 0)]
    fp = confusion[(0, 1)]
    fn = confusion[(1, 0)]
    tp = confusion[(1, 1)]

    accuracy = safe_divide(tp + tn, len(results))
    precision = safe_divide(tp, tp + fp)
    recall = safe_divide(tp, tp + fn)

    f1 = safe_divide(
        2 * precision * recall,
        precision + recall,
    )

    false_positive_rate = safe_divide(fp, fp + tn)

    print("NetSentinel - Model Evaluation")
    print("=" * 50)

    print(f"Model: {analysis['model']}")
    print(f"Training windows: {analysis['baseline_windows']}")
    print(f"Evaluation windows: {len(results)}")
    print(f"Total training packets: {len(baseline)}")
    print(f"Total evaluation packets: {len(target)}")

    print("\nSCENARIO RESULTS")

    for scenario, _, _ in SCENARIOS:
        print(
            f"{scenario}: "
            f"{scenario_flags[scenario]}/"
            f"{scenario_totals[scenario]} flagged"
        )

    print("\nCONFUSION MATRIX")
    print(f"True Negatives:  {tn}")
    print(f"False Positives: {fp}")
    print(f"False Negatives: {fn}")
    print(f"True Positives:  {tp}")

    print("\nPERFORMANCE METRICS")
    print(f"Accuracy:            {accuracy:.2%}")
    print(f"Precision:           {precision:.2%}")
    print(f"Recall:              {recall:.2%}")
    print(f"F1-score:            {f1:.4f}")
    print(f"False Positive Rate: {false_positive_rate:.2%}")

    print("\nLIMITATIONS")
    print("Results are based on controlled synthetic scenarios.")
    print("Anomaly detection does not establish malicious intent.")
    print("Results do not represent production performance.")


if __name__ == "__main__":
    main()