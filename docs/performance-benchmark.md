# NetSentinel — Performance Benchmark

- **Date:** December 9, 2026
- **Milestone:** v0.2.0 pre-release — Traffic Analysis
- **Branch:** `feature/traffic-analysis`
- **Benchmark:** `benchmarks/benchmark_analysis.py`

## 1. Objective and scope

Establish a reproducible baseline for traffic metadata analysis and consolidated report generation. The benchmark measures the elapsed time, processing throughput, and additional peak traced Python memory required by `generate_analysis_report()` on synthetic packet records.

Live packet capture, packet decoding, dataset generation, network throughput, packet loss, and total process memory are outside the measured scope.

## 2. Test environment

| Component | Observed specification |
| --- | --- |
| CPU | Intel Core i7-6700K @ 4.00 GHz |
| Logical CPUs | 8 |
| Architecture | x86_64 |
| OS | Linux |
| Kernel | 7.0.0-30-generic |
| Python | 3.12.3 |
| Reported system memory | 15 GiB |
| Swap capacity | 2.0 GiB |

The system memory snapshot collected after the benchmark showed 11 GiB used, 3.8 GiB available, and 568 MiB of swap in use. These are not measurements taken during the benchmark and do not establish the cause of timing variability.

## 3. Methodology

- Generate deterministic synthetic metadata for 100, 1,000, and 10,000 records using TCP and UDP, varying addresses, ports, packet sizes, and timestamps.
- Create the input dataset before the measured operations.
- For each workload, perform one warm-up report generation followed by five timed executions using `time.perf_counter()`; report the median elapsed time.
- Calculate throughput as record count divided by median execution time in seconds, before display rounding.
- Measure peak traced Python memory in a separate report generation using `tracemalloc`, excluding the existing input dataset. Convert bytes to MiB (1 MiB = 1,048,576 bytes).
- Repeat the benchmark script three times and summarize the median of the three reported timing and throughput values. The underlying individual timed samples were not recorded, so this is a median of run-level medians, not a pooled median of all 15 samples.
- The 10,000-record workload directly exercises the reporting module and does not change the CLI capture limit of 1,000 packets.

## 4. Observed results

| Records | Run | Median time (ms) | Throughput (records/s) | Peak traced memory (MiB) |
| ---: | ---: | ---: | ---: | ---: |
| 100 | 1 | 0.290 | 344,956 | 0.020 |
| 100 | 2 | 0.294 | 340,290 | 0.020 |
| 100 | 3 | 0.292 | 342,908 | 0.020 |
| 1,000 | 1 | 2.626 | 380,736 | 0.289 |
| 1,000 | 2 | 2.660 | 375,959 | 0.289 |
| 1,000 | 3 | 2.554 | 391,563 | 0.289 |
| 10,000 | 1 | 46.864 | 213,385 | 0.786 |
| 10,000 | 2 | 22.852 | 437,596 | 0.786 |
| 10,000 | 3 | 24.245 | 412,450 | 0.786 |

### Consolidated baseline

| Records | Median time (ms) | Median throughput (records/s) | Median peak traced memory (MiB) |
| ---: | ---: | ---: | ---: |
| 100 | 0.292 | 342,908 | 0.020 |
| 1,000 | 2.626 | 380,736 | 0.289 |
| 10,000 | 24.245 | 412,450 | 0.786 |

## 5. Analysis

- Increasing the workload from 100 to 1,000 records increased median elapsed time by approximately 8.99x. Increasing from 1,000 to 10,000 records increased it by approximately 9.23x.
- Across the full 100x workload increase, median elapsed time increased by approximately 83.03x. The results are consistent with roughly linear scaling for these workloads but do not establish formal algorithmic complexity.
- The largest workload generated a report in a median of 24.245 ms, with a median throughput of 412,450 records/s.
- The first 10,000-record run took 46.864 ms, approximately 93.3% longer than the median. All measurements are retained. The cause was not established.
- Peak traced memory was identical across runs at the displayed precision, reaching 0.786 MiB for the largest workload. This excludes the preallocated dataset and does not measure total RAM or native allocations.

## 6. Regression validation

After the benchmark, the full automated test suite was executed:

```bash
python -m pytest -q
```

Observed result: **77 passed in 0.56s**.

The previously recorded combined statement and branch coverage was 99.30%. Coverage was not remeasured in this benchmark session.

## 7. Reproduction

From the repository root on Linux with Python 3.12 and an activated virtual environment, install the development dependencies if needed:

```bash
python -m pip install -e ".[dev]"
```

Run the benchmark three times and execute the regression suite:

```bash
for run in 1 2 3; do
    python benchmarks/benchmark_analysis.py
done
python -m pytest -q
```

Record the environment:

```bash
lscpu | grep -E 'Model name:|^CPU\(s\):|Architecture:'
free -h
uname -sr
```

## 8. Limitations and next steps

- Results are hardware-, workload-, and system-load-dependent; they are not production throughput guarantees.
- Only three script runs were recorded. Future comparisons should retain individual timing samples and use equivalent conditions.
- The deterministic dataset cycles through a limited set of endpoints and ports. It does not represent worst-case flow cardinality or adversarial traffic.
- Future PCAP and threat detection benchmarks should include diverse flow counts, longer time ranges, parsing costs, and total process memory measurements.
- No performance acceptance threshold was defined in advance. These results establish a baseline, not a formal performance certification.

## 9. Conclusion

NetSentinel successfully generated consolidated reports for all three synthetic workloads, and all 77 regression tests passed. The results provide an initial performance baseline for subsequent releases. No optimization is proposed at this stage; future measurements should be compared against the same methodology and workload before drawing conclusions about regressions.