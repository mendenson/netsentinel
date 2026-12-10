# NetSentinel

A modular Python-based network traffic monitoring and security analysis toolkit.

![Python](https://img.shields.io/badge/Python-3.12%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey)
[![Release](https://img.shields.io/github/v/release/mendenson/netsentinel?label=Release&color=blue)](https://github.com/mendenson/netsentinel/releases/latest)
![License](https://img.shields.io/badge/License-MIT-green)
[![NetSentinel CI](https://github.com/mendenson/netsentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mendenson/netsentinel/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/Version-0.2.0-blue)
![Coverage](https://img.shields.io/badge/v0.2.0%20Coverage-99.32%25-brightgreen)
![Tests](https://img.shields.io/badge/v0.2.0%20Tests-98%20passed-brightgreen)
![Status](https://img.shields.io/badge/Status-In%20Development-orange)

## Overview

NetSentinel is a modular defensive cybersecurity toolkit designed to provide network traffic visibility, structured packet analysis, and a foundation for future threat detection capabilities.

Version 0.2.0 introduces a traffic analysis engine capable of aggregating protocol distribution, endpoint activity, traffic volume, directional network flows, and time-based communication patterns.

The project emphasizes secure software development, data minimization, statistical integrity, resource protection, automated testing, and continuous security verification.

NetSentinel is designed for authorized network monitoring, cybersecurity laboratories, network troubleshooting, and foundational SOC analysis workflows.

## Current Features

- Network interface discovery.
- Configurable live packet capture.
- IPv4 and basic IPv6 support.
- TCP, UDP, ICMP, and ICMPv6 identification.
- Source and destination IP extraction.
- Source and destination port extraction.
- TCP flag identification.
- Packet size measurement.
- UTC timestamps in ISO 8601 format.
- Command-line argument validation.
- Runtime exception handling.
- Automated unit and integration tests.
- Continuous integration using GitHub Actions.

### Traffic Analysis

- Protocol distribution analysis.
- Source and destination endpoint statistics.
- Top talker identification.
- Packet size statistics.
- Traffic volume aggregation.
- Directional network flow aggregation.
- Fixed time-window traffic analysis.
- Consolidated terminal reports.

### Security and Privacy

- Callback-based metadata extraction.
- Raw packet retention minimization.
- Centralized capture resource limits.
- Metadata field allowlist validation.
- Sensitive payload exclusion.
- End-to-end privacy regression testing.
- Automated dependency vulnerability auditing.
- Static application security testing (SAST).
- Git history secret scanning.

## Architecture

```mermaid
flowchart TD
    A[Command-Line Interface] --> B[Input Validation]
    B --> C[Packet Capture]
    C --> D[Callback-Based Metadata Extraction]
    D --> E[Structured Metadata Records]
    E --> F{Analysis Mode?}
    F -->|No| G[Packet Details]
    F -->|Yes| H[Traffic Analysis Engine]
    H --> I[Statistical Aggregation]
    I --> J[Report Generation]
    J --> K[Terminal Report]
```

NetSentinel follows a modular architecture that separates
packet capture, metadata extraction, statistical analysis,
and report generation.

The architecture prioritizes data minimization,
bounded resource consumption, maintainability,
and independently testable components.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.12 | Core application development |
| Scapy | Packet capture and packet processing |
| argparse | Command-line interface |
| pytest | Automated testing |
| unittest.mock | Dependency simulation |
| pytest-cov | Code coverage analysis |
| Git | Version control |
| GitHub Actions | Continuous integration |

## Project Structure

```text
netsentinel/
├── .github/
│   └── workflows/
│       └── ci.yml
├── benchmarks/
│   └── benchmark_analysis.py
├── docs/
│   ├── security-assessment.md
│   ├── security-assessment-v0.2.0.md
│   └── performance-benchmark.md
├── src/
│   └── netsentinel/
│       ├── __init__.py
│       ├── capture.py
│       ├── analysis.py
│       └── reporting.py
├── tests/
│   ├── test_analysis.py
│   ├── test_capture.py
│   ├── test_cli.py
│   ├── test_edge_cases.py
│   ├── test_integrity.py
│   ├── test_privacy.py
│   ├── test_reporting.py
│   ├── test_resource_protection.py
│   └── test_runtime.py
├── .gitignore
├── LICENSE
├── README.md
└── pyproject.toml
```

## Installation

### Requirements

- Linux operating system.
- Python 3.12 or compatible newer version.
- Git.
- Appropriate privileges for live packet capture.

### Setup

Clone the repository:

```bash
git clone https://github.com/mendenson/netsentinel.git
cd netsentinel
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the application:

```bash
python -m pip install -e .
```

For development and testing, install the optional development dependencies:

```bash
python -m pip install -e ".[dev,security]"
```



## Usage

Display available command-line options:

```bash
python -m netsentinel.capture --help
```

Run a basic capture on the local loopback interface:

```bash
sudo .venv/bin/python -m netsentinel.capture
```

Run a capture with custom parameters:

```bash
sudo .venv/bin/python -m netsentinel.capture \
    --interface lo \
    --count 100 \
    --timeout 15
```

### Traffic Analysis Mode

Generate a consolidated traffic analysis report:

```bash
sudo .venv/bin/python -m netsentinel.capture \
    --interface lo \
    --count 1000 \
    --timeout 30 \
    --analyze
```

The analysis report includes protocol distribution, endpoint
statistics, traffic volume, directional network flows,
and time-window aggregation.

Only run reviewed, trusted code with elevated privileges and capture traffic on systems and networks where you have explicit authorization.

### Command-Line Arguments

| Argument | Description | Default |
|---|---|---|
| `--interface` | Network interface | `lo` |
| `--count` | Maximum number of packets | `10` |
| `--timeout` | Maximum capture duration in seconds | `15` |
| `--help` | Display the help menu | N/A |
| `--analyze` | Generate consolidated traffic analysis report | `False` |

The current implementation accepts packet limits between 1 and 1,000 and capture durations between 1 and 300 seconds.

## Example Output

```text
NetSentinel - Network Interfaces
lo
enp4s0f0
wlp3s0

Capture configuration:
Interface: lo
Packet limit: 10
Timeout: 15 seconds

Starting packet capture...
Capture complete!
Total packets captured: 10
```

Example packet metadata:

```text
Time: 2026-12-07T17:54:49.009868+00:00
IPv6
Source: [::1]:N/A
Destination: [::1]:N/A
Protocol: ICMPv6
Size: 118 bytes
Flags: N/A
```

Output is presented here across multiple lines for readability.

## Packet Metadata Model

Each supported packet is represented internally as a Python dictionary.

| Field | Description |
|---|---|
| `timestamp` | Capture timestamp in UTC |
| `ip_version` | IP protocol version |
| `src_ip` | Source IP address |
| `dst_ip` | Destination IP address |
| `src_port` | Source transport port |
| `dst_port` | Destination transport port |
| `protocol_number` | IP protocol or immediate next-header identifier |
| `protocol` | Human-readable protocol name |
| `packet_size` | Size of the captured packet representation in bytes |
| `tcp_flags` | TCP control flags |

Unavailable transport fields are represented internally as `None` and displayed as `N/A`.

## Testing and Quality Assurance

Run the automated test suite:

```bash
python -m pytest -v
```

Run tests with statement and branch coverage:

```bash
python -m pytest -v \
    --cov=netsentinel \
    --cov-branch \
    --cov-report=term-missing \
    --cov-fail-under=90
```

### Validation Results

Development baseline — December 10, 2026.

| Metric | Result |
|---|---|
| Automated tests | 98 passed |
| Test success rate | 100% |
| Statement coverage | 99.55% |
| Combined statement and branch coverage | 99.32% |
| Minimum CI coverage threshold | 90% |
| Root privileges required for automated tests | No |
| GitHub Actions workflow | Passed |
| Bandit findings | 0 |

The test suite includes synthetic packets, command-line validation, boundary value testing, dependency mocking, exception handling, and simulated application execution.

## Continuous Integration

GitHub Actions automatically performs the following checks:

1. Repository checkout.
2. Python environment configuration.
3. Dependency installation.
4. Automated regression testing.
5. Statement and branch coverage analysis.
6. Minimum coverage threshold enforcement.
7. Dependency consistency verification.
8. Dependency vulnerability auditing using pip-audit.
9. Static application security testing using Bandit.
10. Git history secret scanning using Gitleaks.

The workflow runs on pushes and pull requests targeting the main branch.

## Security Considerations

- Command-line input is validated before capture.
- Packet count and capture duration are bounded.
- Expected runtime exceptions are handled explicitly.
- Error messages are directed to standard error.
- Packet payloads are not displayed or exported by the current implementation.
- Capture privileges are required only for live packet collection.
- CI workflow permissions are restricted to repository read access.
- Automated tests use synthetic or simulated data without requiring live capture.

NetSentinel is intended for authorized monitoring, educational laboratories, defensive cybersecurity research, and legitimate network troubleshooting.

## Security Assessment

NetSentinel follows secure software development practices, including automated
testing, dependency vulnerability auditing, static security analysis, and
Git history secret scanning.

### Latest Local Security Assessment

Assessment date: December 10, 2026.

| Security Control | Result |
|---|---|
| Release | v0.2.0 |
| Automated tests | 98 passed |
| Statement coverage | 99.55% |
| Combined statement and branch coverage | 99.32% |
| Dependency consistency | Passed |
| Known vulnerabilities in audited dependencies | 0 reported |
| Static security analysis findings | 0 |
| Git history secret scanning | Passed |
| Privacy regression testing | Passed |
| Resource protection testing | Passed |
| Post-merge regression testing | Passed |
| Continuous integration | Passed |

The final release validation achieved 99.32% combined
statement and branch coverage.

### Security Assessment Reports

- [Version 0.1.0 — Security Assessment](docs/security-assessment.md)
- [Version 0.2.0 — Security and Privacy Assessment](docs/security-assessment-v0.2.0.md)

Security assessment results reflect the documented test scope
and do not guarantee the absence of vulnerabilities.

## Known Limitations

- Currently developed and validated on Linux.
- IPv6 extension headers are not fully processed.
- Fragmented IP packets are not reassembled.
- Loopback captures may contain duplicate packet observations.
- Non-IP packets are not currently analyzed.
- Live packet capture may require elevated privileges.
- Automated threat detection and anomaly detection are not yet implemented.
- High code coverage does not guarantee the absence of security vulnerabilities.
- Raw packets are temporarily processed in memory.
- Metadata may contain sensitive network information.
- Operating system-level privilege separation is not implemented.
- Traffic statistics represent captured observations rather than
  guaranteed unique network transmissions.
- Live capture throughput and packet loss have not been benchmarked.
- Full dependency locking and immutable CI references are planned
  future improvements.
- Consolidated reports are generated after capture completion.

## Development Roadmap

### Phase 1 — Packet Capture Foundation (v0.1.0 — Released)

- [x] Repository initialization
- [x] Network interface discovery
- [x] Live packet capture
- [x] Structured metadata extraction
- [x] IPv4 and basic IPv6 support
- [x] Command-line interface
- [x] Secure input validation
- [x] Runtime exception handling
- [x] Automated testing
- [x] Code coverage analysis
- [x] Continuous integration

### Phase 2 — Traffic Analysis (v0.2.0 — Released)

- [x] Protocol distribution
- [x] Source and destination statistics
- [x] Top talker analysis
- [x] Traffic volume analysis
- [x] Packet size statistics
- [x] Directional network flow aggregation
- [x] Time-window analysis
- [x] Consolidated CLI reporting
- [x] Statistical integrity validation
- [x] Edge case validation
- [x] Performance benchmarking
- [x] Data minimization
- [x] Resource protection
- [x] Privacy regression testing
- [x] Security assessment

### Phase 3 — Threat Detection (v0.3.0 — Next Milestone)

- [ ] Rule-based detection
- [ ] Connection pattern analysis
- [ ] Suspicious traffic identification
- [ ] Configurable detection thresholds
- [ ] Security alert generation

### Phase 4 — Reporting and Offline Analysis

- [ ] CSV and JSON export
- [ ] Offline PCAP analysis
- [ ] Security investigation reports
- [ ] Structured logging

### Phase 5 — Advanced Analysis

- [ ] Behavioral baselines
- [ ] Anomaly detection
- [ ] Machine learning evaluation
- [ ] False-positive analysis

## Performance Benchmark

NetSentinel's traffic analysis and reporting engine
was evaluated using deterministic synthetic datasets.

| Records | Median Time | Throughput | Peak Traced Memory |
| ---: | ---: | ---: | ---: |
| 100 | 0.292 ms | 342,908 records/s | 0.020 MiB |
| 1,000 | 2.626 ms | 380,736 records/s | 0.289 MiB |
| 10,000 | 24.245 ms | 412,450 records/s | 0.786 MiB |

Benchmark environment: Intel Core i7-6700K,
Linux x86_64, Python 3.12.3.

Results represent synthetic metadata processing
and report generation, not live network capture
throughput or total process memory.

For detailed methodology, results, and limitations,
see the [Performance Benchmark Report](docs/performance-benchmark.md).

### Run the Benchmark

```bash
python benchmarks/benchmark_analysis.py
```

## Educational Objectives

NetSentinel is an independently developed cybersecurity portfolio project focused on practical skills in:

- Network security and packet analysis.
- Python software development.
- Defensive cybersecurity engineering.
- Secure coding.
- Software testing and quality assurance.
- Git and collaborative development workflows.
- Continuous integration and DevSecOps practices.

## Author

**Mendenson Mota**

Cybersecurity Solutions student at Bow Valley College, Calgary, Alberta, Canada.

GitHub: [mendenson](https://github.com/mendenson)

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

## Disclaimer

This software is provided for educational and authorized defensive security purposes. Users are responsible for ensuring that their use complies with applicable laws, organizational policies, and network monitoring permissions.