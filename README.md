
# NetSentinel

A modular Python-based network traffic monitoring, analysis,
and rule-based threat detection toolkit.

![Python](https://img.shields.io/badge/Python-3.12%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey)
[![Release](https://img.shields.io/github/v/release/mendenson/netsentinel?label=Release)](https://github.com/mendenson/netsentinel/releases/latest)
![License](https://img.shields.io/badge/License-MIT-green)
[![NetSentinel CI](https://github.com/mendenson/netsentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mendenson/netsentinel/actions/workflows/ci.yml)
![Tests](https://img.shields.io/badge/v0.3.0%20Tests-133%20passed-brightgreen)
![Coverage](https://img.shields.io/badge/v0.3.0%20Coverage-99.56%25-brightgreen)
![Tests](https://img.shields.io/badge/v0.3.0%20Tests-144%20passed-brightgreen)

## Overview

NetSentinel is a defensive cybersecurity toolkit designed
for network visibility, traffic analysis, and the identification
of potentially suspicious network activity.

The project combines packet metadata extraction, statistical
traffic analysis, and rule-based threat detection through
a unified command-line interface.

Designed for:

- Cybersecurity laboratories
- Authorized network monitoring
- Network troubleshooting
- Foundational SOC analysis workflows

## Features

### Packet Capture

- Network interface discovery
- Configurable live packet capture
- IPv4 and basic IPv6 support
- TCP, UDP, ICMP, and ICMPv6 identification
- Structured packet metadata extraction
- UTC timestamps and TCP flag identification

### Traffic Analysis

- Protocol distribution
- Source and destination endpoint statistics
- Top talker identification
- Packet size and traffic volume statistics
- Directional network flow aggregation
- Time-window analysis

### Threat Detection

| Rule | Detection | Default Threshold | Window |
|---|---|---|---|
| NS-001 | Vertical TCP port scan | 10 distinct ports | 10 seconds |
| NS-002 | Traffic burst | 100 packets | 1 second |
| NS-003 | Horizontal TCP port scan | 10 distinct hosts | 10 seconds |

Detection alerts include rule identifiers, severity levels,
source addresses, timestamps, thresholds, and supporting evidence.

Alerts represent potentially suspicious patterns,
not confirmed security incidents.

### Security and Privacy

- Callback-based metadata extraction
- Sensitive payload exclusion
- Bounded capture resources
- Command-line input validation
- Runtime exception handling
- Automated privacy regression testing
- Dependency vulnerability auditing
- Static security analysis
- Git history secret scanning

## Architecture

```mermaid
flowchart TD
    A[Command-Line Interface] --> B[Input Validation]
    B --> C[Packet Capture]
    C --> D[Metadata Extraction]
    D --> E[Structured Metadata]
    E --> F[Traffic Analysis]
    E --> G[Threat Detection]
    E --> H[Packet Details]
    F --> I[Report Generation]
    G --> I
    I --> J[Terminal Output]
    H --> J
```

The modular architecture separates packet capture,
statistical analysis, threat detection, and reporting
into independently testable components.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.12+ | Core application |
| Scapy | Packet capture and processing |
| argparse | Command-line interface |
| pytest | Automated testing |
| pytest-cov | Code coverage |
| Bandit | Static security analysis |
| pip-audit | Dependency vulnerability auditing |
| Gitleaks | Secret scanning |
| GitHub Actions | Continuous integration |

## Installation

Requirements:

- Linux
- Python 3.12+
- Git
- Appropriate privileges for live packet capture

```bash
git clone https://github.com/mendenson/netsentinel.git
cd netsentinel

python3 -m venv .venv
source .venv/bin/activate

python -m pip install -e .
```

## Usage

Display available options:

```bash
python -m netsentinel.capture --help
```

Basic packet capture:

```bash
sudo .venv/bin/python -m netsentinel.capture \
    --interface lo --count 100 --timeout 15
```

Traffic analysis:

```bash
sudo .venv/bin/python -m netsentinel.capture \
    --interface lo --count 1000 --timeout 30 --analyze
```

Threat detection:

```bash
sudo .venv/bin/python -m netsentinel.capture \
    --interface lo --count 1000 --timeout 30 --detect
```

Combined analysis and detection:

```bash
sudo .venv/bin/python -m netsentinel.capture \
    --interface lo --count 1000 --timeout 30 \
    --analyze --detect
```

### Command-Line Arguments

| Argument | Description | Default |
|---|---|---|
| `--interface` | Network interface | lo |
| `--count` | Maximum packet count | 10 |
| `--timeout` | Capture duration in seconds | 15 |
| `--analyze` | Traffic analysis report | False |
| `--detect` | Threat detection report | False |
| `--help` | Display available options | N/A |

Capture limits: 1–1,000 packets and 1–300 seconds.

## Example Detection Report

Illustrative output using synthetic packet metadata:

```text
NetSentinel - Threat Detection Report
========================================
Packets inspected: 10
Alerts generated: 1

[MEDIUM] NS-001 - Potential TCP Port Scan
Source IP: 192.0.2.10
Window start: 2026-12-16T18:00:00+00:00
Window duration: 10 seconds
Threshold: 10
Destination IP: 192.0.2.20
Distinct ports: 10
Destination ports: 20, 21, 22, 23, 24, 25, 26, 27, 28, 29

Alerts indicate potential threats, not confirmed attacks.
```

## Project Structure

```text
netsentinel/
├── .github/workflows/
├── benchmarks/
├── docs/
├── src/netsentinel/
│   ├── __init__.py
│   ├── capture.py
│   ├── analysis.py
│   ├── detection.py
│   └── reporting.py
├── tests/
├── LICENSE
├── README.md
└── pyproject.toml
```

## Testing and Quality Assurance

Install development dependencies:

```bash
python -m pip install -e ".[dev,security]"
```

Run the automated test suite:

```bash
python -m pytest -q
```

Run tests with coverage:

```bash
python -m pytest \
    --cov=netsentinel \
    --cov-branch \
    --cov-report=term-missing \
    --cov-fail-under=90
```

### v0.3.0 Validation

| Metric | Result |
|---|---|
| Automated tests | 144 passed |
| Test success rate | 100% |
| Statement coverage | 99.69% |
| Combined statement and branch coverage | 99.56% |
| Detection module coverage | 100% |
| Detection rules | 3 |
| Minimum CI coverage threshold | 90% |
| Root privileges required for tests | No |

Continuous integration includes regression testing,
coverage enforcement, dependency auditing, static
security analysis, and secret scanning.

## Technical Documentation

- [v0.1.0 Security Assessment](docs/security-assessment.md)
- [v0.2.0 Security and Privacy Assessment](docs/security-assessment-v0.2.0.md)
- [v0.2.0 Performance Benchmark](docs/performance-benchmark.md)
- [v0.3.0 Security Assessment](docs/security-assessment-v0.3.0.md)

The performance benchmark evaluates synthetic metadata
processing and report generation, not live capture throughput.

## Known Limitations

- Developed and validated primarily on Linux.
- IPv6 extension headers are not fully processed.
- Fragmented IP packets are not reassembled.
- Loopback captures may contain duplicate observations.
- Detection uses fixed time windows and heuristic thresholds.
- CLI detection currently uses default thresholds.
- False positives and false negatives are possible.
- Reports are generated after capture completion.
- Live capture throughput and packet loss are not benchmarked.
- OS-level privilege separation is not implemented.

The absence of alerts does not establish that a network is secure.

## Development Roadmap

- [x] Phase 1 — Packet Capture Foundation (v0.1.0)
- [x] Phase 2 — Traffic Analysis (v0.2.0)
- [x] Phase 3 — Threat Detection (v0.3.0)
- [ ] Phase 4 — Reporting and Offline Analysis
- [ ] Phase 5 — Advanced Analysis

## Author

**Mendenson Mota**

Cybersecurity Solutions student at Bow Valley College,
Calgary, Alberta, Canada.

GitHub: [mendenson](https://github.com/mendenson)

## License

MIT License. See [LICENSE](LICENSE).

## Disclaimer

This software is intended for educational and authorized
defensive security purposes.

Only run reviewed, trusted code with elevated privileges.
Capture traffic exclusively on systems and networks where
you have explicit authorization.
