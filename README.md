# NetSentinel

A modular Python-based network security monitoring, traffic analysis,
and rule-based threat detection toolkit with offline PCAP analysis
and structured investigation reporting.

![Python](https://img.shields.io/badge/Python-3.12%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Linux%20%2F%20Windows%20offline-lightgrey)
[![Release](https://img.shields.io/github/v/release/mendenson/netsentinel?label=Release)](https://github.com/mendenson/netsentinel/releases/latest)
![License](https://img.shields.io/badge/License-MIT-green)
[![NetSentinel CI](https://github.com/mendenson/netsentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mendenson/netsentinel/actions/workflows/ci.yml)
![Coverage](https://img.shields.io/badge/v0.4.0%20Coverage-99.04%25-brightgreen)
![Tests](https://img.shields.io/badge/v0.4.0%20Tests-175%20passed-brightgreen)

## Overview

NetSentinel is a defensive cybersecurity toolkit designed for
network visibility, traffic analysis, and the identification
of potentially suspicious network activity.

It combines live packet capture, offline capture analysis,
statistical aggregation, rule-based detection, and structured
reporting through a unified command-line interface.

Designed for:

- Cybersecurity laboratories
- Authorized network monitoring
- Network troubleshooting
- Foundational SOC analysis workflows
- Offline network security investigations

## Features

### Packet Capture and Offline Analysis

- Network interface discovery
- Configurable live packet capture
- Offline PCAP and PCAPNG analysis
- IPv4 and basic IPv6 support
- TCP, UDP, ICMP, and ICMPv6 identification
- Structured packet metadata extraction
- UTC timestamps and TCP flag identification
- Bounded capture file size and packet count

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
timestamps, thresholds, and supporting evidence.

Alerts represent potentially suspicious patterns,
not confirmed security incidents.

### Reporting and Export

- Human-readable traffic and detection reports
- JSON and CSV packet metadata export
- Structured JSON investigation reports
- JSON Lines operational logging
- Run identifiers for report and log correlation
- Execution status and packet statistics
- Protection against accidental file overwriting

### Security and Privacy

- Metadata-only retention
- Sensitive payload exclusion
- Bounded capture resources
- Capture file signature validation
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
    B --> C[Live Packet Capture]
    B --> D[Offline PCAP Reader]
    C --> E[Metadata Extraction]
    D --> E
    E --> F[Structured Metadata]
    F --> G[Traffic Analysis]
    F --> H[Threat Detection]
    F --> I[Metadata Export]
    G --> J[Investigation Reporting]
    H --> J
    J --> K[Console and JSON Reports]
    I --> L[JSON and CSV Files]
    A --> M[Operational Logging]
    M --> N[JSONL Events]
    A -. Shared Run ID .-> J
    A -. Shared Run ID .-> M
```

The modular architecture separates data acquisition,
metadata processing, analysis, detection, reporting,
and operational logging into independently testable components.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.12+ | Core application |
| Scapy | Packet capture and processing |
| argparse | Command-line interface |
| JSON, CSV | Structured data exchange |
| UUID | Execution correlation |
| pytest | Automated testing |
| pytest-cov | Code coverage |
| Bandit | Static security analysis |
| pip-audit | Dependency vulnerability auditing |
| Gitleaks | Secret scanning |
| GitHub Actions | Continuous integration |

## Installation

Requirements:

- Python 3.12 or later
- Git
- Linux for validated live packet capture
- Linux or Windows for offline analysis
- Appropriate permissions for live monitoring

### Linux

```bash
git clone https://github.com/mendenson/netsentinel.git
cd netsentinel

python3 -m venv .venv
source .venv/bin/activate

python -m pip install -e .
```

### Windows PowerShell

```powershell
git clone https://github.com/mendenson/netsentinel.git
cd netsentinel

py -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install -e .
```

Offline analysis does not require live packet capture privileges.

Live packet capture on Windows has not been validated.

## Usage

Display available options:

```bash
python -m netsentinel.capture --help
```

### Live Traffic Analysis and Detection

Linux example:

```bash
sudo .venv/bin/python -m netsentinel.capture \
    --interface lo \
    --count 1000 \
    --timeout 30 \
    --analyze --detect
```

### Offline Capture Analysis

```bash
python -m netsentinel.capture --read sample.pcap --analyze --detect
```

Replace `sample.pcap` with an existing, authorized capture file.

PCAPNG files are also supported.

### Complete Investigation Workflow

Create a local output directory before exporting files.

Linux:

```bash
mkdir -p exports
```

Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force exports
```

Run the complete investigation:

```bash
python -m netsentinel.capture --read sample.pcap --analyze --detect --export-json exports/metadata.json --export-csv exports/metadata.csv --report exports/investigation.json --log-file exports/run.jsonl
```

### Generated Outputs

| File | Content |
|---|---|
| metadata.json | Individual packet metadata |
| metadata.csv | Tabular packet metadata |
| investigation.json | Investigation summary and detection evidence |
| run.jsonl | Structured operational events |

Reports and operational logs share a unique run identifier.

Existing output files are not overwritten.

Capture files and generated exports must be treated as
potentially sensitive information and excluded from version control.

## Command-Line Arguments

| Argument | Description | Default |
|---|---|---|
| `--interface` | Live network interface | lo |
| `--read` | Offline PCAP or PCAPNG file | None |
| `--count` | Maximum packet observations | 10 live / 1000 offline |
| `--timeout` | Live capture duration in seconds | 15 |
| `--analyze` | Traffic analysis report | False |
| `--detect` | Threat detection report | False |
| `--export-json` | JSON metadata output path | None |
| `--export-csv` | CSV metadata output path | None |
| `--report` | Investigation report output path | None |
| `--log-file` | JSONL operational log output path | None |
| `--help` | Display available options | N/A |

Resource limits:

- Packet count: 1–1,000 observations
- Live capture duration: 1–300 seconds
- Offline capture file size: 50 MiB

Live capture and offline file input are mutually exclusive.

## Example Investigation

A synthetic offline capture containing 12 TCP packet
observations was used to validate the investigation workflow.

| Metric | Result |
|---|---|
| Packet observations | 12 |
| Captured packet bytes | 648 |
| Protocol | TCP |
| Directional flows | 12 |
| Alerts | 1 |
| Detection rule | NS-001 |
| Severity | Medium |
| Execution exit code | 0 |

The investigation report and operational log were successfully
correlated using the same run identifier.

No packets were transmitted during the synthetic demonstration.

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
│   ├── reporting.py
│   ├── export.py
│   └── runlog.py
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

Run automated tests:

```bash
python -m pytest -q
```

Run tests with coverage:

```bash
python -m pytest --cov=netsentinel --cov-branch --cov-report=term-missing --cov-fail-under=90
```

### v0.4.0 Validation

| Metric | Result |
|---|---|
| Automated tests | 175 passed |
| Test success rate | 100% |
| Statement coverage | 99.34% |
| Combined statement and branch coverage | 99.04% |
| Detection module coverage | 100% |
| Export module coverage | 100% |
| Operational logging module coverage | 100% |
| Detection rules | 3 |
| Minimum CI coverage threshold | 90% |

Local validation was performed on Windows using Python 3.14.11.
Continuous integration was validated on Linux using Python 3.12.16.

Continuous integration includes regression testing,
coverage enforcement, dependency auditing, static
security analysis, and secret scanning.

Coverage metrics represent the v0.4.0 validation snapshot,
not live coverage measurements.

## Technical Documentation

- [v0.1.0 Security Assessment](docs/security-assessment.md)
- [v0.2.0 Security and Privacy Assessment](docs/security-assessment-v0.2.0.md)
- [v0.2.0 Performance Benchmark](docs/performance-benchmark.md)
- [v0.3.0 Security Assessment](docs/security-assessment-v0.3.0.md)
- [v0.4.0 Security and Functional Assessment](docs/security-assessment-v0.4.0.md)

The historical performance benchmark evaluates synthetic
metadata processing and report generation, not live capture
throughput or offline parsing performance.

## Known Limitations

- Live packet capture has been validated on Linux only.
- IPv6 extension headers are not fully processed.
- Fragmented IP packets are not reassembled.
- Loopback captures may contain duplicate observations.
- Detection uses fixed time windows and heuristic thresholds.
- False positives and false negatives are possible.
- Analysis is limited to the configured packet and file limits.
- Capture signature validation does not guarantee file integrity.
- Exported metadata may contain sensitive network information.
- Operational logs are local and not tamper-proof.
- Logs and reports do not establish forensic chain of custody.
- Unexpected interruptions may leave incomplete logs or exports.
- Production throughput and detection accuracy are not established.

The absence of alerts does not establish that a network is secure.

## Development Roadmap

- [x] Phase 1 — Packet Capture Foundation (v0.1.0)
- [x] Phase 2 — Traffic Analysis (v0.2.0)
- [x] Phase 3 — Threat Detection (v0.3.0)
- [x] Phase 4 — Reporting and Offline Analysis (v0.4.0)
- [ ] Phase 5 — Advanced Analysis and Anomaly Detection

## Author

**Mendenson Mota**

Cybersecurity Solutions student at Bow Valley College,
Calgary, Alberta, Canada.

GitHub: [mendenson](https://github.com/mendenson)

## License

MIT License. See [LICENSE](LICENSE).

## Disclaimer

NetSentinel is intended for educational and authorized
defensive security purposes.

Only run reviewed, trusted code with elevated privileges.

Capture and analyze traffic exclusively on systems,
networks, and capture files for which you have authorization.