# NetSentinel

A modular Python-based defensive cybersecurity toolkit for network traffic monitoring, rule-based threat detection, machine learning anomaly detection, and offline security investigations.

![Python](https://img.shields.io/badge/Python-3.12%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Linux%20%2F%20Windows%20offline-lightgrey)
[![Release](https://img.shields.io/github/v/release/mendenson/netsentinel?label=Release)](https://github.com/mendenson/netsentinel/releases/latest)
![License](https://img.shields.io/badge/License-MIT-green)
[![NetSentinel CI](https://github.com/mendenson/netsentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mendenson/netsentinel/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/badge/v0.5.0%20Coverage-98.86%25-brightgreen)](https://github.com/mendenson/netsentinel/actions/runs/51263063154)
[![Tests](https://img.shields.io/badge/v0.5.0%20Tests-206%20passed-brightgreen)](https://github.com/mendenson/netsentinel/actions/runs/51263063154)

> [!NOTE]
> **Development Preview — v0.6.0**
>
> The interactive security dashboard is implemented
> in the `feature/interactive-dashboard` branch.
> The latest stable release remains v0.5.0.
>
> Dashboard release is currently blocked by an
> upstream dependency vulnerability tracked in
> [Issue #8](https://github.com/mendenson/netsentinel/issues/8).

## Overview

NetSentinel combines network visibility, statistical traffic analysis, rule-based detection, and unsupervised machine learning through a unified command-line interface and an interactive offline investigation dashboard currently available in the development branch.

The project is designed for:

- Cybersecurity laboratories
- Authorized network monitoring
- Network troubleshooting
- Foundational SOC analyst workflows
- Offline network security investigations
- Behavioral anomaly detection experiments

## Dashboard Preview

The following screenshots demonstrate the NetSentinel
interactive dashboard using controlled synthetic
network traffic.

### Traffic Overview

![NetSentinel Traffic Overview](docs/screenshots/dashboard-overview.webp)

<details>
<summary><strong>Threat Detection</strong></summary>

![NetSentinel Threat Detection](docs/screenshots/dashboard-threat-detection.webp)

Rule-based threat detection with supporting evidence,
severity classifications, and interactive alert filters.

</details>

<details>
<summary><strong>Packet Explorer</strong></summary>

![NetSentinel Packet Explorer](docs/screenshots/dashboard-packet-explorer.webp)

Interactive inspection of structured packet metadata.

</details>

<details>
<summary><strong>Investigation Reports</strong></summary>

![NetSentinel Investigation Reports](docs/screenshots/dashboard-reports.webp)

Structured investigation summaries and JSON report downloads.

</details>

All screenshots use synthetic network traffic.
The dashboard is currently a development preview.

## Features

### Packet Capture and Offline Analysis

- Network interface discovery
- Configurable live packet capture
- Offline PCAP and PCAPNG processing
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

### Rule-Based Threat Detection

| Rule | Detection | Default Threshold | Window |
|---|---|---|---|
| NS-001 | Vertical TCP port scan | 10 distinct ports | 10 seconds |
| NS-002 | Traffic burst | 100 packets | 1 second |
| NS-003 | Horizontal TCP port scan | 10 distinct hosts | 10 seconds |

Alerts include rule identifiers, severity levels, timestamps, thresholds, and supporting evidence.

Alerts represent potentially suspicious behavior, not confirmed attacks.

### Machine Learning Anomaly Detection

NetSentinel uses an unsupervised Isolation Forest model trained locally on reference network traffic.

Implemented capabilities:

- Behavioral feature extraction per source IP and 10-second window
- Baseline feature validation
- In-memory model training
- Independent target traffic classification
- Anomaly decision scores
- Structured behavioral evidence
- Hybrid rule-based and ML investigation reports

The model uses five behavioral features:

| Feature | Description |
|---|---|
| Packet count | Number of packet observations |
| Unique destination IPs | Destination host diversity |
| Unique destination ports | Destination port diversity |
| SYN ratio | Proportion of TCP SYN packets without ACK |
| Average packet size | Mean captured packet size |

The Isolation Forest uses 100 trees, a fixed random state, and automatic contamination handling.

Negative decision scores indicate anomalous observations. Scores are not attack probabilities.

No external AI service or serialized model file is required.

### Reporting and Export

- Human-readable traffic analysis reports
- Rule-based threat detection reports
- Machine learning anomaly reports
- JSON and CSV metadata export
- Structured JSON investigation reports
- JSON Lines operational logging
- Run identifiers for execution correlation
- Protection against accidental file overwriting

### Security and Privacy

- Metadata-only processing and retention by the application
- Sensitive payload exclusion from metadata exports
- Bounded capture resources
- Capture file signature validation
- Command-line input validation
- Runtime exception handling
- Separate baseline and target capture files
- Automated privacy regression testing
- Dependency vulnerability auditing
- Static security analysis
- Git history secret scanning

### Interactive Security Dashboard

The Streamlit-based dashboard provides a graphical
interface for offline network security investigations.

- PCAP and PCAPNG file uploads
- In-memory capture processing
- Configurable packet processing limits
- Interactive traffic visualization
- Protocol and endpoint statistics
- Destination port distribution
- Traffic timeline visualization
- Interactive packet and alert filters
- Rule-based threat detection
- Baseline-based ML anomaly detection
- Structured JSON investigation report downloads
- Dedicated dark cybersecurity theme
- Organized investigation navigation

The dashboard includes four workspaces:

| Workspace | Purpose |
|---|---|
| Overview | Traffic statistics and visualization |
| Threat Detection | Rule-based alerts and ML analysis |
| Packet Explorer | Filtered packet metadata |
| Reports | Structured investigation report downloads |

Traffic filters affect the Overview and Packet Explorer
workspaces. Detection and investigation reports use
the complete processed capture independently of
traffic filters.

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
    F --> H[Rule-Based Detection]
    F --> I[Metadata Export]
    F --> J[Target Behavioral Features]

    K[Reference PCAP or PCAPNG] --> L[Baseline Metadata]
    L --> M[Baseline Features]
    M --> N[Isolation Forest Training]

    N --> O[Anomaly Scoring]
    J --> O

    G --> P[Investigation Reporting]
    H --> P
    O --> P

    P --> Q[Console and JSON Reports]
    I --> R[JSON and CSV Files]

    A --> S[Operational Logging]
    S --> T[JSONL Events]

    A -. Shared Run ID .-> P
    A -. Shared Run ID .-> S
```

The modular architecture separates data acquisition, metadata processing, statistical analysis, rule-based detection, machine learning, reporting, and operational logging.

### Dashboard Architecture

```mermaid
flowchart TD
    A[Streamlit Dashboard] --> B[Capture Upload]
    B --> C[Input Validation]
    C --> D[In-Memory Capture Processing]
    D --> E[Structured Packet Metadata]

    E --> F[Traffic Filtering]
    F --> G[Overview]
    F --> H[Packet Explorer]

    E --> I[Rule-Based Detection]
    J[Reference Capture] --> K[Baseline Training]
    K --> L[ML Anomaly Detection]
    E --> L

    I --> M[Threat Detection]
    L --> M

    E --> N[Investigation Reporting]
    I --> N
    L --> N
    N --> O[JSON Report Download]
```

The dashboard reuses the existing NetSentinel analysis, detection, feature extraction, and reporting modules.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.12+ | Core application |
| Scapy | Packet capture and processing |
| scikit-learn | Isolation Forest anomaly detection |
| argparse | Command-line interface |
| JSON, CSV | Structured data exchange |
| UUID | Execution correlation |
| pytest | Automated testing |
| pytest-cov | Code coverage |
| Bandit | Static security analysis |
| pip-audit | Dependency vulnerability auditing |
| Gitleaks | Secret scanning |
| GitHub Actions | Continuous integration |
| Streamlit | Interactive security dashboard |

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
sudo .venv/bin/python -m netsentinel.capture --interface lo --count 1000 --timeout 30 --analyze --detect
```

### Offline Traffic Analysis

```bash
python -m netsentinel.capture --read sample.pcap --analyze --detect
```

### Machine Learning Anomaly Detection

```bash
python -m netsentinel.capture --read sample.pcap --baseline reference.pcap
```

The baseline must contain between 30 and 1,000 behavioral windows with varied observations.

The baseline and target must be separate capture files. Use trusted and representative reference traffic.

The baseline reader processes a maximum of 1,000 packet observations, independently of the target packet limit.

### Complete Hybrid Investigation

Create a local output directory:

Linux:

```bash
mkdir -p exports
```

Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force exports
```

Run the investigation:

```bash
python -m netsentinel.capture --read sample.pcap --baseline reference.pcap --analyze --detect --export-json exports/metadata.json --export-csv exports/metadata.csv --report exports/investigation.json --log-file exports/run.jsonl
```

Replace the example capture filenames with existing authorized files. PCAPNG files are also supported.

### Generated Outputs

| File | Content |
|---|---|
| metadata.json | Individual packet metadata |
| metadata.csv | Tabular packet metadata |
| investigation.json | Investigation summary, alerts, and optional ML results |
| run.jsonl | Structured operational events |

Investigation reports without ML use schema version 1. ML-enabled reports use schema version 2.

Reports and operational logs share a unique run identifier.

Existing output files are not overwritten.

Capture files and generated exports must be treated as potentially sensitive information and excluded from version control.

### Interactive Dashboard — Development Preview

> [!WARNING]
> The dashboard is currently a development preview.
> Dependency security remediation is pending.
> Use only controlled synthetic captures in a local
> development environment.

From the repository root, while working on the dashboard
development branch, install the optional dependencies:

```bash
python -m pip install -e ".[dashboard]"
```

Launch the dashboard:

```bash
python -m streamlit run src/netsentinel/dashboard.py
```

Open the local dashboard:

http://127.0.0.1:8501

#### Investigation Workflow

1. Upload a PCAP or PCAPNG capture.
2. Configure the maximum packet count.
3. Select **Analyze capture**.
4. Review the traffic statistics in **Overview**.
5. Investigate alerts in **Threat Detection**.
6. Optionally upload a representative ML baseline.
7. Examine individual records in **Packet Explorer**.
8. Download the investigation report from **Reports**.

#### Dashboard Resource Limits

| Resource | Limit |
|---|---|
| Target capture file | 50 MiB |
| Target packet observations | 1–1,000 |
| Baseline packet observations | Up to 1,000 |
| Baseline behavioral windows | 30–1,000 |
| Server address | 127.0.0.1 |
| Default server port | 8501 |

The dashboard does not provide live packet capture.
Use the command-line interface for authorized live
network monitoring.

## Command-Line Arguments

| Argument | Description | Default |
|---|---|---|
| `--interface` | Live network interface | lo |
| `--read` | Offline PCAP or PCAPNG file | None |
| `--baseline` | Reference capture for model training | None |
| `--count` | Maximum target packet observations | 10 live / 1000 offline |
| `--timeout` | Live capture duration in seconds | 15 |
| `--analyze` | Traffic analysis report | False |
| `--detect` | Rule-based threat detection report | False |
| `--export-json` | JSON metadata output path | None |
| `--export-csv` | CSV metadata output path | None |
| `--report` | Investigation report output path | None |
| `--log-file` | JSONL operational log output path | None |
| `--help` | Display available options | N/A |

Resource limits:

- Packet count: 1–1,000 observations
- Live capture duration: 1–300 seconds
- Offline capture file size: 50 MiB

Live capture and offline target file input are mutually exclusive.

## Example Hybrid Investigation

A controlled synthetic PCAP was used to validate the hybrid detection workflow.

| Metric | Measured Result |
|---|---:|
| Target packet observations | 12 |
| Captured packet bytes | 648 |
| Directional flows | 12 |
| Baseline packet observations | 591 |
| Baseline windows | 60 |
| Rule-based alerts | 1 |
| Detection rule | NS-001 |
| Severity | Medium |
| ML windows analyzed | 1 |
| ML anomalies | 1 |
| ML decision score | -0.168420 |
| Execution exit code | 0 |

The investigation report and operational log were successfully correlated using the same run identifier.

No packets were transmitted during the synthetic demonstration.

## Machine Learning Evaluation

Run the reproducible evaluation:

```bash
python benchmarks/evaluate_anomaly_model.py
```

The evaluation uses separate synthetic training and evaluation datasets with fixed random seeds.

| Dataset | Behavioral Windows | Packet Observations |
|---|---:|---:|
| Training baseline | 60 | 622 |
| Evaluation dataset | 50 | 870 |

### Confusion Matrix

| Actual Label | Predicted Inlier | Predicted Anomaly |
|---|---:|---:|
| Benign | 5 | 25 |
| Suspicious | 0 | 20 |

### Measured Performance

| Metric | Result |
|---|---:|
| Accuracy | 50.00% |
| Precision | 44.44% |
| Recall | 100.00% |
| F1-score | 0.6154 |
| False positive rate | 83.33% |

The model identified all predefined suspicious scenarios in this experiment but also generated a high number of false positives.

Legitimate high-volume traffic and suspicious traffic bursts deliberately share the same feature-generating distribution.

These results demonstrate the limitations of context-free anomaly detection. They do not establish real-world attack detection accuracy.

The ML engine is intended to complement analyst investigation, not autonomously confirm threats.

## Project Structure

```text
netsentinel/
├── .github/workflows/
├── .streamlit/
│   └── config.toml
├── benchmarks/
│   └── evaluate_anomaly_model.py
├── docs/
├── src/netsentinel/
│   ├── __init__.py
│   ├── capture.py
│   ├── analysis.py
│   ├── detection.py
│   ├── features.py
│   ├── anomaly.py
│   ├── dashboard.py
│   ├── reporting.py
│   ├── export.py
│   └── runlog.py
├── tests/
├── LICENSE
├── README.md
└── pyproject.toml
```

## Testing and Quality Assurance

Install development and security dependencies:

```bash
python -m pip install -e ".[dev,security]"
```

Run automated tests:

```bash
python -m pytest -q
```

Measure statement and branch coverage:

```bash
python -m pytest --cov=netsentinel --cov-branch --cov-report=term-missing --cov-fail-under=90
python -m coverage report --precision=2
```

### v0.5.0 Validation

| Metric | Measured Result |
|---|---:|
| Automated tests | 206 passed |
| Test success rate | 100% |
| Statement coverage | 99.12% |
| Combined statement and branch coverage | 98.86% |
| Feature engineering module coverage | 100% |
| Anomaly detection module coverage | 100% |
| Rule-based detection module coverage | 100% |
| Detection rules | 3 |
| Minimum CI coverage threshold | 90% |

Local validation was performed on Windows using Python 3.14.11.

Linux CI validation used Python 3.12.16.

The validated workflow passed regression testing, dependency consistency checks, vulnerability auditing, static security analysis, and secret scanning.

Evidence: [NetSentinel CI #56](https://github.com/mendenson/netsentinel/actions/runs/51263063154).

Coverage and test badges represent measured v0.5.0 validation results, not live coverage measurements or detection accuracy.

### v0.6.0 Development Validation

| Metric | Measured Result |
|---|---:|
| Automated tests | 275 passed |
| Dashboard tests | 35 passed |
| Test success rate | 100% |
| Combined statement and branch coverage | 98.75% |
| Dashboard module coverage | 98.40% |
| Local Bandit findings | 0 |
| Minimum CI coverage threshold | 90% |

Local validation was performed on Windows using
Python 3.14.11.

Linux CI testing and dependency consistency checks
passed. Secret scanning also passed.

The dependency security audit remains blocked by
CVE-2026-137940 in Pillow.

See [Issue #8](https://github.com/mendenson/netsentinel/issues/8)
for remediation tracking.

These results represent development validation,
not an officially released version.

## Technical Documentation

- [v0.1.0 Security Assessment](docs/security-assessment.md)
- [v0.2.0 Security and Privacy Assessment](docs/security-assessment-v0.2.0.md)
- [v0.2.0 Performance Benchmark](docs/performance-benchmark.md)
- [v0.3.0 Security Assessment](docs/security-assessment-v0.3.0.md)
- [v0.4.0 Security and Functional Assessment](docs/security-assessment-v0.4.0.md)
- [v0.5.0 Security, Functional and ML Assessment](docs/security-assessment-v0.5.0.md)
- [v0.6.0 Security and Functional Assessment — Development Preview](docs/security-assessment-v0.6.0.md)

The historical performance benchmark evaluates synthetic metadata processing and report generation, not live capture throughput or offline parsing performance.

## Known Limitations

- Live capture has been validated on Linux only.
- ML integration has been manually validated using offline captures.
- IPv6 extension headers are not fully processed.
- Fragmented IP packets are not reassembled.
- Loopback captures may contain duplicate observations.
- Rule-based detection uses fixed windows and heuristic thresholds.
- ML accuracy depends on baseline quality and representativeness.
- The synthetic benchmark produced a high false positive rate.
- Anomaly scores do not represent attack probabilities.
- Analysis is limited to configured packet and file limits.
- Capture signature validation does not guarantee file integrity.
- Exported metadata may contain sensitive network information.
- Operational logs are local and not tamper-proof.
- Reports and logs do not establish forensic chain of custody.
- Unexpected interruptions may leave incomplete outputs.
- Production throughput and real-world detection performance are not established.
- The dashboard supports offline investigations only.
- The dashboard is designed for local use and does not
  implement production authentication or access control.
- Uploaded capture data may remain in memory during
  the investigation session.
- Public dashboard deployment has not been validated.
- Dashboard release is pending remediation of the
  upstream Pillow dependency vulnerability.

The absence of alerts does not establish that a network is secure.

## Development Roadmap

- [x] Phase 1 — Packet Capture Foundation (v0.1.0)
- [x] Phase 2 — Traffic Analysis (v0.2.0)
- [x] Phase 3 — Threat Detection (v0.3.0)
- [x] Phase 4 — Reporting and Offline Analysis (v0.4.0)
- [x] Phase 5 — Machine Learning Anomaly Detection (v0.5.0)
- [ ] Phase 6 — Interactive Security Dashboard (v0.6.0)
  - Implementation completed
  - Documentation in progress
  - Security remediation pending
  - Release pending

## Author

**Mendenson Mota**

Cybersecurity Solutions student at Bow Valley College,
Calgary, Alberta, Canada.

GitHub: [mendenson](https://github.com/mendenson)

## License

MIT License. See [LICENSE](LICENSE).

## Disclaimer

NetSentinel is intended for educational and authorized defensive security purposes.

Only run reviewed, trusted code with elevated privileges.

Capture and analyze traffic exclusively on systems, networks, and capture files for which you have authorization.