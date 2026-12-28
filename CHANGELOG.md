# Changelog

All notable changes to NetSentinel are documented
in this file.

## [Unreleased]

Target release: v0.6.0 — Interactive Security Dashboard.

### Added

- Streamlit-based interactive security dashboard.
- In-memory PCAP and PCAPNG capture processing.
- Interactive traffic statistics and visualization.
- Protocol distribution and destination port charts.
- Source and destination endpoint rankings.
- Traffic timeline visualization.
- Interactive packet metadata explorer.
- Traffic filtering by protocol, IP address, and port.
- Rule-based threat detection interface.
- Alert filtering by severity, rule, and source IP.
- Baseline-based ML anomaly detection interface.
- ML decision score visualization.
- Structured JSON investigation report downloads.
- Dashboard navigation with four dedicated workspaces.
- Custom cybersecurity-oriented dark theme.
- Dashboard screenshots and technical documentation.
- Security and functional assessment for v0.6.0.

### Changed

- Extended offline investigation capabilities beyond
  the command-line interface.
- Reused existing analysis and detection modules
  within the graphical interface.
- Improved investigation state management.
- Separated presentation filters from the complete
  capture used for detection and reporting.
- Expanded automated regression testing.
- Updated project architecture documentation.

### Security

- Localhost dashboard binding by default.
- Bounded capture file sizes and packet counts.
- Capture format and signature validation.
- Structured metadata processing with payload exclusion.
- Separate baseline and target validation.
- Disabled Streamlit usage statistics.
- Added dashboard security regression tests.
- Maintained dependency auditing, static security
  analysis, and Git history secret scanning.

### Validation

- 275 automated tests passed.
- 35 dashboard tests passed.
- 98.75% combined statement and branch coverage.
- 98.40% dashboard module coverage.
- No findings reported by local Bandit analysis.
- Dependency consistency check passed.

### Known Issues

- CVE-2026-137940 affects Pillow 13.0.0, a
  transitive dashboard dependency.
- Dependency security auditing remains blocked.
- Official release and merge are pending remediation.
- Public dashboard deployment has not been validated.

See GitHub Issue #8 for vulnerability tracking:

https://github.com/mendenson/netsentinel/issues/8

## [0.5.0] — Machine Learning Anomaly Detection

- Behavioral feature extraction.
- Isolation Forest model training.
- Baseline validation.
- Anomaly scoring and classification.
- Hybrid rule-based and ML investigation reports.
- Independent synthetic model evaluation.
- Expanded automated regression testing.

## [0.4.0] — Reporting and Offline Analysis

- Offline PCAP and PCAPNG investigation.
- Structured investigation reports.
- Operational logging.
- Export and reporting safeguards.

## [0.3.0] — Threat Detection

- Rule-based network threat detection.
- Vertical TCP port scan detection.
- Traffic burst detection.
- Horizontal TCP port scan detection.

## [0.2.0] — Traffic Analysis

- Protocol distribution.
- Endpoint statistics.
- Network flow aggregation.
- Statistical traffic analysis.

## [0.1.0] — Packet Capture Foundation

- Modular Python project structure.
- Network interface discovery.
- Configurable live packet capture.
- Structured packet metadata extraction.
- Initial command-line interface.

## Release History

https://github.com/mendenson/netsentinel/releases