# NetSentinel — Security and Functional Assessment v0.6.0

## 1. Assessment Information

| Field | Details |
|---|---|
| Project | NetSentinel |
| Target version | v0.6.0 |
| Milestone | Interactive Security Dashboard |
| Assessment date | December 25, 2026 |
| Author | Mendenson Mota |
| Local environment | Windows x64 |
| Local Python version | 3.14.11 |
| CI environment | Linux x64 |
| CI Python version | 3.12 |
| Branch | feature/interactive-dashboard |
| Assessment reference commit | 738b28c |
| Release status | Blocked by dependency vulnerability |

## 2. Executive Summary

NetSentinel v0.6.0 introduces a Streamlit-based interactive
dashboard for offline network security investigations.

The dashboard integrates traffic visualization, interactive
packet filtering, rule-based threat detection, machine
learning anomaly detection, and structured investigation
report downloads.

Functional validation completed with 275 passing automated
tests and 98.75% combined statement and branch coverage.

Local static security analysis reported no findings.

Dependency vulnerability auditing identified an unresolved
vulnerability in Pillow 13.0.0, introduced as a transitive
dependency of Streamlit.

The dashboard remains a development preview. Publication
is blocked until the dependency vulnerability is remediated
and final continuous integration checks pass.

## 3. Assessment Scope

- Offline PCAP and PCAPNG upload.
- In-memory capture processing.
- Capture size and packet count validation.
- Interactive traffic visualization.
- Traffic and alert filtering.
- Rule-based threat detection integration.
- ML anomaly detection integration.
- Investigation report generation and download.
- Dashboard navigation and session-state handling.
- Functional regression testing.
- Dependency vulnerability auditing.
- Static security analysis.
- Git history secret scanning.

Production deployment, penetration testing, real-world
detection effectiveness, comprehensive resource exhaustion
testing, and forensic certification are outside scope.

## 4. Dashboard Architecture

The dashboard uses Streamlit as its presentation layer
and reuses the existing NetSentinel analysis, detection,
feature extraction, anomaly detection, and reporting modules.

The investigation workflow consists of four workspaces:

| Workspace | Responsibility |
|---|---|
| Overview | Network traffic statistics and visualization |
| Threat Detection | Rule-based alerts and ML analysis |
| Packet Explorer | Interactive metadata inspection |
| Reports | Structured investigation report export |

Traffic filters affect the Overview and Packet Explorer
workspaces without modifying the complete capture used
for threat detection and investigation reporting.

## 5. Resource and Configuration Controls

| Control | Configuration |
|---|---|
| Server binding | 127.0.0.1 |
| Default server port | 8501 |
| Usage statistics | Disabled |
| Maximum capture size | 50 MiB per file |
| Target packet observations | 1–1,000 |
| Baseline packet observations | Up to 1,000 |
| Minimum baseline windows | 30 |
| Maximum baseline windows | 1,000 |
| Supported capture formats | PCAP and PCAPNG |
| Serialized ML model loading | Not required |
| Processing mode | Offline |

These controls reduce the exposed application surface
and constrain normal capture processing.

They do not guarantee protection against resource exhaustion
or vulnerabilities in third-party file parsers.

## 6. Automated Test Results

Validation commands:

```bash
python -m pytest tests/test_dashboard.py -v
python -m pytest -q --cov=src/netsentinel --cov-branch --cov-report=term-missing --cov-fail-under=90
python -m coverage report --precision=2
```

### Test Summary

| Metric | Result |
|---|---:|
| Total automated tests | 275 |
| Passed | 275 |
| Failed | 0 |
| Dashboard tests | 35 |
| Additional tests since v0.5.0 | 69 |
| Executable statements | 914 |
| Uncovered statements | 8 |
| Branches | 290 |
| Partial branches | 7 |
| Combined statement and branch coverage | 98.75% |
| Minimum required coverage | 90% |

### Coverage by Module

| Module | Combined Coverage |
|---|---:|
| analysis.py | 100.00% |
| anomaly.py | 100.00% |
| capture.py | 98.29% |
| dashboard.py | 98.40% |
| detection.py | 100.00% |
| export.py | 100.00% |
| features.py | 100.00% |
| reporting.py | 97.17% |
| runlog.py | 100.00% |
| Overall | 98.75% |

Automated test coverage measures execution of application
code. It does not establish that the application is
defect-free, secure, or effective against real attacks.

## 7. Automated Security Verification

Security verification commands:

```bash
python -m pip check
python -m pip_audit --skip-editable
python -m bandit -r src/
```

| Security Control | Tool | Result |
|---|---|---|
| Dependency consistency | pip check | Passed |
| Dependency vulnerability auditing | pip-audit | Failed |
| Local static security analysis | Bandit | No findings reported |
| CI static security analysis | Bandit | Skipped after audit failure |
| Git history secret scanning | Gitleaks | Passed |
| Functional CI tests | pytest | Passed |
| Overall continuous integration | GitHub Actions | Failed |

The local Bandit scan reported zero findings.

The CI workflow did not complete its static security
analysis because the dependency audit returned a
non-zero exit status.

Functional test success must not be interpreted as
successful completion of all security checks.

Evidence:

- NetSentinel CI #67 — Dashboard refinement.
- NetSentinel CI #68 — Documentation and development validation.
- [NetSentinel CI workflow history](https://github.com/mendenson/netsentinel/actions/workflows/ci.yml).

## 8. Dependency Vulnerability Assessment

### 8.1 Vulnerability Identification

| Field | Details |
|---|---|
| Vulnerability | CVE-2026-137940 |
| Advisory | GHSA-rr9w-vmjp-9cg9 |
| Affected dependency | Pillow |
| Installed version | 13.0.0 |
| Introduced through | Streamlit 1.69.0 |
| Dependency type | Transitive |
| Severity | Moderate |
| CVSS score | 5.7 |
| Potential impact | Denial of Service |
| Patched release | None listed at assessment time |
| Status | Open |
| Tracking | GitHub Issue #8 |

The vulnerability involves integer arithmetic in Pillow's
ImageMath functionality and may cause an application
crash under specific image-processing conditions.

Its presence in the installed dependency establishes
dependency exposure, but does not demonstrate that
NetSentinel exposes an exploitable execution path.

### 8.2 Exposure Assessment

The dashboard is intended for PCAP and PCAPNG analysis,
rather than arbitrary image processing.

It runs locally using a loopback server address and
controlled synthetic capture files during development.

These conditions may reduce exposure but do not eliminate
the underlying dependency vulnerability.

Exploitability within NetSentinel has not been established
through dedicated security testing.

### 8.3 Remediation Strategy

- Monitor the upstream security advisory.
- Identify a compatible, officially patched Pillow release.
- Update the affected dependency.
- Verify dependency compatibility.
- Repeat automated functional and security tests.
- Confirm successful GitHub Actions execution.
- Document remediation and close GitHub Issue #8.

### 8.4 Release Decision

The dependency audit will remain enabled.

No vulnerability exclusions or audit suppressions are
planned.

The dashboard will not be merged into the main branch
or officially released until remediation and successful
final security verification.

References:

- [GitHub Security Advisory](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9)
- [Pillow on PyPI](https://pypi.org/project/pillow/)
- [NetSentinel Issue #8](https://github.com/mendenson/netsentinel/issues/8)

## 9. Functional and Security Regression Validation

| Scenario | Expected Behavior | Result |
|---|---|---|
| Initial dashboard state | Await capture upload | Passed |
| Valid PCAP upload | Process capture | Passed |
| Valid PCAPNG upload | Process capture | Passed |
| Invalid capture | Reject input | Passed |
| Packet processing limit | Respect configured limit | Passed |
| Capture without IP packets | Handle empty IP results | Passed |
| Capture replacement | Reset previous investigation | Passed |
| Traffic filtering | Filter displayed records | Passed |
| Filter reset | Restore unfiltered results | Passed |
| Rule-based detection | Evaluate processed capture | Passed |
| Alert filtering | Filter displayed alerts | Passed |
| Invalid ML baseline | Reject model training | Passed |
| Duplicate baseline content | Reject baseline | Passed |
| Insufficient baseline windows | Reject training | Passed |
| ML state reset | Clear stale analysis | Passed |
| Investigation report export | Generate structured JSON | Passed |
| Dashboard navigation | Preserve four workspaces | Passed |
| Sidebar controls | Preserve investigation inputs | Passed |

## 10. Controlled Dashboard Demonstration

A synthetic network capture was used to validate
the offline investigation workflow visually.

| Metric | Observed Result |
|---|---:|
| Total packet observations | 12 |
| IP packet observations | 12 |
| Non-IP observations | 0 |
| Captured IP bytes | 648 |
| Unique source IPs | 1 |
| Unique destination IPs | 1 |
| Directional flows | 12 |
| Rule-based alerts | 1 |
| Detection rule | NS-001 |
| Alert severity | Medium |
| Investigation schema version | 1 |

The captured traffic represents a controlled synthetic
scenario. The generated alert indicates potentially
suspicious behavior, not a confirmed attack.

The screenshots demonstrate rule-based investigation
without an active ML baseline. ML integration was
validated separately through automated tests.

Visual evidence:

- [Traffic Overview](screenshots/dashboard-overview.webp)
- [Threat Detection](screenshots/dashboard-threat-detection.webp)
- [Packet Explorer](screenshots/dashboard-packet-explorer.webp)
- [Investigation Reports](screenshots/dashboard-reports.webp)

## 11. Implemented Security and Privacy Controls

- Localhost server binding by default.
- Configurable packet processing limits.
- Bounded capture file size.
- Capture format and signature validation.
- In-memory capture processing.
- Payload exclusion from structured metadata exports.
- Separate baseline and target validation.
- Baseline feature validation.
- Investigation state invalidation when inputs change.
- Separation of presentation filters from detection scope.
- Local ML model training.
- No requirement for external AI services.
- Structured investigation report generation.
- Capture files and generated exports excluded from Git.
- Automated dependency vulnerability auditing.
- Automated static security analysis.
- Git history secret scanning.

Uploaded capture bytes may remain in application memory
during an investigation session.

Investigation reports may contain sensitive network
metadata and must be shared only with authorized recipients.

## 12. Residual Risks and Limitations

| Risk or Limitation | Current Treatment |
|---|---|
| Pillow dependency vulnerability | Open Issue #8; release blocked |
| Malformed capture files | Input validation and processing limits |
| Resource exhaustion | Bounded inputs; stress testing incomplete |
| Sensitive network metadata | Data minimization and controlled sharing |
| Capture data retained in memory | Local processing; no secure-erasure guarantee |
| Unauthorized dashboard access | Loopback binding; no application authentication |
| Public or cloud deployment | Not validated or recommended |
| ML false positives | Analyst review required |
| ML false negatives | Real-world detection effectiveness not established |
| Unrepresentative baseline | Baseline validation and documentation |
| Local data tampering | No tamper-proof storage |
| Forensic chain of custody | Outside assessment scope |

The historical v0.5.0 synthetic ML evaluation reported
an 83.33% false positive rate.

The dashboard does not independently improve the
accuracy of the underlying ML model.

See the v0.5.0 assessment for the original evaluation
methodology and limitations.

## 13. Release Readiness

| Release Criterion | Status |
|---|---|
| Dashboard functional implementation | Completed |
| Functional regression testing | Passed |
| Coverage threshold | Passed |
| Dashboard navigation validation | Passed |
| Rule-based detection integration | Passed |
| ML integration | Passed |
| Investigation report generation | Passed |
| Dependency consistency | Passed |
| Local static security analysis | Passed |
| Git history secret scanning | Passed |
| Dependency vulnerability auditing | Failed |
| Dependency remediation | Pending |
| Final CI verification | Pending |
| Merge into main | Blocked |
| Official release | Blocked |

## 14. Conclusion

NetSentinel v0.6.0 extends the existing command-line
cybersecurity toolkit with an interactive offline
investigation dashboard.

Functional validation completed with 275 passing automated
tests and 98.75% combined statement and branch coverage.

The dashboard provides a structured investigation
workflow suitable for controlled educational and
defensive cybersecurity laboratories.

An unresolved upstream dependency vulnerability prevents
official release at the time of this assessment.

Publication remains subject to successful remediation
and complete final security verification.

This assessment does not constitute security certification
or a guarantee that the application is free from
vulnerabilities.

### Revalidation — December 28, 2026

- Automated tests: 275 passed.
- Combined coverage: 98.75%.
- Dashboard coverage: 98.40%.
- Bandit: 2,218 lines of code scanned.
- Bandit findings: 0.
- Lines excluded using nosec: 0.
- Dependency consistency: passed.
- Pillow vulnerability CVE-2026-137940: unresolved.