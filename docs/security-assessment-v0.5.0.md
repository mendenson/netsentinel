# NetSentinel — Security, Functional and ML Assessment v0.5.0

## 1. Assessment Information

| Field | Details |
|---|---|
| Project | NetSentinel |
| Target version | v0.5.0 |
| Milestone | Machine Learning Anomaly Detection |
| Assessment date | December 23, 2026 |
| Author | Mendenson Mota |
| Local environment | Windows x64 |
| Local Python version | 3.14.11 |
| CI environment | Linux x64 |
| CI Python version | 3.12.16 |
| Branch | feature/ml-anomaly-detection |
| Validated commit | b653b53 |

## 2. Executive Summary

NetSentinel v0.5.0 introduces unsupervised machine learning
anomaly detection using Isolation Forest.

The release integrates behavioral feature extraction, local
baseline training, anomaly scoring, hybrid investigation
reporting, and quantitative model evaluation.

Functional validation completed with 206 passing automated
tests and 98.86% combined statement and branch coverage.

Automated security checks passed within the assessed scope.

Model evaluation identified a substantial false positive
rate. The ML engine is therefore positioned as an
investigative aid rather than an autonomous threat
classification system.

## 3. Assessment Scope

- Behavioral feature extraction
- Baseline validation
- Isolation Forest model training
- Anomaly scoring and classification
- CLI integration
- Hybrid investigation reporting
- Structured operational logging
- Independent synthetic model evaluation
- Functional and security regression testing

Production deployment, comprehensive real-world detection
evaluation, and forensic certification are outside scope.

## 4. Automated Test Results

Validation commands:

```bash
python -m pytest --cov=netsentinel --cov-branch --cov-report=term-missing --cov-fail-under=90

python -m coverage report --precision=2
```

| Metric | Result |
|---|---:|
| Automated tests | 206 |
| Passed | 206 |
| Failed | 0 |
| Additional tests since v0.4.0 | 31 |
| Executable statements | 567 |
| Covered statements | 562 |
| Uncovered statements | 5 |
| Branches | 220 |
| Partial branches | 4 |
| Statement coverage | 99.12% |
| Combined statement and branch coverage | 98.86% |
| Minimum required coverage | 90% |

### Coverage by Module

| Module | Combined Coverage |
|---|---:|
| analysis.py | 100.00% |
| anomaly.py | 100.00% |
| capture.py | 98.20% |
| detection.py | 100.00% |
| export.py | 100.00% |
| features.py | 100.00% |
| reporting.py | 97.17% |
| runlog.py | 100.00% |
| Overall | 98.86% |

Coverage does not establish defect-free operation,
security assurance, or model effectiveness.

## 5. Automated Security Verification

Security verification was obtained from NetSentinel CI #56,
executed against commit b653b53.

| Security Control | Tool | Result |
|---|---|---|
| Dependency consistency | pip check | Passed |
| Dependency vulnerability auditing | pip-audit | No known vulnerabilities reported |
| Static security analysis | Bandit | No issues identified |
| Git history secret scanning | Gitleaks | No leaks found |
| Continuous integration | GitHub Actions | Passed |

Additional verification:

- Bandit: 1,232 lines of code scanned.
- Gitleaks: 40 commits scanned.
- CI test execution: 206 tests passed.
- CI combined coverage: 98.86%.

Evidence:

[NetSentinel CI #56](https://github.com/mendenson/netsentinel/actions/runs/51263063154)

Security findings apply only to the assessed scope,
scanner configuration, and vulnerability information
available at execution time.

## 6. Model Configuration

| Parameter | Value |
|---|---|
| Algorithm | Isolation Forest |
| Learning approach | Unsupervised |
| Library | scikit-learn 1.10.0 |
| Number of trees | 100 |
| Contamination | auto |
| Random state | 42 |
| Behavioral window | 10 seconds |
| Minimum baseline windows | 30 |
| Maximum baseline windows | 1000 |
| Classification threshold | Negative decision score |
| Model persistence | None; in-memory training |

Features:

- Packet count
- Unique destination IPs
- Unique destination ports
- SYN ratio
- Average packet size

## 7. Hybrid Investigation Validation

A controlled synthetic PCAP and a separate reference
capture were used to validate CLI integration offline.

| Metric | Result |
|---|---:|
| Target packet observations | 12 |
| Target captured bytes | 648 |
| Baseline packet observations | 591 |
| Baseline windows | 60 |
| Target windows | 1 |
| Rule-based alerts | 1 |
| Detection rule | NS-001 |
| Severity | Medium |
| ML anomalies | 1 |
| Decision score | -0.168420 |
| Investigation schema version | 2 |
| Execution exit code | 0 |

The investigation JSON and JSONL operational log were
generated successfully and shared the same run identifier.

No packets were transmitted during the demonstration.

## 8. Quantitative Model Evaluation

Evaluation command:

```bash
python benchmarks/evaluate_anomaly_model.py
```

The benchmark generates separate synthetic training and
evaluation datasets using fixed random seeds.

### Dataset Composition

| Dataset | Windows | Packet Observations |
|---|---:|---:|
| Training baseline | 60 | 622 |
| Evaluation dataset | 50 | 870 |

The evaluation dataset includes 30 benign and 20 predefined
suspicious behavioral windows.

### Scenario Results

| Scenario | Expected Label | Flagged | Total |
|---|---|---:|---:|
| Routine traffic | Benign | 18 | 20 |
| Legitimate busy traffic | Benign | 7 | 10 |
| Vertical scan-like traffic | Suspicious | 8 | 8 |
| Horizontal scan-like traffic | Suspicious | 8 | 8 |
| Suspicious traffic burst | Suspicious | 4 | 4 |

### Confusion Matrix

| Actual Label | Predicted Inlier | Predicted Anomaly |
|---|---:|---:|
| Benign | 5 | 25 |
| Suspicious | 0 | 20 |

### Performance Metrics

| Metric | Result |
|---|---:|
| True negatives | 5 |
| False positives | 25 |
| False negatives | 0 |
| True positives | 20 |
| Accuracy | 50.00% |
| Precision | 44.44% |
| Recall | 100.00% |
| F1-score | 0.6154 |
| False positive rate | 83.33% |

### Interpretation

The model flagged every predefined suspicious window
in the controlled evaluation but also flagged 25 of
the 30 benign windows.

Legitimate busy traffic and suspicious traffic bursts
were intentionally generated using the same behavioral
distribution to demonstrate ambiguity in metadata-only
classification.

The high false positive rate limits the model's suitability
for autonomous operational alerting.

The model was not tuned against the evaluation dataset
to optimize these reported results.

These measurements are local synthetic benchmark
results, not production detection metrics.

## 9. Failure Handling Validation

| Scenario | Expected Behavior | Result |
|---|---|---|
| Missing baseline | Reject input | Passed |
| Same baseline and target file | Reject input | Passed |
| Insufficient baseline windows | Reject training | Passed |
| Identical baseline observations | Reject training | Passed |
| Invalid feature values | Reject input | Passed |
| Inconsistent window duration | Reject input | Passed |
| Empty IP target dataset | Return zero scored windows | Passed |
| Hybrid report generation | Generate separate rule and ML results | Passed |
| Legacy investigation report | Preserve schema version 1 | Passed |

## 10. Implemented Security Controls

- Bounded live and offline packet processing.
- Maximum offline capture file size of 50 MiB.
- Capture signature and packet count validation.
- Metadata field selection and payload exclusion.
- Separate baseline and target file validation.
- Finite, non-negative behavioral feature validation.
- In-memory model training without loading serialized models.
- Exclusive output file creation.
- UTC timestamps and unique execution identifiers.
- Operational logs excluding packet payloads and IP addresses.
- Generated exports excluded from version control.
- Automated functional and security regression testing.

## 11. Residual Risks and Limitations

| Risk or Limitation | Current Treatment |
|---|---|
| High ML false positive rate | Documented; analyst review required |
| Unrepresentative baseline | Documented |
| Baseline contamination | Not automatically mitigated |
| Duplicate data across separate files | Not automatically detected |
| False negatives in real traffic | Not comprehensively evaluated |
| Sensitive exported metadata | Data minimization and documentation |
| Malformed capture files | Partial input validation |
| Local log tampering | Not mitigated |
| Windows live capture | Not validated |
| Real-world ML performance | Not established |
| Formal forensic chain of custody | Outside scope |

Future model development should prioritize representative
baseline traffic, independent calibration and evaluation,
and validation with appropriate real-world datasets.

## 12. Release Readiness

| Criterion | Status |
|---|---|
| Functional regression testing | Passed |
| Coverage threshold | Passed |
| Feature engineering | Passed |
| Model training and scoring | Passed |
| Offline hybrid integration | Passed |
| Investigation reporting | Passed |
| Operational logging | Passed |
| Synthetic model evaluation | Completed; limitations documented |
| Security verification at commit b653b53 | Passed |
| Final release CI | Pending |

## 13. Conclusion

NetSentinel v0.5.0 successfully implements a hybrid
rule-based and machine learning network analysis system.

Functional validation completed with 206 passing automated
tests and 98.86% combined statement and branch coverage.

The machine learning benchmark demonstrates both the
potential and limitations of behavioral anomaly detection.

The release is intended for educational, laboratory,
and authorized investigative use.

Publication remains subject to successful final CI
verification.

This assessment does not constitute security certification
or a guarantee that the application is free from
vulnerabilities.