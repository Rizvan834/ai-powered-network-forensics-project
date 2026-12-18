# AI-Powered Network Forensics — 10-slide defense plan

Use English on slides; technical claims refer to the revised project in this archive. Do not claim real-world 100% accuracy.

## 1. AI-Powered Network Forensics
- Automated network-flow analysis and forensic timelines
- Digital Forensics of Network Infrastructure
- Team: add the two actual participant names
- IITU

## 2. Research problem and objectives
- Manual review of large network logs is time-consuming.
- Goal: prioritize unusual flows and organize them for forensic review.
- Research question: Does a behavior-focused normal-reference detector improve detection of labeled PortScan flows over the original fixed-contamination approach?
- The system supports analysts; an anomaly is not proof of an attack.

## 3. Research basis and alternatives
- Isolation Forest: isolates unusual observations through random tree partitions.
- Local Outlier Factor: compares local neighborhood density.
- Wireshark: packet examination; Zeek: network event logs; our prototype: offline CSV triage and reporting.
- Cite the foundational article, scikit-learn and NIST SP 800-86. See REFERENCES.md.
- Research contribution: compare detection settings using a common held-out evaluation and retain traceability to original records.

## 4. System architecture
Diagram: CSV → SHA-256 → load / clean → feature selection → trained model → anomaly score → chronological timeline + CSV reports → output hashes.
Second branch: labeled CSV → train / validation / test → compare models → export selected model → reuse on new unlabeled data.
Use src/main.py, src/evaluate.py, src/data_loader.py, src/anomaly_detector.py, src/timeline.py, src/evidence.py.

## 5. Dataset and preprocessing
- 2,000 flows; 15 columns; BENIGN 1,750 (87.5%), PortScan 250 (12.5%).
- Separate training (1,200), validation (400), test (400), each maintaining 12.5% PortScan in both supplied splits.
- Original model: 10 numeric inputs. Improved model: seven behavior features, excluding IP addresses, ports, protocol, timestamps and labels.
- Missing data: median imputation fitted on training data. Signed log1p for behavior features. LOF adds robust scaling.
- Dataset origin and timezone unverified; do not identify it as a public benchmark or real attack capture.

## 6. Isolation Forest and threshold selection
- 100 trees; seed 42. Shorter isolation paths identify unusual flows.
- Baseline fit: mixed training data, 2% contamination.
- Improved fit: clean BENIGN training reference (semi-supervised novelty detection).
- Score = negative model.score_samples, so higher values signal greater anomaly.
- Select threshold and candidate by validation F1, never by test performance.
- Six experimental candidates; LOF is an alternative.

## 7. Practical implementation and demonstration
1. Run seven automated tests: python -m unittest discover -s tests -v.
2. Show original sample analysis (8 records; 1 potential anomaly).
3. Show chronological evaluation: python src/evaluate.py network_traffic.csv --split chronological --output-dir reports/chronological --timestamp-format "%d/%m/%Y %H:%M:%S".
4. Replay the 400 held-out unlabeled flows with the saved model; show the output CSV and integrity manifest.
Run commands before the defense to avoid waiting or setup errors.

## 8. Network forensic investigation
- Review suspicious flows: source/destination IP and port, duration, rate and timestamp.
- Trace each record through source_row; original evidence is not modified.
- SHA-256 before/after source and for derived reports; manifest records parameters.
- Use reports/chronological/test_timeline.png and test_timeline.csv.
- A sequence of flagged events is not a proven attack chain; a full chain of custody and attribution still require human investigation.

## 9. Results on held-out flows
Use reports/chronological/model_metrics.png and confusion_matrix.png or recreate the comparisons as an editable chart.

| Chronological test (400 flows) | Baseline IF | Selected normal-only IF |
|---|---:|---:|
| Precision | 66.7% | 100% |
| Recall | 16.0% | 96.0% |
| F1 | 25.8% | 98.0% |
| True positives | 8 | 48 |
| False positives | 4 | 0 |
| False negatives | 42 | 2 |
| True negatives | 346 | 350 |

Seven automated tests passed. Stratified evaluation also produced 50/50 detected PortScan and no false positives, but emphasize chronology as the stricter split. LOF normal-only had 100% F1 on the chronological test, but tied IF on validation; IF was selected by the predeclared candidate order rather than by looking at test performance. The test is held-out within the same dataset, not external validation.

## 10. Conclusion and future work
- Demonstrated improved detection on the supplied dataset and reproducible reports.
- Supports forensic triage while preserving evidence integrity.
- Limitations: unverified provenance, small and easily separable dataset, no live packet capture, no attribution or causal reconstruction.
- Future: documented external dataset, more attack types, source timezone, group/network-level and cross-dataset tests, authorized live acquisition.
- Add the actual contribution of each team member; do not invent responsibilities.

## Defense questions
- Why not just Accuracy? Class imbalance means a majority-class predictor is already 87.5% accurate.
- Why train on BENIGN only? Learn a normal baseline and flag unfamiliar behavior; this is label-informed novelty detection, not pure unsupervised fitting.
- Why separate validation and test? Prevent threshold/model choices from being optimized on the final test labels.
- Is 100% precision proof of perfection? No: it is based on only 400 held-out flows from one unverified-origin dataset.
- Is an anomaly an attack? No, it is a lead for further examination.
- Does SHA-256 prove authenticity? No; it verifies consistency and must be combined with documented acquisition and custody.
