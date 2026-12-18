# AI-Powered Network Forensics — revised research prototype

A Python command-line tool for analyzing saved network-flow CSV files, detecting unusual records and producing chronological investigation reports. Original input files are preserved. This is an educational prototype, not an IDS or a production forensic suite.

## Setup

Python 3.12 was used for the supplied results. From the project root, install the tested direct dependencies:

```bash
python -m pip install -r requirements-lock.txt
python -m unittest discover -s tests -v
```

## 1. Original unsupervised batch mode

```bash
python src/main.py sample_data.csv --output-dir reports/sample
python src/main.py network_traffic.csv --output-dir reports/batch --timestamp-format "%d/%m/%Y %H:%M:%S"
```

Outputs: sorted `analysis_results.csv`, `timeline.csv`, and `integrity_manifest.json`. Adjust the expected contamination with `--contamination` if needed. The batch mode fits on the supplied file itself, so do not use it to report independent test-set accuracy.

## 2. Reproducible evaluation and model training

```bash
python src/evaluate.py network_traffic.csv --output-dir reports/benchmark --timestamp-format "%d/%m/%Y %H:%M:%S"
python src/evaluate.py network_traffic.csv --split chronological --output-dir reports/chronological --timestamp-format "%d/%m/%Y %H:%M:%S"
```

Both scenarios use 60% training, 20% validation, and 20% held-out test data. The stratified random scenario uses seed 42; the chronological scenario uses the earliest flows for training and the latest flows for testing. Preprocessing is fitted on training data only. The normal-only candidates use BENIGN training labels to define a clean reference population, so they are semi-supervised novelty detectors, not purely unsupervised anomaly detectors. Thresholds for calibrated candidates are selected by validation F1, never from test labels. The candidate with highest validation F1 is selected; ties use the first candidate in the declared order. Test metrics are descriptive and not used in selection.

The benchmark includes six candidate pipelines: original-style IF (2%), calibrated IF, behavior-focused IF, behavior-focused LOF, normal-reference IF and normal-reference LOF. Seven behavioral features capture flow duration, packet/byte counts and traffic rates. The behavior-focused modes exclude categorical port/protocol numbers and use signed log1p; LOF additionally uses training-fitted robust scaling. Labels, IPs, timestamp and row identifiers are excluded from all model inputs.

Artifacts: comparison CSV, summary JSON, split assignments, held-out predictions, timestamp-sorted held-out timeline, four PNG figures, saved model and integrity manifest. All scores and flags are traceable to the input CSV's logical record number (`source_row`, header counted as row 1).

## 3. Reuse the improved model on an unlabeled file

```bash
python src/main.py examples/heldout_unlabeled.csv --model reports/chronological/selected_model.joblib --output-dir reports/replay_demo --timestamp-format "%d/%m/%Y %H:%M:%S"
```

This example contains the chronological experiment's 400 held-out flows with the labels removed. Model inference outputs the same scores/flags as the benchmark (verified). It is a reproducibility demonstration on the same held-out flows, not an additional independent experiment. For actual new data, supply a CSV with the required seven behavioral fields and a timestamp. Load only locally generated, trusted model files: joblib serialization can execute code on load.

## Results supplied in this archive

| Scenario | Candidate | Precision | Recall | F1 | TN / FP / FN / TP |
|---|---|---:|---:|---:|---|
| Stratified test (400) | IF baseline | 50.0% | 12.0% | 19.35% | 344 / 6 / 44 / 6 |
| Stratified test (400) | Selected normal-only IF | 100% | 100% | 100% | 350 / 0 / 0 / 50 |
| Chronological test (400) | IF baseline | 66.67% | 16.0% | 25.81% | 346 / 4 / 42 / 8 |
| Chronological test (400) | Selected normal-only IF | 100% | 96.0% | 97.96% | 350 / 0 / 2 / 48 |

The chronological result is the recommended headline for the defense. The dataset is small, provenance is unverified, and class patterns may be unusually separable. This is not evidence of production-level accuracy or generalization to other attacks or networks. The current prototype does not capture live packets, establish causality, or automatically determine that an event is a confirmed attack.

## Digital forensic integrity

The system hashes the input with SHA-256 before and after processing and hashes each output and saved model in the manifest. If the source changes during analysis, it raises an error. The program preserves original timestamp strings and sorts using parsed UTC times. The provided CSV's timestamps have no explicit timezone: the chosen format reads them as day/month/year, and the implementation interprets naive times as UTC for sorting only. The actual time zone is unknown. Record the known source timezone, acquisition operator, device, method, and custody transfers separately in a real investigation. SHA-256 by itself is not a legal chain of custody or proof of authenticity. The manifest is not digitally signed; it verifies consistency, not source provenance.

## Dataset provenance

`network_traffic.csv` and `sample_data.csv` are unchanged from the original ZIP. The larger file has 2,000 records: 1,750 BENIGN and 250 PortScan, 15 columns, no missing cells and no exact duplicate rows. The original supplier and collection process are unverified. TEST-NET address ranges in the data imply it may be simulated or anonymized. Do not call it CICIDS2017 or claim it contains real attacks. A documented independent corpus such as CICIDS2017 from the University of New Brunswick should be obtained and analyzed separately after adapting the feature schema and evaluation protocol; it is not included in the results.

## Documentation

See `DEFENSE_10_SLIDES.md` for slide content, source locations and defense notes, and `REFERENCES.md` for research sources. All outputs are reproducible with the above commands. The primary repository was not changed remotely.
