"""Batch analysis of saved network flow CSVs with integrity verification."""
import argparse
from pathlib import Path

try:
    from .anomaly_detector import detect_anomalies
    from .data_loader import load_data
    from .timeline import build_timeline
    from .evidence import sha256, write_manifest
except ImportError:
    from anomaly_detector import detect_anomalies
    from data_loader import load_data
    from timeline import build_timeline
    from evidence import sha256, write_manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", help="Path to network-flow CSV")
    parser.add_argument("--output-dir", default="reports/batch")
    parser.add_argument("--contamination", type=float, default=0.02)
    parser.add_argument("--model", help="Locally generated trusted selected_model.joblib from evaluate.py")
    parser.add_argument("--timestamp-format", default=None)
    args = parser.parse_args()
    source = Path(args.dataset)
    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    paths = [output / name for name in ["analysis_results.csv","timeline.csv","integrity_manifest.json"]]
    if source.resolve() in [p.resolve() for p in paths]:
        raise ValueError("Output must not overwrite input evidence.")
    before = sha256(source)
    data = load_data(source)
    data.insert(0,"source_row",range(2,len(data)+2))
    # source_row is excluded from model training; it identifies original CSV records.
    parameters = {"timestamp_format":args.timestamp_format}
    if args.model:
        # Joblib files are executable serialization; only load models you created and trust.
        import joblib
        import sklearn
        try:
            from .evaluate import transform
        except ImportError:
            from evaluate import transform
        model_path = Path(args.model)
        bundle = joblib.load(model_path)
        if bundle["sklearn_version"] != sklearn.__version__:
            raise ValueError("Use the scikit-learn version that produced this model.")
        missing = set(bundle["features"]) - set(data.columns)
        if missing:
            raise ValueError(f"Missing required model features: {sorted(missing)}")
        x = bundle["imputer"].transform(transform(data,bundle["features"],bundle["log_transform"]))
        if bundle["scaler"] is not None:
            x = bundle["scaler"].transform(x)
        scores = -bundle["model"].score_samples(x)
        results = data.copy()
        results["anomaly_score"] = scores
        results["is_anomaly"] = scores >= bundle["threshold"]
        results = results.sort_values("anomaly_score",ascending=False)
        parameters.update({"model":bundle["name"],"model_sha256":sha256(model_path),
                           "threshold":bundle["threshold"],"training_source_sha256":bundle["training_source_sha256"]})
    else:
        results = detect_anomalies(data, args.contamination)
        parameters.update({"contamination":args.contamination,"n_estimators":100,"random_state":42})
    suspicious = results[results.is_anomaly].copy()
    timeline = build_timeline(suspicious,timestamp_format=args.timestamp_format)
    results.to_csv(paths[0],index=False)
    timeline.to_csv(paths[1],index=False)
    manifest = write_manifest(source,before,output,"batch",paths[:2],
                              parameters)
    print(f"Loaded records: {len(data)}")
    print(f"Potential anomalies: {len(suspicious)}")
    print(f"Analysis saved to: {paths[0]}")
    print(f"Timeline saved to: {paths[1]}")
    print(f"Integrity manifest: {manifest}")


if __name__ == "__main__":
    main()
