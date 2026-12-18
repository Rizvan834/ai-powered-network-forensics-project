"""Detect potentially suspicious network activity."""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest


def detect_anomalies(
    data: pd.DataFrame,
    contamination: float = 0.02,
) -> pd.DataFrame:
    """Detect anomalous network records using Isolation Forest."""

    if data.empty:
        raise ValueError("The dataset is empty.")

    if not 0 < contamination <= 0.5:
        raise ValueError("contamination must be between 0 and 0.5.")

    # Select numeric columns for machine learning.
    features = data.select_dtypes(include=[np.number]).copy()

    # Exclude labels and identifiers that should not train the model.
    excluded = {
        "label", "class", "attack", "attacktype", "target",
        "flowid", "timestamp", "srcip", "dstip",
        "sourceip", "destinationip", "sourcerow",
    }

    columns_to_drop = [
        col for col in features.columns
        if col.lower().replace("_", "").replace(" ", "") in excluded
    ]
    features = features.drop(columns=columns_to_drop)

    # Replace infinite values and remove unusable columns.
    features = features.replace([np.inf, -np.inf], np.nan)
    features = features.dropna(axis=1, how="all")
    features = features.loc[:, features.nunique(dropna=True) > 1]

    if features.empty:
        raise ValueError("No usable numeric features were found.")

    # Fill missing values with each column's median.
    features = features.fillna(features.median())

    # Isolation Forest requires enough records for meaningful analysis.
    if len(features) < 5:
        raise ValueError("At least 5 records are required.")

    # Train an unsupervised anomaly detection model.
    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42,
        n_jobs=-1,
    )

    predictions = model.fit_predict(features)

    # Preserve original records and attach analysis results.
    results = data.copy()
    results["anomaly_score"] = -model.score_samples(features)
    results["is_anomaly"] = predictions == -1

    # Show the most anomalous records first.
    return results.sort_values(
        "anomaly_score",
        ascending=False,
    ).reset_index(drop=True)
