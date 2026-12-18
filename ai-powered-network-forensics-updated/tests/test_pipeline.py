import unittest
from pathlib import Path

import pandas as pd

from src.data_loader import load_data
from src.anomaly_detector import detect_anomalies
from src.timeline import build_timeline


ROOT = Path(__file__).resolve().parents[1]


class TestNetworkForensics(unittest.TestCase):

    def test_load_sample_data(self):
        data = load_data(ROOT / "sample_data.csv")
        self.assertEqual(len(data), 8)
        self.assertIn("Timestamp", data.columns)

    def test_anomaly_detection(self):
        data = load_data(ROOT / "sample_data.csv")
        results = detect_anomalies(data)
        self.assertEqual(len(results), 8)
        self.assertIn("is_anomaly", results.columns)
        self.assertTrue(results["is_anomaly"].any())

    def test_timeline_sorting(self):
        events = pd.DataFrame({
            "Timestamp": [
                "2026-10-16 10:02:00",
                "2026-10-16 10:00:00",
                "2026-10-16 10:01:00",
            ]
        })

        result = build_timeline(events)

        self.assertEqual(
            result["Timestamp"].tolist(),
            [
                "2026-10-16 10:00:00",
                "2026-10-16 10:01:00",
                "2026-10-16 10:02:00",
            ],
        )


if __name__ == "__main__":
    unittest.main()
