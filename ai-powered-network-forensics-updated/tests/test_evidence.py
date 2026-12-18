import tempfile
import unittest
from pathlib import Path
import json
import numpy as np
import pandas as pd
from src.evidence import sha256, write_manifest
from src.evaluate import feature_names, select_threshold, metrics
from src.timeline import build_timeline
from src.anomaly_detector import detect_anomalies


class TestEvidenceAndEvaluation(unittest.TestCase):
    def test_hash_and_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td); source=d/"source.csv"; source.write_text("a\n2\n")
            result=d/"results.csv"; result.write_text("a\n2\n")
            h=sha256(source)
            m=write_manifest(source,h,d,"test",[result],{})
            manifest=json.loads(m.read_text())
            self.assertTrue(manifest["input_unchanged"])
            self.assertEqual(manifest["outputs"]["results.csv"],sha256(result))
            source.write_text("a\n3\n")
            with self.assertRaises(RuntimeError):
                write_manifest(source,h,d,"test",[result],{})

    def test_identifiers_and_labels_excluded(self):
        d=pd.DataFrame({"Label":[0,1]*3,"Source IP":[1,2]*3,"source_row":range(6),
                        "Flow Duration":range(6)})
        self.assertEqual(feature_names(d,"all"),["Flow Duration"])
        a=detect_anomalies(d)
        b=detect_anomalies(d.drop(columns=["source_row","Label","Source IP"]))
        self.assertTrue(np.allclose(a.anomaly_score,b.anomaly_score))

    def test_calibration_metrics(self):
        y=np.array([False,False,True,True])
        s=np.array([.1,.2,.7,.9])
        self.assertEqual(metrics(y,s,select_threshold(y,s))["f1"],1)

    def test_explicit_timestamp_format(self):
        data=pd.DataFrame({"Timestamp":["01/10/2026 10:00:00","02/09/2026 10:00:00"]})
        ordered=build_timeline(data,timestamp_format="%d/%m/%Y %H:%M:%S")
        self.assertEqual(ordered.Timestamp.iloc[0],"02/09/2026 10:00:00")


if __name__ == "__main__":
    unittest.main()
