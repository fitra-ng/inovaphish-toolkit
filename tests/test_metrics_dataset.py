import tempfile
import unittest
from pathlib import Path

from inovaphish_toolkit.dataset import Row, load_csv, validate_rows
from inovaphish_toolkit.metrics import binary_metrics, threshold_sweep


class MetricsTest(unittest.TestCase):
    def test_binary_metrics(self):
        metrics = binary_metrics([1, 1, 0, 0], [1, 0, 0, 1])
        self.assertEqual(metrics.true_positive, 1)
        self.assertEqual(metrics.false_negative, 1)
        self.assertEqual(metrics.true_negative, 1)
        self.assertEqual(metrics.false_positive, 1)
        self.assertAlmostEqual(metrics.accuracy, 0.5)
        self.assertAlmostEqual(metrics.precision, 0.5)
        self.assertAlmostEqual(metrics.recall, 0.5)

    def test_threshold_sweep(self):
        rows = threshold_sweep([1, 0], [90.0, 10.0], thresholds=[50.0])
        self.assertEqual(rows[0]["threshold"], 50.0)
        self.assertAlmostEqual(rows[0]["accuracy"], 1.0)

    def test_rejects_empty(self):
        with self.assertRaises(ValueError):
            binary_metrics([], [])


class DatasetTest(unittest.TestCase):
    def test_validate_flags_live_url_and_personal_data(self):
        rows = [
            Row("Klik https://situs-palsu.example/login", "phishing", "sms", "synthetic"),
            Row("Hubungi 081234567890 untuk info", "legitimate", "chat", "synthetic"),
        ]
        report = validate_rows(rows)
        self.assertEqual(report["errors"], [])
        self.assertEqual(len(report["warnings"]), 2)

    def test_validate_rejects_bad_label(self):
        report = validate_rows([Row("halo", "spam", "sms", "synthetic")])
        self.assertTrue(report["errors"])

    def test_load_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data.csv"
            path.write_text(
                "text,label,channel,source_type\n"
                '"Halo, ini pesan contoh",legitimate,chat,synthetic\n',
                encoding="utf-8",
            )
            rows = load_csv(path)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0].y, 0)


if __name__ == "__main__":
    unittest.main()
