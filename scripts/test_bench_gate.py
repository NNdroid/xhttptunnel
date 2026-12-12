#!/usr/bin/env python3
"""Unit tests for the v6 benchmark regression gate."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("bench_gate.py")


def matrix_lines(ns_per_op=100.0, samples=5, omit=None):
    lines = []
    for transport in ("Poll", "Stream"):
        for protocol in ("H1", "H2", "H3"):
            for concurrency in (1, 2, 4, 8):
                suffix = "" if concurrency == 1 else f"_Concurrency{concurrency}"
                name = f"BenchmarkV6{transport}_{protocol}{suffix}-8"
                if name == omit:
                    continue
                for _ in range(samples):
                    lines.append(
                        f"{name} 100 {ns_per_op:.1f} ns/op 64 B/op 2 allocs/op"
                    )
    return "\n".join(lines) + "\n"


class BenchGateTests(unittest.TestCase):
    def run_gate(self, baseline, current):
        with tempfile.TemporaryDirectory() as tmp:
            base_path = Path(tmp) / "baseline.txt"
            current_path = Path(tmp) / "current.txt"
            base_path.write_text(baseline, encoding="utf-8")
            current_path.write_text(current, encoding="utf-8")
            return subprocess.run(
                [
                    sys.executable, str(SCRIPT), str(base_path), str(current_path),
                    "--threshold", "1.25", "--stat", "median",
                    "--expected-count", "24", "--expected-samples", "5",
                ],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_complete_matrix_passes(self):
        result = self.run_gate(matrix_lines(100), matrix_lines(110))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_benchmark_fails_closed(self):
        missing = "BenchmarkV6Stream_H3_Concurrency8-8"
        result = self.run_gate(matrix_lines(100), matrix_lines(110, omit=missing))
        self.assertEqual(result.returncode, 2)
        self.assertIn("expected 24 common benchmarks", result.stderr)

    def test_incomplete_samples_fail_closed(self):
        result = self.run_gate(matrix_lines(100), matrix_lines(110, samples=4))
        self.assertEqual(result.returncode, 2)
        self.assertIn("expected 5 samples", result.stderr)

    def test_regression_fails(self):
        result = self.run_gate(matrix_lines(100), matrix_lines(130))
        self.assertEqual(result.returncode, 1)
        self.assertIn("REGRESSION", result.stdout)


if __name__ == "__main__":
    unittest.main()
