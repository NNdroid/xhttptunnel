#!/usr/bin/env python3
"""Fail CI when a benchmark regresses beyond a threshold.

Compares two `go test -bench` text outputs (baseline vs current) and exits
non-zero when a benchmark regresses by more than the threshold ratio.

The decision statistic is the **median** ns/op by default. It is robust to
isolated low/high samples caused by shared-runner scheduling, GC, and noisy
neighbours, while a sustained algorithmic regression shifts the median.
Choose another statistic explicitly with --stat {min,mean,median}.

The pass/fail decision is made here, on the stable `go test` output format,
rather than by parsing benchstat's table (whose layout has changed across
versions). benchstat is still run in the workflow for the human-readable log.

Usage: bench_gate.py BASE_FILE NEW_FILE [--threshold 1.25] [--stat median]
"""
import argparse
import re
import statistics
import sys

# BenchmarkName-8   1000000   245.1 ns/op   1024 B/op   16 allocs/op
# The time column is the first "<number> <unit>/op"; capture name, value, unit.
BENCH_RE = re.compile(
    r"^(?P<name>Benchmark\S+)\s+\d+\s+(?P<value>[\d.]+)\s+(?P<unit>ns|µs|us|ms|s)/op"
)

UNIT_TO_NS = {"ns": 1.0, "µs": 1e3, "us": 1e3, "ms": 1e6, "s": 1e9}


def parse(path):
    """Return {benchmark_name: [ns_per_op, ...]} from a go test bench file."""
    samples = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = BENCH_RE.match(line.strip())
            if not m:
                continue
            ns = float(m.group("value")) * UNIT_TO_NS[m.group("unit")]
            samples.setdefault(m.group("name"), []).append(ns)
    return samples


def _stat(name):
    if name == "min":
        return min
    if name == "median":
        return statistics.median
    return statistics.fmean  # "mean"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("new")
    ap.add_argument(
        "--threshold",
        type=float,
        default=1.25,
        help="fail when new <stat> ns/op exceeds base by this ratio (default 1.25 = +25%%)",
    )
    ap.add_argument(
        "--stat",
        choices=("min", "mean", "median"),
        default="median",
        help="per-benchmark statistic compared (default median: robust to CI outliers)",
    )
    ap.add_argument(
        "--expected-count",
        type=int,
        default=0,
        help="require exactly this many common benchmark names; 0 disables the check",
    )
    ap.add_argument(
        "--expected-samples",
        type=int,
        default=0,
        help="require exactly this many samples per benchmark in both files; 0 disables the check",
    )
    args = ap.parse_args()
    if args.threshold <= 1:
        ap.error("--threshold must be greater than 1.0")
    if args.expected_count < 0 or args.expected_samples < 0:
        ap.error("--expected-count and --expected-samples cannot be negative")
    agg = _stat(args.stat)

    base = parse(args.base)
    new = parse(args.new)

    common = sorted(set(base) & set(new))

    if args.expected_count and len(common) != args.expected_count:
        print(
            f"bench_gate: expected {args.expected_count} common benchmarks, "
            f"found {len(common)}; refusing to silently skip an incomplete matrix",
            file=sys.stderr,
        )
        print(f"  baseline benchmarks: {len(base)}; current benchmarks: {len(new)}", file=sys.stderr)
        for name in sorted(set(base) - set(new)):
            print(f"  missing from current: {name}", file=sys.stderr)
        for name in sorted(set(new) - set(base)):
            print(f"  missing from baseline: {name}", file=sys.stderr)
        return 2

    if not common:
        print("bench_gate: no common benchmarks; refusing to report a false pass", file=sys.stderr)
        return 2

    if args.expected_samples:
        bad = []
        for name in common:
            if len(base[name]) != args.expected_samples or len(new[name]) != args.expected_samples:
                bad.append((name, len(base[name]), len(new[name])))
        if bad:
            print(
                f"bench_gate: expected {args.expected_samples} samples per benchmark; "
                "incomplete benchmark output",
                file=sys.stderr,
            )
            for name, base_count, new_count in bad:
                print(f"  {name}: baseline={base_count}, current={new_count}", file=sys.stderr)
            return 2

    regressions = []
    print(f"{'benchmark':<48} {'base ns/op':>14} {'new ns/op':>14} {'ratio':>8}   (mean base→new)")
    for name in common:
        b = agg(base[name])
        n = agg(new[name])
        ratio = n / b if b else float("inf")
        flag = "  REGRESSION" if ratio > args.threshold else ""
        bm, nm = statistics.fmean(base[name]), statistics.fmean(new[name])
        print(
            f"{name:<48} {b:>14.2f} {n:>14.2f} {ratio:>7.2f}x{flag}   ({bm:.0f}→{nm:.0f})"
        )
        if ratio > args.threshold:
            regressions.append((name, b, n, ratio))

    for name in sorted(set(new) - set(base)):
        print(f"{name:<48} {'(new)':>14}")
    for name in sorted(set(base) - set(new)):
        print(f"{name:<48} {'(removed)':>14}")

    if regressions:
        print(
            f"\nbench_gate: {len(regressions)} benchmark(s) regressed beyond "
            f"{args.threshold:.2f}x {args.stat} ns/op:",
            file=sys.stderr,
        )
        for name, b, n, ratio in regressions:
            print(f"  {name}: {b:.2f} -> {n:.2f} ns/op ({ratio:.2f}x)", file=sys.stderr)
        print(
            "\nIf this is intentional, raise BENCH_THRESHOLD, run more counts, "
            "or re-run against a newer baseline.",
            file=sys.stderr,
        )
        return 1

    print(f"\nbench_gate: OK (stat={args.stat}, threshold {args.threshold:.2f}x)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
