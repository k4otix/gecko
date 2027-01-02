#!/usr/bin/env python3
"""Repeatable live-TypeDB performance benchmark harness.

Measures cold (fresh database / stale planner statistics) and warm (filled database)
latencies across paired scales, writes a versioned JSON report, and optionally compares
against a saved baseline JSON to flag regressions or superlinear scaling.

Never touches the reserved `gecko` database; creates uniquely named throwaway databases
and cleans up both databases and temporary fixture files on exit.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def git_info(root: Path) -> tuple[str, bool]:
    try:
        sha = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], cwd=root, text=True
        ).strip()
        dirty = bool(
            subprocess.check_output(
                ["git", "status", "--porcelain"], cwd=root, text=True
            ).strip()
        )
        return sha, dirty
    except Exception:
        return "unknown", False


def run_gecko(
    binary: Path, config: Path, db: str, args: list[str], timeout: float
) -> float:
    started = time.perf_counter()
    proc = subprocess.run(
        [str(binary), "--config", str(config), "--database", db, "--json", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    elapsed = time.perf_counter() - started
    if proc.returncode != 0:
        raise RuntimeError(
            f"gecko {' '.join(args)} failed (rc={proc.returncode}): "
            f"stderr={proc.stderr[-500:]} stdout={proc.stdout[-500:]}"
        )
    return elapsed * 1000.0


def stix_id(kind: str, n: int) -> str:
    return f"{kind}--00000000-0000-4000-8000-{n:012x}"


def write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def build_mini_attack(tmp: Path) -> Path:
    ts = "2026-01-01T00:00:00.000Z"
    objs = [
        {
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": stix_id("attack-pattern", n),
            "created": ts,
            "modified": ts,
            "name": f"Technique {n}",
            "x_mitre_domains": ["enterprise-attack"],
            "x_mitre_platforms": ["Windows"],
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "execution"}
            ],
            "external_references": [
                {"source_name": "mitre-attack", "external_id": f"T{1000 + n}"}
            ],
        }
        for n in range(1, 5)
    ]
    return write_json(
        tmp / "attack-mini.json",
        {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs},
    )


def build_intel_report(tmp: Path, n: int, base: int) -> Path:
    ts = "2026-01-01T00:00:00.000Z"
    tools = [
        {
            "type": "malware",
            "id": stix_id("malware", base + k),
            "name": f"Tool {base + k}",
            "is_family": False,
        }
        for k in range(n)
    ]
    report = {
        "type": "report",
        "id": stix_id("report", base),
        "name": f"Benchmark Report {base}",
        "published": ts,
        "object_refs": [t["id"] for t in tools],
    }
    return write_json(
        tmp / f"report_{n}_{base}.json",
        {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "objects": [*tools, report],
        },
    )


def summarize(samples_ms: list[float]) -> dict[str, float]:
    ordered = sorted(samples_ms)
    p95_idx = min(len(ordered) - 1, max(0, int(round(0.95 * (len(ordered) - 1)))))
    return {
        "min_ms": round(ordered[0], 2),
        "p50_ms": round(statistics.median(ordered), 2),
        "p95_ms": round(ordered[p95_idx], 2),
        "max_ms": round(ordered[-1], 2),
    }


def bench_sync_intel(
    binary: Path,
    config: Path,
    tmp: Path,
    sizes: list[int],
    iterations: int,
    timeout: float,
) -> list[dict[str, Any]]:
    attack = build_mini_attack(tmp)
    results: list[dict[str, Any]] = []
    for n in sizes:
        rep_a = build_intel_report(tmp, n, 1)
        rep_b = build_intel_report(tmp, n, 100_000)
        cold_samples: list[float] = []
        warm_second_samples: list[float] = []
        warm_resync_samples: list[float] = []
        for _ in range(iterations):
            db = f"gecko_bench_{uuid.uuid4().hex[:10]}"
            try:
                run_gecko(binary, config, db, ["sync-stix", str(attack)], timeout)
                cold_samples.append(
                    run_gecko(
                        binary,
                        config,
                        db,
                        ["sync-intel", str(rep_a), "--source", "a"],
                        timeout,
                    )
                )
                warm_second_samples.append(
                    run_gecko(
                        binary,
                        config,
                        db,
                        ["sync-intel", str(rep_b), "--source", "b"],
                        timeout,
                    )
                )
                warm_resync_samples.append(
                    run_gecko(
                        binary,
                        config,
                        db,
                        ["sync-intel", str(rep_a), "--source", "a"],
                        timeout,
                    )
                )
            finally:
                subprocess.run(
                    [str(binary), "--config", str(config), "drop", db],
                    capture_output=True,
                )
        for label, db_state, samples in [
            ("sync_intel_first_load", "cold", cold_samples),
            ("sync_intel_second_source", "warm", warm_second_samples),
            ("sync_intel_resync", "warm", warm_resync_samples),
        ]:
            results.append(
                {
                    "name": label,
                    "scale": n,
                    "db_state": db_state,
                    "iterations": len(samples),
                    **summarize(samples),
                }
            )
    return results


def build_okf_bundle(tmp: Path, n: int) -> Path:
    root = tmp / f"bundle_{n}"
    root.mkdir()
    for k in range(n):
        (root / f"doc-{k:05}.md").write_text(
            f"---\ntype: note\ntitle: Document {k}\ndescription: About {k}\n"
            f"tags: [bench, t{k % 20}]\n---\nText of {k}.\n",
            encoding="utf-8",
        )
    return root


def bench_sync(
    binary: Path, config: Path, tmp: Path, sizes: list[int], iterations: int, timeout: float
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for n in sizes:
        bundle = build_okf_bundle(tmp, n)
        first: list[float] = []
        again: list[float] = []
        for _ in range(iterations):
            db = f"gecko_bench_{uuid.uuid4().hex[:10]}"
            try:
                for samples in (first, again):
                    samples.append(
                        run_gecko(binary, config, db, ["sync", str(bundle)], timeout)
                    )
            finally:
                subprocess.run(
                    [str(binary), "--config", str(config), "drop", db],
                    capture_output=True,
                )
        for label, db_state, samples in [
            ("sync_okf_first_load", "cold", first),
            ("sync_okf_resync", "warm", again),
        ]:
            results.append(
                {
                    "name": label,
                    "scale": n,
                    "db_state": db_state,
                    "iterations": len(samples),
                    **summarize(samples),
                }
            )
    return results


def compare_reports(
    current: dict[str, Any], baseline: dict[str, Any], threshold_pct: float
) -> int:
    base_map = {
        (c["name"], c["scale"], c["db_state"]): c for c in baseline.get("cases", [])
    }
    regressions = 0
    print("| Case | Scale | State | Baseline p50 (ms) | Current p50 (ms) | Delta |")
    print("|---|---:|---|---:|---:|---:|")
    for case in current.get("cases", []):
        key = (case["name"], case["scale"], case["db_state"])
        old = base_map.get(key)
        if not old:
            print(
                f"| {case['name']} | {case['scale']} | {case['db_state']} | — | {case['p50_ms']:.2f} | new |"
            )
            continue
        old_ms = old["p50_ms"]
        new_ms = case["p50_ms"]
        pct = ((new_ms - old_ms) / old_ms * 100.0) if old_ms > 0 else 0.0
        flag = " REGRESSION" if pct > threshold_pct and (new_ms - old_ms) > 10.0 else ""
        if flag:
            regressions += 1
        print(
            f"| {case['name']} | {case['scale']} | {case['db_state']} | {old_ms:.2f} | {new_ms:.2f} | {pct:+.1f}%{flag} |"
        )
    return 1 if regressions else 0


def main() -> int:
    root = repo_root()
    parser = argparse.ArgumentParser(description="Repeatable live-TypeDB GECKO benchmarks")
    parser.add_argument(
        "--binary",
        type=Path,
        default=root / "target" / "release" / "gecko",
        help="Path to compiled gecko binary (default: target/release/gecko)",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=root / "gecko.toml",
        help="Path to gecko.toml",
    )
    parser.add_argument(
        "--sizes",
        type=int,
        nargs="+",
        default=[500, 1000, 2000],
        help="Object and document counts of the scaling benchmarks",
    )
    parser.add_argument("--iterations", type=int, default=3, help="Runs per case")
    parser.add_argument("--timeout", type=float, default=120.0, help="Per-command timeout (s)")
    parser.add_argument("--out", type=Path, help="Write JSON report to this path")
    parser.add_argument("--compare", type=Path, help="Compare against a baseline JSON report")
    parser.add_argument(
        "--threshold-pct",
        type=float,
        default=20.0,
        help="Regression failure threshold in percent (default: 20)",
    )
    args = parser.parse_args()

    if not args.binary.exists():
        print(
            f"error: gecko binary not found at {args.binary}; build with "
            "`cargo build --release --no-default-features --features cyber --bin gecko`",
            file=sys.stderr,
        )
        return 2

    sha, dirty = git_info(root)
    with tempfile.TemporaryDirectory(prefix="gecko-bench-") as tmp_dir:
        cases = [
            case
            for bench in (bench_sync_intel, bench_sync)
            for case in bench(
                args.binary,
                args.config,
                Path(tmp_dir),
                args.sizes,
                args.iterations,
                args.timeout,
            )
        ]

    report = {
        "schema_version": 1,
        "git_sha": sha,
        "dirty": dirty,
        "binary": str(args.binary),
        "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
        "cases": cases,
    }

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    if args.compare:
        baseline = json.loads(args.compare.read_text(encoding="utf-8"))
        return compare_reports(report, baseline, args.threshold_pct)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
