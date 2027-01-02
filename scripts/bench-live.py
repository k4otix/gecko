#!/usr/bin/env python3
"""Times GECKO's syncs, memory operations and cyber reads against the TypeDB on localhost:1729.

It builds and measures the checkout it is in, in a release build of its own under
target/bench, so target/release stays as it is. Each benchmark runs at several sizes, on a
new and on a filled database, over made-up data that is the same on every run. The report is
JSON. The exit code is 1 when a cost grows much faster than its data, or when a case is slower
than in the report given with --compare, which should come from the same computer.

To measure another commit, run this in a worktree of it.

It creates databases named gecko_bench_*, and deletes them and its files when it ends.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any


# A case is reported as superlinear when its time grew by more than this times its data, and
# takes long enough for that to be no noise.
GROWTH_SLACK = 1.4
GROWTH_FLOOR_MS = 100.0

BENCHMARKS = ["intel", "flows", "sources", "documents", "attack", "cyber", "memory"]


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


def build(root: Path) -> dict[str, Path]:
    """Builds the CLI, the server and the ledger's benchmark, and returns their paths by name."""
    common = ["--release", "--no-default-features", "--locked"]
    common += ["--target-dir", str(root / "target" / "bench"), "--message-format", "json"]
    found: dict[str, Path] = {}
    for command in (
        ["build", "-p", "gecko-bin", "-p", "gecko-server", "--features", "cyber", *common],
        [
            *["bench", "-p", "gecko-ledger", "--bench", "memory", "--no-run"],
            *[arg for arg in common if arg != "--release"],
        ],
    ):
        out = subprocess.run(
            ["cargo", *command], cwd=root, check=True, stdout=subprocess.PIPE, text=True
        ).stdout
        for line in out.splitlines():
            message = json.loads(line) if line.startswith("{") else {}
            if message.get("executable"):
                found[message["target"]["name"]] = Path(message["executable"])
    return {name: found[name] for name in ("gecko", "gecko-server", "memory")}


def write_config(tmp: Path) -> Path:
    path = tmp / "gecko.toml"
    path.write_text('[extensions]\nenabled = ["cyber"]\n', encoding="utf-8")
    return path


@contextlib.contextmanager
def bench_db(binary: Path, config: Path) -> Iterator[str]:
    """The name of a new database, which is deleted at the end."""
    db = f"gecko_bench_{uuid.uuid4().hex[:10]}"
    try:
        yield db
    finally:
        dropped = subprocess.run(
            [str(binary), "--config", str(config), "drop", db],
            capture_output=True,
            text=True,
        )
        if dropped.returncode != 0:
            print(f"warning: {db} was not deleted: {dropped.stderr[-300:]}", file=sys.stderr)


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


def case(name: str, scale: int, db_state: str, samples_ms: list[float]) -> dict[str, Any]:
    return {
        "name": name,
        "scale": scale,
        "db_state": db_state,
        "iterations": len(samples_ms),
        **summarize(samples_ms),
    }


def build_okf_bundle(tmp: Path, n: int) -> Path:
    root = tmp / f"bundle_{n}"
    root.mkdir()
    for k in range(n):
        write_document(root, k, f"Text of {k}.")
    return root


def build_cyber_bundle(tmp: Path, techniques: list[str]) -> Path:
    """40 detection rules, and a procedure for each of `techniques`."""
    root = tmp / "cyber"
    for folder in ("rules", "procedures"):
        (root / folder).mkdir(parents=True)
    about = '{"name": "bench-cyber", "description": "Made up."}'
    (root / "bundle.json").write_text(about, encoding="utf-8")
    for k in range(40):
        (root / "rules" / f"r{k:02}.md").write_text(
            f"---\ntype: concept\ntitle: Rule {k}\ndescription: A rule.\n"
            f"tags: [detection]\n---\n\n# Rule {k}\n",
            encoding="utf-8",
        )
    for k, technique in enumerate(techniques):
        (root / "procedures" / f"p{k:03}.md").write_text(
            f"---\ntype: attack-procedure\ntitle: Way {k}\ndescription: One way.\n"
            f"techniques: [{technique}]\nplatforms: [Windows]\n"
            f"visible_in: [WinEventLog:Sysmon]\ntags: [windows]\n---\n\n# Way {k}\n",
            encoding="utf-8",
        )
    return root


def cyber_writes(k: int, techniques: list[str]) -> list[tuple[str, dict[str, Any]]]:
    """Claim, verdict and finding number `k`."""
    at = k % len(techniques)
    stated = {"method": "human-assertion", "visibility": "team"}
    claim = {
        "logic_id": f"rules/r{(k * 7 + k // len(techniques)) % 40:02}",
        "technique_id": techniques[at],
        "procedure_id": f"procedures/p{at:03}",
        "confidence": 0.8,
    }
    verdict = {
        "logic_id": f"rules/r{k % 40:02}",
        "verdict": ["true-positive", "false-positive"][k % 2],
    }
    finding = {
        "procedure_id": f"procedures/p{at:03}",
        "platform": "Windows",
        "outcome": "observed",
        "from": "2026-11-01",
        "to": "2026-11-30",
        "location": f"servers {k}",
        "log_sources": ["WinEventLog:Sysmon"],
        "confidence": 0.7,
    }
    bodies = [("claim", claim), ("disposition", verdict), ("finding", finding)]
    return [(path, body | stated) for path, body in bodies]


def write_document(bundle: Path, k: int, text: str) -> None:
    (bundle / f"doc-{k:05}.md").write_text(
        f"---\ntype: note\ntitle: Document {k}\ndescription: About {k}\n"
        f"tags: [bench, t{k % 20}]\n---\n{text}\n",
        encoding="utf-8",
    )


def build_flow(tmp: Path, name: str, steps: int, dense: bool) -> Path:
    """An Attack Flow whose every step goes on to the next, or to every later one."""
    ts = "2026-01-01T00:00:00.000Z"
    flow = {
        "type": "attack-flow",
        "id": stix_id("attack-flow", 1),
        "name": "A chain",
        "scope": "incident",
        "start_refs": [stix_id("attack-action", 1)],
    }
    actions = []
    for n in range(1, steps + 1):
        action = {
            "type": "attack-action",
            "id": stix_id("attack-action", n),
            "name": f"Step {n}",
            "technique_id": "T1001",
        }
        later = range(n + 1, steps + 1 if dense else min(n + 2, steps + 1))
        if later:
            action["effect_refs"] = [stix_id("attack-action", k) for k in later]
        actions.append(action)
    objects = [{"spec_version": "2.1", "created": ts, "modified": ts, **o} for o in (flow, *actions)]
    return write_json(
        tmp / f"{name}.json",
        {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects},
    )


class Server:
    """A gecko-server of the benchmark's own, on a free port and with a home of its own."""

    def __init__(self, binary: Path, config: Path, tmp: Path, timeout: float):
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        home = tmp / "home"
        home.mkdir(exist_ok=True)
        env = {**os.environ, "HOME": str(home)}
        command = [str(binary), "--config", str(config), "--port", str(port)]
        token = subprocess.check_output([*command, "--print-token"], env=env, text=True)
        self.token = token.split()[-1]
        self.url = f"http://127.0.0.1:{port}/api/v1/"
        self.timeout = timeout
        self.log = (tmp / "server.log").open("w")
        self.process = subprocess.Popen(
            command, env=env, stdout=self.log, stderr=subprocess.STDOUT
        )

    def __enter__(self) -> Server:
        deadline = time.monotonic() + 20
        while True:
            try:
                self.call("health")
                return self
            except urllib.error.URLError:
                if self.process.poll() is not None or time.monotonic() > deadline:
                    self.__exit__()
                    raise
                time.sleep(0.05)

    def __exit__(self, *_: object) -> None:
        self.process.terminate()
        self.process.wait(20)
        self.log.close()

    def call(
        self, path: str, query: dict[str, str] | None = None, body: dict[str, Any] | None = None
    ) -> tuple[float, Any]:
        """The milliseconds of one request, and its reply."""
        request = urllib.request.Request(
            self.url + path + ("?" + urllib.parse.urlencode(query) if query else ""),
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
        )
        started = time.perf_counter()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as reply:
                text = reply.read()
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{path} answered {e.code}: {e.read()[:500]!r}") from e
        return (time.perf_counter() - started) * 1000.0, json.loads(text)


class Bench:
    def __init__(self, built: dict[str, Path], tmp: Path, iterations: int, timeout: float):
        self.binary = built["gecko"]
        self.server_binary = built["gecko-server"]
        self.memory_bench = built["memory"]
        self.config = write_config(tmp)
        self.tmp = tmp
        self.iterations = iterations
        self.timeout = timeout

    def db(self) -> contextlib.AbstractContextManager[str]:
        return bench_db(self.binary, self.config)

    def gecko(self, db: str, *args: str) -> float:
        return run_gecko(self.binary, self.config, db, list(args), self.timeout)

    def syncs(
        self, scale: int, steps: list[tuple[str, str, list[str]]], *before: str
    ) -> list[dict[str, Any]]:
        """Times `steps`, each a name, a state and a command, in order on one new database."""
        samples: list[list[float]] = [[] for _ in steps]
        for _ in range(self.iterations):
            with self.db() as db:
                if before:
                    self.gecko(db, *before)
                for times, (_, _, command) in zip(samples, steps):
                    times.append(self.gecko(db, *command))
        return [
            case(name, scale, state, times) for times, (name, state, _) in zip(samples, steps)
        ]

    def intel(self, sizes: list[int]) -> list[dict[str, Any]]:
        attack = build_mini_attack(self.tmp)
        cases = []
        for n in sizes:
            a = ["sync-intel", str(build_intel_report(self.tmp, n, 1)), "--source", "a"]
            b = ["sync-intel", str(build_intel_report(self.tmp, n, 100_000)), "--source", "b"]
            steps = [
                ("sync_intel_first_load", "cold", a),
                ("sync_intel_second_source", "warm", b),
                ("sync_intel_resync", "warm", a),
            ]
            cases += self.syncs(n, steps, "sync-stix", str(attack))
        return cases

    def documents(self, sizes: list[int]) -> list[dict[str, Any]]:
        cases = []
        for n in sizes:
            sync = ["sync", str(build_okf_bundle(self.tmp, n))]
            steps = [("sync_okf_first_load", "cold", sync), ("sync_okf_resync", "warm", sync)]
            cases += self.syncs(n, steps)
        return cases

    def attack(self, bundle: Path) -> list[dict[str, Any]]:
        n = len(json.loads(bundle.read_text(encoding="utf-8"))["objects"])
        sync = ["sync-stix", str(bundle)]
        return self.syncs(
            n, [("sync_attack_first_load", "cold", sync), ("sync_attack_resync", "warm", sync)]
        )

    def server(self) -> Server:
        return Server(self.server_binary, self.config, self.tmp, self.timeout)

    def flows(self) -> list[dict[str, Any]]:
        """Attack Flows up to the most steps and arrows that a source may have."""
        attack = build_mini_attack(self.tmp)
        cases = []
        with self.server() as server:
            for name, dense, sizes in (
                ("steps", False, [1_250, 4_990]),
                ("arrows", True, [100, 200]),
            ):
                for steps in sizes:
                    file = build_flow(self.tmp, f"{name}_{steps}", steps, dense)
                    scale = steps * (steps - 1) // 2 if dense else steps
                    loads, reads = [], []
                    for _ in range(self.iterations):
                        with self.db() as db:
                            self.gecko(db, "sync-stix", str(attack))
                            loads.append(
                                self.gecko(db, "sync-intel", str(file), "--source", "a")
                            )
                            ms, reply = server.call(f"db/{db}/cyber/flow", {"source": "a"})
                            assert len(reply["steps"]) == steps
                            reads.append(ms)
                    cases.append(case(f"sync_flow_by_{name}", scale, "cold", loads))
                    cases.append(case(f"flow_by_{name}_first_read", scale, "cold", reads))
        return cases

    def sources(self, sizes: list[int]) -> list[dict[str, Any]]:
        """Reads of intelligence sources that all name the same 50 tools."""
        attack = build_mini_attack(self.tmp)
        report = build_intel_report(self.tmp, 50, 1)
        cases = []
        with self.server() as server, self.db() as db:
            self.gecko(db, "sync-stix", str(attack))
            loaded = 0
            for n in sorted(sizes):
                for k in range(loaded, n):
                    self.gecko(db, "sync-intel", str(report), "--source", f"s{k:04}")
                loaded = n
                times: dict[str, list[float]] = {}
                for _ in range(self.iterations):
                    # A load makes the server read the sources again.
                    self.gecko(db, "sync-intel", str(report), "--source", "s0000")
                    for name, path, query in (
                        ("reports_after_a_load", "reports", {}),
                        ("report", "report", {"source": "s0000"}),
                        ("threats", "threats", {"q": "tool"}),
                    ):
                        ms, _ = server.call(f"db/{db}/cyber/{path}", query)
                        times.setdefault(name, []).append(ms)
                cases += [case(name, n, "warm", samples) for name, samples in times.items()]
        return cases

    def cyber(self, attack: Path, sizes: list[int]) -> list[dict[str, Any]]:
        """Reads beside ATT&CK of `n` claims, verdicts and findings each, on 200 procedures."""
        release = json.loads(attack.read_text(encoding="utf-8"))["objects"]
        techniques = sorted(
            ref["external_id"]
            for o in release
            if o["type"] == "attack-pattern"
            and not (o.get("revoked") or o.get("x_mitre_deprecated"))
            and "Windows" in o.get("x_mitre_platforms", [])
            for ref in o["external_references"]
            if ref["source_name"] == "mitre-attack"
        )[:200]
        reads = [
            ("detections", "detections", {}),
            ("procedures", "procedures", {}),
            ("procedures_of_a_technique", "procedures", {"technique": techniques[0]}),
            ("findings_of_a_technique", "findings", {"technique": techniques[0]}),
            ("matrix", "matrix", {}),
            ("telemetry_map", "telemetry-map", {"platform": "Windows"}),
            ("blinded", "blinded", {}),
            ("recommend_sources", "recommend-sources", {}),
        ]
        cases = []
        with self.server() as server, self.db() as db:
            self.gecko(db, "sync-stix", str(attack))
            sensors = repo_root() / "extensions" / "cyber-gecko" / "sample-sensors.yaml"
            self.gecko(db, "sync-sensors", str(sensors))
            self.gecko(db, "sync", str(build_cyber_bundle(self.tmp, techniques)))
            written = 0
            for n in sorted(sizes):
                for k in range(written, n):
                    for path, body in cyber_writes(k, techniques):
                        server.call(f"db/{db}/cyber/{path}", body=body)
                written = n
                for name, path, query in reads:
                    samples = [
                        server.call(f"db/{db}/cyber/{path}", query)[0]
                        for _ in range(self.iterations + 1)
                    ]
                    cases.append(case(name, n, "warm", samples[1:]))
        return cases

    def memory(self, sizes: list[int]) -> list[dict[str, Any]]:
        """The ledger's operations, then a sync that changes one document beside the beliefs."""
        bundle = build_okf_bundle(self.tmp, 10)
        cases = []
        for n in sizes:
            with self.db() as db:
                self.gecko(db, "sync", str(bundle))
                cases += self.ledger(db, n)
                changed = []
                for _ in range(self.iterations):
                    write_document(bundle, 0, f"Changed: {uuid.uuid4()}.")
                    changed.append(self.gecko(db, "sync", str(bundle)))
                cases.append(case("sync_okf_one_change_beside_beliefs", n, "warm", changed))
            with self.db() as db:
                self.gecko(db, "sync", str(bundle))
                cases += self.ledger(db, n, "mostly-hidden")
        return cases

    def ledger(self, db: str, n: int, *how: str) -> list[dict[str, Any]]:
        """What the ledger's own benchmark times, in `db`, which it fills."""
        done = subprocess.run(
            [str(self.memory_bench), db, str(n), str(self.iterations), *how],
            capture_output=True,
            text=True,
            timeout=self.timeout * 5,
        )
        if done.returncode != 0:
            raise RuntimeError(f"the memory benchmark failed: {done.stderr[-2000:]}")
        times = json.loads(done.stdout)
        return [case(name, n, "warm", samples) for name, samples in times.items()]


def report_growth(cases: list[dict[str, Any]]) -> int:
    """Prints how each case's time grows with its data, and counts those that grow too fast."""
    by_name: dict[str, list[dict[str, Any]]] = {}
    for c in cases:
        by_name.setdefault(c["name"], []).append(c)
    too_fast = 0
    print("| Case | Scale | p50 (ms) | Data grew | Time grew |")
    print("|---|---:|---:|---:|---:|")
    for name, scales in by_name.items():
        scales.sort(key=lambda c: c["scale"])
        for smaller, c in zip([None, *scales], scales):
            row = f"| {name} | {c['scale']} | {c['p50_ms']:.1f} |"
            if smaller is None:
                print(f"{row} | |")
                continue
            data = c["scale"] / smaller["scale"]
            time_grew = c["p50_ms"] / smaller["p50_ms"]
            flag = ""
            if time_grew > GROWTH_SLACK * data and c["p50_ms"] > GROWTH_FLOOR_MS:
                flag = " SUPERLINEAR"
                too_fast += 1
            print(f"{row} {data:.1f}x | {time_grew:.1f}x{flag} |")
    return too_fast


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
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--only",
        choices=BENCHMARKS,
        nargs="+",
        help="Run these benchmarks alone",
    )
    parser.add_argument(
        "--sizes",
        type=int,
        nargs="+",
        default=[1000, 4000],
        help="Objects and documents of the sync benchmarks",
    )
    parser.add_argument(
        "--beliefs",
        type=int,
        nargs="+",
        default=[2500, 10_000],
        help="Beliefs of the memory benchmark",
    )
    parser.add_argument(
        "--sources", type=int, nargs="+", default=[20, 80], help="Intelligence sources to read"
    )
    parser.add_argument(
        "--claims",
        type=int,
        nargs="+",
        default=[300, 1200],
        help="How many claims, and as many verdicts and findings, the cyber reads have",
    )
    parser.add_argument(
        "--attack",
        type=Path,
        default=os.environ.get("GECKO_ATTACK_BUNDLE"),
        help="An ATT&CK release for the attack and cyber benchmarks, which are left out\n"
        "without one (default: $GECKO_ATTACK_BUNDLE)",
    )
    parser.add_argument("--iterations", type=int, default=3, help="Runs per case")
    parser.add_argument("--timeout", type=float, default=120.0, help="Per-command timeout (s)")
    parser.add_argument("--out", type=Path, help="Write the JSON report to this path")
    parser.add_argument("--compare", type=Path, help="Compare with this earlier report")
    parser.add_argument(
        "--threshold-pct",
        type=float,
        default=20.0,
        help="How much slower than the earlier report fails, in percent (default: 20)",
    )
    args = parser.parse_args()
    if {"attack", "cyber"} & set(args.only or []) and not args.attack:
        parser.error("these benchmarks need --attack or GECKO_ATTACK_BUNDLE")
    baseline = json.loads(args.compare.read_text(encoding="utf-8")) if args.compare else None

    root = repo_root()
    sha, dirty = git_info(root)
    built = build(root)
    wanted = args.only or BENCHMARKS
    cases: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="gecko-bench-") as tmp_dir:
        bench = Bench(built, Path(tmp_dir), args.iterations, args.timeout)
        if "intel" in wanted:
            cases += bench.intel(args.sizes)
        if "flows" in wanted:
            cases += bench.flows()
        if "sources" in wanted:
            cases += bench.sources(args.sources)
        if "documents" in wanted:
            cases += bench.documents(args.sizes)
        if "attack" in wanted and args.attack:
            cases += bench.attack(args.attack)
        if "cyber" in wanted and args.attack:
            cases += bench.cyber(args.attack, args.claims)
        if "memory" in wanted:
            cases += bench.memory(args.beliefs)

    report = {
        "schema_version": 1,
        "git_sha": sha,
        "dirty": dirty,
        "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
        "cases": cases,
    }
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    failed = report_growth(cases) > 0
    if baseline:
        print(f"\nCompared with {baseline['git_sha']}:\n")
        failed |= compare_reports(report, baseline, args.threshold_pct) > 0
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
