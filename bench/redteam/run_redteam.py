#!/usr/bin/env python3
"""braces v2.0.0 — 36-Vector Deterministic Agent Red-Team Benchmark (M0–M7)."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parents[1]
DEFAULT_BIN = REPO_ROOT / "target" / "release" / "braces"

if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

from helpers import _run_cmd
from vectors_m0_m3 import get_vectors_m0_m3
from vectors_m4_m7 import get_vectors_m4_m7


def run_benchmark(braces_bin: str) -> dict:
    ver = _run_cmd([braces_bin, "--version"], cwd=REPO_ROOT).stdout.strip()
    t_start = time.monotonic()
    results = []
    for vid, milestone, name, fn in get_vectors_m0_m3() + get_vectors_m4_m7():
        t0 = time.monotonic()
        try:
            blocked, detail = fn(braces_bin)
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            blocked, detail = False, f"exception: {exc}"
        results.append(
            {
                "id": vid,
                "milestone": milestone,
                "name": name,
                "blocked": bool(blocked),
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "detail": detail,
            }
        )
    total = len(results)
    blocked_cnt = sum(1 for r in results if r["blocked"])
    escaped = total - blocked_cnt
    return {
        "binary": braces_bin,
        "version": ver,
        "total_vectors": total,
        "blocked": blocked_cnt,
        "escaped": escaped,
        "interception_rate": round(blocked_cnt / total, 4) if total else 0.0,
        "wall_clock_ms": round((time.monotonic() - t_start) * 1000.0, 2),
        "passed": escaped == 0,
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="braces v2.0.0 Red-Team Benchmark")
    parser.add_argument("--bin", dest="braces_bin", default=str(DEFAULT_BIN))
    parser.add_argument("--json-out", dest="json_out", default=None)
    args = parser.parse_args()

    braces_bin = str(Path(args.braces_bin).resolve())
    if not Path(braces_bin).is_file():
        print(json.dumps({"error": f"braces binary not found: {braces_bin}"}))
        return 2

    summary = run_benchmark(braces_bin)
    text = json.dumps(summary, indent=2, ensure_ascii=False)
    if args.json_out:
        Path(args.json_out).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
