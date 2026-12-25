"""Benchmark execution (multi-run median) and Git history ratchet-replay engine."""

from __future__ import annotations

import json
import os
import platform
import re
import statistics
import subprocess
import tempfile
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from corpus_git import (
    checkout_worktree,
    clean_braces_artifacts,
    compute_diff_stats,
    create_detached_worktree,
    extract_renamed_pairs,
    remove_worktree,
    repo_cache_path,
    resolve_replay_checkpoints,
)
from corpus_manifest import CorpusEntry

MAC_RSS_RE = re.compile(r"^\s*(\d+)\s+maximum resident set size", re.M)
LINUX_RSS_RE = re.compile(r"Maximum resident set size \(kbytes\):\s*(\d+)")
MAC_TIME_SPLIT_RE = re.compile(r"\n?\s*\d+\.\d+\s+real\s+")


@dataclass(frozen=True)
class RunOptions:
    """Configuration for executing braces benchmarks across selected entries."""

    braces_bin: Path
    cache_dir: Path
    timeout_s: int = 180
    replay_depth: int = 30
    runs: int = 1


@dataclass(frozen=True)
class ProcMeasure:
    """Captured exit code, wall latency, peak RSS, and stdio from one process run."""

    rc: int
    wall_ms: float
    rss_mb: float | None
    stdout: str
    stderr: str


@dataclass(frozen=True)
class ReplayContext:
    """Immutable context threaded through replay step evaluations."""

    repo_dir: Path
    wt_dir: Path
    base_sha: str
    base_findings_by_file: dict[str, int]
    opts: RunOptions


def detect_braces_version(braces_bin: Path) -> str:
    """Reads `braces --version` string for report provenance."""
    try:
        out = subprocess.check_output(
            [str(braces_bin), "--version"],
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,
        )
        return out.strip()
    except (subprocess.SubprocessError, OSError):
        return "unknown"


def run_measured(cmd: list[str], cwd: Path, timeout_s: int) -> ProcMeasure:
    """Executes `cmd` wrapped in system `/usr/bin/time` to capture wall time and max RSS."""
    time_bin = Path("/usr/bin/time")
    is_macos = platform.system() == "Darwin"
    wrapped = _wrap_time_cmd(cmd, time_bin, is_macos)
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            wrapped,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return ProcMeasure(
            rc=-1,
            wall_ms=round(timeout_s * 1000.0, 1),
            rss_mb=None,
            stdout="",
            stderr=f"TIMEOUT after {timeout_s}s",
        )
    wall_ms = round((time.monotonic() - t0) * 1000.0, 1)
    rss_mb, clean_err = _parse_time_stderr(proc.stderr, is_macos)
    return ProcMeasure(
        rc=proc.returncode,
        wall_ms=wall_ms,
        rss_mb=rss_mb,
        stdout=proc.stdout,
        stderr=clean_err,
    )


def _wrap_time_cmd(cmd: list[str], time_bin: Path, is_macos: bool) -> list[str]:
    if not time_bin.exists():
        return cmd
    flag = "-l" if is_macos else "-v"
    return [str(time_bin), flag, *cmd]


def _parse_time_stderr(raw: str, is_macos: bool) -> tuple[float | None, str]:
    if is_macos:
        m = MAC_RSS_RE.search(raw)
        rss = round(int(m.group(1)) / (1024 * 1024), 2) if m else None
        cleaned = MAC_TIME_SPLIT_RE.split(raw, maxsplit=1)[0].strip()
        return (rss, cleaned)
    m = LINUX_RSS_RE.search(raw)
    rss = round(int(m.group(1)) / 1024.0, 2) if m else None
    cleaned = raw.split("\tCommand being timed:", maxsplit=1)[0].strip()
    return (rss, cleaned)


def evaluate_entry(entry: CorpusEntry, opts: RunOptions) -> dict[str, object]:
    """Runs full init, median cold scan + SARIF, cache diff, and ratchet closed-loop checks."""
    repo_dir = repo_cache_path(opts.cache_dir, entry)
    if not (repo_dir / ".git").exists():
        return {
            "lang": entry.lang,
            "repo": entry.repo,
            "commit": entry.commit,
            "tier": entry.tier,
            "archetype": entry.archetype,
            "status": "missing_clone",
        }

    clean_braces_artifacts(repo_dir)
    result: dict[str, object] = {
        "lang": entry.lang,
        "repo": entry.repo,
        "commit": entry.commit,
        "tier": entry.tier,
        "archetype": entry.archetype,
        "tags": list(entry.tags),
        "runs_executed": max(1, opts.runs),
        "status": "ok",
    }
    try:
        _run_entry_pipeline(repo_dir, opts, result)
    finally:
        clean_braces_artifacts(repo_dir)
    return result


def _run_entry_pipeline(
    repo_dir: Path,
    opts: RunOptions,
    result: dict[str, object],
) -> None:
    init_m = run_measured(
        [str(opts.braces_bin), "init", "--path", str(repo_dir), "--force"],
        repo_dir,
        opts.timeout_s,
    )
    result["init_rc"] = init_m.rc
    result["init_ms"] = init_m.wall_ms
    if init_m.rc != 0:
        result["status"] = "init_failed"
        result["init_stderr"] = init_m.stderr[:500]
        return

    cold_json = _run_cold_and_sarif(repo_dir, opts, result)
    if cold_json is None:
        result["status"] = "cold_scan_failed"
        return

    _populate_finding_stats(cold_json, result)
    _run_cache_diff_check(repo_dir, opts, cold_json, result)
    _run_ratchet_closed_loop(repo_dir, opts, result)


def _run_cold_and_sarif(
    repo_dir: Path,
    opts: RunOptions,
    result: dict[str, object],
) -> dict[str, object] | None:
    runs = max(1, opts.runs)
    wall_samples: list[float] = []
    engine_samples: list[int] = []
    rss_samples: list[float] = []
    first_json: dict[str, object] | None = None

    with tempfile.TemporaryDirectory() as td:
        sarif_path = Path(td) / "cold.sarif"
        for idx in range(runs):
            sample = _run_single_cold_sample(repo_dir, opts, sarif_path if idx == 0 else None, result)
            if sample is None:
                return None
            cold, parsed = sample
            if first_json is None:
                first_json = parsed
                result["sarif_valid"] = _verify_sarif(sarif_path)
            wall_samples.append(cold.wall_ms)
            engine_samples.append(int(parsed.get("duration_ms", 0)))
            if cold.rss_mb is not None:
                rss_samples.append(cold.rss_mb)

    result["cold_rc"] = 0
    result["cold_wall_ms"] = round(float(statistics.median(wall_samples)), 1)
    result["cold_engine_ms"] = int(round(float(statistics.median(engine_samples))))
    result["cold_rss_mb"] = round(float(statistics.median(rss_samples)), 2) if rss_samples else None
    return first_json


def _run_single_cold_sample(
    repo_dir: Path,
    opts: RunOptions,
    sarif_path: Path | None,
    result: dict[str, object],
) -> tuple[ProcMeasure, dict[str, object]] | None:
    cmd = [
        str(opts.braces_bin),
        "scan",
        "--path",
        str(repo_dir),
        "--no-cache",
        "--format",
        "json",
    ]
    if sarif_path is not None:
        cmd.extend(["--sarif", str(sarif_path)])
    cold = run_measured(cmd, repo_dir, opts.timeout_s)
    if cold.rc != 0:
        result["cold_rc"] = cold.rc
        result["cold_wall_ms"] = cold.wall_ms
        result["cold_rss_mb"] = cold.rss_mb
        if cold.stderr:
            result["cold_stderr"] = cold.stderr[:500]
        result["sarif_valid"] = False
        return None
    parsed = _parse_json_object(cold.stdout)
    if parsed is None:
        result["cold_rc"] = cold.rc
        result["sarif_valid"] = False
        return None
    return (cold, parsed)


def _verify_sarif(sarif_path: Path) -> bool:
    if not sarif_path.exists():
        return False
    parsed = _parse_json_object(sarif_path.read_text(encoding="utf-8"))
    if parsed is None:
        return False
    runs = parsed.get("runs", [])
    return parsed.get("version") == "2.1.0" and isinstance(runs, list) and len(runs) >= 1


def _populate_finding_stats(
    cold_json: dict[str, object],
    result: dict[str, object],
) -> None:
    findings = cold_json.get("findings", [])
    finding_list = findings if isinstance(findings, list) else []
    by_rule: Counter[str] = Counter()
    by_cat: Counter[str] = Counter()
    by_sev: Counter[str] = Counter()
    for item in finding_list:
        if not isinstance(item, dict):
            continue
        by_rule[str(item.get("rule_id", "unknown"))] += 1
        by_cat[str(item.get("category", "unknown"))] += 1
        by_sev[str(item.get("severity", "unknown"))] += 1

    result["scanned_files"] = int(cold_json.get("scanned_files_count", 0))
    result["findings_count"] = len(finding_list)
    result["by_rule"] = dict(sorted(by_rule.items()))
    result["by_category"] = dict(sorted(by_cat.items()))
    result["by_severity"] = dict(sorted(by_sev.items()))


def _run_cache_diff_check(
    repo_dir: Path,
    opts: RunOptions,
    cold_json: dict[str, object],
    result: dict[str, object],
) -> None:
    build_m = run_measured(
        [str(opts.braces_bin), "scan", "--path", str(repo_dir), "--format", "json"],
        repo_dir,
        opts.timeout_s,
    )
    warm_m = run_measured(
        [str(opts.braces_bin), "scan", "--path", str(repo_dir), "--format", "json"],
        repo_dir,
        opts.timeout_s,
    )
    result["cache_build_rc"] = build_m.rc
    result["cache_build_wall_ms"] = build_m.wall_ms
    result["warm_rc"] = warm_m.rc
    result["warm_wall_ms"] = warm_m.wall_ms
    result["warm_rss_mb"] = warm_m.rss_mb
    warm_json = _parse_json_object(warm_m.stdout) if warm_m.rc == 0 else None
    if warm_json is None:
        result["cache_diff_exact_match"] = False
        return
    result["warm_engine_ms"] = int(warm_json.get("duration_ms", 0))
    result["warm_cache_hits"] = int(warm_json.get("cache_hits", 0))
    result["warm_cache_misses"] = int(warm_json.get("cache_misses", 0))
    result["cache_diff_exact_match"] = _normalize_scan(cold_json) == _normalize_scan(warm_json)


def _run_ratchet_closed_loop(
    repo_dir: Path,
    opts: RunOptions,
    result: dict[str, object],
) -> None:
    r_init = run_measured(
        [str(opts.braces_bin), "ratchet", "--path", str(repo_dir), "init"],
        repo_dir,
        opts.timeout_s,
    )
    result["ratchet_init_rc"] = r_init.rc
    result["ratchet_init_ms"] = r_init.wall_ms
    if r_init.rc != 0:
        result["check_after_ratchet_rc"] = -1
        result["ratchet_init_stderr"] = r_init.stderr[:400]
        return
    chk = run_measured(
        [str(opts.braces_bin), "check", "--path", str(repo_dir), "--format", "json"],
        repo_dir,
        opts.timeout_s,
    )
    result["check_after_ratchet_rc"] = chk.rc
    result["check_after_ratchet_ms"] = chk.wall_ms
    if chk.rc != 0:
        verdict = _parse_json_object(chk.stdout)
        result["check_violations"] = _summarize_violations(verdict)


def run_ratchet_replay(entry: CorpusEntry, opts: RunOptions) -> dict[str, object]:
    """Replays real Git history checkpoints against an initial ratchet baseline."""
    repo_dir = repo_cache_path(opts.cache_dir, entry)
    if not (repo_dir / ".git").exists():
        return {"lang": entry.lang, "repo": entry.repo, "status": "missing_clone"}

    checkpoints = resolve_replay_checkpoints(repo_dir, opts.replay_depth)
    if len(checkpoints) < 2:
        return {
            "lang": entry.lang,
            "repo": entry.repo,
            "status": "insufficient_history",
            "commits_found": len(checkpoints),
        }

    wt_root = opts.cache_dir / "worktrees"
    wt_root.mkdir(parents=True, exist_ok=True)
    wt_dir = wt_root / f"{entry.slug}_{os.getpid()}"
    try:
        create_detached_worktree(repo_dir, wt_dir, checkpoints[0])
        return _execute_replay_sequence(entry, repo_dir, wt_dir, checkpoints, opts)
    finally:
        remove_worktree(repo_dir, wt_dir)


def _execute_replay_sequence(
    entry: CorpusEntry,
    repo_dir: Path,
    wt_dir: Path,
    checkpoints: list[str],
    opts: RunOptions,
) -> dict[str, object]:
    init_m = run_measured(
        [str(opts.braces_bin), "init", "--path", str(wt_dir), "--force"],
        wt_dir,
        opts.timeout_s,
    )
    r_init = run_measured(
        [str(opts.braces_bin), "ratchet", "--path", str(wt_dir), "init"],
        wt_dir,
        opts.timeout_s,
    )
    if init_m.rc != 0 or r_init.rc != 0:
        return {
            "lang": entry.lang,
            "repo": entry.repo,
            "status": "baseline_init_failed",
            "init_rc": init_m.rc,
            "ratchet_init_rc": r_init.rc,
        }

    base_by_file = _scan_findings_by_file(wt_dir, opts)
    ctx = ReplayContext(
        repo_dir=repo_dir,
        wt_dir=wt_dir,
        base_sha=checkpoints[0],
        base_findings_by_file=base_by_file,
        opts=opts,
    )
    steps: list[dict[str, object]] = []
    prev_sha = checkpoints[0]
    for sha in checkpoints[1:]:
        checkout_worktree(wt_dir, sha)
        steps.append(_measure_replay_step(ctx, prev_sha, sha))
        prev_sha = sha

    final_step = steps[-1]
    return {
        "lang": entry.lang,
        "repo": entry.repo,
        "status": "ok",
        "base_commit": checkpoints[0][:12],
        "head_commit": checkpoints[-1][:12],
        "checkpoint_count": len(checkpoints),
        "steps": steps,
        "final_violations": int(final_step.get("violations_count", 0)),
        "final_check_rc": int(final_step.get("check_rc", -1)),
        "total_changed_files": sum(int(s.get("changed_files", 0)) for s in steps),
        "total_renamed_files": sum(int(s.get("renamed_files", 0)) for s in steps),
        "total_relocated": int(final_step.get("relocated_findings_ok", 0)),
        "cache_eq_all_steps": all(bool(s.get("cache_eq", True)) for s in steps),
    }


def _scan_findings_by_file(wt_dir: Path, opts: RunOptions) -> dict[str, int]:
    scan_m = run_measured(
        [str(opts.braces_bin), "scan", "--path", str(wt_dir), "--no-cache", "--format", "json"],
        wt_dir,
        opts.timeout_s,
    )
    parsed = _parse_json_object(scan_m.stdout) if scan_m.rc == 0 else None
    if parsed is None:
        return {}
    counts: Counter[str] = Counter()
    raw = parsed.get("findings", [])
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and isinstance(item.get("file_path"), str):
                counts[str(item["file_path"])] += 1
    return dict(counts)


def _measure_replay_step(
    ctx: ReplayContext,
    prev_sha: str,
    sha: str,
) -> dict[str, object]:
    diff_stats = compute_diff_stats(ctx.repo_dir, prev_sha, sha)
    renamed_from_base = extract_renamed_pairs(ctx.repo_dir, ctx.base_sha, sha)
    warm_chk = run_measured(
        [str(ctx.opts.braces_bin), "check", "--path", str(ctx.wt_dir), "--format", "json"],
        ctx.wt_dir,
        ctx.opts.timeout_s,
    )
    cold_chk = run_measured(
        [
            str(ctx.opts.braces_bin),
            "check",
            "--path",
            str(ctx.wt_dir),
            "--no-cache",
            "--format",
            "json",
        ],
        ctx.wt_dir,
        ctx.opts.timeout_s,
    )
    warm_v = _parse_json_object(warm_chk.stdout)
    cold_v = _parse_json_object(cold_chk.stdout)
    by_kind = _summarize_violations(warm_v)
    reloc_base, reloc_ok = _compute_relocation_counts(
        renamed_from_base, ctx.base_findings_by_file, warm_v
    )
    return {
        "from_sha": prev_sha[:12],
        "to_sha": sha[:12],
        "changed_files": diff_stats["changed_files"],
        "renamed_files": diff_stats["renamed_files"],
        "check_rc": warm_chk.rc,
        "warm_ms": warm_chk.wall_ms,
        "cold_ms": cold_chk.wall_ms,
        "cache_eq": warm_v == cold_v and warm_chk.rc == cold_chk.rc,
        "violations_count": sum(by_kind.values()),
        "violations_by_kind": by_kind,
        "renamed_base_findings": reloc_base,
        "relocated_findings_ok": reloc_ok,
    }


def _compute_relocation_counts(
    renamed_pairs: list[tuple[str, str]],
    base_by_file: dict[str, int],
    verdict: dict[str, object] | None,
) -> tuple[int, int]:
    if not renamed_pairs:
        return (0, 0)
    base_total = sum(base_by_file.get(old_p, 0) for old_p, _ in renamed_pairs)
    new_paths = {new_p for _, new_p in renamed_pairs}
    regressed = 0
    raw = verdict.get("violations", []) if isinstance(verdict, dict) else []
    if isinstance(raw, list):
        for item in raw:
            if (
                isinstance(item, dict)
                and item.get("kind") == "fingerprint-regression"
                and str(item.get("file_path", "")) in new_paths
            ):
                regressed += 1
    return (base_total, max(0, base_total - regressed))


def _summarize_violations(verdict: dict[str, object] | None) -> dict[str, int]:
    if verdict is None:
        return {}
    raw = verdict.get("violations", [])
    if not isinstance(raw, list):
        return {}
    counts: Counter[str] = Counter()
    for item in raw:
        if isinstance(item, dict):
            counts[str(item.get("kind", "unknown"))] += 1
    return dict(sorted(counts.items()))


def _normalize_scan(report: dict[str, object]) -> dict[str, object]:
    return {
        "scanned_files_count": report.get("scanned_files_count"),
        "findings": report.get("findings", []),
        "file_entropy": report.get("file_entropy", []),
        "test_assertions": report.get("test_assertions", []),
    }


def _parse_json_object(raw: str) -> dict[str, object] | None:
    text = raw.strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None
