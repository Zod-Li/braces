#!/usr/bin/env python3
"""Unified CLI for braces permanent 10x12 multi-language GitHub corpus evaluation suite."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from corpus_diff import DiffThresholds, compute_diff, load_run_report, render_diff_markdown
from corpus_git import SyncPolicy, sync_entries
from corpus_manifest import (
    CorpusEntry,
    EntryFilter,
    VALID_ARCHETYPES,
    load_manifest,
    pin_manifest_commits,
    render_matrix_markdown,
    select_entries,
    validate_manifest,
)
from corpus_primer import baseline_paths, build_braces_for_rev, diff_output_paths, resolve_git_sha
from corpus_runner import RunOptions, detect_braces_version, evaluate_entry, run_ratchet_replay

REPO_ROOT = SCRIPT_DIR.parent.parent
DEFAULT_MANIFEST = SCRIPT_DIR / "corpus.toml"
DEFAULT_BRACES_BIN = REPO_ROOT / "target" / "release" / "braces"


def default_cache_dir() -> Path:
    """Resolves isolated corpus clone cache directory outside the git workspace."""
    env_val = os.environ.get("BRACES_CORPUS_CACHE", "").strip()
    return Path(env_val).expanduser() if env_val else Path.home() / ".cache" / "braces-corpus"


def build_parser() -> argparse.ArgumentParser:
    """Constructs the `braces_corpus.py` multi-command argument parser."""
    parser = argparse.ArgumentParser(
        prog="braces_corpus.py",
        description="braces 常态化多语言开源基准验证套件（10×12=120 仓 / Canary / 棘轮回放 / Primer Diff）",
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    sub = parser.add_subparsers(dest="command", required=True)
    _register_catalog_cmds(sub)
    _register_exec_cmds(sub)
    _register_primer_cmds(sub)
    return parser


def _register_catalog_cmds(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    sub.add_parser("validate", help="校验 corpus.toml 10×12 配额、4 象限均衡与 40 位 SHA")
    sub.add_parser("matrix", help="输出 10 语言 × 4 拓扑象限候选矩阵表")

    p_pin = sub.add_parser("pin", help="并发查询远端 HEAD 并刷新 corpus.toml 40 位 Commit SHA")
    _add_selection_flags(p_pin, default_tier="full")
    p_pin.add_argument("--workers", type=int, default=16)

    p_sync = sub.add_parser("sync", help="并发浅克隆并精确检出锁定 SHA 到本地隔离缓存")
    _add_selection_flags(p_sync, default_tier="canary")
    p_sync.add_argument("--cache-dir", type=Path, default=default_cache_dir())
    p_sync.add_argument("--workers", type=int, default=6)
    p_sync.add_argument("--replay-depth", type=int, default=30)


def _register_exec_cmds(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_run = sub.add_parser("run", help="执行全链路评测并输出 JSON 与 Markdown 报告")
    _add_exec_flags(p_run, default_tier="canary")
    p_run.add_argument("--out", type=Path, required=True)
    p_run.add_argument("--markdown", type=Path, default=None)

    p_rep = sub.add_parser("replay", help="专项运行 Git 历史重构棘轮回放基准")
    _add_selection_flags(p_rep, default_tier="full")
    p_rep.add_argument("--braces-bin", type=Path, default=DEFAULT_BRACES_BIN)
    p_rep.add_argument("--cache-dir", type=Path, default=default_cache_dir())
    p_rep.add_argument("--replay-depth", type=int, default=30)
    p_rep.add_argument("--skip-sync", action="store_true")
    p_rep.add_argument("--out", type=Path, required=True)


def _register_primer_cmds(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_snap = sub.add_parser("snapshot", help="运行基准并固化命名基线快照（如 canary-main）")
    _add_exec_flags(p_snap, default_tier="canary")
    p_snap.add_argument("--name", default="main")

    p_chk = sub.add_parser("check-diff", help="一键对比当前 braces 与已固化命名基线并输出 Primer Diff")
    _add_exec_flags(p_chk, default_tier="canary")
    p_chk.add_argument("--baseline", default="main")
    _add_diff_gate_flags(p_chk)

    p_cmp = sub.add_parser("compare-revs", help="隔离编译指定历史 Git 提交并与当前工作区做 A/B Primer Diff")
    _add_exec_flags(p_cmp, default_tier="canary")
    p_cmp.add_argument("--base-rev", required=True)
    p_cmp.add_argument("--head-rev", default=None)
    p_cmp.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    _add_diff_gate_flags(p_cmp)

    p_diff = sub.add_parser("diff", help="直接对比两份评测 JSON 并输出自动 Primer Diff 报告")
    p_diff.add_argument("baseline", type=Path)
    p_diff.add_argument("candidate", type=Path)
    p_diff.add_argument("--markdown", type=Path, default=None)
    p_diff.add_argument("--json-out", type=Path, default=None)
    _add_diff_gate_flags(p_diff)


def _add_selection_flags(sub: argparse.ArgumentParser, default_tier: str) -> None:
    sub.add_argument("--tier", choices=("canary", "full"), default=default_tier)
    sub.add_argument("--lang", action="append", default=[])
    sub.add_argument("--archetype", action="append", choices=VALID_ARCHETYPES, default=[])
    sub.add_argument("--repo", action="append", default=[])
    sub.add_argument("--replay-only", action="store_true")


def _add_exec_flags(sub: argparse.ArgumentParser, default_tier: str) -> None:
    _add_selection_flags(sub, default_tier=default_tier)
    sub.add_argument("--braces-bin", type=Path, default=DEFAULT_BRACES_BIN)
    sub.add_argument("--cache-dir", type=Path, default=default_cache_dir())
    sub.add_argument("--replay-depth", type=int, default=30)
    sub.add_argument("--runs", type=int, default=1)
    sub.add_argument("--skip-sync", action="store_true")
    sub.add_argument("--with-replay", action="store_true")


def _add_diff_gate_flags(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--max-cold-slowdown-pct", type=float, default=25.0)
    sub.add_argument("--min-cold-slowdown-ms", type=float, default=1500.0)
    sub.add_argument("--max-rss-growth-pct", type=float, default=25.0)
    sub.add_argument("--max-new-findings-delta", type=int, default=500)
    sub.add_argument("--fail-on-regression", action="store_true")


def _make_filter(args: argparse.Namespace) -> EntryFilter:
    return EntryFilter(
        tier=str(args.tier),
        langs=tuple(args.lang),
        repos=tuple(args.repo),
        archetypes=tuple(args.archetype),
        replay_only=bool(args.replay_only),
    )


def _make_thresholds(args: argparse.Namespace) -> DiffThresholds:
    return DiffThresholds(
        max_cold_slowdown_pct=float(args.max_cold_slowdown_pct),
        min_cold_slowdown_ms=float(args.min_cold_slowdown_ms),
        max_rss_growth_pct=float(args.max_rss_growth_pct),
        max_new_findings_delta=int(args.max_new_findings_delta),
    )


def cmd_validate(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.manifest)
    errors = validate_manifest(manifest)
    if errors:
        for err in errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1
    canary_cnt = sum(1 for e in manifest.entries if e.tier == "canary")
    replay_cnt = sum(1 for e in manifest.entries if e.ratchet_replay)
    print(
        f"[PASS] corpus.toml valid: {len(manifest.entries)} repos "
        f"({manifest.meta.languages} langs, 4x{manifest.meta.archetypes_per_language} archetypes/lang, "
        f"{canary_cnt} canary, {replay_cnt} replay, pinned {manifest.meta.pinned_date})"
    )
    return 0


def cmd_matrix(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.manifest)
    print(render_matrix_markdown(manifest), end="")
    return 0


def cmd_pin(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.manifest)
    entries = select_entries(manifest, _make_filter(args))
    updates = pin_manifest_commits(args.manifest, entries, args.workers)
    print(f"[pin] updated {len(updates)}/{len(entries)} commit SHAs in {args.manifest}")
    return 0 if len(updates) == len(entries) else 1


def cmd_sync(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.manifest)
    entries = select_entries(manifest, _make_filter(args))
    policy = SyncPolicy(
        cache_dir=args.cache_dir,
        replay_depth=args.replay_depth,
        workers=args.workers,
    )
    outcomes = sync_entries(entries, policy)
    failed = [o for o in outcomes if o.status == "failed"]
    print(f"[sync] ready {len(outcomes) - len(failed)}/{len(outcomes)} in {args.cache_dir}")
    for item in failed:
        print(f"  [FAIL] {item.repo}: {item.error}", file=sys.stderr)
    return 1 if failed else 0


def cmd_run(args: argparse.Namespace) -> int:
    payload = _execute_benchmark_suite(args, args.braces_bin)
    if payload is None:
        return 1
    _write_json(args.out, payload)
    if args.markdown is not None:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(render_run_markdown(payload), encoding="utf-8")
    print(
        f"[run] saved report ({payload['repo_count']} repos, {payload['replay_count']} replays) -> {args.out}"
    )
    return 0


def cmd_snapshot(args: argparse.Namespace) -> int:
    payload = _execute_benchmark_suite(args, args.braces_bin)
    if payload is None:
        return 1
    paths = baseline_paths(args.cache_dir, str(args.tier), str(args.name))
    _write_json(paths.json_path, payload)
    paths.md_path.parent.mkdir(parents=True, exist_ok=True)
    paths.md_path.write_text(render_run_markdown(payload), encoding="utf-8")
    print(f"[snapshot] saved baseline `{args.tier}-{args.name}` -> {paths.json_path}")
    return 0


def cmd_check_diff(args: argparse.Namespace) -> int:
    base_paths = baseline_paths(args.cache_dir, str(args.tier), str(args.baseline))
    if not base_paths.json_path.is_file():
        print(
            f"[ERROR] baseline not found: {base_paths.json_path} "
            f"(run `snapshot --tier {args.tier} --name {args.baseline}` first)",
            file=sys.stderr,
        )
        return 1
    candidate = _execute_benchmark_suite(args, args.braces_bin)
    if candidate is None:
        return 1
    baseline = load_run_report(base_paths.json_path)
    out_paths = diff_output_paths(args.cache_dir, str(args.tier), f"vs-{args.baseline}")
    return _emit_diff_and_gate(baseline, candidate, args, out_paths.md_path, out_paths.json_path)


def cmd_compare_revs(args: argparse.Namespace) -> int:
    base_sha = resolve_git_sha(args.repo_root, str(args.base_rev))
    base_cache = baseline_paths(args.cache_dir, str(args.tier), f"rev-{base_sha[:12]}")
    if base_cache.json_path.is_file():
        baseline = load_run_report(base_cache.json_path)
        print(f"[compare-revs] reusing cached base report -> {base_cache.json_path}", flush=True)
    else:
        print(f"[compare-revs] building braces at base rev {base_sha[:12]} ...", flush=True)
        base_bin = build_braces_for_rev(args.repo_root, args.cache_dir, base_sha)
        baseline_opt = _execute_benchmark_suite(args, base_bin)
        if baseline_opt is None:
            return 1
        baseline = baseline_opt
        _write_json(base_cache.json_path, baseline)

    head_bin = (
        build_braces_for_rev(args.repo_root, args.cache_dir, str(args.head_rev))
        if args.head_rev
        else args.braces_bin
    )
    candidate = _execute_benchmark_suite(args, head_bin)
    if candidate is None:
        return 1
    label = f"rev-{base_sha[:12]}-vs-{args.head_rev or 'worktree'}"
    out_paths = diff_output_paths(args.cache_dir, str(args.tier), label)
    return _emit_diff_and_gate(baseline, candidate, args, out_paths.md_path, out_paths.json_path)


def cmd_replay(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.manifest)
    flt = EntryFilter(
        tier=str(args.tier),
        langs=tuple(args.lang),
        repos=tuple(args.repo),
        archetypes=tuple(args.archetype),
        replay_only=True,
    )
    entries = select_entries(manifest, flt)
    if not args.skip_sync and _sync_before_run(entries, args.cache_dir, args.replay_depth) != 0:
        return 1
    opts = RunOptions(
        braces_bin=args.braces_bin,
        cache_dir=args.cache_dir,
        replay_depth=args.replay_depth,
    )
    replays = _run_selected_replays(entries, opts)
    payload = {
        "braces_version": detect_braces_version(opts.braces_bin),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "replay_depth": opts.replay_depth,
        "replays": replays,
    }
    _write_json(args.out, payload)
    print(f"[replay] saved {len(replays)} replay reports -> {args.out}")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    baseline = load_run_report(args.baseline)
    candidate = load_run_report(args.candidate)
    return _emit_diff_and_gate(baseline, candidate, args, args.markdown, args.json_out)


def _execute_benchmark_suite(
    args: argparse.Namespace,
    braces_bin: Path,
) -> dict[str, object] | None:
    manifest = load_manifest(args.manifest)
    entries = select_entries(manifest, _make_filter(args))
    if not args.skip_sync and _sync_before_run(entries, args.cache_dir, args.replay_depth) != 0:
        return None
    opts = RunOptions(
        braces_bin=braces_bin,
        cache_dir=args.cache_dir,
        replay_depth=args.replay_depth,
        runs=max(1, int(args.runs)),
    )
    repo_results = _run_all_entries(entries, opts)
    replays = _run_selected_replays(entries, opts) if args.with_replay else []
    return {
        "schema_version": "1.1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "braces_version": detect_braces_version(opts.braces_bin),
        "tier": str(args.tier),
        "runs": opts.runs,
        "repo_count": len(repo_results),
        "replay_count": len(replays),
        "repos": repo_results,
        "replays": replays,
    }


def _emit_diff_and_gate(
    baseline: dict[str, object],
    candidate: dict[str, object],
    args: argparse.Namespace,
    md_out: Path | None,
    json_out: Path | None,
) -> int:
    summary = compute_diff(baseline, candidate, _make_thresholds(args))
    base_label = str(baseline.get("braces_version", "baseline"))
    cand_label = str(candidate.get("braces_version", "candidate"))
    md = render_diff_markdown(summary, base_label, cand_label)
    if md_out is not None:
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(md, encoding="utf-8")
    if json_out is not None:
        _write_json(json_out, summary.to_dict())
    print(md)
    if args.fail_on_regression and summary.gate_failures:
        for reason in summary.gate_failures:
            print(f"[GATE FAIL] {reason}", file=sys.stderr)
        return 2
    return 0


def _sync_before_run(entries: list[CorpusEntry], cache_dir: Path, replay_depth: int) -> int:
    policy = SyncPolicy(cache_dir=cache_dir, replay_depth=replay_depth, workers=6)
    outcomes = sync_entries(entries, policy)
    failed = [o for o in outcomes if o.status == "failed"]
    if failed:
        for item in failed:
            print(f"[sync FAIL] {item.repo}: {item.error}", file=sys.stderr)
        return 1
    return 0


def _run_all_entries(
    entries: list[CorpusEntry],
    opts: RunOptions,
) -> list[dict[str, object]]:
    results: list[dict[str, object]] = []
    total = len(entries)
    for idx, entry in enumerate(entries, 1):
        res = evaluate_entry(entry, opts)
        results.append(res)
        print(
            f"[{idx:03d}/{total:03d}] ({entry.lang:10s}) {entry.repo:32s} "
            f"rc={res.get('cold_rc')} files={res.get('scanned_files', '-')} "
            f"eng={res.get('cold_engine_ms', '-')}ms warm={res.get('warm_wall_ms', '-')}ms "
            f"rss={res.get('cold_rss_mb', '-')}MB findings={res.get('findings_count', '-')} "
            f"cache_eq={res.get('cache_diff_exact_match', '-')} "
            f"ratchet={res.get('check_after_ratchet_rc', '-')}",
            flush=True,
        )
    return results


def _run_selected_replays(
    entries: list[CorpusEntry],
    opts: RunOptions,
) -> list[dict[str, object]]:
    targets = [e for e in entries if e.ratchet_replay]
    out: list[dict[str, object]] = []
    for idx, entry in enumerate(targets, 1):
        rep = run_ratchet_replay(entry, opts)
        out.append(rep)
        print(
            f"[replay {idx:02d}/{len(targets):02d}] ({entry.lang:10s}) {entry.repo:28s} "
            f"status={rep.get('status')} ckpts={rep.get('checkpoint_count', 0)} "
            f"changed={rep.get('total_changed_files', 0)} renamed={rep.get('total_renamed_files', 0)} "
            f"reloc_ok={rep.get('total_relocated', 0)} final_viol={rep.get('final_violations', '-')} "
            f"cache_eq={rep.get('cache_eq_all_steps', '-')}",
            flush=True,
        )
    return out


def render_run_markdown(payload: dict[str, object]) -> str:
    """Renders a Simplified Chinese summary table for a single corpus benchmark run."""
    repos = payload.get("repos", [])
    repo_list = [r for r in repos if isinstance(r, dict)] if isinstance(repos, list) else []
    by_lang: dict[str, list[dict[str, object]]] = defaultdict(list)
    for item in repo_list:
        by_lang[str(item.get("lang", "unknown"))].append(item)

    total_files = sum(int(r.get("scanned_files", 0)) for r in repo_list)
    total_findings = sum(int(r.get("findings_count", 0)) for r in repo_list)
    total_eng = round(sum(float(r.get("cold_engine_ms", 0.0)) for r in repo_list), 1)
    total_warm = round(sum(float(r.get("warm_wall_ms", 0.0)) for r in repo_list), 1)
    cache_ok = sum(1 for r in repo_list if r.get("cache_diff_exact_match") is True)
    ratchet_ok = sum(1 for r in repo_list if r.get("check_after_ratchet_rc") == 0)

    lines = [
        "# `braces` 开源基准套件运行摘要",
        "",
        f"- **版本**：`{payload.get('braces_version', 'unknown')}`",
        f"- **档位**：`{payload.get('tier', 'unknown')}` | **中位数轮次**：{payload.get('runs', 1)} | **仓库数**：{len(repo_list)} | **文件数**：{total_files} | **总告警数**：{total_findings}",
        f"- **引擎冷扫 / 热扫总耗时**：{total_eng} ms / {total_warm} ms | **缓存等价**：{cache_ok}/{len(repo_list)} | **棘轮闭环**：{ratchet_ok}/{len(repo_list)}",
        "",
        "| 语言 | 仓数 | 文件数 | 告警数 | 引擎冷扫 (ms) | 热扫 (ms) | 峰值 RSS (MB) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for lang in sorted(by_lang):
        items = by_lang[lang]
        l_files = sum(int(x.get("scanned_files", 0)) for x in items)
        l_find = sum(int(x.get("findings_count", 0)) for x in items)
        l_eng = round(sum(float(x.get("cold_engine_ms", 0.0)) for x in items), 1)
        l_warm = round(sum(float(x.get("warm_wall_ms", 0.0)) for x in items), 1)
        l_rss = max((float(x.get("cold_rss_mb") or 0.0) for x in items), default=0.0)
        lines.append(
            f"| `{lang}` | {len(items)} | {l_files} | {l_find} | {l_eng} | {l_warm} | {l_rss:.2f} |"
        )
    lines.extend(_render_replay_table(payload))
    return "\n".join(lines).rstrip() + "\n"


def _render_replay_table(payload: dict[str, object]) -> list[str]:
    replays = payload.get("replays", [])
    if not isinstance(replays, list) or not replays:
        return []
    out = [
        "",
        "## Git 历史重构棘轮回放结果",
        "",
        "| 仓库 | 语言 | 区间 | 检查点 | 变更文件 | 重命名文件 | 重定位命中 | 终态违规 | 缓存一致 |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for item in replays:
        if not isinstance(item, dict):
            continue
        span = f"`{item.get('base_commit', '-')}`..`{item.get('head_commit', '-')}`"
        out.append(
            f"| `{item.get('repo')}` | `{item.get('lang')}` | {span} "
            f"| {item.get('checkpoint_count', 0)} | {item.get('total_changed_files', 0)} "
            f"| {item.get('total_renamed_files', 0)} | {item.get('total_relocated', 0)} "
            f"| {item.get('final_violations', '-')} | {item.get('cache_eq_all_steps', '-')} |"
        )
    return out


def _write_json(path: Path, data: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    handlers = {
        "validate": cmd_validate,
        "matrix": cmd_matrix,
        "pin": cmd_pin,
        "sync": cmd_sync,
        "run": cmd_run,
        "snapshot": cmd_snapshot,
        "check-diff": cmd_check_diff,
        "compare-revs": cmd_compare_revs,
        "replay": cmd_replay,
        "diff": cmd_diff,
    }
    return handlers[str(args.command)](args)


if __name__ == "__main__":
    raise SystemExit(main())
