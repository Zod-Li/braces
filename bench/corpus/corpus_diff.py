"""Automated Primer Diff engine with dual-threshold anti-jitter gating."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class DiffThresholds:
    """Dual-threshold regression gating limits for `--fail-on-regression`."""

    max_cold_slowdown_pct: float = 25.0
    min_cold_slowdown_ms: float = 1500.0
    single_repo_slowdown_pct: float = 100.0
    single_repo_slowdown_ms: float = 800.0
    max_rss_growth_pct: float = 25.0
    min_rss_growth_mb: float = 40.0
    max_new_findings_delta: int = 500


@dataclass(frozen=True)
class DiffSummary:
    """Structured regression and drift summary between two corpus runs."""

    common_repos: int
    status_regressions: list[dict[str, object]]
    status_improvements: list[dict[str, object]]
    rule_drifts: list[dict[str, object]]
    repo_finding_drifts: list[dict[str, object]]
    perf_summary: dict[str, object]
    slowest_regressions: list[dict[str, object]]
    replay_drifts: list[dict[str, object]]
    gate_failures: list[str]
    gate_warnings: list[str]

    def to_dict(self) -> dict[str, object]:
        return {
            "common_repos": self.common_repos,
            "status_regressions": self.status_regressions,
            "status_improvements": self.status_improvements,
            "rule_drifts": self.rule_drifts,
            "repo_finding_drifts": self.repo_finding_drifts,
            "perf_summary": self.perf_summary,
            "slowest_regressions": self.slowest_regressions,
            "replay_drifts": self.replay_drifts,
            "gate_failures": self.gate_failures,
            "gate_warnings": self.gate_warnings,
        }


def load_run_report(path: Path) -> dict[str, object]:
    """Loads a JSON report emitted by `braces_corpus.py run` or `snapshot`."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"invalid corpus report JSON at {path}")
    return data


def compute_diff(
    baseline: dict[str, object],
    candidate: dict[str, object],
    thresholds: DiffThresholds,
) -> DiffSummary:
    """Computes full Primer Diff across status, rules, performance, and replay."""
    base_map = _index_repos(baseline)
    cand_map = _index_repos(candidate)
    common = sorted(set(base_map) & set(cand_map))

    regressions, improvements = _diff_statuses(common, base_map, cand_map)
    rule_drifts = _diff_rules(common, base_map, cand_map)
    repo_drifts = _diff_repo_findings(common, base_map, cand_map)
    perf_summary, slowest = _diff_performance(common, base_map, cand_map)
    replay_drifts = _diff_replays(baseline, candidate)
    gate_failures, gate_warnings = _evaluate_gate(
        regressions, rule_drifts, perf_summary, slowest, thresholds
    )

    return DiffSummary(
        common_repos=len(common),
        status_regressions=regressions,
        status_improvements=improvements,
        rule_drifts=rule_drifts,
        repo_finding_drifts=repo_drifts,
        perf_summary=perf_summary,
        slowest_regressions=slowest,
        replay_drifts=replay_drifts,
        gate_failures=gate_failures,
        gate_warnings=gate_warnings,
    )


def _index_repos(report: dict[str, object]) -> dict[str, dict[str, object]]:
    raw = report.get("repos", [])
    out: dict[str, dict[str, object]] = {}
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and isinstance(item.get("repo"), str):
                out[str(item["repo"])] = item
    return out


def _diff_statuses(
    common: list[str],
    base_map: dict[str, dict[str, object]],
    cand_map: dict[str, dict[str, object]],
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    regressions: list[dict[str, object]] = []
    improvements: list[dict[str, object]] = []
    checks = (
        ("cold_rc", 0),
        ("sarif_valid", True),
        ("cache_diff_exact_match", True),
        ("check_after_ratchet_rc", 0),
    )
    for repo in common:
        b = base_map[repo]
        c = cand_map[repo]
        for field, good_val in checks:
            b_ok = b.get(field) == good_val
            c_ok = c.get(field) == good_val
            if b_ok and not c_ok:
                regressions.append(
                    {"repo": repo, "check": field, "baseline": b.get(field), "candidate": c.get(field)}
                )
            elif not b_ok and c_ok:
                improvements.append(
                    {"repo": repo, "check": field, "baseline": b.get(field), "candidate": c.get(field)}
                )
    return (regressions, improvements)


def _diff_rules(
    common: list[str],
    base_map: dict[str, dict[str, object]],
    cand_map: dict[str, dict[str, object]],
) -> list[dict[str, object]]:
    base_counts: dict[str, int] = {}
    cand_counts: dict[str, int] = {}
    affected_repos: dict[str, list[str]] = {}
    for repo in common:
        b_rules = _rule_counts(base_map[repo])
        c_rules = _rule_counts(cand_map[repo])
        for rid in set(b_rules) | set(c_rules):
            bv = b_rules.get(rid, 0)
            cv = c_rules.get(rid, 0)
            base_counts[rid] = base_counts.get(rid, 0) + bv
            cand_counts[rid] = cand_counts.get(rid, 0) + cv
            if bv != cv:
                affected_repos.setdefault(rid, []).append(f"{repo} ({cv - bv:+d})")

    drifts: list[dict[str, object]] = []
    for rid in sorted(set(base_counts) | set(cand_counts)):
        bv = base_counts.get(rid, 0)
        cv = cand_counts.get(rid, 0)
        if bv != cv:
            drifts.append(
                {
                    "rule_id": rid,
                    "baseline": bv,
                    "candidate": cv,
                    "delta": cv - bv,
                    "repos": affected_repos.get(rid, [])[:6],
                }
            )
    drifts.sort(key=lambda item: (-abs(int(item["delta"])), str(item["rule_id"])))
    return drifts


def _rule_counts(entry: dict[str, object]) -> dict[str, int]:
    raw = entry.get("by_rule", {})
    if not isinstance(raw, dict):
        return {}
    return {str(k): int(v) for k, v in raw.items() if isinstance(v, (int, float))}


def _diff_repo_findings(
    common: list[str],
    base_map: dict[str, dict[str, object]],
    cand_map: dict[str, dict[str, object]],
) -> list[dict[str, object]]:
    drifts: list[dict[str, object]] = []
    for repo in common:
        bv = _int_field(base_map[repo], "findings_count")
        cv = _int_field(cand_map[repo], "findings_count")
        if bv != cv:
            drifts.append(
                {
                    "repo": repo,
                    "lang": str(cand_map[repo].get("lang", "")),
                    "baseline": bv,
                    "candidate": cv,
                    "delta": cv - bv,
                }
            )
    drifts.sort(key=lambda item: (-abs(int(item["delta"])), str(item["repo"])))
    return drifts


def _diff_performance(
    common: list[str],
    base_map: dict[str, dict[str, object]],
    cand_map: dict[str, dict[str, object]],
) -> tuple[dict[str, object], list[dict[str, object]]]:
    base_eng = sum(_float_field(base_map[r], "cold_engine_ms") for r in common)
    cand_eng = sum(_float_field(cand_map[r], "cold_engine_ms") for r in common)
    base_cold = sum(_float_field(base_map[r], "cold_wall_ms") for r in common)
    cand_cold = sum(_float_field(cand_map[r], "cold_wall_ms") for r in common)
    base_warm = sum(_float_field(base_map[r], "warm_wall_ms") for r in common)
    cand_warm = sum(_float_field(cand_map[r], "warm_wall_ms") for r in common)
    base_rss = max((_float_field(base_map[r], "cold_rss_mb") for r in common), default=0.0)
    cand_rss = max((_float_field(cand_map[r], "cold_rss_mb") for r in common), default=0.0)

    slowest = _compute_slowest_repos(common, base_map, cand_map)
    summary = {
        "baseline_engine_ms": round(base_eng, 1),
        "candidate_engine_ms": round(cand_eng, 1),
        "engine_delta_ms": round(cand_eng - base_eng, 1),
        "engine_delta_pct": _pct_delta(base_eng, cand_eng),
        "baseline_cold_ms": round(base_cold, 1),
        "candidate_cold_ms": round(cand_cold, 1),
        "cold_delta_pct": _pct_delta(base_cold, cand_cold),
        "baseline_warm_ms": round(base_warm, 1),
        "candidate_warm_ms": round(cand_warm, 1),
        "warm_delta_pct": _pct_delta(base_warm, cand_warm),
        "baseline_max_rss_mb": round(base_rss, 2),
        "candidate_max_rss_mb": round(cand_rss, 2),
        "rss_delta_mb": round(cand_rss - base_rss, 2),
        "rss_delta_pct": _pct_delta(base_rss, cand_rss),
    }
    return (summary, slowest[:10])


def _compute_slowest_repos(
    common: list[str],
    base_map: dict[str, dict[str, object]],
    cand_map: dict[str, dict[str, object]],
) -> list[dict[str, object]]:
    slowest: list[dict[str, object]] = []
    for repo in common:
        be = _float_field(base_map[repo], "cold_engine_ms")
        ce = _float_field(cand_map[repo], "cold_engine_ms")
        if be > 0.0:
            slowest.append(
                {
                    "repo": repo,
                    "baseline_ms": round(be, 1),
                    "candidate_ms": round(ce, 1),
                    "delta_ms": round(ce - be, 1),
                    "delta_pct": _pct_delta(be, ce),
                }
            )
    slowest.sort(key=lambda item: -float(item["delta_ms"]))
    return slowest


def _diff_replays(
    baseline: dict[str, object],
    candidate: dict[str, object],
) -> list[dict[str, object]]:
    b_map = _index_replays(baseline)
    c_map = _index_replays(candidate)
    out: list[dict[str, object]] = []
    for repo in sorted(set(b_map) & set(c_map)):
        bv = _int_field(b_map[repo], "final_violations")
        cv = _int_field(c_map[repo], "final_violations")
        br = _int_field(b_map[repo], "total_relocated")
        cr = _int_field(c_map[repo], "total_relocated")
        if bv != cv or br != cr:
            out.append(
                {
                    "repo": repo,
                    "baseline_final_violations": bv,
                    "candidate_final_violations": cv,
                    "baseline_relocated": br,
                    "candidate_relocated": cr,
                }
            )
    return out


def _index_replays(report: dict[str, object]) -> dict[str, dict[str, object]]:
    raw = report.get("replays", [])
    out: dict[str, dict[str, object]] = {}
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and isinstance(item.get("repo"), str):
                out[str(item["repo"])] = item
    return out


def _evaluate_gate(
    regressions: list[dict[str, object]],
    rule_drifts: list[dict[str, object]],
    perf: dict[str, object],
    slowest: list[dict[str, object]],
    thresholds: DiffThresholds,
) -> tuple[list[str], list[str]]:
    failures: list[str] = []
    warnings: list[str] = []
    if regressions:
        failures.append(f"状态回归 {len(regressions)} 项（存在新增崩溃/缓存不等价/闭环失败）")
    net_delta = sum(int(item["delta"]) for item in rule_drifts)
    if net_delta > thresholds.max_new_findings_delta:
        failures.append(
            f"全语料净增告警 +{net_delta} 超过门禁上限 +{thresholds.max_new_findings_delta}"
        )
    _check_perf_gate(perf, slowest, thresholds, failures, warnings)
    return (failures, warnings)


def _check_perf_gate(
    perf: dict[str, object],
    slowest: list[dict[str, object]],
    thresholds: DiffThresholds,
    failures: list[str],
    warnings: list[str],
) -> None:
    eng_pct = float(perf.get("engine_delta_pct", 0.0))
    eng_ms = float(perf.get("engine_delta_ms", 0.0))
    if eng_pct > thresholds.max_cold_slowdown_pct:
        if eng_ms > thresholds.min_cold_slowdown_ms:
            failures.append(
                f"引擎冷扫总耗时恶化 +{eng_pct:.1f}% (+{eng_ms:.0f}ms)，"
                f"超过双阈值 (+{thresholds.max_cold_slowdown_pct:.1f}% 且 +{thresholds.min_cold_slowdown_ms:.0f}ms)"
            )
        else:
            warnings.append(
                f"引擎冷扫耗时轻微波幅 +{eng_pct:.1f}% (+{eng_ms:.0f}ms)，低于绝对噪声底线 {thresholds.min_cold_slowdown_ms:.0f}ms，未触发阻断"
            )
    for item in slowest:
        r_pct = float(item.get("delta_pct", 0.0))
        r_ms = float(item.get("delta_ms", 0.0))
        if r_pct > thresholds.single_repo_slowdown_pct and r_ms > thresholds.single_repo_slowdown_ms:
            failures.append(
                f"单仓超线性退化 `{item['repo']}`: +{r_pct:.1f}% (+{r_ms:.0f}ms)"
            )
    rss_pct = float(perf.get("rss_delta_pct", 0.0))
    rss_mb = float(perf.get("rss_delta_mb", 0.0))
    if rss_pct > thresholds.max_rss_growth_pct and rss_mb > thresholds.min_rss_growth_mb:
        failures.append(
            f"峰值 RSS 增长 +{rss_pct:.1f}% (+{rss_mb:.1f}MB)，超过双阈值"
        )


def render_diff_markdown(
    summary: DiffSummary,
    base_label: str,
    cand_label: str,
) -> str:
    """Renders a Simplified Chinese Primer Diff Markdown report."""
    perf = summary.perf_summary
    lines = [
        "# `braces` 语料库自动 Primer Diff 报告",
        "",
        f"- **基线版本**：`{base_label}`",
        f"- **候选版本**：`{cand_label}`",
        f"- **共同对比仓库数**：{summary.common_repos}",
        f"- **门禁结论**：{'FAIL（发现回归）' if summary.gate_failures else 'PASS（无阻断回归）'}",
        "",
        "## 1. 性能与内存水位变化",
        "",
        "| 指标 | 基线 | 候选 | 变化 |",
        "| --- | ---: | ---: | ---: |",
        f"| 引擎冷扫总耗时 (ms) | {perf['baseline_engine_ms']} | {perf['candidate_engine_ms']} | {perf['engine_delta_pct']:+.1f}% ({perf['engine_delta_ms']:+.1f} ms) |",
        f"| 墙钟冷扫总耗时 (ms) | {perf['baseline_cold_ms']} | {perf['candidate_cold_ms']} | {perf['cold_delta_pct']:+.1f}% |",
        f"| 热扫总耗时 (ms) | {perf['baseline_warm_ms']} | {perf['candidate_warm_ms']} | {perf['warm_delta_pct']:+.1f}% |",
        f"| 峰值 RSS (MB) | {perf['baseline_max_rss_mb']} | {perf['candidate_max_rss_mb']} | {perf['rss_delta_pct']:+.1f}% ({perf['rss_delta_mb']:+.2f} MB) |",
        "",
    ]
    if summary.gate_warnings:
        lines.extend(["### 非阻断提示", ""])
        lines.extend(f"- `[WARN]` {w}" for w in summary.gate_warnings)
        lines.append("")
    lines.extend(_render_status_section(summary))
    lines.extend(_render_rule_drift_section(summary.rule_drifts))
    lines.extend(_render_repo_drift_section(summary.repo_finding_drifts))
    lines.extend(_render_replay_drift_section(summary.replay_drifts))
    return "\n".join(lines).rstrip() + "\n"


def _render_status_section(summary: DiffSummary) -> list[str]:
    out = ["## 2. 状态回归与修复", ""]
    if not summary.status_regressions and not summary.status_improvements:
        out.append("所有对比仓库的零崩溃、SARIF、缓存等价性与棘轮闭环状态均无变化。\n")
        return out
    if summary.status_regressions:
        out.append("### 状态回归（阻断项）\n")
        for r in summary.status_regressions:
            out.append(f"- `{r['repo']}` `{r['check']}`: `{r['baseline']}` -> `{r['candidate']}`")
        out.append("")
    if summary.status_improvements:
        out.append("### 状态改善\n")
        for r in summary.status_improvements:
            out.append(f"- `{r['repo']}` `{r['check']}`: `{r['baseline']}` -> `{r['candidate']}`")
        out.append("")
    return out


def _render_rule_drift_section(drifts: list[dict[str, object]]) -> list[str]:
    out = ["## 3. 按规则维度的告警漂移（Primer Diff）", ""]
    if not drifts:
        out.append("各规则命中总数 100% 一致，零漂移。\n")
        return out
    out.extend([
        "| `rule_id` | 基线 | 候选 | 变化 | 受影响仓库（前 6 个） |",
        "| --- | ---: | ---: | ---: | --- |",
    ])
    for item in drifts[:30]:
        repos_str = ", ".join(str(x) for x in item.get("repos", []))
        out.append(
            f"| `{item['rule_id']}` | {item['baseline']} | {item['candidate']} "
            f"| {int(item['delta']):+d} | {repos_str} |"
        )
    out.append("")
    return out


def _render_repo_drift_section(drifts: list[dict[str, object]]) -> list[str]:
    out = ["## 4. 按仓库维度的总告警漂移", ""]
    if not drifts:
        out.append("各仓库总告警数均无变化。\n")
        return out
    out.extend([
        "| 仓库 | 语言 | 基线 | 候选 | 变化 |",
        "| --- | --- | ---: | ---: | ---: |",
    ])
    for item in drifts[:25]:
        out.append(
            f"| `{item['repo']}` | `{item['lang']}` | {item['baseline']} "
            f"| {item['candidate']} | {int(item['delta']):+d} |"
        )
    out.append("")
    return out


def _render_replay_drift_section(drifts: list[dict[str, object]]) -> list[str]:
    if not drifts:
        return []
    out = [
        "## 5. Git 历史棘轮回放漂移",
        "",
        "| 仓库 | 基线终态违规 | 候选终态违规 | 基线重定位命中 | 候选重定位命中 |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for item in drifts:
        out.append(
            f"| `{item['repo']}` | {item['baseline_final_violations']} "
            f"| {item['candidate_final_violations']} | {item['baseline_relocated']} "
            f"| {item['candidate_relocated']} |"
        )
    out.append("")
    return out


def _pct_delta(base: float, cand: float) -> float:
    if base <= 0.0:
        return 0.0
    return round(((cand - base) / base) * 100.0, 1)


def _int_field(obj: dict[str, object], key: str) -> int:
    val = obj.get(key, 0)
    return int(val) if isinstance(val, (int, float)) else 0


def _float_field(obj: dict[str, object], key: str) -> float:
    val = obj.get(key, 0.0)
    return float(val) if isinstance(val, (int, float)) else 0.0
