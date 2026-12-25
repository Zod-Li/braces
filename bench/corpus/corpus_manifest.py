"""Manifest loading, 10x12 4-archetype validation, filtering, and SHA pinning."""

from __future__ import annotations

import concurrent.futures
import re
import subprocess
import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

REQUIRED_LANGS: tuple[str, ...] = (
    "rust",
    "python",
    "go",
    "java",
    "kotlin",
    "typescript",
    "tsx",
    "javascript",
    "bash",
    "sql",
)
VALID_ARCHETYPES: tuple[str, ...] = (
    "core-lib",
    "framework-service",
    "large-monorepo",
    "polyglot-boundary",
)
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
VALID_TIERS: frozenset[str] = frozenset({"canary", "full"})


@dataclass(frozen=True)
class CorpusMeta:
    """Top-level corpus metadata declared in `[meta]`."""

    schema_version: str
    pinned_date: str
    languages: int
    repos_per_language: int
    canary_per_language: int
    replay_per_language: int
    archetypes_per_language: int
    default_replay_depth: int


@dataclass(frozen=True)
class CorpusEntry:
    """Single pinned GitHub repository entry in `corpus.toml`."""

    lang: str
    repo: str
    commit: str
    tier: str
    archetype: str
    ratchet_replay: bool
    tags: tuple[str, ...]

    @property
    def slug(self) -> str:
        return self.repo.replace("/", "__")

    @property
    def clone_url(self) -> str:
        return f"https://github.com/{self.repo}.git"


@dataclass(frozen=True)
class CorpusManifest:
    """Parsed and typed `corpus.toml` manifest."""

    meta: CorpusMeta
    entries: tuple[CorpusEntry, ...]


@dataclass(frozen=True)
class EntryFilter:
    """Selection criteria for subsetting corpus entries."""

    tier: str = "canary"
    langs: tuple[str, ...] = ()
    repos: tuple[str, ...] = ()
    archetypes: tuple[str, ...] = ()
    replay_only: bool = False


def load_manifest(path: Path) -> CorpusManifest:
    """Reads and parses `corpus.toml` using Python stdlib `tomllib`."""
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    meta_raw = raw.get("meta", {})
    meta = CorpusMeta(
        schema_version=str(meta_raw.get("schema_version", "1.1")),
        pinned_date=str(meta_raw.get("pinned_date", "")),
        languages=int(meta_raw.get("languages", 10)),
        repos_per_language=int(meta_raw.get("repos_per_language", 12)),
        canary_per_language=int(meta_raw.get("canary_per_language", 2)),
        replay_per_language=int(meta_raw.get("replay_per_language", 3)),
        archetypes_per_language=int(meta_raw.get("archetypes_per_language", 3)),
        default_replay_depth=int(meta_raw.get("default_replay_depth", 30)),
    )
    entries = tuple(_parse_entry(item) for item in raw.get("repos", []))
    return CorpusManifest(meta=meta, entries=entries)


def _parse_entry(item: dict[str, object]) -> CorpusEntry:
    raw_tags = item.get("tags", [])
    tags = tuple(str(t) for t in raw_tags) if isinstance(raw_tags, list) else ()
    return CorpusEntry(
        lang=str(item["lang"]).strip().lower(),
        repo=str(item["repo"]).strip(),
        commit=str(item["commit"]).strip().lower(),
        tier=str(item.get("tier", "full")).strip().lower(),
        archetype=str(item.get("archetype", "")).strip().lower(),
        ratchet_replay=bool(item.get("ratchet_replay", False)),
        tags=tags,
    )


def validate_manifest(manifest: CorpusManifest) -> list[str]:
    """Validates 10x12 language quotas, 4-archetype balance, 40-char SHA pinning, and uniqueness."""
    errors: list[str] = []
    seen_repos: set[str] = set()
    by_lang: Counter[str] = Counter()
    canary_by_lang: Counter[str] = Counter()
    replay_by_lang: Counter[str] = Counter()
    arch_counts: Counter[tuple[str, str]] = Counter()

    for entry in manifest.entries:
        _validate_single_entry(entry, seen_repos, errors)
        by_lang[entry.lang] += 1
        arch_counts[(entry.lang, entry.archetype)] += 1
        if entry.tier == "canary":
            canary_by_lang[entry.lang] += 1
        if entry.ratchet_replay:
            replay_by_lang[entry.lang] += 1

    _validate_quotas(manifest.meta, by_lang, canary_by_lang, replay_by_lang, errors)
    _validate_archetype_quotas(manifest.meta, arch_counts, errors)
    return errors


def _validate_single_entry(
    entry: CorpusEntry,
    seen_repos: set[str],
    errors: list[str],
) -> None:
    if entry.lang not in REQUIRED_LANGS:
        errors.append(f"unsupported language `{entry.lang}` on `{entry.repo}`")
    if "/" not in entry.repo:
        errors.append(f"invalid repo slug `{entry.repo}` (expected owner/name)")
    key = entry.repo.lower()
    if key in seen_repos:
        errors.append(f"duplicate repository `{entry.repo}`")
    seen_repos.add(key)
    if not SHA40_RE.match(entry.commit):
        errors.append(f"non-40-hex commit SHA `{entry.commit}` on `{entry.repo}`")
    if entry.tier not in VALID_TIERS:
        errors.append(f"invalid tier `{entry.tier}` on `{entry.repo}`")
    if entry.archetype not in VALID_ARCHETYPES:
        errors.append(f"invalid archetype `{entry.archetype}` on `{entry.repo}`")


def _validate_quotas(
    meta: CorpusMeta,
    by_lang: Counter[str],
    canary_by_lang: Counter[str],
    replay_by_lang: Counter[str],
    errors: list[str],
) -> None:
    for lang in REQUIRED_LANGS:
        if by_lang[lang] < meta.repos_per_language:
            errors.append(
                f"lang `{lang}` has {by_lang[lang]} repos, expected >= {meta.repos_per_language}"
            )
        if canary_by_lang[lang] < meta.canary_per_language:
            errors.append(
                f"lang `{lang}` has {canary_by_lang[lang]} canary repos, "
                f"expected >= {meta.canary_per_language}"
            )
        if replay_by_lang[lang] < meta.replay_per_language:
            errors.append(
                f"lang `{lang}` has {replay_by_lang[lang]} replay repos, "
                f"expected >= {meta.replay_per_language}"
            )


def _validate_archetype_quotas(
    meta: CorpusMeta,
    arch_counts: Counter[tuple[str, str]],
    errors: list[str],
) -> None:
    for lang in REQUIRED_LANGS:
        for arch in VALID_ARCHETYPES:
            got = arch_counts[(lang, arch)]
            if got < meta.archetypes_per_language:
                errors.append(
                    f"lang `{lang}` archetype `{arch}` has {got} repos, "
                    f"expected >= {meta.archetypes_per_language}"
                )


def select_entries(
    manifest: CorpusManifest,
    flt: EntryFilter,
) -> list[CorpusEntry]:
    """Filters manifest entries deterministically by tier, language, archetype, repo, or replay."""
    lang_set = {x.strip().lower() for x in flt.langs if x.strip()}
    repo_set = {x.strip().lower() for x in flt.repos if x.strip()}
    arch_set = {x.strip().lower() for x in flt.archetypes if x.strip()}
    return [
        entry
        for entry in manifest.entries
        if _matches_filter(entry, flt, lang_set, repo_set, arch_set)
    ]


def _matches_filter(
    entry: CorpusEntry,
    flt: EntryFilter,
    lang_set: set[str],
    repo_set: set[str],
    arch_set: set[str],
) -> bool:
    if flt.tier == "canary" and entry.tier != "canary":
        return False
    if flt.replay_only and not entry.ratchet_replay:
        return False
    if lang_set and entry.lang not in lang_set:
        return False
    if arch_set and entry.archetype not in arch_set:
        return False
    return not (repo_set and entry.repo.lower() not in repo_set)


def render_matrix_markdown(manifest: CorpusManifest) -> str:
    """Renders a Simplified Chinese 10x4 language/archetype distribution matrix."""
    counts: Counter[tuple[str, str]] = Counter()
    canary: Counter[str] = Counter()
    replay: Counter[str] = Counter()
    for e in manifest.entries:
        counts[(e.lang, e.archetype)] += 1
        if e.tier == "canary":
            canary[e.lang] += 1
        if e.ratchet_replay:
            replay[e.lang] += 1
    lines = [
        f"# `braces` 多语言语料矩阵（共 {len(manifest.entries)} 仓，Schema v{manifest.meta.schema_version}）",
        "",
        "| 语言 | `core-lib` | `framework-service` | `large-monorepo` | `polyglot-boundary` | 小计 | `canary` | `replay` |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for lang in REQUIRED_LANGS:
        row = [counts[(lang, a)] for a in VALID_ARCHETYPES]
        lines.append(
            f"| `{lang}` | {row[0]} | {row[1]} | {row[2]} | {row[3]} "
            f"| {sum(row)} | {canary[lang]} | {replay[lang]} |"
        )
    totals = [sum(counts[(l, a)] for l in REQUIRED_LANGS) for a in VALID_ARCHETYPES]
    lines.append(
        f"| **合计** | **{totals[0]}** | **{totals[1]}** | **{totals[2]}** | **{totals[3]}** "
        f"| **{len(manifest.entries)}** | **{sum(canary.values())}** | **{sum(replay.values())}** |"
    )
    return "\n".join(lines) + "\n"


def resolve_remote_head(entry: CorpusEntry) -> tuple[str, str | None, str | None]:
    """Queries live `HEAD` Commit SHA via `git ls-remote` without cloning."""
    try:
        out = subprocess.check_output(
            ["git", "ls-remote", entry.clone_url, "HEAD"],
            stderr=subprocess.PIPE,
            text=True,
            timeout=25,
        ).strip()
    except (subprocess.SubprocessError, OSError) as exc:
        return (entry.repo, None, str(exc))
    sha = out.split()[0].lower() if out else ""
    if not SHA40_RE.match(sha):
        return (entry.repo, None, f"unexpected ls-remote output: {out[:80]}")
    return (entry.repo, sha, None)


def pin_manifest_commits(
    manifest_path: Path,
    entries: list[CorpusEntry],
    workers: int,
) -> dict[str, str]:
    """Resolves fresh HEAD SHAs in parallel and rewrites matching entries in `corpus.toml`."""
    updates: dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for repo, sha, err in pool.map(resolve_remote_head, entries):
            if sha is not None and err is None:
                updates[repo] = sha
    raw = manifest_path.read_text(encoding="utf-8")
    updated = _rewrite_commits_in_toml(raw, updates)
    manifest_path.write_text(updated, encoding="utf-8")
    return updates


def _rewrite_commits_in_toml(raw: str, updates: dict[str, str]) -> str:
    out_lines: list[str] = []
    current_repo: str | None = None
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith('repo = "') and stripped.endswith('"'):
            current_repo = stripped[len('repo = "') : -1]
        elif (
            current_repo is not None
            and current_repo in updates
            and stripped.startswith('commit = "')
        ):
            line = f'commit = "{updates[current_repo]}"'
            current_repo = None
        out_lines.append(line)
    return "\n".join(out_lines) + "\n"
