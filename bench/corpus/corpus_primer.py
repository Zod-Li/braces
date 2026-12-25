"""Named baseline store and isolated Git-revision release binary builder for Primer Diff."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from corpus_git import create_detached_worktree, remove_worktree

SAFE_LABEL_RE = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(frozen=True)
class BaselineArtifactPaths:
    """Paths for a persisted named baseline JSON and Markdown summary."""

    json_path: Path
    md_path: Path


@dataclass(frozen=True)
class DiffArtifactPaths:
    """Paths for a generated Primer Diff Markdown report and JSON summary."""

    md_path: Path
    json_path: Path


def sanitize_label(raw: str) -> str:
    """Normalizes a baseline or revision label into a safe filename token."""
    cleaned = SAFE_LABEL_RE.sub("-", raw.strip()).strip("-")
    return cleaned if cleaned else "default"


def baseline_paths(cache_dir: Path, tier: str, name: str) -> BaselineArtifactPaths:
    """Returns canonical storage paths for a named baseline snapshot."""
    safe = sanitize_label(name)
    base_dir = cache_dir / "baselines"
    return BaselineArtifactPaths(
        json_path=base_dir / f"{tier}-{safe}.json",
        md_path=base_dir / f"{tier}-{safe}.md",
    )


def diff_output_paths(cache_dir: Path, tier: str, label: str) -> DiffArtifactPaths:
    """Returns canonical storage paths for Primer Diff outputs."""
    safe = sanitize_label(label)
    diff_dir = cache_dir / "diffs"
    return DiffArtifactPaths(
        md_path=diff_dir / f"{tier}-{safe}.md",
        json_path=diff_dir / f"{tier}-{safe}.json",
    )


def resolve_git_sha(repo_root: Path, rev: str) -> str:
    """Resolves a Git revision in `repo_root` to its full 40-char commit SHA."""
    out = subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "--verify", f"{rev}^{{commit}}"],
        stderr=subprocess.PIPE,
        text=True,
        timeout=30,
    ).strip()
    return out.lower()


def build_braces_for_rev(repo_root: Path, cache_dir: Path, rev: str) -> Path:
    """Builds and caches a release `braces` binary for `rev` in an isolated git worktree."""
    sha = resolve_git_sha(repo_root, rev)
    bins_dir = cache_dir / "bins"
    bins_dir.mkdir(parents=True, exist_ok=True)
    cached_bin = bins_dir / f"braces-{sha}"
    if cached_bin.is_file() and os.access(cached_bin, os.X_OK):
        return cached_bin

    wt_root = cache_dir / "build-worktrees"
    wt_root.mkdir(parents=True, exist_ok=True)
    wt_dir = wt_root / f"{sha[:12]}_{os.getpid()}"
    try:
        create_detached_worktree(repo_root, wt_dir, sha)
        proc = subprocess.run(
            ["cargo", "build", "--release", "--bin", "braces"],
            cwd=str(wt_dir),
            capture_output=True,
            text=True,
            timeout=600,
        )
        if proc.returncode != 0:
            tail = (proc.stderr or proc.stdout).strip()[-600:]
            raise RuntimeError(f"cargo build failed at {sha[:12]}: {tail}")
        built = wt_dir / "target" / "release" / "braces"
        tmp_bin = bins_dir / f".braces-{sha}.{os.getpid()}"
        shutil.copy2(built, tmp_bin)
        tmp_bin.chmod(0o755)
        tmp_bin.replace(cached_bin)
        return cached_bin
    finally:
        remove_worktree(repo_root, wt_dir)
