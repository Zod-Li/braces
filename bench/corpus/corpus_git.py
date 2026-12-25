"""Git cache synchronization and isolated history worktree helpers for braces corpus."""

from __future__ import annotations

import concurrent.futures
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from corpus_manifest import CorpusEntry


@dataclass(frozen=True)
class SyncPolicy:
    """Parameters governing repository cloning and history depth."""

    cache_dir: Path
    replay_depth: int = 20
    workers: int = 6
    timeout_s: int = 180


@dataclass(frozen=True)
class SyncOutcome:
    """Result of synchronizing a single pinned repository."""

    repo: str
    lang: str
    commit: str
    status: str
    elapsed_s: float
    error: str = ""


def repo_cache_path(cache_dir: Path, entry: CorpusEntry) -> Path:
    """Returns the deterministic local clone directory for `entry`."""
    return cache_dir / "repos" / entry.slug


def sync_entries(entries: list[CorpusEntry], policy: SyncPolicy) -> list[SyncOutcome]:
    """Synchronizes all selected repositories to their pinned commits in parallel."""
    (policy.cache_dir / "repos").mkdir(parents=True, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, policy.workers)) as pool:
        return list(pool.map(lambda e: sync_single_entry(e, policy), entries))


def sync_single_entry(entry: CorpusEntry, policy: SyncPolicy) -> SyncOutcome:
    """Clones or updates one repository and checks out its exact pinned 40-char SHA."""
    t0 = time.monotonic()
    dest = repo_cache_path(policy.cache_dir, entry)
    depth = policy.replay_depth + 5 if entry.ratchet_replay else 1
    try:
        if _is_pinned_ready(dest, entry.commit, depth):
            return _ok_outcome(entry, "cached", t0)
        _ensure_repo_initialized(dest, entry.clone_url, policy.timeout_s)
        _fetch_and_checkout(dest, entry.commit, depth, policy.timeout_s)
        return _ok_outcome(entry, "synced", t0)
    except (subprocess.SubprocessError, OSError) as exc:
        return SyncOutcome(
            repo=entry.repo,
            lang=entry.lang,
            commit=entry.commit,
            status="failed",
            elapsed_s=round(time.monotonic() - t0, 2),
            error=str(exc)[:300],
        )


def _ok_outcome(entry: CorpusEntry, status: str, t0: float) -> SyncOutcome:
    return SyncOutcome(
        repo=entry.repo,
        lang=entry.lang,
        commit=entry.commit,
        status=status,
        elapsed_s=round(time.monotonic() - t0, 2),
    )


def _is_pinned_ready(dest: Path, commit: str, min_depth: int) -> bool:
    if not (dest / ".git").exists():
        return False
    head = _git_stdout(dest, ["rev-parse", "HEAD"])
    if head != commit:
        return False
    if min_depth <= 1:
        return True
    count_raw = _git_stdout(dest, ["rev-list", "--count", "HEAD"])
    if not count_raw.isdigit():
        return False
    return int(count_raw) >= min_depth or not (dest / ".git" / "shallow").exists()


def _ensure_repo_initialized(dest: Path, url: str, timeout_s: int) -> None:
    if (dest / ".git").exists():
        return
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    _run_git(dest, ["init", "--quiet"], timeout_s)
    _run_git(dest, ["remote", "add", "origin", url], timeout_s)


def _fetch_and_checkout(dest: Path, commit: str, depth: int, timeout_s: int) -> None:
    fetch_args = ["fetch", "--quiet", "--depth", str(depth), "origin", commit]
    proc = subprocess.run(
        ["git", "-C", str(dest), *fetch_args],
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    if proc.returncode != 0:
        _run_git(dest, ["fetch", "--quiet", "--depth", str(depth), "origin"], timeout_s)
    _run_git(dest, ["checkout", "--quiet", "--force", commit], timeout_s)
    _run_git(dest, ["clean", "-fdx", "--quiet"], timeout_s)


def resolve_replay_checkpoints(repo_dir: Path, max_steps: int) -> list[str]:
    """Returns oldest-to-newest commit SHAs along first-parent history up to `HEAD`."""
    raw = _git_stdout(
        repo_dir,
        ["rev-list", "--first-parent", "--max-count", str(max(2, max_steps + 1)), "HEAD"],
    )
    commits = [line.strip() for line in raw.splitlines() if line.strip()]
    commits.reverse()
    if len(commits) <= 4:
        return commits
    last = len(commits) - 1
    indices = sorted({0, last // 3, (2 * last) // 3, last})
    return [commits[i] for i in indices]


def compute_diff_stats(repo_dir: Path, old_sha: str, new_sha: str) -> dict[str, int]:
    """Computes changed and renamed file counts between two commits."""
    raw = _git_stdout(repo_dir, ["diff", "--name-status", "-M", old_sha, new_sha])
    changed = 0
    renamed = 0
    for line in raw.splitlines():
        if not line.strip():
            continue
        changed += 1
        if line.startswith("R"):
            renamed += 1
    return {"changed_files": changed, "renamed_files": renamed}


def extract_renamed_pairs(repo_dir: Path, old_sha: str, new_sha: str) -> list[tuple[str, str]]:
    """Extracts exact `(old_path, new_path)` pairs for renamed files between two commits."""
    raw = _git_stdout(repo_dir, ["diff", "--name-status", "-M", old_sha, new_sha])
    pairs: list[tuple[str, str]] = []
    for line in raw.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0].startswith("R"):
            pairs.append((parts[1].strip(), parts[2].strip()))
    return pairs


def create_detached_worktree(repo_dir: Path, worktree_dir: Path, sha: str) -> None:
    """Creates an isolated detached git worktree at `sha` for history replay."""
    remove_worktree(repo_dir, worktree_dir)
    _run_git(
        repo_dir,
        ["worktree", "add", "--detach", "--force", str(worktree_dir), sha],
        timeout_s=120,
    )


def checkout_worktree(worktree_dir: Path, sha: str) -> None:
    """Advances a replay worktree cleanly to `sha` while keeping untracked braces config."""
    _run_git(worktree_dir, ["checkout", "--quiet", "--force", sha], timeout_s=120)


def remove_worktree(repo_dir: Path, worktree_dir: Path) -> None:
    """Removes an isolated replay worktree cleanly if it exists."""
    if worktree_dir.exists():
        subprocess.run(
            ["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(worktree_dir)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        shutil.rmtree(worktree_dir, ignore_errors=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "worktree", "prune"],
        capture_output=True,
        text=True,
        timeout=30,
    )


def clean_braces_artifacts(repo_dir: Path) -> None:
    """Removes temporary braces config, baseline, and cache artifacts from a repository."""
    for rel in ("braces.toml", "config/braces_fingerprints.json", ".braces", ".git/braces"):
        target = repo_dir / rel
        if target.is_dir():
            shutil.rmtree(target, ignore_errors=True)
        elif target.exists():
            target.unlink(missing_ok=True)
    cfg_dir = repo_dir / "config"
    if cfg_dir.is_dir() and not any(cfg_dir.iterdir()):
        cfg_dir.rmdir()


def _git_stdout(repo_dir: Path, args: list[str]) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _run_git(repo_dir: Path, args: list[str], timeout_s: int) -> None:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    if proc.returncode != 0:
        msg = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise subprocess.CalledProcessError(proc.returncode, proc.args, output=msg)
