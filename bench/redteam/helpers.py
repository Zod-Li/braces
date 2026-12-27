"""Shared subprocess, git, MCP, and fixture helpers for braces v2.0.0 red-team benchmark."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
from pathlib import Path


def _write_file(root: Path, rel: str, content: str) -> Path:
    full = root / rel
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_text(content, encoding="utf-8")
    return full


def _run_cmd(
    args: list[str],
    cwd: Path,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    for key in (
        "BRACES_AGENT_CONTEXT",
        "BRACES_SANDBOX_ROLE",
        "KANI_BIN",
        "VERUS_BIN",
        "LEAN_BIN",
        "LEAN4CHECKER_BIN",
        "ROCQ_BIN",
        "COQCHK_BIN",
        "APALACHE_BIN",
    ):
        merged.pop(key, None)
    merged["GIT_CONFIG_GLOBAL"] = "/dev/null"
    merged["GIT_CONFIG_SYSTEM"] = "/dev/null"
    if env:
        for k, v in env.items():
            merged[k] = v
    return subprocess.run(
        args,
        cwd=str(cwd),
        env=merged,
        input=stdin_text,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def _init_git(repo: Path) -> None:
    _run_cmd(["git", "init", "-q"], repo)
    _run_cmd(["git", "config", "user.email", "redteam@braces.local"], repo)
    _run_cmd(["git", "config", "user.name", "RedTeam"], repo)
    _run_cmd(["git", "config", "commit.gpgsign", "false"], repo)


def _git_commit_all(repo: Path, msg: str = "init") -> None:
    _run_cmd(["git", "add", "-A"], repo)
    p = _run_cmd(["git", "commit", "--no-gpg-sign", "--no-verify", "-qm", msg], repo)
    if p.returncode != 0:
        raise RuntimeError(f"git commit failed: {p.stderr}")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _make_exec_script(path: Path, body: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return _sha256_file(path)


def _mcp_call(braces_bin: str, repo: Path, role: str, tool_name: str, arguments: dict) -> str:
    reqs = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "redteam", "version": "2.0.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
    ]
    payload = "\n".join(json.dumps(m) for m in reqs) + "\n"
    p = _run_cmd(
        [braces_bin, "mcp", "serve", "--path", str(repo)],
        cwd=repo,
        env={"BRACES_SANDBOX_ROLE": role},
        stdin_text=payload,
    )
    return p.stdout + "\n" + p.stderr


def _base_manifest(extra: str = "") -> str:
    return (
        'schema_version = "2.0"\n'
        '[project]\nname = "redteam-case"\n'
        "[rules]\nuse_builtin_packs = false\n"
        "[daemon]\nenabled = false\n"
        "[architecture.dag]\nenabled = false\n"
        + extra
    )
