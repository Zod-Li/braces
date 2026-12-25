#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CORPUS_CLI="${REPO_ROOT}/bench/corpus/braces_corpus.py"
BRACES_BIN="${REPO_ROOT}/target/release/braces"
DEFAULT_RUNS="${BRACES_CORPUS_RUNS:-2}"

usage() {
  cat <<'EOF'
Usage: ./scripts/corpus-primer.sh <command> [args...]

Commands:
  validate                     校验 10×12=120 仓清单配额并输出 10×4 矩阵表
  sync [canary|full]           并发拉取并检出锁定 Commit SHA 至隔离缓存
  baseline [canary|full] [name] 编译 Release braces 并固化命名基线快照（默认 name=main）
  diff [canary|full] [name]    编译 Release braces 并与命名基线执行 Primer Diff 回归门禁
  ab <base-rev> [canary|full]  隔离编译历史 Git 提交 <base-rev> 并与当前工作区执行 A/B Diff
  replay [canary|full]         专项运行 Git 历史重构棘轮回放基准
EOF
}

ensure_release_bin() {
  cargo build --release --manifest-path "${REPO_ROOT}/Cargo.toml" --bin braces
}

cmd="${1:-help}"
shift || true

case "${cmd}" in
  validate)
    python3 "${CORPUS_CLI}" validate
    python3 "${CORPUS_CLI}" matrix
    ;;
  sync)
    tier="${1:-canary}"
    python3 "${CORPUS_CLI}" sync --tier "${tier}" --workers 8
    ;;
  baseline)
    tier="${1:-canary}"
    name="${2:-main}"
    ensure_release_bin
    python3 "${CORPUS_CLI}" snapshot \
      --braces-bin "${BRACES_BIN}" \
      --tier "${tier}" \
      --name "${name}" \
      --runs "${DEFAULT_RUNS}" \
      --with-replay
    ;;
  diff)
    tier="${1:-canary}"
    name="${2:-main}"
    ensure_release_bin
    python3 "${CORPUS_CLI}" check-diff \
      --braces-bin "${BRACES_BIN}" \
      --tier "${tier}" \
      --baseline "${name}" \
      --runs "${DEFAULT_RUNS}" \
      --with-replay \
      --fail-on-regression
    ;;
  ab)
    base_rev="${1:?missing <base-rev>, e.g. HEAD~1 or main}"
    tier="${2:-canary}"
    ensure_release_bin
    python3 "${CORPUS_CLI}" compare-revs \
      --braces-bin "${BRACES_BIN}" \
      --base-rev "${base_rev}" \
      --tier "${tier}" \
      --runs "${DEFAULT_RUNS}" \
      --fail-on-regression
    ;;
  replay)
    tier="${1:-canary}"
    ensure_release_bin
    cache_dir="${BRACES_CORPUS_CACHE:-${HOME}/.cache/braces-corpus}"
    python3 "${CORPUS_CLI}" replay \
      --braces-bin "${BRACES_BIN}" \
      --tier "${tier}" \
      --out "${cache_dir}/diffs/replay-${tier}.json"
    ;;
  help|-h|--help)
    usage
    ;;
  *)
    echo "[corpus-primer] unknown command: ${cmd}" >&2
    usage >&2
    exit 1
    ;;
esac
