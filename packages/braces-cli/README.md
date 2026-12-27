# `braces-cli`

Interactive zero-prerequisite installer and native binary wrapper for [`braces`](https://github.com/Zod-Li/braces) — the deterministic, language-agnostic quality ratchet and AI coding agent governance engine.

## Quick Start

```bash
# pnpm
pnpm dlx braces-cli

# npm / npx
npx braces-cli
```

Running `pnpm dlx braces-cli` (or `npx braces-cli`):

1. Resolves or downloads the SHA-256-verified prebuilt native `braces` binary for your platform (`macOS arm64/x64`, `Linux x64/arm64`, `Windows x64`).
2. Opens an interactive searchable multi-select TUI to choose:
   - **AI Coding Agents**: `claude-code`, `antigravity`, `cursor`, `codex`, `opencode`
   - **Workflow Skills**: `blind-tdd`, `code-review`, `retro-learn`, `tla-model-check`, `zen-architecture`
   - **Built-in Language Rule Packs**: `rust`, `python`, `go`, `java`, `kotlin`, `typescript`, `tsx`, `javascript`, `bash`, `sql` (auto-detected from your workspace)
3. Executes `braces onboard` to generate `braces.toml`, snapshot your brownfield debt ratchet baseline, sync hooks/MCP/skills + Git `pre-commit`, and run a live `braces gate` verification.

## Non-Interactive & CI Usage

```bash
# Auto-detect languages and apply defaults without prompts
pnpm dlx braces-cli --yes

# Explicit selection
pnpm dlx braces-cli --yes \
  --agents claude-code,cursor \
  --skills blind-tdd,code-review \
  --languages typescript,python

# Preview without writing files
pnpm dlx braces-cli --yes --dry-run

# Forward any native braces subcommand directly
pnpm dlx braces-cli gate
pnpm dlx braces-cli list-rules --lang typescript
```

## Environment Variables

| Variable | Purpose |
| --- | --- |
| `BRACES_BIN` | Use an explicit local `braces` binary path instead of downloading |
| `BRACES_CACHE_DIR` | Override binary cache directory (default: `~/.cache/braces/bin`) |
| `BRACES_RELEASE_BASE_URL` | Override GitHub Releases download mirror URL |
| `NO_COLOR` | Disable ANSI terminal colors |
