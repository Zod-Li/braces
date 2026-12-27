import { existsSync, readdirSync } from "node:fs";
import { extname, join } from "node:path";

export const REPO_SLUG = "Zod-Li/braces";
export const REPO_URL = "https://github.com/Zod-Li/braces";

export const BANNER_LINES = [
  "██████╗ ██████╗  █████╗  ██████╗███████╗███████╗",
  "██╔══██╗██╔══██╗██╔══██╗██╔════╝██╔════╝██╔════╝",
  "██████╔╝██████╔╝███████║██║     █████╗  ███████╗",
  "██╔══██╗██╔══██╗██╔══██║██║     ██╔══╝  ╚════██║",
  "██████╔╝██║  ██║██║  ██║╚██████╗███████╗███████║",
  "╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝╚══════╝",
];

export const AGENT_ITEMS = [
  { id: "claude-code", label: "claude-code", hint: "Hooks, MCP & skills (.claude/)" },
  { id: "antigravity", label: "antigravity", hint: "Hooks, MCP plugin & skills (.agents/)" },
  { id: "cursor", label: "cursor", hint: "Fail-closed hooks & MCP (.cursor/)" },
  { id: "codex", label: "codex", hint: "Config, MCP & skills (.codex/, .agents/)" },
  { id: "opencode", label: "opencode", hint: "MCP & skills (opencode.json, .agents/)" },
];

export const SKILL_ITEMS = [
  { id: "blind-tdd", label: "blind-tdd", hint: "Kernel-isolated worker/blind-tdd & diff mutation" },
  { id: "code-review", label: "code-review", hint: "Deterministic gate, SARIF & In-Toto attestation" },
  { id: "retro-learn", label: "retro-learn", hint: "Synthesize AST rules from bug-fix pairs" },
  { id: "tla-model-check", label: "tla-model-check", hint: "Native TLA+ / TLC model checking & trace refinement" },
  { id: "zen-architecture", label: "zen-architecture", hint: "4D blast-radius routing & Stage-2 contract locks" },
];

export const LANGUAGE_ITEMS = [
  { id: "rust", label: "rust", hint: "9 built-in rules (no unwrap/expect/panic/float ==)" },
  { id: "python", label: "python", hint: "10 built-in rules (no bare except/eval/shell=True)" },
  { id: "go", label: "go", hint: "9 built-in rules (no defer-in-loop/TLS skip/weak hash)" },
  { id: "java", label: "java", hint: "10 built-in rules (BigDecimal/String ==/weak hash)" },
  { id: "kotlin", label: "kotlin", hint: "6 built-in rules (no !!/GlobalScope/runBlocking)" },
  { id: "typescript", label: "typescript", hint: "9 built-in rules (no as any/non-null/eval/var)" },
  { id: "tsx", label: "tsx", hint: "5 built-in rules (XSS/target=_blank/as any)" },
  { id: "javascript", label: "javascript", hint: "7 built-in rules (no eval/innerHTML/var/==)" },
  { id: "bash", label: "bash", hint: "5 built-in rules (no curl|sh/eval/chmod 777)" },
  { id: "sql", label: "sql", hint: "4 built-in rules (no DELETE/UPDATE without WHERE)" },
];

const AGENT_MARKERS = [
  { id: "claude-code", paths: [".claude", "CLAUDE.md"] },
  { id: "antigravity", paths: [".agents", ".gemini"] },
  { id: "cursor", paths: [".cursor", ".cursorrules"] },
  { id: "codex", paths: [".codex"] },
  { id: "opencode", paths: ["opencode.json"] },
];

const EXT_TO_LANG = new Map([
  [".rs", "rust"],
  [".py", "python"],
  [".pyi", "python"],
  [".go", "go"],
  [".java", "java"],
  [".kt", "kotlin"],
  [".kts", "kotlin"],
  [".ts", "typescript"],
  [".mts", "typescript"],
  [".cts", "typescript"],
  [".tsx", "tsx"],
  [".js", "javascript"],
  [".mjs", "javascript"],
  [".cjs", "javascript"],
  [".jsx", "javascript"],
  [".sh", "bash"],
  [".bash", "bash"],
  [".sql", "sql"],
]);

const SKIP_DIRS = new Set([
  ".git",
  ".githooks",
  ".claude",
  ".agents",
  ".cursor",
  ".codex",
  "node_modules",
  "target",
  "dist",
  "build",
  ".venv",
  "__pycache__",
  "vendor",
]);

export function detectWorkspaceAgents(targetDir) {
  const detected = [];
  for (const marker of AGENT_MARKERS) {
    if (marker.paths.some((rel) => existsSync(join(targetDir, rel)))) {
      detected.push(marker.id);
    }
  }
  return detected;
}

export function detectWorkspaceLanguages(targetDir, maxFiles = 2000) {
  const found = new Set();
  const state = { visited: 0, maxFiles };
  walkForLanguages(targetDir, found, state);
  return LANGUAGE_ITEMS.map((item) => item.id).filter((id) => found.has(id));
}

function walkForLanguages(dir, found, state) {
  if (state.visited >= state.maxFiles || found.size === LANGUAGE_ITEMS.length) {
    return;
  }
  const entries = safeReadDir(dir);
  for (const entry of entries) {
    if (state.visited >= state.maxFiles) {
      return;
    }
    visitDirEntry(dir, entry, found, state);
  }
}

function safeReadDir(dir) {
  try {
    return readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
}

function visitDirEntry(dir, entry, found, state) {
  if (entry.isDirectory()) {
    if (!SKIP_DIRS.has(entry.name)) {
      walkForLanguages(join(dir, entry.name), found, state);
    }
    return;
  }
  if (!entry.isFile()) {
    return;
  }
  state.visited += 1;
  const lang = EXT_TO_LANG.get(extname(entry.name).toLowerCase());
  if (lang) {
    found.add(lang);
  }
}
