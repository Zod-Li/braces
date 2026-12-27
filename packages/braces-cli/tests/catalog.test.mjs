import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import { detectWorkspaceAgents, detectWorkspaceLanguages } from "../src/catalog.mjs";

function writeRelFile(root, relPath, content = "") {
  const full = join(root, relPath);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, content, "utf8");
}

test("detectWorkspaceAgents discovers configured agent markers and ignores absent ones", () => {
  const dir = mkdtempSync(join(tmpdir(), "braces-catalog-agents-"));
  try {
    assert.deepEqual(detectWorkspaceAgents(dir), []);

    mkdirSync(join(dir, ".claude"), { recursive: true });
    mkdirSync(join(dir, ".cursor"), { recursive: true });
    writeRelFile(dir, "opencode.json", "{}");

    assert.deepEqual(detectWorkspaceAgents(dir), ["claude-code", "cursor", "opencode"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("detectWorkspaceLanguages detects source extensions and skips node_modules and build dirs", () => {
  const dir = mkdtempSync(join(tmpdir(), "braces-catalog-langs-"));
  try {
    writeRelFile(dir, "src/app.ts", "export const x: number = 1;\n");
    writeRelFile(dir, "main.rs", "fn main() {}\n");
    writeRelFile(dir, "node_modules/ignored.py", "print('ignored')\n");
    writeRelFile(dir, "target/ignored.java", "class Ignored {}\n");
    writeRelFile(dir, ".venv/ignored.kt", "fun ignored() {}\n");

    assert.deepEqual(detectWorkspaceLanguages(dir), ["rust", "typescript"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
