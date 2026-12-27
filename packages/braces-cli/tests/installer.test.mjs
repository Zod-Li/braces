import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { buildOnboardCommandArgs, parseInstallerArgs } from "../src/installer.mjs";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const CLI_ENTRY = join(REPO_ROOT, "packages", "braces-cli", "bin", "braces.mjs");

function resolveNativeBracesBin() {
  const binName = process.platform === "win32" ? "braces.exe" : "braces";
  const debugBin = join(REPO_ROOT, "target", "debug", binName);
  if (existsSync(debugBin)) {
    return debugBin;
  }
  const releaseBin = join(REPO_ROOT, "target", "release", binName);
  if (existsSync(releaseBin)) {
    return releaseBin;
  }
  throw new Error(`Native braces binary not found under ${join(REPO_ROOT, "target")}`);
}

function runNodeCli(args) {
  const nativeBin = resolveNativeBracesBin();
  return spawnSync(process.execPath, [CLI_ENTRY, ...args], {
    encoding: "utf8",
    env: {
      ...process.env,
      BRACES_BIN: nativeBin,
    },
  });
}

test("parseInstallerArgs parses all valid flags and throws on invalid input", () => {
  assert.deepEqual(parseInstallerArgs([]), {
    path: ".",
    yes: false,
    dryRun: false,
    force: false,
    binaryOnly: false,
    agents: null,
    skills: null,
    languages: null,
  });

  const parsed = parseInstallerArgs([
    "--path",
    "/tmp/repo",
    "--agents",
    "claude-code,cursor",
    "--skills",
    "blind-tdd",
    "--languages",
    "rust,typescript",
    "-y",
    "--dry-run",
    "--force",
    "--binary-only",
  ]);
  assert.deepEqual(parsed, {
    path: "/tmp/repo",
    yes: true,
    dryRun: true,
    force: true,
    binaryOnly: true,
    agents: "claude-code,cursor",
    skills: "blind-tdd",
    languages: "rust,typescript",
  });

  assert.throws(() => parseInstallerArgs(["--unknown-flag"]), /Unknown installer option/);
  assert.throws(() => parseInstallerArgs(["--agents"]), /Missing value for --agents/);
  assert.throws(() => parseInstallerArgs(["--skills", "--yes"]), /Missing value for --skills/);
});

test("buildOnboardCommandArgs maps selections, empty arrays to none, and flags", () => {
  assert.deepEqual(
    buildOnboardCommandArgs({
      targetDir: "/tmp/proj",
      agents: ["claude-code", "cursor"],
      skills: ["blind-tdd", "code-review"],
      languages: ["rust"],
      force: true,
      dryRun: true,
    }),
    [
      "onboard",
      "--path",
      "/tmp/proj",
      "--agents",
      "claude-code,cursor",
      "--skills",
      "blind-tdd,code-review",
      "--languages",
      "rust",
      "--force",
      "--dry-run",
    ]
  );

  assert.deepEqual(
    buildOnboardCommandArgs({
      targetDir: "/tmp/empty",
      agents: [],
      skills: [],
      languages: [],
      force: false,
      dryRun: false,
    }),
    [
      "onboard",
      "--path",
      "/tmp/empty",
      "--agents",
      "none",
      "--skills",
      "none",
      "--languages",
      "none",
    ]
  );

  assert.deepEqual(
    buildOnboardCommandArgs({
      targetDir: "/tmp/nulls",
      agents: null,
      skills: null,
      languages: null,
      force: false,
      dryRun: false,
    }),
    ["onboard", "--path", "/tmp/nulls"]
  );
});

test("bin/braces.mjs --yes --dry-run prints preview and writes no files", () => {
  const dir = mkdtempSync(join(tmpdir(), "braces-node-dry-"));
  try {
    const res = runNodeCli([
      "--yes",
      "--dry-run",
      "--path",
      dir,
      "--agents",
      "claude-code",
      "--skills",
      "blind-tdd",
      "--languages",
      "rust",
    ]);
    assert.equal(res.status, 0, `dry-run exited ${res.status}: ${res.stderr}`);
    const combined = `${res.stdout}\n${res.stderr}`;
    assert.match(combined, /dry-run|braces\.toml/i);
    assert.deepEqual(readdirSync(dir), []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("bin/braces.mjs --yes onboards workspace with selected agents, skills, and languages", () => {
  const dir = mkdtempSync(join(tmpdir(), "braces-node-apply-"));
  try {
    const res = runNodeCli([
      "--yes",
      "--path",
      dir,
      "--agents",
      "claude-code",
      "--skills",
      "blind-tdd",
      "--languages",
      "rust",
    ]);
    assert.equal(res.status, 0, `apply exited ${res.status}: ${res.stderr}`);

    assert.equal(existsSync(join(dir, "braces.toml")), true);
    assert.equal(existsSync(join(dir, "config", "braces_fingerprints.json")), true);
    assert.equal(existsSync(join(dir, ".claude", "settings.json")), true);
    assert.equal(existsSync(join(dir, ".claude", "skills", "blind-tdd", "SKILL.md")), true);
    assert.equal(existsSync(join(dir, ".claude", "skills", "code-review", "SKILL.md")), false);

    const manifestText = readFileSync(join(dir, "braces.toml"), "utf8");
    assert.match(manifestText, /claude-code/);
    assert.match(manifestText, /blind-tdd/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("bin/braces.mjs passes subcommands through to native braces binary", () => {
  const dir = mkdtempSync(join(tmpdir(), "braces-node-pass-"));
  try {
    const initRes = runNodeCli([
      "--yes",
      "--path",
      dir,
      "--agents",
      "none",
      "--languages",
      "rust",
    ]);
    assert.equal(initRes.status, 0, `setup onboard failed: ${initRes.stderr}`);

    const res = runNodeCli(["list-rules", "--lang", "rust", "--path", dir]);
    assert.equal(res.status, 0, `passthrough exited ${res.status}: ${res.stderr}`);
    assert.match(res.stdout, /rust|unwrap|expect/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
