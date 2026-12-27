#!/usr/bin/env node

import { spawnSync } from "node:child_process";

import { ensureBracesBinary, findLocalBinary, readPackageVersion } from "../src/binary.mjs";
import { runInteractiveInstaller } from "../src/installer.mjs";
import { printErrorOutro } from "../src/tui.mjs";

const INSTALLER_COMMANDS = new Set(["install", "add", "setup"]);

function printHelp(version) {
  process.stdout.write(
    [
      `braces-cli v${version} — Interactive installer & native wrapper for braces`,
      "",
      "Usage:",
      "  pnpm dlx braces-cli [options]           Interactive TUI installer (Agents, Skills, Rule Packs)",
      "  npx braces-cli [options]                Same interactive installer via npx",
      "  braces-cli onboard [options]            Interactive TUI (or non-interactive with --yes)",
      "  braces-cli <command> [args...]          Forward any command to the native `braces` binary",
      "",
      "Installer options:",
      "  --path <dir>            Target repository path (default: .)",
      "  --agents <list|none>    Pre-select agents (claude-code,antigravity,cursor,codex,opencode)",
      "  --skills <list|none>    Pre-select skills (blind-tdd,code-review,retro-learn,tla-model-check,zen-architecture)",
      "  --languages <list|none> Pre-select language packs (rust,python,go,java,kotlin,typescript,tsx,javascript,bash,sql)",
      "  --yes, -y               Skip interactive TUI and apply auto-detected defaults",
      "  --dry-run               Preview generated files without writing",
      "  --force                 Overwrite existing braces.toml and baseline",
      "  --binary-only           Download & cache the native `braces` binary without running onboard",
      "  --help, -h              Show this help",
      "  --version, -V           Show package and native binary version",
      "",
    ].join("\n")
  );
}

async function runPassthrough(argv) {
  const version = readPackageVersion();
  let resolved;
  try {
    resolved = await ensureBracesBinary({ version, cwd: process.cwd() });
  } catch (err) {
    printErrorOutro(err.message);
    return 2;
  }
  const res = spawnSync(resolved.path, argv, { stdio: "inherit" });
  if (res.error) {
    printErrorOutro(`Failed to launch braces: ${res.error.message}`);
    return 2;
  }
  return res.status ?? 2;
}

async function main() {
  const argv = process.argv.slice(2);
  const version = readPackageVersion();
  const first = argv[0];

  if (first === "--help" || first === "-h") {
    printHelp(version);
    process.exitCode = 0;
    return;
  }
  if (first === "--version" || first === "-V") {
    const local = findLocalBinary(version, process.cwd());
    const binInfo = local ? `${local.path} (${local.source})` : "not cached yet";
    process.stdout.write(`braces-cli v${version} (native binary: ${binInfo})\n`);
    process.exitCode = 0;
    return;
  }
  if (first === undefined || first.startsWith("-")) {
    process.exitCode = await runInteractiveInstaller(argv);
    return;
  }
  if (INSTALLER_COMMANDS.has(first) || first === "onboard") {
    process.exitCode = await runInteractiveInstaller(argv.slice(1));
    return;
  }
  process.exitCode = await runPassthrough(argv);
}

await main();
