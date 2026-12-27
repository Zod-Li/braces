import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join, resolve } from "node:path";

import { ensureBracesBinary, readPackageVersion } from "./binary.mjs";
import {
  AGENT_ITEMS,
  LANGUAGE_ITEMS,
  REPO_URL,
  SKILL_ITEMS,
  detectWorkspaceAgents,
  detectWorkspaceLanguages,
} from "./catalog.mjs";
import {
  confirmPrompt,
  printBanner,
  printErrorOutro,
  printIntro,
  printOutro,
  printStep,
  printWarning,
  searchableMultiSelect,
} from "./tui.mjs";

const BOOL_FLAGS = new Map([
  ["--yes", "yes"],
  ["-y", "yes"],
  ["--no-tui", "yes"],
  ["--dry-run", "dryRun"],
  ["--force", "force"],
  ["--binary-only", "binaryOnly"],
]);

const VALUE_FLAGS = new Map([
  ["--path", "path"],
  ["--agents", "agents"],
  ["--skills", "skills"],
  ["--languages", "languages"],
]);

export function parseInstallerArgs(argv) {
  const opts = {
    path: ".",
    yes: false,
    dryRun: false,
    force: false,
    binaryOnly: false,
    agents: null,
    skills: null,
    languages: null,
  };
  let i = 0;
  while (i < argv.length) {
    i += consumeInstallerArg(opts, argv, i);
  }
  return opts;
}

function consumeInstallerArg(opts, argv, idx) {
  const tok = argv[idx];
  const boolKey = BOOL_FLAGS.get(tok);
  if (boolKey) {
    opts[boolKey] = true;
    return 1;
  }
  const valueKey = VALUE_FLAGS.get(tok);
  if (valueKey) {
    const next = argv[idx + 1];
    if (!next || next.startsWith("--")) {
      throw new Error(`Missing value for ${tok}`);
    }
    opts[valueKey] = next;
    return 2;
  }
  throw new Error(`Unknown installer option: ${tok}`);
}

export function buildOnboardCommandArgs(selection) {
  const args = ["onboard", "--path", selection.targetDir];
  if (selection.agents !== null) {
    args.push("--agents", formatCsvOrNone(selection.agents));
  }
  if (selection.skills !== null) {
    args.push("--skills", formatCsvOrNone(selection.skills));
  }
  if (selection.languages !== null) {
    args.push("--languages", formatCsvOrNone(selection.languages));
  }
  if (selection.force) {
    args.push("--force");
  }
  if (selection.dryRun) {
    args.push("--dry-run");
  }
  return args;
}

function formatCsvOrNone(list) {
  return list.length === 0 ? "none" : list.join(",");
}

export async function runInteractiveInstaller(argv) {
  let opts;
  try {
    opts = parseInstallerArgs(argv);
  } catch (err) {
    printErrorOutro(err.message);
    return 2;
  }
  const version = readPackageVersion();
  const targetDir = resolve(opts.path);
  printBanner();
  printIntro(`braces v${version}`);
  printStep(`Source: ${REPO_URL}.git`);
  printStep(`Workspace: ${targetDir}`);

  const resolvedBin = await resolveBinaryWithStep(version, targetDir);
  if (!resolvedBin) {
    return 2;
  }
  if (opts.binaryOnly) {
    printOutro(`Binary ready at ${resolvedBin.path}`);
    return 0;
  }
  const selection = await collectSelections(targetDir, opts);
  if (!selection) {
    printErrorOutro("Installation cancelled.");
    return 130;
  }
  return executeOnboard(resolvedBin.path, selection);
}

async function resolveBinaryWithStep(version, cwd) {
  try {
    const resolved = await ensureBracesBinary({
      version,
      cwd,
      onProgress: (msg) => printStep(msg),
    });
    printStep(`Native engine ready (${resolved.source}): ${resolved.path}`);
    return resolved;
  } catch (err) {
    printErrorOutro(err.message);
    return null;
  }
}

async function collectSelections(targetDir, opts) {
  const detectedAgents = detectWorkspaceAgents(targetDir);
  const detectedLangs = detectWorkspaceLanguages(targetDir);
  printDetectedSummary(detectedLangs, detectedAgents);

  const interactive = Boolean(process.stdin.isTTY && process.stdout.isTTY) && !opts.yes;
  const promptSpecs = buildCategoryPromptSpecs(opts, detectedAgents, detectedLangs, interactive);
  const picked = {};
  for (const spec of promptSpecs) {
    const value = await pickCategory(spec);
    if (value === null) {
      return null;
    }
    picked[spec.key] = value;
  }
  const force = await resolveForceOverwrite(targetDir, opts.force, interactive);
  if (force === null) {
    return null;
  }
  return {
    targetDir,
    agents: picked.agents,
    skills: picked.skills,
    languages: picked.languages,
    force,
    dryRun: opts.dryRun,
  };
}

function printDetectedSummary(detectedLangs, detectedAgents) {
  const langsTxt = detectedLangs.length > 0 ? detectedLangs.join(", ") : "no source files yet";
  const agentsTxt = detectedAgents.length > 0 ? detectedAgents.join(", ") : "all 5 agents available";
  printStep(`Detected ${langsTxt} · ${agentsTxt}`);
}

function buildCategoryPromptSpecs(opts, detectedAgents, detectedLangs, interactive) {
  const defaultAgents = detectedAgents.length > 0 ? detectedAgents : AGENT_ITEMS.map((item) => item.id);
  const defaultLangs = detectedLangs.length > 0 ? detectedLangs : LANGUAGE_ITEMS.map((item) => item.id);
  return [
    {
      key: "agents",
      override: opts.agents,
      interactive,
      title: "Select AI Agents to integrate",
      items: AGENT_ITEMS,
      defaults: defaultAgents,
      itemNoun: "agents",
    },
    {
      key: "skills",
      override: opts.skills,
      interactive,
      title: "Select Skills to install",
      items: SKILL_ITEMS,
      defaults: SKILL_ITEMS.map((item) => item.id),
      itemNoun: "skills",
    },
    {
      key: "languages",
      override: opts.languages,
      interactive,
      title: "Select Language Rule Packs",
      items: LANGUAGE_ITEMS,
      defaults: defaultLangs,
      itemNoun: "language packs",
    },
  ];
}

async function pickCategory(cfg) {
  if (cfg.override !== null) {
    return parseCsvOverride(cfg.override);
  }
  if (!cfg.interactive) {
    return cfg.defaults;
  }
  return searchableMultiSelect({
    title: cfg.title,
    items: cfg.items,
    initialSelected: cfg.defaults,
    itemNoun: cfg.itemNoun,
  });
}

function parseCsvOverride(raw) {
  const trimmed = raw.trim();
  if (trimmed.toLowerCase() === "none" || trimmed.length === 0) {
    return [];
  }
  return trimmed
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

async function resolveForceOverwrite(targetDir, forceFlag, interactive) {
  if (forceFlag || !existsSync(join(targetDir, "braces.toml"))) {
    return forceFlag;
  }
  if (!interactive) {
    printWarning("Existing braces.toml detected (keeping existing file; pass --force to overwrite).");
    return false;
  }
  return confirmPrompt({
    title: "Existing braces.toml found. Overwrite with this selection?",
    defaultValue: true,
  });
}

function executeOnboard(binaryPath, selection) {
  const args = buildOnboardCommandArgs(selection);
  printStep(`Running: braces ${args.join(" ")}`);
  const res = spawnSync(binaryPath, args, { stdio: "inherit" });
  if (res.error) {
    printErrorOutro(`Failed to launch braces: ${res.error.message}`);
    return 2;
  }
  const code = res.status ?? 2;
  if (code === 0) {
    printOutro("braces onboard complete! Try `braces gate` or `braces list-rules`.");
  } else {
    printErrorOutro(`braces onboard exited with code ${code}.`);
  }
  return code;
}
