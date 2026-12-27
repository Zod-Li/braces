import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { REPO_SLUG } from "./catalog.mjs";

const PLATFORM_TARGETS = new Map([
  ["darwin:arm64", { triple: "aarch64-apple-darwin", ext: "tar.gz", binName: "braces" }],
  ["darwin:x64", { triple: "x86_64-apple-darwin", ext: "tar.gz", binName: "braces" }],
  ["linux:x64", { triple: "x86_64-unknown-linux-gnu", ext: "tar.gz", binName: "braces" }],
  ["linux:arm64", { triple: "aarch64-unknown-linux-gnu", ext: "tar.gz", binName: "braces" }],
  ["win32:x64", { triple: "x86_64-pc-windows-msvc", ext: "zip", binName: "braces.exe" }],
]);

export function readPackageVersion() {
  const pkgPath = resolve(dirname(fileURLToPath(import.meta.url)), "..", "package.json");
  const parsed = JSON.parse(readFileSync(pkgPath, "utf8"));
  return parsed.version;
}

export function resolvePlatformTarget(platform = process.platform, arch = process.arch) {
  const spec = PLATFORM_TARGETS.get(`${platform}:${arch}`);
  if (!spec) {
    throw new Error(
      `Unsupported platform ${platform}/${arch}. Build from source via: cargo install --git https://github.com/${REPO_SLUG} braces-cli --locked`
    );
  }
  return spec;
}

export function buildAssetMetadata(version, platform = process.platform, arch = process.arch) {
  const target = resolvePlatformTarget(platform, arch);
  const tag = `v${version}`;
  const assetName = `braces-${tag}-${target.triple}.${target.ext}`;
  const repo = process.env.BRACES_REPO || REPO_SLUG;
  const baseUrl =
    process.env.BRACES_RELEASE_BASE_URL || `https://github.com/${repo}/releases/download/${tag}`;
  return {
    ...target,
    tag,
    assetName,
    archiveUrl: `${baseUrl}/${assetName}`,
    checksumsUrl: `${baseUrl}/SHA256SUMS.txt`,
  };
}

export function cacheBinaryPath(version, platform = process.platform, arch = process.arch) {
  const target = resolvePlatformTarget(platform, arch);
  const cacheRoot =
    process.env.BRACES_CACHE_DIR ||
    process.env.XDG_CACHE_HOME ||
    join(homedir(), ".cache");
  return join(cacheRoot, "braces", "bin", `v${version}`, target.binName);
}

export function parseExpectedSha256(checksumsText, assetName) {
  for (const rawLine of checksumsText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.length === 0 || line.startsWith("#")) {
      continue;
    }
    const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line);
    if (match && match[2].trim() === assetName) {
      return match[1].toLowerCase();
    }
  }
  return null;
}

export function verifySha256Buffer(buffer, expectedHex, assetName) {
  const actual = createHash("sha256").update(buffer).digest("hex");
  if (actual !== expectedHex.toLowerCase()) {
    throw new Error(
      `SHA-256 verification failed for ${assetName}: expected ${expectedHex}, got ${actual}`
    );
  }
  return actual;
}

export async function ensureBracesBinary(options = {}) {
  const version = options.version || readPackageVersion();
  const existing = findLocalBinary(version, options.cwd || process.cwd());
  if (existing) {
    return existing;
  }
  return downloadAndCacheBinary(version, options.onProgress);
}

export function findLocalBinary(version, cwd = process.cwd()) {
  const envBin = process.env.BRACES_BIN;
  if (envBin && existsSync(envBin)) {
    return { path: resolve(envBin), source: "env:BRACES_BIN" };
  }
  const cached = cacheBinaryPath(version);
  if (existsSync(cached)) {
    return { path: cached, source: "cache" };
  }
  if (process.env.BRACES_RELEASE_BASE_URL) {
    return null;
  }
  const pathBin = probeBinaryOnPath(version);
  if (pathBin) {
    return { path: pathBin, source: "PATH" };
  }
  const localDev = findRepoCargoBinary(cwd, version);
  if (localDev) {
    return { path: localDev, source: "local-cargo-target" };
  }
  return null;
}

function matchesExpectedVersion(binPath, version) {
  const res = spawnSync(binPath, ["--version"], { encoding: "utf8" });
  const stdout = (res.stdout || "").toLowerCase();
  if (res.status !== 0 || !stdout.includes("braces") || !stdout.includes(version.toLowerCase())) {
    return false;
  }
  const help = spawnSync(binPath, ["onboard", "--help"], { encoding: "utf8" });
  return help.status === 0 && (help.stdout || "").includes("--agents");
}

function probeBinaryOnPath(version) {
  const bin = process.platform === "win32" ? "braces.exe" : "braces";
  return matchesExpectedVersion(bin, version) ? bin : null;
}

function findRepoCargoBinary(cwd, version) {
  const binName = process.platform === "win32" ? "braces.exe" : "braces";
  const pkgRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
  const candidates = [
    join(cwd, "target", "release", binName),
    join(cwd, "target", "debug", binName),
    join(pkgRoot, "target", "release", binName),
    join(pkgRoot, "target", "debug", binName),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate) && matchesExpectedVersion(candidate, version)) {
      return candidate;
    }
  }
  return null;
}

async function downloadAndCacheBinary(version, onProgress) {
  const meta = buildAssetMetadata(version);
  const destPath = cacheBinaryPath(version);
  onProgress?.(`Downloading ${meta.assetName} from GitHub Releases...`);
  const [archiveBuf, checksumsText] = await Promise.all([
    fetchBytes(meta.archiveUrl),
    fetchText(meta.checksumsUrl),
  ]);
  const expected = parseExpectedSha256(checksumsText, meta.assetName);
  if (!expected) {
    throw new Error(`Checksum entry for ${meta.assetName} missing from ${meta.checksumsUrl}`);
  }
  verifySha256Buffer(archiveBuf, expected, meta.assetName);
  onProgress?.(`SHA-256 verified (${expected.slice(0, 12)}...)`);
  extractBinaryToCache(archiveBuf, meta, destPath);
  return { path: destPath, source: `downloaded:${meta.tag}` };
}

async function fetchBytes(url) {
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) {
    throw new Error(
      `Failed to download ${url} (HTTP ${res.status}). If this release is not published yet, install via: cargo install --git https://github.com/${REPO_SLUG} braces-cli --locked`
    );
  }
  return Buffer.from(await res.arrayBuffer());
}

async function fetchText(url) {
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) {
    throw new Error(`Failed to download checksums ${url} (HTTP ${res.status})`);
  }
  return res.text();
}

function extractBinaryToCache(archiveBuf, meta, destPath) {
  const stageDir = mkdtempSync(join(tmpdir(), "braces-dl-"));
  try {
    const archivePath = join(stageDir, meta.assetName);
    const outDir = join(stageDir, "out");
    mkdirSync(outDir, { recursive: true });
    writeFileSync(archivePath, archiveBuf);
    runExtractor(archivePath, outDir, meta.ext);
    const extracted = join(outDir, meta.binName);
    if (!existsSync(extracted)) {
      throw new Error(`Archive ${meta.assetName} did not contain expected binary ${meta.binName}`);
    }
    mkdirSync(dirname(destPath), { recursive: true });
    copyFileSync(extracted, destPath);
    if (process.platform !== "win32") {
      chmodSync(destPath, 0o755);
    }
  } finally {
    rmSync(stageDir, { recursive: true, force: true });
  }
}

function runExtractor(archivePath, outDir, ext) {
  const res =
    ext === "zip"
      ? spawnSync(
          "powershell",
          [
            "-NoProfile",
            "-Command",
            `Expand-Archive -LiteralPath '${archivePath}' -DestinationPath '${outDir}' -Force`,
          ],
          { encoding: "utf8" }
        )
      : spawnSync("tar", ["-xzf", archivePath, "-C", outDir], { encoding: "utf8" });
  if (res.status !== 0) {
    throw new Error(`Failed to extract ${archivePath}: ${res.stderr || res.stdout || "unknown error"}`);
  }
}
