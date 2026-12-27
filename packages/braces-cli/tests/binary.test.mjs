import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  buildAssetMetadata,
  cacheBinaryPath,
  ensureBracesBinary,
  parseExpectedSha256,
  resolvePlatformTarget,
  verifySha256Buffer,
} from "../src/binary.mjs";

function snapshotEnv(keys) {
  const saved = {};
  for (const key of keys) {
    saved[key] = process.env[key];
  }
  return saved;
}

function restoreEnv(saved) {
  for (const [key, value] of Object.entries(saved)) {
    if (value === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = value;
    }
  }
}

function buildFakeTarGz(binName) {
  const stage = mkdtempSync(join(tmpdir(), "braces-tar-stage-"));
  try {
    const binPath = join(stage, binName);
    writeFileSync(binPath, "#!/bin/sh\necho braces 9.9.9-e2e\n", "utf8");
    chmodSync(binPath, 0o755);
    const archivePath = join(stage, "archive.tar.gz");
    const tar = spawnSync("tar", ["-czf", archivePath, "-C", stage, binName], {
      encoding: "utf8",
    });
    assert.equal(tar.status, 0, `tar failed: ${tar.stderr}`);
    return readFileSync(archivePath);
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}

async function startArtifactServer(routes) {
  const server = createServer((req, res) => {
    const payload = routes.get(req.url);
    if (!payload) {
      res.writeHead(404);
      res.end("not found");
      return;
    }
    res.writeHead(200, { "content-type": "application/octet-stream" });
    res.end(payload);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test("resolvePlatformTarget supports all five release targets and rejects unsupported platforms", () => {
  const expected = [
    ["darwin", "arm64", "aarch64-apple-darwin", "tar.gz", "braces"],
    ["darwin", "x64", "x86_64-apple-darwin", "tar.gz", "braces"],
    ["linux", "x64", "x86_64-unknown-linux-gnu", "tar.gz", "braces"],
    ["linux", "arm64", "aarch64-unknown-linux-gnu", "tar.gz", "braces"],
    ["win32", "x64", "x86_64-pc-windows-msvc", "zip", "braces.exe"],
  ];

  for (const [platform, arch, triple, ext, binName] of expected) {
    assert.deepEqual(resolvePlatformTarget(platform, arch), { triple, ext, binName });
  }

  assert.throws(() => resolvePlatformTarget("freebsd", "x64"), /Unsupported platform/);
  assert.throws(() => resolvePlatformTarget("win32", "arm64"), /Unsupported platform/);
});

test("buildAssetMetadata constructs archive URLs and honors BRACES_REPO and BRACES_RELEASE_BASE_URL", () => {
  const saved = snapshotEnv(["BRACES_REPO", "BRACES_RELEASE_BASE_URL"]);
  try {
    delete process.env.BRACES_REPO;
    delete process.env.BRACES_RELEASE_BASE_URL;
    const def = buildAssetMetadata("1.1.0", "darwin", "arm64");
    assert.equal(def.assetName, "braces-v1.1.0-aarch64-apple-darwin.tar.gz");
    assert.equal(
      def.archiveUrl,
      "https://github.com/Zod-Li/braces/releases/download/v1.1.0/braces-v1.1.0-aarch64-apple-darwin.tar.gz"
    );
    assert.equal(
      def.checksumsUrl,
      "https://github.com/Zod-Li/braces/releases/download/v1.1.0/SHA256SUMS.txt"
    );

    process.env.BRACES_REPO = "Acme/custom-braces";
    const repoOverride = buildAssetMetadata("2.0.0", "linux", "x64");
    assert.equal(
      repoOverride.archiveUrl,
      "https://github.com/Acme/custom-braces/releases/download/v2.0.0/braces-v2.0.0-x86_64-unknown-linux-gnu.tar.gz"
    );

    process.env.BRACES_RELEASE_BASE_URL = "https://mirror.example.test/releases";
    const baseOverride = buildAssetMetadata("2.0.0", "win32", "x64");
    assert.equal(
      baseOverride.archiveUrl,
      "https://mirror.example.test/releases/braces-v2.0.0-x86_64-pc-windows-msvc.zip"
    );
    assert.equal(
      baseOverride.checksumsUrl,
      "https://mirror.example.test/releases/SHA256SUMS.txt"
    );
  } finally {
    restoreEnv(saved);
  }
});

test("parseExpectedSha256 parses standard and asterisk lines and returns null when absent", () => {
  const digestA = "a".repeat(64);
  const digestB = "B".repeat(64);
  const manifest = [
    "# release checksums",
    "",
    `${digestA}  braces-v1.1.0-x86_64-unknown-linux-gnu.tar.gz`,
    `${digestB} *braces-v1.1.0-aarch64-apple-darwin.tar.gz`,
  ].join("\n");

  assert.equal(
    parseExpectedSha256(manifest, "braces-v1.1.0-x86_64-unknown-linux-gnu.tar.gz"),
    digestA
  );
  assert.equal(
    parseExpectedSha256(manifest, "braces-v1.1.0-aarch64-apple-darwin.tar.gz"),
    "b".repeat(64)
  );
  assert.equal(parseExpectedSha256(manifest, "missing.tar.gz"), null);
});

test("verifySha256Buffer returns digest on match and throws fail-closed on mismatch", () => {
  const buf = Buffer.from("deterministic-binary-payload", "utf8");
  const expected = createHash("sha256").update(buf).digest("hex");

  assert.equal(verifySha256Buffer(buf, expected.toUpperCase(), "pkg.tar.gz"), expected);
  assert.throws(
    () => verifySha256Buffer(buf, "0".repeat(64), "pkg.tar.gz"),
    /SHA-256 verification failed/
  );
});

test("ensureBracesBinary downloads, verifies SHA-256, extracts, and caches binary via mock HTTP server", async () => {
  const version = "9.9.9-e2e-ok";
  const meta = buildAssetMetadata(version);
  const archive = buildFakeTarGz(meta.binName);
  const sha = createHash("sha256").update(archive).digest("hex");
  const server = await startArtifactServer(
    new Map([
      [`/${meta.assetName}`, archive],
      ["/SHA256SUMS.txt", Buffer.from(`${sha}  ${meta.assetName}\n`, "utf8")],
    ])
  );

  const cacheDir = mkdtempSync(join(tmpdir(), "braces-cache-ok-"));
  const workDir = mkdtempSync(join(tmpdir(), "braces-work-ok-"));
  const saved = snapshotEnv(["BRACES_BIN", "BRACES_CACHE_DIR", "BRACES_RELEASE_BASE_URL"]);
  try {
    delete process.env.BRACES_BIN;
    process.env.BRACES_CACHE_DIR = cacheDir;
    process.env.BRACES_RELEASE_BASE_URL = server.baseUrl;

    const first = await ensureBracesBinary({ version, cwd: workDir });
    const expectedCache = cacheBinaryPath(version);
    assert.equal(first.source, `downloaded:v${version}`);
    assert.equal(first.path, expectedCache);
    assert.equal(existsSync(expectedCache), true);

    const second = await ensureBracesBinary({ version, cwd: workDir });
    assert.equal(second.source, "cache");
    assert.equal(second.path, expectedCache);
  } finally {
    restoreEnv(saved);
    await server.close();
    rmSync(cacheDir, { recursive: true, force: true });
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("ensureBracesBinary fails closed and writes nothing to cache when SHA-256 is tampered", async () => {
  const version = "9.9.9-e2e-tampered";
  const meta = buildAssetMetadata(version);
  const archive = buildFakeTarGz(meta.binName);
  const wrongSha = "f".repeat(64);
  const server = await startArtifactServer(
    new Map([
      [`/${meta.assetName}`, archive],
      ["/SHA256SUMS.txt", Buffer.from(`${wrongSha}  ${meta.assetName}\n`, "utf8")],
    ])
  );

  const cacheDir = mkdtempSync(join(tmpdir(), "braces-cache-bad-"));
  const workDir = mkdtempSync(join(tmpdir(), "braces-work-bad-"));
  const saved = snapshotEnv(["BRACES_BIN", "BRACES_CACHE_DIR", "BRACES_RELEASE_BASE_URL"]);
  try {
    delete process.env.BRACES_BIN;
    process.env.BRACES_CACHE_DIR = cacheDir;
    process.env.BRACES_RELEASE_BASE_URL = server.baseUrl;

    await assert.rejects(
      () => ensureBracesBinary({ version, cwd: workDir }),
      /SHA-256 verification failed/
    );
    assert.equal(existsSync(cacheBinaryPath(version)), false);
  } finally {
    restoreEnv(saved);
    await server.close();
    rmSync(cacheDir, { recursive: true, force: true });
    rmSync(workDir, { recursive: true, force: true });
  }
});
