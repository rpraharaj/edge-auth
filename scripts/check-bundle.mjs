#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import { gzipSync } from "node:zlib";

const MAX_GZIP_BYTES = 3 * 1024 * 1024; // 3 MiB Cloudflare Workers Free Tier compressed cap
const outDir = join(process.cwd(), ".wrangler", "bundle-check");

rmSync(outDir, { recursive: true, force: true });

execFileSync(
  "pnpm",
  ["exec", "wrangler", "deploy", "--dry-run", "--outdir", outDir],
  { stdio: "inherit" },
);

let rawBytes = 0;
let gzipBytes = 0;

function walk(dir) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walk(full);
    } else if (/\.(mjs|js|wasm)$/.test(entry)) {
      const buf = readFileSync(full);
      rawBytes += buf.length;
      gzipBytes += gzipSync(buf, { level: 9 }).length;
    }
  }
}

walk(outDir);
rmSync(outDir, { recursive: true, force: true });

const rawKiB = (rawBytes / 1024).toFixed(1);
const gzipKiB = (gzipBytes / 1024).toFixed(1);
const maxKiB = (MAX_GZIP_BYTES / 1024).toFixed(0);

console.log(
  `[bundle:check] Worker bundle size: ${rawKiB} KiB raw, ${gzipKiB} KiB gzipped (limit: ${maxKiB} KiB)`,
);

if (gzipBytes > MAX_GZIP_BYTES) {
  console.error(
    `[bundle:check] FAILED: Compressed bundle (${gzipKiB} KiB) exceeds Cloudflare Free Tier 3 MiB limit!`,
  );
  process.exit(1);
}
