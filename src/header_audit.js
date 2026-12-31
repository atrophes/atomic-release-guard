#!/usr/bin/env node
/**
 * Zero-dependency HTTP security header & build-manifest verifier for CI/CD release gates.
 */

import { createHash, timingSafeEqual } from 'node:crypto';
import { readFileSync, realpathSync, statSync } from 'node:fs';
import { resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

const RECOMMENDED_REFERRER = new Set([
  'no-referrer',
  'same-origin',
  'strict-origin',
  'strict-origin-when-cross-origin',
]);

const ALLOWED_SRI_ALGOS = new Map([
  ['sha256', 32],
  ['sha384', 48],
  ['sha512', 64],
]);
const SRI_STRENGTH_RANK = new Map([
  ['sha256', 1],
  ['sha384', 2],
  ['sha512', 3],
]);

/**
 * Normalize Fetch Headers, plain objects, or raw Node IncomingHttpHeaders into lowercase keys.
 */
export function normalizeHeaders(raw) {
  const out = {};
  if (!raw) return out;
  if (typeof raw.entries === 'function') {
    for (const [k, v] of raw.entries()) {
      out[k.toLowerCase()] = String(v);
    }
    return out;
  }
  for (const [k, v] of Object.entries(raw)) {
    if (v === undefined) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
  }
  return out;
}

/**
 * Parse a Content-Security-Policy string into:
 *  - directives: Map<string, string[]> using W3C CSP Level 3 first-directive-wins semantics
 *  - duplicates: string[] of any directive names repeated in the policy
 */
export function parseCspWithDuplicates(cspValue) {
  const directives = new Map();
  const duplicates = [];
  if (!cspValue) return { directives, duplicates };
  for (const part of String(cspValue).split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0].toLowerCase();
    if (directives.has(name)) {
      if (!duplicates.includes(name)) duplicates.push(name);
      continue;
    }
    directives.set(name, tokens.slice(1));
  }
  return { directives, duplicates };
}

/**
 * Parse a Content-Security-Policy string into a map of directive -> token array
 * following W3C CSP Level 3 first-directive-wins semantics.
 */
export function parseCsp(cspValue) {
  return parseCspWithDuplicates(cspValue).directives;
}

/**
 * Validate a relative asset path from a Vite/Laravel build manifest against traversal or external URLs.
 */
export function isSafeManifestAssetPath(assetPath) {
  if (typeof assetPath !== 'string') return false;
  const trimmed = assetPath.trim();
  if (!trimmed || trimmed.startsWith('//') || /^[a-z][a-z0-9+.-]*:/i.test(trimmed)) {
    return false;
  }
  const normalized = trimmed.replace(/^\/+/, '');
  if (!normalized) return false;
  const segments = normalized.split('/');
  return !segments.some((seg) => seg === '..' || seg === '.' || seg.includes('\\') || seg.includes('\0'));
}

/**
 * Collect unique declared asset checks (`file` + `css[]`) and verify `imports`/`dynamicImports` chunk refs.
 */
export function collectManifestAssets(manifest) {
  const checks = new Map();
  const unsafePaths = [];
  const brokenImports = [];
  const manifestObj = manifest && typeof manifest === 'object' ? manifest : {};

  const register = (rawPath, integrity = null) => {
    if (!rawPath) return;
    if (!isSafeManifestAssetPath(rawPath)) {
      unsafePaths.push(String(rawPath));
      return;
    }
    const clean = String(rawPath).trim().replace(/^\/+/, '');
    const existing = checks.get(clean);
    if (!existing || (!existing.integrity && integrity)) {
      checks.set(clean, { file: clean, integrity: integrity ? String(integrity) : null });
    }
  };

  for (const [entryKey, entry] of Object.entries(manifestObj)) {
    if (typeof entry === 'string') {
      register(entry, null);
      continue;
    }
    if (!entry || typeof entry !== 'object') continue;
    register(entry.file, entry.integrity || null);
    if (Array.isArray(entry.css)) {
      for (const cssFile of entry.css) {
        register(cssFile, null);
      }
    }
    if (Array.isArray(entry.assets)) {
      for (const assetFile of entry.assets) {
        register(assetFile, null);
      }
    }
    for (const field of ['imports', 'dynamicImports']) {
      if (Array.isArray(entry[field])) {
        for (const depKey of entry[field]) {
          if (typeof depKey !== 'string' || !Object.hasOwn(manifestObj, depKey)) {
            brokenImports.push(`${entryKey} references missing ${field} chunk "${String(depKey)}"`);
          }
        }
      }
    }
  }

  return { assets: Array.from(checks.values()), unsafePaths, brokenImports };
}

/**
 * Verify a buffer against an expected W3C SRI integrity attribute (`sha256-...`, `sha384-...`, `sha512-...`,
 * including space-separated multi-hash tokens).
 */
export function verifySriDigest(buf, expected, assetLabel) {
  const tokens = String(expected || '').trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) {
    return `Asset ${assetLabel} has malformed SRI integrity value`;
  }

  let bestRank = 0;
  const parsed = [];
  for (const token of tokens) {
    const sepIdx = token.indexOf('-');
    if (sepIdx <= 0) {
      return `Asset ${assetLabel} has malformed SRI integrity value`;
    }
    const algo = token.slice(0, sepIdx).toLowerCase();
    const expectedB64 = token.slice(sepIdx + 1);
    const expectedLen = ALLOWED_SRI_ALGOS.get(algo);
    if (!expectedLen || !expectedB64) {
      return `Asset ${assetLabel} uses unsupported SRI algorithm (${algo || 'empty'})`;
    }
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(expectedB64)) {
      return `Asset ${assetLabel} has malformed SRI base64 digest (${algo})`;
    }
    const expectedBytes = Buffer.from(expectedB64, 'base64');
    if (expectedBytes.length !== expectedLen || expectedBytes.toString('base64') !== expectedB64) {
      return `Asset ${assetLabel} has invalid ${algo} digest length`;
    }
    const rank = SRI_STRENGTH_RANK.get(algo) || 0;
    if (rank > bestRank) bestRank = rank;
    parsed.push({ algo, expectedBytes, rank });
  }

  const strongestTokens = parsed.filter((t) => t.rank === bestRank);
  for (const item of strongestTokens) {
    const actualBytes = createHash(item.algo).update(buf).digest();
    if (actualBytes.length === item.expectedBytes.length && timingSafeEqual(actualBytes, item.expectedBytes)) {
      return null;
    }
  }
  return `Asset ${assetLabel} failed SRI check (${strongestTokens.map((t) => t.algo).join('/')})`;
}

/**
 * Audit HTTP response headers against strict production security requirements.
 * Returns { ok, failures, warnings, score }.
 */
export function auditHeaders(rawHeaders, options = {}) {
  const headers = normalizeHeaders(rawHeaders);
  const requireHsts = options.requireHsts !== false;
  const minHstsSeconds = options.minHstsSeconds ?? 31536000;
  const allowUnsafeInlineStyles = options.allowUnsafeInlineStyles === true;
  const requireNoStoreHtml = options.requireNoStoreHtml === true;

  const failures = [];
  const warnings = [];

  // 1. Strict-Transport-Security (anchored directive boundary)
  const hsts = headers['strict-transport-security'] || '';
  if (requireHsts) {
    const match = hsts.match(/(?:^|;)\s*max-age=(\d+)(?:\s*;|\s*$)/i);
    if (!match) {
      failures.push('Missing Strict-Transport-Security max-age directive');
    } else if (Number(match[1]) < minHstsSeconds) {
      failures.push(`Strict-Transport-Security max-age=${match[1]} is below ${minHstsSeconds}`);
    } else if (!/(?:^|;)\s*includesubdomains(?:\s*;|\s*$)/i.test(hsts)) {
      warnings.push('Strict-Transport-Security omits includeSubDomains');
    }
  }

  // 2. X-Content-Type-Options
  if ((headers['x-content-type-options'] || '').toLowerCase() !== 'nosniff') {
    failures.push('Missing or invalid X-Content-Type-Options (expected nosniff)');
  }

  // 3. Referrer-Policy
  const refPolicy = (headers['referrer-policy'] || '').toLowerCase().trim();
  if (!refPolicy || !RECOMMENDED_REFERRER.has(refPolicy)) {
    failures.push(`Weak or missing Referrer-Policy: "${refPolicy || 'none'}"`);
  }

  // 4. Permissions-Policy
  const permPolicy = (headers['permissions-policy'] || '').trim();
  if (!permPolicy || permPolicy.length < 4) {
    failures.push('Missing Permissions-Policy header');
  } else if (/=\s*\*/.test(permPolicy)) {
    failures.push('Weak Permissions-Policy permits wildcard (*) capability');
  }

  // 5. Cross-Origin-Opener-Policy
  const coop = (headers['cross-origin-opener-policy'] || '').toLowerCase().trim();
  if (coop !== 'same-origin' && coop !== 'same-origin-allow-popups') {
    failures.push(`Missing or weak Cross-Origin-Opener-Policy: "${coop || 'none'}"`);
  }

  // 6. Content-Security-Policy
  const cspRaw = headers['content-security-policy'] || '';
  if (!cspRaw) {
    failures.push('Missing Content-Security-Policy header');
  } else {
    const { directives: csp, duplicates } = parseCspWithDuplicates(cspRaw);
    if (duplicates.length > 0) {
      warnings.push(`CSP repeats directives ignored by browsers (first wins): ${duplicates.join(', ')}`);
    }
    for (const required of ['default-src', 'script-src', 'object-src', 'base-uri', 'frame-ancestors']) {
      if (!csp.has(required)) {
        failures.push(`CSP missing required directive: ${required}`);
      }
    }
    const objSrc = (csp.get('object-src') || []).map((v) => v.toLowerCase());
    if (!objSrc.includes("'none'")) {
      failures.push("CSP object-src must be 'none'");
    }
    const frameAnc = (csp.get('frame-ancestors') || []).map((v) => v.toLowerCase());
    if (!frameAnc.includes("'none'") && !frameAnc.includes("'self'")) {
      failures.push("CSP frame-ancestors must restrict framing ('none' or 'self')");
    }
    const isWildcardOrInsecure = (v) =>
      v === '*' ||
      v === 'https:' ||
      v === 'https://*' ||
      v.startsWith('https://*.') ||
      v.startsWith('*.') ||
      v === 'http:' ||
      v.startsWith('http://') ||
      v === 'ws:' ||
      v.startsWith('ws://') ||
      v === 'wss:' ||
      v === 'wss://*' ||
      v.startsWith('wss://*.');

    for (const dir of ['default-src', 'script-src', 'script-src-elem', 'script-src-attr']) {
      if ((dir === 'script-src-elem' || dir === 'script-src-attr') && !csp.has(dir)) {
        continue;
      }
      const vals = (csp.get(dir) || []).map((v) => v.toLowerCase());
      if (vals.some(isWildcardOrInsecure)) {
        failures.push(`CSP ${dir} permits wildcard or insecure http: source`);
      }
      const badKeyword = vals.find((v) => v === "'unsafe-inline'" || v === "'unsafe-eval'" || v === "'unsafe-hashes'");
      if (badKeyword) {
        failures.push(`CSP ${dir} allows ${badKeyword}`);
      }
      const badScheme = vals.find((v) => v === 'data:' || v.startsWith('data:') || v === 'blob:' || v.startsWith('blob:') || v === 'filesystem:' || v.startsWith('filesystem:'));
      if (badScheme) {
        const label = badScheme.startsWith('data:') ? 'data:' : badScheme.startsWith('blob:') ? 'blob:' : 'filesystem:';
        failures.push(`CSP ${dir} allows dangerous ${label} source`);
      }
    }
    const styleVals = (csp.get('style-src') || []).map((v) => v.toLowerCase());
    if (styleVals.some(isWildcardOrInsecure)) {
      failures.push('CSP style-src permits wildcard or insecure http: source');
    }
    if (!allowUnsafeInlineStyles && styleVals.includes("'unsafe-inline'")) {
      warnings.push("CSP style-src includes 'unsafe-inline' (prefer nonces or hashes)");
    }
  }

  // 7. Legacy X-Frame-Options defense-in-depth
  const xfo = (headers['x-frame-options'] || '').toUpperCase().trim();
  if (xfo !== 'DENY' && xfo !== 'SAMEORIGIN') {
    warnings.push('Missing X-Frame-Options (DENY or SAMEORIGIN recommended for older clients)');
  }

  // 8. Optional HTML cache-control verification to prevent stale manifest pointers
  if (requireNoStoreHtml) {
    const ccTokens = (headers['cache-control'] || '')
      .toLowerCase()
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);
    if (!ccTokens.includes('no-store') || ccTokens.includes('public')) {
      failures.push(`HTML entrypoint Cache-Control must include no-store without public (got "${headers['cache-control'] || 'none'}")`);
    }
  }

  const maxChecks = 10;
  const score = Math.max(0, Math.round(((maxChecks - failures.length) / maxChecks) * 100));
  return { ok: failures.length === 0, failures, warnings, score };
}

/**
 * Verify every asset (`file` + `css[]`) referenced in a remote Vite/Laravel build manifest
 * is reachable over HTTP, non-empty, path-safe, and passes SRI digest checks if declared.
 */
export async function verifyAssetManifest(baseUrl, manifestPath = '/build/manifest.json', fetchFn = fetch, options = {}) {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const cleanManifest = manifestPath.startsWith('/') ? manifestPath : `/${manifestPath}`;
  const timeoutMs = Number.isFinite(options.timeoutMs) && options.timeoutMs > 0 ? options.timeoutMs : 10000;
  const manifestRes = await fetchFn(`${cleanBase}${cleanManifest}`, {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!manifestRes.ok) {
    return { ok: false, checked: 0, failures: [`Manifest fetch ${cleanManifest} returned HTTP ${manifestRes.status}`] };
  }
  let manifest;
  try {
    if (typeof manifestRes.text === 'function') {
      manifest = JSON.parse(await manifestRes.text());
    } else {
      manifest = await manifestRes.json();
    }
  } catch (err) {
    return { ok: false, checked: 0, failures: [`Manifest ${cleanManifest} returned invalid JSON: ${err.message}`] };
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    return { ok: false, checked: 0, failures: [`Manifest ${cleanManifest} must be a JSON object`] };
  }
  const { assets, unsafePaths, brokenImports } = collectManifestAssets(manifest);
  const failures = [
    ...unsafePaths.map((bad) => `Unsafe manifest asset path rejected: ${bad}`),
    ...brokenImports,
  ];
  const requireSri = options.requireSri === true;
  let checked = 0;

  for (const item of assets) {
    const assetUrl = `${cleanBase}/${item.file}`;
    const res = await fetchFn(assetUrl, { signal: AbortSignal.timeout(timeoutMs) });
    checked += 1;
    if (!res.ok) {
      failures.push(`Asset ${item.file} returned HTTP ${res.status}`);
      continue;
    }
    if (res.redirected && res.url) {
      try {
        if (new URL(res.url).origin !== new URL(cleanBase).origin) {
          failures.push(`Asset ${item.file} redirected off-origin to ${res.url}`);
          continue;
        }
      } catch {
        // Ignore non-URL mock values
      }
    }
    const contentType = res.headers && typeof res.headers.get === 'function'
      ? (res.headers.get('content-type') || '').toLowerCase()
      : '';
    if (/\.(?:js|mjs|css|woff2?|ttf|wasm|svg|json)$/i.test(item.file) && contentType.includes('text/html')) {
      failures.push(`Asset ${item.file} returned text/html (possible SPA fallback)`);
      continue;
    }
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length === 0) {
      failures.push(`Asset ${item.file} returned 0 bytes`);
      continue;
    }
    if (item.integrity) {
      const sriErr = verifySriDigest(buf, item.integrity, item.file);
      if (sriErr) failures.push(sriErr);
    } else if (requireSri && /\.(?:js|mjs|css)$/i.test(item.file)) {
      failures.push(`Asset ${item.file} is missing required SRI integrity digest`);
    }
  }

  return { ok: failures.length === 0, checked, failures };
}

/**
 * Pre-flight verify a staged local release directory's manifest & SRI hashes before symlink cutover.
 */
export function verifyLocalManifest(releaseDir, manifestRelPath = 'build/manifest.json', options = {}) {
  if (!isSafeManifestAssetPath(manifestRelPath)) {
    return { ok: false, checked: 0, failures: [`Unsafe manifest path rejected: ${manifestRelPath}`] };
  }
  let realRoot;
  try {
    realRoot = realpathSync(releaseDir);
  } catch {
    return { ok: false, checked: 0, failures: [`Release directory does not exist: ${releaseDir}`] };
  }

  const cleanManifest = manifestRelPath.replace(/^\/+/, '');
  const manifestPath = resolve(realRoot, cleanManifest);
  if (!manifestPath.startsWith(realRoot + sep)) {
    return { ok: false, checked: 0, failures: [`Manifest escapes release root: ${manifestRelPath}`] };
  }

  let manifest;
  try {
    const realManifest = realpathSync(manifestPath);
    if (!realManifest.startsWith(realRoot + sep)) {
      return { ok: false, checked: 0, failures: [`Manifest symlink escapes release root: ${manifestRelPath}`] };
    }
    manifest = JSON.parse(readFileSync(realManifest, 'utf8'));
  } catch (err) {
    return { ok: false, checked: 0, failures: [`Unable to load local manifest ${cleanManifest}: ${err.message}`] };
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    return { ok: false, checked: 0, failures: [`Local manifest ${cleanManifest} must be a JSON object`] };
  }

  const { assets, unsafePaths, brokenImports } = collectManifestAssets(manifest);
  const failures = [
    ...unsafePaths.map((bad) => `Unsafe manifest asset path rejected: ${bad}`),
    ...brokenImports,
  ];
  const requireSri = options.requireSri === true;
  let checked = 0;

  for (const item of assets) {
    checked += 1;
    const candidate = resolve(realRoot, item.file);
    if (!candidate.startsWith(realRoot + sep)) {
      failures.push(`Asset ${item.file} escapes release root`);
      continue;
    }
    let realAsset;
    try {
      realAsset = realpathSync(candidate);
    } catch {
      failures.push(`Missing local asset ${item.file}`);
      continue;
    }
    if (!realAsset.startsWith(realRoot + sep)) {
      failures.push(`Asset symlink ${item.file} escapes release root`);
      continue;
    }
    const st = statSync(realAsset);
    if (!st.isFile() || st.size === 0) {
      failures.push(`Asset ${item.file} is empty or not a regular file`);
      continue;
    }
    if (item.integrity) {
      const buf = readFileSync(realAsset);
      const sriErr = verifySriDigest(buf, item.integrity, item.file);
      if (sriErr) failures.push(sriErr);
    } else if (requireSri && /\.(?:js|mjs|css)$/i.test(item.file)) {
      failures.push(`Asset ${item.file} is missing required SRI integrity digest`);
    }
  }

  return { ok: failures.length === 0, checked, failures };
}

/**
 * Compute SHA-384 Subresource Integrity string for a local file buffer or path.
 */
export function computeSriHash(input) {
  const buf = Buffer.isBuffer(input) ? input : readFileSync(input);
  return `sha384-${createHash('sha384').update(buf).digest('base64')}`;
}

function readCliValue(argv, flag) {
  const prefix = `${flag}=`;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i].startsWith(prefix)) return argv[i].slice(prefix.length);
    if (argv[i] === flag && i + 1 < argv.length && !argv[i + 1].startsWith('--')) return argv[i + 1];
  }
  return null;
}

async function runCli(argv) {
  const localDirArg = readCliValue(argv, '--local-dir');
  const urlArg = readCliValue(argv, '--url') || (argv[0] && !argv[0].startsWith('--') ? argv[0] : null);
  const manifestArg = readCliValue(argv, '--manifest');
  const timeoutArg = readCliValue(argv, '--timeout-ms');
  const parsedTimeout = timeoutArg !== null ? Number(timeoutArg) : 10000;
  const timeoutMs = Number.isFinite(parsedTimeout) && parsedTimeout > 0 ? parsedTimeout : 10000;
  const noHsts = argv.includes('--no-hsts');
  const checkHtmlNoStore = argv.includes('--check-no-store');
  const requireSri = argv.includes('--require-sri');

  if (localDirArg) {
    const manifestRel = manifestArg || 'build/manifest.json';
    const result = verifyLocalManifest(localDirArg, manifestRel, { requireSri });
    console.log(JSON.stringify({
      mode: 'local-preflight',
      release_dir: localDirArg,
      manifest: manifestRel,
      ok: result.ok,
      manifest_checked: result.checked,
      manifest_failures: result.failures,
    }, null, 2));
    process.exit(result.ok ? 0 : 1);
  }

  if (!urlArg || !/^https?:\/\//i.test(urlArg)) {
    console.error('Usage: release-header-audit --url=http://127.0.0.1:8080 [--manifest=/build/manifest.json] [--no-hsts] [--check-no-store] [--require-sri] [--timeout-ms=10000] | --local-dir=/var/www/app/releases/v2 [--manifest=build/manifest.json] [--require-sri]');
    process.exit(2);
  }

  const res = await fetch(urlArg, { signal: AbortSignal.timeout(timeoutMs) });
  const headerResult = auditHeaders(res.headers, {
    requireHsts: !noHsts,
    requireNoStoreHtml: checkHtmlNoStore,
  });
  let manifestResult = { ok: true, checked: 0, failures: [] };

  if (manifestArg) {
    const parsed = new URL(urlArg);
    manifestResult = await verifyAssetManifest(parsed.origin, manifestArg, fetch, { timeoutMs, requireSri });
  }

  const ok = res.ok && headerResult.ok && manifestResult.ok;
  console.log(JSON.stringify({
    mode: 'http-gate',
    url: urlArg,
    status: res.status,
    ok,
    score: headerResult.score,
    header_failures: headerResult.failures,
    header_warnings: headerResult.warnings,
    manifest_checked: manifestResult.checked,
    manifest_failures: manifestResult.failures,
  }, null, 2));

  process.exit(ok ? 0 : 1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runCli(process.argv.slice(2)).catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
