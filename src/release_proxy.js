#!/usr/bin/env node
/**
 * Zero-dependency release server simulating Nginx `$realpath_root` atomic cutovers
 * and strict security header enforcement.
 */

import { createServer } from 'node:http';
import { realpathSync, readFileSync, statSync } from 'node:fs';
import { basename, extname, join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.wasm': 'application/wasm',
  '.txt': 'text/plain; charset=utf-8',
};

export const STRICT_SECURITY_HEADERS = {
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Content-Security-Policy': [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
  ].join('; '),
};

function isInsideRoot(realRoot, targetPath) {
  return targetPath === realRoot || targetPath.startsWith(realRoot + sep);
}

function hasHiddenSegment(relativePath, separator) {
  return relativePath.split(separator).some((seg, idx) => seg.startsWith('.') && !(idx === 0 && seg === '.well-known'));
}

/**
 * Resolve a request path safely inside the pinned physical release directory (`$realpath_root`),
 * decoding percent-escapes, rejecting null bytes, backslashes, and lexical or symlink escapes.
 */
export function resolveReleaseAsset(currentSymlinkPath, reqPath) {
  let decoded;
  try {
    decoded = decodeURIComponent(String(reqPath || '/'));
  } catch {
    return { invalid: true };
  }
  if (decoded.includes('\0') || decoded.includes('\\')) {
    return null;
  }

  // Pin the physical release directory once per request (mirrors Nginx $realpath_root).
  const realRoot = realpathSync(currentSymlinkPath);
  const releaseId = basename(realRoot);
  const cleanRel = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
  if (hasHiddenSegment(cleanRel, '/')) {
    return null;
  }
  const candidate = resolve(realRoot, cleanRel);
  if (!isInsideRoot(realRoot, candidate)) {
    return null;
  }

  let realFile;
  try {
    realFile = realpathSync(candidate);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { realRoot, releaseId, filePath: candidate, missing: true };
    }
    throw err;
  }

  // A public symlink can still point to a hidden file within the release.
  if (realFile !== candidate && (!isInsideRoot(realRoot, realFile) || hasHiddenSegment(relative(realRoot, realFile), sep))) {
    return null;
  }
  const st = statSync(realFile);
  if (!st.isFile()) {
    return { realRoot, releaseId, filePath: realFile, missing: true };
  }
  return { realRoot, releaseId, filePath: realFile, missing: false };
}

/**
 * Create an HTTP server backed by an atomic `current` symlink.
 */
export function createReleaseServer(options) {
  const currentPath = resolve(options.currentPath);
  const extraHeaders = options.headers || STRICT_SECURITY_HEADERS;
  const exposeReleaseRoot = options.exposeReleaseRoot === true;
  const metrics = {
    requestsTotal: 0,
    asset404Total: 0,
    forbiddenTotal: 0,
    badRequestTotal: 0,
    healthFailuresTotal: 0,
  };

  const server = createServer((req, res) => {
    const method = (req.method || 'GET').toUpperCase();
    metrics.requestsTotal += 1;

    let url;
    try {
      const rawUrl = req.url || '/';
      if (/^\/\/|^[a-z][a-z0-9+.-]*:/i.test(rawUrl)) {
        throw new Error('absolute_or_protocol_relative_url');
      }
      url = new URL(rawUrl, 'http://127.0.0.1');
    } catch {
      metrics.badRequestTotal += 1;
      res.writeHead(400, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store',
        Connection: 'close',
        ...extraHeaders,
      });
      res.end(method === 'HEAD' ? undefined : 'Bad Request');
      return;
    }

    if (method !== 'GET' && method !== 'HEAD') {
      res.writeHead(405, {
        'Content-Type': 'text/plain; charset=utf-8',
        Allow: 'GET, HEAD',
        'Cache-Control': 'no-store',
        ...extraHeaders,
      });
      res.end('Method Not Allowed');
      return;
    }

    if (url.pathname === '/metrics') {
      const body = [
        '# HELP release_proxy_requests_total Total HTTP requests served',
        '# TYPE release_proxy_requests_total counter',
        `release_proxy_requests_total ${metrics.requestsTotal}`,
        '# HELP release_proxy_asset_404_total Missing release files',
        '# TYPE release_proxy_asset_404_total counter',
        `release_proxy_asset_404_total ${metrics.asset404Total}`,
        '# HELP release_proxy_forbidden_total Blocked path or symlink escape attempts',
        '# TYPE release_proxy_forbidden_total counter',
        `release_proxy_forbidden_total ${metrics.forbiddenTotal}`,
        '# HELP release_proxy_bad_request_total Rejected malformed URL requests',
        '# TYPE release_proxy_bad_request_total counter',
        `release_proxy_bad_request_total ${metrics.badRequestTotal}`,
        '# HELP release_proxy_health_failures_total Failed /healthz checks',
        '# TYPE release_proxy_health_failures_total counter',
        `release_proxy_health_failures_total ${metrics.healthFailuresTotal}`,
        '',
      ].join('\n');
      res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4', 'Cache-Control': 'no-store', ...extraHeaders });
      res.end(method === 'HEAD' ? undefined : body);
      return;
    }

    let resolved;
    try {
      resolved = resolveReleaseAsset(currentPath, url.pathname === '/healthz' ? '/healthz.json' : url.pathname);
    } catch {
      metrics.healthFailuresTotal += 1;
      res.writeHead(503, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...extraHeaders });
      res.end(method === 'HEAD' ? undefined : JSON.stringify({ ok: false, error: 'release_unavailable' }));
      return;
    }

    if (!resolved) {
      metrics.forbiddenTotal += 1;
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders });
      res.end(method === 'HEAD' ? undefined : 'Forbidden');
      return;
    }

    if (resolved.invalid) {
      metrics.badRequestTotal += 1;
      res.writeHead(400, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store',
        Connection: 'close',
        ...extraHeaders,
      });
      res.end(method === 'HEAD' ? undefined : 'Bad Request');
      return;
    }

    if (resolved.missing) {
      if (url.pathname === '/healthz') metrics.healthFailuresTotal += 1;
      else metrics.asset404Total += 1;
      res.writeHead(404, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Release-Id': resolved.releaseId,
        ...extraHeaders,
      });
      res.end(method === 'HEAD' ? undefined : 'Not Found');
      return;
    }

    try {
      const st = statSync(resolved.filePath);
      if (!st.isFile()) throw new Error('not a file');
      const data = method === 'HEAD' ? null : readFileSync(resolved.filePath);
      const ext = extname(resolved.filePath);
      const isImmutable = url.pathname.startsWith('/build/') && ext !== '.json';
      const cacheControl = isImmutable ? 'public, max-age=31536000, immutable' : 'no-store';
      const headers = {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Content-Length': String(st.size),
        'Cache-Control': cacheControl,
        'X-Release-Id': resolved.releaseId,
        ...extraHeaders,
      };
      if (exposeReleaseRoot) {
        headers['X-Release-Root'] = resolved.realRoot;
      }
      res.writeHead(200, headers);
      res.end(data || undefined);
    } catch {
      if (url.pathname === '/healthz') metrics.healthFailuresTotal += 1;
      else metrics.asset404Total += 1;
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders });
      res.end(method === 'HEAD' ? undefined : 'Not Found');
    }
  });

  server.requestTimeout = options.requestTimeoutMs ?? 15000;
  server.headersTimeout = options.headersTimeoutMs ?? 10000;
  server.keepAliveTimeout = options.keepAliveTimeoutMs ?? 5000;

  return { server, metrics };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const currentPath = process.env.RELEASE_CURRENT_DIR || join(process.cwd(), 'current');
  const port = Number(process.env.PORT || 8090);
  const { server } = createReleaseServer({ currentPath });
  server.listen(port, '127.0.0.1', () => {
    console.log(JSON.stringify({ status: 'listening', port, currentPath }));
  });
}
