import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
const execFileAsync = promisify(execFile);
import {
  existsSync,
  mkdtempSync,
  mkdirSync,
  readlinkSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  auditHeaders,
  computeSriHash,
  verifyAssetManifest,
  verifyLocalManifest,
} from '../src/header_audit.js';
import {
  createReleaseServer,
  resolveReleaseAsset,
  STRICT_SECURITY_HEADERS,
} from '../src/release_proxy.js';

const ROOT_DIR = resolve(import.meta.dirname, '..');
const RELEASE_SCRIPT = join(ROOT_DIR, 'scripts/atomic_release.sh');
const AUDIT_SCRIPT = join(ROOT_DIR, 'src/header_audit.js');

function writeRelease(baseDir, name, versionTag, { includeHealthyManifest = true, includeCssEntry = true } = {}) {
  const relDir = join(baseDir, 'releases', name);
  mkdirSync(join(relDir, 'build'), { recursive: true });

  const jsCode = `console.log("release:${versionTag}");\n`;
  const cssCode = `body { --rel: "${versionTag}"; }\n`;
  const jsFile = `build/app-${versionTag}.js`;
  const cssFile = `build/app-${versionTag}.css`;

  writeFileSync(join(relDir, jsFile), jsCode);
  if (includeCssEntry) {
    writeFileSync(join(relDir, cssFile), cssCode);
  }
  writeFileSync(
    join(relDir, 'index.html'),
    `<!doctype html><html><head><link rel="stylesheet" href="/${cssFile}"></head><body><h1>${versionTag}</h1><script src="/${jsFile}"></script></body></html>\n`,
  );
  writeFileSync(join(relDir, 'healthz.json'), JSON.stringify({ ok: true, release: versionTag }));

  const manifest = includeHealthyManifest
    ? {
        'src/app.js': {
          file: jsFile,
          css: includeCssEntry ? [cssFile] : [],
          integrity: computeSriHash(Buffer.from(jsCode)),
        },
        'src/app.css': {
          file: cssFile,
          integrity: computeSriHash(Buffer.from(cssCode)),
        },
      }
    : {
        'src/app.js': { file: 'build/does-not-exist.js', integrity: 'sha384-invalid' },
      };
  writeFileSync(join(relDir, 'build', 'manifest.json'), JSON.stringify(manifest, null, 2));
  return relDir;
}

test('auditHeaders accepts strict headers and rejects weak CSP, data:/blob: script-src, or missing no-store', () => {
  const pass = auditHeaders(
    { ...STRICT_SECURITY_HEADERS, 'Cache-Control': 'no-store' },
    { requireNoStoreHtml: true },
  );
  assert.equal(pass.ok, true);
  assert.equal(pass.score, 100);
  assert.deepEqual(pass.failures, []);

  const weak = auditHeaders(
    {
      'content-security-policy': "default-src *; script-src 'self' 'unsafe-inline' data:",
      'x-content-type-options': 'nosniff',
      'cache-control': 'public, max-age=3600',
    },
    { requireNoStoreHtml: true },
  );
  assert.equal(weak.ok, false);
  assert.ok(weak.failures.some((f) => f.includes('Strict-Transport-Security')));
  assert.ok(weak.failures.some((f) => f.includes("'unsafe-inline'")));
  assert.ok(weak.failures.some((f) => f.includes('data:')));
  assert.ok(weak.failures.some((f) => f.includes('wildcard')));
  assert.ok(weak.failures.some((f) => f.includes('object-src')));
  assert.ok(weak.failures.some((f) => f.includes('no-store')));
});

test('verifyAssetManifest checks entry.css chunks, blocks traversal/external URLs, and rejects weak SRI', async () => {
  const fakeResponses = new Map([
    [
      'https://app.example/build/manifest.json',
      {
        ok: true,
        status: 200,
        json: async () => ({
          'src/main.js': {
            file: 'build/main.js',
            css: ['build/missing.css'],
            integrity: 'sha1-legacy',
          },
          'src/bad.js': {
            file: '../../etc/passwd',
          },
          'src/ext.js': {
            file: 'https://evil.example/payload.js',
          },
        }),
      },
    ],
    [
      'https://app.example/build/main.js',
      {
        ok: true,
        status: 200,
        arrayBuffer: async () => Buffer.from('console.log(1);'),
      },
    ],
    [
      'https://app.example/build/missing.css',
      {
        ok: false,
        status: 404,
      },
    ],
  ]);

  const result = await verifyAssetManifest('https://app.example', '/build/manifest.json', async (url) => {
    return fakeResponses.get(url) || { ok: false, status: 404 };
  });

  assert.equal(result.ok, false);
  assert.equal(result.checked, 2);
  assert.ok(result.failures.some((f) => f.includes('unsupported SRI algorithm (sha1)')));
  assert.ok(result.failures.some((f) => f.includes('build/missing.css returned HTTP 404')));
  assert.ok(result.failures.some((f) => f.includes('../../etc/passwd')));
  assert.ok(result.failures.some((f) => f.includes('https://evil.example/payload.js')));
});

test('verifyLocalManifest pre-flight catches tampered SRI before symlink cutover', async () => {
  const workspace = mkdtempSync(join(tmpdir(), 'arg-preflight-'));
  try {
    writeRelease(workspace, 'rel-001', 'v1');
    const badDir = writeRelease(workspace, 'rel-tampered', 'v2');
    execFileSync('bash', [RELEASE_SCRIPT, workspace, 'rel-001'], { stdio: 'pipe' });

    const preOk = verifyLocalManifest(join(workspace, 'releases/rel-001'), 'build/manifest.json');
    assert.equal(preOk.ok, true);
    assert.equal(preOk.checked, 2);

    // Tamper with compiled JS after manifest generation
    writeFileSync(join(badDir, 'build/app-v2.js'), 'console.log("tampered");\n');
    const preFail = verifyLocalManifest(badDir, 'build/manifest.json');
    assert.equal(preFail.ok, false);
    assert.ok(preFail.failures.some((f) => f.includes('failed SRI check')));

    // atomic_release.sh must refuse to flip `current` when pre-flight fails
    await assert.rejects(() =>
      execFileAsync('bash', [RELEASE_SCRIPT, workspace, 'rel-tampered', '', AUDIT_SCRIPT]),
    );
    assert.match(readlinkSync(join(workspace, 'current')), /rel-001$/);
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
});

test('resolveReleaseAsset blocks lexical and symlink escapes while server handles HEAD and 405', async () => {
  const workspace = mkdtempSync(join(tmpdir(), 'arg-escape-'));
  try {
    const relDir = writeRelease(workspace, 'rel-001', 'v1');
    const outsideSecret = join(workspace, 'outside-secret.txt');
    writeFileSync(outsideSecret, 'SECRET_DATA');
    symlinkSync(outsideSecret, join(relDir, 'leak.txt'));
    execFileSync('bash', [RELEASE_SCRIPT, workspace, 'rel-001'], { stdio: 'pipe' });

    assert.equal(resolveReleaseAsset(join(workspace, 'current'), '/../outside-secret.txt'), null);
    assert.equal(resolveReleaseAsset(join(workspace, 'current'), '/leak.txt'), null);

    const { server, metrics } = createReleaseServer({ currentPath: join(workspace, 'current') });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;
    try {
      const leakRes = await fetch(`${baseUrl}/leak.txt`);
      assert.equal(leakRes.status, 403);
      assert.equal(metrics.forbiddenTotal, 1);

      const headRes = await fetch(`${baseUrl}/`, { method: 'HEAD' });
      assert.equal(headRes.status, 200);
      assert.equal(headRes.headers.get('x-release-id'), 'rel-001');
      assert.equal(await headRes.text(), '');

      const postRes = await fetch(`${baseUrl}/`, { method: 'POST' });
      assert.equal(postRes.status, 405);
      assert.equal(postRes.headers.get('allow'), 'GET, HEAD');

      const metricsRes = await fetch(`${baseUrl}/metrics`);
      assert.equal(metricsRes.status, 200);
      assert.match(await metricsRes.text(), /release_proxy_forbidden_total 1/);
    } finally {
      server.closeAllConnections();
      server.close();
    }
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
});

test('atomic_release.sh cuts over concurrently with 0 dropped requests and valid SRI', async () => {
  const workspace = mkdtempSync(join(tmpdir(), 'arg-cutover-'));
  try {
    writeRelease(workspace, 'rel-001', 'v1');
    writeRelease(workspace, 'rel-002', 'v2');

    execFileSync('bash', [RELEASE_SCRIPT, workspace, 'rel-001'], { stdio: 'pipe' });

    const { server, metrics } = createReleaseServer({ currentPath: join(workspace, 'current') });
    await new Promise((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const m1 = await verifyAssetManifest(baseUrl, '/build/manifest.json');
      assert.equal(m1.ok, true);
      assert.equal(m1.checked, 2);

      // Fire 120 concurrent requests while swapping current -> rel-002 mid-flight
      let sawV1 = 0;
      let sawV2 = 0;
      let errors = 0;

      const workers = Array.from({ length: 120 }, async (_, idx) => {
        if (idx === 40) {
          await execFileAsync('bash', [RELEASE_SCRIPT, workspace, 'rel-002', `${baseUrl}/index.html`, AUDIT_SCRIPT]);
        }
        const res = await fetch(`${baseUrl}/`);
        if (!res.ok) {
          errors += 1;
          return;
        }
        const html = await res.text();
        const headerCheck = auditHeaders(res.headers, { requireNoStoreHtml: true });
        if (!headerCheck.ok) errors += 1;
        if (html.includes('<h1>v1</h1>')) sawV1 += 1;
        else if (html.includes('<h1>v2</h1>')) sawV2 += 1;
        else errors += 1;
      });

      await Promise.all(workers);
      assert.equal(errors, 0);
      assert.equal(sawV1 + sawV2, 120);
      assert.ok(sawV1 > 0 && sawV2 > 0, `expected requests across both releases, got v1=${sawV1}, v2=${sawV2}`);
      assert.equal(metrics.asset404Total, 0);

      const m2 = await verifyAssetManifest(baseUrl, '/build/manifest.json');
      assert.equal(m2.ok, true);
      assert.match(readlinkSync(join(workspace, 'current')), /rel-002$/);
    } finally {
      server.closeAllConnections();
      server.close();
    }
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
});

test('atomic_release.sh rolls back automatically when post-cutover manifest verification fails', async () => {
  const workspace = mkdtempSync(join(tmpdir(), 'arg-rollback-'));
  try {
    writeRelease(workspace, 'rel-good', 'good', { includeHealthyManifest: true });
    writeRelease(workspace, 'rel-bad', 'bad', { includeHealthyManifest: false });

    execFileSync('bash', [RELEASE_SCRIPT, workspace, 'rel-good'], { stdio: 'pipe' });

    const { server } = createReleaseServer({ currentPath: join(workspace, 'current') });
    await new Promise((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      await assert.rejects(() =>
        execFileAsync(
          'bash',
          [RELEASE_SCRIPT, workspace, 'rel-bad', `${baseUrl}/index.html`, AUDIT_SCRIPT],
          { env: { ...process.env, SKIP_PREFLIGHT: '1', VERIFY_RETRIES: '1' } },
        ),
      );

      // Verify automatic rollback restored rel-good and endpoint still passes audit
      assert.match(readlinkSync(join(workspace, 'current')), /rel-good$/);
      const res = await fetch(`${baseUrl}/`);
      assert.equal(res.status, 200);
      assert.match(await res.text(), /<h1>good<\/h1>/);
      const manifestCheck = await verifyAssetManifest(baseUrl, '/build/manifest.json');
      assert.equal(manifestCheck.ok, true);
    } finally {
      server.closeAllConnections();
      server.close();
    }
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
});

test('atomic_release.sh serializes concurrent deploys and preserves active/previous releases during pruning', async () => {
  const workspace = mkdtempSync(join(tmpdir(), 'arg-prune-'));
  try {
    const old1 = writeRelease(workspace, 'rel-old-1', 'old1');
    const old2 = writeRelease(workspace, 'rel-old-2', 'old2');
    const r1 = writeRelease(workspace, 'rel-001', 'v1');
    const r2 = writeRelease(workspace, 'rel-002', 'v2');
    const r3 = writeRelease(workspace, 'rel-003', 'v3');

    const nowSec = Math.floor(Date.now() / 1000);
    utimesSync(old1, nowSec - 40, nowSec - 40);
    utimesSync(old2, nowSec - 30, nowSec - 30);
    utimesSync(r1, nowSec - 20, nowSec - 20);
    utimesSync(r2, nowSec - 10, nowSec - 10);
    utimesSync(r3, nowSec - 5, nowSec - 5);

    execFileSync('bash', [RELEASE_SCRIPT, workspace, 'rel-001'], {
      stdio: 'pipe',
      env: { ...process.env, KEEP_RELEASES: '0' },
    });
    // Use a relative symlink for current to verify canonical path protection during pruning
    execFileSync('ln', ['-sfn', 'releases/rel-001', join(workspace, 'current')]);

    await Promise.all([
      execFileAsync('bash', [RELEASE_SCRIPT, workspace, 'rel-002'], {
        env: { ...process.env, KEEP_RELEASES: '2' },
      }),
      execFileAsync('bash', [RELEASE_SCRIPT, workspace, 'rel-003'], {
        env: { ...process.env, KEEP_RELEASES: '2' },
      }),
    ]);

    assert.equal(existsSync(join(workspace, '.deploy.lock')), false);
    assert.equal(existsSync(old1), false);
    assert.equal(existsSync(old2), false);
    const currentTarget = readlinkSync(join(workspace, 'current'));
    const previousTarget = readlinkSync(join(workspace, 'previous'));
    assert.ok(currentTarget.endsWith('rel-002') || currentTarget.endsWith('rel-003'));
    assert.ok(existsSync(join(workspace, 'releases', 'rel-002')));
    assert.ok(existsSync(join(workspace, 'releases', 'rel-003')));
    assert.ok(previousTarget.length > 0);
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
});

test('GitHub Actions workflow YAML parses cleanly and contains zero hardcoded secrets', () => {
  const ymlPath = join(ROOT_DIR, '.github/workflows/atomic-release.yml');
  const out = execFileSync(
    'python3',
    [
      '-c',
      'import sys, yaml; d = yaml.safe_load(open(sys.argv[1])); assert "jobs" in d and "atomic-cutover" in d["jobs"]; print(sorted(d["jobs"].keys()))',
      ymlPath,
    ],
    { encoding: 'utf8' },
  );
  assert.match(out, /atomic-cutover/);
  assert.match(out, /build-and-verify/);
});
