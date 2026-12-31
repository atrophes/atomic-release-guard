import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
const execFileAsync = promisify(execFile);
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { computeSriHash } from './src/header_audit.js';
import { createReleaseServer } from './src/release_proxy.js';

const workspace = mkdtempSync(join(tmpdir(), 'arg-bench-'));

function seedRelease(name, tag) {
  const dir = join(workspace, 'releases', name);
  mkdirSync(join(dir, 'build'), { recursive: true });
  const js = `console.log("${tag}");\n`;
  writeFileSync(join(dir, `build/app-${tag}.js`), js);
  writeFileSync(join(dir, 'index.html'), `<!doctype html><html><body>${tag}</body></html>\n`);
  writeFileSync(
    join(dir, 'build/manifest.json'),
    JSON.stringify({ 'app.js': { file: `build/app-${tag}.js`, integrity: computeSriHash(Buffer.from(js)) } }),
  );
}

try {
  seedRelease('rel-a', 'a');
  seedRelease('rel-b', 'b');
  execFileSync('bash', ['scripts/atomic_release.sh', workspace, 'rel-a'], { stdio: 'pipe' });

  const { server } = createReleaseServer({ currentPath: join(workspace, 'current') });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const totalRequests = 2400;
  const concurrency = 12;
  let completed = 0;
  let errors = 0;
  let swapped = false;
  const start = performance.now();

  async function worker() {
    while (true) {
      const idx = completed;
      if (idx >= totalRequests) break;
      completed += 1;
      if (!swapped && idx === 1200) {
        swapped = true;
        await execFileAsync('bash', ['scripts/atomic_release.sh', workspace, 'rel-b']);
      }
      const res = await fetch(`${baseUrl}/`);
      if (!res.ok) errors += 1;
      await res.text();
    }
  }

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  const elapsedMs = performance.now() - start;
  const rps = Math.round((totalRequests / elapsedMs) * 1000);
  const usPerReq = ((elapsedMs * 1000) / totalRequests).toFixed(1);

  console.log(JSON.stringify({
    total_requests: totalRequests,
    concurrency,
    errors,
    elapsed_ms: Number(elapsedMs.toFixed(1)),
    req_per_sec: rps,
    avg_us_per_req: Number(usPerReq),
  }));

  server.closeAllConnections();
  server.close();
} finally {
  rmSync(workspace, { recursive: true, force: true });
}
