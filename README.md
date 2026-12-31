# atomic-release-guard

Zero-dependency Node.js 22+ + POSIX atomic symlink release manager, HTTP security-header / SRI manifest gate, and `$realpath_root` cutover proxy for PHP/Laravel/Craft CMS and static/SSR web deployments.

## Why It Exists

Common "zero-downtime" deploy scripts still fail in production in four predictable ways:
1. **`ln -sfn` is not atomic:** `ln` unlinks the existing `current` symlink before creating the replacement, creating a transient `ENOENT` window under traffic. `scripts/atomic_release.sh` creates a sibling temp symlink, serializes concurrent deploys via a portable `mkdir` lock (`.deploy.lock` with stale-PID recovery), and uses `mv -Tf` (with POSIX `os.replace` fallback on macOS/BSD) for single-syscall `rename(2)` replacement.
2. **Stale `$document_root` vs `$realpath_root` & symlink escapes:** Resolving `current` and canonicalizing the target asset once per request (`resolveReleaseAsset` in `src/release_proxy.js`, mirroring Nginx `$realpath_root`) keeps HTML, fingerprinted assets, and PHP-FPM OPcache pinned to a single physical release directory while rejecting symlinks that escape the release root (`403 Forbidden`).
3. **Header & manifest regressions:** `src/header_audit.js` verifies `Strict-Transport-Security`, strict `Content-Security-Policy` (rejecting `unsafe-inline`, `unsafe-eval`, `*`, `http:`, `data:`, and `blob:` script sources), `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cache-Control: no-store` on HTML, and Vite/Laravel `manifest.json` (`file` + `css[]`) `sha256`/`sha384`/`sha512` SRI digests both pre-flight (`--local-dir`) and post-cutover (`--url`) with automatic rollback in `atomic_release.sh`.
4. **Unsafe release pruning:** Canonical target comparisons in `atomic_release.sh` guarantee neither the active nor previous release is pruned even when `current` uses relative symlinks.

## Quick Start

```bash
npm test
npm run bench
```

### Pre-Flight Local Manifest & SRI Check (Before Flipping `current`)

```bash
node src/header_audit.js --local-dir=/var/www/app/releases/v2 --manifest=build/manifest.json
```

### Post-Cutover Live HTTP Header & Manifest Gate

```bash
node src/header_audit.js --url=https://app.example.com --manifest=/build/manifest.json --check-no-store
```

## License

MIT
