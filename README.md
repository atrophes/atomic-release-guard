# atomic-release-guard

Zero-dependency Node.js 22+ + POSIX atomic symlink release manager, HTTP security-header / SRI manifest gate, and `$realpath_root` cutover proxy for PHP/Laravel/Craft CMS and static/SSR web deployments.

## Why It Exists

Common "zero-downtime" deploy scripts still fail in production in four predictable ways:
1. **`ln -sfn` is not atomic:** `ln` unlinks the existing `current` symlink before creating the replacement, creating a transient `ENOENT` window under traffic. `scripts/atomic_release.sh` creates a sibling temp symlink, serializes concurrent deploys via a portable `mkdir` lock (`.deploy.lock` with stale-PID recovery), and uses `mv -Tf` (with POSIX `os.replace` fallback on macOS/BSD) for single-syscall `rename(2)` replacement.
2. **Stale `$document_root` vs `$realpath_root`, dotfile leaks & symlink escapes:** Resolving `current` and canonicalizing the target asset once per request (`resolveReleaseAsset` in `src/release_proxy.js`, mirroring Nginx `$realpath_root`) keeps HTML, fingerprinted assets (`.js`, `.css`, `.woff2`, `.wasm`, `.svg`, `.png`), and PHP-FPM OPcache pinned to a single physical release directory while blocking hidden dotfiles/dotdirs (`/.env`, `/.git/*` -> `403`, allowing `/.well-known/*`), decoding percent-escapes, rejecting null bytes, backslashes, malformed URLs (`400` `Connection: close`), and symlinks that escape the release root (`403 Forbidden`), and hiding internal filesystem paths (`X-Release-Root` opt-in only).
3. **Header & manifest regressions:** `src/header_audit.js` enforces CSP Level 3 first-directive-wins parsing (flagging duplicate directives), anchored `Strict-Transport-Security`, case-insensitive `Content-Security-Policy` checks (rejecting `'unsafe-inline'`, `'unsafe-eval'`, `'unsafe-hashes'`, `*`/`*.`/`https:`/`https://*`/`https://*.`/`ws:`/`wss:`, `http:`/`http://`, `data:`, `blob:`, and `filesystem:` across `default-src`, `script-src`, `script-src-elem`, `script-src-attr`, and `style-src`), `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` (rejecting wildcard `=*`), `Cross-Origin-Opener-Policy`, `Cache-Control: no-store` (without `public`) on HTML, and Vite/Laravel `manifest.json` (`file`, `css[]`, `assets[]`, and `imports`/`dynamicImports` chunk graph) W3C multi-hash `sha256`/`sha384`/`sha512` SRI digests via `timingSafeEqual` (with opt-in `--require-sri` / `AUDIT_REQUIRE_SRI=1`), off-origin redirect guards, plus SPA HTML-fallback detection across JS/CSS/fonts/WASM/SVG/JSON both pre-flight (`--local-dir`) and post-cutover (`--url` with `--timeout-ms`) with automatic rollback preserving both `current` and `previous` and `--rollback` CLI recovery + traversal-safe release-name validation in `atomic_release.sh`.
4. **Unsafe release pruning:** Canonical target comparisons in `atomic_release.sh` guarantee neither the active nor previous release is pruned even when `current` uses relative symlinks.

## Quick Start

```bash
npm test
npm run bench
```

### Pre-Flight Local Manifest & SRI Check (Before Flipping `current`)

```bash
node src/header_audit.js --local-dir=/var/www/app/releases/v2 --manifest=build/manifest.json --require-sri
```

### Post-Cutover Live HTTP Header & Manifest Gate

```bash
node src/header_audit.js --url=https://app.example.com --manifest=/build/manifest.json --check-no-store --require-sri
```

### Instant Rollback to `previous`

```bash
bash scripts/atomic_release.sh /var/www/app --rollback https://app.example.com/healthz src/header_audit.js
```

## Symlink Visibility

The release proxy applies the same hidden-path rules to the requested path and its final target inside the release. For example, if `docs` points to `.private`, both `GET /docs/info.txt` and `HEAD /docs/info.txt` return `403`. Public files under the top-level `.well-known` directory remain accessible, but hidden descendants do not.

## Local Verification

On Node.js v24.4.1, `npm test` passed 14/14 tests. One `npm run bench` loopback run with 12 workers completed 2,400 requests across a release switch in 694.7 ms with 0 errors: 3,455 requests/s, or 289.5 microseconds of elapsed time per request. This is aggregate throughput, not individual request latency.

## License

MIT
