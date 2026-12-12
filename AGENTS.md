# AGENTS.md

## Project Purpose

`tech_scan` is a Python CLI for bug bounty technology triage. It reads domains or URLs from stdin, fetches each site, detects familiar web technologies, and prints either human-readable output or JSON Lines.

Current detection scope is intentionally focused on four dimensions:

- `cdn_waf_server`
- `frontend_framework`
- `backend_framework`
- `cms`

Do not expand into analytics, payment, auth, or ads unless the user explicitly asks.

This is early-stage software. Prefer clean internal design over backward compatibility by default, including breaking Python import compatibility, cache schema compatibility, or CLI behavior when it materially simplifies the project. When doing so, explicitly tell the user what compatibility is being broken and why.

When performing actions avoid finding workaround to the sandbox, just ask for permission instead. Never override `UV_CACHE_DIR` (for example pointing it to `/tmp`) to work around sandbox cache-directory restrictions; use the default `uv` cache and ask for permission to run outside the sandbox when needed. For commands expected to modify protected repository/tool state (such as `git` writes or `uv` operations that touch the cache/environment), request running outside the sandbox on the first attempt rather than trying inside the sandbox first.

## CLI Behavior

Common commands:

```bash
uv tool install .
echo 'https://example.com' | uv run -m tech_scan scan
echo 'https://example.com' | uv run -m tech_scan scan --mode requests --output jsonl
echo 'https://example.com' | CHROMIUM_PATH=/usr/bin/chromium uv run -m tech_scan scan --mode browser
echo 'https://example.com' | uv run -m tech_scan scan --mode auto --verbosity 1
echo 'https://example.com' | uv run -m tech_scan scan --cache only
echo 'https://example.com' | uv run -m tech_scan scan --cache refresh
uv run -m tech_scan scan --skip-cached < domains.txt
echo 'https://example.com' | uv run -m tech_scan scan --mode browser --concurrency 4 --timeout 10
echo 'https://example.com' | uv run -m tech_scan scan --sanity-timeout 0.5
echo 'https://example.com' | uv run -m tech_scan scan --proxy http://127.0.0.1:8080 --ca-bundle ~/.mitmproxy/mitmproxy-ca-cert.pem
echo 'https://example.com' | uv run -m tech_scan scan --proxy socks5h://127.0.0.1:1080 --insecure
uv run -m tech_scan scan --provider wappalyzergo < domains.txt
uv run -m tech_scan cache dump --output jsonl
uv run -m tech_scan cache dump --provider all --mode requests
tech-scan playwright install chromium
tech-scan playwright install-deps chromium
tech-scan doctor
tech-scan doctor --url https://example.com
```

Subcommands:

- `scan`: reads targets from stdin and runs the scan pipeline. Default `--cache-ttl` is `604800` seconds (7 days); `--cache-ttl 0` (or a negative value) ignores TTL and always uses existing cached rows.
- `cache dump`: no-network, no-stdin command that opens `--db` read-only, streams all cached rows for the current `FETCH_PROFILE_VERSION` in storage (`rowid ASC`) order (ignoring proxy and TLS identity), recomputes provider findings, and emits `human` or `jsonl` output. Supports `--mode all|requests|browser` (default `all`), `--cache-ttl` (default `0`), and `--concurrency` (default `1`; values `> 1` parallelize across `spawn` worker processes reading rowid chunks and emit results in completion order). Does not create a DB file if `--db` does not exist.
- `playwright`: passes all remaining arguments directly to the bundled Playwright CLI inside `tech-scan`'s Python environment (for example `tech-scan playwright install chromium`, `tech-scan playwright install-deps chromium`, or `tech-scan playwright --help`). This ensures `uv tool` installs can manage Playwright browsers using the exact pinned Playwright version.
- `doctor`: checks Python, Playwright driver availability, Chromium resolution, vendored uBO Lite archive extraction, and runs a live browser launch + page visit check against a built-in local `127.0.0.1` test server (verifying JS execution) or an optional `--url`. Supports `--no-browser-extension`, `--proxy`, `--ca-bundle`, `--insecure`, `--timeout`, `--verbosity`, and `--output human|jsonl`. Exits `0` on success and `1` on failure.

Fetch modes (`scan`):

- `requests`: browser-like HTTP request headers, no JavaScript execution.
- `browser`: Playwright Chromium rendering. Browser concurrency should use the async Playwright path, not shared sync Playwright objects across threads.
- `auto`: requests first, browser only for likely missed content: request errors, `401`/`403`/`429`/`503`, no useful response, explicit JavaScript-required text, or sparse SPA shells with no useful findings.

Cache policies:

- `--cache use`: default. Use cache hits, otherwise run sanity/fetch and write cacheable observations.
- `--cache refresh`: skip cache lookup, run sanity/fetch, and rewrite/drop according to cache policy.
- `--cache only`: no-network mode. It performs detection only from existing cached fetch observations, reports a clean cache-miss error for uncached inputs, and must not run sanity checks, requests fetching, browser fetching, or cache writes.
- `--cache off`: disable cache lookup and cache writes; always perform live scan work.
- `--skip-cached`: orthogonal flag on `scan`. Whenever a target hits the cache under the active `--cache` policy, skip observation deserialization, provider detection, and stdout output (logging `cache skip` at `--verbosity 3`). Useful for resuming an interrupted `scan` over a target list.

Cached `auto` scans must not create new network observations. If cached requests data triggers browser fallback, use cached browser data when present; if browser cache is missing, keep the cached requests result and add a non-scoring `browser_fallback_skipped` observation. Use `--cache refresh` or `--cache off` to perform live fetch work and fill or bypass missing cache entries.

The default per-target timeout is `10` seconds unless the CLI code says otherwise. If changing timeout semantics, update this file, CLI help, tests, and smoke commands together.

Output modes:

- `human`: default, multi-line colorized output.
- `jsonl`: one stable JSON object per scanned URL. Bare domains scan both HTTP and HTTPS and therefore emit two objects.

Human output must include all fields present in JSONL.

Raw observations:

- Results may include top-level `observations`, currently non-scoring raw header context for signature-relevant headers such as `Server`, `X-Powered-By`, `Via`, CDN/WAF headers, and selected platform/cache headers.
- Observations are not technologies, findings, confidence, or evidence. They must not affect provider scoring or summaries.
- Suppress a raw header observation when the same exact `Header: value` string is already used as source-backed finding evidence.

Diagnostics:

- `--verbosity 0`: default, short error messages only.
- `--verbosity 1`: adds fetcher-switch reasons and redirect traces on stderr.
- `--verbosity 2`: includes stack traces for live top-level fetch failures and stderr exception diagnostics.
- `--verbosity 3`: adds detailed cache, fetch, browser, resource, provider, and timing logs on stderr.
- Keep verbose diagnostics on stderr so JSONL stdout remains one machine-readable object per scanned URL.

## Architecture And Compatibility

- `tech_scan/cli.py`: argparse setup, stdin/stdout handling, validation, subcommand dispatch, and process exit codes.
- `tech_scan/doctor.py`: bundled Playwright CLI passthrough (`tech-scan playwright`) and environment/live-browser health check (`tech-scan doctor`).
- `tech_scan/scheduler.py`: concurrency, async browser pool lifecycle, result printing order, and Ctrl-C/SIGINT cancellation behavior.
- `tech_scan/scanner.py`: per-target scan orchestration for target expansion, scan strategy, auto browser fallback, provider execution, observations, and result assembly.
- `tech_scan/fetch_pipeline.py`: cache lookup/write, sanity checks, fetcher execution, cache-only resolution, and redirect alias writes.
- `tech_scan/cli_config.py`: CLI-derived TLS, CA bundle, Chromium, and cache identity helpers.
- `tech_scan/fetchers/`: requests fetcher, browser fetcher, headers, resource capture, and auto browser fallback heuristic.
- `tech_scan/cache.py`: SQLite cache store and cacheability policy for fetched observations.
- `tech_scan/providers/`: builtin rules and vendored `wappalyzergo` fingerprints.
- `tech_scan/providers/signals.py`: shared per-fetch detection signals. It parses primary HTML once with `selectolax`, exposes meta/script/url/DOM views, and is reused across providers for one scan result.
- `tech_scan/providers/regex_compile.py`: provider regex wrapper. It lazily compiles single patterns with RE2 when possible (`compile_regex()`), provides single-pass multi-pattern `re2.Set` scanning (`RegexSetMatcher`) for HTML and JS bodies/URLs, falls back to Python `re`, exposes conservative required-literal `may_match()` prechecks, and keeps regex `search()` authoritative.
- `tech_scan/providers/wappalyzer_engine.py`: internal Wappalyzer fingerprint engine used by the vendored `wappalyzergo` provider; not a public provider. It precompiles fingerprints, indexes cheap signals, supports static DOM checks through `selectolax`, and gates script-body checks through matched `scriptSrc` resources where available.
- `tech_scan/output.py`: human and JSONL output formatting.
- `tech_scan/models.py`: fetch observations, resolved observations, scan results, findings, and output cache metadata.
- `tech_scan/normalize.py`: target expansion from stdin input into concrete HTTP/HTTPS URL candidates.
- `tech_scan/html_extract.py`: shared lightweight HTML extraction for scripts, meta tags, and URL-bearing attributes.
- `tech_scan/url_policy.py`: shared same-host, same-site, and redirect URL helpers.

Compatibility guidance:

- Prefer deleting compatibility shims instead of preserving stale internal APIs. This is early-stage software, so default to clean breaking changes when they keep the code easier to maintain, but explicitly notify the user about those breaks.
- Do not add public imports for internal helpers in package `__init__.py` files.
- Breaking cache schema/profile compatibility is acceptable; bump `FETCH_PROFILE_VERSION` directly and do not add migrations unless explicitly requested.
- Breaking CLI behavior is acceptable when it improves scanner correctness or throughput, but mention it clearly in the final response and tests.

## Fetching And Cache Rules

The cache stores fetched resource observations, not provider results. Provider findings are recomputed from cached resources so the same response can be reused across provider sets.

Cache keys should depend on fetch identity:

- normalized target
- fetch source (`requests` or `browser`)
- proxy identity
- TLS trust identity (`--ca-bundle` or `--insecure`)
- fetch profile version

Do not key cache rows by provider set.

Cache schema compatibility is intentionally tied to `FETCH_PROFILE_VERSION`. When the cache schema changes, bump the profile version directly; do not add migration/backfill code unless explicitly requested. Old cache DBs may require deletion or a new `--db` path.

Fetch observations use one JSON cache record per fetch key:

- `fetch_records` identifies the concrete target, fetch source, proxy, identity, and profile version.
- `observation_json` stores the full fetched observation, including primary document, resources, browser globals, script URLs, headers, cookies, body, and error.
- Same-host redirect aliases write duplicate cache records for the alias target using the same observation JSON.

Output includes `scan_mode`, `fetch_mode`, and a nested `cache` object with `policy`, `lookup`, `write`, `reason`, `created_at`, and `updated_at`. Do not reintroduce old top-level cache fields such as `cached`, `cache_lookup`, `cache_stored`, `cache_reason`, `cache_created_at`, or `cache_updated_at`.

Requests mode fetches directly visible `<script src>` resources and links them to the document resource. Third-party scripts are allowed unless blocked by vendored EasyList/EasyPrivacy rules. Keep script fetching bounded and make script failures non-fatal to the main document fetch.

EasyList/EasyPrivacy filtering is a lightweight script URL filter, not a full browser-grade adblock engine. Keep it lazy: do not eagerly compile the full rule set. The adblock hot path checks many simple patterns against tiny URL strings, so prefer adblock-specific literal prechecks plus lazy Python `re`. Do not replace this path with provider `compile_regex()` or RE2 unless a benchmark proves it helps; RE2's per-call overhead is worse for this workload even though it can compile faster. Respect supported rule options enough to avoid broad overblocking from unsupported, domain-scoped, or non-script rules.

Resource decoding must tolerate bad server charsets such as `Content-Type: application/javascript; charset=js`. Validate declared encodings and fall back safely; malformed script resource metadata should not crash the main document scan.

Redirects must stay on the same hostname. This prevents an app that redirects to a third-party SSO provider from being reported as the third-party site.

Fresh fetches run a default-on DNS/TCP sanity check before requests or browser mode. Bare domains expand to `http://` and `https://` scans; each concrete URL checks its explicit port when present, otherwise `80` for HTTP or `443` for HTTPS. Cache hits bypass this check. Cache server/target-side sanity negatives such as `no-open-port`, `dns-error`, and `invalid-port`; `--cache refresh` is the way to force a recheck before TTL expiry.

Cache successful responses, HTTP error statuses, and target/server-side negative outcomes. Do not cache local/client failures such as missing Playwright, missing Chromium/browser executable, browser launch failures, or local browser context/session startup failures. Cache diagnostics at verbosity 3 should include write/drop reasons.

`--cache only` reads existing cache entries for the concrete target and recomputes provider findings from those cached observations. With `--mode requests`, only requests cache may satisfy the scan. With `--mode browser`, only browser cache may satisfy the scan. With `--mode auto`, prefer a successful `2xx` browser observation, otherwise fall back to requests cache first, then browser cache. A cache-only miss is intentionally uncacheable and should report `fetch_mode=null`, `cache.lookup="miss"`, `cache.write="not_attempted"`, `cache.reason="cache-only-miss"`, and a short error without stack trace at default verbosity.

Fetchers receive one concrete URL and must fetch only that URL. Do not reintroduce protocol fallback inside fetchers; all HTTP/HTTPS expansion belongs before cache, sanity, and fetch in the scanner/normalization layer.

Browser mode uses Playwright's async API for concurrency. Do not reintroduce sync Playwright fetchers or share sync Playwright `Browser`, `BrowserContext`, `Page`, or persistent-context objects across threads.

Use one async Playwright driver per CLI browser/auto run. With `--no-browser-extension`, prefer one Chromium browser with isolated contexts per target. With the default uBlock Origin Lite extension enabled, use separate persistent Chromium contexts/profiles for concurrent browser slots because Chromium extensions require persistent contexts and a shared persistent context would share cookies/storage between targets.

Browser mode loads vendored uBlock Origin Lite by default. The official GitHub release archive (`uBOLite_<version>.chromium.zip`) is vendored under `tech_scan/fetchers/data/ubol/` and automatically extracted into `${XDG_CACHE_HOME:-~/.cache}/tech_scan/ubol/<version>/` on first use so Chromium never mutates `site-packages`. Use `--no-browser-extension` when a raw browser session is needed. Use `CHROMIUM_PATH` when set, otherwise system Chromium (`/usr/bin/chromium`, `/usr/bin/chromium-browser`, macOS Chromium, or `chromium`/`chromium-browser` on `PATH`), otherwise Playwright default lookup.

Ctrl-C/SIGINT should cancel pending work, close browser pools/contexts, avoid traceback noise, and return exit code `130`.

Proxy/TLS behavior:

- `--proxy` accepts HTTP and SOCKS proxy URLs such as `http://127.0.0.1:8080` and `socks5h://127.0.0.1:1080`.
- `--ca-bundle` trusts a custom PEM bundle for requests mode and is passed to Chromium through well-known CA env vars as best effort. It defaults from `REQUESTS_CA_BUNDLE`, then `CURL_CA_BUNDLE`, then `SSL_CERT_FILE`.
- `--insecure` disables TLS verification in requests mode and uses Playwright `ignore_https_errors` in browser mode.
- Do not combine `--ca-bundle` and `--insecure`.

## Provider Rules

Keep builtin rules conservative and evidence-driven. Each finding should include:

- `name`
- `dimension`
- `provider`
- `confidence`
- `evidence`: structured `Evidence(source, detail, url=None)` items (JSON `{"source", "detail", "url"?}`), shared across `builtin` and `wappalyzergo` using sources `header`, `cookie`, `meta`, `body`, `dom`, `script_url`, `script_body`, `global`, `url`, `embedded_url`, and `implied`.

In builtin rules, `body_detector` inspects primary HTML only (`source="body"`), separate from `script_body_detector` (`source="script_body"`, recording the script `url`). Rules backed solely by cross-site `script_body` evidence (checked via `same_site()`) are capped at confidence `50` so third-party widgets do not masquerade as the site's primary stack. Builtin detectors support opt-in `case_sensitive=True` where case-insensitive matching causes prose or identifier collisions.

`wappalyzergo` uses vendored `projectdiscovery/wappalyzergo` fingerprint JSON and must not shell out to subprocess wrappers. Keep the vendored upstream license and attribution beside the data. Do not expose user-supplied Wappalyzer JSON as a selectable provider; public provider choices are only `builtin`, `wappalyzergo`, and `all`.

Builtin may borrow high-signal Wappalyzer-style signatures only when they fit existing dimensions and can produce clear evidence. Keep ambiguous or broad coverage in `wappalyzergo`; do not bulk-import fingerprints or add payment/analytics/auth/ad reporting to builtin.

Provider findings are recomputed from cached fetch observations, but provider instances should be reused across scheduler workers/tasks so Wappalyzer fingerprints and provider regexes are not rebuilt per target. `ScanRunner` builds `DetectionSignals` once per fetched/cached observation and passes the same signals to every provider.

Provider regexes should go through `compile_regex()`, not raw `re.compile()`, unless there is a specific reason. High-volume builtin and Wappalyzer patterns should use `literal_prefilter=True` where safe, then call `may_match()` before `search()`. Required-literal extraction must stay conservative: false negatives are acceptable; false positives that skip a real match are not.

RE2 is useful for provider matching because providers run fewer regexes over potentially large HTML and JavaScript bodies, where predictable linear scans and C++ execution can offset Python extension call overhead. Do not generalize that to every regex use in the project: many regexes over tiny strings, such as adblock URL checks, are usually faster with literal prechecks and lazy Python `re`.

`SearchText`, `LazySearchPattern`, `RegexSetMatcher`, `DetectionSignals`, builtin detector descriptors, and Wappalyzer compiled/runtime dataclasses are slotted hot-path objects. Do not attach ad hoc attributes to them; add explicit fields if state is genuinely needed.

Do not add public imports for internal provider or fetcher helper APIs in package `__init__.py` files. Import implementation helpers from their owning modules, such as `tech_scan.url_policy`, `tech_scan.html_extract`, `tech_scan.fetchers.auto`, or `tech_scan.providers.wappalyzer_engine`.

uBlock Origin Lite is vendored under fetcher data for browser mode. Keep its upstream license and attribution beside the extension files, and include it in package-data checks when packaging behavior changes.

## Development Commands

Ensure these have passed for the current code changes before committing (do not re-run `make check` redundantly if it already passed with no behavioral code changes since):

```bash
make check
make clean
```

Common Makefile targets:

```bash
make format        # uv format
make test          # uv run python -m unittest discover -s tests
make compile       # uv run python -m compileall tech_scan tests
make check         # format + test + compile
make clean         # remove pycache, build/dist, egg-info, and tool caches
make help          # uv run -m tech_scan --help
```

Proxy tests that open local sockets and browser smoke tests may require approval outside the sandbox. Browser smoke test:

```bash
echo 'https://example.com' | make smoke-browser
```

## Testing Guidance

Add or update tests for every behavior change. Prefer fake Playwright/browser objects for unit tests instead of requiring real browser binaries in the test suite.

`tests/live_website_references.json` is a weak live-smoke reference list, not a deterministic unit-test fixture. It records currently reachable public websites that are expected to expose selected frontend/backend/CMS signals, plus the last observed builtin scan result. Some entries are intentionally weak references for future rule discovery rather than required detector output. Use it for manual coverage checks, rule discovery, and regression investigation. Do not make CI fail solely because one of these live sites changes, blocks scanners, redirects differently, or stops exposing a framework marker.

Protect these behaviors with tests when touched:

- JSONL output stability, including structured `Evidence` (`source`, `detail`, optional `url`).
- Human output includes all JSONL fields.
- Cross-site `script_body` confidence capping vs same-site scripts and CDN `script_url` matches.
- `cache dump` offline enumeration across proxies/identities without creating missing DB files.
- Raw observations stay separate from technologies and do not affect scoring.
- Cache stores fetch observations and is independent of provider set.
- Cache policy distinguishes server/target-side negatives from local/client failures.
- Cache record timestamps round-trip and appear in nested output cache metadata.
- Scanner orchestration preserves cache, sanity, fetcher, provider, and auto-fallback behavior.
- Auto mode does not use browser for small static pages.
- Same-host redirect restriction.
- Shared HTML extraction and URL policy helpers remain deterministic.
- Provider regex prefiltering must not remove detections; compare normalized provider output when changing required-literal extraction, candidate pruning, or Wappalyzer regex handling.
- `DetectionSignals` should parse primary HTML at most once per fetch observation and be shared across providers in scanner execution.
- Slotted provider hot-path objects must keep lazy mutation working for cached lowercase text and regex compilation.
- Browser async concurrency, cleanup of pages/contexts/profiles, and per-target browser context isolation.
- Proxy routing and TLS verification options.
- Browser resource capture and default uBlock Origin Lite loading.

## Commit Convention

Do not commit changes without asking the user for approval first. When committing after approval:

1. Ensure relevant validation has passed for the current code changes; do not re-run tests or compile checks redundantly when no code has changed (or only comments/docs changed) since the last passing run.
2. Remove generated bytecode/cache artifacts.
3. Use concise, behavior-focused commit messages.
