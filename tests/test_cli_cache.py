import argparse
import asyncio
import io
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tech_scan.diagnostics import Diagnostics
from tech_scan.models import Evidence, FetchResult, Finding, ResourceObservation
from tech_scan.scanner import (
    ScanRunner,
    run_blocking_in_thread,
    scan_input,
    scan_target as scan_concrete_target,
)
from tech_scan.sanity import SanityResult


def args_for(
    db,
    refresh=False,
    mode="requests",
    verbosity=0,
    cache=None,
    skip_cached=False,
    cache_ttl=86400,
    proxy=None,
):
    return argparse.Namespace(
        db=db,
        mode=mode,
        proxy=proxy,
        timeout=1,
        sanity_timeout=1,
        concurrency=1,
        cache_ttl=cache_ttl,
        refresh=refresh,
        cache=cache or ("refresh" if refresh else "use"),
        skip_cached=skip_cached,
        output="jsonl",
        verbosity=verbosity,
        ca_bundle=None,
        insecure=False,
        no_browser_extension=False,
    )


def scan_target(
    raw_target, args, providers_requested, provider_names, browser_session=None
):
    return scan_concrete_target(
        raw_target,
        f"https://{raw_target}",
        args,
        providers_requested,
        provider_names,
        browser_session,
    )


class CliCacheTests(unittest.TestCase):
    def setUp(self):
        self.sanity_patch = None
        self.sanity_mock = None
        self.set_sanity_result(
            SanityResult(
                "ok", "example.com", (443,), open_ip="192.0.2.1", open_port=443
            )
        )

    def tearDown(self):
        if self.sanity_patch is not None:
            self.sanity_patch.stop()

    def set_sanity_result(self, result):
        if self.sanity_patch is not None:
            self.sanity_patch.stop()
        self.sanity_patch = patch(
            "tech_scan.fetch_pipeline.check_target_ports",
            return_value=result,
        )
        self.sanity_mock = self.sanity_patch.start()

    def test_scan_input_expands_bare_domain_to_http_and_https(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetches = [
                FetchResult(
                    input="example.com",
                    url="http://example.com",
                    final_url="http://example.com",
                    status=200,
                    headers={},
                    cookies={},
                    body="http",
                    mode="requests",
                ),
                FetchResult(
                    input="example.com",
                    url="https://example.com",
                    final_url="https://example.com",
                    status=200,
                    headers={},
                    cookies={},
                    body="https",
                    mode="requests",
                ),
            ]

            with patch(
                "tech_scan.fetch_pipeline.fetch_requests", side_effect=fetches
            ) as fetch_mock:
                results = scan_input(
                    "example.com", args_for(db), ["builtin"], ["builtin"]
                )

        self.assertEqual(
            [result["url"] for result in results],
            ["http://example.com", "https://example.com"],
        )
        self.assertEqual(
            [call.args[1] for call in fetch_mock.call_args_list],
            ["http://example.com", "https://example.com"],
        )

    def test_scan_runner_builds_detection_signals_once_per_fetch(self):
        class FakeProvider:
            name = "fake"

            def __init__(self):
                self.signals_seen = []

            def detect_with_signals(self, fetch, signals):
                self.signals_seen.append(signals)
                return [
                    Finding(
                        name=self.name,
                        dimension="backend_framework",
                        provider=self.name,
                        confidence=50,
                        evidence=[Evidence(source="body", detail="fake")],
                    )
                ]

        with TemporaryDirectory() as tmpdir:
            args = args_for(Path(tmpdir) / "results.db")
            providers = [FakeProvider(), FakeProvider()]
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={},
                cookies={},
                body="<html></html>",
                mode="requests",
            )
            signals = object()
            runner = ScanRunner(
                args,
                ["builtin"],
                ["builtin"],
                providers=providers,
            )

            with patch(
                "tech_scan.scanner.DetectionSignals.from_fetch",
                return_value=signals,
            ) as from_fetch:
                findings = runner._detect(fetch, "requests", "https://example.com")

        self.assertEqual(from_fetch.call_count, 1)
        self.assertEqual(len(findings), 2)
        self.assertIs(providers[0].signals_seen[0], signals)
        self.assertIs(providers[1].signals_seen[0], signals)

    def test_async_blocking_runner_avoids_default_asyncio_executor(self):
        async def run():
            with patch(
                "asyncio.to_thread", side_effect=AssertionError("default executor path")
            ):
                return await run_blocking_in_thread(lambda value: value + 1, 41)

        self.assertEqual(asyncio.run(run()), 42)

    def test_scan_input_preserves_concrete_url_when_http_redirects_to_https(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetches = [
                FetchResult(
                    input="example.com",
                    url="http://example.com",
                    final_url="https://example.com",
                    status=301,
                    headers={},
                    cookies={},
                    body="",
                    mode="requests",
                ),
                FetchResult(
                    input="example.com",
                    url="https://example.com",
                    final_url="https://example.com",
                    status=200,
                    headers={},
                    cookies={},
                    body="https",
                    mode="requests",
                ),
            ]

            with patch("tech_scan.fetch_pipeline.fetch_requests", side_effect=fetches):
                results = scan_input(
                    "example.com", args_for(db), ["builtin"], ["builtin"]
                )

        self.assertEqual(
            [result["url"] for result in results],
            ["http://example.com", "https://example.com"],
        )
        self.assertEqual(
            [result["final_url"] for result in results],
            ["https://example.com", "https://example.com"],
        )

    def test_bare_domain_same_host_redirect_alias_avoids_second_fetch(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            redirect = ResourceObservation(
                id="redirect:0",
                kind="redirect",
                url="http://example.com",
                final_url="https://example.com",
                status=301,
                headers={"location": "https://example.com"},
                cookies={},
                body="",
            )
            document = ResourceObservation(
                id="document:0",
                kind="document",
                url="http://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "Apache"},
                cookies={},
                body="ok",
            )
            fetch = FetchResult(
                input="example.com",
                url=document.url,
                final_url=document.final_url,
                status=document.status,
                headers=document.headers,
                cookies=document.cookies,
                body=document.body,
                mode="requests",
                resources=[redirect, document],
                primary_resource_id=document.id,
            )

            with patch(
                "tech_scan.fetch_pipeline.fetch_requests", return_value=fetch
            ) as fetch_mock:
                results = scan_input(
                    "example.com", args_for(db), ["builtin"], ["builtin"]
                )

        self.assertEqual(
            [result["url"] for result in results],
            ["http://example.com", "https://example.com"],
        )
        self.assertEqual(
            [result["cache"]["lookup"] for result in results], ["miss", "hit"]
        )
        self.assertEqual(fetch_mock.call_count, 1)
        self.assertEqual(self.sanity_mock.call_count, 1)

    def test_scan_input_explicit_scheme_uses_single_concrete_target(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetch = FetchResult(
                input="https://example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={},
                cookies={},
                body="https",
                mode="requests",
            )

            with patch(
                "tech_scan.fetch_pipeline.fetch_requests", return_value=fetch
            ) as fetch_mock:
                results = scan_input(
                    "https://example.com", args_for(db), ["builtin"], ["builtin"]
                )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["url"], "https://example.com")
        self.assertEqual(fetch_mock.call_args.args[1], "https://example.com")

    def test_scan_input_skips_invalid_targets_and_logs_warning(self):
        emitted = []
        stderr = io.StringIO()
        with TemporaryDirectory() as tmpdir:
            args = args_for(Path(tmpdir) / "results.db")
            args._diagnostics = Diagnostics(0, stream=stderr)
            for raw in ["example.com:8080", "https://a["]:
                results = scan_input(
                    raw,
                    args,
                    ["builtin"],
                    ["builtin"],
                    emit_result=emitted.append,
                )
                self.assertEqual(results, [])

        self.assertEqual(emitted, [])
        self.assertIn("scheme is required", stderr.getvalue())
        self.assertIn("Invalid IPv6 URL", stderr.getvalue())

    def test_cached_fetch_is_reused_with_different_provider_set(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "Apache"},
                cookies={},
                body="",
                mode="requests",
            )

            with patch(
                "tech_scan.fetch_pipeline.fetch_requests", return_value=fetch
            ) as fetch_mock:
                first = scan_target(
                    "example.com", args_for(db), ["builtin"], ["builtin"]
                )
                second = scan_target(
                    "example.com",
                    args_for(db),
                    ["all"],
                    ["builtin", "wappalyzergo"],
                )

            self.assertNotEqual(first["cache"]["lookup"], "hit")
            self.assertEqual(first["cache"]["lookup"], "miss")
            self.assertEqual(first["cache"]["write"], "stored")
            self.assertEqual(first["cache"]["reason"], "http-status-200")
            self.assertEqual(second["cache"]["lookup"], "hit")
            self.assertEqual(second["cache"]["write"], "not_attempted")
            self.assertIsNone(second["cache"]["reason"])
            self.assertEqual(fetch_mock.call_count, 1)
            self.assertEqual(second["providers"], ["builtin", "wappalyzergo"])

    def test_cache_refresh_forces_new_fetch_write(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "Apache"},
                cookies={},
                body="",
                mode="requests",
            )

            with patch(
                "tech_scan.fetch_pipeline.fetch_requests", return_value=fetch
            ) as fetch_mock:
                scan_target("example.com", args_for(db), ["builtin"], ["builtin"])
                refreshed = scan_target(
                    "example.com",
                    args_for(db, cache="refresh"),
                    ["builtin"],
                    ["builtin"],
                )

            self.assertNotEqual(refreshed["cache"]["lookup"], "hit")
            self.assertEqual(refreshed["cache"]["lookup"], "refresh")
            self.assertEqual(refreshed["cache"]["write"], "stored")
            self.assertEqual(refreshed["cache"]["reason"], "http-status-200")
            self.assertEqual(fetch_mock.call_count, 2)

    def test_auto_mode_small_static_response_does_not_call_browser(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "example"},
                cookies={},
                body="<html><body>Example Domain</body></html>",
                mode="requests",
            )

            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=fetch):
                with patch(
                    "tech_scan.fetch_pipeline.fetch_browser_async"
                ) as browser_mock:
                    result = scan_target(
                        "example.com",
                        args_for(db, mode="auto"),
                        ["builtin"],
                        ["builtin"],
                    )

            self.assertEqual(result["fetch_mode"], "requests")
            browser_mock.assert_not_called()

    def test_browser_cache_identity_includes_chromium_path_env(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            first_fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=None,
                headers={},
                cookies={},
                body="",
                mode="browser",
                error="browser executable missing",
            )
            second_fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "example"},
                cookies={},
                body="<html><body>Example Domain</body></html>",
                mode="browser",
            )
            args = args_for(db, mode="browser")

            with patch(
                "tech_scan.fetch_pipeline.fetch_browser_async",
                side_effect=[first_fetch, second_fetch],
            ) as fetch_mock:
                with patch.dict("os.environ", {"CHROMIUM_PATH": "/old/chrome"}):
                    first = scan_target("example.com", args, ["builtin"], ["builtin"])
                with patch.dict("os.environ", {"CHROMIUM_PATH": "/new/chrome"}):
                    second = scan_target("example.com", args, ["builtin"], ["builtin"])

            self.assertNotEqual(first["cache"]["lookup"], "hit")
            self.assertEqual(first["cache"]["lookup"], "miss")
            self.assertEqual(first["cache"]["write"], "dropped")
            self.assertEqual(first["cache"]["reason"], "local-client-error")
            self.assertNotEqual(second["cache"]["lookup"], "hit")
            self.assertEqual(fetch_mock.call_count, 2)
            self.assertEqual(second["status"], 200)

    def test_browser_fetcher_failure_is_not_cached(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            failed_fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url=None,
                status=None,
                headers={},
                cookies={},
                body="",
                mode="browser",
                error="browser executable missing",
            )
            successful_fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "example"},
                cookies={},
                body="<html><body>Example Domain</body></html>",
                mode="browser",
            )
            args = args_for(db, mode="browser")

            with patch(
                "tech_scan.fetch_pipeline.fetch_browser_async",
                side_effect=[failed_fetch, successful_fetch],
            ) as fetch_mock:
                first = scan_target("example.com", args, ["builtin"], ["builtin"])
                second = scan_target("example.com", args, ["builtin"], ["builtin"])

            self.assertNotEqual(first["cache"]["lookup"], "hit")
            self.assertEqual(first["cache"]["lookup"], "miss")
            self.assertEqual(first["cache"]["write"], "dropped")
            self.assertEqual(first["cache"]["reason"], "local-client-error")
            self.assertNotEqual(second["cache"]["lookup"], "hit")
            self.assertEqual(fetch_mock.call_count, 2)
            self.assertEqual(second["status"], 200)

    def test_redirect_status_response_is_cached_and_reported(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            redirect_fetch = FetchResult(
                input="https://example.com",
                url="https://example.com",
                final_url="https://example.com/login",
                status=301,
                headers={"location": "/login"},
                cookies={},
                body="",
                mode="requests",
            )

            with patch(
                "tech_scan.fetch_pipeline.fetch_requests", return_value=redirect_fetch
            ) as fetch_mock:
                first = scan_input(
                    "https://example.com",
                    args_for(db),
                    ["builtin"],
                    ["builtin"],
                )[0]
                second = scan_input(
                    "https://example.com",
                    args_for(db),
                    ["builtin"],
                    ["builtin"],
                )[0]

        self.assertNotEqual(first["cache"]["lookup"], "hit")
        self.assertEqual(first["status"], 301)
        self.assertEqual(first["cache"]["lookup"], "miss")
        self.assertEqual(first["cache"]["write"], "stored")
        self.assertEqual(first["cache"]["reason"], "http-status-301")
        self.assertEqual(second["status"], 301)
        self.assertEqual(second["cache"]["lookup"], "hit")
        self.assertEqual(second["cache"]["write"], "not_attempted")
        self.assertEqual(fetch_mock.call_count, 1)

    def test_same_host_redirect_alias_is_reused_by_explicit_target(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            redirect = ResourceObservation(
                id="redirect:0",
                kind="redirect",
                url="http://example.com",
                final_url="https://example.com",
                status=301,
                headers={"location": "https://example.com"},
                cookies={},
                body="",
            )
            document = ResourceObservation(
                id="document:0",
                kind="document",
                url="http://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "Apache"},
                cookies={},
                body="ok",
            )
            fetch = FetchResult(
                input="example.com",
                url=document.url,
                final_url=document.final_url,
                status=document.status,
                headers=document.headers,
                cookies=document.cookies,
                body=document.body,
                mode="requests",
                resources=[redirect, document],
                primary_resource_id=document.id,
            )

            with patch(
                "tech_scan.fetch_pipeline.fetch_requests", return_value=fetch
            ) as fetch_mock:
                first = scan_concrete_target(
                    "example.com",
                    "http://example.com",
                    args_for(db),
                    ["builtin"],
                    ["builtin"],
                )
                second = scan_concrete_target(
                    "example.com",
                    "https://example.com",
                    args_for(db),
                    ["builtin"],
                    ["builtin"],
                )

        self.assertNotEqual(first["cache"]["lookup"], "hit")
        self.assertEqual(first["cache"]["lookup"], "miss")
        self.assertEqual(first["cache"]["write"], "stored")
        self.assertEqual(second["cache"]["lookup"], "hit")
        self.assertEqual(fetch_mock.call_count, 1)
        self.assertEqual(self.sanity_mock.call_count, 1)

    def test_cross_host_redirect_block_is_cached_and_reported(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            blocked_fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url=None,
                status=None,
                headers={},
                cookies={},
                body="",
                mode="browser",
                error="blocked cross-host redirect to https://idp.example.net/sso",
            )
            args = args_for(db, mode="browser")

            with patch(
                "tech_scan.fetch_pipeline.fetch_browser_async",
                return_value=blocked_fetch,
            ) as fetch_mock:
                first = scan_target("example.com", args, ["builtin"], ["builtin"])
                second = scan_target("example.com", args, ["builtin"], ["builtin"])

        self.assertNotEqual(first["cache"]["lookup"], "hit")
        self.assertEqual(first["cache"]["lookup"], "miss")
        self.assertEqual(first["cache"]["write"], "stored")
        self.assertEqual(first["cache"]["reason"], "blocked-cross-host-redirect")
        self.assertEqual(second["cache"]["lookup"], "hit")
        self.assertEqual(fetch_mock.call_count, 1)

    def test_auto_mode_logs_browser_fallback_reason_at_verbosity_one(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            stderr = io.StringIO()
            args = args_for(db, mode="auto", verbosity=1)
            args._diagnostics = Diagnostics(verbosity=1, stream=stderr)
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=403,
                headers={},
                cookies={},
                body="blocked",
                mode="requests",
            )
            browser_fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "example"},
                cookies={},
                body="<html><body>Example Domain</body></html>",
                mode="browser",
            )

            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=fetch):
                with patch(
                    "tech_scan.fetch_pipeline.fetch_browser_async",
                    return_value=browser_fetch,
                ):
                    result = scan_target("example.com", args, ["builtin"], ["builtin"])

            self.assertEqual(result["fetch_mode"], "browser")
            self.assertIn("auto switching fetcher", stderr.getvalue())
            self.assertIn("reason=blocking-status-403", stderr.getvalue())

    def test_auto_mode_live_fallback_runs_sanity_once_across_cache_policies(self):
        rendered = FetchResult(
            input="example.com",
            url="https://example.com",
            final_url="https://example.com",
            status=200,
            headers={"server": "example"},
            cookies={},
            body="<html><body>Rendered</body></html>",
            mode="browser",
        )
        blocked = FetchResult(
            input="example.com",
            url="https://example.com",
            final_url="https://example.com",
            status=403,
            headers={},
            cookies={},
            body="blocked",
            mode="requests",
        )
        errored = FetchResult(
            input="example.com",
            url="https://example.com",
            final_url=None,
            status=None,
            headers={},
            cookies={},
            body="",
            mode="requests",
            error="read timed out",
        )

        for cache_policy, req_fetch in [
            ("use", blocked),
            ("refresh", blocked),
            ("off", blocked),
            ("off", errored),
        ]:
            with self.subTest(cache=cache_policy, error=req_fetch.error):
                with TemporaryDirectory() as tmpdir:
                    db = Path(tmpdir) / "results.db"
                    self.sanity_mock.reset_mock()
                    with patch(
                        "tech_scan.fetch_pipeline.fetch_requests",
                        return_value=req_fetch,
                    ):
                        with patch(
                            "tech_scan.fetch_pipeline.fetch_browser_async",
                            return_value=rendered,
                        ):
                            result = scan_target(
                                "example.com",
                                args_for(db, mode="auto", cache=cache_policy),
                                ["builtin"],
                                ["builtin"],
                            )
                    self.assertEqual(result["fetch_mode"], "browser")
                    self.assertEqual(self.sanity_mock.call_count, 1)

        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            self.sanity_mock.reset_mock()
            with patch(
                "tech_scan.fetch_pipeline.fetch_browser_async",
                return_value=rendered,
            ):
                result = scan_target(
                    "example.com",
                    args_for(db, mode="browser", cache="off"),
                    ["builtin"],
                    ["builtin"],
                )
            self.assertEqual(result["fetch_mode"], "browser")
            self.assertEqual(self.sanity_mock.call_count, 1)

    def test_auto_mode_logs_cdn_waf_browser_fallback_reason(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            stderr = io.StringIO()
            args = args_for(db, mode="auto", verbosity=1)
            args._diagnostics = Diagnostics(verbosity=1, stream=stderr)
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"cf-ray": "abc-TPE", "server": "cloudflare"},
                cookies={},
                body="<html><title>Just a moment...</title>/cdn-cgi/challenge-platform/</html>",
                mode="requests",
            )
            browser_fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "example"},
                cookies={},
                body="<html><body>Example Domain</body></html>",
                mode="browser",
            )

            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=fetch):
                with patch(
                    "tech_scan.fetch_pipeline.fetch_browser_async",
                    return_value=browser_fetch,
                ):
                    result = scan_target("example.com", args, ["builtin"], ["builtin"])

            self.assertEqual(result["fetch_mode"], "browser")
            self.assertIn("reason=cdn-waf-challenge", stderr.getvalue())
            self.assertNotIn("browser_fallback_failed", str(result["observations"]))

    def test_auto_mode_warns_when_cdn_waf_fallback_browser_also_fails(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            args = args_for(db, mode="auto")
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=451,
                headers={"x-iinfo": "1-123"},
                cookies={},
                body="blocked",
                mode="requests",
            )
            browser_fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url=None,
                status=None,
                headers={},
                cookies={},
                body="",
                mode="browser",
                error="browser failed",
            )

            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=fetch):
                with patch(
                    "tech_scan.fetch_pipeline.fetch_browser_async",
                    return_value=browser_fetch,
                ):
                    result = scan_target("example.com", args, ["builtin"], ["builtin"])

        self.assertEqual(result["fetch_mode"], "requests")
        self.assertIn(
            {
                "kind": "auto",
                "name": "browser_fallback_failed",
                "value": (
                    "requests looked blocked by CDN/WAF "
                    "(reason=cdn-waf-blocking-status-451); browser also failed: browser failed"
                ),
            },
            result["observations"],
        )

    def test_auto_mode_cached_requests_does_not_live_fetch_missing_browser_fallback(
        self,
    ):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            blocked = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=403,
                headers={"server": "cloudflare", "cf-ray": "abc"},
                cookies={},
                body="Just a moment",
                mode="requests",
            )
            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=blocked):
                scan_target(
                    "example.com",
                    args_for(db, mode="requests"),
                    ["builtin"],
                    ["builtin"],
                )

            self.sanity_mock.reset_mock()
            with patch("tech_scan.fetch_pipeline.fetch_browser_async") as browser_mock:
                result = scan_target(
                    "example.com", args_for(db, mode="auto"), ["builtin"], ["builtin"]
                )

        self.assertEqual(result["fetch_mode"], "requests")
        self.assertEqual(result["cache"]["lookup"], "hit")
        self.assertIn(
            {
                "kind": "auto",
                "name": "browser_fallback_skipped",
                "value": (
                    "requests result was served from cache and browser cache is missing; "
                    "skipped live browser fallback (reason=cdn-waf-blocking-status-403)"
                ),
            },
            result["observations"],
        )
        self.sanity_mock.assert_not_called()
        browser_mock.assert_not_called()

    def test_auto_mode_cached_requests_uses_cached_browser_fallback(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            blocked = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=403,
                headers={"server": "cloudflare", "cf-ray": "abc"},
                cookies={},
                body="Just a moment",
                mode="requests",
            )
            rendered = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "nginx"},
                cookies={},
                body="rendered",
                mode="browser",
            )
            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=blocked):
                scan_target(
                    "example.com",
                    args_for(db, mode="requests"),
                    ["builtin"],
                    ["builtin"],
                )
            with patch(
                "tech_scan.fetch_pipeline.fetch_browser_async", return_value=rendered
            ):
                scan_target(
                    "example.com",
                    args_for(db, mode="browser"),
                    ["builtin"],
                    ["builtin"],
                )

            self.sanity_mock.reset_mock()
            with patch("tech_scan.fetch_pipeline.fetch_browser_async") as browser_mock:
                result = scan_target(
                    "example.com", args_for(db, mode="auto"), ["builtin"], ["builtin"]
                )

        self.assertEqual(result["fetch_mode"], "browser")
        self.assertEqual(result["cache"]["lookup"], "hit")
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["technologies"][0]["name"], "nginx")
        self.sanity_mock.assert_not_called()
        browser_mock.assert_not_called()

    def test_top_level_error_traceback_depends_on_verbosity(self):
        def fake_fetch_requests(*args, **kwargs):
            error = "connection failed"
            if kwargs.get("include_traceback"):
                error += "\nTraceback (most recent call last):\n  fake"
            return FetchResult(
                input="example.com",
                url="https://example.com",
                final_url=None,
                status=None,
                headers={},
                cookies={},
                body="",
                mode="requests",
                error=error,
            )

        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            with patch(
                "tech_scan.fetch_pipeline.fetch_requests",
                side_effect=fake_fetch_requests,
            ):
                quiet = scan_target(
                    "example.com",
                    args_for(db, mode="requests", verbosity=0),
                    ["builtin"],
                    ["builtin"],
                )
                verbose = scan_target(
                    "example.org",
                    args_for(db, mode="requests", verbosity=2),
                    ["builtin"],
                    ["builtin"],
                )

        self.assertNotIn("Traceback", quiet["error"])
        self.assertIn("Traceback (most recent call last):", verbose["error"])

    def test_verbosity_three_logs_cache_fetch_and_provider_details(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            stderr = io.StringIO()
            args = args_for(db, mode="requests", verbosity=3)
            args._diagnostics = Diagnostics(verbosity=3, stream=stderr)
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "Apache"},
                cookies={},
                body="",
                mode="requests",
            )

            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=fetch):
                scan_target("example.com", args, ["builtin"], ["builtin"])

            logs = stderr.getvalue()
            self.assertIn("cache miss", logs)
            self.assertIn("fetch start", logs)
            self.assertIn("fetch end", logs)
            self.assertIn("cache write", logs)
            self.assertIn("reason=http-status-200", logs)
            self.assertIn("providers complete", logs)

    def test_cache_hit_bypasses_sanity_check(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "Apache"},
                cookies={},
                body="",
                mode="requests",
            )

            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=fetch):
                scan_target("example.com", args_for(db), ["builtin"], ["builtin"])
            self.sanity_mock.reset_mock()
            with patch("tech_scan.fetch_pipeline.fetch_requests") as fetch_mock:
                result = scan_target(
                    "example.com", args_for(db), ["builtin"], ["builtin"]
                )

            self.assertEqual(result["cache"]["lookup"], "hit")
            self.assertIsNotNone(result["cache"]["created_at"])
            self.assertIsNotNone(result["cache"]["updated_at"])
            self.sanity_mock.assert_not_called()
            fetch_mock.assert_not_called()

    def test_sanity_failure_skips_fetcher(self):
        self.set_sanity_result(
            SanityResult(
                "no-open-port",
                "example.com",
                (80, 443),
                error="sanity check failed: no open port for example.com on 80,443",
            )
        )
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            with patch("tech_scan.fetch_pipeline.fetch_requests") as fetch_mock:
                result = scan_target(
                    "example.com", args_for(db), ["builtin"], ["builtin"]
                )

            fetch_mock.assert_not_called()
            self.assertIsNone(result["status"])
            self.assertIn("sanity check failed", result["error"])
            again = scan_target("example.com", args_for(db), ["builtin"], ["builtin"])

        self.assertEqual(again["cache"]["lookup"], "hit")
        self.assertEqual(again["error"], result["error"])
        self.assertEqual(self.sanity_mock.call_count, 1)

    def test_cache_refresh_reruns_cached_sanity_failure(self):
        self.set_sanity_result(
            SanityResult(
                "no-open-port",
                "example.com",
                (80, 443),
                error="sanity check failed: no open port for example.com on 80,443",
            )
        )
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            scan_target("example.com", args_for(db), ["builtin"], ["builtin"])
            refreshed = scan_target(
                "example.com",
                args_for(db, cache="refresh"),
                ["builtin"],
                ["builtin"],
            )

        self.assertNotEqual(refreshed["cache"]["lookup"], "hit")
        self.assertEqual(self.sanity_mock.call_count, 2)

    def test_sanity_pass_calls_fetcher(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={},
                cookies={},
                body="ok",
                mode="requests",
            )
            with patch(
                "tech_scan.fetch_pipeline.fetch_requests", return_value=fetch
            ) as fetch_mock:
                result = scan_target(
                    "example.com", args_for(db), ["builtin"], ["builtin"]
                )

            self.assertEqual(result["status"], 200)
            fetch_mock.assert_called_once()

    def test_sanity_failure_logs_to_stderr_at_verbosity_one(self):
        stderr = io.StringIO()
        args = args_for(Path("/tmp/sanity-test.db"), verbosity=1)
        args._diagnostics = Diagnostics(verbosity=1, stream=stderr)
        self.set_sanity_result(
            SanityResult(
                "no-open-port",
                "example.com",
                (80, 443),
                error="sanity check failed: no open port for example.com on 80,443",
            )
        )
        with TemporaryDirectory() as tmpdir:
            args.db = Path(tmpdir) / "results.db"
            scan_target("example.com", args, ["builtin"], ["builtin"])

        self.assertIn("sanity skip fetcher", stderr.getvalue())

    def test_unrecognized_signature_headers_are_raw_observations(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={
                    "server": "WeirdServer/9.9",
                    "x-powered-by": "SomethingCustom",
                },
                cookies={},
                body="ok",
                mode="requests",
            )
            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=fetch):
                result = scan_target(
                    "example.com", args_for(db), ["builtin"], ["builtin"]
                )

        self.assertEqual(
            result["observations"],
            [
                {"kind": "header", "name": "Server", "value": "WeirdServer/9.9"},
                {"kind": "header", "name": "X-Powered-By", "value": "SomethingCustom"},
            ],
        )
        self.assertEqual(result["technologies"], [])

    def test_recognized_header_evidence_is_not_duplicated_as_observation(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={
                    "server": "nginx",
                    "x-powered-by": "SomethingCustom",
                },
                cookies={},
                body="ok",
                mode="requests",
            )
            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=fetch):
                result = scan_target(
                    "example.com", args_for(db), ["builtin"], ["builtin"]
                )

        self.assertEqual(
            result["observations"],
            [{"kind": "header", "name": "X-Powered-By", "value": "SomethingCustom"}],
        )
        self.assertEqual(result["technologies"][0]["name"], "nginx")
        self.assertIn(
            {"source": "header", "detail": "Server: nginx"},
            result["technologies"][0]["evidence"],
        )

    def test_cache_only_miss_reports_clean_uncached_error(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            args = args_for(db, mode="auto", cache="only")
            with patch("tech_scan.fetch_pipeline.check_target_ports") as sanity_mock:
                with patch("tech_scan.fetch_pipeline.fetch_requests") as fetch_mock:
                    result = scan_target("example.com", args, ["builtin"], ["builtin"])

        self.assertIsNone(result["fetch_mode"])
        self.assertNotEqual(result["cache"]["lookup"], "hit")
        self.assertEqual(result["cache"]["lookup"], "miss")
        self.assertEqual(result["cache"]["write"], "not_attempted")
        self.assertEqual(result["cache"]["reason"], "cache-only-miss")
        self.assertEqual(
            result["error"], "cache-only miss; no cached fetch observation for target"
        )
        self.assertEqual(result["technologies"], [])
        sanity_mock.assert_not_called()
        fetch_mock.assert_not_called()

    def test_cache_only_uses_cached_requests_observation_for_detection(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "nginx"},
                cookies={},
                body="",
                mode="requests",
            )
            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=fetch):
                scan_target("example.com", args_for(db), ["builtin"], ["builtin"])

            self.sanity_mock.reset_mock()
            with patch("tech_scan.fetch_pipeline.fetch_requests") as fetch_mock:
                result = scan_target(
                    "example.com",
                    args_for(db, mode="auto", cache="only"),
                    ["builtin"],
                    ["builtin"],
                )

        self.assertEqual(result["fetch_mode"], "requests")
        self.assertEqual(result["cache"]["lookup"], "hit")
        self.assertEqual(result["cache"]["write"], "not_attempted")
        self.assertIsNone(result["cache"]["reason"])
        self.assertEqual(result["technologies"][0]["name"], "nginx")
        self.sanity_mock.assert_not_called()
        fetch_mock.assert_not_called()

    def test_skip_cached_requests_skips_hit_without_deserializing_or_detecting(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            cached_fetch = FetchResult(
                input="https://a.example",
                url="https://a.example",
                final_url="https://a.example",
                status=200,
                headers={"server": "nginx"},
                cookies={},
                body="<html>cached</html>",
                mode="requests",
            )
            fresh_fetch = FetchResult(
                input="https://b.example",
                url="https://b.example",
                final_url="https://b.example",
                status=200,
                headers={"server": "Apache"},
                cookies={},
                body="<html>fresh</html>",
                mode="requests",
            )

            with patch(
                "tech_scan.fetch_pipeline.fetch_requests", return_value=cached_fetch
            ):
                scan_input("https://a.example", args_for(db), ["builtin"], ["builtin"])

            self.sanity_mock.reset_mock()
            stderr = io.StringIO()
            skip_args = args_for(db, mode="requests", verbosity=3, skip_cached=True)
            skip_args._diagnostics = Diagnostics(verbosity=3, stream=stderr)
            emitted = []

            with patch(
                "tech_scan.cache.CacheStore.get",
                side_effect=AssertionError("should not read cached observation"),
            ):
                with patch(
                    "tech_scan.scanner.DetectionSignals.from_fetch",
                    side_effect=AssertionError("should not run detection"),
                ):
                    with patch("tech_scan.fetch_pipeline.fetch_requests") as fetch_mock:
                        skipped = scan_input(
                            "https://a.example",
                            skip_args,
                            ["builtin"],
                            ["builtin"],
                            emit_result=emitted.append,
                        )

            self.assertEqual(skipped, [])
            self.assertEqual(emitted, [])
            self.assertIn(
                "cache skip: target=https://a.example source=requests",
                stderr.getvalue(),
            )
            self.sanity_mock.assert_not_called()
            fetch_mock.assert_not_called()

            with patch(
                "tech_scan.fetch_pipeline.fetch_requests", return_value=fresh_fetch
            ) as fetch_mock:
                fresh = scan_input(
                    "https://b.example",
                    skip_args,
                    ["builtin"],
                    ["builtin"],
                    emit_result=emitted.append,
                )

            self.assertEqual(len(fresh), 1)
            self.assertEqual(len(emitted), 1)
            self.assertEqual(fresh[0]["url"], "https://b.example")
            self.assertEqual(fresh[0]["technologies"][0]["name"], "Apache")
            fetch_mock.assert_called_once()

    def test_skip_cached_browser_skips_hit_without_deserializing_or_fetching(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            rendered = FetchResult(
                input="https://example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "nginx"},
                cookies={},
                body="<html>rendered</html>",
                mode="browser",
            )
            with patch(
                "tech_scan.fetch_pipeline.fetch_browser_async", return_value=rendered
            ):
                scan_target(
                    "example.com",
                    args_for(db, mode="browser"),
                    ["builtin"],
                    ["builtin"],
                )

            self.sanity_mock.reset_mock()
            with patch(
                "tech_scan.cache.CacheStore.get",
                side_effect=AssertionError("should not read cached observation"),
            ):
                with patch(
                    "tech_scan.scanner.DetectionSignals.from_fetch",
                    side_effect=AssertionError("should not run detection"),
                ):
                    with patch(
                        "tech_scan.fetch_pipeline.fetch_browser_async"
                    ) as browser_mock:
                        result = scan_target(
                            "example.com",
                            args_for(db, mode="browser", skip_cached=True),
                            ["builtin"],
                            ["builtin"],
                        )

            self.assertIsNone(result)
            self.sanity_mock.assert_not_called()
            browser_mock.assert_not_called()

    def test_skip_cached_auto_skips_when_requests_cached_without_detecting(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            blocked = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=403,
                headers={"server": "cloudflare", "cf-ray": "abc"},
                cookies={},
                body="Just a moment",
                mode="requests",
            )
            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=blocked):
                scan_target(
                    "example.com",
                    args_for(db, mode="requests"),
                    ["builtin"],
                    ["builtin"],
                )

            self.sanity_mock.reset_mock()
            with patch(
                "tech_scan.cache.CacheStore.get",
                side_effect=AssertionError("should not read cached observation"),
            ):
                with patch(
                    "tech_scan.scanner.DetectionSignals.from_fetch",
                    side_effect=AssertionError("should not run detection"),
                ):
                    with patch(
                        "tech_scan.fetch_pipeline.fetch_browser_async"
                    ) as browser_mock:
                        result = scan_target(
                            "example.com",
                            args_for(db, mode="auto", skip_cached=True),
                            ["builtin"],
                            ["builtin"],
                        )

            self.assertIsNone(result)
            self.sanity_mock.assert_not_called()
            browser_mock.assert_not_called()

    def test_skip_cached_auto_skips_cached_browser_fallback_after_live_requests(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            blocked = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=403,
                headers={"server": "cloudflare", "cf-ray": "abc"},
                cookies={},
                body="Just a moment",
                mode="requests",
            )
            rendered = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "nginx"},
                cookies={},
                body="rendered",
                mode="browser",
            )
            with patch(
                "tech_scan.fetch_pipeline.fetch_browser_async", return_value=rendered
            ):
                scan_target(
                    "example.com",
                    args_for(db, mode="browser"),
                    ["builtin"],
                    ["builtin"],
                )

            detect_modes = []
            orig_detect = ScanRunner._detect

            def track_detect(runner, fetch, mode, target):
                detect_modes.append(mode)
                return orig_detect(runner, fetch, mode, target)

            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=blocked):
                with patch(
                    "tech_scan.fetch_pipeline.fetch_browser_async"
                ) as browser_mock:
                    with patch.object(ScanRunner, "_detect", new=track_detect):
                        result = scan_target(
                            "example.com",
                            args_for(db, mode="auto", skip_cached=True),
                            ["builtin"],
                            ["builtin"],
                        )

            self.assertIsNone(result)
            self.assertEqual(detect_modes, ["requests"])
            browser_mock.assert_not_called()

    def test_skip_cached_bare_domain_redirect_alias_skips_second_candidate(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            redirect = ResourceObservation(
                id="redirect:0",
                kind="redirect",
                url="http://example.com",
                final_url="https://example.com",
                status=301,
                headers={"location": "https://example.com"},
                cookies={},
                body="",
            )
            document = ResourceObservation(
                id="document:0",
                kind="document",
                url="http://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "Apache"},
                cookies={},
                body="ok",
            )
            fetch = FetchResult(
                input="example.com",
                url=document.url,
                final_url=document.final_url,
                status=document.status,
                headers=document.headers,
                cookies=document.cookies,
                body=document.body,
                mode="requests",
                resources=[redirect, document],
                primary_resource_id=document.id,
            )

            with patch(
                "tech_scan.fetch_pipeline.fetch_requests", return_value=fetch
            ) as fetch_mock:
                results = scan_input(
                    "example.com",
                    args_for(db, skip_cached=True),
                    ["builtin"],
                    ["builtin"],
                )

        self.assertEqual([result["url"] for result in results], ["http://example.com"])
        self.assertEqual(fetch_mock.call_count, 1)

    def test_skip_cached_respects_ttl_and_proxy_identity(self):
        import time
        from tech_scan.cache import CacheStore

        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "nginx"},
                cookies={},
                body="ok",
                mode="requests",
            )
            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=fetch):
                scan_target("example.com", args_for(db), ["builtin"], ["builtin"])

            with patch(
                "tech_scan.fetch_pipeline.fetch_requests", return_value=fetch
            ) as fetch_mock:
                proxied = scan_target(
                    "example.com",
                    args_for(db, skip_cached=True, proxy="http://127.0.0.1:8080"),
                    ["builtin"],
                    ["builtin"],
                )
            self.assertIsNotNone(proxied)
            fetch_mock.assert_called_once()

            with CacheStore(db) as store:
                store.conn.execute(
                    "UPDATE fetch_records SET updated_at = ?",
                    (int(time.time()) - 100,),
                )
                store.conn.commit()

            with patch(
                "tech_scan.fetch_pipeline.fetch_requests", return_value=fetch
            ) as fetch_mock:
                expired = scan_target(
                    "example.com",
                    args_for(db, skip_cached=True, cache_ttl=1),
                    ["builtin"],
                    ["builtin"],
                )
            self.assertIsNotNone(expired)
            fetch_mock.assert_called_once()

    def test_skip_cached_with_cache_only_skips_hits_and_emits_misses(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetch = FetchResult(
                input="https://cached.example",
                url="https://cached.example",
                final_url="https://cached.example",
                status=200,
                headers={"server": "nginx"},
                cookies={},
                body="ok",
                mode="requests",
            )
            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=fetch):
                scan_input(
                    "https://cached.example", args_for(db), ["builtin"], ["builtin"]
                )

            only_skip_args = args_for(db, mode="auto", cache="only", skip_cached=True)
            with patch(
                "tech_scan.cache.CacheStore.get",
                side_effect=AssertionError("should not read cached observation"),
            ):
                with patch(
                    "tech_scan.scanner.DetectionSignals.from_fetch",
                    side_effect=AssertionError("should not run detection"),
                ):
                    hit_results = scan_input(
                        "https://cached.example",
                        only_skip_args,
                        ["builtin"],
                        ["builtin"],
                    )
            self.assertEqual(hit_results, [])

            miss_results = scan_input(
                "https://missing.example",
                only_skip_args,
                ["builtin"],
                ["builtin"],
            )
            self.assertEqual(len(miss_results), 1)
            self.assertEqual(miss_results[0]["cache"]["reason"], "cache-only-miss")

    def test_skip_cached_with_cache_refresh_and_off_does_not_skip(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetch = FetchResult(
                input="example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={"server": "nginx"},
                cookies={},
                body="ok",
                mode="requests",
            )
            with patch("tech_scan.fetch_pipeline.fetch_requests", return_value=fetch):
                scan_target("example.com", args_for(db), ["builtin"], ["builtin"])

            with patch(
                "tech_scan.fetch_pipeline.fetch_requests", return_value=fetch
            ) as fetch_mock:
                refreshed = scan_target(
                    "example.com",
                    args_for(db, cache="refresh", skip_cached=True),
                    ["builtin"],
                    ["builtin"],
                )
                bypassed = scan_target(
                    "example.com",
                    args_for(db, cache="off", skip_cached=True),
                    ["builtin"],
                    ["builtin"],
                )

            self.assertIsNotNone(refreshed)
            assert refreshed is not None
            self.assertEqual(refreshed["cache"]["lookup"], "refresh")
            self.assertIsNotNone(bypassed)
            assert bypassed is not None
            self.assertEqual(bypassed["cache"]["lookup"], "bypass")
            self.assertEqual(fetch_mock.call_count, 2)


if __name__ == "__main__":
    unittest.main()
