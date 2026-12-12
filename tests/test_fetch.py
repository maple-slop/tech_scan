import asyncio
import json
import shutil
import io
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from importlib import resources
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from urllib3.exceptions import InsecureRequestWarning

from tech_scan.cache import is_cacheable_fetch
from tech_scan.diagnostics import Diagnostics, short_exception
from tech_scan.fetchers.adblock import (
    LazyAdblockRule,
    _rule_to_regex_source,
    is_blocked_script_url,
)
from tech_scan.fetchers.auto import browser_fallback_reason
from tech_scan.fetchers.browser import (
    AsyncBrowserPool,
    UBOL_ARCHIVE,
    UBOL_PACKAGE,
    UBOL_VERSION,
    browser_extension_identity,
    chromium_executable_path,
    ensure_ubol_extension_dir,
    ubol_extension_path,
)
from tech_scan.fetchers.requests import fetch_requests
from tech_scan.fetchers.resources import limited_text_from_bytes_or_text
from selectolax.lexbor import LexborHTMLParser

from tech_scan.html_extract import (
    extract_attrs,
    extract_meta,
    extract_meta_from_parser,
    extract_script_srcs,
    extract_script_srcs_from_parser,
    extract_url_attrs,
    extract_url_attrs_from_parser,
)
from tech_scan.models import FetchResult
from tech_scan.url_policy import redirect_target, same_hostname


class FakeResponse:
    def __init__(self, url, status_code=200, headers=None, text=""):
        self.url = url
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text
        self.content = text.encode("utf-8")
        self.encoding = "utf-8"
        self.cookies = []


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.urls = []
        self.kwargs = []

    def get(self, url, **kwargs):
        self.urls.append(url)
        self.kwargs.append(kwargs)
        return self.responses.pop(0)


class FakeBrowserRequest:
    def __init__(self, resource_type):
        self.resource_type = resource_type


class FakeBrowserResponse:
    def __init__(
        self,
        url="https://example.com/app",
        resource_type="document",
        status=200,
        headers=None,
        body=b"",
        body_error=None,
    ):
        self.url = url
        self.request = FakeBrowserRequest(resource_type)
        self.status = status
        self.headers = headers or {"server": "Chromium"}
        self._body = body
        self._body_error = body_error

    def body(self):
        if self._body_error:
            raise RuntimeError(self._body_error)
        return self._body


class AsyncFakeBrowserResponse(FakeBrowserResponse):
    async def body(self):
        if self._body_error:
            raise RuntimeError(self._body_error)
        return self._body


class AsyncFakePage:
    def __init__(self):
        self.main_frame = object()
        self.url = "https://example.com/app"
        self.routes = []
        self.handlers = {}
        self.closed = False

    async def route(self, pattern, handler):
        self.routes.append((pattern, handler))

    def on(self, event, handler):
        setattr(handler, "_pw_impl_instance_", object())
        self.handlers.setdefault(event, []).append(handler)

    async def goto(self, url, **kwargs):
        self.url = url
        responses = [
            AsyncFakeBrowserResponse(
                url, "document", headers={"server": "Chromium"}, body=b"<html></html>"
            ),
            AsyncFakeBrowserResponse(
                "https://example.com/app.js",
                "script",
                headers={"content-type": "application/javascript"},
                body=b"React.version='18.0.0'",
            ),
            AsyncFakeBrowserResponse(
                "https://example.com/app.css",
                "stylesheet",
                headers={"content-type": "text/css"},
                body=b"body{}",
            ),
            AsyncFakeBrowserResponse(
                "https://example.com/logo.png",
                "image",
                headers={"content-type": "image/png"},
                body=b"PNG",
            ),
            AsyncFakeBrowserResponse(
                "https://example.com/broken.js",
                "script",
                headers={"content-type": "application/javascript"},
                body_error="body failed",
            ),
        ]
        for response in responses:
            for handler in self.handlers.get("response", []):
                handler(response)
        return responses[0]

    async def content(self):
        return '<html><script src="/app.js"></script></html>'

    async def evaluate(self, script):
        if "Object.keys(window)" in script:
            return ["React"]
        return ["https://example.com/app.js"]

    async def close(self):
        self.closed = True


class AsyncFakeContext:
    def __init__(self, browser):
        self.browser = browser
        self.pages = []
        self.closed = False
        self.cleared_cookies = 0

    async def new_page(self):
        page = AsyncFakePage()
        self.pages.append(page)
        return page

    async def cookies(self):
        return [{"name": "sid", "value": "abc"}]

    async def clear_cookies(self):
        self.cleared_cookies += 1

    async def close(self):
        self.closed = True


class AsyncFakeBrowser:
    def __init__(self):
        self.contexts = []
        self.closed = False

    async def new_context(self, **kwargs):
        context = AsyncFakeContext(self)
        self.contexts.append((context, kwargs))
        return context

    async def close(self):
        self.closed = True


class AsyncFakeChromium:
    def __init__(self):
        self.launch_args = []
        self.persistent_launch_args = []
        self.browser = AsyncFakeBrowser()
        self.persistent_contexts = []

    async def launch(self, **kwargs):
        self.launch_args.append(kwargs)
        return self.browser

    async def launch_persistent_context(self, user_data_dir, **kwargs):
        context = AsyncFakeContext(self.browser)
        self.persistent_launch_args.append((user_data_dir, kwargs))
        self.persistent_contexts.append(context)
        return context


class AsyncFakePlaywright:
    def __init__(self):
        self.chromium = AsyncFakeChromium()
        self.stopped = False

    async def stop(self):
        self.stopped = True


class AsyncFakePlaywrightStarter:
    def __init__(self, playwright):
        self.playwright = playwright

    async def start(self):
        return self.playwright


def install_fake_async_playwright(playwright):
    async_api = SimpleNamespace(
        async_playwright=lambda: AsyncFakePlaywrightStarter(playwright)
    )
    return patch.dict(
        sys.modules,
        {
            "playwright": SimpleNamespace(),
            "playwright.async_api": async_api,
        },
    )


class FetchTests(unittest.TestCase):
    def test_vendored_adblock_rules_are_available(self):
        self.assertTrue(
            is_blocked_script_url(
                "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js"
            )
        )
        self.assertFalse(is_blocked_script_url("https://example.com/static/app.js"))

    def test_vendored_adblock_ignores_unsupported_optioned_rule(self):
        self.assertFalse(
            is_blocked_script_url(
                "https://static.zdassets.com/ekr/snippet.js?key=abc",
                "https://web-d.stargate.ignite.realestate.com.au/",
            )
        )

    def test_vendored_adblock_respects_third_party_script_rules(self):
        parsed = _rule_to_regex_source("||ads.example.test/ad.js$script,third-party")
        self.assertIsNotNone(parsed)
        assert parsed is not None
        source, required_literal, third_party_only, first_party_only = parsed
        rule = LazyAdblockRule(
            source, required_literal, third_party_only, first_party_only
        )
        url = "https://ads.example.test/ad.js"

        self.assertTrue(rule.matches(url, "https://example.com/"))
        self.assertFalse(rule.matches(url, "https://ads.example.test/"))

    def test_adblock_indexed_matcher_matches_bruteforce_rules(self):
        from tech_scan.fetchers.adblock import (
            DATA_PACKAGE,
            LIST_FILES,
            _rule_to_regex_source,
        )

        brute_rules = []
        for name in LIST_FILES:
            text = (
                resources.files(DATA_PACKAGE).joinpath(name).read_text(encoding="utf-8")
            )
            for line in text.splitlines():
                parsed = _rule_to_regex_source(line)
                if parsed is not None:
                    brute_rules.append(LazyAdblockRule(*parsed))

        cases = [
            (
                "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
                "https://example.com/",
            ),
            (
                "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
                None,
            ),
            ("https://www.google-analytics.com/analytics.js", "https://example.com/"),
            (
                "https://www.google-analytics.com/analytics.js",
                "https://www.google-analytics.com/",
            ),
            ("https://AD.DOUBLECLICK.NET/ddm/adj/test.js", "https://example.com/"),
            ("https://doubleclick.net:8443/tag.js", "https://example.com/"),
            ("https://qq.com/report", "https://example.com/"),
            ("https://qq.com/report/extra", "https://example.com/"),
            ("https://ads.example.com./app.js", "https://example.com/"),
            ("https://[::1]/static/app.js", "https://example.com/"),
            ("http:///relative-no-host.js", "https://example.com/"),
            ("https://example.com/static/app.js", "https://example.com/"),
            (
                "https://dka575ofm4ao0.cloudfront.net/assets/jquery-3.5.1.min.js",
                "https://public.statuspage.io/",
            ),
            (
                "https://www.recaptcha.net/recaptcha/enterprise.js?render=explicit",
                "https://public.statuspage.io/",
            ),
            (
                "https://cdnjs.cloudflare.com/polyfill/v3/polyfill.js",
                "https://public.statuspage.io/",
            ),
            (
                "https://static.zdassets.com/ekr/snippet.js?key=abc",
                "https://web-d.stargate.ignite.realestate.com.au/",
            ),
        ]

        for url, doc_url in cases:
            with self.subTest(url=url, doc_url=doc_url):
                expected = any(rule.matches(url, doc_url) for rule in brute_rules)
                self.assertEqual(is_blocked_script_url(url, doc_url), expected)

    def test_adblock_concurrent_matching_is_thread_safe(self):
        from concurrent.futures import ThreadPoolExecutor

        urls = [
            ("https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js", True),
            ("https://www.google-analytics.com/analytics.js", True),
            ("https://qq.com/report", True),
            ("https://example.com/static/app.js", False),
            ("https://dka575ofm4ao0.cloudfront.net/packs/common.chunk.js", False),
        ] * 10

        def check(item):
            url, expected = item
            return is_blocked_script_url(url, "https://example.com/") == expected

        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(check, urls))
        self.assertTrue(all(results))

    def test_same_hostname_ignores_scheme_but_not_host(self):
        self.assertTrue(same_hostname("https://example.com", "http://example.com/path"))
        self.assertFalse(
            same_hostname("https://example.com", "https://www.example.com")
        )
        self.assertFalse(same_hostname("https://example.com", "https://google.com"))

    def test_redirect_target_resolves_relative_location(self):
        self.assertEqual(
            redirect_target("https://example.com/a/b", "../login"),
            "https://example.com/login",
        )

    def test_fetch_requests_and_signals_tolerate_malformed_embedded_urls(self):
        response = FakeResponse(
            "https://example.com/",
            status_code=200,
            headers={"Location": "http://a["},
            text='<script src="http://a["></script><a href="http://b[">x</a>',
        )

        class FakeSession:
            def get(self, url, **kwargs):
                return response

        with patch(
            "tech_scan.fetchers.requests.requests.Session", return_value=FakeSession()
        ):
            fetched = fetch_requests(
                "https://example.com", "https://example.com", 5, None
            )

        self.assertEqual(fetched.status, 200)
        self.assertIsNone(fetched.error)
        self.assertEqual(fetched.script_srcs, [])
        self.assertTrue(is_blocked_script_url("http://a[", "https://example.com"))

        from tech_scan.providers.signals import DetectionSignals

        signals = DetectionSignals.from_fetch(fetched)
        self.assertEqual(signals.embedded_urls, [])
        self.assertEqual(signals.script_urls, [])

    def test_shared_html_extractors_handle_scripts_meta_and_urls(self):
        body = (
            '<meta name="csrf-token" content="abc">'
            '<script src="/app.js"></script>'
            '<a href="/admin"></a>'
            '<form action="/save" formaction="/alternate"></form>'
        )

        self.assertEqual(extract_script_srcs(body), ["/app.js"])
        self.assertEqual(extract_meta(body), {"csrf-token": ["abc"]})
        self.assertEqual(
            extract_url_attrs(body),
            ["/app.js", "/admin", "/save", "/alternate"],
        )
        parser = LexborHTMLParser(body)
        self.assertEqual(
            extract_script_srcs_from_parser(parser), extract_script_srcs(body)
        )
        self.assertEqual(extract_meta_from_parser(parser), extract_meta(body))
        self.assertEqual(extract_url_attrs_from_parser(parser), extract_url_attrs(body))
        self.assertEqual(extract_script_srcs_from_parser(None), [])
        self.assertEqual(extract_meta_from_parser(None), {})
        self.assertEqual(extract_url_attrs_from_parser(None), [])

    def test_shared_html_extractors_use_html_parser_attributes(self):
        body = (
            '<meta property="og:title" content="Title">'
            '<meta http-equiv=refresh content="0;url=/login">'
            "<script src=/bare.js defer></script>"
            '<a HREF="/mixed-case"></a>'
        )

        self.assertEqual(
            extract_attrs('src=/bare.js defer data-Foo="Bar"'),
            {
                "src": "/bare.js",
                "defer": "",
                "data-foo": "Bar",
            },
        )
        self.assertEqual(extract_script_srcs(body), ["/bare.js"])
        self.assertEqual(
            extract_meta(body),
            {
                "og:title": ["Title"],
                "refresh": ["0;url=/login"],
            },
        )
        self.assertEqual(extract_url_attrs(body), ["/bare.js", "/mixed-case"])

    def test_requests_follow_same_host_redirect(self):
        session = FakeSession(
            [
                FakeResponse(
                    "https://example.com",
                    302,
                    {"location": "https://example.com/login"},
                ),
                FakeResponse(
                    "https://example.com/login",
                    200,
                    {"server": "Apache"},
                    "ok",
                ),
            ]
        )

        with patch(
            "tech_scan.fetchers.requests.requests.Session", return_value=session
        ):
            result = fetch_requests("example.com", "https://example.com", 5, None)

        self.assertEqual(
            session.urls, ["https://example.com", "https://example.com/login"]
        )
        self.assertEqual(result.final_url, "https://example.com/login")
        self.assertEqual(result.status, 200)
        self.assertEqual(result.headers, {"server": "Apache"})
        redirects = [
            resource for resource in result.resources if resource.kind == "redirect"
        ]
        self.assertEqual(len(redirects), 1)
        self.assertEqual(redirects[0].url, "https://example.com")
        self.assertEqual(redirects[0].final_url, "https://example.com/login")
        self.assertEqual(redirects[0].status, 302)
        self.assertEqual(result.primary_resource.kind, "document")

    def test_requests_passes_proxy_and_tls_options(self):
        session = FakeSession([FakeResponse("https://example.com", 200, {}, "ok")])

        with patch(
            "tech_scan.fetchers.requests.requests.Session", return_value=session
        ):
            fetch_requests(
                "example.com",
                "https://example.com",
                5,
                "socks5h://127.0.0.1:1080",
                "/tmp/ca.pem",
            )

        self.assertEqual(
            session.kwargs[0]["proxies"],
            {
                "http": "socks5h://127.0.0.1:1080",
                "https": "socks5h://127.0.0.1:1080",
            },
        )
        self.assertEqual(session.kwargs[0]["verify"], "/tmp/ca.pem")

    def test_requests_does_not_request_brotli_without_decoder_dependency(self):
        session = FakeSession([FakeResponse("https://example.com", 200, {}, "ok")])

        with patch(
            "tech_scan.fetchers.requests.requests.Session", return_value=session
        ):
            fetch_requests("example.com", "https://example.com", 5, None)

        self.assertEqual(
            session.kwargs[0]["headers"]["Accept-Encoding"], "gzip, deflate"
        )
        self.assertNotIn("br", session.kwargs[0]["headers"]["Accept-Encoding"])

    def test_resource_text_decode_falls_back_for_invalid_encoding(self):
        self.assertEqual(
            limited_text_from_bytes_or_text(b"console.log('ok')", encoding="js"),
            "console.log('ok')",
        )
        self.assertEqual(
            limited_text_from_bytes_or_text(
                None, text="console.log('ok')", encoding="js"
            ),
            "console.log('ok')",
        )

    def test_requests_insecure_disables_tls_verification(self):
        session = FakeSession([FakeResponse("https://example.com", 200, {}, "ok")])

        with patch(
            "tech_scan.fetchers.requests.requests.Session", return_value=session
        ):
            fetch_requests(
                "example.com", "https://example.com", 5, "http://proxy:8080", False
            )

        self.assertEqual(
            session.kwargs[0]["proxies"],
            {"http": "http://proxy:8080", "https": "http://proxy:8080"},
        )
        self.assertIs(session.kwargs[0]["verify"], False)

    def test_requests_insecure_suppresses_urllib3_warning(self):
        class WarningSession(FakeSession):
            def get(self, url, **kwargs):
                warnings.warn("unverified request", InsecureRequestWarning)
                return super().get(url, **kwargs)

        session = WarningSession([FakeResponse("https://example.com", 200, {}, "ok")])

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with patch(
                "tech_scan.fetchers.requests.requests.Session", return_value=session
            ):
                fetch_requests("example.com", "https://example.com", 5, None, False)

        self.assertEqual(
            [
                warning
                for warning in caught
                if issubclass(warning.category, InsecureRequestWarning)
            ],
            [],
        )

    def test_requests_fetches_visible_script_subresources(self):
        session = FakeSession(
            [
                FakeResponse(
                    "https://example.com/app",
                    200,
                    {},
                    '<script src="/static/app.js"></script>'
                    '<script src="https://cdn.example.net/lib.js"></script>',
                ),
                FakeResponse(
                    "https://example.com/static/app.js",
                    200,
                    {},
                    "React.version='18.0.0'",
                ),
                FakeResponse(
                    "https://cdn.example.net/lib.js", 200, {}, "window.Vue={}"
                ),
            ]
        )

        with patch(
            "tech_scan.fetchers.requests.requests.Session", return_value=session
        ):
            with patch(
                "tech_scan.fetchers.requests.is_blocked_script_url", return_value=False
            ):
                result = fetch_requests(
                    "example.com", "https://example.com/app", 5, None
                )

        self.assertEqual(session.urls[0], "https://example.com/app")
        self.assertEqual(
            set(session.urls[1:]),
            {"https://example.com/static/app.js", "https://cdn.example.net/lib.js"},
        )
        self.assertEqual(result.primary_resource.kind, "document")
        self.assertEqual(
            [resource.kind for resource in result.resources],
            ["document", "script", "script"],
        )
        self.assertEqual(result.resources[1].parent_id, result.primary_resource_id)
        self.assertIn("React.version", result.resources[1].body)
        self.assertEqual(
            result.script_srcs,
            ["https://example.com/static/app.js", "https://cdn.example.net/lib.js"],
        )

    def test_requests_fetches_script_subresources_concurrently(self):
        active = 0
        max_active = 0
        lock = threading.Lock()

        class SlowScriptSession:
            def get(self, url, **kwargs):
                nonlocal active, max_active
                if url == "https://example.com/app":
                    return FakeResponse(
                        url,
                        200,
                        {},
                        "".join(
                            f'<script src="/static/{index}.js"></script>'
                            for index in range(4)
                        ),
                    )
                with lock:
                    active += 1
                    max_active = max(max_active, active)
                try:
                    time.sleep(0.05)
                    return FakeResponse(url, 200, {}, f"script {url}")
                finally:
                    with lock:
                        active -= 1

        with patch(
            "tech_scan.fetchers.requests.requests.Session",
            side_effect=SlowScriptSession,
        ):
            with patch(
                "tech_scan.fetchers.requests.is_blocked_script_url", return_value=False
            ):
                result = fetch_requests(
                    "example.com", "https://example.com/app", 5, None
                )

        self.assertGreater(max_active, 1)
        self.assertEqual(
            [resource.url for resource in result.script_resources],
            [f"https://example.com/static/{index}.js" for index in range(4)],
        )

    def test_requests_reuses_worker_sessions_clears_cookies_and_closes_all(self):
        from tech_scan.fetchers import requests as req_mod

        created = []
        created_lock = threading.Lock()

        class TrackingCookieJar:
            def __init__(self):
                self.cleared = 0
                self.items = {}

            def clear(self):
                self.cleared += 1
                self.items.clear()

        class PooledScriptSession:
            def __init__(self):
                self.cookies = TrackingCookieJar()
                self.closed = 0
                self.fetches = 0
                with created_lock:
                    created.append(self)

            def get(self, url, **kwargs):
                self.fetches += 1
                if url == "https://example.com/app":
                    return FakeResponse(
                        url,
                        200,
                        {},
                        "".join(
                            f'<script src="https://cdn.example.net/{index}.js"></script>'
                            for index in range(12)
                        ),
                    )
                self.cookies.items["sid"] = url
                if url.endswith("/5.js"):
                    raise req_mod.requests.RequestException("script boom")
                time.sleep(0.01)
                return FakeResponse(url, 200, {}, f"script {url}")

            def close(self):
                self.closed += 1

        with patch(
            "tech_scan.fetchers.requests.requests.Session",
            side_effect=PooledScriptSession,
        ):
            with patch(
                "tech_scan.fetchers.requests.is_blocked_script_url", return_value=False
            ):
                result = fetch_requests(
                    "example.com", "https://example.com/app", 5, None
                )

        self.assertEqual(len(result.script_resources), 12)
        self.assertEqual(result.script_resources[5].error, "script boom")
        # 1 main document session + at most MAX_SCRIPT_FETCH_WORKERS worker sessions
        worker_sessions = created[1:]
        self.assertGreaterEqual(len(worker_sessions), 1)
        self.assertLessEqual(len(worker_sessions), req_mod.MAX_SCRIPT_FETCH_WORKERS)
        self.assertEqual(sum(s.fetches for s in worker_sessions), 12)
        self.assertEqual(sum(s.cookies.cleared for s in worker_sessions), 12)
        for s in created:
            self.assertEqual(s.closed, 1)
            self.assertEqual(s.cookies.items, {})

    def test_requests_single_script_fast_path_closes_session(self):
        created = []

        class SingleScriptSession:
            def __init__(self):
                self.cookies = {"a": "b"}
                self.closed = 0
                created.append(self)

            def get(self, url, **kwargs):
                if url == "https://example.com/app":
                    return FakeResponse(
                        url, 200, {}, '<script src="/only.js"></script>'
                    )
                return FakeResponse(url, 200, {}, "console.log(1)")

            def close(self):
                self.closed += 1

        with patch(
            "tech_scan.fetchers.requests.requests.Session",
            side_effect=SingleScriptSession,
        ):
            with patch(
                "tech_scan.fetchers.requests.is_blocked_script_url", return_value=False
            ):
                result = fetch_requests(
                    "example.com", "https://example.com/app", 5, None
                )

        self.assertEqual(len(result.script_resources), 1)
        self.assertEqual(result.script_resources[0].body, "console.log(1)")
        self.assertEqual(len(created), 2)
        self.assertEqual([s.closed for s in created], [1, 1])
        self.assertEqual(created[1].cookies, {})

    def test_requests_passes_proxy_and_tls_options_to_script_fetches(self):
        session = FakeSession(
            [
                FakeResponse(
                    "https://example.com", 200, {}, '<script src="/app.js"></script>'
                ),
                FakeResponse("https://example.com/app.js", 200, {}, "ok"),
            ]
        )

        with patch(
            "tech_scan.fetchers.requests.requests.Session", return_value=session
        ):
            with patch(
                "tech_scan.fetchers.requests.is_blocked_script_url", return_value=False
            ):
                fetch_requests(
                    "example.com", "https://example.com", 5, "http://proxy:8080", False
                )

        self.assertEqual(len(session.kwargs), 2)
        self.assertEqual(
            session.kwargs[1]["proxies"],
            {"http": "http://proxy:8080", "https": "http://proxy:8080"},
        )
        self.assertIs(session.kwargs[1]["verify"], False)

    def test_requests_records_script_fetch_errors_without_failing_document(self):
        class ErrorSession(FakeSession):
            def get(self, url, **kwargs):
                if url.endswith("/app.js"):
                    raise RuntimeError("wrong exception")
                return super().get(url, **kwargs)

        session = ErrorSession(
            [
                FakeResponse(
                    "https://example.com", 200, {}, '<script src="/app.js"></script>'
                )
            ]
        )

        with patch(
            "tech_scan.fetchers.requests.requests.Session", return_value=session
        ):
            with patch(
                "tech_scan.fetchers.requests.is_blocked_script_url", return_value=False
            ):
                with patch(
                    "tech_scan.fetchers.requests.requests.RequestException",
                    Exception,
                ):
                    result = fetch_requests(
                        "example.com", "https://example.com", 5, None
                    )

        self.assertEqual(result.status, 200)
        self.assertEqual(result.resources[1].kind, "script")
        self.assertEqual(result.resources[1].error, "wrong exception")

    def test_requests_primary_fetch_errors_include_traceback(self):
        class ErrorSession(FakeSession):
            def get(self, url, **kwargs):
                raise RuntimeError(f"cannot fetch {url}")

        with patch(
            "tech_scan.fetchers.requests.requests.Session",
            return_value=ErrorSession([]),
        ):
            with patch(
                "tech_scan.fetchers.requests.requests.RequestException", Exception
            ):
                result = fetch_requests("example.com", "https://example.com", 5, None)

        self.assertIsNone(result.status)
        assert result.error is not None
        self.assertIn("cannot fetch https://example.com", result.error)
        self.assertNotIn("Traceback (most recent call last):", result.error)

    def test_requests_primary_fetch_errors_include_traceback_when_requested(self):
        class ErrorSession(FakeSession):
            def get(self, url, **kwargs):
                raise RuntimeError(f"cannot fetch {url}")

        with patch(
            "tech_scan.fetchers.requests.requests.Session",
            return_value=ErrorSession([]),
        ):
            with patch(
                "tech_scan.fetchers.requests.requests.RequestException", Exception
            ):
                result = fetch_requests(
                    "example.com",
                    "https://example.com",
                    5,
                    None,
                    include_traceback=True,
                )

        assert result.error is not None
        self.assertIn("Traceback (most recent call last):", result.error)

    def test_requests_does_not_fetch_adblock_filtered_scripts(self):
        session = FakeSession(
            [
                FakeResponse(
                    "https://example.com",
                    200,
                    {},
                    '<script src="/app.js"></script><script src="/ads/banner.js"></script>',
                ),
                FakeResponse("https://example.com/app.js", 200, {}, "ok"),
            ]
        )

        def blocked(url, document_url=None):
            return "/ads/" in url

        with patch(
            "tech_scan.fetchers.requests.requests.Session", return_value=session
        ):
            with patch(
                "tech_scan.fetchers.requests.is_blocked_script_url", side_effect=blocked
            ):
                result = fetch_requests("example.com", "https://example.com", 5, None)

        self.assertEqual(
            session.urls, ["https://example.com", "https://example.com/app.js"]
        )
        self.assertEqual(
            [resource.url for resource in result.script_resources],
            ["https://example.com/app.js"],
        )

    def test_requests_stop_script_before_cross_host_redirect(self):
        session = FakeSession(
            [
                FakeResponse(
                    "https://example.com", 200, {}, '<script src="/app.js"></script>'
                ),
                FakeResponse(
                    "https://example.com/app.js",
                    302,
                    {"location": "https://cdn.example.net/app.js"},
                    "",
                ),
            ]
        )

        with patch(
            "tech_scan.fetchers.requests.requests.Session", return_value=session
        ):
            with patch(
                "tech_scan.fetchers.requests.is_blocked_script_url", return_value=False
            ):
                result = fetch_requests("example.com", "https://example.com", 5, None)

        self.assertEqual(
            session.urls, ["https://example.com", "https://example.com/app.js"]
        )
        self.assertEqual(result.script_resources[0].status, 302)

    def test_requests_uses_http_proxy_for_http_target(self):
        received = []

        class ProxyHandler(socketserver.BaseRequestHandler):
            def handle(self):
                data = self.request.recv(4096)
                received.append(data.decode("iso-8859-1"))
                self.request.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/html\r\n"
                    b"Content-Length: 2\r\n"
                    b"Connection: close\r\n"
                    b"\r\nok"
                )

        try:
            server = socketserver.TCPServer(("127.0.0.1", 0), ProxyHandler)
        except PermissionError:
            self.skipTest("local sockets are not permitted in this sandbox")
        with server:
            thread = threading.Thread(target=server.handle_request)
            thread.start()
            result = fetch_requests(
                "example.test",
                "http://example.test/",
                5,
                f"http://127.0.0.1:{server.server_address[1]}",
            )
            thread.join(timeout=5)

        self.assertEqual(result.status, 200)
        self.assertTrue(received)
        self.assertIn("GET http://example.test/ HTTP/1.1", received[0])

    def test_requests_can_use_mitmproxy_socks_proxy_when_available(self):
        if shutil.which("mitmdump") is None:
            self.skipTest("mitmdump is not installed")
        try:
            import socks  # noqa: F401
        except ImportError:
            self.skipTest("requests SOCKS support is not installed")

        origin_received = []

        class OriginHandler(socketserver.BaseRequestHandler):
            def handle(self):
                data = self.request.recv(4096)
                origin_received.append(data.decode("iso-8859-1"))
                self.request.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Length: 2\r\n"
                    b"Connection: close\r\n"
                    b"\r\nok"
                )

        try:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                proxy_port = sock.getsockname()[1]
        except PermissionError:
            self.skipTest("local sockets are not permitted in this sandbox")

        try:
            origin = socketserver.TCPServer(("127.0.0.1", 0), OriginHandler)
        except PermissionError:
            self.skipTest("local sockets are not permitted in this sandbox")
        with origin:
            origin.timeout = 1.0
            origin_thread = threading.Thread(target=origin.handle_request, daemon=True)
            origin_thread.start()
            proc = subprocess.Popen(
                [
                    "mitmdump",
                    "--mode",
                    "socks5",
                    "--listen-host",
                    "127.0.0.1",
                    "--listen-port",
                    str(proxy_port),
                    "--set",
                    "termlog_verbosity=error",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                deadline = time.time() + 10
                while time.time() < deadline:
                    with socket.socket() as probe:
                        if probe.connect_ex(("127.0.0.1", proxy_port)) == 0:
                            break
                    time.sleep(0.1)
                else:
                    self.skipTest("mitmdump did not start")

                result = fetch_requests(
                    "local",
                    f"http://127.0.0.1:{origin.server_address[1]}/",
                    5,
                    f"socks5h://127.0.0.1:{proxy_port}",
                )
                origin_thread.join(timeout=5)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()

        self.assertEqual(result.status, 200)
        self.assertTrue(origin_received)
        self.assertIn("GET / HTTP/1.1", origin_received[0])

    def test_requests_stop_before_cross_host_redirect(self):
        session = FakeSession(
            [
                FakeResponse(
                    "https://example.com",
                    302,
                    {"location": "https://accounts.google.com/o/sso"},
                )
            ]
        )

        with patch(
            "tech_scan.fetchers.requests.requests.Session", return_value=session
        ):
            result = fetch_requests("example.com", "https://example.com", 5, None)

        self.assertEqual(session.urls, ["https://example.com"])
        self.assertEqual(result.final_url, "https://example.com")
        self.assertEqual(result.status, 302)
        self.assertEqual(result.body, "")
        self.assertEqual(
            [resource.kind for resource in result.resources],
            ["document"],
        )

    def test_requests_redirect_trace_uses_diagnostics(self):
        stderr = io.StringIO()
        diagnostics = Diagnostics(verbosity=1, stream=stderr)
        session = FakeSession(
            [
                FakeResponse(
                    "https://example.com",
                    302,
                    {"location": "https://example.com/login"},
                ),
                FakeResponse(
                    "https://example.com/login",
                    302,
                    {"location": "https://idp.example.net/sso"},
                ),
            ]
        )

        with patch(
            "tech_scan.fetchers.requests.requests.Session", return_value=session
        ):
            fetch_requests(
                "example.com",
                "https://example.com",
                5,
                None,
                diagnostics=diagnostics,
            )

        logs = stderr.getvalue()
        self.assertIn(
            "requests redirect: https://example.com -> https://example.com/login", logs
        )
        self.assertIn("requests redirect stopped:", logs)

    def test_chromium_path_prefers_environment(self):
        with patch.dict("os.environ", {"CHROMIUM_PATH": "/custom/chromium"}):
            with patch("tech_scan.fetchers.browser.os.access", return_value=True):
                self.assertEqual(chromium_executable_path(), "/custom/chromium")

    def test_chromium_path_uses_system_chromium(self):
        with patch.dict("os.environ", {}, clear=True):
            with patch("tech_scan.fetchers.browser.os.access", return_value=True):
                self.assertEqual(chromium_executable_path(), "/usr/bin/chromium")

    def test_chromium_path_falls_back_to_playwright_default(self):
        with patch.dict("os.environ", {}, clear=True):
            with patch("tech_scan.fetchers.browser.os.access", return_value=False):
                self.assertIsNone(chromium_executable_path())

    def test_chromium_path_detects_chromium_browser_fallback(self):
        with patch.dict("os.environ", {}, clear=True):
            with patch(
                "tech_scan.fetchers.browser.os.access",
                side_effect=lambda path, mode: path == "/usr/bin/chromium-browser",
            ):
                self.assertEqual(
                    chromium_executable_path(), "/usr/bin/chromium-browser"
                )

    def test_async_browser_pool_formats_missing_executable_and_keeps_uncacheable(self):
        class MissingExecutableChromium(AsyncFakeChromium):
            async def launch_persistent_context(self, profile_dir, **kwargs):
                raise RuntimeError(
                    "BrowserType.launch_persistent_context: Executable doesn't exist at "
                    "/home/user/.cache/ms-playwright/chromium-1228/chrome-linux/chrome\n"
                    "Please run the following command to download new browsers:\n"
                    "    playwright install"
                )

        async def run():
            playwright = AsyncFakePlaywright()
            playwright.chromium = MissingExecutableChromium()
            with tempfile.TemporaryDirectory() as tmpdir:
                with patch.dict("os.environ", {"XDG_CACHE_HOME": tmpdir}):
                    with install_fake_async_playwright(playwright):
                        async with AsyncBrowserPool(
                            proxy=None, concurrency=1, enable_extension=True
                        ) as pool:
                            return await pool.fetch(
                                "one.example", "https://one.example", 5
                            )

        result = asyncio.run(run())
        self.assertIsNotNone(result.error)
        self.assertIn("tech-scan playwright install chromium", result.error or "")
        self.assertFalse(is_cacheable_fetch(result))

    def test_async_browser_pool_formats_missing_shared_libs_and_keeps_uncacheable(self):
        class MissingDepsChromium(AsyncFakeChromium):
            async def launch(self, **kwargs):
                raise RuntimeError(
                    "BrowserType.launch: Target page, context or browser has been closed\n"
                    "chrome: error while loading shared libraries: libgbm.so.1: cannot open shared object file"
                )

        async def run():
            playwright = AsyncFakePlaywright()
            playwright.chromium = MissingDepsChromium()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=False
                ) as pool:
                    return await pool.fetch("one.example", "https://one.example", 5)

        result = asyncio.run(run())
        self.assertIsNotNone(result.error)
        self.assertIn("tech-scan playwright install-deps chromium", result.error or "")
        self.assertFalse(is_cacheable_fetch(result))

    def test_async_browser_pool_raw_mode_uses_isolated_contexts_concurrently(self):
        async def run():
            playwright = AsyncFakePlaywright()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=2, enable_extension=False
                ) as pool:
                    first, second = await asyncio.gather(
                        pool.fetch("one.example", "https://one.example", 5),
                        pool.fetch("two.example", "https://two.example", 5),
                    )
                return playwright, first, second

        playwright, first, second = asyncio.run(run())

        self.assertEqual(len(playwright.chromium.launch_args), 1)
        self.assertEqual(len(playwright.chromium.persistent_launch_args), 0)
        self.assertEqual(len(playwright.chromium.browser.contexts), 2)
        self.assertTrue(
            all(context.closed for context, _ in playwright.chromium.browser.contexts)
        )
        self.assertTrue(playwright.chromium.browser.closed)
        self.assertTrue(playwright.stopped)
        self.assertEqual(first.browser_globals, ["React"])
        self.assertEqual(second.script_srcs, ["https://example.com/app.js"])

    def test_async_browser_pool_extension_mode_uses_persistent_context_pool(self):
        async def run():
            started = 0
            both_started = asyncio.Event()

            class ConcurrentPage(AsyncFakePage):
                async def goto(self, url, **kwargs):
                    nonlocal started
                    started += 1
                    if started >= 2:
                        both_started.set()
                    await both_started.wait()
                    return await super().goto(url, **kwargs)

            class ConcurrentContext(AsyncFakeContext):
                async def new_page(self):
                    page = ConcurrentPage()
                    self.pages.append(page)
                    return page

            class ConcurrentChromium(AsyncFakeChromium):
                async def launch_persistent_context(self, user_data_dir, **kwargs):
                    context = ConcurrentContext(self.browser)
                    self.persistent_launch_args.append((user_data_dir, kwargs))
                    self.persistent_contexts.append(context)
                    return context

            playwright = AsyncFakePlaywright()
            playwright.chromium = ConcurrentChromium()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=2, enable_extension=True
                ) as pool:
                    first, second = await asyncio.gather(
                        pool.fetch("one.example", "https://one.example", 5),
                        pool.fetch("two.example", "https://two.example", 5),
                    )
                return playwright, first, second

        playwright, first, second = asyncio.run(run())

        self.assertEqual(len(playwright.chromium.launch_args), 0)
        self.assertEqual(len(playwright.chromium.persistent_launch_args), 2)
        self.assertTrue(
            all(context.closed for context in playwright.chromium.persistent_contexts)
        )
        self.assertTrue(playwright.stopped)
        self.assertEqual(
            sum(
                context.cleared_cookies
                for context in playwright.chromium.persistent_contexts
            ),
            2,
        )
        self.assertEqual(first.status, 200)
        self.assertEqual(second.status, 200)

    def test_async_browser_pool_extension_mode_launches_slots_lazily(self):
        async def run():
            playwright = AsyncFakePlaywright()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=4, enable_extension=True
                ) as pool:
                    await pool.fetch("one.example", "https://one.example", 5)
                    await pool.fetch("two.example", "https://two.example", 5)
                return playwright

        playwright = asyncio.run(run())

        self.assertEqual(len(playwright.chromium.persistent_launch_args), 1)
        self.assertTrue(playwright.chromium.persistent_contexts[0].closed)
        self.assertTrue(playwright.stopped)

    def test_async_browser_pool_extension_mode_recycles_context_and_deletes_profile_dir(
        self,
    ):
        async def run():
            playwright = AsyncFakePlaywright()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None,
                    concurrency=1,
                    enable_extension=True,
                    max_fetches_per_context=2,
                ) as pool:
                    await pool.fetch("one.example", "https://one.example", 5)
                    first_dir = Path(playwright.chromium.persistent_launch_args[0][0])
                    self.assertTrue(first_dir.exists())
                    await pool.fetch("two.example", "https://two.example", 5)
                    self.assertTrue(playwright.chromium.persistent_contexts[0].closed)
                    self.assertFalse(first_dir.exists())
                    await pool.fetch("three.example", "https://three.example", 5)
                    second_dir = Path(playwright.chromium.persistent_launch_args[1][0])
                    self.assertTrue(second_dir.exists())
                return playwright, first_dir, second_dir

        playwright, first_dir, second_dir = asyncio.run(run())

        self.assertEqual(len(playwright.chromium.persistent_launch_args), 2)
        self.assertTrue(
            all(context.closed for context in playwright.chromium.persistent_contexts)
        )
        self.assertFalse(first_dir.exists())
        self.assertFalse(second_dir.exists())

    def test_async_browser_pool_extension_mode_recycles_unhealthy_contexts(self):
        async def run():
            class FlakyPage(AsyncFakePage):
                def __init__(self, fail_close=False, target_closed=False):
                    super().__init__()
                    self.fail_close = fail_close
                    self.target_closed = target_closed

                async def goto(self, url, **kwargs):
                    if self.target_closed:
                        raise RuntimeError(
                            "Target page, context or browser has been closed"
                        )
                    return await super().goto(url, **kwargs)

                async def close(self):
                    if self.fail_close:
                        raise RuntimeError("close failed")
                    await super().close()

            class FlakyContext(AsyncFakeContext):
                def __init__(
                    self,
                    browser,
                    *,
                    fail_close=False,
                    target_closed=False,
                    fail_second_clear=False,
                    mark_closed_after_first=False,
                ):
                    super().__init__(browser)
                    self.fail_close = fail_close
                    self.target_closed = target_closed
                    self.fail_second_clear = fail_second_clear
                    self.mark_closed_after_first = mark_closed_after_first
                    self._is_closed = False

                def is_closed(self):
                    return self._is_closed

                async def clear_cookies(self):
                    self.cleared_cookies += 1
                    if self.fail_second_clear and self.cleared_cookies >= 2:
                        raise RuntimeError("context dead")

                async def new_page(self):
                    page = FlakyPage(
                        fail_close=self.fail_close, target_closed=self.target_closed
                    )
                    self.pages.append(page)
                    if self.mark_closed_after_first:
                        self._is_closed = True
                    return page

            specs = [
                {"fail_close": True},
                {"target_closed": True},
                {"mark_closed_after_first": True},
                {"fail_second_clear": True},
                {},
            ]

            class FlakyChromium(AsyncFakeChromium):
                async def launch_persistent_context(self, user_data_dir, **kwargs):
                    spec = specs.pop(0) if specs else {}
                    context = FlakyContext(self.browser, **spec)
                    self.persistent_launch_args.append((user_data_dir, kwargs))
                    self.persistent_contexts.append(context)
                    return context

            playwright = AsyncFakePlaywright()
            playwright.chromium = FlakyChromium()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None,
                    concurrency=1,
                    enable_extension=True,
                    max_fetches_per_context=25,
                ) as pool:
                    # 1: page.close() raises -> recycled
                    await pool.fetch("one.example", "https://one.example", 5)
                    # 2: goto raises target-closed -> recycled
                    await pool.fetch("two.example", "https://two.example", 5)
                    # 3: context.is_closed() flips True -> recycled
                    await pool.fetch("three.example", "https://three.example", 5)
                    # 4: succeeds on context #4, then clear_cookies fails on fetch #5 -> replaced with context #5
                    await pool.fetch("four.example", "https://four.example", 5)
                    fifth = await pool.fetch("five.example", "https://five.example", 5)
                return playwright, fifth

        playwright, fifth = asyncio.run(run())

        self.assertEqual(len(playwright.chromium.persistent_launch_args), 5)
        self.assertEqual(fifth.status, 200)
        self.assertIsNone(fifth.error)
        self.assertTrue(
            all(context.closed for context in playwright.chromium.persistent_contexts)
        )
        for profile_dir, _ in playwright.chromium.persistent_launch_args:
            self.assertFalse(Path(profile_dir).exists())

    def test_async_browser_pool_startup_error_fails_fast_without_retrying_launches(
        self,
    ):
        class BrokenChromium(AsyncFakeChromium):
            def __init__(self):
                super().__init__()
                self.attempts = 0

            async def launch_persistent_context(self, user_data_dir, **kwargs):
                self.attempts += 1
                self.persistent_launch_args.append((user_data_dir, kwargs))
                raise RuntimeError("cannot launch browser")

        playwright = AsyncFakePlaywright()
        playwright.chromium = BrokenChromium()

        async def run():
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(proxy=None, concurrency=2) as pool:
                    first = await pool.fetch("one.example", "https://one.example", 5)
                    second = await pool.fetch("two.example", "https://two.example", 5)
                return first, second

        first, second = asyncio.run(run())

        self.assertEqual(playwright.chromium.attempts, 1)
        self.assertEqual(first.error, "cannot launch browser")
        self.assertEqual(second.error, "cannot launch browser")
        self.assertTrue(playwright.stopped)
        for profile_dir, _ in playwright.chromium.persistent_launch_args:
            self.assertFalse(Path(profile_dir).exists())

    def test_async_browser_pool_closes_popup_pages_without_closing_anchor_page(self):
        async def run():
            anchor = AsyncFakePage()
            anchor.url = "about:blank"
            popup = AsyncFakePage()
            popup.url = "https://ads.example/popup"

            class PopupContext(AsyncFakeContext):
                def __init__(self, browser):
                    super().__init__(browser)
                    self.pages = [anchor]

                async def new_page(self):
                    ctx = self

                    class SpawningPage(AsyncFakePage):
                        async def goto(self, url, **kwargs):
                            ctx.pages.append(popup)
                            return await super().goto(url, **kwargs)

                    page = SpawningPage()
                    self.pages.append(page)
                    return page

            class PopupChromium(AsyncFakeChromium):
                async def launch_persistent_context(self, user_data_dir, **kwargs):
                    context = PopupContext(self.browser)
                    self.persistent_launch_args.append((user_data_dir, kwargs))
                    self.persistent_contexts.append(context)
                    return context

            playwright = AsyncFakePlaywright()
            playwright.chromium = PopupChromium()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=True
                ) as pool:
                    result = await pool.fetch("example.com", "https://example.com", 5)
                    self.assertFalse(anchor.closed)
                    self.assertTrue(popup.closed)
                    self.assertTrue(
                        playwright.chromium.persistent_contexts[0].pages[1].closed
                    )
                return result

        result = asyncio.run(run())
        self.assertEqual(result.status, 200)

    def test_async_browser_pool_raw_mode_recycles_browser_generations_safely(self):
        async def run():
            browsers = []
            both_in_flight = asyncio.Event()
            in_flight = 0

            class BarrierPage(AsyncFakePage):
                async def goto(self, url, **kwargs):
                    nonlocal in_flight
                    in_flight += 1
                    if in_flight == 2:
                        both_in_flight.set()
                    if in_flight <= 2:
                        await both_in_flight.wait()
                    return await super().goto(url, **kwargs)

            class BarrierContext(AsyncFakeContext):
                async def new_page(self):
                    page = BarrierPage()
                    self.pages.append(page)
                    return page

            class GenBrowser(AsyncFakeBrowser):
                async def new_context(self, **kwargs):
                    context = BarrierContext(self)
                    self.contexts.append((context, kwargs))
                    return context

            class MultiBrowserChromium(AsyncFakeChromium):
                async def launch(self, **kwargs):
                    browser = GenBrowser()
                    self.launch_args.append(kwargs)
                    browsers.append(browser)
                    return browser

            playwright = AsyncFakePlaywright()
            playwright.chromium = MultiBrowserChromium()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None,
                    concurrency=2,
                    enable_extension=False,
                    max_fetches_per_browser=2,
                ) as pool:
                    first, second = await asyncio.gather(
                        pool.fetch("one.example", "https://one.example", 5),
                        pool.fetch("two.example", "https://two.example", 5),
                    )
                    self.assertTrue(browsers[0].closed)
                    third = await pool.fetch(
                        "three.example", "https://three.example", 5
                    )
                    self.assertEqual(len(browsers), 2)
                    self.assertFalse(browsers[1].closed)
                return playwright, browsers, first, second, third

        playwright, browsers, first, second, third = asyncio.run(run())

        self.assertEqual(len(browsers), 2)
        self.assertTrue(all(browser.closed for browser in browsers))
        self.assertTrue(playwright.stopped)
        self.assertEqual([first.status, second.status, third.status], [200, 200, 200])

    def test_async_browser_pool_close_recovers_when_browser_close_raises(self):
        async def run():
            class BrokenCloseBrowser(AsyncFakeBrowser):
                async def close(self):
                    raise RuntimeError("browser already crashed")

            class BrokenCloseContext(AsyncFakeContext):
                async def close(self):
                    raise RuntimeError("context already crashed")

            raw_pw = AsyncFakePlaywright()
            raw_pw.chromium.browser = BrokenCloseBrowser()
            with install_fake_async_playwright(raw_pw):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=False
                ) as pool:
                    await pool.fetch("example.com", "https://example.com", 5)

            ext_pw = AsyncFakePlaywright()

            class BrokenExtChromium(AsyncFakeChromium):
                async def launch_persistent_context(self, user_data_dir, **kwargs):
                    context = BrokenCloseContext(self.browser)
                    self.persistent_launch_args.append((user_data_dir, kwargs))
                    self.persistent_contexts.append(context)
                    return context

            ext_pw.chromium = BrokenExtChromium()
            with install_fake_async_playwright(ext_pw):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=True
                ) as pool:
                    await pool.fetch("example.com", "https://example.com", 5)

            return raw_pw, ext_pw

        raw_pw, ext_pw = asyncio.run(run())

        self.assertTrue(raw_pw.stopped)
        self.assertTrue(ext_pw.stopped)
        for profile_dir, _ in ext_pw.chromium.persistent_launch_args:
            self.assertFalse(Path(profile_dir).exists())

    def test_async_browser_pool_sets_service_workers_block_and_disk_cache_limit(self):
        async def run():
            ext_pw = AsyncFakePlaywright()
            raw_pw = AsyncFakePlaywright()
            with install_fake_async_playwright(ext_pw):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=True
                ) as pool:
                    await pool.fetch("example.com", "https://example.com", 5)
            with install_fake_async_playwright(raw_pw):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=False
                ) as pool:
                    await pool.fetch("example.com", "https://example.com", 5)
            return ext_pw, raw_pw

        ext_pw, raw_pw = asyncio.run(run())
        ext_kwargs = ext_pw.chromium.persistent_launch_args[0][1]
        raw_launch_kwargs = raw_pw.chromium.launch_args[0]
        raw_ctx_kwargs = raw_pw.chromium.browser.contexts[0][1]

        self.assertEqual(ext_kwargs["service_workers"], "block")
        self.assertEqual(raw_ctx_kwargs["service_workers"], "block")
        self.assertIn("--disk-cache-size=1", ext_kwargs["args"])
        self.assertIn("--disk-cache-size=1", raw_launch_kwargs["args"])

    def test_async_browser_capture_caps_transfer_bytes_total_bytes_document_and_counts(
        self,
    ):
        from tech_scan.fetchers import browser_capture

        huge_body_calls = []

        class TrackingResponse(AsyncFakeBrowserResponse):
            async def body(self):
                huge_body_calls.append(self.url)
                return await super().body()

        class HeavyPage(AsyncFakePage):
            async def goto(self, url, **kwargs):
                doc = AsyncFakeBrowserResponse(
                    url,
                    "document",
                    headers={"content-type": "text/html"},
                    body=b"<html></html>",
                )
                responses = [
                    doc,
                    # Extension and data URLs must not consume quota
                    TrackingResponse(
                        "chrome-extension://ubol/script.js",
                        "script",
                        headers={"content-type": "application/javascript"},
                        body=b"ext",
                    ),
                    # Declared Content-Length above transfer limit must skip body()
                    TrackingResponse(
                        "https://example.com/huge.js",
                        "script",
                        headers={
                            "content-type": "application/javascript",
                            "content-length": str(
                                browser_capture.MAX_RESPONSE_TRANSFER_BYTES + 1
                            ),
                        },
                        body=b"should-not-be-read",
                    ),
                ]
                # 60 images (> MAX_NON_TEXT_RESOURCES=50) should not crowd out scripts
                for idx in range(60):
                    responses.append(
                        AsyncFakeBrowserResponse(
                            f"https://example.com/img/{idx}.png",
                            "image",
                            headers={"content-type": "image/png"},
                            body=b"PNG",
                        )
                    )
                # 10 scripts of 1 MiB each -> total budget is 8 MiB
                chunk = b"a" * browser_capture.MAX_RESOURCE_BODY_BYTES
                for idx in range(10):
                    responses.append(
                        TrackingResponse(
                            f"https://example.com/js/{idx}.js",
                            "script",
                            headers={"content-type": "application/javascript"},
                            body=chunk,
                        )
                    )
                for response in responses:
                    for handler in self.handlers.get("response", []):
                        handler(response)
                return doc

            async def content(self):
                return "x" * (browser_capture.MAX_DOCUMENT_BODY_BYTES + 1024)

        class HeavyContext(AsyncFakeContext):
            async def new_page(self):
                page = HeavyPage()
                self.pages.append(page)
                return page

        class HeavyBrowser(AsyncFakeBrowser):
            async def new_context(self, **kwargs):
                context = HeavyContext(self)
                self.contexts.append((context, kwargs))
                return context

        async def run():
            playwright = AsyncFakePlaywright()
            playwright.chromium.browser = HeavyBrowser()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=False
                ) as pool:
                    return await pool.fetch("example.com", "https://example.com", 5)

        result = asyncio.run(run())

        self.assertEqual(len(result.body), browser_capture.MAX_DOCUMENT_BODY_BYTES)
        self.assertNotIn("https://example.com/huge.js", huge_body_calls)
        self.assertNotIn("chrome-extension://ubol/script.js", huge_body_calls)
        by_url = {resource.url: resource for resource in result.resources}
        self.assertIn("https://example.com/huge.js", by_url)
        self.assertEqual(by_url["https://example.com/huge.js"].body, "")
        self.assertIsNone(by_url["https://example.com/huge.js"].error)
        images = [r for r in result.resources if r.kind == "image"]
        self.assertEqual(len(images), browser_capture.MAX_NON_TEXT_RESOURCES)
        scripts = [r for r in result.resources if r.kind == "script"]
        # 1 huge.js + 10 js/*.js all preserved as metadata
        self.assertEqual(len(scripts), 11)
        total_script_bytes = sum(len(r.body.encode("utf-8")) for r in scripts)
        self.assertLessEqual(
            total_script_bytes, browser_capture.MAX_TOTAL_RESOURCE_BODY_BYTES
        )

    def test_async_browser_capture_post_goto_timeout_has_non_empty_error_and_recycles(
        self,
    ):
        class HangingEvaluatePage(AsyncFakePage):
            async def evaluate(self, script):
                await asyncio.sleep(5)

        class HangingContext(AsyncFakeContext):
            async def new_page(self):
                page = HangingEvaluatePage()
                self.pages.append(page)
                return page

        class HangingChromium(AsyncFakeChromium):
            async def launch_persistent_context(self, user_data_dir, **kwargs):
                context = HangingContext(self.browser)
                self.persistent_launch_args.append((user_data_dir, kwargs))
                self.persistent_contexts.append(context)
                return context

        async def run():
            playwright = AsyncFakePlaywright()
            playwright.chromium = HangingChromium()
            with patch("tech_scan.fetchers.browser_capture.MIN_STEP_BUDGET", 0.05):
                with install_fake_async_playwright(playwright):
                    async with AsyncBrowserPool(
                        proxy=None, concurrency=1, enable_extension=True
                    ) as pool:
                        result = await pool.fetch(
                            "example.com", "https://example.com", 0.05
                        )
                        self.assertTrue(
                            playwright.chromium.persistent_contexts[0].closed
                        )
                        return result

        result = asyncio.run(run())

        self.assertIsNone(result.status)
        self.assertTrue(result.error)
        self.assertIn("timed out", result.error or "")

    def test_async_browser_goto_uses_domcontentloaded_and_continues_after_networkidle_timeout(
        self,
    ):
        class PlaywrightTimeoutError(Exception):
            pass

        PlaywrightTimeoutError.__name__ = "TimeoutError"

        goto_calls = []
        load_state_calls = []

        class BusyWidgetPage(AsyncFakePage):
            async def goto(self, url, **kwargs):
                goto_calls.append(kwargs)
                return await super().goto(url, **kwargs)

            async def wait_for_load_state(self, state, **kwargs):
                load_state_calls.append((state, kwargs))
                raise PlaywrightTimeoutError("Timeout 3000ms exceeded.")

        class BusyWidgetContext(AsyncFakeContext):
            async def new_page(self):
                page = BusyWidgetPage()
                self.pages.append(page)
                return page

        class BusyWidgetChromium(AsyncFakeChromium):
            async def launch_persistent_context(self, user_data_dir, **kwargs):
                context = BusyWidgetContext(self.browser)
                self.persistent_launch_args.append((user_data_dir, kwargs))
                self.persistent_contexts.append(context)
                return context

        async def run():
            playwright = AsyncFakePlaywright()
            playwright.chromium = BusyWidgetChromium()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=True
                ) as pool:
                    result = await pool.fetch(
                        "example.com", "https://example.com/app", 10
                    )
                    self.assertFalse(playwright.chromium.persistent_contexts[0].closed)
                    return result

        result = asyncio.run(run())

        self.assertEqual(goto_calls[0]["wait_until"], "domcontentloaded")
        self.assertEqual(load_state_calls[0][0], "networkidle")
        self.assertLessEqual(load_state_calls[0][1]["timeout"], 3000.0)
        self.assertIsNone(result.error)
        self.assertEqual(result.status, 200)
        self.assertIn("React", result.browser_globals)

    def test_async_browser_networkidle_closed_error_fails_and_recycles(self):
        class CrashingSettlePage(AsyncFakePage):
            async def wait_for_load_state(self, state, **kwargs):
                raise RuntimeError("Target page, context or browser has been closed")

        class CrashingSettleContext(AsyncFakeContext):
            async def new_page(self):
                page = CrashingSettlePage()
                self.pages.append(page)
                return page

        class CrashingSettleChromium(AsyncFakeChromium):
            async def launch_persistent_context(self, user_data_dir, **kwargs):
                context = CrashingSettleContext(self.browser)
                self.persistent_launch_args.append((user_data_dir, kwargs))
                self.persistent_contexts.append(context)
                return context

        async def run():
            playwright = AsyncFakePlaywright()
            playwright.chromium = CrashingSettleChromium()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=True
                ) as pool:
                    result = await pool.fetch(
                        "example.com", "https://example.com/app", 10
                    )
                    self.assertTrue(playwright.chromium.persistent_contexts[0].closed)
                    return result

        result = asyncio.run(run())
        self.assertIsNone(result.status)
        self.assertIn("closed", (result.error or "").lower())

    def test_async_browser_domcontentloaded_timeout_still_fails(self):
        class HangingGotoPage(AsyncFakePage):
            async def goto(self, url, **kwargs):
                raise TimeoutError("Page.goto: Timeout 10000ms exceeded.")

        class HangingGotoContext(AsyncFakeContext):
            async def new_page(self):
                page = HangingGotoPage()
                self.pages.append(page)
                return page

        class HangingGotoChromium(AsyncFakeChromium):
            async def launch_persistent_context(self, user_data_dir, **kwargs):
                context = HangingGotoContext(self.browser)
                self.persistent_launch_args.append((user_data_dir, kwargs))
                self.persistent_contexts.append(context)
                return context

        async def run():
            playwright = AsyncFakePlaywright()
            playwright.chromium = HangingGotoChromium()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=True
                ) as pool:
                    return await pool.fetch(
                        "example.com", "https://example.com/app", 10
                    )

        result = asyncio.run(run())
        self.assertIsNone(result.status)
        self.assertIn("Timeout", result.error or "")

    def test_async_browser_settle_same_host_navigation_updates_status_and_headers(self):
        class FrameAwareRequest(FakeBrowserRequest):
            def __init__(self, resource_type, frame):
                super().__init__(resource_type)
                self.frame = frame

        class FrameAwareResponse(AsyncFakeBrowserResponse):
            def __init__(self, url, resource_type, status, headers, body, frame):
                super().__init__(
                    url=url,
                    resource_type=resource_type,
                    status=status,
                    headers=headers,
                    body=body,
                )
                self.request = FrameAwareRequest(resource_type, frame)

        class ChallengeSolvedPage(AsyncFakePage):
            async def goto(self, url, **kwargs):
                self.url = url
                challenge = FrameAwareResponse(
                    url,
                    "document",
                    403,
                    {"server": "cloudflare", "x-stage": "challenge"},
                    b"<html>Just a moment</html>",
                    self.main_frame,
                )
                for handler in self.handlers.get("response", []):
                    handler(challenge)
                return challenge

            async def wait_for_load_state(self, state, **kwargs):
                # Iframe document should NOT overwrite main-frame response
                iframe_doc = FrameAwareResponse(
                    "https://example.com/embed",
                    "document",
                    204,
                    {"x-stage": "iframe"},
                    b"",
                    object(),
                )
                solved = FrameAwareResponse(
                    "https://example.com/app",
                    "document",
                    200,
                    {"server": "nginx", "x-stage": "solved"},
                    b"<html><body>Real App</body></html>",
                    self.main_frame,
                )
                self.url = "https://example.com/app"
                for resp in (solved, iframe_doc):
                    for handler in self.handlers.get("response", []):
                        handler(resp)

            async def content(self):
                return "<html><body>Real App</body></html>"

        class SolvedContext(AsyncFakeContext):
            async def new_page(self):
                page = ChallengeSolvedPage()
                self.pages.append(page)
                return page

        class SolvedChromium(AsyncFakeChromium):
            async def launch_persistent_context(self, user_data_dir, **kwargs):
                context = SolvedContext(self.browser)
                self.persistent_launch_args.append((user_data_dir, kwargs))
                self.persistent_contexts.append(context)
                return context

        async def run():
            playwright = AsyncFakePlaywright()
            playwright.chromium = SolvedChromium()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=True
                ) as pool:
                    return await pool.fetch(
                        "example.com", "https://example.com/app", 10
                    )

        result = asyncio.run(run())
        self.assertIsNone(result.error)
        self.assertEqual(result.status, 200)
        self.assertEqual(result.headers.get("server"), "nginx")
        self.assertEqual(result.headers.get("x-stage"), "solved")
        doc_resources = [r for r in result.resources if r.kind == "document"]
        self.assertEqual(len(doc_resources), 2)  # primary document + iframe document
        self.assertEqual(
            [r.headers.get("x-stage") for r in doc_resources], ["solved", "iframe"]
        )

    def test_async_browser_settle_blocked_cross_host_js_redirect_preserves_stage1_response(
        self,
    ):
        class SettleBlockedRedirectPage(AsyncFakePage):
            async def goto(self, url, **kwargs):
                self.url = url
                first = AsyncFakeBrowserResponse(
                    url,
                    "document",
                    status=200,
                    headers={"server": "origin", "content-type": "text/html"},
                    body=b"<html><body>Origin App</body></html>",
                )
                for handler in self.handlers.get("response", []):
                    handler(first)
                return first

            async def wait_for_load_state(self, state, **kwargs):
                # Trigger the route handler with a cross-host navigation during settle
                class FakeNavRequest:
                    url = "https://sso.other.example/login"
                    frame = self.main_frame

                    def is_navigation_request(self):
                        return True

                class FakeRoute:
                    async def abort(self, reason):
                        pass

                    async def continue_(self):
                        pass

                for _, handler in self.routes:
                    await handler(FakeRoute(), FakeNavRequest())
                self.url = "chrome-error://chromewebdata/"
                raise RuntimeError("net::ERR_BLOCKED_BY_CLIENT")

        class SettleBlockedContext(AsyncFakeContext):
            async def new_page(self):
                page = SettleBlockedRedirectPage()
                self.pages.append(page)
                return page

        class SettleBlockedChromium(AsyncFakeChromium):
            async def launch_persistent_context(self, user_data_dir, **kwargs):
                context = SettleBlockedContext(self.browser)
                self.persistent_launch_args.append((user_data_dir, kwargs))
                self.persistent_contexts.append(context)
                return context

        async def run():
            playwright = AsyncFakePlaywright()
            playwright.chromium = SettleBlockedChromium()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=True
                ) as pool:
                    return await pool.fetch(
                        "example.com", "https://example.com/app", 10
                    )

        result = asyncio.run(run())
        self.assertIsNone(result.error)
        self.assertEqual(result.status, 200)
        self.assertEqual(result.final_url, "https://example.com/app")
        self.assertIn("Origin App", result.body)

    def test_async_browser_extract_recovers_from_mid_navigation_error(self):
        load_waits = []

        class NavigatingExtractPage(AsyncFakePage):
            def __init__(self):
                super().__init__()
                self.content_calls = 0

            async def wait_for_load_state(self, state, **kwargs):
                load_waits.append(state)

            async def content(self):
                self.content_calls += 1
                if self.content_calls == 1:
                    raise RuntimeError(
                        "Page.content: Unable to retrieve content because the page is navigating and changing the content."
                    )
                return "<html><body>Settled After Retry</body></html>"

        class NavigatingContext(AsyncFakeContext):
            async def new_page(self):
                page = NavigatingExtractPage()
                self.pages.append(page)
                return page

        class NavigatingChromium(AsyncFakeChromium):
            async def launch_persistent_context(self, user_data_dir, **kwargs):
                context = NavigatingContext(self.browser)
                self.persistent_launch_args.append((user_data_dir, kwargs))
                self.persistent_contexts.append(context)
                return context

        async def run():
            playwright = AsyncFakePlaywright()
            playwright.chromium = NavigatingChromium()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=True
                ) as pool:
                    return await pool.fetch(
                        "example.com", "https://example.com/app", 10
                    )

        result = asyncio.run(run())
        self.assertIsNone(result.error)
        self.assertEqual(result.status, 200)
        self.assertIn("Settled After Retry", result.body)
        self.assertEqual(load_waits, ["networkidle", "domcontentloaded"])

    def test_short_exception_falls_back_to_exception_type_name(self):
        self.assertEqual(short_exception(TimeoutError()), "TimeoutError")
        self.assertEqual(short_exception(RuntimeError("boom")), "boom")

    def test_requests_streams_with_body_cap_and_closes_session_and_responses(self):
        from tech_scan.fetchers import requests as req_mod

        closed_responses = []
        closed_sessions = []

        class StreamingResponse:
            def __init__(self, url, status_code, headers, chunks):
                self.url = url
                self.status_code = status_code
                self.headers = headers
                self.encoding = "utf-8"
                self.cookies = []
                self._chunks = chunks
                self.chunks_read = 0

            def iter_content(self, chunk_size=65536):
                for chunk in self._chunks:
                    self.chunks_read += 1
                    yield chunk

            def close(self):
                closed_responses.append(self.url)

        redirect_resp = StreamingResponse(
            "https://example.com",
            302,
            {"location": "https://example.com/final"},
            [b"redirect"],
        )
        # 5 chunks of 1 MiB -> should stop after 2 MiB (MAX_DOCUMENT_BODY_BYTES)
        doc_resp = StreamingResponse(
            "https://example.com/final",
            200,
            {"content-type": "text/html"},
            [b"a" * (1024 * 1024) for _ in range(5)],
        )

        class TrackingSession:
            def __init__(self):
                self.responses = [redirect_resp, doc_resp]
                self.stream_flags = []

            def get(self, url, **kwargs):
                self.stream_flags.append(kwargs.get("stream"))
                return self.responses.pop(0)

            def close(self):
                closed_sessions.append(self)

        session = TrackingSession()
        with patch(
            "tech_scan.fetchers.requests.requests.Session", return_value=session
        ):
            result = fetch_requests("example.com", "https://example.com", 5, None)

        self.assertEqual(session.stream_flags, [True, True])
        self.assertEqual(len(result.body), req_mod.MAX_DOCUMENT_BODY_BYTES)
        self.assertLessEqual(doc_resp.chunks_read, 3)
        self.assertIn("https://example.com", closed_responses)
        self.assertIn("https://example.com/final", closed_responses)
        self.assertEqual(len(closed_sessions), 1)

    def test_async_browser_pool_applies_tls_options(self):
        async def run():
            playwright = AsyncFakePlaywright()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None,
                    concurrency=1,
                    ignore_https_errors=True,
                    ca_bundle="/tmp/mitmproxy-ca.pem",
                ) as pool:
                    await pool.fetch("example.com", "https://example.com", 5)
                return playwright

        playwright = asyncio.run(run())

        launch_env = playwright.chromium.persistent_launch_args[0][1]["env"]
        self.assertEqual(launch_env["SSL_CERT_FILE"], "/tmp/mitmproxy-ca.pem")
        self.assertEqual(launch_env["REQUESTS_CA_BUNDLE"], "/tmp/mitmproxy-ca.pem")
        self.assertEqual(launch_env["CURL_CA_BUNDLE"], "/tmp/mitmproxy-ca.pem")
        self.assertTrue(
            playwright.chromium.persistent_launch_args[0][1]["ignore_https_errors"]
        )

    def test_async_browser_pool_records_subresources_and_body_errors(self):
        async def run():
            playwright = AsyncFakePlaywright()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(proxy=None, concurrency=1) as pool:
                    result = await pool.fetch("example.com", "https://example.com", 5)
                return result

        result = asyncio.run(run())

        by_url = {resource.url: resource for resource in result.resources}
        self.assertEqual(result.primary_resource.kind, "document")
        self.assertIn("https://example.com/app.js", by_url)
        self.assertEqual(by_url["https://example.com/app.js"].kind, "script")
        self.assertEqual(
            by_url["https://example.com/app.js"].parent_id, result.primary_resource_id
        )
        self.assertIn("React.version", by_url["https://example.com/app.js"].body)
        self.assertEqual(by_url["https://example.com/app.css"].body, "body{}")
        self.assertEqual(by_url["https://example.com/logo.png"].body, "")
        self.assertEqual(by_url["https://example.com/broken.js"].error, "body failed")

    def test_async_browser_pool_records_redirect_resources(self):
        class RedirectPage(AsyncFakePage):
            async def goto(self, url, **kwargs):
                self.url = "https://example.com/app"
                responses = [
                    AsyncFakeBrowserResponse(
                        url,
                        "document",
                        status=301,
                        headers={"location": "https://example.com/app"},
                    ),
                    AsyncFakeBrowserResponse(
                        "https://example.com/app",
                        "document",
                        status=200,
                        headers={"server": "Chromium"},
                        body=b"<html></html>",
                    ),
                ]
                for response in responses:
                    for handler in self.handlers.get("response", []):
                        handler(response)
                return responses[-1]

        class RedirectContext(AsyncFakeContext):
            async def new_page(self):
                page = RedirectPage()
                self.pages.append(page)
                return page

        class RedirectBrowser(AsyncFakeBrowser):
            async def new_context(self, **kwargs):
                context = RedirectContext(self)
                self.contexts.append((context, kwargs))
                return context

        async def run():
            playwright = AsyncFakePlaywright()
            playwright.chromium.browser = RedirectBrowser()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=False
                ) as pool:
                    return await pool.fetch("example.com", "http://example.com", 5)

        result = asyncio.run(run())

        self.assertEqual(result.primary_resource.kind, "document")
        redirects = [
            resource for resource in result.resources if resource.kind == "redirect"
        ]
        self.assertEqual(len(redirects), 1)
        self.assertEqual(redirects[0].url, "http://example.com")
        self.assertEqual(redirects[0].final_url, "https://example.com/app")
        self.assertEqual(redirects[0].status, 301)

    def test_async_browser_startup_errors_include_traceback(self):
        class BrokenChromium(AsyncFakeChromium):
            async def launch_persistent_context(self, user_data_dir, **kwargs):
                raise RuntimeError("cannot launch browser")

        playwright = AsyncFakePlaywright()
        playwright.chromium = BrokenChromium()

        async def run():
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, include_traceback=True
                ) as pool:
                    return await pool.fetch("example.com", "https://example.com", 5)

        result = asyncio.run(run())

        self.assertIsNone(result.status)
        assert result.error is not None
        self.assertIn("cannot launch browser", result.error)
        self.assertIn("Traceback (most recent call last):", result.error)

    def test_async_browser_startup_errors_are_short_by_default(self):
        class BrokenChromium(AsyncFakeChromium):
            async def launch_persistent_context(self, user_data_dir, **kwargs):
                raise RuntimeError("cannot launch browser")

        playwright = AsyncFakePlaywright()
        playwright.chromium = BrokenChromium()

        async def run():
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(proxy=None, concurrency=1) as pool:
                    return await pool.fetch("example.com", "https://example.com", 5)

        result = asyncio.run(run())

        self.assertEqual(result.error, "cannot launch browser")

    def test_async_browser_pool_uses_native_user_agent_without_navigation_extra_headers(
        self,
    ):
        async def run():
            ext_pw = AsyncFakePlaywright()
            raw_pw = AsyncFakePlaywright()
            with install_fake_async_playwright(ext_pw):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=True
                ) as pool:
                    await pool.fetch("example.com", "https://example.com", 5)
            with install_fake_async_playwright(raw_pw):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=False
                ) as pool:
                    await pool.fetch("example.com", "https://example.com", 5)
            return ext_pw, raw_pw

        ext_pw, raw_pw = asyncio.run(run())
        ext_kwargs = ext_pw.chromium.persistent_launch_args[0][1]
        raw_kwargs = raw_pw.chromium.browser.contexts[0][1]

        for kwargs in (ext_kwargs, raw_kwargs):
            self.assertIn("Chrome/", kwargs["user_agent"])
            self.assertEqual(kwargs["locale"], "en-US")
            extra_headers = kwargs["extra_http_headers"]
            self.assertEqual(list(extra_headers.keys()), ["Accept-Language"])
            for forbidden in (
                "Sec-Fetch-Dest",
                "Sec-Fetch-Mode",
                "Sec-Fetch-Site",
                "Sec-Fetch-User",
                "Upgrade-Insecure-Requests",
                "Accept",
            ):
                self.assertNotIn(forbidden, extra_headers)

    def test_async_browser_cdp_blocks_server_side_cross_host_redirect(self):
        class FakeCDPSession:
            def __init__(self):
                self.handlers = {}
                self.sent = []
                self.detached = False

            def on(self, event, handler):
                self.handlers.setdefault(event, []).append(handler)

            async def send(self, method, params=None):
                self.sent.append((method, params))
                if method == "Page.getFrameTree":
                    return {"frameTree": {"frame": {"id": "main-frame"}}}
                return {}

            async def detach(self):
                self.detached = True

        class RedirectCDPContext(AsyncFakeContext):
            def __init__(self, browser, cdp):
                super().__init__(browser)
                self.cdp = cdp

            async def new_cdp_session(self, page):
                return self.cdp

            async def new_page(self):
                cdp = self.cdp

                class CrossHost302Page(AsyncFakePage):
                    async def goto(self, url, **kwargs):
                        # First hop: same-host 302 -> allowed
                        for handler in cdp.handlers.get("Fetch.requestPaused", []):
                            handler(
                                {
                                    "requestId": "req-1",
                                    "frameId": "main-frame",
                                    "request": {"url": url},
                                    "responseStatusCode": 302,
                                    "responseHeaders": [
                                        {"name": "Location", "value": "/sso"}
                                    ],
                                }
                            )
                        await asyncio.sleep(0)
                        # Second hop: cross-host 302 -> blocked
                        for handler in cdp.handlers.get("Fetch.requestPaused", []):
                            handler(
                                {
                                    "requestId": "req-2",
                                    "frameId": "main-frame",
                                    "request": {"url": "https://example.com/sso"},
                                    "responseStatusCode": 302,
                                    "responseHeaders": [
                                        {
                                            "name": "Location",
                                            "value": "https://idp.example.net/sso",
                                        }
                                    ],
                                }
                            )
                        await asyncio.sleep(0)
                        raise RuntimeError("Page.goto: net::ERR_BLOCKED_BY_CLIENT")

                page = CrossHost302Page()
                self.pages.append(page)
                return page

        cdp = FakeCDPSession()

        class RedirectCDPBrowser(AsyncFakeBrowser):
            async def new_context(self, **kwargs):
                context = RedirectCDPContext(self, cdp)
                self.contexts.append((context, kwargs))
                return context

        async def run():
            playwright = AsyncFakePlaywright()
            playwright.chromium.browser = RedirectCDPBrowser()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=False
                ) as pool:
                    return await pool.fetch("example.com", "https://example.com", 5)

        result = asyncio.run(run())

        self.assertIsNone(result.status)
        self.assertEqual(
            result.error, "blocked cross-host redirect to https://idp.example.net/sso"
        )
        self.assertTrue(cdp.detached)
        self.assertIn(("Fetch.continueResponse", {"requestId": "req-1"}), cdp.sent)
        self.assertIn(
            (
                "Fetch.failRequest",
                {"requestId": "req-2", "errorReason": "BlockedByClient"},
            ),
            cdp.sent,
        )

    def test_async_browser_preserves_same_host_response_on_chrome_error_after_js_redirect(
        self,
    ):
        class ChromeErrorPage(AsyncFakePage):
            async def goto(self, url, **kwargs):
                self.url = "chrome-error://chromewebdata/"
                response = AsyncFakeBrowserResponse(
                    "https://example.com/",
                    "document",
                    status=401,
                    headers={"server": "Tomcat", "content-type": "text/html"},
                    body=b"<html><body>Unauthorized</body></html>",
                )
                for handler in self.handlers.get("response", []):
                    handler(response)
                return response

            async def content(self):
                return "<html><body>chrome-error-page-should-not-be-used</body></html>"

        class ChromeErrorContext(AsyncFakeContext):
            async def new_page(self):
                page = ChromeErrorPage()
                self.pages.append(page)
                return page

        class ChromeErrorBrowser(AsyncFakeBrowser):
            async def new_context(self, **kwargs):
                context = ChromeErrorContext(self)
                self.contexts.append((context, kwargs))
                return context

        async def run():
            playwright = AsyncFakePlaywright()
            playwright.chromium.browser = ChromeErrorBrowser()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=False
                ) as pool:
                    return await pool.fetch("example.com", "https://example.com", 5)

        result = asyncio.run(run())

        self.assertIsNone(result.error)
        self.assertEqual(result.status, 401)
        self.assertEqual(result.final_url, "https://example.com/")
        self.assertEqual(result.body, "<html><body>Unauthorized</body></html>")
        self.assertEqual(result.browser_globals, [])
        self.assertEqual([resource.kind for resource in result.resources], ["document"])

    def test_async_browser_blocks_unexpected_cross_host_final_url(self):
        class CrossHostFinalPage(AsyncFakePage):
            async def goto(self, url, **kwargs):
                self.url = "https://other.example/login"
                return AsyncFakeBrowserResponse(
                    "https://other.example/login",
                    "document",
                    status=200,
                    headers={"server": "nginx"},
                    body=b"<html>third party</html>",
                )

        class CrossHostFinalContext(AsyncFakeContext):
            async def new_page(self):
                page = CrossHostFinalPage()
                self.pages.append(page)
                return page

        class CrossHostFinalBrowser(AsyncFakeBrowser):
            async def new_context(self, **kwargs):
                context = CrossHostFinalContext(self)
                self.contexts.append((context, kwargs))
                return context

        async def run():
            playwright = AsyncFakePlaywright()
            playwright.chromium.browser = CrossHostFinalBrowser()
            with install_fake_async_playwright(playwright):
                async with AsyncBrowserPool(
                    proxy=None, concurrency=1, enable_extension=False
                ) as pool:
                    return await pool.fetch("example.com", "https://example.com", 5)

        result = asyncio.run(run())

        self.assertIsNone(result.status)
        self.assertEqual(
            result.error, "blocked cross-host redirect to https://other.example/login"
        )

    def test_ubol_package_data_is_available(self):
        pkg = resources.files(UBOL_PACKAGE)
        self.assertTrue(pkg.joinpath(UBOL_ARCHIVE).is_file())
        self.assertTrue(pkg.joinpath("LICENSE.txt").is_file())
        self.assertTrue(pkg.joinpath("NOTICE.md").is_file())

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.dict("os.environ", {"XDG_CACHE_HOME": tmpdir}):
                extracted = Path(ubol_extension_path())
                self.assertEqual(
                    extracted, Path(tmpdir) / "tech_scan" / "ubol" / UBOL_VERSION
                )
                manifest = json.loads(
                    (extracted / "manifest.json").read_text(encoding="utf-8")
                )
                self.assertEqual(manifest["version"], UBOL_VERSION)
                self.assertTrue((extracted / "rulesets").is_dir())
                self.assertTrue((extracted / "img" / "flags-of-the-world").is_dir())
                self.assertFalse((extracted / "_metadata").exists())

                marker = extracted / ".reuse-marker"
                marker.write_text("ok", encoding="utf-8")
                reused = ensure_ubol_extension_dir(extracted)
                self.assertEqual(reused, extracted)
                self.assertTrue(marker.exists())

        self.assertEqual(
            browser_extension_identity(True), f"extension:ubol:{UBOL_VERSION}"
        )
        self.assertEqual(browser_extension_identity(False), "extension:none")

    def test_auto_does_not_retry_small_static_html(self):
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

        self.assertIsNone(browser_fallback_reason(fetch, findings_count=0))

    def test_auto_retries_request_errors_and_blocking_statuses(self):
        errored = FetchResult(
            input="example.com",
            url="https://example.com",
            final_url=None,
            status=None,
            headers={},
            cookies={},
            body="",
            mode="requests",
            error="connection failed",
        )
        self.assertIsNotNone(browser_fallback_reason(errored, findings_count=0))

        for status in [401, 403, 429, 503]:
            with self.subTest(status=status):
                blocked = FetchResult(
                    input="example.com",
                    url="https://example.com",
                    final_url="https://example.com",
                    status=status,
                    headers={},
                    cookies={},
                    body="blocked",
                    mode="requests",
                )
                self.assertIsNotNone(browser_fallback_reason(blocked, findings_count=1))

    def test_auto_retries_cdn_waf_challenge(self):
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

        self.assertEqual(
            browser_fallback_reason(fetch, findings_count=1), "cdn-waf-challenge"
        )

    def test_auto_does_not_retry_normal_cdn_waf_response(self):
        fetch = FetchResult(
            input="example.com",
            url="https://example.com",
            final_url="https://example.com",
            status=200,
            headers={"cf-ray": "abc-TPE", "server": "cloudflare"},
            cookies={},
            body="<html><body>Normal useful content with no challenge.</body></html>",
            mode="requests",
        )

        self.assertIsNone(browser_fallback_reason(fetch, findings_count=1))

    def test_auto_does_not_retry_cdn_200_page_with_embedded_recaptcha(self):
        fetch = FetchResult(
            input="public.statuspage.io",
            url="https://public.statuspage.io",
            final_url="https://public.statuspage.io/",
            status=200,
            headers={
                "content-type": "text/html; charset=utf-8",
                "x-amz-cf-id": "abc",
                "via": "1.1 test.cloudfront.net (CloudFront)",
            },
            cookies={},
            body=(
                "<html><body>"
                "<form><input type='hidden' name='captcha_error' value='false'/></form>"
                "<script src='https://www.recaptcha.net/recaptcha/enterprise.js'></script>"
                "<p>All Systems Operational</p>"
                "</body></html>"
            ),
            mode="requests",
        )

        self.assertIsNone(browser_fallback_reason(fetch, findings_count=3))

    def test_auto_does_not_retry_large_cdn_page_or_passive_bot_scripts(self):
        long_prose = " ".join(["All systems operational and healthy."] * 60)
        large_page = FetchResult(
            input="example.com",
            url="https://example.com",
            final_url="https://example.com",
            status=200,
            headers={"cf-ray": "abc-TPE", "content-type": "text/html"},
            cookies={},
            body=(
                f"<html><body><h1>Attention required</h1><p>Just a moment: {long_prose}</p>"
                '<script src="/cdn-cgi/challenge-platform/h/b/scripts/jsd/main.js"></script>'
                '<script src="/_Incapsula_Resource?SWJIYLWA=719d34d31c8e3a6e6fffd425f7e032f3"></script>'
                "</body></html>"
            ),
            mode="requests",
        )
        self.assertIsNone(browser_fallback_reason(large_page, findings_count=1))

        short_passive = FetchResult(
            input="example.com",
            url="https://example.com",
            final_url="https://example.com",
            status=200,
            headers={"cf-ray": "abc-TPE", "content-type": "text/html"},
            cookies={},
            body=(
                "<html><body><h1>Welcome</h1>"
                '<script src="/cdn-cgi/challenge-platform/h/b/scripts/jsd/main.js"></script>'
                '<script src="/_Incapsula_Resource?SWJIYLWA=123"></script>'
                "</body></html>"
            ),
            mode="requests",
        )
        self.assertIsNone(browser_fallback_reason(short_passive, findings_count=1))

    def test_auto_does_not_retry_short_cdn_non_html_response(self):
        json_fetch = FetchResult(
            input="api.example.com",
            url="https://api.example.com/status",
            final_url="https://api.example.com/status",
            status=200,
            headers={
                "cf-ray": "abc-TPE",
                "content-type": "application/json; charset=utf-8",
            },
            cookies={},
            body='{"error": "request blocked", "message": "verify you are human"}',
            mode="requests",
        )

        self.assertIsNone(browser_fallback_reason(json_fetch, findings_count=1))

    def test_auto_retries_small_cdn_200_interstitial_variants(self):
        cases = [
            "<html><script>window.__cf_chl_opt = {};</script></html>",
            '<html><iframe src="/_Incapsula_Resource?CWUDNSAI=24"></iframe></html>',
            '<html><div id="px-captcha"></div></html>',
            "<html><title>Access</title><body><p>Press &amp; Hold to confirm</p></body></html>",
        ]
        for body in cases:
            with self.subTest(body=body):
                fetch = FetchResult(
                    input="example.com",
                    url="https://example.com",
                    final_url="https://example.com",
                    status=200,
                    headers={"cf-ray": "abc-TPE", "content-type": "text/html"},
                    cookies={},
                    body=body,
                    mode="requests",
                )
                self.assertEqual(
                    browser_fallback_reason(fetch, findings_count=1),
                    "cdn-waf-challenge",
                )

    def test_auto_retries_expanded_cdn_waf_blocking_statuses(self):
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

        self.assertEqual(
            browser_fallback_reason(fetch, findings_count=1),
            "cdn-waf-blocking-status-451",
        )

    def test_auto_retries_explicit_javascript_required_text(self):
        fetch = FetchResult(
            input="example.com",
            url="https://example.com",
            final_url="https://example.com",
            status=200,
            headers={},
            cookies={},
            body="<html>Please enable JavaScript to continue.</html>",
            mode="requests",
        )

        self.assertIsNotNone(browser_fallback_reason(fetch, findings_count=0))
        self.assertIsNone(browser_fallback_reason(fetch, findings_count=1))

    def test_auto_retries_sparse_spa_shell_without_findings(self):
        fetch = FetchResult(
            input="example.com",
            url="https://example.com",
            final_url="https://example.com",
            status=200,
            headers={},
            cookies={},
            body='<html><body><div id="root"></div><script src="/app.js"></script></body></html>',
            mode="requests",
            script_srcs=["/app.js"],
        )

        self.assertIsNotNone(browser_fallback_reason(fetch, findings_count=0))
        self.assertIsNone(browser_fallback_reason(fetch, findings_count=1))

    def test_auto_retries_next_nuxt_markers_when_sparse(self):
        fetch = FetchResult(
            input="example.com",
            url="https://example.com",
            final_url="https://example.com",
            status=200,
            headers={},
            cookies={},
            body='<html><script id="__NEXT_DATA__">{}</script></html>',
            mode="requests",
        )

        self.assertIsNotNone(browser_fallback_reason(fetch, findings_count=0))
        self.assertIsNone(browser_fallback_reason(fetch, findings_count=1))


if __name__ == "__main__":
    unittest.main()
