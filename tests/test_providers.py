import unittest
from unittest.mock import patch
import subprocess
import io
from contextlib import redirect_stderr

from tech_scan.models import Evidence, FetchResult, ResourceObservation
from tech_scan.providers import (
    BuiltinProvider,
    WappalyzerGoProvider,
    build_providers,
    merge_findings,
)
from tech_scan.providers.wappalyzergo import load_vendored_fingerprints
from tech_scan.providers.signals import DetectionSignals
from tech_scan.providers.builtin_rules.common import (
    any_detector,
    body_detector,
    script_body_detector,
)
import tech_scan.providers.regex_compile as provider_regex_compile
import tech_scan.providers.wappalyzer_engine as wappalyzer_engine
import tech_scan.providers.signals as provider_signals
from tech_scan.providers.regex_compile import (
    LazySearchPattern,
    RegexSetMatcher,
    SearchText,
    compile_regex,
    extract_literal,
    extract_required_literal,
    re2,
)


def make_fetch(
    headers=None, cookies=None, body="", globals_=None, url="https://example.com"
):
    document = ResourceObservation(
        id="document:0",
        kind="document",
        url=url,
        final_url=url,
        status=200,
        headers={k.lower(): v for k, v in (headers or {}).items()},
        cookies=cookies or {},
        body=body,
    )
    return FetchResult(
        input="example.com",
        url=url,
        final_url=url,
        status=200,
        headers=document.headers,
        cookies=document.cookies,
        body=body,
        mode="requests",
        browser_globals=globals_ or [],
        resources=[document],
        primary_resource_id=document.id,
    )


def names(findings):
    return {finding.name for finding in findings}


class ProviderRegexCompileTests(unittest.TestCase):
    def test_search_text_is_slotted_and_caches_lowercase(self):
        text = SearchText("HeLLo")

        self.assertFalse(hasattr(text, "__dict__"))
        self.assertEqual(text.lower_text, "hello")
        self.assertEqual(text._lower, "hello")
        self.assertEqual(text.lower_text, "hello")

    def test_compile_regex_uses_re2_when_available(self):
        regex = compile_regex("next")

        self.assertTrue(regex.search("Next"))
        if re2 is not None:
            self.assertIsInstance(regex, LazySearchPattern)
            self.assertTrue(type(regex._regex).__module__.startswith("re2"))

    def test_compile_regex_falls_back_to_python_re(self):
        regex = compile_regex(r"(?<=a)b")

        self.assertTrue(regex.search("ab"))
        self.assertIsInstance(regex, LazySearchPattern)
        self.assertEqual(type(regex._regex).__module__, "re")

    def test_lazy_regex_search_handles_invalid_pattern_as_no_match(self):
        regex = compile_regex("[")

        self.assertIsInstance(regex, LazySearchPattern)
        self.assertIsNone(regex.search("anything"))
        self.assertTrue(regex._compile_failed)

    def test_re2_compile_failure_does_not_emit_stderr(self):
        stderr = io.StringIO()

        with redirect_stderr(stderr):
            regex = compile_regex(r"(?<=a)b")

        self.assertTrue(regex.search("ab"))
        self.assertEqual(stderr.getvalue(), "")

    def test_compile_regex_literal_prefilter_wraps_static_pattern(self):
        regex = compile_regex(r"jquery\.min\.js", literal_prefilter=True)

        self.assertIsInstance(regex, LazySearchPattern)
        self.assertFalse(hasattr(regex, "__dict__"))
        self.assertEqual(regex.required_literal, "jquery.min.js")
        self.assertFalse(regex.may_match("/static/app.js"))
        self.assertTrue(regex.may_match("/static/jquery.min.js"))
        self.assertIsNone(regex._regex)
        self.assertTrue(regex.search("/static/jquery.min.js"))
        self.assertIsNotNone(regex._regex)

    def test_required_literal_miss_skips_regex_compile_entirely(self):
        regex = compile_regex(
            r"definitely-absent-marker",
            literal_prefilter=True,
        )

        self.assertIsInstance(regex, LazySearchPattern)
        self.assertEqual(regex.required_literal, "definitely-absent-marker")
        self.assertIsNone(regex._regex)
        self.assertFalse(regex.may_match("<main>different content</main>"))
        self.assertIsNone(regex._regex)
        self.assertTrue(regex.search("<script>definitely-absent-marker</script>"))
        self.assertIsNotNone(regex._regex)

    def test_literal_prefilter_is_conservative(self):
        self.assertEqual(extract_literal(r"jquery\.min\.js"), "jquery.min.js")
        self.assertEqual(extract_literal(r"/_next/static/"), "/_next/static/")
        self.assertIsNone(extract_literal(r"jquery.min.js"))
        self.assertIsNone(extract_literal(r"react(?:\.min)?\.js"))
        self.assertIsNone(extract_literal(r"foo[0-9]+\.js"))
        self.assertIsNone(extract_literal(r"^/assets/app\.js$"))
        self.assertIsNone(extract_literal(r"chunk-\d+\.js"))

    def test_required_literal_extractor_uses_safe_literal_runs(self):
        self.assertEqual(extract_required_literal(r"jquery\.min\.js"), "jquery.min.js")
        self.assertEqual(extract_required_literal(r"data-v-[a-f0-9]+"), "data-v-")
        self.assertEqual(extract_required_literal(r"chunk-\d+\.js"), "chunk-")
        self.assertEqual(extract_required_literal(r"foo[0-9]+\.js"), "foo")
        self.assertEqual(extract_required_literal(r"<[^>]{1,512}\bwire:"), "wire:")
        self.assertEqual(extract_required_literal(r"react(?:\.min)?\.js"), "react")
        self.assertEqual(
            extract_required_literal(r"c3(?:\.min)?(?:-[a-z0-9]{8})?\.js"),
            ".js",
        )
        self.assertEqual(extract_required_literal(r"foo(?:bar)?baz"), "foo")
        self.assertEqual(extract_required_literal(r"(?:react|vue)-app"), "-app")
        self.assertIsNone(extract_required_literal(r"foo|bar"))
        self.assertIsNone(extract_required_literal(r"react|vue"))
        self.assertIsNone(extract_required_literal(r"(react|vue)"))
        self.assertIsNone(extract_required_literal(r"(?:react)?"))
        self.assertIsNone(extract_required_literal(r"foo|bar\.js"))
        self.assertIsNone(extract_required_literal(r"foo(bar"))
        self.assertIsNone(extract_required_literal(r"foo[bar"))

    def test_grouped_optional_script_src_exposes_required_literal(self):
        regex = compile_regex(r"react(?:\.min)?\.js", literal_prefilter=True)

        self.assertEqual(regex.required_literal, "react")
        self.assertFalse(regex.may_match("/static/vue.min.js"))
        self.assertTrue(regex.may_match("/static/react.min.js"))

    def test_detection_signals_are_slotted(self):
        signals = DetectionSignals.from_fetch(make_fetch(body="<html></html>"))

        self.assertFalse(hasattr(signals, "__dict__"))

    def test_builtin_body_detector_skips_search_when_may_match_is_false(self):
        class CountingPattern:
            required_literal = "missing"

            def __init__(self):
                self.may_match_calls = 0
                self.search_calls = 0

            def may_match(self, string):
                self.may_match_calls += 1
                return False

            def search(self, string):
                self.search_calls += 1
                return object()

        regex = CountingPattern()
        with patch(
            "tech_scan.providers.builtin_rules.common.compile_regex",
            return_value=regex,
        ):
            detector = body_detector("missing", "body marker")

        self.assertEqual(
            detector(
                make_fetch(body="hello"),
                DetectionSignals.from_fetch(make_fetch(body="hello")),
            ),
            [],
        )
        self.assertEqual(regex.may_match_calls, 1)
        self.assertEqual(regex.search_calls, 0)

    def test_regex_set_matcher_mixed_case_fallbacks_and_edge_cases(self):
        matcher = RegexSetMatcher.compile(
            [
                (r"alpha-marker", False),
                (r"BetaMarker", True),
                (r"foo)(bar", False),  # invalid syntax must not inject into (?i:...)
                (r"(?!angular\.io)\bangular\.js", False),  # RE2-unsupported lookahead
                (r"([a-z]+)=\1", False),  # RE2-unsupported backreference
                (r"<[^>]{1,512}\bwire:", False),  # large repetition routed to fallback
                (r"^$", False),
            ]
        )
        self.assertFalse(hasattr(matcher, "__dict__"))
        fallback_ids = {entry_id for entry_id, _ in matcher._fallback}
        self.assertLessEqual({2, 3, 4, 5}, fallback_ids)

        self.assertEqual(set(matcher.match_indices("")), {6})
        self.assertEqual(
            set(
                matcher.match_indices("ALPHA-MARKER BetaMarker /static/angular.js x=x")
            ),
            {0, 1, 3, 4},
        )
        self.assertEqual(
            set(matcher.match_indices("betamarker https://angular.io/app.js")),
            set(),
        )
        self.assertEqual(
            set(matcher.match_indices('<div wire:id="1"></div>')),
            {5},
        )
        # Lone surrogate triggers UTF-8 error-replace retry instead of crashing
        self.assertEqual(
            set(matcher.match_indices("prefix\ud800alpha-marker BetaMarker")),
            {0, 1},
        )

        empty_matcher = RegexSetMatcher.compile([])
        self.assertEqual(empty_matcher.match_indices("anything"), [])

    def test_regex_set_matcher_falls_back_when_re2_missing_or_compile_fails(self):
        entries = [(r"react-dom", False), (r"Vue\.config", True)]

        with patch.object(provider_regex_compile, "re2", None):
            no_re2 = RegexSetMatcher.compile(entries)
        self.assertIsNone(no_re2._re2_set)
        self.assertEqual(
            set(no_re2.match_indices("REACT-DOM Vue.config")),
            {0, 1},
        )
        self.assertEqual(set(no_re2.match_indices("vue.config")), set())

        if re2 is not None:

            class FailingSet:
                def Add(self, pattern):
                    return 0

                def Compile(self):
                    raise re2.error("simulated OOM")

            with patch.object(
                re2.Set,
                "SearchSet",
                return_value=FailingSet(),
            ):
                failed_compile = RegexSetMatcher.compile(entries)
            self.assertIsNone(failed_compile._re2_set)
            self.assertEqual(
                set(failed_compile.match_indices("REACT-DOM Vue.config")),
                {0, 1},
            )

    def test_builtin_descriptors_and_compiled_rules_are_slotted(self):
        b = body_detector(r"marker", "body marker")
        sb = script_body_detector(r"marker", "script body")
        a = any_detector(b, sb)
        provider = BuiltinProvider()

        self.assertFalse(hasattr(b, "__dict__"))
        self.assertFalse(hasattr(sb, "__dict__"))
        self.assertFalse(hasattr(a, "__dict__"))
        self.assertTrue(
            all(not hasattr(r, "__dict__") for r in provider._compiled_rules)
        )


def make_fetch_with_resources(
    body="",
    resources=None,
    url="https://example.com",
    globals_=None,
    headers=None,
    cookies=None,
):
    normalized_headers = {k.lower(): v for k, v in (headers or {}).items()}
    normalized_cookies = cookies or {}
    document = ResourceObservation(
        id="document:0",
        kind="document",
        url=url,
        final_url=url,
        status=200,
        headers=normalized_headers,
        cookies=normalized_cookies,
        body=body,
    )
    all_resources = [document, *(resources or [])]
    return FetchResult(
        input="example.com",
        url=url,
        final_url=url,
        status=200,
        headers=normalized_headers,
        cookies=normalized_cookies,
        body=body,
        mode="requests",
        browser_globals=globals_ or [],
        script_srcs=[
            resource.url for resource in all_resources if resource.kind == "script"
        ],
        resources=all_resources,
        primary_resource_id=document.id,
    )


def script_resource(
    url="https://example.com/app.js",
    body="",
    status=200,
    error=None,
    kind="script",
):
    return ResourceObservation(
        id=f"{kind}:0",
        parent_id="document:0",
        kind=kind,
        url=url,
        final_url=url,
        status=status,
        headers={},
        cookies={},
        body=body,
        error=error,
    )


class ProviderTests(unittest.TestCase):
    def assertSameFindings(self, left, right):
        def normalized(findings):
            return sorted(
                (
                    finding.name,
                    finding.dimension,
                    finding.provider,
                    finding.confidence,
                    tuple(finding.evidence),
                )
                for finding in findings
            )

        self.assertEqual(normalized(left), normalized(right))

    def test_builtin_detects_traditional_backend_tech(self):
        fetch = make_fetch(
            headers={
                "Server": "Microsoft-IIS/10.0",
                "X-AspNet-Version": "4.0.30319",
            },
            cookies={"JSESSIONID": "abc", ".AspNetCore.Session": "xyz"},
            body='Whitelabel Error Page <a href="/login.jsp">Login</a>',
        )

        detected = BuiltinProvider().detect(fetch)

        self.assertLessEqual(
            {"Microsoft IIS", "ASP.NET", "ASP.NET Core", "Java", "Spring", "JSP"},
            names(detected),
        )

    def test_builtin_detect_with_signals_matches_direct_detect(self):
        fetch = make_fetch(
            headers={"Server": "Microsoft-IIS/10.0"},
            body='<meta name="generator" content="Astro v4"><script src="/_next/app.js"></script>',
        )
        provider = BuiltinProvider()
        signals = DetectionSignals.from_fetch(fetch)

        self.assertSameFindings(
            provider.detect(fetch),
            provider.detect_with_signals(fetch, signals),
        )

    def test_wappalyzergo_detect_with_signals_matches_direct_detect(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "Cloudflare": {
                        "cats": [31],
                        "headers": {"server": "cloudflare"},
                    },
                    "React": {
                        "cats": [12],
                        "scriptSrc": [r"react\.js"],
                    },
                }
            }
        )
        fetch = make_fetch(
            headers={"Server": "cloudflare"},
            body='<script src="/react.js"></script>',
        )
        signals = DetectionSignals.from_fetch(fetch)

        self.assertSameFindings(
            provider.detect(fetch),
            provider.detect_with_signals(fetch, signals),
        )

    def test_builtin_detects_frontend_and_server_markers(self):
        fetch = make_fetch(
            headers={"Server": "cloudflare"},
            body='<script src="/_next/static/app.js"></script><div id="root" data-reactroot></div>',
        )

        detected = BuiltinProvider().detect(fetch)

        self.assertLessEqual({"Cloudflare", "Next.js", "React"}, names(detected))

    def test_builtin_detects_common_cms_markers(self):
        fixtures = [
            (
                "WordPress",
                make_fetch(
                    body='<link rel="stylesheet" href="/wp-content/themes/app/style.css">'
                ),
            ),
            (
                "Drupal",
                make_fetch(
                    headers={"X-Generator": "Drupal 10 (https://www.drupal.org)"}
                ),
            ),
            (
                "Joomla",
                make_fetch(
                    body='<meta name="generator" content="Joomla! - Open Source Content Management">'
                ),
            ),
            (
                "TYPO3",
                make_fetch(
                    body='<script src="/typo3conf/ext/site/Resources/Public/app.js"></script>'
                ),
            ),
            (
                "Liferay",
                make_fetch(
                    headers={
                        "Liferay-Portal": "Liferay Digital Experience Platform 7.4"
                    }
                ),
            ),
            (
                "Magento",
                make_fetch(body='<script type="text/x-magento-init">{"*":{}}</script>'),
            ),
            (
                "Shopware",
                make_fetch(body='<meta name="application-name" content="Shopware">'),
            ),
            (
                "Adobe Experience Manager",
                make_fetch(
                    body='<script src="/etc.clientlibs/site/clientlibs/clientlib-base.js"></script>'
                ),
            ),
            ("Sitecore", make_fetch(cookies={"SC_ANALYTICS_GLOBAL_COOKIE": "abc"})),
            ("Umbraco", make_fetch(headers={"X-Umbraco-Version": "13.0.0"})),
            ("Ghost", make_fetch(body='<meta name="generator" content="Ghost 5.0">')),
            (
                "Webflow",
                make_fetch(body='<html data-wf-site="abc" data-wf-page="def"></html>'),
            ),
            ("Craft CMS", make_fetch(headers={"X-Powered-By": "Craft CMS"})),
            (
                "Sitefinity",
                make_fetch(body="<script>Telerik.Sitefinity = {};</script>"),
            ),
        ]

        for expected, fetch in fixtures:
            with self.subTest(expected=expected):
                by_name = {
                    finding.name: finding for finding in BuiltinProvider().detect(fetch)
                }

                self.assertIn(expected, by_name)
                self.assertEqual(by_name[expected].dimension, "cms")

    def test_builtin_cms_rules_ignore_plain_prose(self):
        fetch = make_fetch(
            body=(
                "<title>WordPress Drupal Joomla TYPO3 Liferay Magento Shopware</title>"
                "<main>Comparing Adobe Experience Manager, Sitecore, Umbraco, Ghost, "
                "Webflow, Craft CMS, and Sitefinity without runtime markers.</main>"
            )
        )

        detected = BuiltinProvider().detect(fetch)
        cms_names = {finding.name for finding in detected if finding.dimension == "cms"}

        self.assertEqual(cms_names, set())

    def test_builtin_magento_ignores_contentful_migration_slug(self):
        fetch = make_fetch(
            body='"MigrationMagento_WouterDenOtter",{"fields":{"quote":"migration story"}}'
        )

        self.assertNotIn("Magento", names(BuiltinProvider().detect(fetch)))

    def test_builtin_detects_frontend_markers_from_script_body(self):
        document = ResourceObservation(
            id="document:0",
            kind="document",
            url="https://example.com",
            final_url="https://example.com",
            status=200,
            headers={},
            cookies={},
            body='<script src="/app.js"></script>',
        )
        script = ResourceObservation(
            id="script:0",
            parent_id=document.id,
            kind="script",
            url="https://example.com/app.js",
            final_url="https://example.com/app.js",
            status=200,
            headers={},
            cookies={},
            body="/* react-dom production */",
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
            script_srcs=[script.url],
            resources=[document, script],
            primary_resource_id=document.id,
        )

        self.assertIn("React", names(BuiltinProvider().detect(fetch)))

    def test_builtin_script_body_evidence_includes_matching_script_url(self):
        fetch = make_fetch_with_resources(
            body="<html></html>",
            resources=[
                script_resource(
                    url="https://example.com/static/app.js",
                    body="/* bundled */ ReactDOM.render(App, root)",
                )
            ],
        )

        by_name = {finding.name: finding for finding in BuiltinProvider().detect(fetch)}

        self.assertIn("React", by_name)
        self.assertIn(
            Evidence(
                source="script_body",
                detail="script body",
                url="https://example.com/static/app.js",
            ),
            by_name["React"].evidence,
        )

    def test_builtin_script_url_evidence_includes_matching_script_url(self):
        fetch = make_fetch_with_resources(
            body="<html></html>",
            resources=[
                script_resource(
                    url="https://example.com/_next/static/chunks/main.js",
                    body="",
                )
            ],
        )

        by_name = {finding.name: finding for finding in BuiltinProvider().detect(fetch)}

        self.assertIn("Next.js", by_name)
        self.assertIn(
            Evidence(
                source="script_url",
                detail="https://example.com/_next/static/chunks/main.js",
            ),
            by_name["Next.js"].evidence,
        )

    def test_builtin_script_body_ignores_failed_and_non_script_resources(self):
        failed_script = script_resource(
            url="https://example.com/broken.js",
            body="ReactDOM.render(App, root)",
            error="timeout",
        )
        stylesheet = script_resource(
            url="https://example.com/app.css",
            body="ReactDOM.render(App, root)",
            kind="stylesheet",
        )
        fetch = make_fetch_with_resources(
            body="<html></html>",
            resources=[failed_script, stylesheet],
        )

        self.assertNotIn("React", names(BuiltinProvider().detect(fetch)))

    def test_builtin_backend_adjacent_script_body_markers_are_source_backed(self):
        fetch = make_fetch_with_resources(
            body="<html></html>",
            resources=[
                script_resource(
                    url="https://example.com/assets/yii.activeform.js",
                    body="jQuery.fn.yiiActiveForm = function() {};",
                )
            ],
        )

        by_name = {finding.name: finding for finding in BuiltinProvider().detect(fetch)}

        self.assertIn("Yii", by_name)
        self.assertIn(
            Evidence(
                source="script_body",
                detail="script body",
                url="https://example.com/assets/yii.activeform.js",
            ),
            by_name["Yii"].evidence,
        )

    def test_builtin_detects_wappalyzer_informed_server_signatures(self):
        cases = [
            ({"Server": "openresty/1.25.3"}, "OpenResty", "Server: openresty/1.25.3"),
            ({"Server": "Tengine"}, "Tengine", "Server: Tengine"),
            ({"Server": "Caddy"}, "Caddy", "Server: Caddy"),
            ({"Server": "lighttpd/1.4.76"}, "lighttpd", "Server: lighttpd/1.4.76"),
            ({"Server": "gunicorn/22.0.0"}, "gunicorn", "Server: gunicorn/22.0.0"),
            (
                {"Server": "Werkzeug/3.0.0 Python/3.12"},
                "Werkzeug",
                "Server: Werkzeug/3.0.0 Python/3.12",
            ),
            ({"Server": "CherryPy/18.9.0"}, "CherryPy", "Server: CherryPy/18.9.0"),
            (
                {"Server": "WebLogic Server 14"},
                "WebLogic",
                "Server: WebLogic Server 14",
            ),
            ({"Server": "GSE"}, "OpenGSE", "Server: GSE"),
            ({"Server": "BigIP"}, "F5 BIG-IP", "Server: BigIP"),
            ({"X-CDN": "Imperva"}, "Imperva", "X-CDN: Imperva"),
            ({"X-NF-Request-ID": "01ABC"}, "Netlify", "X-NF-Request-ID: 01ABC"),
            ({"X-Vercel-Id": "iad1::abc"}, "Vercel", "X-Vercel-Id: iad1::abc"),
            ({"Via": "1.1 vegur"}, "Heroku", "Via: 1.1 vegur"),
            ({"Server": "AmazonS3"}, "Amazon S3", "Server: AmazonS3"),
            ({"X-LiteSpeed-Cache": "hit"}, "LiteSpeed Cache", "X-LiteSpeed-Cache: hit"),
        ]

        for headers, expected, evidence in cases:
            with self.subTest(expected=expected):
                by_name = {
                    finding.name: finding
                    for finding in BuiltinProvider().detect(make_fetch(headers=headers))
                }
                self.assertIn(expected, by_name)
                self.assertIn(
                    Evidence(source="header", detail=evidence),
                    by_name[expected].evidence,
                )

    def test_builtin_detects_wappalyzer_informed_backend_signatures(self):
        cases = [
            (
                make_fetch(headers={"Server": "Werkzeug/3.0.0 Python/3.12"}),
                {"Flask", "Python"},
            ),
            (make_fetch(headers={"Server": "Ruby/3.3.0"}), {"Ruby"}),
            (make_fetch(headers={"X-Powered-By": "Koa"}), {"Koa", "Node.js"}),
            (make_fetch(headers={"X-Powered-By": "hono"}), {"Hono", "Node.js"}),
            (make_fetch(headers={"X-Powered-By": "Sails"}), {"Sails.js", "Node.js"}),
            (make_fetch(headers={"X-Powered-By": "total.js"}), {"total.js"}),
            (make_fetch(headers={"X-Powered-By": "bun"}), {"Bun"}),
            (make_fetch(cookies={"sf_redirect": "1"}), {"Symfony", "PHP"}),
            (make_fetch(cookies={"ci_session": "1"}), {"CodeIgniter", "PHP"}),
            (make_fetch(cookies={"cakephp": "1"}), {"CakePHP", "PHP"}),
            (make_fetch(cookies={"yii_csrf_token": "1"}), {"Yii", "PHP"}),
            (make_fetch(body='<div wire:click="save"></div>'), {"Livewire", "PHP"}),
            (
                make_fetch(
                    cookies={"CFTOKEN": "secret"},
                    body='<script src="/cfajax/foo.js"></script>',
                ),
                {"Adobe ColdFusion"},
            ),
        ]

        for fetch, expected in cases:
            with self.subTest(expected=expected):
                self.assertLessEqual(expected, names(BuiltinProvider().detect(fetch)))

    def test_builtin_detects_wappalyzer_informed_frontend_signatures(self):
        cases = [
            (make_fetch(body='<app-root ng-version="17.0.0"></app-root>'), "Angular"),
            (make_fetch(body='<html ng-app="app"></html>'), "AngularJS"),
            (make_fetch(body='<div x-data="{open:false}"></div>'), "Alpine.js"),
            (
                make_fetch(body='<meta name="generator" content="Astro v4.0.0">'),
                "Astro",
            ),
            (
                make_fetch(
                    body='<astro-island component-url="/_astro/Header.js"></astro-island>'
                ),
                "Astro",
            ),
            (make_fetch(body="<main data-astro-cid-abcd1234></main>"), "Astro"),
            (
                make_fetch(
                    body='<script type="module" src="/_astro/page.DtSnzKYu.js"></script>'
                ),
                "Astro",
            ),
            (
                make_fetch_with_resources(
                    resources=[
                        script_resource(
                            url="https://example.com/_astro/page.DtSnzKYu.js"
                        )
                    ]
                ),
                "Astro",
            ),
            (
                make_fetch(
                    body='<a href="/guide/v10/getting-started#aliasing-react-to-preact">preact/compat</a>'
                ),
                "Preact",
            ),
            (
                make_fetch_with_resources(
                    resources=[
                        script_resource(
                            url="https://example.com/assets/app.js",
                            body='import{h}from"preact";import{useState}from"preact/hooks";',
                        )
                    ],
                ),
                "Preact",
            ),
            (
                make_fetch_with_resources(
                    resources=[
                        script_resource(url="https://cdn.example/preact.module.js")
                    ]
                ),
                "Preact",
            ),
            (make_fetch(body='<div data-hk="0-0"></div>'), "SolidJS"),
            (
                make_fetch_with_resources(
                    resources=[
                        script_resource(
                            url="https://example.com/assets/app.js",
                            body='import{render}from"solid-js/web";const done=_$HY.done;',
                        )
                    ],
                ),
                "SolidJS",
            ),
            (
                make_fetch_with_resources(
                    resources=[
                        script_resource(url="https://cdn.example/solid-js/web.js")
                    ]
                ),
                "SolidJS",
            ),
            (
                make_fetch(
                    body='<html q:render="ssr" q:container="paused" q:version="1.19.0" q:base="/build/"></html>'
                ),
                "Qwik",
            ),
            (
                make_fetch_with_resources(
                    resources=[
                        script_resource(url="https://example.com/build/q-naDMFAHy.js")
                    ]
                ),
                "Qwik",
            ),
            (
                make_fetch_with_resources(
                    resources=[
                        script_resource(
                            url="https://example.com/build/app.js",
                            body="const qEvents=[];const loggedQrls=new Set();node._qwikjson_=true;",
                        )
                    ],
                ),
                "Qwik",
            ),
            (make_fetch(body='<div data-controller="hello"></div>'), "Stimulus"),
            (make_fetch(body='<script src="/htmx.min.js"></script>'), "htmx"),
            (make_fetch(body='<link rel="import" href="/polymer.html">'), "Polymer"),
            (make_fetch(globals_=["__remixContext"]), "Remix"),
            (
                make_fetch(
                    body='<script type="application/json" id="rmx-data"></script>'
                ),
                "Remix",
            ),
            (
                make_fetch(body='<meta name="generator" content="SvelteKit">'),
                "SvelteKit",
            ),
            (
                make_fetch(
                    body='<script type="module" src="/_app/immutable/start.js"></script>'
                ),
                "SvelteKit",
            ),
            (make_fetch(headers={"X-Powered-By": "Next.js"}), "Next.js"),
        ]

        for fetch, expected in cases:
            with self.subTest(expected=expected):
                self.assertIn(expected, names(BuiltinProvider().detect(fetch)))

        sveltekit = BuiltinProvider().detect(
            make_fetch(
                body='<script type="module" src="/_app/immutable/start.js"></script>'
            )
        )
        self.assertLessEqual({"SvelteKit", "Svelte"}, names(sveltekit))

    def test_builtin_frontend_signatures_avoid_common_docs_false_positives(self):
        fetch = make_fetch_with_resources(
            body='<main class="landing-version svelte-example">Current version</main>',
            resources=[
                script_resource(
                    url="https://example.com/assets/main.js",
                    body="customElements.define('copy-button', CopyButton);",
                )
            ],
        )

        detected_names = names(BuiltinProvider().detect(fetch))

        self.assertNotIn("Angular", detected_names)
        self.assertNotIn("Polymer", detected_names)
        self.assertNotIn("Svelte", detected_names)

    def test_builtin_new_frontend_signatures_ignore_plain_prose_and_generic_vite(self):
        fetch = make_fetch_with_resources(
            body=(
                "<title>Preact Solid Qwik Astro comparison</title>"
                "<main>Plain prose mentions Preact, Solid, Qwik, and Astro.</main>"
            ),
            resources=[
                script_resource(
                    url="https://example.com/assets/index-CnLfxSQs.js",
                    body="const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=[])));",
                )
            ],
        )

        detected_names = names(BuiltinProvider().detect(fetch))

        self.assertNotIn("Preact", detected_names)
        self.assertNotIn("SolidJS", detected_names)
        self.assertNotIn("Qwik", detected_names)
        self.assertNotIn("Astro", detected_names)

    def test_builtin_frontend_signatures_avoid_live_reference_false_positives(self):
        fetch = make_fetch_with_resources(
            body=("<main>goto-cooking-app-download __sveltekit_f9vr8a </main>"),
            resources=[
                script_resource(
                    url="https://example.com/chunk.js",
                    body=(
                        "this.options.__experimental__naiveDimensions=true;"
                        '"x-datadog-origin":"rum";'
                        "const label='goto-newsletter-page';"
                    ),
                )
            ],
        )

        detected_names = names(BuiltinProvider().detect(fetch))

        self.assertNotIn("AngularJS", detected_names)
        self.assertNotIn("Preact", detected_names)
        self.assertNotIn("Alpine.js", detected_names)
        self.assertIn("Svelte", detected_names)

    def test_builtin_frontend_tightened_signatures_still_match_real_markers(self):
        angular = make_fetch_with_resources(
            resources=[
                script_resource(
                    url="https://example.com/app.js",
                    body="angular.module('app', []).controller('Home', function() {});",
                )
            ],
        )
        alpine = make_fetch_with_resources(
            resources=[
                script_resource(
                    url="https://example.com/app.js",
                    body="document.addEventListener('alpine:init',()=>Alpine.data('menu',()=>({open:false})));",
                )
            ],
        )
        preact = make_fetch_with_resources(
            resources=[
                script_resource(
                    url="https://example.com/app.js",
                    body='import{useState}from"preact/hooks";',
                )
            ],
        )

        self.assertIn("AngularJS", names(BuiltinProvider().detect(angular)))
        self.assertIn("Alpine.js", names(BuiltinProvider().detect(alpine)))
        self.assertIn("Preact", names(BuiltinProvider().detect(preact)))

    def test_builtin_implied_runtime_does_not_come_from_generic_headers(self):
        generic = BuiltinProvider().detect(
            make_fetch(
                headers={"X-Powered-By": "SomethingCustom", "Server": "WeirdServer/9.9"}
            )
        )

        detected_names = names(generic)
        self.assertNotIn("Node.js", detected_names)
        self.assertNotIn("PHP", detected_names)
        self.assertNotIn("Ruby", detected_names)
        self.assertNotIn("Python", detected_names)

    def test_builtin_cookie_value_rules_still_do_not_expose_raw_values(self):
        detected = BuiltinProvider().detect(
            make_fetch(cookies={"laravel_session": "eyJpdiI6InNlY3JldCJ9"})
        )
        laravel = next(finding for finding in detected if finding.name == "Laravel")

        self.assertNotIn(
            "eyJpdiI6InNlY3JldCJ9",
            "\n".join(item.detail for item in laravel.evidence),
        )

    def test_merge_findings_combines_duplicate_provider_evidence(self):
        fetch = make_fetch(headers={"Server": "nginx"})
        finding = BuiltinProvider().detect(fetch)[0]
        duplicate = BuiltinProvider().detect(fetch)[0]
        duplicate.provider = "other"
        duplicate.evidence = [Evidence(source="body", detail="other evidence")]

        merged = merge_findings([finding, duplicate])

        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].provider, "builtin,other")
        self.assertEqual(
            set(merged[0].evidence),
            {
                Evidence(source="header", detail="Server: nginx"),
                Evidence(source="body", detail="other evidence"),
            },
        )

    def test_wappalyzergo_provider_uses_vendored_fingerprints(self):
        data = load_vendored_fingerprints()
        provider = WappalyzerGoProvider(data)

        detected = provider.detect(
            make_fetch(
                headers={"Server": "cloudflare"},
                body='<div data-reactroot></div><script src="react.js"></script>',
            )
        )
        by_name = {finding.name: finding for finding in detected}

        self.assertIn("Cloudflare", by_name)
        self.assertIn("React", by_name)
        self.assertEqual(by_name["Cloudflare"].provider, "wappalyzergo")

    def test_wappalyzergo_provider_has_no_subprocess_dependency(self):
        with patch.object(subprocess, "run") as run_mock:
            WappalyzerGoProvider(
                {
                    "apps": {
                        "Apache": {
                            "cats": [22],
                            "headers": {"server": "Apache"},
                        }
                    }
                }
            ).detect(make_fetch(headers={"Server": "Apache"}))

        run_mock.assert_not_called()

    def test_provider_factory_enables_wappalyzergo_without_command(self):
        providers = build_providers(["wappalyzergo"])

        self.assertEqual([provider.name for provider in providers], ["wappalyzergo"])

    def test_provider_factory_all_includes_wappalyzergo(self):
        providers = build_providers(["all"])

        self.assertLessEqual(
            {"builtin", "wappalyzergo"}, {provider.name for provider in providers}
        )

    def test_wappalyzer_pattern_metadata_affects_provider_confidence(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "React": {
                        "cats": [12],
                        "scriptSrc": [r"react\.js\;confidence:75\;version:\1"],
                    }
                }
            }
        )

        detected = provider.detect(make_fetch(body='<script src="/react.js"></script>'))

        self.assertEqual(detected[0].name, "React")
        self.assertEqual(detected[0].confidence, 75)

    def test_detection_signals_share_meta_script_and_embedded_url_extraction(self):
        fetch = make_fetch(
            body=(
                '<meta name="generator" content="Astro v4">'
                '<a href="/admin/index.php">admin</a>'
                '<a href="https://other.test/index.php">external</a>'
                '<script src="/_astro/app.js"></script>'
            ),
            url="https://example.com/page",
        )

        signals = DetectionSignals.from_fetch(fetch)

        self.assertEqual(signals.meta, {"generator": ["Astro v4"]})
        self.assertEqual(signals.script_srcs, ["/_astro/app.js"])
        self.assertIn("https://example.com/admin/index.php", signals.embedded_urls)
        self.assertIn("https://example.com/_astro/app.js", signals.embedded_urls)
        self.assertNotIn("https://other.test/index.php", signals.embedded_urls)

    def test_detection_signals_reuses_parser_for_dom_access(self):
        with patch.object(
            provider_signals, "_parse_body", wraps=provider_signals._parse_body
        ) as parse_mock:
            signals = DetectionSignals.from_fetch(make_fetch(body="<main></main>"))
            self.assertEqual(signals.body, "<main></main>")
            parser = signals.dom_parser
            self.assertIsNotNone(parser)
            self.assertIs(signals.dom_parser, parser)

        self.assertEqual(parse_mock.call_count, 1)

    def test_wappalyzergo_patterns_are_not_reparsed_during_detection(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "React": {
                        "cats": [12],
                        "scriptSrc": [r"react\.js\;confidence:75"],
                    }
                }
            }
        )

        with patch.object(
            wappalyzer_engine._CompiledPattern,
            "from_value",
            side_effect=AssertionError("pattern reparsed during detect"),
        ):
            detected = provider.detect(
                make_fetch(body='<script src="/react.js"></script>')
            )

        self.assertEqual(names(detected), {"React"})

    def test_wappalyzergo_indexes_skip_absent_keyed_apps(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "Missing Header": {"cats": [22], "headers": {"x-missing": "yes"}},
                    "Cloudflare": {"cats": [31], "headers": {"server": "cloudflare"}},
                    "Html Only": {"cats": [12], "html": "html-only-marker"},
                }
            }
        )

        with patch.object(
            provider, "_detect_app", wraps=provider._detect_app
        ) as detect_mock:
            detected = provider.detect(
                make_fetch(headers={"Server": "cloudflare"}, body="html-only-marker")
            )

        considered = {call.args[0].name for call in detect_mock.call_args_list}
        self.assertEqual(considered, {"Cloudflare", "Html Only"})
        self.assertEqual(names(detected), {"Cloudflare", "Html Only"})

    def test_wappalyzergo_expensive_only_apps_still_match(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "Html Only": {"cats": [12], "html": "html-only-marker"},
                    "Dom Only": {"cats": [12], "dom": {".dom-only": {"exists": ""}}},
                    "Js Only": {"cats": [12], "js": "AppGlobal"},
                }
            }
        )

        detected = provider.detect(
            make_fetch(
                body='<div class="dom-only">html-only-marker</div>',
                globals_=["AppGlobal"],
            )
        )

        self.assertEqual(names(detected), {"Html Only", "Dom Only", "Js Only"})

    def test_wappalyzergo_cheap_candidates_collect_expensive_evidence(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "Hybrid": {
                        "cats": [12],
                        "headers": {"server": "hybrid"},
                        "html": "hybrid-html-marker",
                    }
                }
            }
        )

        detected = provider.detect(
            make_fetch(headers={"Server": "hybrid"}, body="hybrid-html-marker")
        )
        by_name = {finding.name: finding for finding in detected}

        self.assertIn("Hybrid", by_name)
        self.assertIn(
            Evidence(source="header", detail="Server: hybrid"),
            by_name["Hybrid"].evidence,
        )
        self.assertIn(
            Evidence(source="body", detail="html"), by_name["Hybrid"].evidence
        )

    def test_wappalyzergo_script_src_gates_js_body_matching(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "Script Gated": {
                        "cats": [12],
                        "scriptSrc": [r"target\.js\;confidence:10"],
                        "js": [r"FrameworkRuntime\;confidence:90"],
                    }
                }
            }
        )
        fetch = make_fetch_with_resources(
            resources=[
                script_resource(
                    url="https://example.com/target.js",
                    body="/* no framework marker here */",
                ),
                script_resource(
                    url="https://example.com/unrelated.js",
                    body="FrameworkRuntime.boot()",
                ),
            ]
        )

        by_name = {finding.name: finding for finding in provider.detect(fetch)}

        self.assertIn("Script Gated", by_name)
        self.assertEqual(by_name["Script Gated"].confidence, 10)
        self.assertIn(
            Evidence(source="script_url", detail="https://example.com/target.js"),
            by_name["Script Gated"].evidence,
        )
        self.assertFalse(
            any(
                item.source == "script_body"
                for item in by_name["Script Gated"].evidence
            )
        )

    def test_wappalyzergo_script_src_allows_matching_script_body(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "Script Gated": {
                        "cats": [12],
                        "scriptSrc": [r"target\.js\;confidence:10"],
                        "js": [r"FrameworkRuntime\;confidence:90"],
                    }
                }
            }
        )
        fetch = make_fetch_with_resources(
            resources=[
                script_resource(
                    url="https://example.com/target.js",
                    body="FrameworkRuntime.boot()",
                )
            ]
        )

        by_name = {finding.name: finding for finding in provider.detect(fetch)}

        self.assertIn("Script Gated", by_name)
        self.assertEqual(by_name["Script Gated"].confidence, 90)
        self.assertIn(
            Evidence(
                source="script_body", detail="js", url="https://example.com/target.js"
            ),
            by_name["Script Gated"].evidence,
        )

    def test_wappalyzergo_script_src_candidates_require_actual_match(self):
        apps = {
            f"Unrelated {index}": {
                "cats": [12],
                "scriptSrc": [rf"unrelated-{index}\.js"],
                "js": "UnrelatedRuntime",
            }
            for index in range(25)
        }
        apps["Target"] = {
            "cats": [12],
            "scriptSrc": [r"target\.js\;confidence:75"],
        }
        provider = WappalyzerGoProvider({"apps": apps})

        with patch.object(
            provider, "_detect_app", wraps=provider._detect_app
        ) as detect_mock:
            detected = provider.detect(
                make_fetch(body='<script src="/target.js"></script>')
            )

        considered = {call.args[0].name for call in detect_mock.call_args_list}
        self.assertEqual(considered, {"Target"})
        self.assertEqual(names(detected), {"Target"})

    def test_wappalyzergo_script_src_uses_literal_prefilter_wrapper(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "Unrelated": {
                        "cats": [12],
                        "scriptSrc": [r"definitely-absent-library\.js"],
                    }
                }
            }
        )

        compiled = provider.compiled_apps["Unrelated"].script_src[0]

        self.assertFalse(hasattr(provider.compiled_apps["Unrelated"], "__dict__"))
        self.assertFalse(hasattr(compiled, "__dict__"))
        self.assertIsInstance(compiled.regex, LazySearchPattern)
        self.assertIsNone(compiled.regex._regex)
        self.assertEqual(
            provider.detect(make_fetch(body='<script src="/target.js"></script>')), []
        )
        self.assertIsNone(compiled.regex._regex)
        self.assertEqual(
            compiled.regex.required_literal, "definitely-absent-library.js"
        )

    def test_wappalyzergo_runtime_match_context_is_slotted(self):
        context = wappalyzer_engine._DetectionMatchContext()

        self.assertFalse(hasattr(context, "__dict__"))

    def test_wappalyzergo_script_src_prefilter_ignores_optional_regex_literals(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "C3.js": {
                        "cats": [59],
                        "scriptSrc": [
                            r"c3(?:\.min)?(?:-[a-za-z0-9]{8})?\.js(?:\?ver=((?:\d+\.)+\d+))?"
                        ],
                    }
                }
            }
        )

        self.assertEqual(
            names(
                provider.detect(
                    make_fetch(body='<script src="/vendor/c3.js"></script>')
                )
            ),
            {"C3.js"},
        )
        compiled = provider.compiled_apps["C3.js"].script_src[0]
        self.assertIsInstance(compiled.regex, LazySearchPattern)
        self.assertEqual(compiled.regex.required_literal, ".js")

    def test_wappalyzergo_js_dict_fingerprints_are_not_script_body_regexes(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "Runtime Dict": {
                        "cats": [12],
                        "js": {"window.RuntimeDict": "RuntimeMarker"},
                    }
                }
            }
        )
        fetch = make_fetch_with_resources(
            resources=[
                script_resource(
                    url="https://example.com/app.js",
                    body="{'window.RuntimeDict': 'RuntimeMarker'}",
                )
            ]
        )

        self.assertEqual(provider.detect(fetch), [])

    def test_wappalyzergo_dom_exists_matches_captured_html(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "Svelte": {
                        "cats": [12],
                        "dom": {"[class*='svelte-']": {"exists": r"\;confidence:88"}},
                    }
                }
            }
        )

        detected = provider.detect(
            make_fetch(body='<main class="page svelte-abc"></main>')
        )
        by_name = {finding.name: finding for finding in detected}

        self.assertIn("Svelte", by_name)
        self.assertEqual(by_name["Svelte"].confidence, 88)
        self.assertIn(
            Evidence(source="dom", detail="[class*='svelte-']"),
            by_name["Svelte"].evidence,
        )

    def test_wappalyzergo_dom_text_matches_selected_node_text(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "Apereo CAS": {
                        "cats": [18],
                        "dom": {
                            "head > title": {"text": "Central Authentication Service"}
                        },
                    }
                }
            }
        )

        detected = provider.detect(
            make_fetch(
                body="<html><head><title>CAS - Central Authentication Service</title></head></html>"
            )
        )

        self.assertIn("Apereo CAS", names(detected))

    def test_wappalyzergo_dom_attributes_match_selected_node_attributes(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "Angular": {
                        "cats": [12],
                        "dom": {
                            "[ng-version]": {
                                "attributes": {"ng-version": r"^17\.\;confidence:91"}
                            }
                        },
                    }
                }
            }
        )

        detected = provider.detect(
            make_fetch(body='<app-root ng-version="17.3.2"></app-root>')
        )
        by_name = {finding.name: finding for finding in detected}

        self.assertIn("Angular", by_name)
        self.assertEqual(by_name["Angular"].confidence, 91)

    def test_wappalyzergo_dom_empty_attribute_pattern_requires_attribute_presence(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "SvelteKit": {
                        "cats": [66],
                        "dom": {
                            "a,body": {
                                "attributes": {
                                    "data-sveltekit-preload-data": "",
                                    "sveltekit:prefetch": "",
                                }
                            }
                        },
                        "implies": ["Svelte", "Node.js"],
                    },
                    "Svelte": {"cats": [12]},
                    "Node.js": {"cats": [27]},
                }
            }
        )

        detected = provider.detect(
            make_fetch(body="<body><a href='/post'>post</a></body>")
        )

        self.assertEqual(detected, [])

    def test_wappalyzergo_dom_direct_attribute_key_matches_selected_node_attributes(
        self,
    ):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "GetYourGuide": {
                        "cats": [12],
                        "dom": {"img.hero": {"src": "cdn\\.getyourguide\\.com"}},
                    }
                }
            }
        )

        detected = provider.detect(
            make_fetch(
                body='<img class="hero" src="https://cdn.getyourguide.com/tour.jpg">'
            )
        )

        self.assertIn("GetYourGuide", names(detected))

    def test_wappalyzergo_dom_invalid_selectors_are_ignored(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "Broken Selector": {
                        "cats": [12],
                        "dom": {"div[": {"exists": ""}},
                    },
                    "Valid Selector": {
                        "cats": [12],
                        "dom": {".valid": {"exists": ""}},
                    },
                }
            }
        )

        detected = provider.detect(make_fetch(body='<div class="valid"></div>'))

        self.assertEqual(names(detected), {"Valid Selector"})

    def test_wappalyzergo_dom_properties_do_not_match_static_html(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "React": {
                        "cats": [12],
                        "dom": {
                            "body > div": {"properties": {"_reactRootContainer": ""}}
                        },
                    }
                }
            }
        )

        detected = provider.detect(make_fetch(body="<body><div></div></body>"))

        self.assertEqual(detected, [])

    def test_url_suffixes_detect_backend_tech(self):
        cases = [
            ("https://example.com/login.aspx", "ASP.NET"),
            ("https://example.com/default.asp", "Classic ASP"),
            ("https://example.com/index.php", "PHP"),
            ("https://example.com/account.jsp", "JSP"),
            ("https://example.com/view.jspx", "JSP"),
            ("https://example.com/login.do", "Java Servlet"),
            ("https://example.com/save.action", "Java Servlet"),
        ]

        for url, expected in cases:
            with self.subTest(url=url):
                detected = BuiltinProvider().detect(make_fetch(url=url))
                self.assertIn(expected, names(detected))

    def test_asp_suffix_does_not_identify_aspnet(self):
        detected = BuiltinProvider().detect(
            make_fetch(url="https://example.com/default.asp")
        )

        self.assertIn("Classic ASP", names(detected))
        self.assertNotIn("ASP.NET", names(detected))

    def test_aspnet_web_forms_markers_are_strong_evidence(self):
        fetch = make_fetch(
            url="https://example.com/default.aspx",
            body='<input type="hidden" name="__VIEWSTATE" value="abc" />'
            '<script src="/WebResource.axd?d=123"></script>',
        )

        detected = BuiltinProvider().detect(fetch)
        by_name = {finding.name: finding for finding in detected}

        self.assertIn("ASP.NET", by_name)
        self.assertIn("ASP.NET Web Forms", by_name)
        self.assertGreater(
            by_name["ASP.NET Web Forms"].confidence, by_name["ASP.NET"].confidence
        )

    def test_aspnet_x_powered_by_is_generic_not_core(self):
        fetch = make_fetch(
            headers={
                "Server": "Microsoft-IIS/10.0",
                "X-Powered-By": "ASP.NET",
            }
        )

        detected = BuiltinProvider().detect(fetch)
        detected_names = names(detected)

        self.assertIn("ASP.NET", detected_names)
        self.assertIn("Microsoft IIS", detected_names)
        self.assertNotIn("ASP.NET Core", detected_names)
        by_name = {finding.name: finding for finding in detected}
        self.assertIn(
            Evidence(source="header", detail="Server: Microsoft-IIS/10.0"),
            by_name["Microsoft IIS"].evidence,
        )
        self.assertIn(
            Evidence(source="header", detail="X-Powered-By: ASP.NET"),
            by_name["ASP.NET"].evidence,
        )

    def test_aspnet_core_detects_kestrel_and_core_cookie(self):
        detected = BuiltinProvider().detect(
            make_fetch(
                headers={"Server": "Kestrel"},
                cookies={".AspNetCore.Session": "abc"},
            )
        )
        by_name = {finding.name: finding for finding in detected}

        self.assertIn("ASP.NET Core", by_name)
        self.assertIn(
            Evidence(source="header", detail="Server: Kestrel"),
            by_name["ASP.NET Core"].evidence,
        )
        self.assertIn(
            Evidence(source="cookie", detail=".AspNetCore.Session"),
            by_name["ASP.NET Core"].evidence,
        )

    def test_laravel_cookie_and_csrf_markers(self):
        fetch = make_fetch(
            url="https://example.com/login.php",
            cookies={
                "laravel_session": "eyJpdiI6ImFhYSIsInZhbHVlIjoiYmJiIn0=",
                "XSRF-TOKEN": "eyJpdiI6ImNjYyJ9",
            },
            body='<meta name="csrf-token" content="abc"><input name="_token" value="abc">',
        )

        detected = BuiltinProvider().detect(fetch)
        by_name = {finding.name: finding for finding in detected}

        self.assertIn("PHP", by_name)
        self.assertIn("Laravel", by_name)
        self.assertIn(
            Evidence(source="cookie", detail="laravel encrypted cookie"),
            by_name["Laravel"].evidence,
        )
        self.assertNotIn(
            "eyJpdiI6ImFhYSIsInZhbHVlIjoiYmJiIn0=",
            "\n".join(item.detail for item in by_name["Laravel"].evidence),
        )

    def test_generic_csrf_token_meta_does_not_identify_laravel_or_rails(self):
        detected = BuiltinProvider().detect(
            make_fetch(body='<meta name="csrf-token" content="abc">')
        )

        detected_names = names(detected)
        self.assertNotIn("Laravel", detected_names)
        self.assertNotIn("Ruby on Rails", detected_names)

    def test_laravel_body_rule_requires_runtime_error_context(self):
        marketing = BuiltinProvider().detect(
            make_fetch(
                body=(
                    '"vpsTemplatesLaravelHosting",'
                    '"vps/laravel-hosting",'
                    '"vpsTemplatesDjangoHosting"'
                )
            )
        )
        error_page = BuiltinProvider().detect(
            make_fetch(
                body="Laravel Framework 11.0 Whoops, looks like something went wrong"
            )
        )

        self.assertNotIn("Laravel", names(marketing))
        self.assertIn("Laravel", names(error_page))

    def test_rails_specific_markers(self):
        fetch = make_fetch(
            headers={"X-Powered-By": "Phusion Passenger (mod_rails/mod_rack) 3.0.19"},
            cookies={"_session_id": "abc"},
            body=(
                '<meta name="csrf-param" content="authenticity_token">'
                '<meta name="csrf-token" content="abc">'
                '<script src="/assets/application-0123456789abcdef0123456789abcdef.js"></script>'
            ),
            globals_=["_rails_loaded"],
        )

        detected = BuiltinProvider().detect(fetch)
        by_name = {finding.name: finding for finding in detected}

        self.assertIn("Ruby on Rails", by_name)
        self.assertIn(
            Evidence(source="body", detail="rails csrf param meta"),
            by_name["Ruby on Rails"].evidence,
        )
        self.assertIn(
            Evidence(source="body", detail="rails asset pipeline script"),
            by_name["Ruby on Rails"].evidence,
        )
        self.assertIn(
            Evidence(
                source="header",
                detail="X-Powered-By: Phusion Passenger (mod_rails/mod_rack) 3.0.19",
            ),
            by_name["Ruby on Rails"].evidence,
        )
        self.assertIn(
            Evidence(source="cookie", detail="_session_id"),
            by_name["Ruby on Rails"].evidence,
        )
        self.assertIn(
            Evidence(source="global", detail="_rails_loaded"),
            by_name["Ruby on Rails"].evidence,
        )

    def test_phusion_passenger_header_detects_passenger_and_rails(self):
        detected = BuiltinProvider().detect(
            make_fetch(
                headers={
                    "X-Powered-By": "Phusion Passenger (mod_rails/mod_rack) 3.0.19"
                }
            )
        )
        by_name = {finding.name: finding for finding in detected}

        self.assertIn("Phusion Passenger", by_name)
        self.assertIn("Ruby on Rails", by_name)
        self.assertIn(
            Evidence(
                source="header",
                detail="X-Powered-By: Phusion Passenger (mod_rails/mod_rack) 3.0.19",
            ),
            by_name["Phusion Passenger"].evidence,
        )

    def test_same_host_embedded_url_suffixes_detect_backend_tech(self):
        fetch = make_fetch(
            url="https://example.com/home",
            body=(
                '<a href="/admin/index.php">admin</a>'
                '<form action="https://example.com/save.action"></form>'
                '<script src="/account.jsp"></script>'
                '<a href="https://other.test/default.aspx">external</a>'
            ),
        )

        detected = BuiltinProvider().detect(fetch)
        by_name = {finding.name: finding for finding in detected}

        self.assertIn("PHP", by_name)
        self.assertIn("Java Servlet", by_name)
        self.assertIn("JSP", by_name)
        self.assertNotIn("ASP.NET", by_name)
        self.assertIn(
            Evidence(
                source="embedded_url", detail="https://example.com/admin/index.php"
            ),
            by_name["PHP"].evidence,
        )

    def test_java_ee_jsf_and_spring_markers(self):
        jsf = make_fetch(
            url="https://example.com/app.xhtml",
            body='<input type="hidden" name="javax.faces.ViewState" value="abc"> PrimeFaces',
        )
        spring = make_fetch(
            headers={"X-Application-Context": "app:prod"},
            body='Whitelabel Error Page <input type="hidden" name="_csrf" value="abc">',
        )

        self.assertLessEqual(
            {"JavaServer Faces", "Java EE/Jakarta EE"},
            names(BuiltinProvider().detect(jsf)),
        )
        self.assertLessEqual(
            {"Spring", "Spring Security"}, names(BuiltinProvider().detect(spring))
        )

    def test_java_ee_does_not_match_random_jsf_substrings(self):
        detected = BuiltinProvider().detect(
            make_fetch(body="3oEScMPxC6jsFLDkcIeGWg jsfTCn1jy90lcy JsfKwZRzSlrjy")
        )

        self.assertNotIn("Java EE/Jakarta EE", names(detected))

    def test_generic_cookie_patterns_do_not_overidentify_frameworks(self):
        detected = BuiltinProvider().detect(
            make_fetch(cookies={"JSESSIONID": "abc", "my_session": "generic"})
        )

        detected_names = names(detected)
        self.assertIn("Java", detected_names)
        self.assertNotIn("Django", detected_names)
        self.assertNotIn("Ruby on Rails", detected_names)

    def test_suffix_only_has_lower_confidence_than_framework_markers(self):
        suffix_only = BuiltinProvider().detect(
            make_fetch(url="https://example.com/default.aspx")
        )
        web_forms = BuiltinProvider().detect(
            make_fetch(
                url="https://example.com/default.aspx",
                body='<input type="hidden" name="__VIEWSTATE" value="abc">',
            )
        )

        aspnet_suffix = next(
            finding for finding in suffix_only if finding.name == "ASP.NET"
        )
        forms_marker = next(
            finding for finding in web_forms if finding.name == "ASP.NET Web Forms"
        )
        self.assertLess(aspnet_suffix.confidence, forms_marker.confidence)

    def test_wappalyzergo_provider_matches_supported_fields_and_implies(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "Express": {
                        "cats": [18],
                        "headers": {"x-powered-by": "Express\\;confidence:90"},
                        "implies": ["Node.js\\;confidence:70"],
                    },
                    "Node.js": {"cats": [27]},
                    "React": {"cats": [12], "scriptSrc": ["react(?:\\.min)?\\.js"]},
                    "Cloudflare": {"cats": [31], "headers": {"server": "cloudflare"}},
                    "Apache": {"cats": [22], "html": "Apache Server at"},
                    "Laravel": {
                        "cats": [18],
                        "cookies": {"laravel_session": ""},
                        "meta": {"csrf-token": ""},
                    },
                    "Stripe": {"cats": ["Payment processors"], "html": "stripe"},
                }
            }
        )
        fetch = make_fetch(
            headers={"Server": "cloudflare", "X-Powered-By": "Express"},
            cookies={"laravel_session": "abc"},
            body=(
                '<meta name="csrf-token" content="abc">'
                '<script src="/assets/react.min.js"></script>'
                "Apache Server at example stripe"
            ),
        )

        detected = provider.detect(fetch)
        by_name = {finding.name: finding for finding in detected}

        self.assertLessEqual(
            {"Express", "Node.js", "React", "Cloudflare", "Apache", "Laravel"},
            set(by_name),
        )
        self.assertNotIn("Stripe", by_name)
        self.assertEqual(by_name["Express"].confidence, 90)
        self.assertEqual(by_name["Node.js"].confidence, 70)
        self.assertIn(
            Evidence(source="header", detail="X-Powered-By: Express"),
            by_name["Express"].evidence,
        )
        self.assertIn(
            Evidence(source="implied", detail="Express"), by_name["Node.js"].evidence
        )
        self.assertIn(
            Evidence(source="script_url", detail="/assets/react.min.js"),
            by_name["React"].evidence,
        )
        self.assertIn(
            Evidence(source="meta", detail="csrf-token"), by_name["Laravel"].evidence
        )

    def test_wappalyzergo_provider_uses_categories_data_names(self):
        provider = WappalyzerGoProvider(
            {
                "categories": {
                    "999": {"name": "Web frameworks"},
                    "998": {"name": "Analytics"},
                },
                "apps": {
                    "Custom Framework": {"cats": ["999"], "html": "custom-framework"},
                    "Analytics Tool": {"cats": ["998"], "html": "analytics-tool"},
                },
            }
        )
        detected = provider.detect(make_fetch(body="custom-framework analytics-tool"))

        self.assertEqual(names(detected), {"Custom Framework"})

    def test_wappalyzergo_provider_maps_cms_category(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "WordPress": {
                        "cats": [1],
                        "meta": {"generator": "^wordpress"},
                    },
                    "Analytics Tool": {"cats": ["Analytics"], "html": "analytics-tool"},
                }
            }
        )

        detected = provider.detect(
            make_fetch(
                body=('<meta name="generator" content="WordPress 6.0">analytics-tool')
            )
        )
        by_name = {finding.name: finding for finding in detected}

        self.assertIn("WordPress", by_name)
        self.assertEqual(by_name["WordPress"].dimension, "cms")
        self.assertNotIn("Analytics Tool", by_name)

    def test_wappalyzergo_merges_with_builtin(self):
        builtin = BuiltinProvider().detect(make_fetch(headers={"Server": "Apache"}))
        wappalyzer = WappalyzerGoProvider(
            {"apps": {"Apache": {"cats": [22], "headers": {"server": "Apache"}}}}
        ).detect(make_fetch(headers={"Server": "Apache"}))

        merged = merge_findings([*builtin, *wappalyzer])

        apache = next(finding for finding in merged if finding.name == "Apache")
        self.assertEqual(apache.provider, "builtin,wappalyzergo")
        self.assertEqual(
            apache.evidence, [Evidence(source="header", detail="Server: Apache")]
        )

    def test_coldfusion_does_not_false_positive_on_external_cfm_url_in_script(self):
        fetch = make_fetch_with_resources(
            url="https://alert.logitech.com/",
            body="<html><script src='/swfobject.js'></script></html>",
            resources=[
                script_resource(
                    url="https://alert.logitech.com/swfobject.js",
                    body="/* Reference: http://www.adobe.com/cfusion/knowledgebase/index.cfm?id=6a253b75 */",
                )
            ],
        )

        self.assertNotIn("Adobe ColdFusion", names(BuiltinProvider().detect(fetch)))

        same_host_cfm = make_fetch(
            url="https://example.com/",
            body='<a href="/portal/index.cfm?id=1">Portal</a>',
        )
        by_name = {
            finding.name: finding for finding in BuiltinProvider().detect(same_host_cfm)
        }
        self.assertIn("Adobe ColdFusion", by_name)
        self.assertIn(
            Evidence(
                source="embedded_url",
                detail="https://example.com/portal/index.cfm?id=1",
            ),
            by_name["Adobe ColdFusion"].evidence,
        )

    def test_wappalyzergo_distinguishes_browser_global_from_script_body_evidence(self):
        provider = WappalyzerGoProvider(
            {
                "apps": {
                    "DemoJS": {
                        "cats": [12],
                        "js": [r"DemoRuntime"],
                    }
                }
            }
        )
        fetch = make_fetch_with_resources(
            body="<html></html>",
            globals_=["DemoRuntime"],
            resources=[
                script_resource(
                    url="https://example.com/demo.js",
                    body="window.DemoRuntime = {};",
                )
            ],
        )

        by_name = {finding.name: finding for finding in provider.detect(fetch)}

        self.assertIn("DemoJS", by_name)
        self.assertIn(
            Evidence(source="global", detail="DemoRuntime"), by_name["DemoJS"].evidence
        )
        self.assertIn(
            Evidence(
                source="script_body", detail="js", url="https://example.com/demo.js"
            ),
            by_name["DemoJS"].evidence,
        )

    def test_cross_site_script_body_is_capped_while_same_site_and_cdn_script_url_keep_score(
        self,
    ):
        third_party_widget = make_fetch_with_resources(
            url="https://app.example.com/",
            body="<html></html>",
            resources=[
                script_resource(
                    url="https://widget.intercom.io/widget.js",
                    body="ReactDOM.render(App, root)",
                )
            ],
        )
        same_site_cdn = make_fetch_with_resources(
            url="https://app.example.com/",
            body="<html></html>",
            resources=[
                script_resource(
                    url="https://cdn.example.com/static/app.js",
                    body="ReactDOM.render(App, root)",
                )
            ],
        )
        public_cdn_library = make_fetch_with_resources(
            url="https://app.example.com/",
            body="<html></html>",
            resources=[
                script_resource(
                    url="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js",
                    body="",
                )
            ],
        )

        widget_react = next(
            finding
            for finding in BuiltinProvider().detect(third_party_widget)
            if finding.name == "React"
        )
        cdn_react = next(
            finding
            for finding in BuiltinProvider().detect(same_site_cdn)
            if finding.name == "React"
        )
        cdn_jquery = next(
            finding
            for finding in BuiltinProvider().detect(public_cdn_library)
            if finding.name == "jQuery"
        )

        self.assertEqual(widget_react.confidence, 50)
        self.assertEqual(cdn_react.confidence, 70)
        self.assertEqual(cdn_jquery.confidence, 75)

    def test_tightened_builtin_rules_avoid_common_false_positives(self):
        noisy_fetch = make_fetch_with_resources(
            url="https://example.com/",
            headers={"X-Amz-Request-Id": "req-123", "Server": "CustomGhost/1.0"},
            cookies={
                "XSRF-TOKEN": "plain-token",
                "COMPANY_ID": "42",
                "my_cfid_note": "1",
            },
            body=(
                '<div class="sf_lead sf_menu">We visited Jakarta. '
                "Read about Spring Boot, joomla. and shopware. "
                '<a href="https://other.test/page.jsp">external</a>'
                '<img src="https://cdn.other.test/wp-content/a.png">'
                "<script>if (window.jQuery) {}</script></div>"
            ),
            globals_=["preact", "__PREACT_DEVTOOLS__"],
            resources=[
                script_resource(
                    url="https://example.com/static/solid.min.js",
                    body="function createComponent(){} function delegateEvents(){}",
                ),
                script_resource(
                    url="https://example.com/static/preact.min.js",
                    body="var x = createApp(); new Modal({ target: el }); var qdev = 1; var qrl = 2; tracking.core(); if (window.jQuery && $.fn.jquery) {}",
                ),
            ],
        )

        detected = names(BuiltinProvider().detect(noisy_fetch))

        for unexpected in (
            "SolidJS",
            "React",
            "Vue.js",
            "Svelte",
            "Qwik",
            "jQuery",
            "Angular",
            "Sitefinity",
            "Liferay",
            "Laravel",
            "Amazon S3",
            "Akamai",
            "Spring",
            "Java EE/Jakarta EE",
            "JSP",
            "WordPress",
            "Joomla",
            "Shopware",
            "Adobe ColdFusion",
        ):
            self.assertNotIn(unexpected, detected)

    def test_calibrated_builtin_rule_confidences(self):
        provider = BuiltinProvider()

        flask = {
            f.name: f
            for f in provider.detect(make_fetch(headers={"Server": "Werkzeug/3.0"}))
        }
        django = {
            f.name: f for f in provider.detect(make_fetch(cookies={"sessionid": "abc"}))
        }
        laravel = {
            f.name: f
            for f in provider.detect(make_fetch(body='<input name="_token" value="1">'))
        }
        spring_sec = {
            f.name: f
            for f in provider.detect(make_fetch(body='<input name="_csrf" value="1">'))
        }
        stimulus = {
            f.name: f
            for f in provider.detect(
                make_fetch(body='<div data-controller="menu"></div>')
            )
        }
        rails = {
            f.name: f
            for f in provider.detect(
                make_fetch(body='<meta name="csrf-param" content="authenticity_token">')
            )
        }

        self.assertEqual(flask["Flask"].confidence, 65)
        self.assertEqual(django["Django"].confidence, 60)
        self.assertEqual(laravel["Laravel"].confidence, 55)
        self.assertEqual(spring_sec["Spring Security"].confidence, 55)
        self.assertEqual(stimulus["Stimulus"].confidence, 65)
        self.assertEqual(rails["Ruby on Rails"].confidence, 85)

    def test_builtin_script_url_detector_matches_script_srcs_and_skips_failed_resources(
        self,
    ):
        provider = BuiltinProvider()

        browser_fetch = FetchResult(
            input="example.com",
            url="https://example.com/app/",
            final_url="https://example.com/app/",
            status=200,
            headers={},
            cookies={},
            body="",
            mode="browser",
            script_srcs=[
                "/wp-includes/js/jquery/jquery.min.js?ver=3.7.1",
                "https://code.jquery.com/jquery-3.7.1.slim.min.js",
                "/assets/jquery-3.5.1.min-729e416557a36506.js",
                "/etc.clientlibs/site/clientlib-trc-jquery.min.ef2131d94521.js",
                "https://example.com/_next/static/chunks/main.js",
            ],
        )
        browser_findings = {f.name: f for f in provider.detect(browser_fetch)}
        self.assertIn("jQuery", browser_findings)
        self.assertIn("Next.js", browser_findings)
        jquery_urls = {
            ev.detail
            for ev in browser_findings["jQuery"].evidence
            if ev.source == "script_url"
        }
        self.assertIn(
            "https://example.com/wp-includes/js/jquery/jquery.min.js?ver=3.7.1",
            jquery_urls,
        )
        self.assertIn("https://code.jquery.com/jquery-3.7.1.slim.min.js", jquery_urls)
        self.assertIn(
            "https://example.com/assets/jquery-3.5.1.min-729e416557a36506.js",
            jquery_urls,
        )
        self.assertIn(
            "https://example.com/etc.clientlibs/site/clientlib-trc-jquery.min.ef2131d94521.js",
            jquery_urls,
        )

        failed_script_fetch = make_fetch_with_resources(
            url="https://example.com/",
            body='<script src="/js/jquery.min.js"></script><script src="/js/jquery-3.7.1.min.js"></script>',
            resources=[
                ResourceObservation(
                    id="script:1",
                    kind="script",
                    url="https://example.com/js/jquery.min.js",
                    final_url="https://example.com/js/jquery.min.js",
                    status=404,
                    headers={},
                    cookies={},
                    body="Not Found",
                    parent_id="document:0",
                ),
                ResourceObservation(
                    id="script:2",
                    kind="script",
                    url="https://example.com/js/jquery-3.7.1.min.js",
                    final_url=None,
                    status=None,
                    headers={},
                    cookies={},
                    body="",
                    parent_id="document:0",
                    error="timeout",
                ),
            ],
        )
        self.assertNotIn("jQuery", names(provider.detect(failed_script_fetch)))

        non_jquery_fetch = FetchResult(
            input="example.com",
            url="https://example.com/",
            final_url="https://example.com/",
            status=200,
            headers={},
            cookies={},
            body="",
            mode="browser",
            script_srcs=[
                "https://example.com/js/jquery.min.js.map",
                "https://example.com/js/jquery.json",
                "https://example.com/js/jquery-migrate.min.js",
                "https://example.com/js/jquery-ui.min.js",
            ],
        )
        self.assertNotIn("jQuery", names(provider.detect(non_jquery_fetch)))

    def test_builtin_header_detector_handles_mixed_case_headers(self):
        fetch = FetchResult(
            input="example.com",
            url="https://example.com",
            final_url="https://example.com/",
            status=200,
            headers={
                "Server": "cloudflare",
                "X-Akamai-Transformed": "9 - 0 pmb=mRUM,2",
            },
            cookies={},
            body="",
            mode="requests",
        )
        detected = names(BuiltinProvider().detect(fetch))
        self.assertIn("Cloudflare", detected)
        self.assertIn("Akamai", detected)

    def test_builtin_avoids_rum_script_false_positives_and_keeps_real_vue2_and_same_site_nextjs(
        self,
    ):
        provider = BuiltinProvider()
        rum_snippet = (
            'if(la.__NEXT_DATA__&&la.__NEXT_DATA__.buildId)return"";'
            'if(la.__NUXT__||la.$nuxt)return"";'
            'if("__vue__"===b||"__vue_app__"===b)return"";'
            'document.querySelectorAll("[ng-version]");'
        )
        cross_site_rum = make_fetch_with_resources(
            url="https://app.example.com/",
            body="<html><div id='root'></div></html>",
            resources=[
                script_resource(
                    url="https://js-cdn.dynatrace.com/jstag/complete.js",
                    body=rum_snippet,
                ),
                script_resource(
                    url="https://app.example.com/assets/index.js",
                    body='var e = Symbol.for("react.element");',
                ),
            ],
        )
        cross_site_names = names(provider.detect(cross_site_rum))
        self.assertIn("React", cross_site_names)
        for unexpected in ("Vue.js", "Next.js", "Nuxt", "Angular"):
            self.assertNotIn(unexpected, cross_site_names)

        self_hosted_rum = make_fetch_with_resources(
            url="https://app.example.com/",
            body="<html></html>",
            resources=[
                script_resource(
                    url="https://app.example.com/ruxitagentjs.js",
                    body='if(la.__NEXT_DATA__&&la.__NEXT_DATA__.buildId)return"";if("__vue__"===b)return"";',
                ),
            ],
        )
        self_hosted_names = names(provider.detect(self_hosted_rum))
        self.assertNotIn("Next.js", self_hosted_names)
        self.assertNotIn("Vue.js", self_hosted_names)

        vue2_and_next = make_fetch_with_resources(
            url="https://app.example.com/",
            body="<html></html>",
            resources=[
                script_resource(
                    url="https://app.example.com/chunk-vendors.js",
                    body="r&&(r.__vue__=null),n.$el&&(n.$el.__vue__=n)",
                ),
                script_resource(
                    url="https://app.example.com/app.js",
                    body="(self.__next_f=self.__next_f||[]).push([1,[]])",
                ),
            ],
        )
        valid_names = names(provider.detect(vue2_and_next))
        self.assertIn("Vue.js", valid_names)
        self.assertIn("Next.js", valid_names)

    def test_builtin_detects_minified_angular_ivy_and_react_symbol(self):
        provider = BuiltinProvider()
        angular_fetch = make_fetch_with_resources(
            url="https://app.example.com/",
            body="<html><app-root></app-root></html>",
            resources=[
                script_resource(
                    url="https://app.example.com/main.js",
                    body='const s="_ngcontent-abc";AppComponent.ɵcmp=ɵɵdefineComponent({});',
                ),
            ],
        )
        self.assertIn("Angular", names(provider.detect(angular_fetch)))

        react_fetch = make_fetch_with_resources(
            url="https://app.example.com/",
            body="<html><div id='root'></div></html>",
            resources=[
                script_resource(
                    url="https://app.example.com/static/js/main.js",
                    body='var t=Symbol.for("react.transitional.element");',
                ),
            ],
        )
        self.assertIn("React", names(provider.detect(react_fetch)))

    def test_builtin_detects_expanded_cdn_waf_server_and_cms_rules(self):
        provider = BuiltinProvider()

        cases = [
            (make_fetch(headers={"akamai-grn": "0.123.456"}), {"Akamai"}),
            (
                make_fetch(headers={"x-akamai-transformed": "9 - 0 pmb=mRUM,2"}),
                {"Akamai"},
            ),
            (make_fetch(cookies={"AKA_A2": "A"}), {"Akamai"}),
            (
                make_fetch(cookies={"bm_sz": "abc", "_abck": "xyz"}),
                {"Akamai Bot Manager", "Akamai"},
            ),
            (
                make_fetch(
                    headers={
                        "x-served-by": "cache-syd10177-SYD, cache-nrt-rjaa8190038-NRT"
                    }
                ),
                {"Fastly"},
            ),
            (make_fetch(headers={"x-timer": "S1796830024.846123,VS0,VE3"}), {"Fastly"}),
            (make_fetch(headers={"fastly-restarts": "1"}), {"Fastly"}),
            (make_fetch(headers={"via": "1.1 Caddy"}), {"Caddy"}),
            (make_fetch(headers={"x-envoy-upstream-service-time": "145"}), {"Envoy"}),
            (
                make_fetch(headers={"via": "1.1 abc123.cloudfront.net (CloudFront)"}),
                {"AWS CloudFront"},
            ),
            (make_fetch(headers={"x-amz-bucket-region": "us-east-1"}), {"Amazon S3"}),
            (
                make_fetch(headers={"x-amz-server-side-encryption": "AES256"}),
                {"Amazon S3"},
            ),
            (make_fetch(headers={"server": "awselb/2.0"}), {"Amazon ELB"}),
            (
                make_fetch(cookies={"AWSALB": "tok", "AWSELBCORS": "tok"}),
                {"Amazon ELB"},
            ),
            (
                make_fetch(headers={"x-amz-apigw-id": "IH70WHuCywMEmdA="}),
                {"Amazon API Gateway"},
            ),
            (
                make_fetch(headers={"apigw-requestid": "IH8E9j0tywMEM4g="}),
                {"Amazon API Gateway"},
            ),
            (make_fetch(headers={"x-amzn-waf-action": "challenge"}), {"AWS WAF"}),
            (make_fetch(headers={"via": "1.1 google"}), {"Google Cloud CDN"}),
            (
                make_fetch(headers={"x-azure-ref": "20261211T063037Z-15cbc467"}),
                {"Azure Front Door"},
            ),
            (
                make_fetch(cookies={"ApplicationGatewayAffinity": "abc"}),
                {"Azure Application Gateway"},
            ),
            (make_fetch(headers={"server": "Pantheon"}), {"Pantheon"}),
            (
                make_fetch(headers={"x-pantheon-styx-hostname": "styx-au-a-1"}),
                {"Pantheon"},
            ),
            (
                make_fetch(
                    headers={"x-kpsdk-ct": "03Vib9Nl"}, cookies={"KP_UIDz": "1"}
                ),
                {"Kasada"},
            ),
            (make_fetch(cookies={"NSC_ESNS": "abc"}), {"Citrix NetScaler"}),
            (make_fetch(cookies={"NSC_qspe_vserver_1": "abc"}), {"Citrix NetScaler"}),
            (
                make_fetch(headers={"server": "sfdcedge", "x-sfdc-edge-cache": "none"}),
                {"Salesforce Edge"},
            ),
            (make_fetch(cookies={"f5_194_114_112_65_443": "1"}), {"F5 BIG-IP"}),
            (make_fetch(headers={"x-powered-by": "WP Engine"}), {"WordPress", "PHP"}),
            (
                make_fetch(body='<meta name="generator" content="HubSpot">'),
                {"HubSpot CMS Hub"},
            ),
            (make_fetch(headers={"x-hs-hub-id": "244219189"}), {"HubSpot CMS Hub"}),
            (
                make_fetch(headers={"x-powered-by": "CrafterCMS"}),
                {"CrafterCMS", "Java"},
            ),
        ]

        for fetch, expected in cases:
            detected = names(provider.detect(fetch))
            for tech in expected:
                self.assertIn(
                    tech, detected, msg=f"Expected {tech} in {detected} for {fetch}"
                )

        # Case-sensitivity & boundary negatives
        self.assertNotIn(
            "Fastly",
            names(
                provider.detect(make_fetch(headers={"x-served-by": "cache-foo-bar"}))
            ),
        )
        self.assertNotIn(
            "Fastly",
            names(
                provider.detect(
                    make_fetch(headers={"x-timer": "s1796830024.1,vs0,ve3"})
                )
            ),
        )
        self.assertNotIn(
            "Caddy",
            names(
                provider.detect(make_fetch(headers={"via": "1.1 caddy.example.com"}))
            ),
        )
        self.assertNotIn(
            "Citrix NetScaler",
            names(provider.detect(make_fetch(cookies={"NSC_X": "1"}))),
        )
        self.assertNotIn(
            "HubSpot CMS Hub",
            names(
                provider.detect(
                    make_fetch(
                        headers={
                            "x-hs-portal-id": "6820733",
                            "x-hubspot-correlation-id": "abc",
                        }
                    )
                )
            ),
        )

    def test_builtin_implied_rules_cover_same_and_cross_dimension(self):
        provider = BuiltinProvider()

        next_names = names(
            provider.detect(make_fetch(headers={"x-powered-by": "Next.js"}))
        )
        self.assertIn("Next.js", next_names)
        self.assertIn("React", next_names)

        nuxt_names = names(
            provider.detect(make_fetch(body='<script src="/_nuxt/app.js"></script>'))
        )
        self.assertIn("Nuxt", nuxt_names)
        self.assertIn("Vue.js", nuxt_names)

        aem_names = names(
            provider.detect(
                make_fetch(body='<script src="/etc.clientlibs/site.js"></script>')
            )
        )
        self.assertIn("Adobe Experience Manager", aem_names)
        self.assertIn("Java", aem_names)

        sitecore_names = names(
            provider.detect(make_fetch(cookies={"sxa_site": "main"}))
        )
        self.assertIn("Sitecore", sitecore_names)
        self.assertIn("ASP.NET", sitecore_names)

        ghost_names = names(
            provider.detect(
                make_fetch(body='<meta name="generator" content="Ghost 5.0">')
            )
        )
        self.assertIn("Ghost", ghost_names)
        self.assertIn("Node.js", ghost_names)

        spring_sec_names = names(
            provider.detect(make_fetch(body='<input name="_csrf" value="1">'))
        )
        self.assertIn("Spring Security", spring_sec_names)
        self.assertNotIn("Java", spring_sec_names)

    def test_observations_decouples_display_names_from_observed_headers(self):
        from tech_scan.observations import (
            OBSERVED_HEADERS,
            collect_header_observations,
            header_display_name,
        )

        self.assertEqual(header_display_name("akamai-grn"), "Akamai-GRN")
        self.assertEqual(header_display_name("apigw-requestid"), "Apigw-RequestId")
        self.assertNotIn("x-timer", OBSERVED_HEADERS)
        self.assertNotIn("x-hs-portal-id", OBSERVED_HEADERS)

        fetch = make_fetch(
            headers={
                "akamai-grn": "0.123.456",
                "x-timer": "S1796830024.846123,VS0,VE3",
                "x-azure-ref": "20261211T063037Z-ref",
                "server": "CustomEdge/1.0",
            }
        )
        findings = BuiltinProvider().detect(fetch)
        observations = collect_header_observations(fetch, findings)
        observed_names = {obs.name for obs in observations}
        # Akamai-GRN and X-Azure-Ref were matched as finding evidence so they are suppressed;
        # X-Timer is not an observed header; unmatched Server remains observed.
        self.assertEqual(observed_names, {"Server"})

    def test_builtin_batched_detection_preserves_exact_order_and_capping(self):
        from tech_scan.providers.builtin import _effective_confidence
        from tech_scan.providers.builtin_rules import RULES

        fetch = make_fetch_with_resources(
            url="https://app.example.com",
            headers={"x-drupal-cache": "HIT"},
            body=(
                "<html><body>drupalSettings <div data-reactroot></div> "
                "<script src='/core/misc/drupal.js'></script>"
                "</body></html>"
            ),
            resources=[
                script_resource(
                    url="https://app.example.com/core/misc/drupal.js",
                    body="window.drupalSettings = {}; next/dist/client; Vue.config = {};",
                ),
                script_resource(
                    url="https://cdn.thirdparty.net/widget.js",
                    body="ReactDOM.render(); next/dist/client; angular.module('x');",
                ),
            ],
        )
        signals = DetectionSignals.from_fetch(fetch)
        batched = BuiltinProvider().detect_with_signals(fetch, signals)

        # Reference direct per-rule evaluation without RegexSetMatcher
        expected_map = {}
        target_url = fetch.final_url or fetch.url or ""
        for rule in RULES:
            evidence = rule.detect(fetch, signals)
            if not evidence:
                continue
            conf = _effective_confidence(rule.confidence, evidence, target_url)
            key = (rule.name.lower(), rule.dimension)
            existing = expected_map.get(key)
            if existing:
                existing.confidence = max(existing.confidence, conf)
                for item in evidence:
                    if item not in existing.evidence:
                        existing.evidence.append(item)
            else:
                from tech_scan.models import Finding

                expected_map[key] = Finding(
                    name=rule.name,
                    dimension=rule.dimension,
                    provider="builtin",
                    confidence=conf,
                    evidence=list(dict.fromkeys(evidence)),
                )
        BuiltinProvider()._add_implied_findings(expected_map)

        self.assertSameFindings(batched, list(expected_map.values()))
        by_name = {f.name: f for f in batched}
        self.assertEqual(by_name["AngularJS"].confidence, 50)
        self.assertEqual(by_name["Next.js"].confidence, 70)
        self.assertEqual(
            [e.url for e in by_name["Next.js"].evidence if e.source == "script_body"],
            ["https://app.example.com/core/misc/drupal.js"],
        )

    def test_wappalyzer_regex_set_edge_cases_empty_confidence_zero_and_url_order(self):
        provider = WappalyzerGoProvider(
            data={
                "apps": {
                    "EmptyHtmlApp": {
                        "cats": [12],
                        "html": [""],
                    },
                    "ZeroConfHtmlApp": {
                        "cats": [12],
                        "html": [r"zero-conf-marker\;confidence:0"],
                    },
                    "EmptyScriptSrcApp": {
                        "cats": [12],
                        "scriptSrc": [""],
                    },
                    "ZeroConfScriptSrcApp": {
                        "cats": [12],
                        "scriptSrc": [r"skipme\.js\;confidence:0"],
                    },
                    "MultiOrderApp": {
                        "cats": [12],
                        "scriptSrc": [r"second\.js", r"first\.js"],
                    },
                    "LookaheadScriptApp": {
                        "cats": [12],
                        "scriptSrc": [r"(?!angular\.io)\bangular.{0,32}\.js"],
                    },
                }
            }
        )

        # Empty body still matches EmptyHtmlApp; empty script list does not match EmptyScriptSrcApp
        empty_fetch = make_fetch(body="")
        empty_signals = DetectionSignals.from_fetch(empty_fetch)
        ctx = provider._build_match_context(empty_signals)
        self.assertFalse(hasattr(ctx, "__dict__"))
        empty_names = names(provider.detect_with_signals(empty_fetch, empty_signals))
        self.assertEqual(empty_names, {"EmptyHtmlApp"})

        # Multi-URL ordering + confidence:0 HTML vs scriptSrc + lookahead fallback
        fetch = make_fetch_with_resources(
            body="<html>zero-conf-marker</html>",
            resources=[
                script_resource(url="https://example.com/first.js", body=""),
                script_resource(url="https://example.com/second.js", body=""),
                script_resource(url="https://example.com/skipme.js", body=""),
                script_resource(url="https://angular.io/app.js", body=""),
                script_resource(url="https://example.com/angular.min.js", body=""),
            ],
        )
        findings = provider.detect(fetch)
        by_name = {f.name: f for f in findings}
        self.assertIn("ZeroConfHtmlApp", by_name)
        self.assertEqual(by_name["ZeroConfHtmlApp"].confidence, 100)
        self.assertEqual(
            by_name["ZeroConfHtmlApp"].evidence,
            [Evidence(source="body", detail="html")],
        )
        self.assertNotIn("ZeroConfScriptSrcApp", by_name)
        self.assertIn("EmptyScriptSrcApp", by_name)
        self.assertEqual(
            by_name["MultiOrderApp"].evidence,
            [
                Evidence(source="script_url", detail="https://example.com/second.js"),
                Evidence(source="script_url", detail="https://example.com/first.js"),
            ],
        )
        self.assertEqual(
            by_name["LookaheadScriptApp"].evidence,
            [
                Evidence(
                    source="script_url", detail="https://example.com/angular.min.js"
                )
            ],
        )


if __name__ == "__main__":
    unittest.main()
