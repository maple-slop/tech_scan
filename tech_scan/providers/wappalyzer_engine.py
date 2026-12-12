from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tech_scan.models import (
    DIM_BACKEND,
    DIM_CDN_WAF_SERVER,
    DIM_CMS,
    DIM_FRONTEND,
    Evidence,
    FetchResult,
    Finding,
    ResourceObservation,
)
from tech_scan.observations import header_display_name

from .base import Provider
from .regex_compile import RegexSetMatcher, SearchablePattern, SearchText, compile_regex
from .signals import DetectionSignals, node_attributes, node_text


WAPPALYZER_DIMENSION_MAP = {
    "cdn": DIM_CDN_WAF_SERVER,
    "caching": DIM_CDN_WAF_SERVER,
    "load balancers": DIM_CDN_WAF_SERVER,
    "reverse proxy": DIM_CDN_WAF_SERVER,
    "reverse proxies": DIM_CDN_WAF_SERVER,
    "web server extensions": DIM_CDN_WAF_SERVER,
    "web servers": DIM_CDN_WAF_SERVER,
    "javascript frameworks": DIM_FRONTEND,
    "javascript libraries": DIM_FRONTEND,
    "ui frameworks": DIM_FRONTEND,
    "web frameworks": DIM_BACKEND,
    "programming languages": DIM_BACKEND,
    "cms": DIM_CMS,
}


WAPPALYZER_CATEGORY_ID_MAP = {
    12: DIM_FRONTEND,
    59: DIM_FRONTEND,
    66: DIM_FRONTEND,
    18: DIM_BACKEND,
    27: DIM_BACKEND,
    22: DIM_CDN_WAF_SERVER,
    31: DIM_CDN_WAF_SERVER,
    23: DIM_CDN_WAF_SERVER,
    64: DIM_CDN_WAF_SERVER,
    67: DIM_CDN_WAF_SERVER,
    1: DIM_CMS,
}


WAF_ALLOWLIST = {
    "akamai bot manager",
    "aws waf",
    "cloudflare bot management",
    "cloudflare firewall rules",
    "imperva",
    "incapsula",
    "sucuri firewall",
    "wordfence",
}


@dataclass(frozen=True, slots=True)
class _CompiledPattern:
    pattern: str
    confidence: int
    regex: SearchablePattern | None = None

    @classmethod
    def from_value(
        cls,
        value: object,
        *,
        literal_prefilter: bool = False,
    ) -> "_CompiledPattern":
        raw = str(value or "")
        parts = raw.split(r"\;")
        pattern = parts[0]
        confidence = 100
        for part in parts[1:]:
            if part.startswith("confidence:"):
                try:
                    confidence = int(part.split(":", 1)[1])
                except ValueError:
                    confidence = 100
        regex = None
        if pattern:
            regex = compile_regex(pattern, literal_prefilter=literal_prefilter)
        return cls(
            pattern=pattern,
            confidence=max(0, min(confidence, 100)),
            regex=regex,
        )

    def matches(self, haystack: str | SearchText) -> bool:
        if self.pattern == "":
            return True
        if self.regex is not None:
            if self.regex.required_literal is not None and not self.regex.may_match(
                haystack
            ):
                return False
            return bool(self.regex.search(haystack))
        if isinstance(haystack, SearchText):
            haystack = haystack.text
        return self.pattern.lower() in haystack.lower()


@dataclass(frozen=True, slots=True)
class _CompiledKeyedPatterns:
    raw_key: str
    key: str
    patterns: list[_CompiledPattern]


@dataclass(frozen=True, slots=True)
class _CompiledDomTest:
    kind: str
    key: str | None
    patterns: list[_CompiledPattern]


@dataclass(frozen=True, slots=True)
class _CompiledDomRule:
    selector: str
    tests: list[_CompiledDomTest]


@dataclass(frozen=True, slots=True)
class _CompiledImply:
    name: str
    confidence: int


@dataclass(slots=True)
class _CompiledApp:
    name: str
    dimension: str
    headers: list[_CompiledKeyedPatterns] = field(default_factory=list)
    cookies: list[_CompiledKeyedPatterns] = field(default_factory=list)
    meta: list[_CompiledKeyedPatterns] = field(default_factory=list)
    html: list[_CompiledPattern] = field(default_factory=list)
    script_src: list[_CompiledPattern] = field(default_factory=list)
    js: list[_CompiledPattern] = field(default_factory=list)
    dom: list[_CompiledDomRule] = field(default_factory=list)
    implies: list[_CompiledImply] = field(default_factory=list)


@dataclass(slots=True)
class _ScriptSrcMatch:
    confidence: int = 0
    urls: list[str] = field(default_factory=list)
    resources: list[ResourceObservation] = field(default_factory=list)
    bodies: list[SearchText] = field(default_factory=list)


@dataclass(slots=True)
class _DetectionMatchContext:
    script_src: dict[str, _ScriptSrcMatch] = field(default_factory=dict)
    html_matches: dict[str, int] = field(default_factory=dict)

    @property
    def script_src_apps(self) -> set[str]:
        return set(self.script_src)


def _as_list(value: object) -> list[object]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _is_text_pattern_collection(value: object) -> bool:
    if value is None:
        return True
    if isinstance(value, dict):
        return False
    if isinstance(value, list):
        return not any(isinstance(item, dict) for item in value)
    return True


class _WappalyzerFingerprintProvider(Provider):
    def __init__(
        self,
        data_path: Path | str | None = None,
        data: dict[str, Any] | None = None,
        provider_name: str = "wappalyzer",
    ):
        self.name = provider_name
        self.data_path = Path(data_path) if data_path is not None else None
        if data is None:
            if self.data_path is None:
                raise ValueError("data_path or data is required")
            with self.data_path.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
        self.apps: dict[str, dict[str, object]] = (
            data.get("apps", data) if isinstance(data, dict) else {}
        )
        self.categories = data.get("categories", {}) if isinstance(data, dict) else {}
        self.compiled_apps: dict[str, _CompiledApp] = {}
        self.header_index: dict[str, set[str]] = defaultdict(set)
        self.cookie_index: dict[str, set[str]] = defaultdict(set)
        self.meta_index: dict[str, set[str]] = defaultdict(set)
        self.script_src_apps: set[str] = set()
        self.html_apps: set[str] = set()
        self.js_apps: set[str] = set()
        self.dom_apps: set[str] = set()
        self.expensive_candidate_apps: set[str] = set()
        self._html_matcher: RegexSetMatcher = RegexSetMatcher()
        self._html_entries: tuple[tuple[str, int], ...] = ()
        self._empty_html_matches: tuple[tuple[str, int], ...] = ()
        self._script_src_matcher: RegexSetMatcher = RegexSetMatcher()
        self._script_src_entries: tuple[tuple[str, int, int], ...] = ()
        self._empty_script_src_matches: tuple[tuple[str, int, int], ...] = ()
        self._compile_apps()

    def detect_with_signals(
        self,
        fetch: FetchResult,
        signals: DetectionSignals,
    ) -> list[Finding]:
        matched: dict[str, Finding] = {}
        context = self._build_match_context(signals)
        candidates = self._candidate_apps(signals, context)

        for app_name in sorted(candidates):
            app = self.compiled_apps.get(app_name)
            if app is None:
                continue
            finding = self._detect_app(app, signals, context)
            if finding:
                matched[app_name] = finding

        for app_name in list(matched):
            self._add_implied(app_name, matched, set())

        return list(matched.values())

    def _compile_apps(self) -> None:
        html_patterns: list[tuple[str, bool]] = []
        html_entries: list[tuple[str, int]] = []
        empty_html_matches: list[tuple[str, int]] = []
        script_src_patterns: list[tuple[str, bool]] = []
        script_src_entries: list[tuple[str, int, int]] = []
        empty_script_src_matches: list[tuple[str, int, int]] = []

        for app_name, app in self.apps.items():
            if not isinstance(app, dict):
                continue
            dimension = self._dimension_for_app(app_name, app)
            if not dimension:
                continue
            compiled = _CompiledApp(
                name=app_name,
                dimension=dimension,
                headers=self._compile_keyed_patterns(app.get("headers")),
                cookies=self._compile_keyed_patterns(app.get("cookies")),
                meta=self._compile_keyed_patterns(app.get("meta")),
                html=self._compile_text_patterns(app.get("html")),
                script_src=self._compile_text_patterns(
                    app.get("scriptSrc"), literal_prefilter=True
                ),
                js=self._compile_text_patterns(app.get("js")),
                dom=self._compile_dom_rules(app.get("dom")),
                implies=self._compile_implies(app.get("implies")),
            )
            self.compiled_apps[app_name] = compiled
            for keyed in compiled.headers:
                self.header_index[keyed.key].add(app_name)
            for keyed in compiled.cookies:
                self.cookie_index[keyed.key].add(app_name)
            for keyed in compiled.meta:
                self.meta_index[keyed.key].add(app_name)
            if compiled.script_src:
                self.script_src_apps.add(app_name)
                for pattern_idx, pattern in enumerate(compiled.script_src):
                    if pattern.pattern == "":
                        empty_script_src_matches.append(
                            (app_name, pattern_idx, pattern.confidence)
                        )
                    else:
                        script_src_patterns.append((pattern.pattern, False))
                        script_src_entries.append(
                            (app_name, pattern_idx, pattern.confidence)
                        )
            if compiled.html:
                self.html_apps.add(app_name)
                for pattern in compiled.html:
                    if pattern.pattern == "":
                        empty_html_matches.append((app_name, pattern.confidence))
                    else:
                        html_patterns.append((pattern.pattern, False))
                        html_entries.append((app_name, pattern.confidence))
            if compiled.js:
                self.js_apps.add(app_name)
            if compiled.dom:
                self.dom_apps.add(app_name)
            if compiled.dom or (compiled.js and not compiled.script_src):
                self.expensive_candidate_apps.add(app_name)

        self._html_entries = tuple(html_entries)
        self._empty_html_matches = tuple(empty_html_matches)
        self._html_matcher = RegexSetMatcher.compile(html_patterns)
        self._script_src_entries = tuple(script_src_entries)
        self._empty_script_src_matches = tuple(empty_script_src_matches)
        self._script_src_matcher = RegexSetMatcher.compile(script_src_patterns)

    def _compile_keyed_patterns(
        self, raw_patterns: object
    ) -> list[_CompiledKeyedPatterns]:
        if not isinstance(raw_patterns, dict):
            return []
        compiled = []
        for raw_key, raw_value in raw_patterns.items():
            patterns = self._compile_text_patterns(raw_value)
            if patterns:
                compiled.append(
                    _CompiledKeyedPatterns(
                        raw_key=str(raw_key),
                        key=str(raw_key).lower(),
                        patterns=patterns,
                    )
                )
        return compiled

    def _compile_text_patterns(
        self,
        raw_patterns: object,
        *,
        literal_prefilter: bool = True,
    ) -> list[_CompiledPattern]:
        if not _is_text_pattern_collection(raw_patterns):
            return []
        return [
            _CompiledPattern.from_value(value, literal_prefilter=literal_prefilter)
            for value in _as_list(raw_patterns)
        ]

    def _compile_implies(self, raw_implies: object) -> list[_CompiledImply]:
        implies = []
        for value in _as_list(raw_implies):
            pattern = _CompiledPattern.from_value(value)
            if pattern.pattern:
                implies.append(
                    _CompiledImply(name=pattern.pattern, confidence=pattern.confidence)
                )
        return implies

    def _compile_dom_rules(self, raw_patterns: object) -> list[_CompiledDomRule]:
        if not isinstance(raw_patterns, dict):
            return []

        rules = []
        for raw_selector, raw_tests in raw_patterns.items():
            if not isinstance(raw_tests, dict):
                continue
            tests: list[_CompiledDomTest] = []
            for test_name, test_value in raw_tests.items():
                key = str(test_name)
                if key == "properties":
                    continue
                if key == "exists":
                    tests.append(
                        _CompiledDomTest(
                            kind="exists",
                            key=None,
                            patterns=[_CompiledPattern.from_value(test_value)],
                        )
                    )
                elif key == "text":
                    tests.append(
                        _CompiledDomTest(
                            kind="text",
                            key=None,
                            patterns=self._compile_text_patterns(test_value),
                        )
                    )
                elif key == "attributes":
                    if isinstance(test_value, dict):
                        for raw_attr, raw_value in test_value.items():
                            tests.append(
                                _CompiledDomTest(
                                    kind="attribute",
                                    key=str(raw_attr).lower(),
                                    patterns=self._compile_text_patterns(raw_value),
                                )
                            )
                else:
                    tests.append(
                        _CompiledDomTest(
                            kind="attribute",
                            key=key.lower(),
                            patterns=self._compile_text_patterns(test_value),
                        )
                    )
            if tests:
                rules.append(_CompiledDomRule(selector=str(raw_selector), tests=tests))
        return rules

    def _build_match_context(self, signals: DetectionSignals) -> _DetectionMatchContext:
        context = _DetectionMatchContext()

        html_matches = context.html_matches
        for app_name, conf in self._empty_html_matches:
            prev = html_matches.get(app_name)
            html_matches[app_name] = conf if prev is None else max(prev, conf)
        if self._html_entries:
            for entry_id in self._html_matcher.match_indices(signals.body_search):
                app_name, conf = self._html_entries[entry_id]
                prev = html_matches.get(app_name)
                html_matches[app_name] = conf if prev is None else max(prev, conf)

        if not signals.script_srcs and not signals.script_resources:
            return context

        script_urls = list(
            dict.fromkeys(
                [
                    *signals.script_srcs,
                    *(
                        resource.url
                        for resource in signals.script_resources
                        if resource.url
                    ),
                ]
            )
        )

        if script_urls and (self._script_src_entries or self._empty_script_src_matches):
            app_conf: dict[str, int] = {}
            app_url_hits: dict[str, dict[str, tuple[int, int]]] = {}

            for app_name, pattern_idx, conf in self._empty_script_src_matches:
                app_conf[app_name] = max(app_conf.get(app_name, 0), conf)
                url_map = app_url_hits.setdefault(app_name, {})
                for url_idx, url in enumerate(script_urls):
                    existing = url_map.get(url)
                    order_key = (pattern_idx, url_idx)
                    if existing is None or order_key < existing:
                        url_map[url] = order_key

            if self._script_src_entries:
                for url_idx, url in enumerate(script_urls):
                    for entry_id in self._script_src_matcher.match_indices(url):
                        app_name, pattern_idx, conf = self._script_src_entries[entry_id]
                        app_conf[app_name] = max(app_conf.get(app_name, 0), conf)
                        url_map = app_url_hits.setdefault(app_name, {})
                        existing = url_map.get(url)
                        order_key = (pattern_idx, url_idx)
                        if existing is None or order_key < existing:
                            url_map[url] = order_key

            for app_name, conf in app_conf.items():
                if not conf:
                    continue
                url_map = app_url_hits[app_name]
                ordered_urls = [
                    url for url, _ in sorted(url_map.items(), key=lambda item: item[1])
                ]
                context.script_src[app_name] = _ScriptSrcMatch(
                    confidence=conf,
                    urls=ordered_urls,
                )

        if context.script_src:
            for match in context.script_src.values():
                url_set = set(match.urls)
                for resource in signals.script_resources:
                    if resource.error or not resource.body:
                        continue
                    if resource.status is not None and not (
                        200 <= resource.status < 400
                    ):
                        continue
                    if resource.url and resource.url in url_set:
                        match.resources.append(resource)
                        match.bodies.append(SearchText(str(resource.body)))
        return context

    def _candidate_apps(
        self,
        signals: DetectionSignals,
        context: _DetectionMatchContext,
    ) -> set[str]:
        candidates: set[str] = set(self.expensive_candidate_apps)
        for name in signals.headers:
            candidates.update(self.header_index.get(name, ()))
        for name in signals.cookies:
            candidates.update(self.cookie_index.get(name, ()))
        for name in signals.meta:
            candidates.update(self.meta_index.get(name, ()))
        candidates.update(context.html_matches)
        candidates.update(context.script_src_apps)
        return candidates

    def _detect_app(
        self,
        app: _CompiledApp,
        signals: DetectionSignals,
        context: _DetectionMatchContext,
    ) -> Finding | None:
        evidence: list[Evidence] = []
        confidence = 0
        confidence = max(
            confidence,
            self._match_header_patterns(app.headers, signals.headers, evidence),
        )
        confidence = max(
            confidence,
            self._match_keyed_patterns(
                app.cookies, signals.cookies, "cookie", evidence
            ),
        )
        html_confidence = context.html_matches.get(app.name)
        if html_confidence is not None:
            confidence = max(confidence, html_confidence)
            html_evidence = Evidence(source="body", detail="html")
            if html_evidence not in evidence:
                evidence.append(html_evidence)
        script_src_match = context.script_src.get(app.name)
        if script_src_match is not None:
            confidence = max(confidence, script_src_match.confidence)
            for matched_url in script_src_match.urls:
                item = Evidence(source="script_url", detail=matched_url)
                if item not in evidence:
                    evidence.append(item)
        confidence = max(
            confidence,
            self._match_keyed_patterns(app.meta, signals.meta, "meta", evidence),
        )
        if app.js:
            confidence = max(
                confidence,
                self._match_global_patterns(app.js, signals.browser_globals, evidence),
            )
            confidence = max(
                confidence,
                self._match_script_body_patterns(
                    app.js,
                    self._script_body_resources_gated_by_script_src(
                        app, signals, context
                    ),
                    evidence,
                ),
            )
        confidence = max(
            confidence, self._match_dom_patterns(app.dom, signals, evidence)
        )

        if not evidence:
            return None

        return Finding(
            name=app.name,
            dimension=app.dimension,
            provider=self.name,
            confidence=confidence or 100,
            evidence=evidence,
        )

    def _script_body_resources_gated_by_script_src(
        self,
        app: _CompiledApp,
        signals: DetectionSignals,
        context: _DetectionMatchContext,
    ) -> list[tuple[ResourceObservation, SearchText]]:
        if not app.js:
            return []
        if not app.script_src:
            return signals.script_body_resources
        match = context.script_src.get(app.name)
        if match is None:
            return []
        return list(zip(match.resources, match.bodies))

    def _dimension_for_app(self, app_name: str, app: dict[str, object]) -> str | None:
        categories = app.get("cats") or app.get("categories") or []
        for category in _as_list(categories):
            dimension = self._dimension_for_category(category)
            if dimension:
                return dimension
        security_name = app_name.lower()
        return DIM_CDN_WAF_SERVER if security_name in WAF_ALLOWLIST else None

    def _dimension_for_category(self, category: object) -> str | None:
        if isinstance(category, int):
            return WAPPALYZER_CATEGORY_ID_MAP.get(category)
        if isinstance(category, str) and category.isdigit():
            category_id = int(category)
            if category_id in WAPPALYZER_CATEGORY_ID_MAP:
                return WAPPALYZER_CATEGORY_ID_MAP[category_id]
            category_data = self.categories.get(category) or self.categories.get(
                category_id
            )
            if isinstance(category_data, dict):
                return WAPPALYZER_DIMENSION_MAP.get(
                    str(category_data.get("name", "")).lower()
                )
        return WAPPALYZER_DIMENSION_MAP.get(str(category).lower())

    def _match_header_patterns(
        self,
        patterns_by_key: list[_CompiledKeyedPatterns],
        values: dict[str, str],
        evidence: list[Evidence],
    ) -> int:
        confidence = 0
        for keyed in patterns_by_key:
            if keyed.key not in values:
                continue
            raw_value = str(values[keyed.key])
            for pattern in keyed.patterns:
                if pattern.matches(raw_value):
                    confidence = max(confidence, pattern.confidence)
                    display_name = header_display_name(keyed.key)
                    detail = (
                        f"{display_name}: {raw_value}" if raw_value else display_name
                    )
                    evidence_item = Evidence(source="header", detail=detail)
                    if evidence_item not in evidence:
                        evidence.append(evidence_item)
        return confidence

    def _match_keyed_patterns(
        self,
        patterns_by_key: list[_CompiledKeyedPatterns],
        values: dict[str, object],
        source: str,
        evidence: list[Evidence],
    ) -> int:
        confidence = 0
        for keyed in patterns_by_key:
            if keyed.key not in values:
                continue
            haystacks = (
                values[keyed.key]
                if isinstance(values[keyed.key], list)
                else [values[keyed.key]]
            )
            for pattern in keyed.patterns:
                if any(pattern.matches(str(haystack)) for haystack in haystacks):
                    confidence = max(confidence, pattern.confidence)
                    evidence_item = Evidence(source=source, detail=keyed.raw_key)
                    if evidence_item not in evidence:
                        evidence.append(evidence_item)
        return confidence

    def _match_global_patterns(
        self,
        patterns: list[_CompiledPattern],
        browser_globals: list[str],
        evidence: list[Evidence],
    ) -> int:
        if not browser_globals:
            return 0
        confidence = 0
        for global_name in browser_globals:
            search_text = SearchText(global_name)
            for pattern in patterns:
                if pattern.matches(search_text):
                    confidence = max(confidence, pattern.confidence)
                    evidence_item = Evidence(source="global", detail=global_name)
                    if evidence_item not in evidence:
                        evidence.append(evidence_item)
        return confidence

    def _match_script_body_patterns(
        self,
        patterns: list[_CompiledPattern],
        script_body_resources: list[tuple[ResourceObservation, SearchText]],
        evidence: list[Evidence],
    ) -> int:
        if not script_body_resources:
            return 0
        confidence = 0
        for resource, body_search in script_body_resources:
            for pattern in patterns:
                if pattern.matches(body_search):
                    confidence = max(confidence, pattern.confidence)
                    source_url = resource.final_url or resource.url
                    evidence_item = Evidence(
                        source="script_body",
                        detail="js",
                        url=source_url or None,
                    )
                    if evidence_item not in evidence:
                        evidence.append(evidence_item)
        return confidence

    def _match_raw_text_patterns(
        self,
        patterns: list[_CompiledPattern],
        haystacks: list[str | SearchText],
    ) -> int:
        confidence = 0
        search_haystacks = [
            haystack if isinstance(haystack, SearchText) else SearchText(haystack)
            for haystack in haystacks
        ]
        for pattern in patterns:
            if any(pattern.matches(haystack) for haystack in search_haystacks):
                confidence = max(confidence, pattern.confidence)
        return confidence

    def _match_dom_patterns(
        self,
        rules: list[_CompiledDomRule],
        signals: DetectionSignals,
        evidence: list[Evidence],
    ) -> int:
        dom_parser = signals.dom_parser
        if dom_parser is None:
            return 0

        confidence = 0
        for rule in rules:
            try:
                nodes = list(dom_parser.css(rule.selector))
            except Exception:
                continue
            if not nodes:
                continue

            selector_confidence = 0
            for test in rule.tests:
                if test.kind == "exists":
                    selector_confidence = max(
                        selector_confidence,
                        max(
                            (pattern.confidence for pattern in test.patterns), default=0
                        ),
                    )
                elif test.kind == "text":
                    selector_confidence = max(
                        selector_confidence,
                        self._match_raw_text_patterns(
                            test.patterns,
                            [node_text(node) for node in nodes],
                        ),
                    )
                elif test.kind == "attribute" and test.key is not None:
                    selector_confidence = max(
                        selector_confidence,
                        self._match_dom_attributes(test.key, test.patterns, nodes),
                    )

            if selector_confidence:
                confidence = max(confidence, selector_confidence)
                evidence_item = Evidence(source="dom", detail=rule.selector)
                if evidence_item not in evidence:
                    evidence.append(evidence_item)
        return confidence

    def _match_dom_attributes(
        self,
        attr: str,
        patterns: list[_CompiledPattern],
        nodes: list[object],
    ) -> int:
        confidence = 0
        for pattern in patterns:
            for node in nodes:
                attributes = node_attributes(node)
                if attr in attributes and pattern.matches(attributes[attr]):
                    confidence = max(confidence, pattern.confidence)
                    break
        return confidence

    def _add_implied(
        self, app_name: str, matched: dict[str, Finding], seen: set[str]
    ) -> None:
        if app_name in seen:
            return
        seen.add(app_name)
        app = self.compiled_apps.get(app_name)
        if app is None:
            return
        for implied_pattern in app.implies:
            implied = implied_pattern.name
            implied_app = self.compiled_apps.get(implied)
            if implied_app is None or implied in matched:
                continue
            matched[implied] = Finding(
                name=implied,
                dimension=implied_app.dimension,
                provider=self.name,
                confidence=implied_pattern.confidence,
                evidence=[Evidence(source="implied", detail=app_name)],
            )
            self._add_implied(implied, matched, seen)
