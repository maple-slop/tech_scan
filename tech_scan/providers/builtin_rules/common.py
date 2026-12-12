from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Callable

from tech_scan.models import Evidence, FetchResult, ResourceObservation
from tech_scan.observations import header_display_name
from tech_scan.url_policy import same_site

from ..regex_compile import SearchablePattern, SearchText, compile_regex
from ..signals import DetectionSignals


DetectionContext = DetectionSignals


Detector = Callable[[FetchResult, DetectionContext], list[Evidence]]


@dataclass(frozen=True)
class Rule:
    name: str
    dimension: str
    confidence: int
    detect: Detector


def _compile(
    pattern: str,
    *,
    literal_prefilter: bool = False,
    case_sensitive: bool = False,
) -> SearchablePattern:
    flags = 0 if case_sensitive else re.I
    return compile_regex(pattern, flags=flags, literal_prefilter=literal_prefilter)


def _matches(regex: SearchablePattern, haystack: str | SearchText) -> bool:
    if regex.required_literal is not None and not regex.may_match(haystack):
        return False
    return bool(regex.search(haystack))


def header_detector(
    header: str,
    pattern: str,
    *,
    case_sensitive: bool = False,
) -> Detector:
    regex = _compile(pattern, case_sensitive=case_sensitive)
    header_key = header.lower()
    display_name = header_display_name(header_key)

    def detect(fetch: FetchResult, context: DetectionContext) -> list[Evidence]:
        if header_key not in context.headers:
            return []
        value = context.headers[header_key]
        if regex.search(value):
            detail = f"{display_name}: {value}" if value else display_name
            return [Evidence(source="header", detail=detail)]
        return []

    return detect


def meta_detector(
    name: str,
    pattern: str,
    evidence: str | None = None,
    *,
    case_sensitive: bool = False,
) -> Detector:
    regex = _compile(pattern, case_sensitive=case_sensitive)
    meta_key = name.lower()

    def detect(fetch: FetchResult, context: DetectionContext) -> list[Evidence]:
        values = context.meta.get(meta_key, [])
        if not any(regex.search(value) for value in values):
            return []
        return [Evidence(source="meta", detail=evidence or meta_key)]

    return detect


def cookie_name_detector(
    pattern: str,
    *,
    case_sensitive: bool = False,
) -> Detector:
    regex = _compile(pattern, case_sensitive=case_sensitive)

    def detect(fetch: FetchResult, context: DetectionContext) -> list[Evidence]:
        evidence: list[Evidence] = []
        for name in context.cookie_names:
            if regex.search(name) or regex.search(f"\n{name}\n"):
                evidence.append(Evidence(source="cookie", detail=name))
        return evidence

    return detect


def cookie_value_detector(
    pattern: str,
    evidence: str,
    *,
    case_sensitive: bool = False,
) -> Detector:
    regex = _compile(pattern, case_sensitive=case_sensitive)

    def detect(fetch: FetchResult, context: DetectionContext) -> list[Evidence]:
        cookie_pairs = "\n".join(
            f"{name}={value}" for name, value in context.cookie_pairs
        )
        return (
            [Evidence(source="cookie", detail=evidence)]
            if regex.search(cookie_pairs)
            else []
        )

    return detect


@dataclass(frozen=True, slots=True)
class _BodyDetector:
    pattern: str
    evidence: str
    case_sensitive: bool
    regex: SearchablePattern

    def __call__(self, fetch: FetchResult, context: DetectionContext) -> list[Evidence]:
        return (
            [Evidence(source="body", detail=self.evidence)]
            if _matches(self.regex, context.body_search)
            else []
        )


def body_detector(
    pattern: str,
    evidence: str,
    *,
    case_sensitive: bool = False,
) -> Detector:
    return _BodyDetector(
        pattern=pattern,
        evidence=evidence,
        case_sensitive=case_sensitive,
        regex=_compile(pattern, literal_prefilter=True, case_sensitive=case_sensitive),
    )


def _source_url(resource: ResourceObservation) -> str:
    return resource.final_url or resource.url


@dataclass(frozen=True, slots=True)
class _ScriptBodyDetector:
    pattern: str
    evidence_label: str
    case_sensitive: bool
    same_site_only: bool
    regex: SearchablePattern

    def __call__(self, fetch: FetchResult, context: DetectionContext) -> list[Evidence]:
        target_url = fetch.final_url or fetch.url or ""
        evidence: list[Evidence] = []
        for resource, body_search in context.script_body_resources:
            source_url = _source_url(resource)
            if (
                self.same_site_only
                and target_url
                and (not source_url or not same_site(target_url, source_url))
            ):
                continue
            if _matches(self.regex, body_search):
                evidence.append(
                    Evidence(
                        source="script_body",
                        detail=self.evidence_label,
                        url=source_url,
                    )
                )
        return evidence


def script_body_detector(
    pattern: str,
    evidence_label: str = "script body",
    *,
    case_sensitive: bool = False,
    same_site_only: bool = False,
) -> Detector:
    return _ScriptBodyDetector(
        pattern=pattern,
        evidence_label=evidence_label,
        case_sensitive=case_sensitive,
        same_site_only=same_site_only,
        regex=_compile(pattern, literal_prefilter=True, case_sensitive=case_sensitive),
    )


def script_url_detector(
    pattern: str,
    *,
    case_sensitive: bool = False,
) -> Detector:
    regex = _compile(pattern, literal_prefilter=True, case_sensitive=case_sensitive)

    def detect(fetch: FetchResult, context: DetectionContext) -> list[Evidence]:
        return [
            Evidence(source="script_url", detail=url)
            for url in context.script_urls
            if url and _matches(regex, url)
        ]

    return detect


@dataclass(frozen=True, slots=True)
class _AnyDetector:
    detectors: tuple[Detector, ...]

    def __call__(self, fetch: FetchResult, context: DetectionContext) -> list[Evidence]:
        evidence: list[Evidence] = []
        for detector in self.detectors:
            for item in detector(fetch, context):
                if item not in evidence:
                    evidence.append(item)
        return evidence


def any_detector(*detectors: Detector) -> Detector:
    return _AnyDetector(detectors=tuple(detectors))


def global_detector(
    pattern: str,
    *,
    case_sensitive: bool = False,
) -> Detector:
    regex = _compile(pattern, literal_prefilter=True, case_sensitive=case_sensitive)

    def detect(fetch: FetchResult, context: DetectionContext) -> list[Evidence]:
        return [
            Evidence(source="global", detail=name)
            for name in context.browser_globals
            if _matches(regex, name)
        ]

    return detect


def url_detector(
    pattern: str,
    *,
    case_sensitive: bool = False,
) -> Detector:
    regex = _compile(pattern, literal_prefilter=True, case_sensitive=case_sensitive)

    def detect(fetch: FetchResult, context: DetectionContext) -> list[Evidence]:
        return [
            Evidence(source="url", detail=url)
            for url in context.urls
            if _matches(regex, url)
        ]

    return detect


def embedded_url_detector(
    pattern: str,
    *,
    case_sensitive: bool = False,
) -> Detector:
    regex = _compile(pattern, literal_prefilter=True, case_sensitive=case_sensitive)

    def detect(fetch: FetchResult, context: DetectionContext) -> list[Evidence]:
        return [
            Evidence(source="embedded_url", detail=url)
            for url in context.embedded_urls
            if _matches(regex, url)
        ]

    return detect
