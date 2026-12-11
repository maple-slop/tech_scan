from __future__ import annotations

from dataclasses import dataclass, field

from selectolax.lexbor import LexborHTMLParser

from tech_scan.html_extract import (
    extract_meta_from_parser,
    extract_script_srcs_from_parser,
    extract_url_attrs_from_parser,
)
from tech_scan.models import FetchResult, ResourceObservation
from tech_scan.providers.regex_compile import SearchText
from tech_scan.url_policy import safe_urljoin, same_hostname


def _parse_body(body: str) -> LexborHTMLParser | None:
    if not body:
        return None
    try:
        return LexborHTMLParser(body)
    except Exception:
        return None


def node_text(node: object) -> str:
    text_method = getattr(node, "text", None)
    if not callable(text_method):
        return ""
    try:
        return str(text_method(separator=" ", strip=True))
    except TypeError:
        return str(text_method())


def node_attributes(node: object) -> dict[str, str]:
    raw = getattr(node, "attributes", None)
    if not isinstance(raw, dict):
        return {}
    return {
        str(key).lower(): "" if value is None else str(value)
        for key, value in raw.items()
    }


def _same_host_embedded_urls(fetch: FetchResult, url_attrs: list[str]) -> list[str]:
    base_url = fetch.final_url or fetch.url
    if not base_url:
        return []
    candidates = [*url_attrs, *fetch.script_srcs]
    for resource in fetch.resources:
        if resource.url and resource.kind != "document":
            candidates.append(resource.url)

    seen: set[str] = set()
    urls: list[str] = []
    for candidate in candidates:
        if not candidate or candidate.startswith(
            ("mailto:", "tel:", "javascript:", "#")
        ):
            continue
        absolute = safe_urljoin(base_url, candidate)
        if not absolute or not same_hostname(base_url, absolute):
            continue
        if absolute not in seen:
            seen.add(absolute)
            urls.append(absolute)
    return urls


def _resolved_script_urls(
    fetch: FetchResult,
    script_resources: list[ResourceObservation],
    script_srcs: list[str],
) -> list[str]:
    base_url = fetch.final_url or fetch.url or ""
    failed_urls: set[str] = set()
    seen_urls: set[str] = set()
    urls: list[str] = []

    for resource in script_resources:
        is_ok = not resource.error and (
            resource.status is None or 200 <= resource.status < 400
        )
        if not is_ok:
            if resource.url:
                failed_urls.add(resource.url)
            if resource.final_url:
                failed_urls.add(resource.final_url)
            continue
        source_url = resource.final_url or resource.url
        if resource.url:
            seen_urls.add(resource.url)
        if resource.final_url:
            seen_urls.add(resource.final_url)
        if source_url and source_url not in urls:
            urls.append(source_url)

    for src in script_srcs:
        if not src or src.startswith(("data:", "javascript:")):
            continue
        resolved = safe_urljoin(base_url, src) if base_url else src
        if not resolved:
            continue
        if src in failed_urls or resolved in failed_urls:
            continue
        if src in seen_urls or resolved in seen_urls:
            continue
        seen_urls.add(src)
        seen_urls.add(resolved)
        urls.append(resolved)

    return urls


@dataclass(slots=True)
class DetectionSignals:
    body: str
    body_search: SearchText
    headers: dict[str, str]
    cookies: dict[str, str]
    script_resources: list[ResourceObservation]
    script_body_resources: list[tuple[ResourceObservation, SearchText]]
    text_resources: list[ResourceObservation]
    cookie_names: list[str]
    cookie_pairs: list[tuple[str, str]]
    browser_globals: list[str]
    meta: dict[str, list[str]]
    script_srcs: list[str]
    script_urls: list[str]
    script_bodies: list[str]
    script_body_searches: list[SearchText]
    urls: list[str]
    embedded_urls: list[str]
    _dom_parser: LexborHTMLParser | None = field(default=None, init=False, repr=False)

    @classmethod
    def from_fetch(cls, fetch: FetchResult) -> "DetectionSignals":
        body = fetch.body or ""
        script_resources = fetch.script_resources
        script_body_resources = [
            (resource, SearchText(resource.body))
            for resource in script_resources
            if not resource.error
            and (resource.status is None or 200 <= resource.status < 400)
            and resource.body
        ]
        script_bodies = [resource.body for resource, _ in script_body_resources]
        script_body_searches = [body_search for _, body_search in script_body_resources]
        parser = _parse_body(body)
        url_attrs = extract_url_attrs_from_parser(parser)
        script_srcs = fetch.script_srcs or extract_script_srcs_from_parser(parser)
        signals = cls(
            body=body,
            body_search=SearchText(body),
            headers={
                str(key).lower(): str(value) for key, value in fetch.headers.items()
            },
            cookies={
                str(key).lower(): str(value) for key, value in fetch.cookies.items()
            },
            script_resources=script_resources,
            script_body_resources=script_body_resources,
            text_resources=[
                resource
                for resource in fetch.resources
                if resource.kind in {"document", "script", "stylesheet", "xhr", "fetch"}
            ],
            cookie_names=list(fetch.cookies.keys()),
            cookie_pairs=list(fetch.cookies.items()),
            browser_globals=list(fetch.browser_globals),
            meta=extract_meta_from_parser(parser),
            script_srcs=script_srcs,
            script_urls=_resolved_script_urls(fetch, script_resources, script_srcs),
            script_bodies=script_bodies,
            script_body_searches=script_body_searches,
            urls=[url for url in [fetch.url, fetch.final_url] if url],
            embedded_urls=_same_host_embedded_urls(fetch, url_attrs),
        )
        signals._dom_parser = parser
        return signals

    @property
    def dom_parser(self) -> LexborHTMLParser | None:
        return self._dom_parser
