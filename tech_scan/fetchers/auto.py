from __future__ import annotations

from collections.abc import Mapping

from selectolax.lexbor import LexborHTMLParser

from tech_scan.models import FetchResult


BLOCKING_STATUSES = {401, 403, 406, 409, 418, 429, 451, 503}
MAX_CHALLENGE_VISIBLE_TEXT_CHARS = 1500
CDN_WAF_HEADER_NAMES = {
    "cf-ray",
    "x-akamai",
    "x-amz-cf-id",
    "x-cdn",
    "x-iinfo",
    "x-nf-request-id",
    "x-now-trace",
    "x-vercel-cache",
    "x-vercel-id",
}
CDN_WAF_HEADER_PREFIXES = ("x-vercel-", "x-akamai-", "cf-")
CDN_WAF_VALUE_MARKERS = [
    "akamai",
    "big-ip",
    "cloudflare",
    "cloudfront",
    "fastly",
    "imperva",
    "incapsula",
    "netlify",
    "sucuri",
    "varnish",
    "vercel",
]
CDN_WAF_RAW_CHALLENGE_MARKERS = (
    "__cf_chl_",
    "cf-browser-verification",
    "px-captcha",
    "/_incapsula_resource?cwudnsai",
    "/_incapsula_resource?swudnsai",
)
CDN_WAF_INTERSTITIAL_TEXT_MARKERS = (
    "attention required",
    "bot detection",
    "checking your browser",
    "cloudflare ray id",
    "ddos protection",
    "enable cookies",
    "human challenge",
    "incapsula incident id",
    "just a moment",
    "perimeterx",
    "please stand by",
    "press & hold",
    "request blocked",
    "the request could not be satisfied",
    "unusual traffic",
    "verify you are human",
    "web application firewall",
    "you have been blocked",
    "your access to this site has been limited",
)


def _is_html_response(headers: Mapping[str, str]) -> bool:
    for name, value in headers.items():
        if name.lower() == "content-type":
            content_type = str(value).strip().lower()
            if not content_type:
                return True
            return "html" in content_type or "xhtml" in content_type
    return True


def _extract_visible_text(body: str) -> str:
    if not body:
        return ""
    try:
        parser = LexborHTMLParser(body)
        parser.strip_tags(["script", "style"])
        return " ".join(parser.text(separator=" ").split()).lower()
    except Exception:
        return ""


def looks_js_required(body: str) -> bool:
    lower = body.lower()
    markers = [
        "please enable javascript",
        "enable javascript",
        "requires javascript",
        "javascript is required",
        "you need to enable javascript",
    ]
    return any(marker in lower for marker in markers)


def looks_spa_shell(body: str, script_srcs: list[str]) -> bool:
    lower = body.lower()
    has_mount = any(
        marker in lower
        for marker in [
            '<div id="root"',
            "<div id='root'",
            '<div id="app"',
            "<div id='app'",
        ]
    )
    has_framework_marker = any(
        marker in lower
        for marker in [
            "__next_data__",
            "__nuxt__",
            "/_next/",
            "/_nuxt/",
        ]
    )
    script_count = len(script_srcs) or lower.count("<script")
    visible_text = _extract_visible_text(body)
    is_thin_shell = len(visible_text) < 300 and script_count > 0
    return has_framework_marker or (has_mount and is_thin_shell)


def has_useful_response(fetch: FetchResult) -> bool:
    return bool(fetch.status or fetch.headers or fetch.body.strip())


def has_cdn_waf_signal(fetch: FetchResult) -> bool:
    for name, value in fetch.headers.items():
        lowered_name = name.lower()
        lowered_value = str(value).lower()
        if lowered_name in CDN_WAF_HEADER_NAMES:
            return True
        if lowered_name.startswith(CDN_WAF_HEADER_PREFIXES):
            return True
        if lowered_name in {"server", "via"} and any(
            marker in lowered_value for marker in CDN_WAF_VALUE_MARKERS
        ):
            return True
    return False


def looks_cdn_waf_challenge(fetch: FetchResult) -> bool:
    if not _is_html_response(fetch.headers):
        return False
    body = fetch.body or ""
    if not body.strip():
        return False
    visible_text = _extract_visible_text(body)
    if len(visible_text) > MAX_CHALLENGE_VISIBLE_TEXT_CHARS:
        return False
    lower_body = body.lower()
    if any(marker in lower_body for marker in CDN_WAF_RAW_CHALLENGE_MARKERS):
        return True
    if (
        "/cdn-cgi/challenge-platform/" in lower_body
        and "/scripts/jsd/main.js" not in lower_body
    ):
        return True
    return any(marker in visible_text for marker in CDN_WAF_INTERSTITIAL_TEXT_MARKERS)


def is_cdn_waf_fallback_reason(reason: str | None) -> bool:
    return bool(reason and reason.startswith("cdn-waf-"))


def browser_fallback_reason(fetch: FetchResult, findings_count: int) -> str | None:
    if fetch.error:
        return "request-error"
    cdn_waf_signal = has_cdn_waf_signal(fetch)
    if cdn_waf_signal and fetch.status in BLOCKING_STATUSES:
        return f"cdn-waf-blocking-status-{fetch.status}"
    if fetch.status in {401, 403, 429, 503}:
        return f"blocking-status-{fetch.status}"
    if not has_useful_response(fetch):
        return "empty-response"
    if cdn_waf_signal and not (fetch.body or "").strip():
        return "cdn-waf-empty-response"
    body = fetch.body.strip()
    if cdn_waf_signal and looks_cdn_waf_challenge(fetch):
        return "cdn-waf-challenge"
    if findings_count == 0 and looks_js_required(body):
        return "javascript-required"
    if findings_count == 0 and looks_spa_shell(body, fetch.script_srcs):
        return "spa-shell-without-findings"
    return None
