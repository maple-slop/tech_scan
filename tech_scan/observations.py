from __future__ import annotations

from collections.abc import Iterable

from .models import FetchResult, Finding, Observation


HEADER_DISPLAY_NAMES = {
    "akamai-grn": "Akamai-GRN",
    "apigw-requestid": "Apigw-RequestId",
    "cf-ray": "CF-Ray",
    "x-aspnet-version": "X-AspNet-Version",
    "x-cdn": "X-CDN",
    "x-iinfo": "X-IInfo",
    "x-litespeed-cache": "X-LiteSpeed-Cache",
    "x-nf-request-id": "X-NF-Request-ID",
}


OBSERVED_HEADERS = frozenset(
    {
        "akamai-grn",
        "apigw-requestid",
        "cf-ray",
        "server",
        "via",
        "x-0-status",
        "x-0-t",
        "x-0-version",
        "x-akamai",
        "x-akamai-transformed",
        "x-amz-apigw-id",
        "x-amz-bucket-region",
        "x-amz-cf-id",
        "x-amz-id-2",
        "x-amz-request-id",
        "x-amzn-waf-action",
        "x-application-context",
        "x-aspnet-version",
        "x-azure-ref",
        "x-bubble-capacity-limit",
        "x-bubble-capacity-used",
        "x-bubble-perf",
        "x-cdn",
        "x-envoy-upstream-service-time",
        "x-generator",
        "x-iinfo",
        "x-kpsdk-ct",
        "x-kpsdk-r",
        "x-litespeed-cache",
        "x-nf-request-id",
        "x-now-trace",
        "x-pantheon-styx-hostname",
        "x-powered-by",
        "x-sfdc-edge-cache",
        "x-turbo-charged-by",
        "x-vercel-cache",
        "x-vercel-id",
    }
)


def _is_observed_header(name: str) -> bool:
    lowered = name.lower()
    return lowered in OBSERVED_HEADERS or lowered.startswith(("x-vercel-", "x-now-"))


def header_display_name(name: str) -> str:
    lowered = name.lower()
    return HEADER_DISPLAY_NAMES.get(
        lowered,
        "-".join(part.capitalize() for part in lowered.split("-")),
    )


def collect_header_observations(
    fetch: FetchResult,
    findings: Iterable[Finding],
) -> list[Observation]:
    header_evidence = {
        item.detail
        for finding in findings
        for item in finding.evidence
        if item.source == "header"
    }
    observations: list[Observation] = []
    for name, value in fetch.headers.items():
        if not value or not _is_observed_header(name):
            continue
        display_name = header_display_name(name)
        if f"{display_name}: {value}" in header_evidence:
            continue
        observations.append(Observation(kind="header", name=display_name, value=value))
    return observations


def browser_fallback_failed_observation(
    fallback_reason: str,
    browser_fetch: FetchResult,
) -> Observation:
    error = browser_fetch.error or "no useful browser response"
    return Observation(
        kind="auto",
        name="browser_fallback_failed",
        value=(
            "requests looked blocked by CDN/WAF "
            f"(reason={fallback_reason}); browser also failed: {error}"
        ),
    )


def cached_auto_fallback_skipped_observation(fallback_reason: str) -> Observation:
    return Observation(
        kind="auto",
        name="browser_fallback_skipped",
        value=(
            "requests result was served from cache and browser cache is missing; "
            f"skipped live browser fallback (reason={fallback_reason})"
        ),
    )
