from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from .models import Evidence, ScanResult
from .url_policy import safe_urlparse


RESET = "\033[0m"
COLORS = {
    "dim": "\033[2m",
    "green": "\033[32m",
    "bright_green": "\033[1;32m",
    "yellow": "\033[33m",
    "red": "\033[31m",
    "cyan": "\033[36m",
    "bold": "\033[1m",
}


def colorize(text: str, color: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{COLORS[color]}{text}{RESET}"


OutputResult = ScanResult | Mapping[str, Any]


def result_to_json(result: OutputResult) -> dict[str, Any]:
    if isinstance(result, ScanResult):
        return result.to_json()
    return dict(result)


def format_jsonl(result: OutputResult) -> str:
    return json.dumps(result_to_json(result), sort_keys=True)


def origin_display_url(result: OutputResult) -> str:
    result_json = result_to_json(result)
    for value in [result_json.get("url"), result_json.get("input")]:
        if not value:
            continue
        text = str(value)
        parsed = safe_urlparse(text if "://" in text else f"https://{text}")
        if parsed and parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}/"
    return "<unknown>"


def status_color(status: object, error: object) -> str:
    if error:
        return "red"
    try:
        code = int(status)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "yellow"
    if 200 <= code < 400:
        return "green"
    if 400 <= code < 500:
        return "yellow"
    return "red"


def confidence_color(confidence: object) -> str:
    try:
        score = int(confidence)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "dim"
    if score >= 90:
        return "bright_green"
    if score >= 75:
        return "green"
    if score >= 50:
        return "yellow"
    return "dim"


def _evidence_parts(evidence: object) -> tuple[str, str, str | None]:
    if isinstance(evidence, Evidence):
        return evidence.source, evidence.detail, evidence.url
    if isinstance(evidence, Mapping):
        source = str(evidence.get("source", ""))
        detail = str(evidence.get("detail", ""))
        raw_url = evidence.get("url")
        url = None if raw_url is None else str(raw_url)
        return source, detail, url
    return "", str(evidence), None


def format_evidence(evidence: object) -> str:
    source, detail, url = _evidence_parts(evidence)
    if not source:
        return detail
    if url is not None:
        return f"{source}: {detail} ({url})"
    return f"{source}: {detail}"


def evidence_color(evidence: object) -> str:
    source, detail, _ = _evidence_parts(evidence)
    source_lower = source.lower()
    detail_lower = detail.lower()
    if source_lower in {"header", "cookie", "meta", "script_url"}:
        return "green"
    if source_lower == "body" and any(
        marker in detail_lower for marker in ("csrf", "viewstate", "state field")
    ):
        return "green"
    if source_lower in {"url", "embedded_url", "implied"}:
        return "dim"
    if source_lower in {"body", "dom", "script_body", "global"}:
        return "yellow"
    if "no evidence" in detail_lower:
        return "dim"
    return "yellow"


def format_human(result: OutputResult, color: bool = True) -> str:
    result_json = result_to_json(result)
    technologies = result_json.get("technologies") or []
    tech_names = [
        str(tech.get("name", "")) for tech in technologies if tech.get("name")
    ]
    summary = ", ".join(tech_names) if tech_names else "no technologies"
    display_url = origin_display_url(result_json)
    status = result_json.get("status")
    error = result_json.get("error")
    status_text = str(status) if status is not None else "no status"
    status_style = status_color(status, error)

    lines = [
        " ".join(
            [
                colorize(str(display_url), "bold", color),
                colorize(status_text, status_style, color),
                colorize(summary, "cyan", color),
            ]
        )
    ]
    lines.extend(
        [
            f"  input: {result_json.get('input')}",
            f"  url: {result_json.get('url')}",
            f"  final_url: {result_json.get('final_url')}",
            f"  status: {colorize(status_text, status_style, color)}",
            f"  scan_mode: {result_json.get('scan_mode')}",
            f"  fetch_mode: {result_json.get('fetch_mode')}",
            f"  providers: {', '.join(result_json.get('providers') or [])}",
            f"  error: {colorize(str(error), 'red', color) if error else None}",
        ]
    )
    cache = result_json.get("cache") or {}
    lines.append("  cache:")
    for name in ["policy", "lookup", "write", "reason", "created_at", "updated_at"]:
        lines.append(f"     {name}: {cache.get(name)}")
    observations = result_json.get("observations") or []
    if observations:
        lines.append("  observations:")
        for item in observations:
            kind = item.get("kind")
            name = item.get("name")
            value = item.get("value")
            lines.append(f"     {kind}: {name}: {value}")
    else:
        lines.append("  observations: none")

    if not technologies:
        lines.append("  technologies: none")
        return "\n".join(lines)

    lines.append("  technologies:")
    for index, tech in enumerate(technologies, start=1):
        name = colorize(str(tech.get("name")), "bold", color)
        confidence = tech.get("confidence")
        confidence_text = colorize(str(confidence), confidence_color(confidence), color)
        lines.append(
            "  "
            f"{index}. {name}: dimension={tech.get('dimension')}, "
            f"provider={tech.get('provider')}, confidence={confidence_text}"
        )
        evidence = tech.get("evidence") or []
        if evidence:
            for item in evidence:
                lines.append(
                    f"     evidence: {colorize(format_evidence(item), evidence_color(item), color)}"
                )
        else:
            lines.append(
                f"     evidence: {colorize('none', evidence_color('no evidence'), color)}"
            )
    return "\n".join(lines)


def format_result(result: OutputResult, output: str, color: bool) -> str:
    if output == "jsonl":
        return format_jsonl(result)
    return format_human(result, color=color)
