from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources

from tech_scan.url_policy import safe_urlparse


DATA_PACKAGE = "tech_scan.fetchers.data.adblock"
LIST_FILES = ["easylist.txt", "easyprivacy.txt"]
SCRIPT_RESOURCE_TYPES = {
    "script",
    "image",
    "stylesheet",
    "subdocument",
    "xmlhttprequest",
    "media",
    "font",
    "object",
    "ping",
    "websocket",
    "webrtc",
    "document",
    "popup",
    "elemhide",
    "generichide",
    "genericblock",
}
UNSUPPORTED_OPTIONS = {
    "csp",
    "denyallow",
    "domain",
    "ehide",
    "genericblock",
    "generichide",
    "important",
    "permissions",
    "redirect",
    "removeparam",
    "rewrite",
}


@dataclass(slots=True)
class LazyAdblockRule:
    source: str
    required_literal: str | None
    third_party_only: bool = False
    first_party_only: bool = False
    _regex: re.Pattern[str] | None = field(default=None, init=False, repr=False)
    _compile_failed: bool = field(default=False, init=False, repr=False)

    def matches(self, url: str, document_url: str | None = None) -> bool:
        if self.third_party_only or self.first_party_only:
            if document_url is None:
                if self.first_party_only:
                    return False
            else:
                third_party = _is_third_party(document_url, url)
                if self.third_party_only and not third_party:
                    return False
                if self.first_party_only and third_party:
                    return False
        if self.required_literal and self.required_literal not in url.lower():
            return False
        if self._compile_failed:
            return False
        if self._regex is None:
            try:
                self._regex = re.compile(self.source, re.I)
            except re.error:
                self._compile_failed = True
                return False
        return bool(self._regex.search(url))


def _is_third_party(document_url: str, resource_url: str) -> bool:
    document = safe_urlparse(document_url)
    resource = safe_urlparse(resource_url)
    document_host = (document.hostname or "") if document else ""
    resource_host = (resource.hostname or "") if resource else ""
    if not document_host or not resource_host:
        return True
    document_host = document_host.lower()
    resource_host = resource_host.lower()
    return not (
        resource_host == document_host
        or resource_host.endswith(f".{document_host}")
        or document_host.endswith(f".{resource_host}")
    )


def _script_options(rule: str) -> tuple[str, bool, bool] | None:
    pattern, separator, options_text = rule.partition("$")
    if not separator:
        return pattern, False, False

    options = [
        option.strip().lower() for option in options_text.split(",") if option.strip()
    ]
    positive_types: set[str] = set()
    negative_types: set[str] = set()
    third_party_only = False
    first_party_only = False
    for option in options:
        negated = option.startswith("~")
        key = option[1:] if negated else option
        key_name = key.split("=", 1)[0]
        if key_name == "third-party":
            first_party_only = negated
            third_party_only = not negated
            continue
        if key_name in UNSUPPORTED_OPTIONS or key_name == "domain":
            return None
        if key_name in SCRIPT_RESOURCE_TYPES:
            if negated:
                negative_types.add(key_name)
            else:
                positive_types.add(key_name)

    if positive_types and "script" not in positive_types:
        return None
    if "script" in negative_types:
        return None
    return pattern, third_party_only, first_party_only


def _required_literal(pattern: str) -> str | None:
    literal_runs = re.findall(r"[A-Za-z0-9][A-Za-z0-9._/-]{3,}", pattern)
    if not literal_runs:
        return None
    return max(literal_runs, key=len).lower()


def _rule_to_regex_source(rule: str) -> tuple[str, str | None, bool, bool] | None:
    rule = rule.strip()
    if (
        not rule
        or rule.startswith("!")
        or rule.startswith("@@")
        or "##" in rule
        or "#@#" in rule
        or "#?#" in rule
    ):
        return None
    parsed_options = _script_options(rule)
    if parsed_options is None:
        return None
    pattern, third_party_only, first_party_only = parsed_options
    if not pattern or pattern.startswith("["):
        return None
    if pattern.startswith("/") and pattern.endswith("/") and len(pattern) > 2:
        return None

    prefix = ""
    if pattern.startswith("||"):
        prefix = r"^https?://([^/?#]+\.)?"
        pattern = pattern[2:]
    elif pattern.startswith("|"):
        prefix = "^"
        pattern = pattern[1:]

    suffix = ""
    if pattern.endswith("|"):
        suffix = "$"
        pattern = pattern[:-1]

    escaped = re.escape(pattern)
    escaped = escaped.replace(r"\*", ".*")
    escaped = escaped.replace(r"\^", r"(?:[^\w.%_-]|$)")
    return (
        prefix + escaped + suffix,
        _required_literal(pattern),
        third_party_only,
        first_party_only,
    )


@lru_cache(maxsize=1)
def _compiled_rules() -> tuple[LazyAdblockRule, ...]:
    compiled: list[LazyAdblockRule] = []
    for name in LIST_FILES:
        text = resources.files(DATA_PACKAGE).joinpath(name).read_text(encoding="utf-8")
        for line in text.splitlines():
            parsed_rule = _rule_to_regex_source(line)
            if parsed_rule is not None:
                source, required_literal, third_party_only, first_party_only = (
                    parsed_rule
                )
                compiled.append(
                    LazyAdblockRule(
                        source,
                        required_literal,
                        third_party_only,
                        first_party_only,
                    )
                )
    return tuple(compiled)


def is_blocked_script_url(url: str, document_url: str | None = None) -> bool:
    parsed = safe_urlparse(url)
    if parsed is None or parsed.scheme not in {"http", "https"}:
        return True
    return any(rule.matches(url, document_url) for rule in _compiled_rules())
