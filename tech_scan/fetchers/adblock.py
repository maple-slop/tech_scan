from __future__ import annotations

import re
import threading
from collections.abc import Iterator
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

_PARTY_ANY = 1
_PARTY_THIRD = 2
_PARTY_FIRST = 4
_VALID_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
_HOST_SEPARATORS = ("/", "?", ":", "^")


@dataclass(slots=True)
class LazyAdblockRule:
    source: str
    required_literal: str | None
    third_party_only: bool = False
    first_party_only: bool = False
    _regex: re.Pattern[str] | None = field(default=None, init=False, repr=False)
    _compile_failed: bool = field(default=False, init=False, repr=False)

    def matches(
        self,
        url: str,
        document_url: str | None = None,
        *,
        lower_url: str | None = None,
        third_party: bool | None = None,
    ) -> bool:
        if self.third_party_only or self.first_party_only:
            resolved_third_party = third_party
            if resolved_third_party is None and document_url is not None:
                resolved_third_party = _is_third_party(document_url, url)
            if resolved_third_party is None:
                if self.first_party_only:
                    return False
            else:
                if self.third_party_only and not resolved_third_party:
                    return False
                if self.first_party_only and resolved_third_party:
                    return False
        if self.required_literal:
            haystack = lower_url if lower_url is not None else url.lower()
            if self.required_literal not in haystack:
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


def _is_third_party_hosts(document_host: str, resource_host: str) -> bool:
    if not document_host or not resource_host:
        return True
    return not (
        resource_host == document_host
        or resource_host.endswith(f".{document_host}")
        or document_host.endswith(f".{resource_host}")
    )


def _is_third_party(document_url: str, resource_url: str) -> bool:
    document = safe_urlparse(document_url)
    resource = safe_urlparse(resource_url)
    document_host = (document.hostname or "").lower() if document else ""
    resource_host = (resource.hostname or "").lower() if resource else ""
    return _is_third_party_hosts(document_host, resource_host)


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


def _parse_rule_line(rule: str) -> tuple[str, bool, bool] | None:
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
    return pattern, third_party_only, first_party_only


def _pattern_to_regex_source(
    pattern: str, third_party_only: bool, first_party_only: bool
) -> tuple[str, str | None, bool, bool]:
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


def _rule_to_regex_source(rule: str) -> tuple[str, str | None, bool, bool] | None:
    parsed = _parse_rule_line(rule)
    if parsed is None:
        return None
    return _pattern_to_regex_source(*parsed)


def _is_valid_host(host: str) -> bool:
    return bool(host and ".." not in host and _VALID_HOST_RE.fullmatch(host))


def _classify_host_rule(pattern: str) -> tuple[str, bool] | None:
    if not pattern.startswith("||"):
        return None
    rest = pattern[2:]
    if rest.endswith("^"):
        plain_host = rest[:-1].lower()
        if _is_valid_host(plain_host):
            return plain_host, True
    earliest: int | None = None
    for sep in _HOST_SEPARATORS:
        idx = rest.find(sep)
        if idx != -1 and (earliest is None or idx < earliest):
            earliest = idx
    if earliest is not None and earliest > 0:
        host = rest[:earliest].lower()
        if _is_valid_host(host):
            return host, False
    return None


def _party_flag(third_party_only: bool, first_party_only: bool) -> int:
    if third_party_only:
        return _PARTY_THIRD
    if first_party_only:
        return _PARTY_FIRST
    return _PARTY_ANY


def _host_suffixes(host: str) -> Iterator[str]:
    yield host
    dot = host.find(".")
    while dot != -1:
        next_start = dot + 1
        if next_start < len(host):
            yield host[next_start:]
        dot = host.find(".", next_start)


class _AdblockIndex:
    __slots__ = (
        "plain_hosts",
        "raw_host_rules",
        "compiled_host_rules",
        "general_rules",
        "_lock",
    )

    def __init__(
        self,
        plain_hosts: dict[str, int],
        raw_host_rules: dict[str, tuple[tuple[str, bool, bool], ...]],
        general_rules: tuple[LazyAdblockRule, ...],
    ) -> None:
        self.plain_hosts = plain_hosts
        self.raw_host_rules = raw_host_rules
        self.compiled_host_rules: dict[str, tuple[LazyAdblockRule, ...]] = {}
        self.general_rules = general_rules
        self._lock = threading.Lock()

    def host_rules_for(self, host: str) -> tuple[LazyAdblockRule, ...]:
        compiled = self.compiled_host_rules.get(host)
        if compiled is not None:
            return compiled
        raw_bucket = self.raw_host_rules.get(host)
        if raw_bucket is None:
            return ()
        with self._lock:
            compiled = self.compiled_host_rules.get(host)
            if compiled is not None:
                return compiled
            compiled = tuple(
                LazyAdblockRule(*_pattern_to_regex_source(pat, tp, fp))
                for pat, tp, fp in raw_bucket
            )
            self.compiled_host_rules[host] = compiled
            return compiled


@lru_cache(maxsize=1)
def _adblock_index() -> _AdblockIndex:
    plain_hosts: dict[str, int] = {}
    raw_host_buckets: dict[str, list[tuple[str, bool, bool]]] = {}
    general_rules: list[LazyAdblockRule] = []

    for name in LIST_FILES:
        text = resources.files(DATA_PACKAGE).joinpath(name).read_text(encoding="utf-8")
        for line in text.splitlines():
            parsed = _parse_rule_line(line)
            if parsed is None:
                continue
            pattern, third_party_only, first_party_only = parsed
            classified = _classify_host_rule(pattern)
            if classified is not None:
                host, is_plain = classified
                if is_plain:
                    plain_hosts[host] = plain_hosts.get(host, 0) | _party_flag(
                        third_party_only, first_party_only
                    )
                else:
                    raw_host_buckets.setdefault(host, []).append(
                        (pattern, third_party_only, first_party_only)
                    )
            else:
                general_rules.append(
                    LazyAdblockRule(
                        *_pattern_to_regex_source(
                            pattern, third_party_only, first_party_only
                        )
                    )
                )

    raw_host_rules = {host: tuple(rules) for host, rules in raw_host_buckets.items()}
    return _AdblockIndex(plain_hosts, raw_host_rules, tuple(general_rules))


def is_blocked_script_url(url: str, document_url: str | None = None) -> bool:
    parsed = safe_urlparse(url)
    if parsed is None or parsed.scheme not in {"http", "https"}:
        return True

    host = (parsed.hostname or "").lower()
    third_party: bool | None
    if document_url is None:
        third_party = None
    else:
        document = safe_urlparse(document_url)
        document_host = (document.hostname or "").lower() if document else ""
        third_party = _is_third_party_hosts(document_host, host)

    allowed_mask = _PARTY_ANY | (_PARTY_FIRST if third_party is False else _PARTY_THIRD)
    index = _adblock_index()
    lower_url: str | None = None

    if host:
        plain_hosts = index.plain_hosts
        raw_host_rules = index.raw_host_rules
        for candidate in _host_suffixes(host):
            if plain_hosts.get(candidate, 0) & allowed_mask:
                return True
            if candidate in raw_host_rules:
                if lower_url is None:
                    lower_url = url.lower()
                for rule in index.host_rules_for(candidate):
                    if rule.matches(
                        url,
                        document_url,
                        lower_url=lower_url,
                        third_party=third_party,
                    ):
                        return True

    if lower_url is None:
        lower_url = url.lower()
    for rule in index.general_rules:
        if rule.matches(
            url,
            document_url,
            lower_url=lower_url,
            third_party=third_party,
        ):
            return True
    return False
