from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Protocol


class SearchablePattern(Protocol):
    def search(self, string: str, /) -> object | None: ...


try:
    import re2
except ImportError:  # pragma: no cover - exercised when optional wheel is absent.
    re2 = None


@dataclass(frozen=True)
class CompiledSearchPattern:
    regex: SearchablePattern
    required_literal: str

    def search(self, string: str, /) -> object | None:
        if self.required_literal not in string.lower():
            return None
        return self.regex.search(string)


def compile_regex(
    pattern: str,
    flags: int = re.I,
    *,
    literal_prefilter: bool = False,
) -> SearchablePattern:
    re2_pattern = compile_regex_or_none(pattern, flags, literal_prefilter=literal_prefilter)
    if re2_pattern is not None:
        return re2_pattern
    return re.compile(pattern, flags)


def compile_regex_or_none(
    pattern: str,
    flags: int = re.I,
    *,
    literal_prefilter: bool = False,
) -> SearchablePattern | None:
    compiled = None
    if re2 is not None:
        compiled = _compile_re2(pattern, flags)
    if compiled is None:
        try:
            compiled = re.compile(pattern, flags)
        except re.error:
            return None
    if not literal_prefilter:
        return compiled
    literal = _literal_prefilter(pattern)
    if literal is None:
        return compiled
    return CompiledSearchPattern(regex=compiled, required_literal=literal)


def _compile_re2(pattern: str, flags: int) -> SearchablePattern | None:
    if re2 is None or flags & ~(re.I | re.IGNORECASE | re.NOFLAG):
        return None

    options = re2.Options()
    options.case_sensitive = not bool(flags & (re.I | re.IGNORECASE))
    options.log_errors = False
    try:
        return re2.compile(pattern, options=options)
    except re2.error:
        return None


def _literal_prefilter(pattern: str) -> str | None:
    if not pattern:
        return None

    literal: list[str] = []
    escaped = False
    metacharacters = set(r".^$*+?{}[]()|")
    escapable_literals = set(r".\-_/?:=&%#@+:;,")

    for char in pattern:
        if escaped:
            if char.isalnum():
                return None
            if char not in escapable_literals:
                return None
            literal.append(char)
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char in metacharacters:
            return None
        if char.isalnum() or char in "_-/@:%#&=;,":
            literal.append(char)
            continue
        return None

    if escaped or len(literal) < 3:
        return None
    return "".join(literal).lower()
