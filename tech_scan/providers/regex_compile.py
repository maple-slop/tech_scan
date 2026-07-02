from __future__ import annotations
from dataclasses import dataclass, field
import re
from typing import Protocol, Any


class SearchablePattern(Protocol):
    def search(self, string: str, /) -> object | None: ...


try:
    import re2
except ImportError:
    re2 = None

_MATCH = object()
_IGNORECASE = re.I | re.IGNORECASE
_RE2_ALLOWED_FLAGS = _IGNORECASE | getattr(re, "NOFLAG", 0)


@dataclass
class LazySearchPattern:
    pattern: str
    flags: int = re.I
    literal_prefilter: bool = False

    _regex: Any = field(default=None, init=False)
    _literal: str | None = field(default=None, init=False)
    _literal_case_sensitive: bool = field(default=False, init=False)
    _compile_failed: bool = field(default=False, init=False)

    def search(self, string: str, /) -> object | None:
        if self._compile_failed:
            return None

        if self._regex is None and self._literal is None:
            self._compile()

        if self._literal is not None:
            haystack = string if self._literal_case_sensitive else string.lower()
            return _MATCH if self._literal in haystack else None

        return self._regex.search(string) if self._regex is not None else None

    def _compile(self) -> None:
        if self.literal_prefilter:
            self._literal_case_sensitive = not bool(self.flags & _IGNORECASE)
            self._literal = extract_literal(
                self.pattern,
                case_sensitive=self._literal_case_sensitive,
            )
            if self._literal is not None:
                return

        self._regex = compile_re2(self.pattern, self.flags) or compile_re(
            self.pattern, self.flags
        )
        if self._regex is None:
            self._compile_failed = True


def compile_regex(
    pattern: str, flags: int = re.I, *, literal_prefilter: bool = False
) -> LazySearchPattern:
    return LazySearchPattern(pattern, flags, literal_prefilter)


def compile_re(pattern: str, flags: int) -> Any | None:
    try:
        return re.compile(pattern, flags)
    except re.error:
        return None


def compile_re2(pattern: str, flags: int) -> Any | None:
    if re2 is None or flags & ~_RE2_ALLOWED_FLAGS:
        return None

    options = re2.Options()
    options.case_sensitive = not bool(flags & _IGNORECASE)
    options.log_errors = False

    try:
        return re2.compile(pattern, options=options)
    except re2.error:
        return None


def extract_literal(pattern: str, *, case_sensitive: bool = False) -> str | None:
    if not pattern:
        return None

    literal = []
    escaped = False
    meta = set(r".^$*+?{}[]()|")
    normal = set("_-/@:%#&=;,")
    escapable = set(r".\-_/?:=&%#@+:;,")

    for ch in pattern:
        if escaped:
            if ch.isalnum() or ch not in escapable:
                return None
            literal.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch in meta:
            return None
        elif ch.isalnum() or ch in normal:
            literal.append(ch)
        else:
            return None

    if escaped or len(literal) < 3:
        return None

    s = "".join(literal)
    return s if case_sensitive else s.lower()
