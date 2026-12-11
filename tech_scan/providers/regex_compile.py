from __future__ import annotations
from dataclasses import dataclass, field
import re
from typing import Protocol, Any


@dataclass(slots=True)
class SearchText:
    text: str
    _lower: str | None = field(default=None, init=False, repr=False)

    @property
    def lower_text(self) -> str:
        if self._lower is None:
            self._lower = self.text.lower()
        return self._lower


class SearchablePattern(Protocol):
    required_literal: str | None

    def may_match(self, string: str | SearchText, /) -> bool: ...
    def search(self, string: str | SearchText, /) -> object | None: ...


try:
    import re2
except ImportError:
    re2 = None

_IGNORECASE = re.I | re.IGNORECASE
_RE2_ALLOWED_FLAGS = _IGNORECASE | getattr(re, "NOFLAG", 0)


@dataclass(slots=True)
class LazySearchPattern:
    pattern: str
    flags: int = re.I
    literal_prefilter: bool = False

    _regex: Any = field(default=None, init=False)
    required_literal: str | None = field(default=None, init=False)
    _literal_case_sensitive: bool = field(default=False, init=False)
    _compile_failed: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        if not self.literal_prefilter:
            return
        self._literal_case_sensitive = not bool(self.flags & _IGNORECASE)
        self.required_literal = extract_required_literal(
            self.pattern,
            case_sensitive=self._literal_case_sensitive,
        )

    def may_match(self, string: str | SearchText, /) -> bool:
        if self.required_literal is None:
            return True
        if isinstance(string, SearchText):
            haystack = (
                string.text if self._literal_case_sensitive else string.lower_text
            )
        else:
            haystack = string if self._literal_case_sensitive else string.lower()
        return self.required_literal in haystack

    def search(self, string: str | SearchText, /) -> object | None:
        if self._compile_failed:
            return None
        if self._regex is None:
            self._compile()

        if isinstance(string, SearchText):
            string = string.text
        return self._regex.search(string) if self._regex is not None else None

    def _compile(self) -> None:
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


def extract_required_literal(
    pattern: str, *, case_sensitive: bool = False
) -> str | None:
    literal = extract_literal(pattern, case_sensitive=case_sensitive)
    if literal is not None:
        return literal
    if not pattern:
        return None

    runs: list[str] = []
    current: list[str] = []
    escaped = False
    in_class = False
    in_quantifier = False
    group_depth = 0
    escapable = set(r".\-_/?:=&%#@+:;,")

    def flush() -> None:
        nonlocal current
        if len(current) >= 3:
            runs.append("".join(current))
        current = []

    def make_previous_literal_optional() -> None:
        if current:
            current.pop()

    for ch in pattern:
        if group_depth:
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if in_class:
                if ch == "]":
                    in_class = False
                continue
            if ch == "[":
                in_class = True
                continue
            if ch == "(":
                group_depth += 1
                continue
            if ch == ")":
                group_depth -= 1
                continue
            continue
        if in_quantifier:
            if ch == "}":
                in_quantifier = False
            continue
        if in_class:
            if ch == "]":
                in_class = False
            continue
        if escaped:
            if ch in escapable:
                current.append(ch)
            else:
                flush()
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "[":
            flush()
            in_class = True
            continue
        if ch == "(":
            flush()
            group_depth = 1
            continue
        if ch == ")":
            return None
        if ch == "|":
            return None
        if ch in ".^$":
            flush()
            continue
        if ch in "*+?":
            make_previous_literal_optional()
            flush()
            continue
        if ch == "{":
            make_previous_literal_optional()
            flush()
            in_quantifier = True
            continue
        if ch.isalnum() or ch in "_-/@:%#&=;,":
            current.append(ch)
            continue
        flush()

    if escaped or in_class or in_quantifier or group_depth:
        return None
    flush()
    if not runs:
        return None
    extracted = max(runs, key=len)
    return extracted if case_sensitive else extracted.lower()
