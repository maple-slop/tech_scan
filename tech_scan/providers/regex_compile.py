from __future__ import annotations
from collections.abc import Sequence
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
# 16 MiB gives RE2's combined Set DFA 2x the 8 MiB default without inflating
# per-worker RAM across multiple sets on memory-constrained hosts.
DEFAULT_RE2_SET_MAX_MEM = 16 * 1024 * 1024
# RE2 unrolls counted repetitions like `{1,512}` into N NFA states; inside a
# multi-pattern Set this causes severe DFA state explosion (e.g. Wappalyzer's
# `<[^>]{1,512}\bwire:`). Routing large repeats to fallback lets their
# `required_literal` prefilter skip non-matching bodies cheaply instead.
DEFAULT_RE2_SET_MAX_REPEAT = 100
_COUNTED_REPEAT_RE = re.compile(r"\{(\d+)(?:,(\d*))?\}")


def _has_large_repetition(
    pattern: str, limit: int = DEFAULT_RE2_SET_MAX_REPEAT
) -> bool:
    for min_str, max_str in _COUNTED_REPEAT_RE.findall(pattern):
        if int(min_str) >= limit or (max_str and int(max_str) >= limit):
            return True
    return False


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


def _make_fallback_pattern(
    entry_id: int, pattern: str, case_sensitive: bool
) -> tuple[int, LazySearchPattern]:
    flags = 0 if case_sensitive else re.I
    return (
        entry_id,
        compile_regex(pattern, flags=flags, literal_prefilter=True),
    )


@dataclass(slots=True)
class RegexSetMatcher:
    _re2_set: Any = None
    _re2_entry_ids: tuple[int, ...] = ()
    _fallback: tuple[tuple[int, LazySearchPattern], ...] = ()

    @classmethod
    def compile(
        cls,
        entries: Sequence[tuple[str, bool]],
        *,
        max_mem: int = DEFAULT_RE2_SET_MAX_MEM,
    ) -> "RegexSetMatcher":
        if not entries:
            return cls()
        if re2 is None:
            return cls(
                _fallback=tuple(
                    _make_fallback_pattern(idx, pattern, case_sensitive)
                    for idx, (pattern, case_sensitive) in enumerate(entries)
                )
            )

        # Combine mixed case-sensitive and case-insensitive entries into one
        # Set rather than two: scanning large HTML/JS bodies once cuts memory
        # bandwidth nearly in half (~1.8x faster than separate CI/CS sets).
        all_case_sensitive = all(cs for _, cs in entries)
        all_case_insensitive = all(not cs for _, cs in entries)
        mixed_case = not (all_case_sensitive or all_case_insensitive)

        options = re2.Options()
        options.log_errors = False
        options.max_mem = max_mem
        options.case_sensitive = not all_case_insensitive

        re2_set = re2.Set.SearchSet(options)
        re2_entry_ids: list[int] = []
        fallback: list[tuple[int, LazySearchPattern]] = []

        for entry_id, (pattern, case_sensitive) in enumerate(entries):
            if _has_large_repetition(pattern):
                fallback.append(
                    _make_fallback_pattern(entry_id, pattern, case_sensitive)
                )
                continue
            if mixed_case and not case_sensitive:
                # Validate standalone RE2 syntax before wrapping in `(?i:...)`
                # so unbalanced parens (e.g. `foo)(bar`) cannot become valid.
                if compile_re2(pattern, re.I) is None:
                    fallback.append(
                        _make_fallback_pattern(entry_id, pattern, case_sensitive)
                    )
                    continue
                candidate = f"(?i:{pattern})"
            else:
                candidate = pattern

            try:
                set_index = re2_set.Add(candidate)
            except re2.error:
                fallback.append(
                    _make_fallback_pattern(entry_id, pattern, case_sensitive)
                )
                continue

            if set_index == len(re2_entry_ids):
                re2_entry_ids.append(entry_id)
            else:
                while len(re2_entry_ids) <= set_index:
                    re2_entry_ids.append(-1)
                re2_entry_ids[set_index] = entry_id

        if re2_entry_ids:
            try:
                re2_set.Compile()
            except re2.error:
                return cls(
                    _fallback=tuple(
                        _make_fallback_pattern(idx, pattern, case_sensitive)
                        for idx, (pattern, case_sensitive) in enumerate(entries)
                    )
                )
        else:
            re2_set = None

        return cls(
            _re2_set=re2_set,
            _re2_entry_ids=tuple(re2_entry_ids),
            _fallback=tuple(fallback),
        )

    def match_indices(self, text: str | SearchText) -> list[int]:
        matched: list[int] = []
        raw_text = text.text if isinstance(text, SearchText) else text

        if self._re2_set is not None:
            try:
                hits = self._re2_set.Match(raw_text)
            except UnicodeEncodeError:
                # Cached JSON bodies can contain lone surrogates; re2.Set.Match
                # accepts UTF-8 bytes directly, avoiding fallback recompilation.
                hits = self._re2_set.Match(raw_text.encode("utf-8", errors="replace"))
            if hits:
                re2_entry_ids = self._re2_entry_ids
                for idx in hits:
                    entry_id = re2_entry_ids[idx]
                    if entry_id >= 0:
                        matched.append(entry_id)

        if self._fallback:
            safe_text: str | None = None
            for entry_id, regex in self._fallback:
                if regex.required_literal is not None and not regex.may_match(text):
                    continue
                try:
                    found = regex.search(text)
                except UnicodeEncodeError:
                    if safe_text is None:
                        safe_text = raw_text.encode("utf-8", errors="replace").decode(
                            "utf-8"
                        )
                    found = regex.search(safe_text)
                if found:
                    matched.append(entry_id)

        return matched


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
