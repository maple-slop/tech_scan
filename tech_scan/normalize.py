from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlparse


_FORBIDDEN_HOST_CHARS = frozenset(' <>"\\{}|^`[]%')


@dataclass(frozen=True)
class TargetCandidate:
    input: str
    url: str


def _has_whitespace_or_control(value: str) -> bool:
    return any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_host(host: str) -> None:
    if not host:
        raise ValueError("missing host")
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass

    if (
        ":" in host
        or _has_whitespace_or_control(host)
        or any(ch in _FORBIDDEN_HOST_CHARS for ch in host)
    ):
        raise ValueError(f"invalid host: {host}")

    try:
        encoded = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid host: {exc}") from exc

    stripped = encoded.rstrip(".")
    if not stripped or len(stripped) > 253:
        raise ValueError(f"invalid host: {host}")


def _validate_url(target: str) -> str:
    if _has_whitespace_or_control(target):
        raise ValueError("URL contains whitespace or control characters")
    parsed = urlparse(target)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"unsupported URL scheme: {parsed.scheme}")
    host = parsed.hostname
    if not host:
        raise ValueError("missing host")
    _validate_host(host)
    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Port out of range 1-65535: {port}")
    return target.rstrip("/")


def expand_targets(raw: str) -> list[TargetCandidate]:
    target = raw.strip()
    if not target:
        raise ValueError("empty target")
    if "://" in target:
        return [TargetCandidate(target, _validate_url(target))]

    host_part = target.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if ":" in host_part:
        raise ValueError(
            "scheme is required when a port is provided; use "
            f"http://{target} or https://{target}"
        )
    return [
        TargetCandidate(target, _validate_url(f"http://{target}")),
        TargetCandidate(target, _validate_url(f"https://{target}")),
    ]
