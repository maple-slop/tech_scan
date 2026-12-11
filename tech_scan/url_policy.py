from __future__ import annotations

import ipaddress
from urllib.parse import urljoin, urlparse


_MULTI_PART_PUBLIC_SUFFIXES = {
    "ac.uk",
    "co.in",
    "co.jp",
    "co.kr",
    "co.nz",
    "co.uk",
    "co.za",
    "com.au",
    "com.br",
    "com.cn",
    "com.hk",
    "com.mx",
    "com.sg",
    "com.tw",
    "edu.au",
    "gov.au",
    "gov.uk",
    "net.au",
    "org.au",
    "org.uk",
}


def same_hostname(first_url: str, second_url: str) -> bool:
    return (urlparse(first_url).hostname or "").lower() == (
        urlparse(second_url).hostname or ""
    ).lower()


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _site_key(hostname: str) -> str:
    host = hostname.strip(".").lower()
    if not host or "." not in host or _is_ip_literal(host):
        return host
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_PART_PUBLIC_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def same_site(first_url: str, second_url: str) -> bool:
    first_host = (urlparse(first_url).hostname or "").strip(".").lower()
    second_host = (urlparse(second_url).hostname or "").strip(".").lower()
    if not first_host or not second_host:
        return False
    if first_host == second_host:
        return True
    if _is_ip_literal(first_host) or _is_ip_literal(second_host):
        return False
    return _site_key(first_host) == _site_key(second_host)


def redirect_target(current_url: str, location: str | None) -> str | None:
    if not location:
        return None
    return urljoin(current_url, location)
