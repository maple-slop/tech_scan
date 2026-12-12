from __future__ import annotations

import argparse
import asyncio
from collections.abc import Iterator
import io
import os
import sys
from pathlib import Path
from typing import Any

from .cache import DEFAULT_CACHE_TTL, default_db_path
from .cli_config import ca_bundle_env_default
from .diagnostics import Diagnostics
from .doctor import run_doctor, run_playwright_cli
from .models import ScanResult
from .output import format_result
from .scheduler import run_browser_or_auto, run_cache_dump, run_requests


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--db",
        type=Path,
        default=default_db_path(),
        help=(
            "SQLite response-cache path. Stores fetched observations, not provider results. "
            "Default: ${XDG_CACHE_HOME:-~/.cache}/tech_scan/results.db."
        ),
    )
    parser.add_argument(
        "--verbosity",
        type=int,
        choices=range(4),
        default=0,
        metavar="{0,1,2,3}",
        help=(
            "Diagnostic verbosity. 0: short errors only; 1: fetcher switch and redirects; "
            "2: include tracebacks for live top-level fetch failures; 3: detailed diagnostics. "
            "Default: 0."
        ),
    )
    parser.add_argument(
        "--output",
        choices=["human", "jsonl"],
        default="human",
        help=(
            "Output format. human prints colorized multi-line blocks; jsonl prints one JSON object "
            "per scanned URL. Bare domains scan both HTTP and HTTPS. Default: human."
        ),
    )
    parser.add_argument(
        "--provider",
        action="append",
        choices=["builtin", "wappalyzergo", "all"],
        default=None,
        help=(
            "Detection provider. Repeatable. builtin is curated local rules; "
            "wappalyzergo uses vendored projectdiscovery/wappalyzergo fingerprints; "
            "all enables builtin and wappalyzergo. Default: builtin."
        ),
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    if raw_argv and raw_argv[0] == "playwright":
        return argparse.Namespace(
            command="playwright",
            playwright_args=raw_argv[1:],
        )

    parser = argparse.ArgumentParser(
        description=(
            "Detect website technologies for bug bounty triage. "
            "Use 'scan' to scan domains/URLs from stdin, 'cache dump' to inspect cached observations, "
            "'doctor' to verify browser setup, or 'playwright' to invoke the bundled Playwright CLI."
        ),
        epilog=(
            "Examples: "
            "printf 'example.com\\n' | tech-scan scan; "
            "tech-scan scan --provider all < domains.txt; "
            "tech-scan cache dump --output jsonl; "
            "tech-scan playwright install chromium; "
            "tech-scan doctor"
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan domains or URLs read from stdin.",
        description=(
            "Detect website technologies for domains read from stdin. "
            "Defaults to human-readable output; use --output jsonl for one JSON object per scanned URL."
        ),
    )
    _add_common_args(scan_parser)
    scan_parser.add_argument(
        "--mode",
        choices=["requests", "browser", "auto"],
        default="auto",
        help=(
            "Fetch mode. requests uses a browser-like HTTP request; browser uses Playwright; "
            "auto tries requests first and falls back to browser for sparse/blocked/JS-heavy pages. "
            "Default: auto."
        ),
    )
    scan_parser.add_argument(
        "--cache",
        choices=["use", "refresh", "only", "off"],
        default="use",
        help=(
            "Cache policy. use reads cache then writes fresh cacheable observations; "
            "refresh skips lookup and rewrites; only performs no-network detection from cache; "
            "off disables cache lookup and writes. Default: use."
        ),
    )
    scan_parser.add_argument(
        "--skip-cached",
        action="store_true",
        help=(
            "Skip detection and output when a target hits the cache under the active "
            "--cache policy. Useful for resuming an interrupted scan."
        ),
    )
    scan_parser.add_argument(
        "--proxy",
        help=(
            "Proxy URL for fetching, for example http://127.0.0.1:8080 or socks5://127.0.0.1:9050. "
            "Proxy is part of the response-cache key."
        ),
    )
    scan_parser.add_argument(
        "--ca-bundle",
        type=Path,
        default=ca_bundle_env_default(),
        help=(
            "CA bundle path for proxied/TLS fetching. Defaults from REQUESTS_CA_BUNDLE, "
            "then CURL_CA_BUNDLE, then SSL_CERT_FILE. Requests mode uses this directly; "
            "browser mode passes it to Chromium as best-effort environment."
        ),
    )
    scan_parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification. Useful for intercepting proxies such as mitmproxy.",
    )
    scan_parser.add_argument(
        "--no-browser-extension",
        action="store_true",
        help="Disable the vendored uBlock Origin Lite extension in browser mode.",
    )
    scan_parser.add_argument(
        "--timeout",
        type=float,
        default=10,
        help="Per-target fetch timeout in seconds. Default: 10.",
    )
    scan_parser.add_argument(
        "--sanity-timeout",
        type=float,
        default=1.0,
        help="Per-IP/port TCP sanity-check timeout before fresh fetches. Default: 1.0.",
    )
    scan_parser.add_argument(
        "--concurrency",
        type=int,
        default=8,
        help="Number of targets to scan concurrently. Default: 8.",
    )
    scan_parser.add_argument(
        "--cache-ttl",
        type=int,
        default=DEFAULT_CACHE_TTL,
        help=(
            "Seconds before a cached fetch observation expires. "
            "Use 0 or a negative value to ignore TTL and always use existing cached rows. "
            f"Default: {DEFAULT_CACHE_TTL} (7 days)."
        ),
    )

    cache_parser = subparsers.add_parser(
        "cache",
        help="Inspect or manage cached fetch observations.",
        description="Inspect or manage cached fetch observations in the SQLite cache.",
    )
    cache_subparsers = cache_parser.add_subparsers(dest="cache_command", required=True)

    dump_parser = cache_subparsers.add_parser(
        "dump",
        help="Re-run detection over all cached fetch observations without reading stdin.",
        description=(
            "Stream all cached fetch observations for the current profile version "
            "(ignoring proxy and TLS identity) in storage (rowid) order and emit detection results."
        ),
    )
    _add_common_args(dump_parser)
    dump_parser.add_argument(
        "--mode",
        choices=["all", "requests", "browser"],
        default="all",
        help=(
            "Filter cached rows by fetch source. all dumps both requests and browser rows. "
            "Default: all."
        ),
    )
    dump_parser.add_argument(
        "--cache-ttl",
        type=int,
        default=0,
        help=(
            "Seconds before a cached fetch observation is excluded from the dump. "
            "Use 0 or a negative value to ignore TTL and dump all rows. Default: 0."
        ),
    )
    dump_parser.add_argument(
        "--concurrency",
        type=int,
        default=1,
        help=(
            "Number of worker processes for detection. Default: 1 (streams in "
            "storage rowid ASC order); values > 1 parallelize across worker "
            "processes and emit results in completion order."
        ),
    )

    subparsers.add_parser(
        "playwright",
        add_help=False,
        help="Run the bundled Playwright CLI in this Python environment (for example 'tech-scan playwright install chromium').",
    )

    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Verify Playwright, Chromium, uBO Lite extraction, and run a live browser visit check.",
        description=(
            "Check the browser environment and verify Chromium can launch and visit a page. "
            "Uses a built-in local 127.0.0.1 test server by default; pass --url to test a live URL."
        ),
    )
    doctor_parser.add_argument(
        "--url",
        help="Optional URL to visit instead of the built-in local 127.0.0.1 test server.",
    )
    doctor_parser.add_argument(
        "--proxy",
        help="Optional proxy URL for the browser visit check.",
    )
    doctor_parser.add_argument(
        "--ca-bundle",
        type=Path,
        default=ca_bundle_env_default(),
        help=(
            "CA bundle path for the browser visit check. Defaults from REQUESTS_CA_BUNDLE, "
            "then CURL_CA_BUNDLE, then SSL_CERT_FILE."
        ),
    )
    doctor_parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification during the browser visit check.",
    )
    doctor_parser.add_argument(
        "--no-browser-extension",
        action="store_true",
        help="Disable the vendored uBlock Origin Lite extension during the browser visit check.",
    )
    doctor_parser.add_argument(
        "--timeout",
        type=float,
        default=10,
        help="Browser visit timeout in seconds. Default: 10.",
    )
    doctor_parser.add_argument(
        "--verbosity",
        type=int,
        choices=range(4),
        default=0,
        metavar="{0,1,2,3}",
        help="Diagnostic verbosity (0-3). Default: 0.",
    )
    doctor_parser.add_argument(
        "--output",
        choices=["human", "jsonl"],
        default="human",
        help="Output format (human or jsonl). Default: human.",
    )

    return parser.parse_args(raw_argv)


def resolve_provider_names(
    requested: list[str],
) -> list[str]:
    if "all" in requested:
        return ["builtin", "wappalyzergo"]
    return sorted(set(requested))


def print_result(result: ScanResult, output: str, color: bool) -> None:
    print(format_result(result, output, color), flush=True)
    if output == "human":
        print(flush=True)


def _iter_stdin_targets(stream: Any, diagnostics: Diagnostics) -> Iterator[str]:
    if isinstance(stream, io.TextIOBase) and hasattr(stream, "buffer"):
        for raw_line in stream.buffer:
            try:
                line = raw_line.decode("utf-8")
            except UnicodeDecodeError as exc:
                diagnostics.log(
                    0,
                    f"warning: skipping invalid UTF-8 input line {raw_line!r}: {exc}",
                )
                continue
            target = line.strip()
            if target:
                yield target
        return

    for line in stream:
        target = line.strip()
        if target:
            yield target


def _validate_tls_args(args: argparse.Namespace) -> int | None:
    if args.ca_bundle and args.insecure:
        print("error: --ca-bundle cannot be used with --insecure", file=sys.stderr)
        return 2
    if args.ca_bundle:
        args.ca_bundle = args.ca_bundle.expanduser()
        if not args.ca_bundle.exists():
            print(
                f"error: --ca-bundle does not exist: {args.ca_bundle}", file=sys.stderr
            )
            return 2
    return None


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.command == "playwright":
        return run_playwright_cli(args.playwright_args)

    args._diagnostics = Diagnostics(args.verbosity)
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ

    if args.command == "doctor":
        if args.timeout <= 0:
            print("error: --timeout must be > 0", file=sys.stderr)
            return 2
        tls_error = _validate_tls_args(args)
        if tls_error is not None:
            return tls_error
        return run_doctor(args, color)

    providers_requested = args.provider or ["builtin"]
    provider_names = resolve_provider_names(
        providers_requested,
    )
    printer = lambda result: print_result(result, args.output, color)

    if args.command == "cache":
        if args.cache_command == "dump":
            if args.concurrency < 1:
                print("error: --concurrency must be >= 1", file=sys.stderr)
                return 2
            return run_cache_dump(
                args,
                providers_requested,
                provider_names,
                printer,
            )
        return 2

    if args.concurrency < 1:
        print("error: --concurrency must be >= 1", file=sys.stderr)
        return 2
    tls_error = _validate_tls_args(args)
    if tls_error is not None:
        return tls_error

    targets = _iter_stdin_targets(sys.stdin, args._diagnostics)
    needs_async_browser_scheduler = (
        args.mode in {"browser", "auto"} and args.cache != "only"
    )
    if needs_async_browser_scheduler:
        try:
            return asyncio.run(
                run_browser_or_auto(
                    targets,
                    args,
                    providers_requested,
                    provider_names,
                    printer,
                )
            )
        except KeyboardInterrupt:
            if not getattr(args, "_interrupted_logged", False):
                args._interrupted_logged = True
                args._diagnostics.log(1, "scan interrupted; cancelling pending work")
            return 130

    return run_requests(
        targets,
        args,
        providers_requested,
        provider_names,
        printer,
    )
