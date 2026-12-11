from __future__ import annotations

import argparse
import asyncio
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import metadata as importlib_metadata
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import threading
import time
from typing import Any, Iterator

from .diagnostics import Diagnostics
from .fetchers.browser import (
    AsyncBrowserPool,
    UBOL_VERSION,
    chromium_executable_path,
    ensure_ubol_extension_dir,
)
from .models import FetchResult

_DOCTOR_HTML = (
    "<!doctype html>"
    "<html><head><title>tech-scan doctor</title></head>"
    "<body>"
    '<div id="doctor-status">pending</div>'
    "<script>"
    'document.getElementById("doctor-status").textContent = "js-ok";'
    "</script>"
    "</body></html>"
).encode("utf-8")


def run_playwright_cli(playwright_args: list[str]) -> int:
    try:
        from playwright._impl._driver import compute_driver_executable, get_driver_env
    except ImportError:
        print(
            "error: Playwright is not installed in this Python environment",
            file=sys.stderr,
        )
        return 1

    try:
        driver_executable, driver_cli = compute_driver_executable()
        completed = subprocess.run(
            [driver_executable, driver_cli, *playwright_args],
            env=get_driver_env(),
        )
        return completed.returncode
    except KeyboardInterrupt:
        return 130


def _playwright_info() -> dict[str, Any]:
    try:
        from playwright._impl._driver import compute_driver_executable
    except ImportError as exc:
        return {
            "installed": False,
            "version": None,
            "driver_ok": False,
            "error": str(exc),
        }

    version: str | None = None
    try:
        version = importlib_metadata.version("playwright")
    except importlib_metadata.PackageNotFoundError:
        try:
            from playwright._repo_version import version as repo_version

            version = str(repo_version)
        except Exception:
            version = None

    try:
        driver_executable, driver_cli = compute_driver_executable()
        driver_ok = os.access(driver_executable, os.X_OK) and Path(driver_cli).is_file()
        error = (
            None if driver_ok else f"Playwright driver missing at {driver_executable}"
        )
    except Exception as exc:
        driver_ok = False
        error = str(exc)

    return {
        "installed": True,
        "version": version,
        "driver_ok": driver_ok,
        "error": error,
    }


def _chromium_info() -> dict[str, Any]:
    env_path = os.environ.get("CHROMIUM_PATH")
    if env_path:
        return {
            "source": "env",
            "executable_path": env_path,
        }
    executable_path = chromium_executable_path()
    if executable_path:
        return {
            "source": "system",
            "executable_path": executable_path,
        }
    return {
        "source": "playwright-default",
        "executable_path": None,
    }


def _extension_info(enabled: bool) -> dict[str, Any]:
    if not enabled:
        return {
            "enabled": False,
            "version": None,
            "path": None,
            "error": None,
        }
    try:
        path = ensure_ubol_extension_dir()
        return {
            "enabled": True,
            "version": UBOL_VERSION,
            "path": str(path),
            "error": None,
        }
    except Exception as exc:
        return {
            "enabled": True,
            "version": UBOL_VERSION,
            "path": None,
            "error": str(exc),
        }


@contextmanager
def _local_doctor_server() -> Iterator[str]:
    class DoctorHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(_DOCTOR_HTML)))
            self.send_header("X-Tech-Scan-Doctor", "ok")
            self.end_headers()
            self.wfile.write(_DOCTOR_HTML)

        def log_message(self, format: str, *args: object) -> None:
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), DoctorHandler)
    port = server.server_address[1]
    thread = threading.Thread(
        target=server.serve_forever,
        name="tech-scan-doctor-http",
        daemon=True,
    )
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}/"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=1.0)


def _normalize_doctor_url(raw_url: str) -> str:
    url = raw_url.strip()
    if "://" not in url:
        return f"https://{url}"
    return url


async def _run_browser_visit(
    url: str,
    args: argparse.Namespace,
    diagnostics: Diagnostics,
) -> FetchResult:
    async with AsyncBrowserPool(
        proxy=args.proxy,
        concurrency=1,
        ignore_https_errors=args.insecure,
        ca_bundle=str(args.ca_bundle.resolve()) if args.ca_bundle else None,
        enable_extension=not args.no_browser_extension,
        diagnostics=diagnostics,
        include_traceback=args.verbosity >= 2,
    ) as pool:
        return await pool.fetch(url, url, args.timeout)


def _doctor_hints(report: dict[str, Any]) -> list[str]:
    hints: list[str] = []
    playwright = report["playwright"]
    browser_check = report["browser_check"]
    error_text = str(browser_check.get("error") or "").lower()

    if not playwright.get("installed"):
        hints.append(
            "Install Playwright in this Python environment or reinstall tech-scan."
        )
    elif not browser_check.get("ok"):
        if (
            "not found" in error_text
            or "executable doesn't exist" in error_text
            or "chromium" in error_text
        ):
            hints.append(
                "Run 'tech-scan playwright install chromium' to install Chromium."
            )
        if (
            "shared libraries" in error_text
            or "missing system dependencies" in error_text
            or "missing dependencies" in error_text
        ):
            hints.append(
                "Run 'tech-scan playwright install-deps chromium' (Debian/Ubuntu) "
                "or install your distro's chromium package."
            )
        if not hints:
            hints.append(
                "Run 'tech-scan playwright install chromium' or set CHROMIUM_PATH to a working Chromium binary."
            )
            hints.append("Re-run with '--verbosity 2' for full launch diagnostics.")
    return hints


def format_doctor_report(report: dict[str, Any], output: str, color: bool) -> str:
    if output == "jsonl":
        return json.dumps(report, ensure_ascii=False)

    def paint(text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if color else text

    ok_badge = paint("OK", "32;1")
    fail_badge = paint("FAIL", "31;1")
    status_label = ok_badge if report["ok"] else fail_badge

    playwright = report["playwright"]
    chromium = report["chromium"]
    extension = report["extension"]
    check = report["browser_check"]

    lines = [
        f"tech-scan doctor: {status_label}",
        f"  python: {report['python']}",
        (
            f"  playwright: installed={playwright['installed']} "
            f"version={playwright['version'] or '-'} "
            f"driver_ok={playwright['driver_ok']}"
            + (f" error={playwright['error']}" if playwright["error"] else "")
        ),
        (
            f"  chromium: source={chromium['source']} "
            f"executable_path={chromium['executable_path'] or 'playwright-default'}"
        ),
        (
            f"  extension: enabled={extension['enabled']} "
            f"version={extension['version'] or '-'} "
            f"path={extension['path'] or '-'}"
            + (f" error={extension['error']}" if extension["error"] else "")
        ),
        (
            f"  browser_check: ok={check['ok']} "
            f"target_type={check['target_type']} "
            f"url={check['url']} "
            f"final_url={check['final_url'] or '-'} "
            f"status={check['status'] if check['status'] is not None else '-'} "
            f"js_executed={check['js_executed'] if check['js_executed'] is not None else '-'} "
            f"elapsed_ms={check['elapsed_ms']}"
            + (f" error={check['error']}" if check["error"] else "")
        ),
    ]
    if report["hints"]:
        lines.append("  hints:")
        for hint in report["hints"]:
            lines.append(f"    - {hint}")
    return "\n".join(lines)


def run_doctor(args: argparse.Namespace, color: bool) -> int:
    diagnostics: Diagnostics = getattr(
        args, "_diagnostics", Diagnostics(args.verbosity)
    )
    playwright = _playwright_info()
    chromium = _chromium_info()
    extension = _extension_info(not args.no_browser_extension)

    target_type = "custom" if args.url else "local"
    started = time.monotonic()

    try:
        if args.url:
            target_url = _normalize_doctor_url(args.url)
            fetch = asyncio.run(_run_browser_visit(target_url, args, diagnostics))
        else:
            with _local_doctor_server() as target_url:
                fetch = asyncio.run(_run_browser_visit(target_url, args, diagnostics))
    except KeyboardInterrupt:
        diagnostics.log(1, "doctor interrupted")
        return 130

    elapsed_ms = int((time.monotonic() - started) * 1000)
    js_executed: bool | None = None
    error = fetch.error

    if target_type == "local":
        js_executed = "js-ok" in (fetch.body or "")
        if error is None and fetch.status != 200:
            error = f"unexpected local test status: {fetch.status}"
        elif error is None and not js_executed:
            error = "local test page loaded without executing JavaScript"
    elif error is None and fetch.status is None:
        error = "browser visit did not return an HTTP status"

    browser_ok = error is None
    overall_ok = (
        playwright["installed"]
        and playwright["driver_ok"]
        and extension["error"] is None
        and browser_ok
    )

    report: dict[str, Any] = {
        "ok": overall_ok,
        "python": platform.python_version(),
        "playwright": playwright,
        "chromium": chromium,
        "extension": extension,
        "browser_check": {
            "ok": browser_ok,
            "target_type": target_type,
            "url": target_url,
            "final_url": fetch.final_url,
            "status": fetch.status,
            "js_executed": js_executed,
            "elapsed_ms": elapsed_ms,
            "error": error,
        },
        "hints": [],
    }
    report["hints"] = _doctor_hints(report)

    print(format_doctor_report(report, args.output, color), flush=True)
    return 0 if overall_ok else 1
