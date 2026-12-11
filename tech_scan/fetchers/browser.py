from __future__ import annotations

import asyncio
from dataclasses import dataclass
from importlib import resources
import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import Any, BinaryIO
import zipfile

from tech_scan.cache import default_cache_dir
from tech_scan.diagnostics import Diagnostics, exception_with_traceback, short_exception
from tech_scan.models import FetchResult

from .headers import BROWSER_HEADERS
from .browser_capture import (
    CLOSE_TIMEOUT,
    await_with_timeout,
    capture_browser_page,
)

UBOL_PACKAGE = "tech_scan.fetchers.data.ubol"
UBOL_VERSION = "2026.1210.1510"
UBOL_ARCHIVE = f"uBOLite_{UBOL_VERSION}.chromium.zip"
DEFAULT_MAX_FETCHES_PER_CONTEXT = 25
DEFAULT_MAX_FETCHES_PER_BROWSER = 100
BROWSER_CLOSE_TIMEOUT = CLOSE_TIMEOUT
SYSTEM_CHROMIUM_PATHS = (
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
)


@dataclass(eq=False)
class _PersistentSlot:
    context: Any
    profile_dir: str
    fetches: int = 0
    closed: bool = False


@dataclass(eq=False)
class _BrowserGeneration:
    browser: Any
    fetches: int = 0
    active: int = 0
    retired: bool = False
    closed: bool = False


def chromium_executable_path() -> str | None:
    env_path = os.environ.get("CHROMIUM_PATH")
    if env_path:
        return env_path
    for candidate in SYSTEM_CHROMIUM_PATHS:
        if os.access(candidate, os.X_OK):
            return candidate
    if os.environ.get("PATH"):
        for name in ("chromium", "chromium-browser"):
            found = shutil.which(name)
            if found and os.access(found, os.X_OK):
                return found
    return None


def default_ubol_cache_dir(version: str = UBOL_VERSION) -> Path:
    return default_cache_dir() / "ubol" / version


def _is_valid_ubol_dir(
    extension_dir: Path, expected_version: str = UBOL_VERSION
) -> bool:
    manifest_path = extension_dir / "manifest.json"
    if not manifest_path.is_file():
        return False
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(manifest, dict) and manifest.get("version") == expected_version


def _safe_extract_zip(archive_file: BinaryIO, destination: Path) -> None:
    dest_root = destination.resolve()
    with zipfile.ZipFile(archive_file) as zf:
        for member in zf.infolist():
            member_path = Path(member.filename)
            if member_path.is_absolute():
                raise ValueError(
                    f"unsafe absolute path in uBOL archive: {member.filename}"
                )
            target = (dest_root / member_path).resolve()
            if target != dest_root and dest_root not in target.parents:
                raise ValueError(
                    f"unsafe path traversal in uBOL archive: {member.filename}"
                )
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member, "r") as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)


def ensure_ubol_extension_dir(cache_dir: Path | None = None) -> Path:
    target_dir = cache_dir if cache_dir is not None else default_ubol_cache_dir()
    if _is_valid_ubol_dir(target_dir):
        return target_dir

    target_dir.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = Path(
        tempfile.mkdtemp(prefix=f".{target_dir.name}.tmp-", dir=target_dir.parent)
    )
    try:
        archive_resource = resources.files(UBOL_PACKAGE).joinpath(UBOL_ARCHIVE)
        with archive_resource.open("rb") as archive_file:
            _safe_extract_zip(archive_file, staging_dir)
        if not _is_valid_ubol_dir(staging_dir):
            raise RuntimeError(
                f"vendored uBOL archive is missing expected manifest version {UBOL_VERSION}"
            )
        try:
            os.replace(staging_dir, target_dir)
        except OSError:
            if _is_valid_ubol_dir(target_dir):
                return target_dir
            shutil.rmtree(target_dir, ignore_errors=True)
            try:
                os.replace(staging_dir, target_dir)
            except OSError:
                if _is_valid_ubol_dir(target_dir):
                    return target_dir
                raise
        return target_dir
    finally:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)


def ubol_extension_path() -> str:
    return str(ensure_ubol_extension_dir())


def _friendly_browser_error(exc: BaseException) -> str | None:
    text = str(exc).lower()
    if (
        "executable doesn't exist" in text
        or "please run the following command to download new browsers" in text
    ):
        return (
            "Chromium browser executable not found. "
            "Run 'tech-scan playwright install chromium' "
            "(or install system chromium / set CHROMIUM_PATH)."
        )
    if (
        "error while loading shared libraries" in text
        or "host system is missing dependencies" in text
    ):
        return (
            "Chromium failed to launch due to missing system dependencies. "
            "Run 'tech-scan playwright install-deps chromium' "
            "(Debian/Ubuntu) or install your distro's chromium package."
        )
    return None


def browser_extension_identity(enabled: bool) -> str:
    return f"extension:ubol:{UBOL_VERSION}" if enabled else "extension:none"


def _browser_context_options() -> dict[str, object]:
    return {
        "user_agent": BROWSER_HEADERS["User-Agent"],
        "locale": "en-US",
        "service_workers": "block",
        "extra_http_headers": {
            "Accept-Language": BROWSER_HEADERS["Accept-Language"],
        },
    }


def _browser_launch_args(
    proxy: str | None,
    ca_bundle: str | None,
    ignore_https_errors: bool,
    enable_extension: bool,
    diagnostics: Diagnostics | None = None,
    extension_path: object | None = None,
) -> dict[str, object]:
    args = ["--disk-cache-size=1"]
    if enable_extension and extension_path is not None:
        args.extend(
            [
                f"--disable-extensions-except={extension_path}",
                f"--load-extension={extension_path}",
            ]
        )
    launch_args: dict[str, object] = {"headless": True, "args": args}
    executable_path = chromium_executable_path()
    if executable_path:
        launch_args["executable_path"] = executable_path
        if diagnostics:
            diagnostics.log(3, f"browser launch executable_path={executable_path}")
    elif enable_extension:
        launch_args["channel"] = "chromium"
        if diagnostics:
            diagnostics.log(3, "browser launch channel=chromium")
    elif diagnostics:
        diagnostics.log(3, "browser launch using Playwright default browser")
    if proxy:
        launch_args["proxy"] = {"server": proxy}
    if ca_bundle:
        env = dict(os.environ)
        env["SSL_CERT_FILE"] = ca_bundle
        env["REQUESTS_CA_BUNDLE"] = ca_bundle
        env["CURL_CA_BUNDLE"] = ca_bundle
        launch_args["env"] = env
    if enable_extension and ignore_https_errors:
        launch_args["ignore_https_errors"] = True
    return launch_args


async def _safe_close(
    close_fn: object,
    timeout: float = BROWSER_CLOSE_TIMEOUT,
    label: str = "browser close",
) -> bool:
    if not callable(close_fn):
        return True
    try:
        await await_with_timeout(close_fn(), timeout, label)
        return True
    except Exception:
        return False


def _is_browser_connected(browser: object) -> bool:
    is_connected = getattr(browser, "is_connected", None)
    if callable(is_connected):
        try:
            return bool(is_connected())
        except Exception:
            return False
    return True


def _is_context_healthy(context: object) -> bool:
    is_closed = getattr(context, "is_closed", None)
    if callable(is_closed):
        try:
            if is_closed():
                return False
        except Exception:
            return False
    browser = getattr(context, "browser", None)
    if browser is not None and not _is_browser_connected(browser):
        return False
    return True


def _error_result(target_input: str, url: str, error: str) -> FetchResult:
    return FetchResult(
        input=target_input,
        url=url,
        final_url=None,
        status=None,
        headers={},
        cookies={},
        body="",
        mode="browser",
        error=error,
    )


class AsyncBrowserPool:
    def __init__(
        self,
        proxy: str | None,
        concurrency: int,
        ignore_https_errors: bool = False,
        ca_bundle: str | None = None,
        enable_extension: bool = True,
        diagnostics: Diagnostics | None = None,
        include_traceback: bool = False,
        max_fetches_per_context: int = DEFAULT_MAX_FETCHES_PER_CONTEXT,
        max_fetches_per_browser: int = DEFAULT_MAX_FETCHES_PER_BROWSER,
    ):
        self.proxy = proxy
        self.concurrency = max(1, concurrency)
        self.ignore_https_errors = ignore_https_errors
        self.ca_bundle = ca_bundle
        self.enable_extension = enable_extension
        self.diagnostics = diagnostics
        self.include_traceback = include_traceback
        self.max_fetches_per_context = max_fetches_per_context
        self.max_fetches_per_browser = max_fetches_per_browser
        self._playwright: Any = None
        self._extension_path: object | None = None
        self._startup_error: str | None = None
        self._ever_launched = False
        self._closing = False
        self._start_lock = asyncio.Lock()
        self._slot_semaphore = asyncio.Semaphore(self.concurrency)
        self._idle_slots: list[_PersistentSlot] = []
        self._live_slots: set[_PersistentSlot] = set()
        self._current_browser: _BrowserGeneration | None = None
        self._live_browsers: set[_BrowserGeneration] = set()
        self._profile_dirs: set[str] = set()

    def _format_error(self, exc: BaseException, message: str | None = None) -> str:
        resolved = message if message is not None else _friendly_browser_error(exc)
        if self.include_traceback:
            return exception_with_traceback(exc, resolved)
        return resolved if resolved is not None else short_exception(exc)

    async def _ensure_playwright_started(self) -> str | None:
        if self._playwright is not None or self._startup_error is not None:
            return self._startup_error
        async with self._start_lock:
            if self._playwright is not None or self._startup_error is not None:
                return self._startup_error
            if self._closing:
                return "browser pool is closed"
            try:
                from playwright.async_api import async_playwright
            except ImportError as exc:
                if self.diagnostics:
                    self.diagnostics.exception(2, "playwright import failed", exc)
                self._startup_error = self._format_error(
                    exc,
                    "Playwright is not installed in this Python environment",
                )
                return self._startup_error

            try:
                if self.diagnostics:
                    self.diagnostics.log(
                        3,
                        f"async browser driver start: extension={self.enable_extension} "
                        f"proxy={self.proxy} concurrency={self.concurrency}",
                    )
                playwright = await async_playwright().start()
                if self._closing:
                    await _safe_close(
                        getattr(playwright, "stop", None),
                        label="playwright.stop()",
                    )
                    return "browser pool is closed"
                self._playwright = playwright
                if self.enable_extension:
                    self._extension_path = ensure_ubol_extension_dir()
                return None
            except Exception as exc:
                await self.close()
                if self.diagnostics:
                    self.diagnostics.exception(2, "browser driver start failed", exc)
                self._startup_error = self._format_error(exc)
                return self._startup_error
            except BaseException:
                await self.close()
                raise

    async def _close_slot(self, slot: _PersistentSlot, reason: str = "close") -> None:
        if slot.closed:
            return
        slot.closed = True
        self._live_slots.discard(slot)
        if self.diagnostics:
            self.diagnostics.log(
                3,
                f"async browser persistent context closing: fetches={slot.fetches} "
                f"reason={reason}",
            )
        try:
            closed_ok = await _safe_close(
                getattr(slot.context, "close", None),
                label="browser persistent context.close()",
            )
            if not closed_ok:
                browser = getattr(slot.context, "browser", None)
                if browser is not None:
                    await _safe_close(
                        getattr(browser, "close", None),
                        label="browser.close()",
                    )
        finally:
            shutil.rmtree(slot.profile_dir, ignore_errors=True)
            self._profile_dirs.discard(slot.profile_dir)

    async def _close_browser_gen(
        self, gen: _BrowserGeneration, reason: str = "close"
    ) -> None:
        if gen.closed:
            return
        gen.closed = True
        gen.retired = True
        self._live_browsers.discard(gen)
        if self._current_browser is gen:
            self._current_browser = None
        if self.diagnostics:
            self.diagnostics.log(
                3,
                f"async browser closing: fetches={gen.fetches} reason={reason}",
            )
        await _safe_close(
            getattr(gen.browser, "close", None),
            label="browser.close()",
        )

    async def _launch_persistent_slot(
        self,
    ) -> tuple[_PersistentSlot | None, str | None]:
        async def do_launch() -> tuple[_PersistentSlot | None, str | None]:
            if self._startup_error is not None:
                return None, self._startup_error
            if self._closing or self._playwright is None:
                return None, "browser pool is closed"
            launch_args = _browser_launch_args(
                self.proxy,
                self.ca_bundle,
                self.ignore_https_errors,
                True,
                self.diagnostics,
                extension_path=self._extension_path,
            )
            profile_dir = tempfile.mkdtemp(prefix="tech-scan-chromium-")
            self._profile_dirs.add(profile_dir)
            context = None
            try:
                context = await self._playwright.chromium.launch_persistent_context(
                    profile_dir,
                    **_browser_context_options(),
                    **launch_args,
                )
                if self._closing:
                    await _safe_close(
                        getattr(context, "close", None),
                        label="browser persistent context.close()",
                    )
                    shutil.rmtree(profile_dir, ignore_errors=True)
                    self._profile_dirs.discard(profile_dir)
                    return None, "browser pool is closed"
                slot = _PersistentSlot(context=context, profile_dir=profile_dir)
                self._live_slots.add(slot)
                self._ever_launched = True
                if self.diagnostics:
                    self.diagnostics.log(
                        3,
                        f"async browser persistent context ready: live={len(self._live_slots)}",
                    )
                return slot, None
            except Exception as exc:
                if context is not None:
                    await _safe_close(
                        getattr(context, "close", None),
                        label="browser persistent context.close()",
                    )
                shutil.rmtree(profile_dir, ignore_errors=True)
                self._profile_dirs.discard(profile_dir)
                if self.diagnostics:
                    self.diagnostics.exception(2, "browser launch failed", exc)
                error_text = self._format_error(exc)
                if not self._ever_launched:
                    self._startup_error = error_text
                    await self._stop_playwright_only()
                return None, error_text
            except BaseException:
                if context is not None:
                    await _safe_close(
                        getattr(context, "close", None),
                        label="browser persistent context.close()",
                    )
                shutil.rmtree(profile_dir, ignore_errors=True)
                self._profile_dirs.discard(profile_dir)
                raise

        if not self._ever_launched:
            async with self._start_lock:
                return await do_launch()
        return await do_launch()

    async def _stop_playwright_only(self) -> None:
        playwright = self._playwright
        self._playwright = None
        if playwright is not None:
            await _safe_close(
                getattr(playwright, "stop", None),
                label="playwright.stop()",
            )

    async def _acquire_persistent_slot(
        self,
    ) -> tuple[_PersistentSlot | None, str | None]:
        while self._idle_slots:
            slot = self._idle_slots.pop()
            if not self._closing and _is_context_healthy(slot.context):
                return slot, None
            await self._close_slot(slot, reason="unhealthy-idle")
        return await self._launch_persistent_slot()

    async def _prepare_persistent_slot(
        self, slot: _PersistentSlot
    ) -> tuple[_PersistentSlot | None, str | None]:
        if not hasattr(slot.context, "clear_cookies"):
            return slot, None
        try:
            await await_with_timeout(
                slot.context.clear_cookies(),
                BROWSER_CLOSE_TIMEOUT,
                "browser context.clear_cookies()",
            )
            return slot, None
        except Exception as exc:
            reused = slot.fetches > 0
            await self._close_slot(slot, reason="clear-cookies-failed")
            if not reused:
                if self.diagnostics:
                    self.diagnostics.exception(2, "browser clear_cookies failed", exc)
                return None, self._format_error(exc)
            fresh_slot, error = await self._launch_persistent_slot()
            if error or fresh_slot is None:
                return None, error or "browser context is not available"
            if hasattr(fresh_slot.context, "clear_cookies"):
                try:
                    await await_with_timeout(
                        fresh_slot.context.clear_cookies(),
                        BROWSER_CLOSE_TIMEOUT,
                        "browser context.clear_cookies()",
                    )
                except Exception as retry_exc:
                    await self._close_slot(fresh_slot, reason="clear-cookies-failed")
                    if self.diagnostics:
                        self.diagnostics.exception(
                            2, "browser clear_cookies failed", retry_exc
                        )
                    return None, self._format_error(retry_exc)
            return fresh_slot, None

    async def _fetch_extension(
        self, target_input: str, url: str, timeout: float
    ) -> FetchResult:
        async with self._slot_semaphore:
            slot, error = await self._acquire_persistent_slot()
            if error or slot is None:
                return _error_result(
                    target_input, url, error or "browser context is not available"
                )
            slot, error = await self._prepare_persistent_slot(slot)
            if error or slot is None:
                return _error_result(
                    target_input, url, error or "browser context is not available"
                )

            outcome_healthy = False
            try:
                if self.diagnostics:
                    self.diagnostics.log(
                        3, f"async browser fetch start: {url} timeout={timeout}"
                    )
                outcome = await capture_browser_page(
                    slot.context,
                    target_input,
                    url,
                    timeout,
                    self.diagnostics,
                    self.include_traceback,
                )
                outcome_healthy = outcome.healthy
                return outcome.fetch
            except Exception as exc:
                if self.diagnostics:
                    self.diagnostics.exception(2, f"browser fetch failed: {url}", exc)
                return _error_result(target_input, url, self._format_error(exc))
            finally:
                slot.fetches += 1
                reached_limit = (
                    self.max_fetches_per_context > 0
                    and slot.fetches >= self.max_fetches_per_context
                )
                if (
                    self._closing
                    or not outcome_healthy
                    or reached_limit
                    or not _is_context_healthy(slot.context)
                ):
                    reason = (
                        "pool-closing"
                        if self._closing
                        else "unhealthy"
                        if not outcome_healthy or not _is_context_healthy(slot.context)
                        else "max-fetches"
                    )
                    await self._close_slot(slot, reason=reason)
                else:
                    self._idle_slots.append(slot)

    async def _acquire_browser_gen(
        self,
    ) -> tuple[_BrowserGeneration | None, str | None]:
        stale_to_close: _BrowserGeneration | None = None
        async with self._start_lock:
            if self._startup_error is not None:
                return None, self._startup_error
            if self._closing or self._playwright is None:
                return None, "browser pool is closed"

            if self._current_browser is not None and not _is_browser_connected(
                self._current_browser.browser
            ):
                dead = self._current_browser
                dead.retired = True
                self._current_browser = None
                if dead.active == 0:
                    stale_to_close = dead

            if self._current_browser is None:
                launch_args = _browser_launch_args(
                    self.proxy,
                    self.ca_bundle,
                    self.ignore_https_errors,
                    False,
                    self.diagnostics,
                )
                browser = None
                try:
                    browser = await self._playwright.chromium.launch(**launch_args)
                    if self._closing:
                        await _safe_close(
                            getattr(browser, "close", None),
                            label="browser.close()",
                        )
                        return None, "browser pool is closed"
                    gen = _BrowserGeneration(browser=browser)
                    self._live_browsers.add(gen)
                    self._current_browser = gen
                    self._ever_launched = True
                    if self.diagnostics:
                        self.diagnostics.log(3, "async browser launch ready")
                except Exception as exc:
                    if browser is not None:
                        await _safe_close(
                            getattr(browser, "close", None),
                            label="browser.close()",
                        )
                    if self.diagnostics:
                        self.diagnostics.exception(2, "browser launch failed", exc)
                    error_text = self._format_error(exc)
                    if not self._ever_launched:
                        self._startup_error = error_text
                        await self._stop_playwright_only()
                    return None, error_text
                except BaseException:
                    if browser is not None:
                        await _safe_close(
                            getattr(browser, "close", None),
                            label="browser.close()",
                        )
                    raise

            gen = self._current_browser
            gen.active += 1
            gen.fetches += 1
            if (
                self.max_fetches_per_browser > 0
                and gen.fetches >= self.max_fetches_per_browser
            ):
                gen.retired = True
                self._current_browser = None

        if stale_to_close is not None:
            await self._close_browser_gen(stale_to_close, reason="disconnected")
        return gen, None

    async def _fetch_raw(
        self, target_input: str, url: str, timeout: float
    ) -> FetchResult:
        gen, error = await self._acquire_browser_gen()
        if error or gen is None:
            return _error_result(target_input, url, error or "browser is not available")

        context = None
        outcome_healthy = False
        setup_timeout = min(max(float(timeout), 5.0), 30.0)
        try:
            if self.diagnostics:
                self.diagnostics.log(
                    3, f"async browser fetch start: {url} timeout={timeout}"
                )
            context_args: dict[str, object] = _browser_context_options()
            if self.ignore_https_errors:
                context_args["ignore_https_errors"] = True
            context = await await_with_timeout(
                gen.browser.new_context(**context_args),
                setup_timeout,
                "browser new_context()",
            )
            outcome = await capture_browser_page(
                context,
                target_input,
                url,
                timeout,
                self.diagnostics,
                self.include_traceback,
            )
            outcome_healthy = outcome.healthy
            return outcome.fetch
        except Exception as exc:
            if self.diagnostics:
                self.diagnostics.exception(2, f"browser fetch failed: {url}", exc)
            return _error_result(target_input, url, self._format_error(exc))
        finally:
            context_closed_ok = True
            if context is not None:
                context_closed_ok = await _safe_close(
                    getattr(context, "close", None),
                    label="browser context.close()",
                )
            if (
                not context_closed_ok
                or not outcome_healthy
                or not _is_browser_connected(gen.browser)
            ):
                gen.retired = True
                if self._current_browser is gen:
                    self._current_browser = None
            gen.active -= 1
            if (gen.retired or self._closing) and gen.active == 0:
                reason = (
                    "pool-closing"
                    if self._closing
                    else "unhealthy"
                    if not context_closed_ok
                    or not outcome_healthy
                    or not _is_browser_connected(gen.browser)
                    else "max-fetches"
                )
                await self._close_browser_gen(gen, reason=reason)

    async def fetch(self, target_input: str, url: str, timeout: float) -> FetchResult:
        error = await self._ensure_playwright_started()
        if error:
            return _error_result(target_input, url, str(error))
        if self.enable_extension:
            return await self._fetch_extension(target_input, url, timeout)
        return await self._fetch_raw(target_input, url, timeout)

    async def close(self) -> None:
        self._closing = True
        slots = list(self._live_slots)
        self._idle_slots.clear()
        self._live_slots.clear()

        browsers = list(self._live_browsers)
        self._current_browser = None
        self._live_browsers.clear()

        try:
            close_tasks = [
                *(self._close_slot(slot, reason="pool-close") for slot in slots),
                *(
                    self._close_browser_gen(gen, reason="pool-close")
                    for gen in browsers
                ),
            ]
            if close_tasks:
                await asyncio.gather(*close_tasks, return_exceptions=True)
            await self._stop_playwright_only()
        finally:
            for profile_dir in list(self._profile_dirs):
                shutil.rmtree(profile_dir, ignore_errors=True)
            self._profile_dirs.clear()

    async def __aenter__(self) -> "AsyncBrowserPool":
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.close()


async def fetch_browser_async(
    target_input: str,
    url: str,
    timeout: float,
    proxy: str | None,
    browser_pool: AsyncBrowserPool | None = None,
    ignore_https_errors: bool = False,
    ca_bundle: str | None = None,
    enable_extension: bool = True,
    diagnostics: Diagnostics | None = None,
    include_traceback: bool = False,
) -> FetchResult:
    if browser_pool is not None:
        return await browser_pool.fetch(target_input, url, timeout)
    async with AsyncBrowserPool(
        proxy,
        1,
        ignore_https_errors,
        ca_bundle,
        enable_extension,
        diagnostics,
        include_traceback,
    ) as pool:
        return await pool.fetch(target_input, url, timeout)
