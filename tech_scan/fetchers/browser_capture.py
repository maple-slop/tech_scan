from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass
import inspect
import time

from tech_scan.diagnostics import Diagnostics, exception_with_traceback, short_exception
from tech_scan.models import FetchResult, ResourceObservation
from tech_scan.url_policy import redirect_target, safe_urlparse, same_hostname

from .resources import (
    is_redirect_status,
    limited_text_from_bytes_or_text,
    make_redirect_resource,
    make_resource,
    normalize_headers,
)


MAX_DOCUMENT_BODY_BYTES = 2 * 1024 * 1024
MAX_RESOURCE_BODY_BYTES = 1024 * 1024
MAX_RESPONSE_TRANSFER_BYTES = 5 * 1024 * 1024
MAX_TOTAL_RESOURCE_BODY_BYTES = 8 * 1024 * 1024
MAX_TEXT_RESOURCES = 100
MAX_NON_TEXT_RESOURCES = 50
CLOSE_TIMEOUT = 5.0
RESOURCE_BODY_TIMEOUT = 3.0
NETWORKIDLE_SETTLE_TIMEOUT = 3.0
MIN_SETTLE_REMAINING = 0.1
EXTRACT_NAV_RETRY_TIMEOUT = 2.0
MIN_STEP_BUDGET = 5.0
MAX_STEP_BUDGET = 30.0

TEXT_RESOURCE_TYPES = {"document", "script", "stylesheet", "xhr", "fetch"}
TEXT_CONTENT_MARKERS = [
    "text/",
    "javascript",
    "json",
    "xml",
    "html",
    "css",
]
CLOSED_ERROR_MARKERS = (
    "target closed",
    "page closed",
    "context closed",
    "browser has been closed",
    "target page, context or browser has been closed",
    "connection closed",
)


@dataclass(slots=True)
class BrowserCaptureOutcome:
    fetch: FetchResult
    healthy: bool = True


def _value(obj: object, name: str, default: object = None) -> object:
    value = getattr(obj, name, default)
    return value() if callable(value) else value


def _resource_type(response: object) -> str:
    request = _value(response, "request")
    resource_type = (
        _value(request, "resource_type", None) if request is not None else None
    )
    return str(resource_type or "other")


def _is_http_url(url: str) -> bool:
    parsed = safe_urlparse(url)
    return parsed is not None and parsed.scheme in {"http", "https"}


def _browser_resource_kind(response: object, final_url: str | None = None) -> str:
    kind = _resource_type(response)
    status = _value(response, "status", None)
    url = str(_value(response, "url", ""))
    if (
        kind == "document"
        and is_redirect_status(status)
        and (final_url is None or url != final_url)
    ):
        return "redirect"
    return kind


def _is_text_resource(kind: str, headers: dict[str, str]) -> bool:
    content_type = headers.get("content-type", "").lower()
    return kind in TEXT_RESOURCE_TYPES or any(
        marker in content_type for marker in TEXT_CONTENT_MARKERS
    )


def _declared_content_length(headers: dict[str, str]) -> int | None:
    raw = headers.get("content-length")
    if not raw:
        return None
    try:
        value = int(raw.strip())
    except ValueError:
        return None
    return value if value >= 0 else None


def _is_closed_error(exc: BaseException) -> bool:
    text = str(exc).lower()
    return any(marker in text for marker in CLOSED_ERROR_MARKERS)


def _is_timeout_error(exc: BaseException) -> bool:
    return isinstance(exc, TimeoutError) or type(exc).__name__ == "TimeoutError"


def _is_navigating_error(exc: BaseException) -> bool:
    text = str(exc).lower()
    return (
        "because the page is navigating" in text
        or "execution context was destroyed" in text
    )


def _is_main_frame_document_response(
    response: object, page: object, start_url: str
) -> bool:
    response_url = str(_value(response, "url", ""))
    if not _is_http_url(response_url) or not same_hostname(start_url, response_url):
        return False
    if _browser_resource_kind(response) != "document":
        return False
    request = _value(response, "request")
    main_frame = getattr(page, "main_frame", None)
    if request is not None and main_frame is not None:
        try:
            frame = getattr(request, "frame", None)
            if callable(frame):
                frame = frame()
        except Exception:
            return False
        if frame is not None and frame != main_frame:
            return False
    return True


def _resource_id(kind: str, counters: dict[str, int]) -> str:
    index = counters.get(kind, 0)
    counters[kind] = index + 1
    return f"{kind}:{index}"


async def maybe_await(value: object) -> object:
    if inspect.isawaitable(value):
        return await value
    return value


async def await_with_timeout(value: object, timeout: float, label: str) -> object:
    if not inspect.isawaitable(value):
        return value
    if timeout <= 0:
        if inspect.iscoroutine(value):
            value.close()
        raise TimeoutError(f"{label} timed out")
    try:
        return await asyncio.wait_for(value, timeout=timeout)
    except TimeoutError as exc:
        raise TimeoutError(f"{label} timed out") from exc


def _limited_document_text(raw_content: str) -> str:
    if len(raw_content) > MAX_DOCUMENT_BODY_BYTES:
        raw_content = raw_content[:MAX_DOCUMENT_BODY_BYTES]
    return limited_text_from_bytes_or_text(
        None,
        text=raw_content,
        encoding="utf-8",
        max_bytes=MAX_DOCUMENT_BODY_BYTES,
    )


async def _async_response_body(
    response: object,
    kind: str,
    headers: dict[str, str],
    diagnostics: Diagnostics | None = None,
    *,
    max_bytes: int = MAX_RESOURCE_BODY_BYTES,
    timeout: float | None = None,
    max_transfer_bytes: int | None = MAX_RESPONSE_TRANSFER_BYTES,
) -> tuple[str, str | None]:
    if not _is_text_resource(kind, headers):
        return "", None
    content_length = _declared_content_length(headers)
    if (
        max_transfer_bytes is not None
        and content_length is not None
        and content_length > max_transfer_bytes
    ):
        if diagnostics:
            diagnostics.log(
                3,
                f"browser resource body skipped: content-length={content_length} "
                f"limit={max_transfer_bytes} url={str(_value(response, 'url', ''))}",
            )
        return "", None
    try:
        body_value = _value(response, "body", b"")
        if timeout is not None:
            raw = await await_with_timeout(
                body_value, timeout, "browser response.body()"
            )
        else:
            raw = await maybe_await(body_value)
        if isinstance(raw, str):
            raw_bytes = raw.encode("utf-8", errors="replace")
        else:
            raw_bytes = bytes(raw or b"")
        return (
            limited_text_from_bytes_or_text(
                raw_bytes,
                encoding="utf-8",
                max_bytes=max_bytes,
            ),
            None,
        )
    except Exception as exc:
        if diagnostics:
            diagnostics.exception(
                2,
                f"browser resource body failed: {str(_value(response, 'url', ''))}",
                exc,
            )
        return "", short_exception(exc)


async def _async_resource_from_browser_response(
    resource_id: str,
    response: object,
    parent_id: str | None,
    final_page_url: str,
    diagnostics: Diagnostics | None = None,
    *,
    max_body_bytes: int = MAX_RESOURCE_BODY_BYTES,
    read_body: bool = True,
    body_timeout: float | None = None,
) -> ResourceObservation | None:
    url = str(_value(response, "url", ""))
    if not _is_http_url(url):
        return None
    kind = _browser_resource_kind(response, final_page_url)
    headers = normalize_headers(_value(response, "headers", {}))
    status = _value(response, "status", None)
    status_int = int(status) if status is not None else None
    if kind == "redirect":
        return make_redirect_resource(
            resource_id=resource_id,
            url=url,
            next_url=redirect_target(url, headers.get("location")) or url,
            status=status_int,
            headers=headers,
            cookies={},
            parent_id=parent_id,
        )
    if read_body and max_body_bytes > 0:
        body, error = await _async_response_body(
            response,
            kind,
            headers,
            diagnostics,
            max_bytes=max_body_bytes,
            timeout=body_timeout,
        )
    else:
        body, error = "", None
    return make_resource(
        resource_id=resource_id,
        parent_id=parent_id,
        kind=kind,
        url=url,
        final_url=url,
        status=status_int,
        headers=headers,
        cookies={},
        body=body,
        error=error,
    )


async def _install_cdp_redirect_guard(
    context: object,
    page: object,
    start_url: str,
    blocked_redirect: dict[str, str],
    pending_tasks: set[asyncio.Task[object]],
    diagnostics: Diagnostics | None = None,
) -> object | None:
    new_cdp_session = getattr(context, "new_cdp_session", None)
    if not callable(new_cdp_session):
        return None
    cdp = await maybe_await(new_cdp_session(page))
    frame_tree = await maybe_await(cdp.send("Page.getFrameTree"))
    main_frame_id = frame_tree["frameTree"]["frame"]["id"]
    await maybe_await(
        cdp.send(
            "Fetch.enable",
            {
                "patterns": [
                    {
                        "urlPattern": "*",
                        "resourceType": "Document",
                        "requestStage": "Request",
                    },
                    {
                        "urlPattern": "*",
                        "resourceType": "Document",
                        "requestStage": "Response",
                    },
                ]
            },
        )
    )

    async def handle_paused(params: Mapping[str, object]) -> None:
        req_id = str(params["requestId"])
        request_info = params.get("request")
        req_url = (
            str(request_info.get("url", ""))
            if isinstance(request_info, Mapping)
            else ""
        )
        frame_id = params.get("frameId")
        status = params.get("responseStatusCode")
        is_main = frame_id == main_frame_id
        try:
            if status is None:
                if (
                    is_main
                    and _is_http_url(req_url)
                    and not same_hostname(start_url, req_url)
                ):
                    blocked_redirect["url"] = req_url
                    if diagnostics:
                        diagnostics.log(
                            1,
                            f"browser redirect blocked: {start_url} -> {req_url} (cross-host)",
                        )
                    await maybe_await(
                        cdp.send(
                            "Fetch.failRequest",
                            {"requestId": req_id, "errorReason": "BlockedByClient"},
                        )
                    )
                    return
                await maybe_await(
                    cdp.send("Fetch.continueRequest", {"requestId": req_id})
                )
                return

            if is_main and is_redirect_status(status):
                raw_headers = params.get("responseHeaders")
                location = None
                if isinstance(raw_headers, list):
                    for header in raw_headers:
                        if (
                            isinstance(header, Mapping)
                            and str(header.get("name", "")).lower() == "location"
                        ):
                            location = str(header.get("value", ""))
                            break
                next_url = redirect_target(req_url, location) if location else None
                if next_url and not same_hostname(start_url, next_url):
                    blocked_redirect["url"] = next_url
                    if diagnostics:
                        diagnostics.log(
                            1,
                            f"browser redirect blocked: {req_url} -> {next_url} (cross-host)",
                        )
                    await maybe_await(
                        cdp.send(
                            "Fetch.failRequest",
                            {"requestId": req_id, "errorReason": "BlockedByClient"},
                        )
                    )
                    return
                if next_url and diagnostics:
                    diagnostics.log(1, f"browser redirect: {req_url} -> {next_url}")
            await maybe_await(cdp.send("Fetch.continueResponse", {"requestId": req_id}))
        except Exception:
            # Session or page may already be closing after timeout/cancel.
            return

    def on_request_paused(params: Mapping[str, object]) -> None:
        task = asyncio.create_task(handle_paused(params))
        pending_tasks.add(task)
        task.add_done_callback(pending_tasks.discard)

    cdp.on("Fetch.requestPaused", on_request_paused)
    return cdp


def _step_budget(timeout: float) -> float:
    return min(max(float(timeout), MIN_STEP_BUDGET), MAX_STEP_BUDGET)


async def capture_browser_page(
    context: object,
    target_input: str,
    url: str,
    timeout: float,
    diagnostics: Diagnostics | None = None,
    include_traceback: bool = False,
) -> BrowserCaptureOutcome:
    blocked_redirect: dict[str, str] = {}
    pending_tasks: set[asyncio.Task[object]] = set()
    observed_responses: list[object] = []
    initial_pages: list[object] = list(getattr(context, "pages", []))
    initial_page_ids = {id(existing_page) for existing_page in initial_pages}
    page = None
    cdp = None
    healthy = True
    phase = "setup"
    result: FetchResult | None = None
    step_budget = _step_budget(timeout)
    text_response_count = 0
    non_text_response_count = 0
    latest_main_document_response: object | None = None

    try:
        page = await await_with_timeout(
            context.new_page(), step_budget, "browser context.new_page()"
        )

        def record_response(response: object) -> None:
            nonlocal text_response_count, non_text_response_count
            nonlocal latest_main_document_response
            response_url = str(_value(response, "url", ""))
            if not _is_http_url(response_url):
                return
            if page is not None and _is_main_frame_document_response(
                response, page, url
            ):
                latest_main_document_response = response
            kind = _browser_resource_kind(response)
            if kind == "redirect":
                observed_responses.append(response)
                return
            headers = normalize_headers(_value(response, "headers", {}))
            if _is_text_resource(kind, headers):
                if text_response_count < MAX_TEXT_RESOURCES:
                    text_response_count += 1
                    observed_responses.append(response)
            elif non_text_response_count < MAX_NON_TEXT_RESOURCES:
                non_text_response_count += 1
                observed_responses.append(response)

        cdp = await await_with_timeout(
            _install_cdp_redirect_guard(
                context,
                page,
                url,
                blocked_redirect,
                pending_tasks,
                diagnostics,
            ),
            step_budget,
            "browser CDP redirect guard setup",
        )
        if cdp is None:

            async def limit_main_frame_redirects(
                route: object, request: object
            ) -> None:
                request_url = request.url
                is_navigation = await maybe_await(request.is_navigation_request())
                if (
                    is_navigation
                    and request.frame == page.main_frame
                    and not same_hostname(url, request_url)
                ):
                    blocked_redirect["url"] = request_url
                    if diagnostics:
                        diagnostics.log(
                            1,
                            f"browser redirect blocked: {url} -> {request_url} "
                            f"(cross-host)",
                        )
                    await route.abort("blockedbyclient")
                    return
                await route.continue_()

            await await_with_timeout(
                page.route("**/*", limit_main_frame_redirects),
                step_budget,
                "browser page.route()",
            )

        page.on("response", record_response)
        nav_deadline = time.monotonic() + float(timeout)
        phase = "goto"
        response = await page.goto(
            url, wait_until="domcontentloaded", timeout=timeout * 1000
        )

        phase = "settle"
        initial_page_url = str(_value(page, "url", "") or "")
        can_settle = (
            hasattr(page, "wait_for_load_state")
            and not blocked_redirect.get("url")
            and not initial_page_url.startswith("chrome-error://")
            and not (
                _is_http_url(initial_page_url)
                and not same_hostname(url, initial_page_url)
            )
        )
        if can_settle:
            remaining_nav = nav_deadline - time.monotonic()
            if remaining_nav >= MIN_SETTLE_REMAINING:
                settle_timeout = min(remaining_nav, NETWORKIDLE_SETTLE_TIMEOUT)
                try:
                    await page.wait_for_load_state(
                        "networkidle", timeout=settle_timeout * 1000
                    )
                except Exception as exc:
                    if _is_closed_error(exc):
                        raise
                    if _is_timeout_error(exc):
                        if diagnostics:
                            diagnostics.log(
                                3,
                                f"browser networkidle settle timed out after "
                                f"{settle_timeout:.2f}s; continuing: {url}",
                            )
                    elif blocked_redirect.get("url") and (
                        latest_main_document_response is not None
                        or (
                            response is not None
                            and _is_http_url(str(_value(response, "url", "") or ""))
                            and same_hostname(
                                url, str(_value(response, "url", "") or "")
                            )
                        )
                    ):
                        pass
                    else:
                        raise

        phase = "extract"
        deadline = time.monotonic() + step_budget

        def remaining() -> float:
            return deadline - time.monotonic()

        active_response: object | None = None
        headers: Mapping[object, object] = {}
        status: int | None = None
        final_url = ""
        body = ""
        globals_result: list[str] = []
        script_srcs: list[str] = []

        for attempt in range(2):
            active_response = latest_main_document_response or response
            headers = active_response.headers if active_response else {}
            status = active_response.status if active_response else None
            page_url = str(_value(page, "url", "") or "")
            response_url = (
                str(_value(active_response, "url", "") or "")
                if active_response is not None
                else ""
            )
            is_chrome_error = page_url.startswith("chrome-error://")

            try:
                if is_chrome_error or (
                    _is_http_url(page_url) and not same_hostname(url, page_url)
                ):
                    if (
                        active_response is not None
                        and _is_http_url(response_url)
                        and same_hostname(url, response_url)
                    ):
                        final_url = response_url
                        body, _ = await _async_response_body(
                            active_response,
                            "document",
                            normalize_headers(headers),
                            diagnostics,
                            max_bytes=MAX_DOCUMENT_BODY_BYTES,
                            timeout=remaining(),
                        )
                        globals_result = []
                        script_srcs = []
                    else:
                        blocked_target = blocked_redirect.get("url") or page_url
                        result = FetchResult(
                            input=target_input,
                            url=url,
                            final_url=None,
                            status=None,
                            headers={},
                            cookies={},
                            body="",
                            mode="browser",
                            error=f"blocked cross-host redirect to {blocked_target}",
                        )
                else:
                    final_url = page_url
                    raw_content = await await_with_timeout(
                        page.content(), remaining(), "browser page.content()"
                    )
                    body = _limited_document_text(str(raw_content or ""))
                    globals_result = list(
                        await await_with_timeout(
                            page.evaluate(
                                """() => Object.keys(window).filter((k) =>
                                    /React|Preact|Vue|Angular|__NEXT|__NUXT|Svelte|jQuery|webpack|Alpine|Astro|htmx|Qwik|Polymer|__remixContext|Solid|_\\$HY|_\\$PROXY|Sfjs|_rails_loaded|Joomla|jcomments|Liferay|Mage|VarienForm|SitecoreUtilities|Umbraco|UC_|Webflow/i.test(k)
                                )"""
                            ),
                            remaining(),
                            "browser page.evaluate(globals)",
                        )
                        or []
                    )
                    script_srcs = list(
                        await await_with_timeout(
                            page.evaluate(
                                """() => Array.from(document.scripts)
                                    .map((script) => script.src)
                                    .filter(Boolean)"""
                            ),
                            remaining(),
                            "browser page.evaluate(scripts)",
                        )
                        or []
                    )
                break
            except Exception as exc:
                if (
                    attempt == 0
                    and not _is_closed_error(exc)
                    and _is_navigating_error(exc)
                    and hasattr(page, "wait_for_load_state")
                ):
                    rem = remaining()
                    if rem >= MIN_SETTLE_REMAINING:
                        retry_timeout = min(rem, EXTRACT_NAV_RETRY_TIMEOUT)
                        try:
                            await page.wait_for_load_state(
                                "domcontentloaded", timeout=retry_timeout * 1000
                            )
                        except Exception as wait_exc:
                            if _is_closed_error(wait_exc):
                                raise
                            if not (
                                _is_timeout_error(wait_exc)
                                or blocked_redirect.get("url")
                            ):
                                raise
                        continue
                raise

        if result is None:
            raw_cookies = await await_with_timeout(
                context.cookies(), remaining(), "browser context.cookies()"
            )
            cookies = {
                cookie["name"]: cookie.get("value", "")
                for cookie in (raw_cookies or [])
            }
            document = make_resource(
                resource_id="document:0",
                kind="document",
                url=url,
                final_url=final_url,
                status=status,
                headers=headers,
                cookies=cookies,
                body=body or "",
            )
            resources_list = [document]
            counters: dict[str, int] = {"document": 1}
            total_resource_bytes = 0
            for observed in observed_responses:
                observed_url = str(_value(observed, "url", ""))
                observed_kind = _browser_resource_kind(observed, final_url)
                if observed is active_response or (
                    observed_kind == "document" and observed_url == final_url
                ):
                    continue
                rem = remaining()
                budget_left = MAX_TOTAL_RESOURCE_BODY_BYTES - total_resource_bytes
                read_body = rem > 0 and budget_left > 0
                resource = await _async_resource_from_browser_response(
                    _resource_id(observed_kind, counters),
                    observed,
                    document.id,
                    final_url,
                    diagnostics,
                    max_body_bytes=min(MAX_RESOURCE_BODY_BYTES, max(0, budget_left)),
                    read_body=read_body,
                    body_timeout=min(rem, RESOURCE_BODY_TIMEOUT) if read_body else None,
                )
                if resource is not None:
                    if resource.body:
                        total_resource_bytes += len(resource.body.encode("utf-8"))
                    resources_list.append(resource)
                    if diagnostics:
                        diagnostics.log(
                            3,
                            f"browser resource observed: kind={resource.kind} "
                            f"status={resource.status} url={resource.url}",
                        )
            if diagnostics:
                diagnostics.log(
                    3,
                    f"async browser fetch end: {url} status={document.status} "
                    f"final_url={document.final_url} resources={len(resources_list)}",
                )
            result = FetchResult(
                input=target_input,
                url=document.url,
                final_url=document.final_url,
                status=document.status,
                headers=document.headers,
                cookies=document.cookies,
                body=document.body,
                mode="browser",
                browser_globals=globals_result,
                script_srcs=script_srcs,
                resources=resources_list,
                primary_resource_id=document.id,
            )
    except Exception as exc:
        if _is_closed_error(exc) or (
            isinstance(exc, TimeoutError) and phase in {"setup", "extract"}
        ):
            healthy = False
        if diagnostics:
            diagnostics.exception(2, f"browser fetch failed: {url}", exc)
        error_text = (
            exception_with_traceback(exc) if include_traceback else short_exception(exc)
        )
        if blocked_redirect.get("url"):
            message = f"blocked cross-host redirect to {blocked_redirect['url']}"
            error_text = (
                exception_with_traceback(exc, message) if include_traceback else message
            )
        result = FetchResult(
            input=target_input,
            url=url,
            final_url=None,
            status=None,
            headers={},
            cookies={},
            body="",
            mode="browser",
            error=error_text,
        )
    finally:
        try:
            for task in list(pending_tasks):
                task.cancel()
            if pending_tasks:
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*list(pending_tasks), return_exceptions=True),
                        timeout=CLOSE_TIMEOUT,
                    )
                except Exception:
                    healthy = False
            if cdp is not None and hasattr(cdp, "detach"):
                try:
                    await await_with_timeout(
                        cdp.detach(), CLOSE_TIMEOUT, "browser cdp.detach()"
                    )
                except Exception:
                    pass
            if page is not None and hasattr(page, "close"):
                try:
                    await await_with_timeout(
                        page.close(), CLOSE_TIMEOUT, "browser page.close()"
                    )
                except Exception:
                    healthy = False
            extra_pages = [
                candidate
                for candidate in list(getattr(context, "pages", []))
                if id(candidate) not in initial_page_ids and candidate is not page
            ]
            for extra_page in extra_pages:
                is_closed = getattr(extra_page, "is_closed", None)
                if callable(is_closed):
                    try:
                        if is_closed():
                            continue
                    except Exception:
                        pass
                close_fn = getattr(extra_page, "close", None)
                if callable(close_fn):
                    try:
                        await await_with_timeout(
                            close_fn(), CLOSE_TIMEOUT, "browser popup page.close()"
                        )
                    except Exception:
                        healthy = False
        finally:
            observed_responses.clear()
            initial_pages.clear()

    assert result is not None
    return BrowserCaptureOutcome(fetch=result, healthy=healthy)
