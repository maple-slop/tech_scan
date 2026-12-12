from __future__ import annotations

import argparse
import asyncio
import queue
import threading
import time
from typing import Any, Awaitable, Callable

from .cache import CacheRecord
from .diagnostics import Diagnostics
from .fetchers.auto import (
    browser_fallback_reason,
    has_useful_response,
    is_cdn_waf_fallback_reason,
)
from .fetch_pipeline import FetchExecutor
from .fetchers.browser import AsyncBrowserPool
from .models import (
    CacheInfo,
    FetchObservation,
    Observation,
    ResolvedObservation,
    ScanResult,
    TechnologyResult,
)
from .normalize import expand_targets
from .observations import (
    browser_fallback_failed_observation,
    cached_auto_fallback_skipped_observation,
    collect_header_observations,
)
from .providers.base import Provider
from .providers import build_providers, merge_findings
from .providers.signals import DetectionSignals


BlockingRunner = Callable[..., Awaitable[Any]]
ResultEmitter = Callable[[ScanResult], None]


async def run_blocking_in_thread(
    func: Callable[..., Any], *args: Any, **kwargs: Any
) -> Any:
    result_queue: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)

    def run() -> None:
        try:
            result = func(*args, **kwargs)
        except BaseException as exc:
            result_queue.put((False, exc))
        else:
            result_queue.put((True, result))

    thread = threading.Thread(
        target=run,
        name=f"tech-scan-blocking-{getattr(func, '__name__', 'call')}",
        daemon=True,
    )
    thread.start()
    # Avoid asyncio's default executor path; threaded DNS can strand its Future in
    # restricted runtimes even after the worker returns.
    while True:
        try:
            ok, value = result_queue.get_nowait()
        except queue.Empty:
            await asyncio.sleep(0.01)
            continue
        if ok:
            return value
        raise value


async def run_blocking_direct(
    func: Callable[..., Any], *args: Any, **kwargs: Any
) -> Any:
    return func(*args, **kwargs)


def detect_cached_record(
    target: str,
    source: str,
    record: CacheRecord,
    providers: list[Provider],
    provider_names: list[str],
    diagnostics: Diagnostics,
) -> ScanResult:
    fetch = record.observation
    if not fetch.error:
        findings = []
        provider_started = time.perf_counter()
        signals = DetectionSignals.from_fetch(fetch)
        for provider in providers:
            findings.extend(provider.detect_with_signals(fetch, signals))
        diagnostics.log(
            3,
            f"providers complete: target={target} mode={source} "
            f"providers={len(providers)} findings={len(findings)} "
            f"elapsed={time.perf_counter() - provider_started:.3f}s",
        )
    else:
        findings = []
    merged = merge_findings(findings)
    observations = collect_header_observations(fetch, merged)
    return ScanResult(
        input=target,
        url=fetch.url,
        final_url=fetch.final_url,
        status=fetch.status,
        scan_mode="cache-dump",
        fetch_mode=source,
        providers=list(provider_names),
        cache=CacheInfo(
            policy="dump",
            lookup="hit",
            write="not_attempted",
            created_at=record.created_at,
            updated_at=record.updated_at,
        ),
        observations=observations,
        technologies=[TechnologyResult.from_finding(finding) for finding in merged],
        error=fetch.error,
    )


class ScanRunner:
    def __init__(
        self,
        args: argparse.Namespace,
        providers_requested: list[str],
        provider_names: list[str],
        browser_session: AsyncBrowserPool | None = None,
        run_blocking: BlockingRunner = run_blocking_in_thread,
        providers: list[Provider] | None = None,
    ):
        self.args = args
        self.providers_requested = providers_requested
        self.provider_names = provider_names
        self.diagnostics = getattr(args, "_diagnostics", None) or Diagnostics(
            getattr(args, "verbosity", 0)
        )
        if not hasattr(self.args, "cache"):
            self.args.cache = (
                "refresh" if getattr(self.args, "refresh", False) else "use"
            )
        self.providers = (
            providers if providers is not None else build_providers(providers_requested)
        )
        self.fetch_executor = FetchExecutor(
            args,
            browser_session,
            run_blocking,
            self.diagnostics,
        )

    async def scan_input_async(
        self,
        raw_target: str,
        emit_result: ResultEmitter | None = None,
    ) -> list[ScanResult]:
        raw_target = raw_target.strip()
        try:
            candidates = expand_targets(raw_target)
        except ValueError as exc:
            self.diagnostics.log(
                0,
                f"warning: skipping invalid target {raw_target!r}: {exc}",
            )
            return []

        results = []
        for candidate in candidates:
            result = await self.scan_target_async(candidate.input, candidate.url)
            if result is None:
                continue
            results.append(result)
            if emit_result:
                emit_result(result)
        return results

    async def scan_target_async(
        self, raw_target: str, target: str
    ) -> ScanResult | None:
        findings = []
        resolved: ResolvedObservation | None = None
        auto_observations: list[Observation] = []
        cache_policy = getattr(self.args, "cache", "use")
        skip_cached = bool(getattr(self.args, "skip_cached", False))

        if cache_policy == "only":
            sources = (
                ["requests", "browser"]
                if self.args.mode == "auto"
                else [self.args.mode]
            )
            if skip_cached:
                for source in sources:
                    if self.fetch_executor.has_cached(source, target):
                        self.diagnostics.log(
                            3,
                            f"cache skip: target={target} source={source}",
                        )
                        return None
            resolved = self.fetch_executor.select_cache_only(
                raw_target, target, sources
            )
            if skip_cached and resolved.cache.lookup == "hit":
                self.diagnostics.log(
                    3,
                    f"cache skip: target={target} source={resolved.fetch_mode}",
                )
                return None
            findings = self._detect(
                resolved.observation, resolved.fetch_mode or "cache-only", target
            )
        elif self.args.mode in {"requests", "auto"}:
            if (
                skip_cached
                and cache_policy == "use"
                and self.fetch_executor.has_cached("requests", target)
            ):
                self.diagnostics.log(
                    3,
                    f"cache skip: target={target} source=requests",
                )
                return None
            resolved = await self.fetch_executor.resolve(
                "requests",
                raw_target,
                target,
            )
            if skip_cached and resolved.cache.lookup == "hit":
                self.diagnostics.log(
                    3,
                    f"cache skip: target={target} source=requests",
                )
                return None
            findings = self._detect(resolved.observation, "requests", target)
        elif self.args.mode == "browser":
            if (
                skip_cached
                and cache_policy == "use"
                and self.fetch_executor.has_cached("browser", target)
            ):
                self.diagnostics.log(
                    3,
                    f"cache skip: target={target} source=browser",
                )
                return None

        fallback_reason = self._fallback_reason(
            resolved.observation if resolved else None, len(findings)
        )
        if self._should_run_browser(fallback_reason):
            if fallback_reason:
                self.diagnostics.log(
                    1,
                    f"auto switching fetcher: target={target} from=requests to=browser "
                    f"reason={fallback_reason}",
                )
            browser_resolved = await self._browser_fallback_resolve(
                raw_target,
                target,
                fallback_reason,
                resolved,
                auto_observations,
            )
            if browser_resolved is not None and not browser_resolved.observation.error:
                if skip_cached and browser_resolved.cache.lookup == "hit":
                    self.diagnostics.log(
                        3,
                        f"cache skip: target={target} source=browser",
                    )
                    return None
                resolved = browser_resolved
                findings = self._detect(resolved.observation, "browser", target)
            elif browser_resolved is not None and resolved is None:
                if skip_cached and browser_resolved.cache.lookup == "hit":
                    self.diagnostics.log(
                        3,
                        f"cache skip: target={target} source=browser",
                    )
                    return None
                resolved = browser_resolved
            if (
                browser_resolved is not None
                and self._should_warn_browser_fallback_failed(
                    fallback_reason,
                    browser_resolved.observation,
                )
            ):
                auto_observations.append(
                    browser_fallback_failed_observation(
                        fallback_reason,
                        browser_resolved.observation,
                    )
                )

        assert resolved is not None
        fetch = resolved.observation
        merged = merge_findings(findings)
        observations = collect_header_observations(fetch, merged)
        observations.extend(auto_observations)
        return ScanResult(
            input=raw_target,
            url=fetch.url,
            final_url=fetch.final_url,
            status=fetch.status,
            scan_mode=self.args.mode,
            fetch_mode=resolved.fetch_mode,
            providers=list(self.provider_names),
            cache=resolved.cache,
            observations=observations,
            technologies=[TechnologyResult.from_finding(finding) for finding in merged],
            error=fetch.error,
        )

    def scan_cached_record(
        self,
        target: str,
        source: str,
        record: CacheRecord,
    ) -> ScanResult:
        return detect_cached_record(
            target,
            source,
            record,
            self.providers,
            self.provider_names,
            self.diagnostics,
        )

    def _fallback_reason(
        self, fetch: FetchObservation | None, findings_count: int
    ) -> str | None:
        if self.args.mode != "auto" or fetch is None:
            return None
        if str(fetch.error or "").startswith("sanity check failed:"):
            return None
        return browser_fallback_reason(fetch, findings_count)

    def _should_run_browser(self, fallback_reason: str | None) -> bool:
        return self.args.mode == "browser" or (
            self.args.mode == "auto" and fallback_reason is not None
        )

    def _should_warn_browser_fallback_failed(
        self,
        fallback_reason: str | None,
        browser_fetch: FetchObservation,
    ) -> bool:
        return (
            self.args.mode == "auto"
            and fallback_reason is not None
            and is_cdn_waf_fallback_reason(fallback_reason)
            and (
                browser_fetch.error is not None
                or not has_useful_response(browser_fetch)
            )
        )

    def _detect(self, fetch: FetchResult, mode: str, target: str):
        findings = []
        provider_started = time.perf_counter()
        signals = DetectionSignals.from_fetch(fetch)
        for provider in self.providers:
            findings.extend(provider.detect_with_signals(fetch, signals))
        self.diagnostics.log(
            3,
            f"providers complete: target={target} mode={mode} "
            f"providers={len(self.providers)} findings={len(findings)} "
            f"elapsed={time.perf_counter() - provider_started:.3f}s",
        )
        return findings

    async def _browser_fallback_resolve(
        self,
        raw_target: str,
        target: str,
        fallback_reason: str | None,
        requests_resolved: ResolvedObservation | None,
        auto_observations: list[Observation],
    ) -> ResolvedObservation | None:
        if (
            self.args.mode == "auto"
            and requests_resolved is not None
            and not requests_resolved.network_used
            and requests_resolved.cache.lookup == "hit"
        ):
            cached_browser = self.fetch_executor.get_cached("browser", target)
            if cached_browser is not None:
                self.diagnostics.log(
                    1,
                    f"auto using cached browser fallback: target={target} reason={fallback_reason}",
                )
                return cached_browser
            assert fallback_reason is not None
            self.diagnostics.log(
                1,
                f"auto skipped live browser fallback: target={target} "
                f"reason={fallback_reason} requests_cached=true browser_cache=miss",
            )
            auto_observations.append(
                cached_auto_fallback_skipped_observation(fallback_reason)
            )
            return None

        sanity_already_passed = bool(
            self.args.mode == "auto"
            and requests_resolved is not None
            and requests_resolved.network_used
            and requests_resolved.observation.primary_resource.kind != "sanity"
        )
        return await self.fetch_executor.resolve(
            "browser",
            raw_target,
            target,
            skip_sanity=sanity_already_passed,
        )


def scan_target(
    raw_target: str,
    target: str,
    args: argparse.Namespace,
    providers_requested: list[str],
    provider_names: list[str],
    browser_session: AsyncBrowserPool | None = None,
    providers: list[Provider] | None = None,
) -> ScanResult | None:
    return asyncio.run(
        ScanRunner(
            args,
            providers_requested,
            provider_names,
            browser_session,
            run_blocking_direct,
            providers,
        ).scan_target_async(raw_target, target)
    )


def scan_input(
    raw_target: str,
    args: argparse.Namespace,
    providers_requested: list[str],
    provider_names: list[str],
    browser_session: AsyncBrowserPool | None = None,
    emit_result: ResultEmitter | None = None,
    providers: list[Provider] | None = None,
) -> list[ScanResult]:
    return asyncio.run(
        ScanRunner(
            args,
            providers_requested,
            provider_names,
            browser_session,
            run_blocking_direct,
            providers,
        ).scan_input_async(raw_target, emit_result)
    )


async def scan_input_async(
    raw_target: str,
    args: argparse.Namespace,
    providers_requested: list[str],
    provider_names: list[str],
    browser_session: AsyncBrowserPool | None = None,
    emit_result: ResultEmitter | None = None,
    providers: list[Provider] | None = None,
) -> list[ScanResult]:
    return await ScanRunner(
        args,
        providers_requested,
        provider_names,
        browser_session,
        providers=providers,
    ).scan_input_async(raw_target, emit_result)
