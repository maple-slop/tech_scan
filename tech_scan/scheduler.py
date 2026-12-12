from __future__ import annotations

import argparse
import asyncio
import io
import os
import queue
import sys
import threading
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Callable

from .cache import CacheStore
from .fetchers.browser import AsyncBrowserPool
from .models import ScanResult
from .providers import build_providers
from .scanner import ScanRunner, run_blocking_direct, scan_input, scan_input_async


SchedulerResult = ScanResult | Mapping[str, Any]
ResultPrinter = Callable[[SchedulerResult], None]


@dataclass(frozen=True)
class WorkerMessage:
    error: BaseException | None = None
    result: SchedulerResult | None = None
    worker_done: bool = False


@dataclass(frozen=True)
class _FeedError:
    exc: BaseException


_STREAM_END = object()
REQUEST_WORKER_JOIN_TIMEOUT = 0.2
QUEUE_POLL_INTERVAL = 0.05


def _log_interrupted(args: argparse.Namespace) -> None:
    diagnostics = getattr(args, "_diagnostics", None)
    if diagnostics and not getattr(args, "_interrupted_logged", False):
        args._interrupted_logged = True
        diagnostics.log(1, "scan interrupted; cancelling pending work")


def _print_ready(
    args: argparse.Namespace, result: SchedulerResult, print_result: ResultPrinter
) -> None:
    diagnostics = getattr(args, "_diagnostics", None)
    if diagnostics and diagnostics.enabled(3):
        if isinstance(result, ScanResult):
            url = result.url
            cache_lookup = result.cache.lookup
            providers = result.providers
        else:
            cache = result.get("cache") or {}
            url = result.get("url")
            cache_lookup = cache.get("lookup")
            providers = result.get("providers") or []
        diagnostics.log(
            3,
            f"result ready: target={url} "
            f"cache.lookup={cache_lookup} "
            f"providers={','.join(providers)}",
        )
    print_result(result)


def _is_target_sequence(targets: Iterable[str]) -> bool:
    return isinstance(targets, Sequence) and not isinstance(targets, (str, bytes))


class RequestScheduler:
    def __init__(
        self,
        targets: Iterable[str],
        args: argparse.Namespace,
        providers_requested: list[str],
        provider_names: list[str],
        print_result: ResultPrinter,
    ):
        self.args = args
        self.providers_requested = providers_requested
        self.provider_names = provider_names
        self.print_result = print_result
        self.stop_event = threading.Event()
        self._main_exiting = threading.Event()
        self._target_lock = threading.Lock()
        self._target_iter = iter(targets)
        concurrency = max(1, args.concurrency)
        self.result_queue: queue.Queue[WorkerMessage] = queue.Queue(
            maxsize=max(concurrency * 4, 32)
        )
        if _is_target_sequence(targets):
            assert isinstance(targets, Sequence)
            self.worker_count = min(concurrency, len(targets)) if targets else 0
        else:
            self.worker_count = concurrency
        self.workers = [
            threading.Thread(
                target=self._worker,
                name=f"tech-scan-request-{index}",
                daemon=True,
            )
            for index in range(self.worker_count)
        ]

    def run(self) -> int:
        if self.worker_count == 0:
            return 0
        for worker in self.workers:
            worker.start()

        finished_workers = 0
        try:
            while finished_workers < self.worker_count:
                try:
                    message = self.result_queue.get(timeout=0.1)
                except queue.Empty:
                    continue
                if message.error is not None:
                    if isinstance(message.error, KeyboardInterrupt):
                        raise message.error
                    self._request_stop()
                    self._join_workers()
                    raise message.error
                if not self.stop_event.is_set() and message.result is not None:
                    _print_ready(self.args, message.result, self.print_result)
                if message.worker_done:
                    finished_workers += 1
        except KeyboardInterrupt:
            _log_interrupted(self.args)
            self._request_stop()
            self._join_workers()
            return 130
        self._join_workers()
        return 0

    def _next_target(self) -> str | None:
        with self._target_lock:
            if self.stop_event.is_set():
                return None
            return next(self._target_iter, None)

    def _worker(self) -> None:
        providers = None
        try:
            while not self.stop_event.is_set():
                target = self._next_target()
                if target is None or self.stop_event.is_set():
                    return
                if providers is None:
                    providers = build_providers(self.providers_requested)
                scan_input(
                    target,
                    self.args,
                    self.providers_requested,
                    self.provider_names,
                    None,
                    emit_result=self._emit_result,
                    providers=providers,
                )
        except BaseException as exc:
            if isinstance(exc, KeyboardInterrupt):
                self.stop_event.set()
            self._put_message(WorkerMessage(error=exc), force=True)
        finally:
            self._put_message(WorkerMessage(worker_done=True), force=True)

    def _emit_result(self, result: SchedulerResult) -> None:
        self._put_message(WorkerMessage(result=result))

    def _put_message(self, message: WorkerMessage, force: bool = False) -> None:
        while True:
            if not force and self.stop_event.is_set():
                return
            if self._main_exiting.is_set():
                return
            try:
                self.result_queue.put(message, timeout=QUEUE_POLL_INTERVAL)
                return
            except queue.Full:
                continue

    def _request_stop(self) -> None:
        self.stop_event.set()
        self._main_exiting.set()

    def _join_workers(self) -> None:
        deadline = time.monotonic() + REQUEST_WORKER_JOIN_TIMEOUT
        for worker in self.workers:
            remaining = max(0.0, deadline - time.monotonic())
            worker.join(timeout=remaining)


def run_requests(
    targets: Iterable[str],
    args: argparse.Namespace,
    providers_requested: list[str],
    provider_names: list[str],
    print_result: ResultPrinter,
) -> int:
    return RequestScheduler(
        targets,
        args,
        providers_requested,
        provider_names,
        print_result,
    ).run()


async def run_browser_or_auto(
    targets: Iterable[str],
    args: argparse.Namespace,
    providers_requested: list[str],
    provider_names: list[str],
    print_result: ResultPrinter,
) -> int:
    concurrency = max(1, args.concurrency)
    is_sequence = _is_target_sequence(targets)
    if is_sequence:
        assert isinstance(targets, Sequence)
        if not targets:
            return 0
        worker_count = min(concurrency, len(targets))
    else:
        worker_count = concurrency

    shutdown_requested = False
    stop_reading = threading.Event()
    feeder: threading.Thread | None = None
    providers = build_providers(providers_requested)

    if is_sequence:
        target_iter = iter(targets)

        async def next_target() -> str | None:
            return next(target_iter, None)
    else:
        loop = asyncio.get_running_loop()
        buffer_size = max(worker_count * 4, 32)
        capacity = threading.Semaphore(buffer_size)
        async_queue: asyncio.Queue[object] = asyncio.Queue()

        def feed_targets() -> None:
            feed_error: BaseException | None = None
            try:
                for item in targets:
                    while not stop_reading.is_set():
                        if capacity.acquire(timeout=QUEUE_POLL_INTERVAL):
                            break
                    if stop_reading.is_set():
                        return
                    try:
                        loop.call_soon_threadsafe(async_queue.put_nowait, item)
                    except RuntimeError:
                        return
            except BaseException as exc:
                feed_error = exc
            finally:
                sentinel: object = (
                    _FeedError(feed_error) if feed_error is not None else _STREAM_END
                )
                try:
                    loop.call_soon_threadsafe(async_queue.put_nowait, sentinel)
                except RuntimeError:
                    pass

        feeder = threading.Thread(
            target=feed_targets,
            name="tech-scan-target-feeder",
            daemon=True,
        )
        feeder.start()

        async def next_target() -> str | None:
            item = await async_queue.get()
            if item is _STREAM_END:
                async_queue.put_nowait(_STREAM_END)
                return None
            if isinstance(item, _FeedError):
                async_queue.put_nowait(_STREAM_END)
                raise item.exc
            capacity.release()
            assert isinstance(item, str)
            return item

    async with AsyncBrowserPool(
        args.proxy,
        args.concurrency,
        ignore_https_errors=args.insecure,
        ca_bundle=str(args.ca_bundle.resolve()) if args.ca_bundle else None,
        enable_extension=not getattr(args, "no_browser_extension", False),
        diagnostics=args._diagnostics,
        include_traceback=args.verbosity >= 2,
    ) as browser_pool:

        async def worker() -> None:
            nonlocal shutdown_requested
            try:
                while not shutdown_requested:
                    target = await next_target()
                    if target is None or shutdown_requested:
                        return
                    args._diagnostics.log(3, f"async scan start: target={target}")
                    await scan_input_async(
                        target,
                        args,
                        providers_requested,
                        provider_names,
                        browser_pool,
                        emit_result=lambda result: (
                            None
                            if shutdown_requested
                            else _print_ready(args, result, print_result)
                        ),
                        providers=providers,
                    )
                    args._diagnostics.log(3, f"async scan end: target={target}")
            except BaseException:
                shutdown_requested = True
                stop_reading.set()
                raise

        workers = [asyncio.create_task(worker()) for _ in range(worker_count)]
        try:
            for done in asyncio.as_completed(workers):
                await done
        except (asyncio.CancelledError, KeyboardInterrupt):
            shutdown_requested = True
            stop_reading.set()
            _log_interrupted(args)
            for task in workers:
                task.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            return 130
        except BaseException:
            shutdown_requested = True
            stop_reading.set()
            for task in workers:
                task.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            raise
        finally:
            stop_reading.set()

    if feeder is not None:
        feeder.join(timeout=1.0)
    return 0


def run_cache_dump(
    args: argparse.Namespace,
    providers_requested: list[str],
    provider_names: list[str],
    print_result: ResultPrinter,
) -> int:
    if not args.db.exists():
        return 0
    mode = getattr(args, "mode", "all")
    source_filter = None if mode == "all" else mode
    runner: ScanRunner | None = None
    try:
        with CacheStore(args.db, readonly=True) as store:
            for entry in store.iter_records(source=source_filter, ttl=args.cache_ttl):
                if runner is None:
                    providers = build_providers(providers_requested)
                    runner = ScanRunner(
                        args,
                        providers_requested,
                        provider_names,
                        run_blocking=run_blocking_direct,
                        providers=providers,
                    )
                result = runner.scan_cached_record(
                    entry.target, entry.source, entry.record
                )
                _print_ready(args, result, print_result)
    except BrokenPipeError:
        try:
            stdout_fd = sys.stdout.fileno()
        except (AttributeError, io.UnsupportedOperation, ValueError):
            return 0
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, stdout_fd)
        finally:
            os.close(devnull)
        return 0
    except KeyboardInterrupt:
        _log_interrupted(args)
        return 130
    return 0
