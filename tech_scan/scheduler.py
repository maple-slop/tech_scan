from __future__ import annotations

import argparse
import asyncio
import io
import multiprocessing
import os
from pathlib import Path
import queue
import signal
import sys
import threading
import time
import traceback
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Callable

from .cache import CacheStore
from .diagnostics import Diagnostics
from .fetchers.browser import AsyncBrowserPool
from .models import ScanResult
from .providers import build_providers
from .scanner import (
    ScanRunner,
    detect_cached_record,
    run_blocking_direct,
    scan_input,
    scan_input_async,
)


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
CACHE_DUMP_CHUNK_SIZE = 512
CACHE_DUMP_WORKER_JOIN_TIMEOUT = 1.0


@dataclass(frozen=True, slots=True)
class _DumpMessage:
    result: ScanResult | None = None
    chunk_done: bool = False
    worker_done: bool = False
    error_summary: str | None = None
    error_traceback: str | None = None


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


def _silence_stdout_broken_pipe() -> None:
    try:
        stdout_fd = sys.stdout.fileno()
    except (AttributeError, io.UnsupportedOperation, ValueError):
        return
    devnull = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull, stdout_fd)
    finally:
        os.close(devnull)


def _put_dump_message(
    result_queue: Any,
    message: _DumpMessage,
    stop_event: Any,
    *,
    force: bool = False,
) -> bool:
    while True:
        if not force and stop_event.is_set():
            return False
        try:
            result_queue.put(message, timeout=QUEUE_POLL_INTERVAL)
            return True
        except queue.Full:
            if force and stop_event.is_set():
                return False
            continue


def _cache_dump_worker(
    db_path: str,
    source_filter: str | None,
    cutoff_ts: int | None,
    providers_requested: list[str],
    provider_names: list[str],
    verbosity: int,
    work_queue: Any,
    result_queue: Any,
    stop_event: Any,
) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        providers = build_providers(providers_requested)
        diagnostics = Diagnostics(verbosity)
        with CacheStore(Path(db_path), readonly=True) as store:
            while not stop_event.is_set():
                try:
                    chunk = work_queue.get(timeout=QUEUE_POLL_INTERVAL)
                except queue.Empty:
                    continue
                if chunk is None:
                    return
                lo_rowid, hi_rowid = chunk
                for entry in store.iter_records(
                    source=source_filter,
                    min_updated_at=cutoff_ts,
                    min_rowid=lo_rowid,
                    max_rowid=hi_rowid,
                ):
                    if stop_event.is_set():
                        return
                    result = detect_cached_record(
                        entry.target,
                        entry.source,
                        entry.record,
                        providers,
                        provider_names,
                        diagnostics,
                    )
                    if not _put_dump_message(
                        result_queue,
                        _DumpMessage(result=result),
                        stop_event,
                    ):
                        return
                if not _put_dump_message(
                    result_queue,
                    _DumpMessage(chunk_done=True),
                    stop_event,
                ):
                    return
    except BaseException as exc:
        _put_dump_message(
            result_queue,
            _DumpMessage(
                error_summary=f"{type(exc).__name__}: {exc}",
                error_traceback=traceback.format_exc(),
            ),
            stop_event,
            force=True,
        )
    finally:
        if stop_event.is_set():
            result_queue.cancel_join_thread()
        else:
            _put_dump_message(
                result_queue,
                _DumpMessage(worker_done=True),
                stop_event,
                force=True,
            )


def _run_cache_dump_parallel(
    args: argparse.Namespace,
    source_filter: str | None,
    providers_requested: list[str],
    provider_names: list[str],
    print_result: ResultPrinter,
    worker_count: int,
    *,
    chunk_size: int = CACHE_DUMP_CHUNK_SIZE,
) -> int:
    with CacheStore(args.db, readonly=True) as store:
        next_rowid = store.next_rowid_after(0)
        if next_rowid is None:
            return 0

        cutoff_ts = int(time.time()) - args.cache_ttl if args.cache_ttl > 0 else None
        verbosity = int(getattr(args, "verbosity", 0))
        ctx = multiprocessing.get_context("spawn")
        work_queue = ctx.Queue()
        result_queue = ctx.Queue(maxsize=max(worker_count * 8, 16))
        stop_event = ctx.Event()
        workers = [
            ctx.Process(
                target=_cache_dump_worker,
                args=(
                    str(args.db),
                    source_filter,
                    cutoff_ts,
                    list(providers_requested),
                    list(provider_names),
                    verbosity,
                    work_queue,
                    result_queue,
                    stop_event,
                ),
                name=f"tech-scan-dump-{index}",
            )
            for index in range(worker_count)
        ]

        max_inflight = worker_count * 2
        in_flight_chunks = 0
        sentinels_sent = False
        cleaned_up = False

        def enqueue_up_to_limit() -> None:
            nonlocal next_rowid, in_flight_chunks, sentinels_sent
            while next_rowid is not None and in_flight_chunks < max_inflight:
                lo_rowid = next_rowid
                hi_rowid = lo_rowid + chunk_size - 1
                work_queue.put((lo_rowid, hi_rowid))
                in_flight_chunks += 1
                next_rowid = store.next_rowid_after(hi_rowid)
            if next_rowid is None and not sentinels_sent:
                sentinels_sent = True
                for _ in range(worker_count):
                    work_queue.put(None)

        def shutdown_workers(*, force_terminate: bool) -> None:
            nonlocal cleaned_up
            if cleaned_up:
                return
            cleaned_up = True
            stop_event.set()
            if force_terminate:
                work_queue.cancel_join_thread()
                result_queue.cancel_join_thread()
                for proc in workers:
                    if proc.is_alive():
                        proc.terminate()
            deadline = time.monotonic() + CACHE_DUMP_WORKER_JOIN_TIMEOUT
            for proc in workers:
                remaining = max(0.0, deadline - time.monotonic())
                proc.join(timeout=remaining)
                if proc.is_alive():
                    proc.kill()
                    proc.join(timeout=0.5)
            work_queue.close()
            result_queue.close()

        for proc in workers:
            proc.start()

        finished_workers = 0
        try:
            enqueue_up_to_limit()
            while finished_workers < worker_count:
                try:
                    message = result_queue.get(timeout=0.1)
                except queue.Empty:
                    crashed = next(
                        (
                            proc
                            for proc in workers
                            if proc.exitcode is not None and proc.exitcode != 0
                        ),
                        None,
                    )
                    if crashed is not None:
                        shutdown_workers(force_terminate=True)
                        raise RuntimeError(
                            f"cache dump worker exited unexpectedly with code {crashed.exitcode}"
                        )
                    if (
                        all(proc.exitcode is not None for proc in workers)
                        and result_queue.empty()
                    ):
                        shutdown_workers(force_terminate=True)
                        raise RuntimeError(
                            "cache dump workers exited before signaling completion"
                        )
                    continue

                if message.error_summary is not None:
                    shutdown_workers(force_terminate=True)
                    detail = message.error_traceback or message.error_summary
                    raise RuntimeError(f"cache dump worker failed: {detail}")
                if message.result is not None:
                    _print_ready(args, message.result, print_result)
                if message.chunk_done:
                    in_flight_chunks -= 1
                    enqueue_up_to_limit()
                if message.worker_done:
                    finished_workers += 1
        except BrokenPipeError:
            shutdown_workers(force_terminate=True)
            _silence_stdout_broken_pipe()
            return 0
        except KeyboardInterrupt:
            _log_interrupted(args)
            shutdown_workers(force_terminate=True)
            return 130
        except BaseException:
            shutdown_workers(force_terminate=True)
            raise

        shutdown_workers(force_terminate=False)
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
    concurrency = max(1, int(getattr(args, "concurrency", 1)))
    if concurrency > 1:
        return _run_cache_dump_parallel(
            args,
            source_filter,
            providers_requested,
            provider_names,
            print_result,
            concurrency,
        )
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
        _silence_stdout_broken_pipe()
        return 0
    except KeyboardInterrupt:
        _log_interrupted(args)
        return 130
    return 0
