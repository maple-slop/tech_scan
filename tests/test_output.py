import asyncio
import io
import json
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tech_scan.cache import CacheStore
from tech_scan.cli import main, parse_args, resolve_provider_names
from tech_scan.models import Evidence, FetchResult, ScanResult
from tech_scan.output import (
    confidence_color,
    evidence_color,
    format_evidence,
    format_human,
    format_jsonl,
    origin_display_url,
)
from tech_scan.sanity import SanityResult


RESULT_JSON = {
    "input": "example.com",
    "url": "https://example.com",
    "final_url": "https://example.com",
    "status": 200,
    "scan_mode": "requests",
    "fetch_mode": "requests",
    "providers": ["builtin"],
    "cache": {
        "policy": "use",
        "lookup": "hit",
        "write": "not_attempted",
        "reason": None,
        "created_at": 1710000000,
        "updated_at": 1710000100,
    },
    "observations": [],
    "technologies": [
        {
            "name": "Apache",
            "dimension": "cdn_waf_server",
            "provider": "builtin",
            "confidence": 90,
            "evidence": [{"source": "header", "detail": "Server: Apache"}],
        }
    ],
    "error": None,
}

RESULT = ScanResult.from_json(RESULT_JSON)


class OutputTests(unittest.TestCase):
    def wait_for_stdout_lines(self, stdout, count, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            lines = stdout.getvalue().splitlines()
            if len(lines) >= count:
                return lines
            time.sleep(0.001)
        return stdout.getvalue().splitlines()

    def test_jsonl_format_matches_sorted_json_dump(self):
        self.assertEqual(
            format_jsonl(RESULT), json.dumps(RESULT.to_json(), sort_keys=True)
        )

    def test_human_format_includes_all_top_level_fields(self):
        output = format_human(RESULT, color=False)

        self.assertIn("input: example.com", output)
        self.assertIn("url: https://example.com", output)
        self.assertIn("final_url: https://example.com", output)
        self.assertIn("status: 200", output)
        self.assertIn("scan_mode: requests", output)
        self.assertIn("fetch_mode: requests", output)
        self.assertIn("providers: builtin", output)
        self.assertIn("cache:", output)
        self.assertIn("policy: use", output)
        self.assertIn("lookup: hit", output)
        self.assertIn("write: not_attempted", output)
        self.assertIn("reason: None", output)
        self.assertIn("created_at: 1710000000", output)
        self.assertIn("updated_at: 1710000100", output)
        self.assertIn("error: None", output)
        self.assertIn("observations: none", output)

    def test_human_format_includes_full_technology_information(self):
        output = format_human(RESULT, color=False)

        self.assertIn("Apache", output)
        self.assertIn("dimension=cdn_waf_server", output)
        self.assertIn("provider=builtin", output)
        self.assertIn("confidence=90", output)
        self.assertIn("evidence: header: Server: Apache", output)

    def test_human_format_color_can_be_enabled(self):
        output = format_human(RESULT, color=True)

        self.assertIn("\033[", output)

    def test_human_format_reports_no_technologies(self):
        result = RESULT.to_json()
        result["technologies"] = []

        self.assertIn("technologies: none", format_human(result, color=False))

    def test_human_format_includes_raw_observations(self):
        result = RESULT.to_json()
        result["observations"] = [
            {"kind": "header", "name": "Server", "value": "WeirdServer/9.9"},
            {"kind": "header", "name": "X-Powered-By", "value": "SomethingCustom"},
        ]

        output = format_human(result, color=False)

        self.assertIn("observations:", output)
        self.assertIn("header: Server: WeirdServer/9.9", output)
        self.assertIn("header: X-Powered-By: SomethingCustom", output)

    def test_ca_bundle_defaults_from_known_environment_variables(self):
        with patch.dict(
            "os.environ",
            {
                "REQUESTS_CA_BUNDLE": "/tmp/requests-ca.pem",
                "CURL_CA_BUNDLE": "/tmp/curl-ca.pem",
                "SSL_CERT_FILE": "/tmp/ssl-ca.pem",
            },
            clear=True,
        ):
            self.assertEqual(
                str(parse_args(["scan"]).ca_bundle), "/tmp/requests-ca.pem"
            )

        with patch.dict(
            "os.environ",
            {"CURL_CA_BUNDLE": "/tmp/curl-ca.pem", "SSL_CERT_FILE": "/tmp/ssl-ca.pem"},
            clear=True,
        ):
            self.assertEqual(str(parse_args(["scan"]).ca_bundle), "/tmp/curl-ca.pem")

        with patch.dict("os.environ", {"SSL_CERT_FILE": "/tmp/ssl-ca.pem"}, clear=True):
            self.assertEqual(str(parse_args(["scan"]).ca_bundle), "/tmp/ssl-ca.pem")

    def test_main_rejects_conflicting_tls_options(self):
        with TemporaryDirectory() as tmpdir:
            ca_bundle = Path(tmpdir) / "ca.pem"
            ca_bundle.write_text("ca", encoding="utf-8")
            args = ["scan", "--ca-bundle", str(ca_bundle), "--insecure"]

            stderr = io.StringIO()
            with patch("sys.stdin", io.StringIO("")):
                with patch("sys.stderr", stderr):
                    self.assertEqual(main(args), 2)

        self.assertIn("cannot be used", stderr.getvalue())

    def test_main_rejects_missing_ca_bundle(self):
        with TemporaryDirectory() as tmpdir:
            args = ["scan", "--ca-bundle", str(Path(tmpdir) / "missing.pem")]

            stderr = io.StringIO()
            with patch("sys.stdin", io.StringIO("")):
                with patch("sys.stderr", stderr):
                    self.assertEqual(main(args), 2)

        self.assertIn("does not exist", stderr.getvalue())

    def test_all_provider_names_include_wappalyzergo_by_default(self):
        self.assertEqual(
            resolve_provider_names(["all"]),
            ["builtin", "wappalyzergo"],
        )

    def test_wappalyzergo_command_flag_is_removed(self):
        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            with self.assertRaises(SystemExit) as raised:
                parse_args(["scan", "--wappalyzergo-cmd", "unused"])

        self.assertEqual(raised.exception.code, 2)
        self.assertIn("unrecognized arguments: --wappalyzergo-cmd", stderr.getvalue())

    def test_wappalyzer_json_provider_flags_are_removed(self):
        for args in [
            ["scan", "--provider", "wappalyzer_json"],
            ["scan", "--wappalyzer-data", "fingerprints_data.json"],
        ]:
            with self.subTest(args=args):
                stderr = io.StringIO()
                with patch("sys.stderr", stderr):
                    with self.assertRaises(SystemExit) as raised:
                        parse_args(args)

                self.assertEqual(raised.exception.code, 2)

    def test_no_browser_extension_flag(self):
        self.assertTrue(parse_args(["scan"]).no_browser_extension is False)
        self.assertTrue(
            parse_args(["scan", "--no-browser-extension"]).no_browser_extension
        )

    def test_verbosity_flag(self):
        self.assertEqual(parse_args(["scan"]).verbosity, 0)
        for level in range(4):
            self.assertEqual(
                parse_args(["scan", "--verbosity", str(level)]).verbosity, level
            )
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                parse_args(["scan", "--verbosity", "4"])

    def test_sanity_timeout_flag(self):
        self.assertEqual(parse_args(["scan"]).sanity_timeout, 1.0)
        self.assertEqual(
            parse_args(["scan", "--sanity-timeout", "0.25"]).sanity_timeout, 0.25
        )

    def test_default_timeout_is_ten_seconds(self):
        self.assertEqual(parse_args(["scan"]).timeout, 10)
        self.assertEqual(parse_args(["scan", "--timeout", "2.5"]).timeout, 2.5)

    def test_null_mode_is_rejected_and_cache_only_is_accepted(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                parse_args(["scan", "--mode", "null"])
        self.assertEqual(parse_args(["scan", "--cache", "only"]).cache, "only")

    def test_cache_policy_flag(self):
        self.assertEqual(parse_args(["scan"]).cache, "use")
        for policy in ["use", "refresh", "only", "off"]:
            self.assertEqual(parse_args(["scan", "--cache", policy]).cache, policy)
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                parse_args(["scan", "--cache", "invalid"])
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                parse_args(["scan", "--refresh"])

    def test_skip_cached_flag(self):
        self.assertFalse(parse_args(["scan"]).skip_cached)
        self.assertTrue(parse_args(["scan", "--skip-cached"]).skip_cached)
        for policy in ["use", "refresh", "only", "off"]:
            parsed = parse_args(["scan", "--cache", policy, "--skip-cached"])
            self.assertEqual(parsed.cache, policy)
            self.assertTrue(parsed.skip_cached)

    def test_subcommand_is_required(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as raised:
                parse_args([])
        self.assertEqual(raised.exception.code, 2)

    def test_cache_dump_enumerates_all_rows_without_reading_stdin(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            with CacheStore(db) as store:
                store.set(
                    "https://a.example",
                    "requests",
                    None,
                    FetchResult(
                        input="https://a.example",
                        url="https://a.example",
                        final_url="https://a.example/",
                        status=200,
                        headers={"server": "nginx"},
                        cookies={},
                        body="<html>a</html>",
                        mode="requests",
                    ),
                    "default",
                )
                store.set(
                    "https://b.example",
                    "browser",
                    "http://127.0.0.1:8080",
                    FetchResult(
                        input="https://b.example",
                        url="https://b.example",
                        final_url="https://b.example/",
                        status=200,
                        headers={
                            "server": "Microsoft-IIS/10.0",
                            "x-powered-by": "ASP.NET",
                        },
                        cookies={},
                        body="<html>b</html>",
                        mode="browser",
                    ),
                    "insecure|extension:none",
                )

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = main(
                    [
                        "cache",
                        "dump",
                        "--db",
                        str(db),
                        "--output",
                        "jsonl",
                        "--provider",
                        "builtin",
                    ]
                )

            self.assertEqual(exit_code, 0)
            records = [json.loads(line) for line in stdout.getvalue().splitlines()]
            self.assertEqual(len(records), 2)
            by_url = {record["url"]: record for record in records}
            self.assertEqual(by_url["https://a.example"]["scan_mode"], "cache-dump")
            self.assertEqual(by_url["https://a.example"]["fetch_mode"], "requests")
            self.assertEqual(by_url["https://a.example"]["cache"]["policy"], "dump")
            self.assertEqual(by_url["https://a.example"]["cache"]["lookup"], "hit")
            self.assertEqual(
                [tech["name"] for tech in by_url["https://a.example"]["technologies"]],
                ["nginx"],
            )
            self.assertEqual(by_url["https://b.example"]["fetch_mode"], "browser")
            self.assertEqual(
                {tech["name"] for tech in by_url["https://b.example"]["technologies"]},
                {"ASP.NET", "Microsoft IIS"},
            )

            browser_stdout = io.StringIO()
            with redirect_stdout(browser_stdout):
                exit_code = main(
                    [
                        "cache",
                        "dump",
                        "--db",
                        str(db),
                        "--mode",
                        "browser",
                        "--output",
                        "jsonl",
                    ]
                )
            self.assertEqual(exit_code, 0)
            browser_records = [
                json.loads(line) for line in browser_stdout.getvalue().splitlines()
            ]
            self.assertEqual(
                [record["url"] for record in browser_records], ["https://b.example"]
            )

    def test_cache_dump_missing_db_exits_cleanly_without_creating_db(self):
        with TemporaryDirectory() as tmpdir:
            missing_db = Path(tmpdir) / "missing.db"
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = main(
                    ["cache", "dump", "--db", str(missing_db), "--output", "jsonl"]
                )

            self.assertEqual(exit_code, 0)
            self.assertEqual(stdout.getvalue(), "")
            self.assertFalse(missing_db.exists())

    def test_cache_dump_empty_db_file_exits_cleanly_without_modifying_file(self):
        with TemporaryDirectory() as tmpdir:
            empty_db = Path(tmpdir) / "empty.db"
            empty_db.touch()
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = main(
                    ["cache", "dump", "--db", str(empty_db), "--output", "jsonl"]
                )

            self.assertEqual(exit_code, 0)
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(empty_db.stat().st_size, 0)

    def test_cache_dump_broken_pipe_under_stringio_stdout_exits_zero(self):
        from tech_scan.diagnostics import Diagnostics
        from tech_scan.scheduler import run_cache_dump

        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            with CacheStore(db) as store:
                store.set(
                    "https://a.example",
                    "requests",
                    None,
                    FetchResult(
                        input="https://a.example",
                        url="https://a.example",
                        final_url="https://a.example/",
                        status=200,
                        headers={"server": "nginx"},
                        cookies={},
                        body="<html>a</html>",
                        mode="requests",
                    ),
                    "default",
                )

            args = parse_args(["cache", "dump", "--db", str(db), "--output", "jsonl"])
            args._diagnostics = Diagnostics(0)

            def raise_broken_pipe(_result):
                raise BrokenPipeError("broken pipe")

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = run_cache_dump(
                    args, ["builtin"], ["builtin"], raise_broken_pipe
                )

            self.assertEqual(exit_code, 0)

    def test_print_ready_avoids_to_json_on_scan_result(self):
        from tech_scan.diagnostics import Diagnostics
        from tech_scan.models import CacheInfo, ScanResult
        from tech_scan.scheduler import _print_ready

        result = ScanResult(
            input="https://a.example",
            url="https://a.example",
            final_url="https://a.example/",
            status=200,
            scan_mode="cache-dump",
            fetch_mode="requests",
            providers=["builtin"],
            cache=CacheInfo(policy="dump", lookup="hit", write="not_attempted"),
            observations=[],
            technologies=[],
            error=None,
        )
        printed = []
        stderr = io.StringIO()
        args = parse_args(["cache", "dump", "--output", "jsonl"])
        args._diagnostics = Diagnostics(0, stream=stderr)

        with patch.object(
            ScanResult,
            "to_json",
            side_effect=AssertionError("should not call to_json in _print_ready"),
        ):
            _print_ready(args, result, printed.append)
            args._diagnostics = Diagnostics(3, stream=stderr)
            _print_ready(args, result, printed.append)

        self.assertEqual(len(printed), 2)
        self.assertIn(
            "result ready: target=https://a.example cache.lookup=hit providers=builtin",
            stderr.getvalue(),
        )

    def test_cache_dump_invalid_concurrency_exits_two(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            exit_code = main(["cache", "dump", "--concurrency", "0"])
        self.assertEqual(exit_code, 2)
        self.assertIn("--concurrency must be >= 1", stderr.getvalue())

    def test_cache_dump_parallel_matches_serial_across_filters_and_gaps(self):
        import time

        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            with CacheStore(db) as store:
                entries = [
                    (
                        "https://a.example",
                        "requests",
                        FetchResult(
                            input="https://a.example",
                            url="https://a.example",
                            final_url="https://a.example/",
                            status=200,
                            headers={"server": "nginx"},
                            cookies={},
                            body="<html><div data-reactroot></div></html>",
                            mode="requests",
                        ),
                    ),
                    (
                        "https://b.example",
                        "browser",
                        FetchResult(
                            input="https://b.example",
                            url="https://b.example",
                            final_url="https://b.example/",
                            status=200,
                            headers={"server": "Microsoft-IIS/10.0"},
                            cookies={},
                            body="<html>b</html>",
                            mode="browser",
                        ),
                    ),
                    (
                        "https://err.example",
                        "requests",
                        FetchResult(
                            input="https://err.example",
                            url="https://err.example",
                            final_url=None,
                            status=None,
                            headers={},
                            cookies={},
                            body="",
                            mode="requests",
                            error="sanity check failed: no open port",
                        ),
                    ),
                    (
                        "https://stale.example",
                        "requests",
                        FetchResult(
                            input="https://stale.example",
                            url="https://stale.example",
                            final_url="https://stale.example/",
                            status=200,
                            headers={"server": "Apache"},
                            cookies={},
                            body="<html>stale</html>",
                            mode="requests",
                        ),
                    ),
                ]
                for target, source, fetch in entries:
                    store.set(target, source, None, fetch, "default")
                store.conn.execute(
                    "UPDATE fetch_records SET updated_at = ? WHERE target = ?",
                    (int(time.time()) - 500, "https://stale.example"),
                )
                # Shift last rowid far out to exercise gap skipping across chunks
                store.conn.execute(
                    "UPDATE fetch_records SET rowid = 2000 WHERE target = ?",
                    ("https://stale.example",),
                )
                store.conn.commit()

            for extra_args in (
                ["--provider", "builtin", "--output", "jsonl"],
                ["--provider", "all", "--output", "jsonl"],
                ["--mode", "browser", "--output", "jsonl"],
                ["--cache-ttl", "60", "--output", "jsonl"],
            ):
                serial_out = io.StringIO()
                parallel_out = io.StringIO()
                with redirect_stdout(serial_out):
                    rc1 = main(
                        [
                            "cache",
                            "dump",
                            "--db",
                            str(db),
                            "--concurrency",
                            "1",
                            *extra_args,
                        ]
                    )
                with redirect_stdout(parallel_out):
                    rc2 = main(
                        [
                            "cache",
                            "dump",
                            "--db",
                            str(db),
                            "--concurrency",
                            "2",
                            *extra_args,
                        ]
                    )
                self.assertEqual(rc1, 0)
                self.assertEqual(rc2, 0)
                self.assertEqual(
                    sorted(serial_out.getvalue().splitlines()),
                    sorted(parallel_out.getvalue().splitlines()),
                )

            # Human output parity (split by blank-line blocks)
            serial_human = io.StringIO()
            parallel_human = io.StringIO()
            with redirect_stdout(serial_human):
                self.assertEqual(
                    main(["cache", "dump", "--db", str(db), "--concurrency", "1"]),
                    0,
                )
            with redirect_stdout(parallel_human):
                self.assertEqual(
                    main(["cache", "dump", "--db", str(db), "--concurrency", "2"]),
                    0,
                )
            self.assertEqual(
                sorted(
                    b.strip()
                    for b in serial_human.getvalue().split("\n\n")
                    if b.strip()
                ),
                sorted(
                    b.strip()
                    for b in parallel_human.getvalue().split("\n\n")
                    if b.strip()
                ),
            )

    def test_cache_dump_parallel_handles_empty_and_single_row_db(self):
        with TemporaryDirectory() as tmpdir:
            empty_db = Path(tmpdir) / "empty.db"
            empty_db.touch()
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main(
                    [
                        "cache",
                        "dump",
                        "--db",
                        str(empty_db),
                        "--concurrency",
                        "2",
                        "--output",
                        "jsonl",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(out.getvalue(), "")

            single_db = Path(tmpdir) / "single.db"
            with CacheStore(single_db) as store:
                store.set(
                    "https://only.example",
                    "requests",
                    None,
                    FetchResult(
                        input="https://only.example",
                        url="https://only.example",
                        final_url="https://only.example/",
                        status=200,
                        headers={"server": "nginx"},
                        cookies={},
                        body="<html>only</html>",
                        mode="requests",
                    ),
                    "default",
                )
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main(
                    [
                        "cache",
                        "dump",
                        "--db",
                        str(single_db),
                        "--concurrency",
                        "3",
                        "--output",
                        "jsonl",
                    ]
                )
            self.assertEqual(rc, 0)
            records = [json.loads(line) for line in out.getvalue().splitlines()]
            self.assertEqual([r["url"] for r in records], ["https://only.example"])

    def test_cache_dump_parallel_broken_pipe_and_keyboard_interrupt_exit_cleanly(self):
        from tech_scan.diagnostics import Diagnostics
        from tech_scan.scheduler import run_cache_dump

        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            with CacheStore(db) as store:
                for idx in range(4):
                    target = f"https://site-{idx}.example"
                    store.set(
                        target,
                        "requests",
                        None,
                        FetchResult(
                            input=target,
                            url=target,
                            final_url=f"{target}/",
                            status=200,
                            headers={"server": "nginx"},
                            cookies={},
                            body="<html></html>",
                            mode="requests",
                        ),
                        "default",
                    )

            args = parse_args(
                [
                    "cache",
                    "dump",
                    "--db",
                    str(db),
                    "--concurrency",
                    "2",
                    "--output",
                    "jsonl",
                ]
            )
            args._diagnostics = Diagnostics(0)

            def raise_broken_pipe(_result):
                raise BrokenPipeError("broken pipe")

            def raise_interrupt(_result):
                raise KeyboardInterrupt()

            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    run_cache_dump(args, ["builtin"], ["builtin"], raise_broken_pipe),
                    0,
                )
            self.assertEqual(
                run_cache_dump(args, ["builtin"], ["builtin"], raise_interrupt),
                130,
            )

    def test_cache_dump_parallel_unexpected_worker_exit_raises_runtime_error(self):
        import queue as py_queue
        from tech_scan.diagnostics import Diagnostics
        import tech_scan.scheduler as scheduler

        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            with CacheStore(db) as store:
                store.set(
                    "https://crash.example",
                    "requests",
                    None,
                    FetchResult(
                        input="https://crash.example",
                        url="https://crash.example",
                        final_url="https://crash.example/",
                        status=200,
                        headers={"server": "nginx"},
                        cookies={},
                        body="<html></html>",
                        mode="requests",
                    ),
                    "default",
                )

            class FakeQueue:
                def __init__(self, maxsize=0):
                    self._q = py_queue.Queue(maxsize=maxsize)

                def put(self, item, timeout=None):
                    self._q.put(item, timeout=timeout)

                def get(self, timeout=None):
                    return self._q.get(timeout=0.01)

                def empty(self):
                    return self._q.empty()

                def cancel_join_thread(self):
                    pass

                def close(self):
                    pass

            class FakeEvent:
                def __init__(self):
                    self._set = False

                def set(self):
                    self._set = True

                def is_set(self):
                    return self._set

            class CrashedProcess:
                def __init__(self, *args, **kwargs):
                    self.exitcode = None

                def start(self):
                    self.exitcode = -9

                def is_alive(self):
                    return False

                def terminate(self):
                    pass

                def kill(self):
                    pass

                def join(self, timeout=None):
                    pass

            class FakeCtx:
                Queue = FakeQueue
                Event = FakeEvent
                Process = CrashedProcess

            args = parse_args(
                [
                    "cache",
                    "dump",
                    "--db",
                    str(db),
                    "--concurrency",
                    "2",
                    "--output",
                    "jsonl",
                ]
            )
            args._diagnostics = Diagnostics(0)

            with patch.object(
                scheduler.multiprocessing, "get_context", return_value=FakeCtx()
            ):
                with self.assertRaises(RuntimeError) as raised:
                    scheduler.run_cache_dump(
                        args, ["builtin"], ["builtin"], lambda _r: None
                    )
            self.assertIn("-9", str(raised.exception))

    def test_cache_dump_parallel_verbosity_3_subprocess_diagnostics(self):
        import subprocess
        import sys

        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            with CacheStore(db) as store:
                store.set(
                    "https://diag.example",
                    "requests",
                    None,
                    FetchResult(
                        input="https://diag.example",
                        url="https://diag.example",
                        final_url="https://diag.example/",
                        status=200,
                        headers={"server": "nginx"},
                        cookies={},
                        body="<html></html>",
                        mode="requests",
                    ),
                    "default",
                )

            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "tech_scan",
                    "cache",
                    "dump",
                    "--db",
                    str(db),
                    "--concurrency",
                    "2",
                    "--verbosity",
                    "3",
                    "--output",
                    "jsonl",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            records = [json.loads(line) for line in proc.stdout.splitlines()]
            self.assertEqual([r["url"] for r in records], ["https://diag.example"])
            self.assertIn(
                "providers complete: target=https://diag.example", proc.stderr
            )
            self.assertIn("result ready: target=https://diag.example", proc.stderr)

    def test_cache_dump_streams_results_one_record_at_a_time(self):
        from tech_scan.cache import CacheRecord, CachedEntry
        from tech_scan.diagnostics import Diagnostics
        from tech_scan.scheduler import run_cache_dump

        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            with CacheStore(db):
                pass

            events: list[str] = []

            def fake_iter_records(self, *, source=None, ttl=0):
                for target in ("https://first.example", "https://second.example"):
                    events.append(f"yield:{target}")
                    yield CachedEntry(
                        target=target,
                        source="requests",
                        proxy=None,
                        identity="default",
                        record=CacheRecord(
                            observation=FetchResult(
                                input=target,
                                url=target,
                                final_url=f"{target}/",
                                status=200,
                                headers={"server": "nginx"},
                                cookies={},
                                body="<html></html>",
                                mode="requests",
                            ),
                            created_at=100,
                            updated_at=100,
                        ),
                    )

            args = parse_args(["cache", "dump", "--db", str(db), "--output", "jsonl"])
            args._diagnostics = Diagnostics(0)

            with patch.object(CacheStore, "iter_records", fake_iter_records):
                exit_code = run_cache_dump(
                    args,
                    ["builtin"],
                    ["builtin"],
                    lambda result: events.append(f"print:{result.url}"),
                )

            self.assertEqual(exit_code, 0)
            self.assertEqual(
                events,
                [
                    "yield:https://first.example",
                    "print:https://first.example",
                    "yield:https://second.example",
                    "print:https://second.example",
                ],
            )

    def test_main_jsonl_outputs_two_results_for_bare_domain(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetches = [
                FetchResult(
                    input="example.com",
                    url="http://example.com",
                    final_url="http://example.com",
                    status=200,
                    headers={},
                    cookies={},
                    body="http",
                    mode="requests",
                ),
                FetchResult(
                    input="example.com",
                    url="https://example.com",
                    final_url="https://example.com",
                    status=200,
                    headers={},
                    cookies={},
                    body="https",
                    mode="requests",
                ),
            ]
            args = [
                "scan",
                "--db",
                str(db),
                "--mode",
                "requests",
                "--output",
                "jsonl",
                "--concurrency",
                "1",
            ]
            sanity = SanityResult(
                "ok", "example.com", (80,), open_ip="192.0.2.1", open_port=80
            )

            with patch(
                "tech_scan.fetch_pipeline.check_target_ports", return_value=sanity
            ):
                with patch(
                    "tech_scan.fetch_pipeline.fetch_requests", side_effect=fetches
                ):
                    with patch("sys.stdin", io.StringIO("example.com\n")):
                        stdout = io.StringIO()
                        with redirect_stdout(stdout):
                            self.assertEqual(main(args), 0)

        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual(
            [line["url"] for line in lines],
            ["http://example.com", "https://example.com"],
        )

    def test_main_jsonl_outputs_one_result_for_explicit_scheme(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetch = FetchResult(
                input="https://example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={},
                cookies={},
                body="https",
                mode="requests",
            )
            args = [
                "scan",
                "--db",
                str(db),
                "--mode",
                "requests",
                "--output",
                "jsonl",
                "--concurrency",
                "1",
            ]
            sanity = SanityResult(
                "ok", "example.com", (443,), open_ip="192.0.2.1", open_port=443
            )

            with patch(
                "tech_scan.fetch_pipeline.check_target_ports", return_value=sanity
            ):
                with patch(
                    "tech_scan.fetch_pipeline.fetch_requests", return_value=fetch
                ):
                    with patch("sys.stdin", io.StringIO("https://example.com\n")):
                        stdout = io.StringIO()
                        with redirect_stdout(stdout):
                            self.assertEqual(main(args), 0)

        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["url"], "https://example.com")

    def test_main_invalid_targets_log_warning_to_stderr_and_skip_stdout(self):
        for mode, output in [
            ("requests", "jsonl"),
            ("requests", "human"),
            ("auto", "human"),
            ("browser", "human"),
        ]:
            with self.subTest(mode=mode, output=output):
                with TemporaryDirectory() as tmpdir:
                    args = [
                        "scan",
                        "--db",
                        str(Path(tmpdir) / "results.db"),
                        "--mode",
                        mode,
                        "--output",
                        output,
                    ]
                    stdin_text = "https://a[\nexample.com:8080\nhttp://..\n"
                    with patch("sys.stdin", io.StringIO(stdin_text)):
                        stdout = io.StringIO()
                        stderr = io.StringIO()
                        with redirect_stdout(stdout), redirect_stderr(stderr):
                            self.assertEqual(main(args), 0)

                self.assertEqual(stdout.getvalue(), "")
                self.assertIn(
                    "warning: skipping invalid target 'https://a['", stderr.getvalue()
                )
                self.assertIn("scheme is required", stderr.getvalue())
                self.assertIn(
                    "warning: skipping invalid target 'http://..'", stderr.getvalue()
                )

    def test_main_skips_invalid_utf8_and_invalid_targets_while_scanning_valid_ones(
        self,
    ):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            fetch = FetchResult(
                input="https://example.com",
                url="https://example.com",
                final_url="https://example.com",
                status=200,
                headers={},
                cookies={},
                body="ok",
                mode="requests",
            )
            args = [
                "scan",
                "--db",
                str(db),
                "--mode",
                "requests",
                "--output",
                "jsonl",
                "--concurrency",
                "1",
            ]
            sanity = SanityResult(
                "ok", "example.com", (443,), open_ip="192.0.2.1", open_port=443
            )
            raw_stdin = io.TextIOWrapper(
                io.BytesIO(b"\xff\xfe\nhttps://a[\nhttps://example.com\n"),
                encoding="utf-8",
            )

            with patch(
                "tech_scan.fetch_pipeline.check_target_ports", return_value=sanity
            ):
                with patch(
                    "tech_scan.fetch_pipeline.fetch_requests", return_value=fetch
                ):
                    with patch("sys.stdin", raw_stdin):
                        stdout = io.StringIO()
                        stderr = io.StringIO()
                        with redirect_stdout(stdout), redirect_stderr(stderr):
                            self.assertEqual(main(args), 0)

        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["url"], "https://example.com")
        self.assertIn("warning: skipping invalid UTF-8 input line", stderr.getvalue())
        self.assertIn(
            "warning: skipping invalid target 'https://a['", stderr.getvalue()
        )

    def test_main_human_output_separates_entries_with_blank_line(self):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            args = [
                "scan",
                "--db",
                str(db),
                "--mode",
                "requests",
                "--output",
                "human",
                "--concurrency",
                "1",
            ]
            fetch_result = {
                "input": "example.com",
                "url": "https://example.com",
                "status": 200,
                "mode": "requests",
                "providers": ["builtin"],
                "cached": False,
                "technologies": [],
                "error": None,
            }

            def fake_scan_input(
                target,
                args,
                providers_requested,
                provider_names,
                browser_session=None,
                emit_result=None,
                providers=None,
            ):
                if emit_result:
                    emit_result(fetch_result)
                return [fetch_result]

            with patch("tech_scan.scheduler.scan_input", side_effect=fake_scan_input):
                with patch("sys.stdin", io.StringIO("a.example\nb.example\n")):
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        self.assertEqual(main(args), 0)

            self.assertIn("\n\n", stdout.getvalue())

    def test_main_requests_output_is_eager_completion_order(self):
        first_can_finish = threading.Event()

        def fake_scan_input(
            target,
            args,
            providers_requested,
            provider_names,
            browser_session=None,
            emit_result=None,
            providers=None,
        ):
            if target == "a.example":
                self.assertTrue(first_can_finish.wait(timeout=5))
            else:
                first_can_finish.set()
            results = [
                {
                    "input": target,
                    "url": f"https://{target}/",
                    "status": 200,
                    "mode": "requests",
                    "providers": ["builtin"],
                    "cached": False,
                    "technologies": [],
                    "error": None,
                }
            ]
            if emit_result:
                for result in results:
                    emit_result(result)
            return results

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "requests",
                "--output",
                "jsonl",
                "--concurrency",
                "2",
            ]
            with patch("tech_scan.scheduler.scan_input", side_effect=fake_scan_input):
                with patch("sys.stdin", io.StringIO("a.example\nb.example\n")):
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        self.assertEqual(main(args), 0)

        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual([line["input"] for line in lines], ["b.example", "a.example"])

    def test_main_requests_reuses_providers_per_worker(self):
        provider_instances = [object()]
        seen_providers = []

        def fake_scan_input(
            target,
            args,
            providers_requested,
            provider_names,
            browser_session=None,
            emit_result=None,
            providers=None,
        ):
            seen_providers.append(providers)
            assert emit_result is not None
            emit_result(RESULT)
            return [RESULT]

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "requests",
                "--output",
                "jsonl",
                "--concurrency",
                "1",
            ]
            with patch(
                "tech_scan.scheduler.build_providers", return_value=provider_instances
            ) as build_mock:
                with patch(
                    "tech_scan.scheduler.scan_input", side_effect=fake_scan_input
                ):
                    with patch("sys.stdin", io.StringIO("a.example\nb.example\n")):
                        stdout = io.StringIO()
                        with redirect_stdout(stdout):
                            self.assertEqual(main(args), 0)

        self.assertEqual(build_mock.call_count, 1)
        self.assertEqual(seen_providers, [provider_instances, provider_instances])

    def test_main_requests_prints_first_concrete_result_before_second_finishes(self):
        first_emitted = threading.Event()
        release_second = threading.Event()
        exit_code = {}

        def fake_scan_input(
            target,
            args,
            providers_requested,
            provider_names,
            browser_session=None,
            emit_result=None,
            providers=None,
        ):
            results = [
                {
                    "input": target,
                    "url": f"http://{target}/",
                    "status": 200,
                    "mode": "requests",
                    "providers": ["builtin"],
                    "cached": True,
                    "technologies": [],
                    "error": None,
                },
                {
                    "input": target,
                    "url": f"https://{target}/",
                    "status": 200,
                    "mode": "requests",
                    "providers": ["builtin"],
                    "cached": True,
                    "technologies": [],
                    "error": None,
                },
            ]
            assert emit_result is not None
            emit_result(results[0])
            first_emitted.set()
            self.assertTrue(release_second.wait(timeout=5))
            emit_result(results[1])
            return results

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "requests",
                "--output",
                "jsonl",
                "--concurrency",
                "1",
            ]
            with patch("tech_scan.scheduler.scan_input", side_effect=fake_scan_input):
                with patch("sys.stdin", io.StringIO("example.com\n")):
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        thread = threading.Thread(
                            target=lambda: exit_code.setdefault("value", main(args))
                        )
                        thread.start()
                        try:
                            self.assertTrue(first_emitted.wait(timeout=5))
                            lines = self.wait_for_stdout_lines(stdout, 1)
                            self.assertEqual(len(lines), 1)
                            self.assertEqual(
                                json.loads(lines[0])["url"], "http://example.com/"
                            )
                        finally:
                            release_second.set()
                            thread.join(timeout=5)

        self.assertFalse(thread.is_alive())
        self.assertEqual(exit_code["value"], 0)
        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual(
            [line["url"] for line in lines],
            ["http://example.com/", "https://example.com/"],
        )

    def test_main_browser_mode_uses_one_async_browser_pool(self):
        pools = []

        class FakeAsyncBrowserPool:
            def __init__(
                self,
                proxy,
                concurrency,
                ignore_https_errors=False,
                ca_bundle=None,
                enable_extension=True,
                diagnostics=None,
                include_traceback=False,
            ):
                self.proxy = proxy
                self.concurrency = concurrency
                self.ignore_https_errors = ignore_https_errors
                self.ca_bundle = ca_bundle
                self.enable_extension = enable_extension
                self.diagnostics = diagnostics
                self.include_traceback = include_traceback
                self.closed = False
                pools.append(self)

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                self.closed = True

        async def fake_scan_input(
            target,
            args,
            providers_requested,
            provider_names,
            browser_session=None,
            emit_result=None,
            providers=None,
        ):
            self.assertIs(browser_session, pools[0])
            results = [
                {
                    "input": target,
                    "url": f"https://{target}/",
                    "status": 200,
                    "mode": "browser",
                    "providers": ["builtin"],
                    "cached": False,
                    "technologies": [],
                    "error": None,
                }
            ]
            if emit_result:
                for result in results:
                    emit_result(result)
            return results

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "browser",
                "--output",
                "jsonl",
                "--concurrency",
                "2",
            ]
            with patch("tech_scan.scheduler.AsyncBrowserPool", FakeAsyncBrowserPool):
                with patch(
                    "tech_scan.scheduler.scan_input_async", side_effect=fake_scan_input
                ) as scan_mock:
                    with patch("sys.stdin", io.StringIO("a.example\nb.example\n")):
                        stdout = io.StringIO()
                        with redirect_stdout(stdout):
                            self.assertEqual(main(args), 0)

        self.assertEqual(len(pools), 1)
        self.assertEqual(pools[0].concurrency, 2)
        self.assertTrue(pools[0].closed)
        self.assertEqual(scan_mock.call_count, 2)

    def test_main_browser_output_is_eager_completion_order(self):
        class FakeAsyncBrowserPool:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                pass

        async def fake_scan_input(
            target,
            args,
            providers_requested,
            provider_names,
            browser_session=None,
            emit_result=None,
            providers=None,
        ):
            if target == "a.example":
                await asyncio.sleep(0.05)
            results = [
                {
                    "input": target,
                    "url": f"https://{target}/",
                    "status": 200,
                    "mode": "browser",
                    "providers": ["builtin"],
                    "cached": False,
                    "technologies": [],
                    "error": None,
                }
            ]
            if emit_result:
                for result in results:
                    emit_result(result)
            return results

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "browser",
                "--output",
                "jsonl",
                "--concurrency",
                "2",
            ]
            with patch("tech_scan.scheduler.AsyncBrowserPool", FakeAsyncBrowserPool):
                with patch(
                    "tech_scan.scheduler.scan_input_async", side_effect=fake_scan_input
                ):
                    with patch("sys.stdin", io.StringIO("a.example\nb.example\n")):
                        stdout = io.StringIO()
                        with redirect_stdout(stdout):
                            self.assertEqual(main(args), 0)

        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual([line["input"] for line in lines], ["b.example", "a.example"])

    def test_main_browser_reuses_providers_for_async_run(self):
        provider_instances = [object()]
        seen_providers = []

        class FakeAsyncBrowserPool:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                pass

        async def fake_scan_input(
            target,
            args,
            providers_requested,
            provider_names,
            browser_session=None,
            emit_result=None,
            providers=None,
        ):
            seen_providers.append(providers)
            assert emit_result is not None
            emit_result(RESULT)
            return [RESULT]

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "browser",
                "--output",
                "jsonl",
                "--concurrency",
                "2",
            ]
            with patch("tech_scan.scheduler.AsyncBrowserPool", FakeAsyncBrowserPool):
                with patch(
                    "tech_scan.scheduler.build_providers",
                    return_value=provider_instances,
                ) as build_mock:
                    with patch(
                        "tech_scan.scheduler.scan_input_async",
                        side_effect=fake_scan_input,
                    ):
                        with patch("sys.stdin", io.StringIO("a.example\nb.example\n")):
                            stdout = io.StringIO()
                            with redirect_stdout(stdout):
                                self.assertEqual(main(args), 0)

        self.assertEqual(build_mock.call_count, 1)
        self.assertEqual(seen_providers, [provider_instances, provider_instances])

    def test_main_browser_prints_first_concrete_result_before_second_finishes(self):
        first_emitted = threading.Event()
        release_second = threading.Event()
        exit_code = {}

        class FakeAsyncBrowserPool:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                pass

        async def fake_scan_input(
            target,
            args,
            providers_requested,
            provider_names,
            browser_session=None,
            emit_result=None,
            providers=None,
        ):
            results = [
                {
                    "input": target,
                    "url": f"http://{target}/",
                    "status": 200,
                    "mode": "browser",
                    "providers": ["builtin"],
                    "cached": True,
                    "technologies": [],
                    "error": None,
                },
                {
                    "input": target,
                    "url": f"https://{target}/",
                    "status": 200,
                    "mode": "browser",
                    "providers": ["builtin"],
                    "cached": True,
                    "technologies": [],
                    "error": None,
                },
            ]
            assert emit_result is not None
            emit_result(results[0])
            first_emitted.set()
            for _ in range(5000):
                if release_second.is_set():
                    break
                await asyncio.sleep(0.001)
            self.assertTrue(release_second.is_set())
            emit_result(results[1])
            return results

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "browser",
                "--output",
                "jsonl",
                "--concurrency",
                "1",
            ]
            with patch("tech_scan.scheduler.AsyncBrowserPool", FakeAsyncBrowserPool):
                with patch(
                    "tech_scan.scheduler.scan_input_async", side_effect=fake_scan_input
                ):
                    with patch("sys.stdin", io.StringIO("example.com\n")):
                        stdout = io.StringIO()
                        with redirect_stdout(stdout):
                            thread = threading.Thread(
                                target=lambda: exit_code.setdefault("value", main(args))
                            )
                            thread.start()
                            try:
                                self.assertTrue(first_emitted.wait(timeout=5))
                                lines = self.wait_for_stdout_lines(stdout, 1)
                                self.assertEqual(len(lines), 1)
                                self.assertEqual(
                                    json.loads(lines[0])["url"], "http://example.com/"
                                )
                            finally:
                                release_second.set()
                                thread.join(timeout=5)

        self.assertFalse(thread.is_alive())
        self.assertEqual(exit_code["value"], 0)
        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual(
            [line["url"] for line in lines],
            ["http://example.com/", "https://example.com/"],
        )

    def test_main_auto_uses_async_completion_order(self):
        class FakeAsyncBrowserPool:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                pass

        async def fake_scan_input(
            target,
            args,
            providers_requested,
            provider_names,
            browser_session=None,
            emit_result=None,
            providers=None,
        ):
            if target == "a.example":
                await asyncio.sleep(0.05)
            results = [
                {
                    "input": target,
                    "url": f"https://{target}/",
                    "status": 200,
                    "mode": "requests",
                    "providers": ["builtin"],
                    "cached": False,
                    "technologies": [],
                    "error": None,
                }
            ]
            if emit_result:
                for result in results:
                    emit_result(result)
            return results

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "auto",
                "--output",
                "jsonl",
                "--concurrency",
                "2",
            ]
            with patch("tech_scan.scheduler.AsyncBrowserPool", FakeAsyncBrowserPool):
                with patch(
                    "tech_scan.scheduler.scan_input_async", side_effect=fake_scan_input
                ):
                    with patch("sys.stdin", io.StringIO("a.example\nb.example\n")):
                        stdout = io.StringIO()
                        with redirect_stdout(stdout):
                            self.assertEqual(main(args), 0)

        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual([line["input"] for line in lines], ["b.example", "a.example"])

    def test_main_auto_prints_first_concrete_result_before_second_finishes(self):
        first_emitted = threading.Event()
        release_second = threading.Event()
        exit_code = {}

        class FakeAsyncBrowserPool:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                pass

        async def fake_scan_input(
            target,
            args,
            providers_requested,
            provider_names,
            browser_session=None,
            emit_result=None,
            providers=None,
        ):
            results = [
                {
                    "input": target,
                    "url": f"http://{target}/",
                    "status": 200,
                    "mode": "requests",
                    "providers": ["builtin"],
                    "cached": True,
                    "technologies": [],
                    "error": None,
                },
                {
                    "input": target,
                    "url": f"https://{target}/",
                    "status": 200,
                    "mode": "requests",
                    "providers": ["builtin"],
                    "cached": True,
                    "technologies": [],
                    "error": None,
                },
            ]
            assert emit_result is not None
            emit_result(results[0])
            first_emitted.set()
            for _ in range(5000):
                if release_second.is_set():
                    break
                await asyncio.sleep(0.001)
            self.assertTrue(release_second.is_set())
            emit_result(results[1])
            return results

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "auto",
                "--output",
                "jsonl",
                "--concurrency",
                "1",
            ]
            with patch("tech_scan.scheduler.AsyncBrowserPool", FakeAsyncBrowserPool):
                with patch(
                    "tech_scan.scheduler.scan_input_async", side_effect=fake_scan_input
                ):
                    with patch("sys.stdin", io.StringIO("example.com\n")):
                        stdout = io.StringIO()
                        with redirect_stdout(stdout):
                            thread = threading.Thread(
                                target=lambda: exit_code.setdefault("value", main(args))
                            )
                            thread.start()
                            try:
                                self.assertTrue(first_emitted.wait(timeout=5))
                                lines = self.wait_for_stdout_lines(stdout, 1)
                                self.assertEqual(len(lines), 1)
                                self.assertEqual(
                                    json.loads(lines[0])["url"], "http://example.com/"
                                )
                            finally:
                                release_second.set()
                                thread.join(timeout=5)

        self.assertFalse(thread.is_alive())
        self.assertEqual(exit_code["value"], 0)
        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual(
            [line["url"] for line in lines],
            ["http://example.com/", "https://example.com/"],
        )

    def test_jsonl_output_stays_stdout_and_verbosity_logs_go_to_stderr(self):
        def fake_scan_input(
            target,
            args,
            providers_requested,
            provider_names,
            browser_session=None,
            emit_result=None,
            providers=None,
        ):
            args._diagnostics.log(1, f"diagnostic for {target}")
            results = [
                {
                    "input": target,
                    "url": f"https://{target}/",
                    "status": 200,
                    "mode": "requests",
                    "providers": ["builtin"],
                    "cached": False,
                    "technologies": [],
                    "error": None,
                }
            ]
            if emit_result:
                for result in results:
                    emit_result(result)
            return results

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "requests",
                "--output",
                "jsonl",
                "--verbosity",
                "1",
            ]
            with patch("tech_scan.scheduler.scan_input", side_effect=fake_scan_input):
                with patch("sys.stdin", io.StringIO("a.example\n")):
                    stdout = io.StringIO()
                    stderr = io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        self.assertEqual(main(args), 0)

        lines = stdout.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["input"], "a.example")
        self.assertIn("diagnostic for a.example", stderr.getvalue())

    def test_requests_sigint_returns_130_without_traceback(self):
        def interrupted(*args, **kwargs):
            raise KeyboardInterrupt

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "requests",
                "--output",
                "jsonl",
                "--verbosity",
                "1",
            ]
            with patch("tech_scan.scheduler.scan_input", side_effect=interrupted):
                with patch("sys.stdin", io.StringIO("a.example\n")):
                    stdout = io.StringIO()
                    stderr = io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        self.assertEqual(main(args), 130)

        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("scan interrupted", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_requests_workers_are_daemon_threads_for_tty_sigint(self):
        created_threads = []
        real_thread = threading.Thread

        class RecordingThread(real_thread):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                created_threads.append(self)

        def interrupted(*args, **kwargs):
            raise KeyboardInterrupt

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "requests",
                "--output",
                "jsonl",
                "--verbosity",
                "1",
            ]
            with patch("tech_scan.scheduler.threading.Thread", RecordingThread):
                with patch("tech_scan.scheduler.scan_input", side_effect=interrupted):
                    with patch("sys.stdin", io.StringIO("a.example\n")):
                        stdout = io.StringIO()
                        stderr = io.StringIO()
                        with redirect_stdout(stdout), redirect_stderr(stderr):
                            self.assertEqual(main(args), 130)

        self.assertTrue(created_threads)
        self.assertTrue(all(thread.daemon for thread in created_threads))
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("scan interrupted", stderr.getvalue())

    def test_requests_sigint_does_not_start_pending_targets(self):
        started = []

        def fake_scan_input(target, *args, **kwargs):
            started.append(target)
            raise KeyboardInterrupt

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "requests",
                "--output",
                "jsonl",
                "--verbosity",
                "1",
                "--concurrency",
                "1",
            ]
            with patch("tech_scan.scheduler.scan_input", side_effect=fake_scan_input):
                with patch("sys.stdin", io.StringIO("a.example\nb.example\n")):
                    stdout = io.StringIO()
                    stderr = io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        self.assertEqual(main(args), 130)

        self.assertEqual(started, ["a.example"])
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue().count("scan interrupted"), 1)

    def test_requests_late_result_after_sigint_is_ignored(self):
        first_running = threading.Event()
        release_first = threading.Event()

        def fake_scan_input(target, *args, emit_result=None, **kwargs):
            if target == "a.example":
                first_running.set()
                release_first.wait(timeout=5)
                assert emit_result is not None
                emit_result(RESULT)
                return [RESULT]
            self.assertTrue(first_running.wait(timeout=5))
            raise KeyboardInterrupt

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "requests",
                "--output",
                "jsonl",
                "--verbosity",
                "1",
                "--concurrency",
                "2",
            ]
            with patch("tech_scan.scheduler.scan_input", side_effect=fake_scan_input):
                with patch("sys.stdin", io.StringIO("a.example\nb.example\n")):
                    stdout = io.StringIO()
                    stderr = io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        self.assertEqual(main(args), 130)
                    release_first.set()

        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue().count("scan interrupted"), 1)

    def test_requests_sigint_returns_without_waiting_for_blocked_worker(self):
        first_running = threading.Event()
        release_first = threading.Event()

        def fake_scan_input(target, *args, **kwargs):
            if target == "a.example":
                first_running.set()
                release_first.wait(timeout=5)
                return []
            self.assertTrue(first_running.wait(timeout=5))
            raise KeyboardInterrupt

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "requests",
                "--output",
                "jsonl",
                "--verbosity",
                "1",
                "--concurrency",
                "2",
            ]
            with patch("tech_scan.scheduler.scan_input", side_effect=fake_scan_input):
                with patch("sys.stdin", io.StringIO("a.example\nb.example\n")):
                    stdout = io.StringIO()
                    stderr = io.StringIO()
                    started = time.monotonic()
                    try:
                        with redirect_stdout(stdout), redirect_stderr(stderr):
                            self.assertEqual(main(args), 130)
                    finally:
                        release_first.set()

        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue().count("scan interrupted"), 1)

    def test_async_browser_sigint_closes_pool_and_returns_130(self):
        pools = []

        class FakeAsyncBrowserPool:
            def __init__(self, *args, **kwargs):
                self.closed = False
                pools.append(self)

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                self.closed = True

        async def interrupted(*args, **kwargs):
            raise KeyboardInterrupt

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "browser",
                "--output",
                "jsonl",
                "--verbosity",
                "1",
            ]
            with patch("tech_scan.scheduler.AsyncBrowserPool", FakeAsyncBrowserPool):
                with patch(
                    "tech_scan.scheduler.scan_input_async", side_effect=interrupted
                ):
                    with patch("sys.stdin", io.StringIO("a.example\n")):
                        stdout = io.StringIO()
                        stderr = io.StringIO()
                        with redirect_stdout(stdout), redirect_stderr(stderr):
                            self.assertEqual(main(args), 130)

        self.assertEqual(stdout.getvalue(), "")
        self.assertTrue(pools)
        self.assertTrue(pools[0].closed)
        self.assertIn("scan interrupted", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_async_browser_late_result_after_sigint_is_ignored(self):
        pools = []
        first_started = asyncio.Event()

        class FakeAsyncBrowserPool:
            def __init__(self, *args, **kwargs):
                self.closed = False
                pools.append(self)

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                self.closed = True

        async def fake_scan_input(target, *args, emit_result=None, **kwargs):
            if target == "a.example":
                first_started.set()
                try:
                    await asyncio.sleep(30)
                except asyncio.CancelledError:
                    assert emit_result is not None
                    emit_result(RESULT)
                    return []
            await first_started.wait()
            raise KeyboardInterrupt

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "browser",
                "--output",
                "jsonl",
                "--verbosity",
                "1",
                "--concurrency",
                "2",
            ]
            with patch("tech_scan.scheduler.AsyncBrowserPool", FakeAsyncBrowserPool):
                with patch(
                    "tech_scan.scheduler.scan_input_async", side_effect=fake_scan_input
                ):
                    with patch("sys.stdin", io.StringIO("a.example\nb.example\n")):
                        stdout = io.StringIO()
                        stderr = io.StringIO()
                        with redirect_stdout(stdout), redirect_stderr(stderr):
                            self.assertEqual(main(args), 130)

        self.assertEqual(stdout.getvalue(), "")
        self.assertTrue(pools)
        self.assertTrue(pools[0].closed)
        self.assertEqual(stderr.getvalue().count("scan interrupted"), 1)

    def test_human_first_line_uses_origin_not_redirected_url(self):
        result = RESULT.to_json()
        result["url"] = "https://example.com/some/long/path?token=abc"

        output = format_human(result, color=False)
        first_line = output.splitlines()[0]

        self.assertTrue(first_line.startswith("https://example.com/ 200 "))
        self.assertNotIn("/some/long/path", first_line)
        self.assertIn("url: https://example.com/some/long/path?token=abc", output)
        self.assertEqual(origin_display_url(result), "https://example.com/")

    def test_origin_display_url_handles_malformed_url_without_throwing(self):
        self.assertEqual(
            origin_display_url({"url": None, "input": "https://a["}),
            "<unknown>",
        )

    def test_status_code_is_colorized(self):
        output = format_human(RESULT, color=True)

        self.assertIn("\033[32m200\033[0m", output)

    def test_confidence_color_gets_stronger_for_high_scores(self):
        self.assertEqual(confidence_color(95), "bright_green")
        self.assertEqual(confidence_color(80), "green")
        self.assertEqual(confidence_color(55), "yellow")
        self.assertEqual(confidence_color(20), "dim")

    def test_evidence_color_varies_by_strength(self):
        self.assertEqual(
            evidence_color(Evidence(source="header", detail="Server: nginx")), "green"
        )
        self.assertEqual(
            evidence_color(Evidence(source="body", detail="web forms state field")),
            "green",
        )
        self.assertEqual(
            evidence_color(Evidence(source="body", detail="react html marker")),
            "yellow",
        )
        self.assertEqual(
            evidence_color(
                Evidence(
                    source="script_body",
                    detail="script body",
                    url="https://example.com/app.js",
                )
            ),
            "yellow",
        )
        self.assertEqual(
            evidence_color(
                Evidence(source="url", detail="https://example.com/index.php")
            ),
            "dim",
        )
        self.assertEqual(
            evidence_color(Evidence(source="implied", detail="Express")), "dim"
        )

    def test_human_evidence_lines_use_strength_colors_and_show_source_and_url(self):
        result = RESULT.to_json()
        result["technologies"] = [
            {
                "name": "PHP",
                "dimension": "backend_framework",
                "provider": "builtin",
                "confidence": 70,
                "evidence": [
                    {"source": "url", "detail": "https://example.com/index.php"},
                    {"source": "header", "detail": "X-Powered-By: PHP/8.2"},
                    {
                        "source": "script_body",
                        "detail": "script body",
                        "url": "https://example.com/app.js",
                    },
                ],
            }
        ]

        output = format_human(result, color=True)

        self.assertIn("\033[2murl: https://example.com/index.php\033[0m", output)
        self.assertIn("\033[32mheader: X-Powered-By: PHP/8.2\033[0m", output)
        self.assertIn(
            "\033[33mscript_body: script body (https://example.com/app.js)\033[0m",
            output,
        )
        self.assertEqual(
            format_evidence({"source": "body", "detail": "html"}),
            "body: html",
        )

    def test_main_skip_cached_resumes_requests_and_auto_scans_without_printing_hits(
        self,
    ):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            cached = FetchResult(
                input="https://a.example",
                url="https://a.example",
                final_url="https://a.example",
                status=200,
                headers={"server": "nginx"},
                cookies={},
                body="<html>cached</html>",
                mode="requests",
            )
            fresh = FetchResult(
                input="https://b.example",
                url="https://b.example",
                final_url="https://b.example",
                status=200,
                headers={"server": "Apache"},
                cookies={},
                body="<html>fresh</html>",
                mode="requests",
            )
            with CacheStore(db) as store:
                store.set("https://a.example", "requests", None, cached, "default")

            sanity = SanityResult(
                "ok", "b.example", (443,), open_ip="192.0.2.1", open_port=443
            )
            with patch(
                "tech_scan.fetch_pipeline.check_target_ports", return_value=sanity
            ):
                with patch(
                    "tech_scan.fetch_pipeline.fetch_requests", return_value=fresh
                ) as fetch_mock:
                    with patch(
                        "sys.stdin",
                        io.StringIO("https://a.example\nhttps://b.example\n"),
                    ):
                        stdout = io.StringIO()
                        with redirect_stdout(stdout):
                            rc = main(
                                [
                                    "scan",
                                    "--db",
                                    str(db),
                                    "--mode",
                                    "requests",
                                    "--output",
                                    "jsonl",
                                    "--skip-cached",
                                    "--concurrency",
                                    "1",
                                ]
                            )

            self.assertEqual(rc, 0)
            lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
            self.assertEqual([line["url"] for line in lines], ["https://b.example"])
            fetch_mock.assert_called_once()

            with patch("tech_scan.fetch_pipeline.check_target_ports") as sanity_mock:
                with patch("tech_scan.fetch_pipeline.fetch_requests") as fetch_mock:
                    with patch(
                        "sys.stdin",
                        io.StringIO("https://a.example\nhttps://b.example\n"),
                    ):
                        stdout = io.StringIO()
                        with redirect_stdout(stdout):
                            rc = main(
                                [
                                    "scan",
                                    "--db",
                                    str(db),
                                    "--mode",
                                    "auto",
                                    "--output",
                                    "jsonl",
                                    "--skip-cached",
                                    "--concurrency",
                                    "2",
                                ]
                            )

            self.assertEqual(rc, 0)
            self.assertEqual(stdout.getvalue(), "")
            sanity_mock.assert_not_called()
            fetch_mock.assert_not_called()

    def test_async_browser_scheduler_streams_large_input_with_bounded_workers(self):
        active = 0
        max_active = 0
        seen = []

        class FakeAsyncBrowserPool:
            def __init__(self, *args, **kwargs):
                self.closed = False

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                self.closed = True

        async def fake_scan_input(
            target,
            args,
            providers_requested,
            provider_names,
            browser_session=None,
            emit_result=None,
            providers=None,
        ):
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            try:
                await asyncio.sleep(0)
                seen.append(target)
                result = {
                    "input": target,
                    "url": f"https://{target}/",
                    "status": 200,
                    "mode": "browser",
                    "providers": ["builtin"],
                    "cached": False,
                    "technologies": [],
                    "error": None,
                }
                if emit_result:
                    emit_result(result)
                return [result]
            finally:
                active -= 1

        total_targets = 500
        stdin_text = "".join(f"sub{i}.example\n" for i in range(total_targets))
        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "browser",
                "--output",
                "jsonl",
                "--concurrency",
                "4",
            ]
            with patch("tech_scan.scheduler.AsyncBrowserPool", FakeAsyncBrowserPool):
                with patch(
                    "tech_scan.scheduler.scan_input_async", side_effect=fake_scan_input
                ):
                    with patch("sys.stdin", io.StringIO(stdin_text)):
                        stdout = io.StringIO()
                        with redirect_stdout(stdout):
                            self.assertEqual(main(args), 0)

        self.assertEqual(len(seen), total_targets)
        self.assertLessEqual(max_active, 4)
        self.assertEqual(len(stdout.getvalue().splitlines()), total_targets)

    def test_request_scheduler_streams_generator_with_lazy_provider_init(self):
        build_calls = 0

        def fake_build_providers(requested):
            nonlocal build_calls
            build_calls += 1
            return [object()]

        with TemporaryDirectory() as tmpdir:
            args = [
                "scan",
                "--db",
                str(Path(tmpdir) / "results.db"),
                "--mode",
                "requests",
                "--output",
                "jsonl",
                "--concurrency",
                "4",
            ]
            with patch(
                "tech_scan.scheduler.build_providers", side_effect=fake_build_providers
            ):
                with patch("sys.stdin", io.StringIO("")):
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        self.assertEqual(main(args), 0)

        self.assertEqual(build_calls, 0)
        self.assertEqual(stdout.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
