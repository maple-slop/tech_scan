import io
import json
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tech_scan.cli import main, parse_args
from tech_scan.fetchers.browser import UBOL_ARCHIVE, UBOL_VERSION
from tech_scan.models import FetchResult


class FakeDoctorBrowserPool:
    calls: list[dict[str, object]] = []
    next_result: FetchResult | None = None
    body_text: str = '<html><body><div id="doctor-status">js-ok</div></body></html>'
    status: int | None = 200
    error: str | None = None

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
        self.init_args = {
            "proxy": proxy,
            "concurrency": concurrency,
            "ignore_https_errors": ignore_https_errors,
            "ca_bundle": ca_bundle,
            "enable_extension": enable_extension,
            "include_traceback": include_traceback,
        }

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return None

    async def fetch(self, target_input: str, url: str, timeout: float) -> FetchResult:
        self.__class__.calls.append(
            {
                **self.init_args,
                "target_input": target_input,
                "url": url,
                "timeout": timeout,
            }
        )
        if self.__class__.next_result is not None:
            return self.__class__.next_result
        return FetchResult(
            input=target_input,
            url=url,
            final_url=url if self.__class__.error is None else None,
            status=self.__class__.status if self.__class__.error is None else None,
            headers={"content-type": "text/html"}
            if self.__class__.error is None
            else {},
            cookies={},
            body=self.__class__.body_text if self.__class__.error is None else "",
            mode="browser",
            error=self.__class__.error,
        )


class PlaywrightSubcommandTests(unittest.TestCase):
    def test_parse_args_passes_all_playwright_flags_verbatim(self):
        for extra in [
            [],
            ["--help"],
            ["-V"],
            ["install", "--with-deps", "chromium"],
            ["install-deps", "--dry-run", "chromium"],
        ]:
            args = parse_args(["playwright", *extra])
            self.assertEqual(args.command, "playwright")
            self.assertEqual(args.playwright_args, extra)

    def test_main_playwright_invokes_bundled_driver(self):
        fake_driver = SimpleNamespace(
            compute_driver_executable=lambda: ("/env/node", "/env/cli.js"),
            get_driver_env=lambda: {"PW_LANG_NAME": "python"},
        )
        with patch.dict(
            sys.modules,
            {"playwright._impl._driver": fake_driver},
        ):
            with patch(
                "tech_scan.doctor.subprocess.run",
                return_value=SimpleNamespace(returncode=0),
            ) as run_mock:
                code = main(["playwright", "install", "--with-deps", "chromium"])

        self.assertEqual(code, 0)
        run_mock.assert_called_once_with(
            ["/env/node", "/env/cli.js", "install", "--with-deps", "chromium"],
            env={"PW_LANG_NAME": "python"},
        )

    def test_main_playwright_propagates_exit_code_and_keyboard_interrupt(self):
        fake_driver = SimpleNamespace(
            compute_driver_executable=lambda: ("/env/node", "/env/cli.js"),
            get_driver_env=lambda: {},
        )
        with patch.dict(sys.modules, {"playwright._impl._driver": fake_driver}):
            with patch(
                "tech_scan.doctor.subprocess.run",
                return_value=SimpleNamespace(returncode=7),
            ):
                self.assertEqual(main(["playwright", "install", "chromium"]), 7)

            with patch(
                "tech_scan.doctor.subprocess.run",
                side_effect=KeyboardInterrupt,
            ):
                self.assertEqual(main(["playwright", "install", "chromium"]), 130)

    def test_main_playwright_reports_missing_package(self):
        stderr = io.StringIO()
        with patch.dict(sys.modules, {"playwright._impl._driver": None}):
            with redirect_stderr(stderr):
                code = main(["playwright", "--version"])
        self.assertEqual(code, 1)
        self.assertIn("Playwright is not installed", stderr.getvalue())


class DoctorSubcommandTests(unittest.TestCase):
    def setUp(self):
        FakeDoctorBrowserPool.calls = []
        FakeDoctorBrowserPool.next_result = None
        FakeDoctorBrowserPool.body_text = (
            '<html><body><div id="doctor-status">js-ok</div></body></html>'
        )
        FakeDoctorBrowserPool.status = 200
        FakeDoctorBrowserPool.error = None

    def test_doctor_local_check_jsonl_and_human_output(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.dict("os.environ", {"XDG_CACHE_HOME": tmpdir}):
                with patch("tech_scan.doctor.AsyncBrowserPool", FakeDoctorBrowserPool):
                    stdout_jsonl = io.StringIO()
                    with redirect_stdout(stdout_jsonl):
                        code_jsonl = main(["doctor", "--output", "jsonl"])

                    stdout_human = io.StringIO()
                    with redirect_stdout(stdout_human):
                        code_human = main(["doctor", "--output", "human"])

        self.assertEqual(code_jsonl, 0)
        self.assertEqual(code_human, 0)
        report = json.loads(stdout_jsonl.getvalue().strip())
        self.assertTrue(report["ok"])
        self.assertTrue(report["playwright"]["installed"])
        self.assertTrue(report["extension"]["enabled"])
        self.assertEqual(report["extension"]["version"], UBOL_VERSION)
        self.assertTrue(report["browser_check"]["ok"])
        self.assertEqual(report["browser_check"]["target_type"], "local")
        self.assertTrue(report["browser_check"]["url"].startswith("http://127.0.0.1:"))
        self.assertEqual(report["browser_check"]["status"], 200)
        self.assertTrue(report["browser_check"]["js_executed"])
        self.assertEqual(report["hints"], [])

        human = stdout_human.getvalue()
        for expected in [
            "tech-scan doctor: OK",
            f"python: {report['python']}",
            "playwright:",
            "chromium:",
            f"version={UBOL_VERSION}",
            "target_type=local",
            "js_executed=True",
        ]:
            self.assertIn(expected, human)

    def test_doctor_custom_url_and_no_extension(self):
        with patch("tech_scan.doctor.AsyncBrowserPool", FakeDoctorBrowserPool):
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = main(
                    [
                        "doctor",
                        "--url",
                        "example.com",
                        "--no-browser-extension",
                        "--insecure",
                        "--output",
                        "jsonl",
                    ]
                )

        self.assertEqual(code, 0)
        report = json.loads(stdout.getvalue().strip())
        self.assertFalse(report["extension"]["enabled"])
        self.assertEqual(report["browser_check"]["target_type"], "custom")
        self.assertEqual(report["browser_check"]["url"], "https://example.com")
        self.assertIsNone(report["browser_check"]["js_executed"])
        self.assertEqual(len(FakeDoctorBrowserPool.calls), 1)
        self.assertFalse(FakeDoctorBrowserPool.calls[0]["enable_extension"])
        self.assertTrue(FakeDoctorBrowserPool.calls[0]["ignore_https_errors"])

    def test_doctor_fails_when_browser_launch_fails_and_emits_hints(self):
        FakeDoctorBrowserPool.error = (
            "Chromium browser executable not found. "
            "Run 'tech-scan playwright install chromium' "
            "(or install system chromium / set CHROMIUM_PATH)."
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.dict("os.environ", {"XDG_CACHE_HOME": tmpdir}):
                with patch("tech_scan.doctor.AsyncBrowserPool", FakeDoctorBrowserPool):
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        code = main(["doctor", "--output", "jsonl"])

        self.assertEqual(code, 1)
        report = json.loads(stdout.getvalue().strip())
        self.assertFalse(report["ok"])
        self.assertFalse(report["browser_check"]["ok"])
        self.assertTrue(
            any("tech-scan playwright install chromium" in h for h in report["hints"])
        )

    def test_doctor_fails_when_local_page_does_not_execute_js(self):
        FakeDoctorBrowserPool.body_text = (
            '<html><body><div id="doctor-status">pending</div></body></html>'
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.dict("os.environ", {"XDG_CACHE_HOME": tmpdir}):
                with patch("tech_scan.doctor.AsyncBrowserPool", FakeDoctorBrowserPool):
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        code = main(["doctor", "--output", "jsonl"])

        self.assertEqual(code, 1)
        report = json.loads(stdout.getvalue().strip())
        self.assertFalse(report["ok"])
        self.assertFalse(report["browser_check"]["js_executed"])
        self.assertIn("JavaScript", report["browser_check"]["error"])

    def test_doctor_rejects_conflicting_tls_flags(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = main(["doctor", "--ca-bundle", "/tmp/ca.pem", "--insecure"])
        self.assertEqual(code, 2)
        self.assertIn("--ca-bundle cannot be used with --insecure", stderr.getvalue())


class PackagingConfigTests(unittest.TestCase):
    def test_pyproject_uv_tool_packaging_and_ubol_archive_layout(self):
        repo_root = Path(__file__).resolve().parent.parent
        data = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))

        self.assertEqual(data["project"]["scripts"]["tech-scan"], "tech_scan.cli:main")
        packages_find = data["tool"]["setuptools"]["packages"]["find"]
        self.assertEqual(packages_find["include"], ["tech_scan*"])
        self.assertFalse(packages_find["namespaces"])
        self.assertEqual(
            data["tool"]["setuptools"]["package-data"]["tech_scan.fetchers.data.ubol"],
            ["*.zip", "LICENSE.txt", "NOTICE.md"],
        )

        ubol_dir = repo_root / "tech_scan" / "fetchers" / "data" / "ubol"
        entries = sorted(p.name for p in ubol_dir.iterdir() if p.name != "__pycache__")
        self.assertEqual(
            entries, ["LICENSE.txt", "NOTICE.md", "__init__.py", UBOL_ARCHIVE]
        )
