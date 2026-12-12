import os
import sqlite3
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tech_scan.cache import (
    FETCH_PROFILE_VERSION,
    CacheStore,
    cache_disposition,
    is_cacheable_fetch,
)
from tech_scan.models import FetchResult, ResourceObservation


def make_fetch(mode="requests"):
    document = ResourceObservation(
        id="document:0",
        kind="document",
        url="https://example.com",
        final_url="https://www.example.com",
        status=200,
        headers={"server": "Apache"},
        cookies={"session": "abc"},
        body='<html><script src="/app.js"></script></html>',
    )
    script = ResourceObservation(
        id="script:0",
        parent_id=document.id,
        kind="script",
        url="https://www.example.com/app.js",
        final_url="https://www.example.com/app.js",
        status=200,
        headers={"content-type": "application/javascript"},
        cookies={},
        body="React.version = '18.0.0'",
    )
    return FetchResult(
        input="example.com",
        url=document.url,
        final_url=document.final_url,
        status=document.status,
        headers=document.headers,
        cookies=document.cookies,
        body=document.body,
        mode=mode,
        browser_globals=["React", "__NEXT_DATA__"] if mode == "browser" else [],
        script_srcs=["https://www.example.com/app.js"],
        resources=[document, script],
        primary_resource_id=document.id,
    )


def make_primary_error_fetch(mode="browser"):
    error = "browser executable missing"
    document = ResourceObservation(
        id="document:0",
        kind="document",
        url="https://example.com",
        final_url=None,
        status=None,
        headers={},
        cookies={},
        body="",
        error=error,
    )
    return FetchResult(
        input="example.com",
        url=document.url,
        final_url=None,
        status=None,
        headers={},
        cookies={},
        body="",
        mode=mode,
        error=error,
        resources=[document],
        primary_resource_id=document.id,
    )


def make_sanity_fetch(error: str):
    resource = ResourceObservation(
        id="sanity:0",
        kind="sanity",
        url="https://example.com",
        final_url=None,
        status=None,
        headers={},
        cookies={},
        body="",
        error=error,
    )
    return FetchResult(
        input="example.com",
        url=resource.url,
        final_url=None,
        status=None,
        headers={},
        cookies={},
        body="",
        mode="requests",
        error=error,
        resources=[resource],
        primary_resource_id=resource.id,
    )


class CacheTests(unittest.TestCase):
    def test_fetch_profile_version_bumped_for_requests_header_identity(self):
        self.assertEqual(FETCH_PROFILE_VERSION, "v8")

    def test_requests_observation_roundtrip(self):
        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                cache.set("https://example.com", "requests", None, make_fetch())

                cached = cache.get("https://example.com", "requests", None, 86400)

            self.assertIsNotNone(cached)
            assert cached is not None
            self.assertEqual(cached.observation.final_url, "https://www.example.com")
            self.assertEqual(cached.observation.status, 200)
            self.assertEqual(cached.observation.headers, {"server": "Apache"})
            self.assertEqual(cached.observation.cookies, {"session": "abc"})
            self.assertIn(
                "https://www.example.com/app.js", cached.observation.script_srcs
            )
            self.assertEqual(cached.observation.primary_resource.kind, "document")
            self.assertEqual(
                cached.observation.script_resources[0].parent_id,
                cached.observation.primary_resource_id,
            )
            self.assertIn("React.version", cached.observation.script_resources[0].body)
            self.assertIsInstance(
                cached.observation.primary_resource.cache_created_at, int
            )
            self.assertIsInstance(
                cached.observation.primary_resource.cache_updated_at, int
            )
            self.assertIsInstance(
                cached.observation.script_resources[0].cache_created_at, int
            )

    def test_redirect_observation_roundtrip(self):
        redirect = ResourceObservation(
            id="redirect:0",
            kind="redirect",
            url="http://example.com",
            final_url="https://example.com",
            status=301,
            headers={"location": "https://example.com"},
            cookies={},
            body="",
        )
        document = ResourceObservation(
            id="document:0",
            kind="document",
            url="http://example.com",
            final_url="https://example.com",
            status=200,
            headers={"server": "Apache"},
            cookies={},
            body="ok",
        )
        fetch = FetchResult(
            input="example.com",
            url=document.url,
            final_url=document.final_url,
            status=document.status,
            headers=document.headers,
            cookies=document.cookies,
            body=document.body,
            mode="requests",
            resources=[redirect, document],
            primary_resource_id=document.id,
        )

        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                cache.set("http://example.com", "requests", None, fetch)

                cached = cache.get("http://example.com", "requests", None, 86400)

        self.assertIsNotNone(cached)
        assert cached is not None
        self.assertEqual(cached.observation.primary_resource.kind, "document")
        redirects = [
            resource
            for resource in cached.observation.resources
            if resource.kind == "redirect"
        ]
        self.assertEqual(len(redirects), 1)
        self.assertEqual(redirects[0].url, "http://example.com")
        self.assertEqual(redirects[0].final_url, "https://example.com")
        self.assertEqual(redirects[0].status, 301)

    def test_cached_fetch_url_uses_concrete_cache_target(self):
        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                cache.set("http://example.com", "requests", None, make_fetch())

                cached = cache.get("http://example.com", "requests", None, 86400)

            self.assertIsNotNone(cached)
            assert cached is not None
            self.assertEqual(cached.observation.url, "http://example.com")
            self.assertEqual(cached.observation.final_url, "https://www.example.com")

    def test_browser_observation_roundtrip(self):
        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                cache.set("https://example.com", "browser", None, make_fetch("browser"))

                cached = cache.get("https://example.com", "browser", None, 86400)

            self.assertIsNotNone(cached)
            assert cached is not None
            self.assertEqual(
                cached.observation.browser_globals, ["React", "__NEXT_DATA__"]
            )
            self.assertEqual(
                cached.observation.script_srcs, ["https://www.example.com/app.js"]
            )

    def test_local_primary_fetcher_error_is_not_cacheable(self):
        disposition = cache_disposition(make_primary_error_fetch())

        self.assertFalse(disposition.cacheable)
        self.assertEqual(disposition.reason, "local-client-error")

        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                cache.set(
                    "https://example.com", "browser", None, make_primary_error_fetch()
                )

                cached = cache.get("https://example.com", "browser", None, 86400)

            self.assertIsNone(cached)

    def test_requests_primary_fetcher_error_is_cacheable(self):
        error = "connection failed"
        resource = ResourceObservation(
            id="document:0",
            kind="document",
            url="https://example.com",
            final_url=None,
            status=None,
            headers={},
            cookies={},
            body="",
            error=error,
        )
        fetch = FetchResult(
            input="example.com",
            url=resource.url,
            final_url=None,
            status=None,
            headers={},
            cookies={},
            body="",
            mode="requests",
            error=error,
            resources=[resource],
            primary_resource_id=resource.id,
        )

        disposition = cache_disposition(fetch)
        self.assertTrue(disposition.cacheable)
        self.assertEqual(disposition.reason, "requests-error")

        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                cache.set("https://example.com", "requests", None, fetch)

                cached = cache.get("https://example.com", "requests", None, 86400)

            self.assertIsNotNone(cached)
            assert cached is not None
            self.assertEqual(cached.observation.error, error)

    def test_sanity_errors_are_cacheable(self):
        cases = [
            (
                "sanity check failed: no open port for example.com on 443",
                "sanity-no-open-port",
            ),
            (
                "sanity check failed: DNS resolution failed for example.com: [Errno -2]",
                "sanity-dns-error",
            ),
            (
                "sanity check failed: invalid port target: missing host",
                "sanity-invalid-port",
            ),
        ]

        for error, reason in cases:
            with self.subTest(reason=reason):
                fetch = make_sanity_fetch(error)
                disposition = cache_disposition(fetch)
                self.assertTrue(disposition.cacheable)
                self.assertEqual(disposition.reason, reason)

                with TemporaryDirectory() as tmpdir:
                    with CacheStore(Path(tmpdir) / "results.db") as cache:
                        cache.set("https://example.com", "requests", None, fetch)

                        cached = cache.get(
                            "https://example.com", "requests", None, 86400
                        )

                    self.assertIsNotNone(cached)
                    assert cached is not None
                    self.assertEqual(cached.observation.primary_resource.kind, "sanity")
                    self.assertEqual(cached.observation.error, error)

    def test_http_error_status_is_cacheable(self):
        fetch = make_fetch()
        document = ResourceObservation(
            id="document:0",
            kind="document",
            url="https://example.com",
            final_url="https://example.com",
            status=403,
            headers={"server": "cloudflare"},
            cookies={},
            body="Forbidden",
        )
        fetch = FetchResult(
            input=fetch.input,
            url=document.url,
            final_url=document.final_url,
            status=document.status,
            headers=document.headers,
            cookies=document.cookies,
            body=document.body,
            mode=fetch.mode,
            resources=[document],
            primary_resource_id=document.id,
        )

        self.assertTrue(is_cacheable_fetch(fetch))
        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                cache.set("https://example.com", "requests", None, fetch)

                cached = cache.get("https://example.com", "requests", None, 86400)

            self.assertIsNotNone(cached)
            assert cached is not None
            self.assertEqual(cached.observation.status, 403)

    def test_ttl_expiry_returns_none(self):
        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                cache.set("https://example.com", "requests", None, make_fetch())
                cache.conn.execute(
                    "UPDATE fetch_records SET updated_at = ?", (int(time.time()) - 100,)
                )
                cache.conn.commit()

                self.assertIsNone(cache.get("https://example.com", "requests", None, 1))

    def test_ttl_zero_or_negative_ignores_expiry_and_default_is_one_week(self):
        from tech_scan.cache import DEFAULT_CACHE_TTL
        from tech_scan.cli import parse_args

        self.assertEqual(DEFAULT_CACHE_TTL, 7 * 24 * 60 * 60)
        self.assertEqual(parse_args(["scan"]).cache_ttl, 7 * 24 * 60 * 60)
        self.assertEqual(parse_args(["scan", "--cache-ttl", "0"]).cache_ttl, 0)
        self.assertEqual(parse_args(["cache", "dump"]).cache_ttl, 0)

        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                cache.set("https://example.com", "requests", None, make_fetch())
                cache.conn.execute(
                    "UPDATE fetch_records SET updated_at = ?",
                    (int(time.time()) - 365 * 24 * 60 * 60,),
                )
                cache.conn.commit()

                self.assertIsNotNone(
                    cache.get("https://example.com", "requests", None, 0)
                )
                self.assertIsNotNone(
                    cache.get("https://example.com", "requests", None, -1)
                )

    def test_iter_records_enumerates_all_proxies_and_identities_with_optional_filters(
        self,
    ):
        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                cache.set(
                    "https://a.example",
                    "requests",
                    None,
                    make_fetch("requests"),
                    "default",
                )
                cache.set(
                    "https://b.example",
                    "browser",
                    "http://proxy:8080",
                    make_fetch("browser"),
                    "insecure|extension:none",
                )
                cache.conn.execute(
                    "UPDATE fetch_records SET updated_at = ? WHERE target = ?",
                    (int(time.time()) - 500, "https://a.example"),
                )
                cache.conn.commit()

                all_iter = cache.iter_records()
                self.assertNotIsInstance(all_iter, list)
                first = next(all_iter)
                self.assertEqual(
                    (first.target, first.source), ("https://a.example", "requests")
                )
                remaining = list(all_iter)
                all_entries = [first, *remaining]
                self.assertEqual(
                    [(entry.target, entry.source) for entry in all_entries],
                    [
                        ("https://a.example", "requests"),
                        ("https://b.example", "browser"),
                    ],
                )

                browser_only = list(cache.iter_records(source="browser"))
                self.assertEqual(
                    [(entry.target, entry.source) for entry in browser_only],
                    [("https://b.example", "browser")],
                )

                fresh_only = list(cache.iter_records(ttl=60))
                self.assertEqual(
                    [(entry.target, entry.source) for entry in fresh_only],
                    [("https://b.example", "browser")],
                )

                cutoff_only = list(
                    cache.iter_records(min_updated_at=int(time.time()) - 60)
                )
                self.assertEqual(
                    [(entry.target, entry.source) for entry in cutoff_only],
                    [("https://b.example", "browser")],
                )

    def test_iter_records_paginates_across_batches_in_rowid_order_without_temp_btree(
        self,
    ):
        with TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "results.db"
            with CacheStore(db) as cache:
                targets = [
                    ("https://t1.example", "requests"),
                    ("https://t2.example", "browser"),
                    ("https://t3.example", "requests"),
                    ("https://t4.example", "browser"),
                    ("https://t5.example", "requests"),
                ]
                for target, source in targets:
                    cache.set(target, source, None, make_fetch(source), "default")

                paginated = list(cache.iter_records(batch_size=2))
                self.assertEqual(
                    [(entry.target, entry.source) for entry in paginated],
                    targets,
                )

                browser_paginated = list(
                    cache.iter_records(source="browser", batch_size=1)
                )
                self.assertEqual(
                    [(entry.target, entry.source) for entry in browser_paginated],
                    [
                        ("https://t2.example", "browser"),
                        ("https://t4.example", "browser"),
                    ],
                )

                plan_rows = cache.conn.execute(
                    "EXPLAIN QUERY PLAN "
                    "SELECT rowid, target, source, proxy, identity, "
                    "observation_json, created_at, updated_at "
                    "FROM fetch_records "
                    "WHERE rowid > ? AND profile_version = ? "
                    "ORDER BY rowid ASC LIMIT ?",
                    (0, FETCH_PROFILE_VERSION, 256),
                ).fetchall()
                plan_text = " ".join(str(row[-1]) for row in plan_rows).upper()
                self.assertNotIn("TEMP B-TREE", plan_text)

    def test_next_rowid_after_and_rowid_range_filtering(self):
        with TemporaryDirectory() as tmpdir:
            empty_db = Path(tmpdir) / "empty.db"
            empty_db.touch()
            with CacheStore(empty_db, readonly=True) as cache:
                self.assertIsNone(cache.next_rowid_after(0))

            db = Path(tmpdir) / "results.db"
            with CacheStore(db) as cache:
                for idx in range(1, 6):
                    cache.set(
                        f"https://t{idx}.example",
                        "requests",
                        None,
                        make_fetch("requests"),
                        "default",
                    )
                # Create sparse gaps: keep rowids 1, 3, 5
                cache.conn.execute("DELETE FROM fetch_records WHERE rowid IN (2, 4)")
                cache.conn.commit()

            with CacheStore(db, readonly=True) as cache:
                self.assertEqual(cache.next_rowid_after(0), 1)
                self.assertEqual(cache.next_rowid_after(1), 3)
                self.assertEqual(cache.next_rowid_after(3), 5)
                self.assertIsNone(cache.next_rowid_after(5))

                bounded = list(cache.iter_records(min_rowid=2, max_rowid=5))
                self.assertEqual(
                    [entry.target for entry in bounded],
                    ["https://t3.example", "https://t5.example"],
                )
                self.assertEqual(
                    list(cache.iter_records(min_rowid=4, max_rowid=4)),
                    [],
                )
                self.assertEqual(
                    list(cache.iter_records(min_rowid=5, max_rowid=2)),
                    [],
                )

    def test_readonly_store_handles_empty_db_and_special_path_characters(self):
        with TemporaryDirectory() as tmpdir:
            empty_db = Path(tmpdir) / "empty.db"
            empty_db.touch()
            with CacheStore(empty_db, readonly=True) as cache:
                self.assertEqual(list(cache.iter_records()), [])
                self.assertFalse(
                    cache.has("https://example.com", "requests", None, 0, "default")
                )
                self.assertIsNone(
                    cache.get("https://example.com", "requests", None, 0, "default")
                )
            self.assertEqual(empty_db.stat().st_size, 0)

            special_db = Path(tmpdir) / "cache #1?query%20name.db"
            with CacheStore(special_db) as cache:
                cache.set("https://special.example", "requests", None, make_fetch())

            with CacheStore(special_db, readonly=True) as cache:
                entries = list(cache.iter_records())
                self.assertEqual(
                    [e.target for e in entries], ["https://special.example"]
                )

    def test_readonly_store_wal_dir_immutable_fallback_respects_nonempty_wal(self):
        if os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0):
            self.skipTest("directory chmod readonly check requires non-root POSIX")

        with TemporaryDirectory() as tmpdir:
            ro_dir = Path(tmpdir) / "ro"
            ro_dir.mkdir()
            db = ro_dir / "results.db"
            with CacheStore(db) as cache:
                cache.set("https://ro.example", "requests", None, make_fetch())
                cache.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

            wal_path = Path(f"{db}-wal")
            shm_path = Path(f"{db}-shm")
            if shm_path.exists():
                shm_path.unlink()
            if wal_path.exists():
                wal_path.unlink()

            ro_dir.chmod(0o555)
            try:
                with CacheStore(db, readonly=True) as cache:
                    entries = list(cache.iter_records())
                self.assertEqual([e.target for e in entries], ["https://ro.example"])
            finally:
                ro_dir.chmod(0o755)

            # With a non-empty -wal file and no -shm in a read-only dir, do NOT
            # silently fall back to immutable=1 (which would hide uncheckpointed data).
            wal_path.write_bytes(b"nonempty-wal-placeholder")
            if shm_path.exists():
                shm_path.unlink()
            ro_dir.chmod(0o555)
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    CacheStore(db, readonly=True)
            finally:
                ro_dir.chmod(0o755)

    def test_provider_set_does_not_affect_cache_lookup(self):
        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                cache.set("https://example.com", "requests", None, make_fetch())

                self.assertIsNotNone(
                    cache.get("https://example.com", "requests", None, 86400)
                )

    def test_mode_and_proxy_isolate_cache_rows(self):
        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                cache.set(
                    "https://example.com", "requests", "http://proxy:8080", make_fetch()
                )

                self.assertIsNone(
                    cache.get("https://example.com", "requests", None, 86400)
                )
                self.assertIsNone(
                    cache.get(
                        "https://example.com", "browser", "http://proxy:8080", 86400
                    )
                )
                self.assertIsNotNone(
                    cache.get(
                        "https://example.com", "requests", "http://proxy:8080", 86400
                    )
                )

    def test_tls_identity_isolates_cache_rows(self):
        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                cache.set(
                    "https://example.com",
                    "requests",
                    "http://proxy:8080",
                    make_fetch(),
                    "ca:/tmp/ca.pem",
                )

                self.assertIsNone(
                    cache.get(
                        "https://example.com",
                        "requests",
                        "http://proxy:8080",
                        86400,
                        "insecure",
                    )
                )
                self.assertIsNotNone(
                    cache.get(
                        "https://example.com",
                        "requests",
                        "http://proxy:8080",
                        86400,
                        "ca:/tmp/ca.pem",
                    )
                )

    def test_browser_extension_identity_isolates_cache_rows(self):
        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                cache.set(
                    "https://example.com",
                    "browser",
                    None,
                    make_fetch("browser"),
                    "default|extension:ubol:2026.1210.1510",
                )

                self.assertIsNone(
                    cache.get(
                        "https://example.com",
                        "browser",
                        None,
                        86400,
                        "default|extension:none",
                    )
                )
                self.assertIsNotNone(
                    cache.get(
                        "https://example.com",
                        "browser",
                        None,
                        86400,
                        "default|extension:ubol:2026.1210.1510",
                    )
                )

    def test_has_checks_existence_and_ttl_without_deserializing_observation(self):
        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                self.assertFalse(
                    cache.has("https://example.com", "requests", None, 86400, "default")
                )
                cache.set(
                    "https://example.com", "requests", None, make_fetch(), "default"
                )

                with patch(
                    "tech_scan.cache.json.loads",
                    side_effect=AssertionError("should not deserialize observation"),
                ):
                    self.assertTrue(
                        cache.has(
                            "https://example.com", "requests", None, 86400, "default"
                        )
                    )
                    self.assertFalse(
                        cache.has(
                            "https://example.com", "browser", None, 86400, "default"
                        )
                    )
                    self.assertFalse(
                        cache.has(
                            "https://example.com",
                            "requests",
                            "http://proxy:8080",
                            86400,
                            "default",
                        )
                    )
                    self.assertFalse(
                        cache.has(
                            "https://example.com", "requests", None, 86400, "insecure"
                        )
                    )

                cache.conn.execute(
                    "UPDATE fetch_records SET updated_at = ?",
                    (int(time.time()) - 100,),
                )
                cache.conn.commit()

                with patch(
                    "tech_scan.cache.json.loads",
                    side_effect=AssertionError("should not deserialize observation"),
                ):
                    self.assertFalse(
                        cache.has("https://example.com", "requests", None, 1, "default")
                    )
                    self.assertTrue(
                        cache.has("https://example.com", "requests", None, 0, "default")
                    )
                    self.assertTrue(
                        cache.has(
                            "https://example.com", "requests", None, -1, "default"
                        )
                    )

    def test_cache_set_returns_record_without_deserializing_observation(self):
        with TemporaryDirectory() as tmpdir:
            with CacheStore(Path(tmpdir) / "results.db") as cache:
                fetch = make_fetch()
                with patch(
                    "tech_scan.cache.json.loads",
                    side_effect=AssertionError("should not deserialize on set"),
                ):
                    record = cache.set(
                        "https://example.com", "requests", None, fetch, "default"
                    )

                self.assertIsNotNone(record)
                assert record is not None
                self.assertIs(record.observation, fetch)
                self.assertGreater(record.created_at, 0)
                self.assertEqual(record.updated_at, record.created_at)


if __name__ == "__main__":
    unittest.main()
