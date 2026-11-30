"""Measure asset-list response times with and without the cache, using a temporary database.

The requests are complete HTTP requests, including authentication. Set REDIS_URL
to measure Redis instead of the local cache. Only the "assets" cache is affected.
"""

import os
from pathlib import Path
import statistics
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "microservices" / "_shared")]
ASSETS = 2000
REQUESTS = 30


def main():
    with tempfile.TemporaryDirectory(prefix="sprint2-cache-", ignore_cleanup_errors=True) as directory:
        # This must be set before the import, so the benchmark can never use the real database.
        os.environ["DATABASE_PATH"] = str(Path(directory) / "benchmark.db")
        os.environ.pop("SERVICE_NAME", None)
        from app import app
        from auth import token_hash
        import cache
        from database import get_db
        import seed
        from service_registry import ASSETS_URL

        with app.app_context(), get_db() as db:
            seed.add_users(db, 1, "AUDITOR")
            seed.add_assets(db, ASSETS)
            db.execute("INSERT INTO auth_sessions (user_id, token_hash, created_at, expires_at) "
                       "VALUES (1, ?, '2000-01-01', '9999-01-01')", (token_hash("benchmark"),))
        client = app.test_client()

        def request(expected):
            started = time.perf_counter()
            response = client.get(ASSETS_URL, headers={"Authorization": "Bearer benchmark"})
            elapsed = (time.perf_counter() - started) * 1000
            if response.status_code != 200 or response.headers["X-Cache"] != expected:
                sys.exit(f"Expected {expected}, received HTTP {response.status_code} "
                         f"with X-Cache {response.headers.get('X-Cache')}. Is Redis running?")
            return elapsed

        misses, hits = [], []
        for _ in range(REQUESTS):
            with app.app_context():
                cache.invalidate("assets")
            misses.append(request("MISS"))
            hits.append(request("HIT"))

        store = "Redis" if app.config["REDIS_URL"] else "local memory"
        print(f"Listing {ASSETS} assets, {REQUESTS} requests of each kind, cache: {store}\n")
        print(f"{'X-Cache':8} {'Median ms':>10} {'Fastest ms':>11} {'Slowest ms':>11}")
        for label, times in (("MISS", misses), ("HIT", hits)):
            print(f"{label:8} {statistics.median(times):10.2f} {min(times):11.2f} {max(times):11.2f}")
        change = (statistics.median(hits) / statistics.median(misses) - 1) * 100
        print(f"\nMedian response time change with a cache hit: {change:+.1f}%")


if __name__ == "__main__":
    main()
