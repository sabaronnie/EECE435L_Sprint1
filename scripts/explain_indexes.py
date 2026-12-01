"""Show query plans and times for audit-log searches with and without their indexes.

The data goes in a temporary database. The date search also shows why its
condition changed: the original condition cannot use an index at all.
"""

import os
from pathlib import Path
import statistics
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "microservices" / "_shared")]
RECORDS = 50000
ROUNDS = 10


def measure(db, query, values):
    plan = "; ".join(row["detail"] for row in db.execute("EXPLAIN QUERY PLAN " + query, values))
    db.execute(query, values).fetchall()  # Fill the page cache first.
    times = []
    for _ in range(ROUNDS):
        started = time.perf_counter()
        rows = db.execute(query, values).fetchall()
        times.append((time.perf_counter() - started) * 1000)
    return plan, statistics.median(times), [tuple(row) for row in rows]


def main():
    with tempfile.TemporaryDirectory(prefix="sprint2-indexes-", ignore_cleanup_errors=True) as directory:
        # This must be set before the import, so this script can never use the real database.
        os.environ["DATABASE_PATH"] = str(Path(directory) / "indexes.db")
        os.environ.pop("SERVICE_NAME", None)
        from app import app
        from database import get_db
        from database.connection import prefix_range
        import seed

        day = seed.timestamp(RECORDS // 2)[:10]
        ordered = "SELECT * FROM logs WHERE {} ORDER BY log_id"
        by_day = ordered.format("timestamp >= ? AND timestamp < ?")
        by_user = ordered.format("COALESCE(user_id, actor_user_id) = ?")
        by_severity = ordered.format("severity_level = ? AND timestamp >= ? AND timestamp < ?")
        by_action = ("SELECT action_performed, COUNT(*) FROM logs GROUP BY action_performed "
                     "ORDER BY action_performed")

        # Title, query and values before, query and values after, and the indexes added in Sprint II.
        cases = (
            ("Records from one day (the index existed, but Sprint I could not use it)",
             ordered.format("substr(timestamp, 1, 10) = ?"), (day,), by_day, prefix_range(day), ()),
            ("One user's history", by_user, (25,), by_user, (25,), ("idx_logs_effective_user",)),
            ("Errors from one day", by_severity, ("Error", *prefix_range(day)),
             by_severity, ("Error", *prefix_range(day)), ("idx_logs_severity_time",)),
            ("Activity report: records for each action", by_action, (), by_action, (), ("idx_logs_action",)),
        )

        with app.app_context():
            db = get_db()
            with db:
                seed.add_users(db, 50)
                seed.add_logs(db, RECORDS)
            print(f"{RECORDS:,} audit records, median of {ROUNDS} runs\n")
            for title, old_query, old_values, new_query, new_values, indexes in cases:
                definitions = [db.execute("SELECT sql FROM sqlite_master WHERE name = ?", (name,)).fetchone()[0]
                               for name in indexes]
                for name in indexes:
                    db.execute(f"DROP INDEX {name}")
                old_plan, old_time, old_rows = measure(db, old_query, old_values)
                for definition in definitions:
                    db.execute(definition)
                new_plan, new_time, new_rows = measure(db, new_query, new_values)
                if old_rows != new_rows:
                    sys.exit(f"{title}: the results are different")
                print(f"{title} ({len(new_rows)} rows, identical results)")
                print(f"  Before: {old_time:8.3f} ms  {old_plan}")
                print(f"  After:  {new_time:8.3f} ms  {new_plan}")
                print(f"  Change: {(new_time / old_time - 1) * 100:+.1f}%\n")


if __name__ == "__main__":
    main()
