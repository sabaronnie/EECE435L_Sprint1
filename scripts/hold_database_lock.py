"""Lock the database for a short time to demonstrate real 503 responses. No data is changed.

Docker: docker compose exec vulnerabilities python scripts/hold_database_lock.py --seconds 30
Local:  python scripts/hold_database_lock.py --database instance/database.db --seconds 30
"""

import argparse
import os
from pathlib import Path
import sqlite3
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--database", default=os.environ.get("DATABASE_PATH", "instance/database.db"))
    parser.add_argument("--seconds", type=int, default=30, choices=range(1, 121), metavar="1-120")
    arguments = parser.parse_args()
    if not Path(arguments.database).is_file():
        sys.exit(f"Database not found: {arguments.database}")

    connection = sqlite3.connect(arguments.database, timeout=10)
    try:
        connection.execute("BEGIN EXCLUSIVE")
        print(f"Database locked for {arguments.seconds} seconds. Send a request now to receive 503.", flush=True)
        time.sleep(arguments.seconds)
    except KeyboardInterrupt:
        pass
    finally:
        connection.rollback()
        connection.close()
    print("Lock released. Requests work again.")


if __name__ == "__main__":
    main()
