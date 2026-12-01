"""What each external feed reported about an indicator, kept apart from the analysts' own record."""

from database.connection import fetch_dicts, get_db, utc_now


def create_table(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS threat_enrichments (
        enrichment_id INTEGER PRIMARY KEY,
        threat_id INTEGER NOT NULL REFERENCES threats(threat_id) ON DELETE CASCADE,
        feed_name TEXT NOT NULL,
        external_id TEXT NOT NULL,
        confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
        description TEXT NOT NULL,
        retrieved_at TEXT NOT NULL,
        UNIQUE (threat_id, feed_name)
    )""")


def save_enrichment(threat_id, feed_name, data):
    get_db().execute(
        """INSERT INTO threat_enrichments
           (threat_id, feed_name, external_id, confidence, description, retrieved_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT (threat_id, feed_name) DO UPDATE SET external_id = excluded.external_id,
               confidence = excluded.confidence, description = excluded.description,
               retrieved_at = excluded.retrieved_at""",
        (threat_id, feed_name, data["external_id"], data["confidence"], data["description"], utc_now()),
    )


def get_enrichments(threat_id):
    return fetch_dicts(get_db().execute(
        "SELECT * FROM threat_enrichments WHERE threat_id = ? ORDER BY feed_name", (threat_id,),
    ))
