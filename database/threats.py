from database.connection import fetch_dicts, get_db, utc_now


def create_table(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS threats (
        threat_id INTEGER PRIMARY KEY,
        threat_type TEXT NOT NULL CHECK (threat_type IN (
            'IP Address', 'Domain', 'File Hash', 'Malware Signature', 'Other Indicators'
        )),
        threat_value TEXT NOT NULL CHECK (length(trim(threat_value)) > 0),
        description TEXT NOT NULL,
        severity_level TEXT NOT NULL CHECK (severity_level IN ('Low', 'Medium', 'High', 'Critical')),
        source TEXT NOT NULL,
        date_added TEXT NOT NULL,
        UNIQUE (threat_type, threat_value)
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_threats_type ON threats(threat_type)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_threats_severity ON threats(severity_level)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_threats_value ON threats(threat_value)")


def get_threat_by_id(threat_id):
    row = get_db().execute("SELECT * FROM threats WHERE threat_id = ?", (threat_id,)).fetchone()
    return dict(row) if row is not None else None


def get_threats():
    rows = get_db().execute("SELECT * FROM threats ORDER BY threat_id").fetchall()
    return [dict(row) for row in rows]


def _contains_pattern(value):
    """LIKE pattern for a literal substring; LIKE ignores ASCII case, as lower() did."""
    for character in ("\\", "%", "_"):
        value = value.replace(character, "\\" + character)
    return f"%{value}%"


def search_threats(filters):
    columns = {
        "threat_type": "threat_type", "threat_value": "threat_value",
        "severity_level": "severity_level", "source": "source",
    }
    conditions = []
    values = []
    for field, value in filters.items():
        column = columns[field]
        if field in ("threat_value", "source"):
            # Unlike instr(lower(...)), LIKE does not copy every stored value to lower case.
            conditions.append(f"{column} LIKE ? ESCAPE '\\'")
            value = _contains_pattern(value)
        else:
            conditions.append(f"{column} = ?")
        values.append(value)
    query = "SELECT * FROM threats WHERE " + " AND ".join(conditions) + " ORDER BY threat_id"
    return [dict(row) for row in get_db().execute(query, values).fetchall()]


def find_threat(threat_type, threat_value):
    row = get_db().execute(
        "SELECT * FROM threats WHERE threat_type = ? AND threat_value = ?", (threat_type, threat_value),
    ).fetchone()
    return dict(row) if row is not None else None


def threats_mentioned_in(text):
    """Indicators whose exact value appears in the text as a whole token."""
    tokens = list(dict.fromkeys(text.split()))
    found = []
    # Stay below SQLite's limit on the number of query parameters.
    for start in range(0, len(tokens), 500):
        chunk = tokens[start:start + 500]
        found += fetch_dicts(get_db().execute(
            f"SELECT * FROM threats WHERE threat_value IN ({', '.join('?' * len(chunk))})", chunk,
        ))
    return sorted(found, key=lambda threat: threat["threat_id"])


def insert_threat(data):
    cursor = get_db().execute(
        """INSERT INTO threats (threat_type, threat_value, description, severity_level, source, date_added)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (data["threat_type"], data["threat_value"], data["description"],
         data["severity_level"], data["source"], utc_now()),
    )
    return get_threat_by_id(cursor.lastrowid)


def update_threat(threat_id, updates):
    assignments = ", ".join(f"{field} = ?" for field in updates)
    get_db().execute(
        f"UPDATE threats SET {assignments} WHERE threat_id = ?",
        (*updates.values(), threat_id),
    )
    return get_threat_by_id(threat_id)


def delete_threat(threat_id):
    return get_db().execute("DELETE FROM threats WHERE threat_id = ?", (threat_id,)).rowcount
