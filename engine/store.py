"""SQLite state store for the live receiver: seen alert IDs, incidents, and Tier 3 operator approvals.

Keeps replay protection, open incidents, and pending approvals across container/process restarts using
Python's standard-library sqlite3 module (no extra dependencies). Tests use ':memory:'.
"""
import json
import pathlib
import sqlite3

DEFAULT_DB = pathlib.Path(__file__).resolve().parent.parent / "logs" / "state.db"
SQLITE_MAX_INT = 2**63 - 1


class StateStore:
    def __init__(self, path=DEFAULT_DB):
        self.path = str(path)
        if self.path != ":memory:":
            pathlib.Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        if self.path != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")
        self._init_schema()

    def _init_schema(self):
        with self.conn:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS seen_alerts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL UNIQUE,
                    seen_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY,
                    incident_class TEXT,
                    subsystem TEXT,
                    state TEXT NOT NULL,
                    tier INTEGER,
                    technique TEXT,
                    opened_at REAL NOT NULL,
                    last_alert REAL NOT NULL,
                    resolved_at REAL,
                    alerts INTEGER NOT NULL,
                    actions_json TEXT NOT NULL,
                    qualified_alerts INTEGER,
                    first_qualified_at REAL
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    incident_id INTEGER PRIMARY KEY,
                    alert_id TEXT,
                    incident_class TEXT,
                    subsystem TEXT,
                    technique TEXT,
                    status TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    decided_at REAL,
                    decided_by TEXT,
                    reason TEXT
                );
                CREATE TABLE IF NOT EXISTS rate_limit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tier INTEGER NOT NULL,
                    ts REAL NOT NULL
                );
                """
            )
            cols = {r[1] for r in self.conn.execute("PRAGMA table_info(incidents)").fetchall()}
            if "qualified_alerts" not in cols:
                self.conn.execute("ALTER TABLE incidents ADD COLUMN qualified_alerts INTEGER")
            if "first_qualified_at" not in cols:
                self.conn.execute("ALTER TABLE incidents ADD COLUMN first_qualified_at REAL")

    def close(self):
        self.conn.close()

    # --- Replay protection (seen alert IDs) ---

    def has_seen(self, alert_id):
        row = self.conn.execute("SELECT 1 FROM seen_alerts WHERE alert_id = ?", (alert_id,)).fetchone()
        return row is not None

    def record_seen(self, alert_id, seen_at, max_seen=10_000):
        with self.conn:
            self.conn.execute(
                "INSERT OR IGNORE INTO seen_alerts (alert_id, seen_at) VALUES (?, ?)",
                (alert_id, seen_at),
            )
            count = self.conn.execute("SELECT COUNT(*) FROM seen_alerts").fetchone()[0]
            if count > max_seen:
                drop = count - max_seen
                self.conn.execute(
                    "DELETE FROM seen_alerts WHERE seq IN (SELECT seq FROM seen_alerts ORDER BY seq ASC LIMIT ?)",
                    (drop,),
                )

    def seen_ids(self):
        rows = self.conn.execute("SELECT alert_id FROM seen_alerts ORDER BY seq ASC").fetchall()
        return [r["alert_id"] for r in rows]

    # --- Incidents ---

    def save_incident(self, inc):
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO incidents (id, incident_class, subsystem, state, tier, technique,
                                       opened_at, last_alert, resolved_at, alerts, actions_json,
                                       qualified_alerts, first_qualified_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    state=excluded.state,
                    tier=excluded.tier,
                    technique=excluded.technique,
                    last_alert=excluded.last_alert,
                    resolved_at=excluded.resolved_at,
                    alerts=excluded.alerts,
                    actions_json=excluded.actions_json,
                    qualified_alerts=excluded.qualified_alerts,
                    first_qualified_at=excluded.first_qualified_at
                """,
                (
                    inc["id"],
                    inc["incident_class"],
                    inc["subsystem"],
                    inc["state"],
                    inc["tier"],
                    inc["technique"],
                    inc["opened_at"],
                    inc["last_alert"],
                    inc.get("resolved_at"),
                    inc["alerts"],
                    json.dumps(inc["actions"]),
                    inc.get("qualified_alerts"),
                    inc.get("first_qualified_at"),
                ),
            )

    def prune_incidents(self, keep_ids):
        """Remove evicted incidents from SQLite (preserving keep_ids and any incident referenced by approvals)."""
        if not keep_ids:
            return
        with self.conn:
            rows = self.conn.execute("SELECT id FROM incidents").fetchall()
            appr_ids = {r[0] for r in self.conn.execute("SELECT incident_id FROM approvals").fetchall()}
            protected = set(keep_ids) | appr_ids
            drop = [(r[0],) for r in rows if r[0] not in protected]
            if drop:
                self.conn.executemany("DELETE FROM incidents WHERE id = ?", drop)

    def load_incidents(self, limit=None):
        if limit is None:
            rows = self.conn.execute("SELECT * FROM incidents ORDER BY id ASC").fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM (SELECT * FROM incidents ORDER BY id DESC LIMIT ?) ORDER BY id ASC",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            inc = {
                "id": r["id"],
                "key": (r["incident_class"], r["subsystem"]),
                "incident_class": r["incident_class"],
                "subsystem": r["subsystem"],
                "state": r["state"],
                "tier": r["tier"],
                "technique": r["technique"],
                "opened_at": r["opened_at"],
                "last_alert": r["last_alert"],
                "alerts": r["alerts"],
                "actions": json.loads(r["actions_json"]),
            }
            if r["resolved_at"] is not None:
                inc["resolved_at"] = r["resolved_at"]
            if r["qualified_alerts"] is not None:
                inc["qualified_alerts"] = r["qualified_alerts"]
            if r["first_qualified_at"] is not None:
                inc["first_qualified_at"] = r["first_qualified_at"]
            out.append(inc)
        return out

    # --- Tier 3 operator approvals ---

    def create_approval(self, incident_id, alert_id, incident_class, subsystem, technique, now, timeout_s):
        existing = self.get_approval(incident_id, now)
        if existing is not None:
            if existing["status"] == "expired":
                # Attack is still actively firing after an approval timed out: open a fresh pending window
                # instead of leaving the incident permanently stuck in expired state.
                expires_at = now + timeout_s
                with self.conn:
                    self.conn.execute(
                        "UPDATE approvals SET alert_id = ?, status = 'pending', created_at = ?, expires_at = ?, "
                        "decided_at = NULL, decided_by = NULL, reason = NULL WHERE incident_id = ?",
                        (alert_id, now, expires_at, incident_id),
                    )
                return self.get_approval(incident_id), True
            return existing, False
        expires_at = now + timeout_s
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO approvals (incident_id, alert_id, incident_class, subsystem, technique,
                                       status, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (incident_id, alert_id, incident_class, subsystem, technique, now, expires_at),
            )
        return self.get_approval(incident_id), True

    # --- Per-tier disruptive rate-limit history ---

    def record_disruptive(self, tier, ts, keep_after=None):
        with self.conn:
            self.conn.execute("INSERT INTO rate_limit_events (tier, ts) VALUES (?, ?)", (tier, ts))
            if keep_after is not None:
                self.conn.execute("DELETE FROM rate_limit_events WHERE tier = ? AND ts <= ?", (tier, keep_after))

    def load_disruptive(self, tier, since=None):
        if since is None:
            rows = self.conn.execute("SELECT ts FROM rate_limit_events WHERE tier = ? ORDER BY ts ASC", (tier,)).fetchall()
        else:
            rows = self.conn.execute("SELECT ts FROM rate_limit_events WHERE tier = ? AND ts > ? ORDER BY ts ASC", (tier, since)).fetchall()
        return [r["ts"] for r in rows]

    def expire_stale(self, now):
        """Mark overdue pending approvals as expired and return the rows that transitioned."""
        rows = self.conn.execute(
            "SELECT * FROM approvals WHERE status = 'pending' AND expires_at <= ? ORDER BY incident_id ASC",
            (now,),
        ).fetchall()
        if not rows:
            return []
        with self.conn:
            self.conn.execute(
                "UPDATE approvals SET status = 'expired', decided_at = ?, reason = 'approval_timeout' "
                "WHERE status = 'pending' AND expires_at <= ?",
                (now, now),
            )
        return [dict(self.conn.execute("SELECT * FROM approvals WHERE incident_id = ?", (r["incident_id"],)).fetchone())
                for r in rows]

    def get_approval(self, incident_id, now=None):
        if not isinstance(incident_id, int) or isinstance(incident_id, bool) or not (1 <= incident_id <= SQLITE_MAX_INT):
            return None
        if now is not None:
            self.expire_stale(now)
        row = self.conn.execute("SELECT * FROM approvals WHERE incident_id = ?", (incident_id,)).fetchone()
        return dict(row) if row is not None else None

    def list_approvals(self, now=None, limit=50):
        if now is not None:
            self.expire_stale(now)
        rows = self.conn.execute(
            "SELECT * FROM approvals ORDER BY incident_id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def decide_approval(self, incident_id, decision, operator, reason, now):
        """Transition a pending approval to 'approved' or 'denied'. Returns (row, error_or_None)."""
        if not isinstance(incident_id, int) or isinstance(incident_id, bool) or not (1 <= incident_id <= SQLITE_MAX_INT):
            return None, "not_found"
        self.expire_stale(now)
        row = self.conn.execute("SELECT * FROM approvals WHERE incident_id = ?", (incident_id,)).fetchone()
        if row is None:
            return None, "not_found"
        if row["status"] != "pending":
            return dict(row), f"already_{row['status']}"
        status = "approved" if decision == "approve" else "denied"
        with self.conn:
            self.conn.execute(
                "UPDATE approvals SET status = ?, decided_at = ?, decided_by = ?, reason = ? WHERE incident_id = ?",
                (status, now, operator, reason, incident_id),
            )
        return self.get_approval(incident_id), None
