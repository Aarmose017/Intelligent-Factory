"""Incidents. Many alerts become one incident, and each incident moves open -> contained -> resolved.

Simulation runs keep incidents in memory; the live receiver persists them to SQLite via StateStore
so open incidents and replay state survive restarts.
"""

NEXT = {"open": {"contained", "resolved"}, "contained": {"resolved"}, "resolved": set()}


def move(incident, state, now):
    if state not in NEXT[incident["state"]]:
        raise ValueError(f"incident {incident['id']} cannot go from {incident['state']} to {state}")
    incident["state"] = state
    incident[f"{state}_at"] = now


class Incidents:
    def __init__(self, window, line=True, initial=None, on_save=None, max_history=None):
        """line=False: nothing acts on a line (the live receiver today), so no tier contains or resolves an
        incident, and every incident ends when its alerts stop, like tier 0 and 1 do on the line."""
        self.window, self.line = window, line
        self.all = list(initial) if initial else []
        self._next_id = max((i["id"] for i in self.all), default=0) + 1
        self._on_save = on_save
        self.max_history = max_history

    def _persist(self, inc):
        if self._on_save is not None:
            self._on_save(inc)

    def _prune(self, now):
        if self.max_history is None or len(self.all) <= self.max_history:
            return
        # Evict resolved incidents whose post-resolution window has passed (history remains in SQLite/JSONL).
        self.all = [
            i for i in self.all
            if i["state"] != "resolved" or now - i.get("resolved_at", i["last_alert"]) <= self.window
        ]

    def correlate(self, alert, now):
        """Return (incident, is_new). An alert joins the latest incident with the same class and subsystem
        while that incident is unresolved, or within `window` after it was resolved. The second part soaks up
        stale readings that keep firing for a moment after recovery."""
        key = (alert.get("incident_class"), alert.get("affected_subsystem"))
        inc = next((i for i in reversed(self.all) if i["key"] == key), None)
        if (inc and inc["state"] == "open" and (not self.line or (inc["tier"] or 0) < 2)
                and now - inc["last_alert"] > self.window):
            # Tier 0 and 1 change nothing on the line, so they end when their alerts stop.
            move(inc, "resolved", inc["last_alert"])
            self._persist(inc)
        if inc and (inc["state"] != "resolved" or now - inc["resolved_at"] <= self.window):
            inc["last_alert"] = now
            inc["alerts"] += 1
            self._persist(inc)
            return inc, False
        inc = {"id": self._next_id, "key": key, "incident_class": key[0], "subsystem": key[1],
               "state": "open", "tier": None, "technique": None, "opened_at": now, "last_alert": now,
               "alerts": 1, "actions": []}
        self._next_id += 1
        self.all.append(inc)
        self._persist(inc)
        self._prune(now)
        return inc, True
