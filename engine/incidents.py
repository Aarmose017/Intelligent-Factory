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
    def __init__(self, window, line=True, initial=None, on_save=None, max_history=None,
                 protected_subsystems=None, on_prune=None):
        """line=False: nothing acts on a line (the live receiver today), so no tier contains or resolves an
        incident, and every incident ends when its alerts stop, like tier 0 and 1 do on the line."""
        self.window, self.line = window, line
        self.all = list(initial) if initial else []
        self._by_key = {i["key"]: i for i in self.all}
        self._next_id = max((i["id"] for i in self.all), default=0) + 1
        self._on_save = on_save
        self._on_prune = on_prune
        self.max_history = max_history
        self.protected_subsystems = set(protected_subsystems) if protected_subsystems else None

    def _persist(self, inc):
        if self._on_save is not None:
            self._on_save(inc)

    def _prune(self, now):
        if self.max_history is None or len(self.all) <= self.max_history:
            return
        # On live receiver (line=False), open incidents silent for > window have ended and can be closed.
        if not self.line:
            for i in self.all:
                if i["state"] == "open" and now - i["last_alert"] > self.window:
                    move(i, "resolved", i["last_alert"])
                    self._persist(i)
        # Evict resolved incidents whose post-resolution window has passed (history remains in JSONL/WORM).
        self.all = [
            i for i in self.all
            if i["state"] != "resolved" or now - i.get("resolved_at", i["last_alert"]) <= self.window
        ]
        # Hard memory cap against unique-subsystem floods within a single window:
        # prioritize protected/allowed subsystems and high-tier incidents so fake subsystems
        # can never evict an active slow-drip or cross-class incident on a real machine.
        if len(self.all) > self.max_history:
            prot = self.protected_subsystems

            def _priority(i):
                is_prot = 1 if (prot is not None and i["subsystem"] in prot) else 0
                is_high = 1 if (i["tier"] or 0) >= 2 else 0
                return (is_prot, is_high, i["last_alert"], i["id"])

            kept_ids = {i["id"] for i in sorted(self.all, key=_priority)[-self.max_history:]}
            self.all = [i for i in self.all if i["id"] in kept_ids]
        self._by_key = {i["key"]: i for i in self.all}
        if self._on_prune is not None:
            self._on_prune({i["id"] for i in self.all})

    def correlate(self, alert, now):
        """Return (incident, is_new). An alert joins the latest incident with the same class and subsystem
        while that incident is unresolved, or within `window` after it was resolved. The second part soaks up
        stale readings that keep firing for a moment after recovery."""
        key = (alert.get("incident_class"), alert.get("affected_subsystem"))
        inc = self._by_key.get(key)
        if inc is not None and inc not in self.all[-1:] and not any(i is inc for i in self.all):
            # Defensive resync if tests mutate self.all directly.
            self._by_key = {i["key"]: i for i in self.all}
            inc = self._by_key.get(key)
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
        self._by_key[key] = inc
        self._persist(inc)
        self._prune(now)
        return inc, True
