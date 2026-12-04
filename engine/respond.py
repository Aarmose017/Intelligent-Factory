"""Alert in, at most one action per tier per incident out. Shared by the simulation, the live receiver and the
folder replay. With no line to act on, actions are logged as decided but not carried out."""
import time

from engine import log
from engine.incidents import Incidents, move
from engine.policy import _number, load_composite_rules, pick_composite, pick_tier

ACTIONS = {None: "no_rule", 0: "log_only", 1: "alert_operator", 2: "isolate", 3: "safe_state"}


class Responder:
    def __init__(self, rules, settings, env=None, control=None, policy_sha256=None, store=None,
                 composite_rules=None, max_history=None):
        self.rules, self.s, self.env, self.control = rules, settings, env, control
        self.policy_sha256 = policy_sha256
        self.store = store
        self.composite_rules = load_composite_rules() if composite_rules is None else list(composite_rules)
        initial = store.load_incidents(limit=max_history) if store is not None else None
        on_save = store.save_incident if store is not None else None
        on_prune = store.prune_incidents if (store is not None and max_history is not None) else None
        protected = (
            set(control.machines) if control is not None
            else (set(settings["allowed_subsystems"]) if settings.get("allowed_subsystems") else None)
        )
        self.incidents = Incidents(settings["correlation_window"], line=control is not None,
                                   initial=initial, on_save=on_save, max_history=max_history,
                                   protected_subsystems=protected, on_prune=on_prune)
        # Per-tier disruptive timestamps so a Tier 2 flood can never starve Tier 3 emergency safe state;
        # reloaded from SQLite when store is attached so restarts cannot reset the rate-limit budget.
        self.disruptive = {
            2: store.load_disruptive(2) if store is not None else [],
            3: store.load_disruptive(3) if store is not None else [],
        }

    def handle(self, alert, now, received_at=None, clock=None):
        """`now` is in seconds on whatever clock drives correlation (simulation time, or a monotonic clock live).
        The live receiver also passes its ISO arrival time and the perf_counter value at arrival, so each log
        line keeps received_at and decision_ms. The simulation leaves them out and logs its own time."""
        def write(rule, **extra):
            ms = None if clock is None else (time.perf_counter() - clock) * 1000
            if self.policy_sha256:
                extra.setdefault("policy_sha256", self.policy_sha256)
            log.write(alert, rule, now if received_at is None else received_at, ms, t=now, **extra)

        if not isinstance(alert, dict):
            write(None, event="rejected", reason="alert is not an object")
            return None
        inc, new = self.incidents.correlate(alert, now)
        rule = pick_tier(alert, self.rules)
        if rule is not None:
            inc["qualified_alerts"] = inc.get("qualified_alerts", 0) + 1
            if inc.get("first_qualified_at") is None:
                inc["first_qualified_at"] = now
            if self.store is not None:
                self.store.save_incident(inc)
        elif "qualified_alerts" not in inc:
            inc["qualified_alerts"] = 0
            inc["first_qualified_at"] = None
        tier, why = rule["tier"] if rule else None, None
        if rule is None and _number(alert.get("confidence")):
            # A readable alert with no rule gets unmatched_tier, capped at the lowest tier
            # configured for its class so lower confidence never outranks a Tier 0 rule.
            unmatched = self.s.get("unmatched_tier")
            if unmatched is not None:
                class_tiers = [r["tier"] for r in self.rules if r["incident_class"] == alert.get("incident_class")]
                tier = min(unmatched, min(class_tiers)) if class_tiers else unmatched
            why = "no_rule_matched"
        comp = pick_composite(inc, alert, self.incidents.all, self.composite_rules,
                              self.s["correlation_window"], now, rules=self.rules)
        if comp is not None and (tier is None or comp["tier"] > tier):
            rule, tier, why = comp, comp["tier"], comp["name"]
        if tier is not None and tier >= 2:
            limit = self.s["rate_limit"]
            recent = [t for t in self.disruptive[tier] if now - t < limit["per_seconds"]]
            self.disruptive[tier] = recent
            allowed_subs = self.s.get("allowed_subsystems")
            unknown_sub = (
                (self.control is not None and inc["subsystem"] not in self.control.machines)
                or (allowed_subs is not None and inc["subsystem"] not in allowed_subs)
            )
            if unknown_sub:
                tier, why = 1, "unknown_subsystem"  # unknown subsystem cannot isolate, stop the line, or burn budget
            elif len(recent) >= limit["max_actions"]:
                tier, why = 1, "rate_limited"
        # Suppression: an incident only gets another action when an alert asks for a higher tier than it has,
        # and never once it is resolved. Alerts landing just after recovery are stale readings.
        if not new and (inc["state"] == "resolved" or tier is None
                        or tier <= (-1 if inc["tier"] is None else inc["tier"])):
            write(rule, event="suppressed", reason=why, incident_id=inc["id"], tier=tier)
            return inc
        if tier is not None and tier >= 2:
            self.disruptive[tier].append(now)
            if self.store is not None:
                self.store.record_disruptive(tier, now, keep_after=now - self.s["rate_limit"]["per_seconds"])
        inc["tier"], inc["technique"] = tier, rule["technique"] if rule else None
        inc["actions"].append(ACTIONS[tier])
        if self.store is not None:
            self.store.save_incident(inc)
        write(rule, event="decision", action=ACTIONS[tier], reason=why, escalated=not new,
              incident_id=inc["id"], tier=tier)
        if self.control and tier in (2, 3):
            self.env.process(self._isolate(inc) if tier == 2 else self._safe_state(inc))
        return inc

    def _isolate(self, inc):
        yield self.control.isolate(inc["subsystem"])
        if inc["tier"] == 2:  # not escalated while the machine was finishing its items
            self._contain(inc)
            yield from self._recover(inc, 2)

    def _safe_state(self, inc):
        yield self.env.timeout(self.s["operator_delay"])  # tier 3 waits for the operator to confirm
        self._event(inc, "operator_confirmed")
        self.control.safe_state()
        while not self.control.drained():
            yield self.env.timeout(self.s["check_period"])
        self._contain(inc)
        yield from self._recover(inc, 3)

    def _recover(self, inc, tier):
        yield self.env.timeout(self.s["operator_delay"])  # the operator looks at the cause before any restart
        while inc["tier"] == tier:
            self.control.restore_baseline()
            window_start = self.env.now
            yield self.env.timeout(self.s["correlation_window"])
            if inc["tier"] != tier:
                return  # escalated meanwhile, the newer action owns recovery now
            # Precondition: settings stayed at baseline for a whole correlation window. An attacker still
            # active would have changed them again. One slower than that gets through and shows up again as
            # a new incident after the window.
            if self.control.at_baseline():
                if self.control.last_deviation_at > window_start:
                    self._event(inc, "precondition_failed")
                    continue
                if tier == 3 and self.control.stopped_at is not None:
                    # Wait for any still-open Tier 2+ incident (isolating, confirming or draining), any
                    # Tier 2 incident, or any lower-id Tier 3 incident so overlapping recoveries stay
                    # deadlock-free and never resume under an active containment or drain.
                    while (inc["tier"] == tier and self.control.stopped_at is not None
                           and any(i is not inc and i["state"] != "resolved" and (i["tier"] or 0) >= 2
                                   and (i["state"] == "open" or i["tier"] == 2 or i["id"] < inc["id"])
                                   for i in self.incidents.all)):
                        yield self.env.timeout(self.s["check_period"])
                    if inc["tier"] != tier:
                        return
                    if not self.control.at_baseline() or self.control.last_deviation_at > window_start:
                        self._event(inc, "precondition_failed")
                        continue
                    # A stopped line hides flow/routing attacks like skip_step, so run a short live
                    # probe before resolving; any new alert or drift re-stops the line immediately.
                    if self.control.stopped_at is not None and not (yield from self._probe(inc, tier)):
                        if inc["tier"] != tier:
                            return
                        continue
                elif not any(i is not inc and i["state"] != "resolved" and (i["tier"] or 0) >= 2
                             for i in self.incidents.all):
                    self.control.resume()
                move(inc, "resolved", self.env.now)
                self._event(inc, "resolved")
                return
            self._event(inc, "precondition_failed")

    def _probe(self, inc, tier):
        watched = {i["id"]: i["alerts"] for i in self.incidents.all
                   if i["state"] != "resolved" and (i["tier"] or 0) == 3}
        self.control.resume()
        probe_s = self.s.get("probe_window", self.s["correlation_window"])
        period = self.s["check_period"]
        elapsed = 0.0
        while elapsed < probe_s:
            step = min(period, probe_s - elapsed)
            yield self.env.timeout(step)
            elapsed += step
            if inc["tier"] != tier:
                return False
            retriggered = any(i["alerts"] > watched[i["id"]] for i in self.incidents.all
                              if i["id"] in watched and i["state"] != "resolved")
            if retriggered or not self.control.at_baseline():
                self._event(inc, "precondition_failed")
                self.control.safe_state()
                while not self.control.drained():
                    yield self.env.timeout(period)
                return False
        return True

    def _contain(self, inc):
        if inc["state"] == "open":
            move(inc, "contained", self.env.now)
        self._event(inc, "contained")

    def _event(self, inc, event):
        log.write({}, {"technique": inc["technique"], "tier": inc["tier"]}, event=event, incident_id=inc["id"],
                  incident_class=inc["incident_class"], affected_subsystem=inc["subsystem"], t=self.env.now)
