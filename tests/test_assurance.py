from engine.policy import load_policy, load_settings
from engine.respond import Responder
from receiver import watchdog

DRIFT = {"incident_class": "sensor_drift", "confidence": 0.9, "affected_subsystem": "MACHINE1"}
SEQUENCE = {"incident_class": "sequence_violation", "confidence": 0.9, "affected_subsystem": "MACHINE1"}


def limited(max_actions):
    return Responder(load_policy(), {**load_settings(), "rate_limit": {"max_actions": max_actions, "per_seconds": 60}})


def test_alert_with_no_rule_still_reaches_the_operator(events):
    # unknown class, and a known class under its lowest floor (sequence_violation starts at 0.5)
    for alert in ({**DRIFT, "incident_class": "valve_tamper"}, {**SEQUENCE, "confidence": 0.45}):
        inc = Responder(load_policy(), load_settings()).handle(alert, 0)
        assert inc["tier"] == 1 and inc["actions"] == ["alert_operator"] and inc["technique"] is None
        assert events()[-1]["reason"] == "no_rule_matched"
    # null in the policy file goes back to logging only
    inc = Responder(load_policy(), {**load_settings(), "unmatched_tier": None}).handle({**DRIFT, "incident_class": "x"}, 0)
    assert inc["tier"] is None and inc["actions"] == ["no_rule"]


def test_unmatched_alert_never_exceeds_lowest_rule_for_its_class(events):
    # io_oscillation has a Tier 0 rule at 0.4; lower confidence must not jump above Tier 0 or escalate it.
    osc = {"incident_class": "io_oscillation", "affected_subsystem": "MACHINE1"}
    r1 = Responder(load_policy(), load_settings())
    low = r1.handle({**osc, "confidence": 0.2}, 0)
    assert low["tier"] == 0 and low["actions"] == ["log_only"] and events()[-1]["reason"] == "no_rule_matched"

    r2 = Responder(load_policy(), load_settings())
    inc = r2.handle({**osc, "confidence": 0.5}, 0)
    assert inc["tier"] == 0
    r2.handle({**osc, "confidence": 0.2}, 1)
    assert inc["tier"] == 0 and inc["actions"] == ["log_only"]
    assert events()[-1]["event"] == "suppressed"


def test_rate_limit_drops_extra_disruptive_actions_to_tier_1(events):
    responder = limited(1)
    assert responder.handle(DRIFT, 0)["tier"] == 2
    assert responder.handle({**DRIFT, "affected_subsystem": "MACHINE2"}, 10)["tier"] == 1
    assert events()[-1]["reason"] == "rate_limited"


def test_rate_limit_allows_again_after_its_window(events):
    responder = limited(1)
    responder.handle(DRIFT, 0)
    assert responder.handle({**DRIFT, "affected_subsystem": "MACHINE2"}, 61)["tier"] == 2


def test_tier_2_flood_cannot_starve_tier_3_safe_state(events):
    # Security regression: exhausting the Tier 2 isolation budget must never disarm Tier 3 safe state.
    responder = limited(1)
    assert responder.handle(DRIFT, 0)["tier"] == 2
    assert responder.handle({**DRIFT, "affected_subsystem": "MACHINE2"}, 5)["tier"] == 1  # Tier 2 budget full
    assert responder.handle(SEQUENCE, 10)["tier"] == 3  # Tier 3 still fires immediately


def test_rate_limited_incident_can_still_escalate_later(events):
    responder = limited(1)
    responder.handle({**DRIFT, "affected_subsystem": "MACHINE2"}, 0)
    incident = responder.handle(DRIFT, 5)
    assert incident["tier"] == 1
    for t in range(10, 65, 5):  # the attack keeps alerting until the limit window has passed
        responder.handle(DRIFT, t)
    assert incident["tier"] == 2 and incident["actions"] == ["alert_operator", "isolate"]


def test_watchdog_sees_a_dead_layer():
    assert watchdog.alive("http://127.0.0.1:9/health") is False


def test_watchdog_alerts_once_per_change_not_per_check(events, monkeypatch):
    readings = iter([False, False, False, True, True])
    monkeypatch.setattr(watchdog, "alive", lambda url: next(readings))
    watchdog.watch(period=0, checks=5)
    assert [e["status"] for e in events()] == ["response_layer_down", "response_layer_up"]
