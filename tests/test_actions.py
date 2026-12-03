from actions.line import LineControl
from engine.policy import load_policy, load_settings
from engine.respond import Responder
from sim.attacks import drift, skip_step
from sim.detector import detector
from sim.line import build, quiet
from sim.scenario import run

SETTINGS = load_settings()


def decisions(log):
    return [e for e in log if e["event"] == "decision"]


def at(log, event):
    return next(e["t"] for e in log if e["event"] == event)


def test_clean_run_raises_nothing(events):
    responder, _, labels = run(None)
    assert responder.incidents.all == [] and labels == [] and events() == []


def test_drift_alerts_operator_then_isolates_once_and_recovers_after_the_attack(events):
    responder, nodes, labels = run("drift")
    log = events()
    [incident] = responder.incidents.all
    assert incident["technique"] == "T0836" and incident["state"] == "resolved"
    assert incident["actions"] == ["alert_operator", "isolate"]  # escalated once confidence passed 0.8
    assert at(log, "contained") < at(log, "resolved")
    assert any(e["event"] == "precondition_failed" for e in log)  # attacker still active, so no early restart
    assert at(log, "resolved") > labels[0]["end"]
    assert nodes["MACHINE1"].processing_delay == 1.1 and responder.control.held == {}


def test_isolated_machine_works_again_after_recovery(events):
    responder, nodes, _ = run("drift")
    assert responder.incidents.all[0]["state"] == "resolved"
    processed = nodes["MACHINE1"].stats["num_item_processed"]
    with quiet():
        responder.env.run(until=responder.env.now + 20)
    assert nodes["MACHINE1"].stats["num_item_processed"] > processed


def test_overlapping_attacks_both_resolve_and_the_line_restarts(events):
    env, nodes = build()
    labels = []
    control = LineControl(env, nodes)
    responder = Responder(load_policy(), SETTINGS, env, control)
    env.process(drift(env, labels, nodes["MACHINE1"], 20, 60))
    env.process(skip_step(env, labels, nodes["BUF1"], nodes["BUF2"], "MACHINE1", 30, 50))
    env.process(detector(env, nodes, lambda a: responder.handle(a, env.now),
                         authorized_stops=lambda: control.held.keys()))
    with quiet():
        env.run(until=200)
    assert {i["incident_class"] for i in responder.incidents.all} == {"sensor_drift", "sequence_violation"}
    assert all(i["state"] == "resolved" for i in responder.incidents.all)  # no deadlock between the two
    received = nodes["SINK"].stats["num_item_received"]
    with quiet():
        env.run(until=220)
    assert nodes["SINK"].stats["num_item_received"] > received


def test_one_incident_gets_exactly_one_isolation(events):
    responder, _, _ = run("drift")
    log = events()
    assert responder.incidents.all[0]["alerts"] > 10
    assert len([e for e in decisions(log) if e["action"] == "isolate"]) == 1


def test_skip_step_goes_to_safe_state_and_back(events):
    """Sprint 3 exit: an injected attack goes all the way to safe state and back."""
    responder, nodes, labels = run("skip_step")
    log = events()
    [incident] = responder.incidents.all
    assert incident["technique"] == "T0889" and incident["tier"] == 3 and incident["state"] == "resolved"
    decided = decisions(log)[0]["t"]
    assert at(log, "operator_confirmed") - decided == SETTINGS["operator_delay"]  # tier 3 waits for the operator
    assert at(log, "operator_confirmed") <= at(log, "contained") < at(log, "resolved")
    assert at(log, "resolved") > labels[0]["end"]
    # The line runs again after recovery.
    received = nodes["SINK"].stats["num_item_received"]
    with quiet():
        responder.env.run(until=responder.env.now + 20)
    assert nodes["SINK"].stats["num_item_received"] > received


def test_long_skip_step_does_not_resolve_while_attack_is_still_active(events):
    # Regression: at_baseline() alone only checks processing_delay/inter_arrival_time, so a 40 s skip_step
    # used to restart the line mid-attack and spawn a duplicate safe-state incident.
    env, nodes = build()
    labels = []
    responder = Responder(load_policy(), SETTINGS, env, LineControl(env, nodes))
    env.process(skip_step(env, labels, nodes["BUF1"], nodes["BUF2"], "MACHINE1", start=20, end=60))
    env.process(detector(env, nodes, lambda a: responder.handle(a, env.now)))
    with quiet():
        env.run(until=180)
    log = events()
    assert len(responder.incidents.all) == 1
    [incident] = responder.incidents.all
    assert incident["state"] == "resolved" and incident["actions"] == ["safe_state"]
    assert incident["resolved_at"] > labels[0]["end"]
    assert any(e["event"] == "precondition_failed" for e in log)


def test_alert_for_a_machine_we_do_not_have_is_not_isolated(events):
    env, nodes = build()
    responder = Responder(load_policy(), SETTINGS, env, LineControl(env, nodes))
    incident = responder.handle({"incident_class": "sensor_drift", "confidence": 0.9,
                                 "affected_subsystem": "MACHINE9"}, 0)
    assert incident["tier"] == 1 and decisions(events())[0]["reason"] == "unknown_subsystem"


def test_without_a_line_actions_are_logged_not_carried_out(events):
    responder = Responder(load_policy(), SETTINGS)
    responder.handle({"incident_class": "sensor_drift", "confidence": 0.9, "affected_subsystem": "MACHINE1"}, 0)
    assert decisions(events())[0]["action"] == "isolate"


def test_alert_that_is_not_an_object_is_rejected_and_logged(events):
    # B2: anything but a dict crashed the responder.
    responder = Responder(load_policy(), SETTINGS)
    for bad in (None, [], "x"):
        assert responder.handle(bad, 0) is None
    assert [e["event"] for e in events()] == ["rejected"] * 3
    assert responder.incidents.all == []


def test_higher_tier_alert_right_after_recovery_does_not_reopen_the_incident(events):
    # B3: a stale alert asking for a higher tier started safe state on a resolved incident, then the
    # second resolve crashed the simulation. Needs a class with both a tier 2 and a tier 3 rule.
    rules = load_policy() + [{"technique": "T0836", "incident_class": "sensor_drift",
                              "min_confidence": 0.95, "tier": 3}]
    env, nodes = build()
    responder = Responder(rules, SETTINGS, env, LineControl(env, nodes))
    drift_alert = {"incident_class": "sensor_drift", "affected_subsystem": "MACHINE1"}
    incident = responder.handle({**drift_alert, "confidence": 0.9}, 0)
    with quiet():
        env.run(until=40)
    assert incident["state"] == "resolved"
    responder.handle({**drift_alert, "confidence": 0.99}, incident["resolved_at"] + 1)
    with quiet():
        env.run(until=120)
    assert incident["actions"] == ["isolate"] and events()[-1]["event"] == "suppressed"
    assert responder.control.stopped_at is None  # the line was not put into safe state


def test_escalation_during_recovery_hands_over_cleanly(events):
    # An isolated incident is waiting out its recovery window when an alert escalates it to safe state.
    # The old recovery has to stand down, so only one recovery runs and the line ends up running again.
    rules = load_policy() + [{"technique": "T0836", "incident_class": "sensor_drift",
                              "min_confidence": 0.95, "tier": 3}]
    env, nodes = build()
    responder = Responder(rules, SETTINGS, env, LineControl(env, nodes))
    drift_alert = {"incident_class": "sensor_drift", "affected_subsystem": "MACHINE1"}
    incident = responder.handle({**drift_alert, "confidence": 0.9}, 0)
    while not any(e["event"] == "contained" for e in events()):
        with quiet():
            env.run(until=env.now + 0.5)
    with quiet():
        env.run(until=env.now + SETTINGS["operator_delay"] + 1)  # now inside the recovery window
    assert incident["state"] == "contained"
    responder.handle({**drift_alert, "confidence": 0.99}, env.now)
    with quiet():
        env.run(until=env.now + 60)
    log = events()
    assert incident["actions"] == ["isolate", "safe_state"] and incident["state"] == "resolved"
    assert [e["event"] for e in log].count("resolved") == 1
    assert responder.control.held == {} and responder.control.stopped_at is None
    received = nodes["SINK"].stats["num_item_received"]
    with quiet():
        env.run(until=env.now + 20)
    assert nodes["SINK"].stats["num_item_received"] > received


TIER3_DRIFT = [{"technique": "T0836", "incident_class": "sensor_drift", "min_confidence": 0.95, "tier": 3}]
DRIFT = {"incident_class": "sensor_drift", "affected_subsystem": "MACHINE1"}


def test_tier_3_incident_is_not_contained_before_the_line_is_drained(events):
    # Found by mutation testing. Escalate to tier 3 while the isolation is still being set up: the isolation
    # finishes during the operator delay, but containment must wait for the operator and the drain.
    env, nodes = build()
    responder = Responder(load_policy() + TIER3_DRIFT, SETTINGS, env, LineControl(env, nodes))
    responder.handle({**DRIFT, "confidence": 0.9}, 0)
    responder.handle({**DRIFT, "confidence": 0.99}, 0)
    with quiet():
        env.run(until=80)
    log = events()
    assert at(log, "operator_confirmed") <= at(log, "contained")


def test_escalation_just_before_the_old_recovery_wakes_does_not_restart_the_line(events):
    # Found by mutation testing. The old tier 2 recovery wakes while tier 3 is still waiting for the operator.
    # It must stand down, otherwise it restarts the line during safe state and later resolves twice.
    env, nodes = build()
    responder = Responder(load_policy() + TIER3_DRIFT, SETTINGS, env, LineControl(env, nodes))
    incident = responder.handle({**DRIFT, "confidence": 0.9}, 0)
    while incident["state"] != "contained":
        with quiet():
            env.run(until=env.now + 0.1)
    wake = incident["contained_at"] + SETTINGS["operator_delay"] + SETTINGS["correlation_window"]
    with quiet():
        env.run(until=wake - 2)
    responder.handle({**DRIFT, "confidence": 0.99}, env.now)
    with quiet():
        env.run(until=env.now + 80)
    log = events()
    assert [e["event"] for e in log].count("resolved") == 1 and incident["state"] == "resolved"
    assert at(log, "resolved") > at(log, "operator_confirmed")


def test_releasing_an_isolation_that_is_still_queued_frees_the_machine():
    # Found by mutation testing: release() alone leaves a queued request waiting, and it holds a slot later.
    env, nodes = build()
    first, second = LineControl(env, nodes), LineControl(env, nodes)
    first.isolate("MACHINE1")  # takes every slot
    second.isolate("MACHINE1")
    queued = list(second.held["MACHINE1"])
    assert not any(r.triggered for r in queued)  # so these really are still waiting
    second.resume()  # withdrawn before they were granted
    first.resume()
    with quiet():
        env.run(until=30)
    worker = nodes["MACHINE1"].worker_thread
    assert not any(r in worker.users or r in worker.queue for r in queued)
    processed = nodes["MACHINE1"].stats["num_item_processed"]
    with quiet():
        env.run(until=50)
    assert nodes["MACHINE1"].stats["num_item_processed"] > processed  # the machine is not held


def test_another_incidents_recovery_does_not_undo_safe_state():
    # Found by the soak run (seeds 42, 58, 229, 313, 318, 361): an isolated incident's recovery reset the
    # Source to its normal rate while a second incident had the line in safe state, so the line kept
    # producing, never drained, and the safe-state incident never finished.
    env, nodes = build()
    control = LineControl(env, nodes)
    control.safe_state()
    control.restore_baseline()  # what the other incident's recovery does
    assert nodes["SRC"].inter_arrival_time == float("inf")  # still stopped
    assert control.at_baseline()  # our own stop is not an attacker's change, so the other incident can finish
    control.resume()
    assert nodes["SRC"].inter_arrival_time == control.baseline["SRC"]


def test_isolation_during_safe_state_does_not_block_the_drain():
    # Found by the soak run (seeds 58, 361): an isolation that arrived just after safe state started held the
    # machine, so the line could never drain and the safe-state incident never finished.
    env, nodes = build()
    control = LineControl(env, nodes)
    with quiet():
        env.run(until=10)
    control.safe_state()
    done = control.isolate("MACHINE1")
    assert control.held == {}  # the stopping line is already the stronger containment
    with quiet():
        env.run(until=40)
    assert done.triggered and control.drained()


def test_line_is_not_drained_the_moment_the_source_stops():
    # Found by mutation testing: an item can still be on its way out of the Source.
    env, nodes = build()
    control = LineControl(env, nodes)
    control.safe_state()
    assert control.drained() is False


def test_same_seed_same_timeline(events):
    run("drift")
    first = [(e["event"], e.get("t"), e.get("action")) for e in events()]
    run("drift")
    both = [(e["event"], e.get("t"), e.get("action")) for e in events()]
    assert both == first + first


def test_brute_force_io_isolates_once_and_recovers(events):
    responder, nodes, labels = run("brute_force_io")
    [incident] = responder.incidents.all
    assert incident["technique"] == "T0806" and incident["state"] == "resolved"
    assert incident["actions"] == ["log_only", "isolate"] and incident["alerts"] > 5
    assert incident["resolved_at"] > labels[0]["end"]
    assert nodes["MACHINE1"].processing_delay == 1.1


def test_device_shutdown_isolates_once_and_recovers(events):
    responder, nodes, labels = run("device_shutdown")
    [incident] = responder.incidents.all
    assert incident["technique"] == "T0816" and incident["state"] == "resolved"
    assert incident["actions"] == ["isolate"] and incident["resolved_at"] > labels[0]["end"]
    processed = nodes["MACHINE1"].stats["num_item_processed"]
    with quiet():
        responder.env.run(until=responder.env.now + 20)
    assert nodes["MACHINE1"].stats["num_item_processed"] > processed


def test_spoof_report_alerts_operator_without_stopping_healthy_line(events):
    responder, nodes, _ = run("spoof_report")
    [incident] = responder.incidents.all
    assert incident["technique"] == "T1692.002" and incident["tier"] == 1
    assert incident["actions"] == ["alert_operator"]
    _, clean_nodes, _ = run(None)
    assert nodes["SINK"].stats["num_item_received"] == clean_nodes["SINK"].stats["num_item_received"]


def test_parallel_line_isolation_is_partial_production_loss(events):
    # Isolating MACHINE1 on the parallel line halts MACHINE1 while MACHINE2 keeps producing.
    env, nodes = build(0, topology="parallel")
    control = LineControl(env, nodes)
    with quiet():
        env.run(until=20)
    m1_before = nodes["MACHINE1"].stats["num_item_processed"]
    m2_before = nodes["MACHINE2"].stats["num_item_processed"]
    env.process((lambda: (yield control.isolate("MACHINE1")))())
    with quiet():
        env.run(until=40)
    assert nodes["MACHINE1"].stats["num_item_processed"] - m1_before <= 2  # finished in-flight only
    assert nodes["MACHINE2"].stats["num_item_processed"] - m2_before >= 15  # healthy branch kept running
    control.resume()
    m1_after_iso = nodes["MACHINE1"].stats["num_item_processed"]
    with quiet():
        env.run(until=60)
    assert nodes["MACHINE1"].stats["num_item_processed"] > m1_after_iso + 10
