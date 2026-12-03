from datetime import datetime
import json
import pathlib
import runpy
import sys

from engine import log
from engine.schema import Alert
from sim.attacks import brute_force_io, device_shutdown, drift, skip_step, spoof_report
from sim.detector import EPOCH, detector
from sim.line import build, quiet

REPO = pathlib.Path(__file__).resolve().parent.parent

# Copied from Team B's test.py (github.com/Rat-mon/FactorySimPy, checked 2026-10-18). If either side changes
# the line, node ids in alerts stop meaning the same thing, so this has to be agreed again.
TEAM_B = {
    "SRC": {"flow_item_type": "item", "inter_arrival_time": 0.8, "blocking": False, "out_edge_selection": "RANDOM"},
    "MACHINE1": {"work_capacity": 4, "processing_delay": 1.1, "blocking": False,
                 "in_edge_selection": "RANDOM", "out_edge_selection": "RANDOM"},
    "BUF1": {"capacity": 4, "delay": 0.5, "mode": "FIFO"},
    "BUF2": {"capacity": 4, "delay": 0.5, "mode": "FIFO"},
}


def run_with(attack=None, until=150, seed=0, topology="single", false_positive_rate=0.0):
    env, nodes = build(seed, topology=topology)
    labels, alerts = [], []
    if attack == "drift":
        env.process(drift(env, labels, nodes["MACHINE1"], 20, 60))
    if attack == "skip_step":
        b1, b2 = (nodes["BUF1"], nodes["BUF2"]) if "BUF1" in nodes else (nodes["BUF1A"], nodes["BUF2A"])
        env.process(skip_step(env, labels, b1, b2, "MACHINE1", 20, 40))
    if attack == "brute_force_io":
        env.process(brute_force_io(env, labels, nodes["MACHINE1"], 20, 50))
    if attack == "device_shutdown":
        env.process(device_shutdown(env, labels, nodes["MACHINE1"], 20, 45))
    if attack == "spoof_report":
        env.process(spoof_report(env, labels, nodes["MACHINE1"], 20, 45))
    env.process(detector(env, nodes, alerts.append, false_positive_rate=false_positive_rate, seed=seed))
    with quiet():
        env.run(until=until)
    return labels, alerts


def test_line_matches_team_b():
    _, nodes = build()
    assert set(nodes) == set(TEAM_B) | {"SINK"}
    for node_id, settings in TEAM_B.items():
        for name, value in settings.items():
            assert getattr(nodes[node_id], name) == value, (node_id, name)
    assert nodes["BUF1"].inbuiltstore.capacity == 4  # the real limit, not just the attribute
    assert (nodes["BUF1"].src_node.id, nodes["BUF1"].dest_node.id) == ("SRC", "MACHINE1")
    assert (nodes["BUF2"].src_node.id, nodes["BUF2"].dest_node.id) == ("MACHINE1", "SINK")


def test_detector_alerts_use_the_shared_schema_fields():
    for attack in ("drift", "skip_step", "brute_force_io", "device_shutdown", "spoof_report"):
        _, alerts = run_with(attack, until=80)
        schema = json.loads((REPO / "schema" / "sample_alert.json").read_text(encoding="utf-8"))
        assert alerts and all(set(a) == set(schema) for a in alerts)
        for a in alerts:
            Alert.model_validate(a)


def test_parallel_topology_runs_cleanly_without_alerts():
    for seed in range(2):
        assert run_with(None, until=200, seed=seed, topology="parallel")[1] == []


def test_false_positive_noise_emits_schema_valid_alerts_on_clean_line():
    labels, alerts = run_with(None, until=150, seed=0, false_positive_rate=0.1)
    assert labels == [] and len(alerts) > 0
    for a in alerts:
        Alert.model_validate(a)


def test_no_alerts_without_an_attack():
    for seed in range(3):
        assert run_with(None, until=500, seed=seed)[1] == []


def test_each_attack_writes_its_label():
    for attack, technique in (("drift", "T0836"), ("skip_step", "T0889")):
        labels, alerts = run_with(attack)
        assert alerts
        [label] = labels
        assert label["technique"] == technique and label["subsystem"] == "MACHINE1"
        assert (label["start"], label["end"]) == ((20, 60) if attack == "drift" else (20, 40))


def test_detector_goes_quiet_once_the_attack_ends():
    labels, alerts = run_with("skip_step", until=200)
    last_s = max((datetime.fromisoformat(a["observed_at"]) - EPOCH).total_seconds() for a in alerts)
    assert alerts and last_s <= labels[0]["end"] + 1


def test_scenario_runner_never_writes_the_live_log(tmp_path, monkeypatch):
    monkeypatch.setattr(log, "LOG", tmp_path / "response.jsonl")
    monkeypatch.setattr(sys, "argv", ["sim.scenario", "drift"])
    with quiet():
        runpy.run_module("sim.scenario", run_name="__main__")
    assert not (tmp_path / "response.jsonl").exists()
    assert (tmp_path / "scenario.jsonl").exists() and (tmp_path / "labels.jsonl").exists()


def test_live_bridge_routes_sim_alerts_through_fastapi_receiver_and_recovers(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from engine.policy import load_settings
    from engine.respond import Responder
    from engine.store import StateStore
    from receiver import main
    from sim.live import run_live

    store = StateStore(":memory:")
    monkeypatch.setattr(log, "LOG", tmp_path / "live.jsonl")
    monkeypatch.setattr(main, "STORE", store)
    monkeypatch.setattr(main, "RESPONDER", Responder(main.RULES, load_settings(), policy_sha256=main.POLICY_SHA256,
                                                     store=store, composite_rules=main.COMPOSITE_RULES))
    monkeypatch.setattr(main, "SEEN", {})
    monkeypatch.setattr(main, "KEY", "live-test-key")
    monkeypatch.setattr(main, "OPERATOR_KEY", "live-op-key")
    tc = TestClient(main.app)

    def send_via_testclient(alert):
        r = tc.post("/alert", json=alert, headers={"X-Alert-Key": "live-test-key"})
        assert r.status_code == 200
        return r.json(), 0.5

    res = run_live(attack="drift", topology="parallel", until=100, seed=0, factor=0, send_fn=send_via_testclient)
    assert res["alerts_sent"] > 5 and 2 in res["acted_tier"].values()
    assert res["good"] > 120 and res["degraded"] < 20
    assert log.verify_chain(tmp_path / "live.jsonl")[0] is True
