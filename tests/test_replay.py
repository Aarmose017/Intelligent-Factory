from engine import log
from sim.replay import delay_sweep, fp_sweep, measures, replay, show, summarise


def small(tmp_path, name):
    return replay(seeds=range(2), operator_delays=(5,), out=tmp_path / name)["by_delay"]["5"]


def test_measures_hold_what_the_layer_promises(tmp_path):
    rows = small(tmp_path, "a")
    assert rows["clean / layer on"]["wrong_actions"] == 0 and rows["clean / layer on"]["bad_items"] == 0
    assert rows["clean / layer on"]["degraded_items"] == 0
    for attack in ("drift", "skip_step", "brute_force_io", "device_shutdown"):
        assert rows[f"{attack} / layer on"]["recovery_rate"] == 1.0
        assert rows[f"{attack} / layer on"]["duplicate_actions"] == 0
    # With a 5 s operator delay, safe state stops some unprocessed items reaching the Sink.
    assert rows["skip_step / layer on"]["bad_items"] < rows["skip_step / layer off"]["bad_items"]
    assert rows["skip_step / layer on"]["safe_state_s"]["median"] > 5  # includes the operator delay
    # Isolating a drifting or oscillating machine cuts off-spec (degraded) output significantly.
    assert rows["drift / layer on"]["degraded_items"] < rows["drift / layer off"]["degraded_items"]
    assert rows["brute_force_io / layer on"]["degraded_items"] < rows["brute_force_io / layer off"]["degraded_items"]
    # Spoofed telemetry triggers tier 1 only, costing zero good items.
    assert rows["spoof_report / layer on"]["good_items"] == rows["clean / layer on"]["good_items"]


def test_attack_runs_have_no_wrong_responses_and_resolve_after_the_attack(tmp_path):
    rows = small(tmp_path, "a")
    for attack, length in (("drift", 40), ("skip_step", 20), ("brute_force_io", 30), ("device_shutdown", 25)):
        row = rows[f"{attack} / layer on"]
        assert row["wrong_actions"] == 0
        assert row["resolve_s"]["median"] > length  # recovery waits until the attacker has stopped


def test_wrong_response_rules():
    label = {"start": 20, "end": 40, "incident_class": "sensor_drift"}
    act = lambda t, cls="sensor_drift": {"event": "decision", "action": "isolate", "t": t, "incident_class": cls}
    run = {"labels": [label], "window": 10, "incidents": [], "good_items": 0, "bad_items": 0,
           "events": [act(25), act(50), act(51), act(19), act(30, "sequence_violation")]}
    # 25 and 50 are inside the attack plus window; 51 is too late, 19 too early, and one has the wrong class.
    assert measures(run)["wrong_actions"] == 3
    assert measures({**run, "labels": []})["wrong_actions"] == 5  # no attack at all: every action is wrong


def test_same_seeds_give_the_same_numbers(tmp_path):
    assert small(tmp_path, "a") == small(tmp_path, "b")


def test_rerunning_replay_into_same_folder_does_not_duplicate_events(tmp_path):
    import json

    skip = {"logged_at", "prev_hash", "entry_hash"}

    def load(p):
        return [{k: v for k, v in json.loads(l).items() if k not in skip}
                for l in p.read_text(encoding="utf-8").splitlines()]

    first = replay(seeds=range(1), operator_delays=(5,), out=tmp_path)
    logfile = tmp_path / "drift-on-0-d5.jsonl"
    first_events = load(logfile)
    second = replay(seeds=range(1), operator_delays=(5,), out=tmp_path)
    second_events = load(logfile)
    assert second == first and second_events == first_events
    assert log.verify_chain(logfile)[0] is True


def test_coverage_counts_threat_analysis_techniques_with_an_action(tmp_path):
    c = replay(seeds=range(1), operator_delays=(5,), out=tmp_path)["coverage"]
    assert c["techniques_in_threat_analysis"] == 18
    assert c["covered"] == ["T0806", "T0816", "T0836", "T0889", "T1692"]


def test_median_and_worst_are_computed_correctly():
    # Found by mutation testing: reporting the best case as "worst" passed every other test.
    assert summarise([3.0, 1.0, 2.0, None]) == {"median": 2.0, "worst": 3.0, "n": 3}
    assert summarise([None, None]) is None and summarise([]) is None


def test_printed_table_matches_the_computed_numbers(tmp_path, capsys):
    results = replay(seeds=range(2), operator_delays=(5,), out=tmp_path)
    show(results)
    out = capsys.readouterr().out
    row = results["by_delay"]["5"]["skip_step / layer on"]
    printed = next(line for line in out.splitlines() if "skip_step / layer on" in line)
    s = row["safe_state_s"]
    assert f"safe state {s['median']:.1f}/{s['worst']:.1f}" in printed
    assert f"recovered {row['recovery_rate']:.0%}" in printed and f"bad {row['bad_items']:.0f}" in printed
    clean = next(line for line in out.splitlines() if "clean / layer off" in line)
    assert "detect -" in clean and "safe state -" in clean and "wrong  -" in clean  # nothing measured shows as -
    assert "5 of 18" in out


def test_replay_leaves_the_live_log_alone(tmp_path):
    before = log.LOG
    small(tmp_path, "a")
    assert log.LOG == before and (tmp_path / "a" / "results.json").exists()


def test_parallel_topology_replay_shows_partial_loss_and_prevents_degraded_items(tmp_path):
    rows = replay(seeds=range(2), operator_delays=(5,), out=tmp_path, topology="parallel")["by_delay"]["5"]
    assert rows["clean / layer on"]["degraded_items"] == 0 and rows["clean / layer on"]["bad_items"] == 0
    # On the parallel line, isolating MACHINE1 during drift cuts degraded items while MACHINE2 keeps producing.
    assert rows["drift / layer on"]["degraded_items"] < rows["drift / layer off"]["degraded_items"]
    assert rows["drift / layer on"]["good_items"] > rows["clean / layer on"]["good_items"] * 0.5
    assert rows["skip_step / layer on"]["bad_items"] < rows["skip_step / layer off"]["bad_items"]


def test_delay_sweep_shows_break_even_degradation_with_slower_operator(tmp_path):
    points = delay_sweep(seeds=range(2), delays=(0, 5, 30), topology="single", out=tmp_path)
    assert [p["operator_delay_s"] for p in points] == [0, 5, 30]
    assert [p["operator_delay_cycles"] for p in points] == [0.0, 6.2, 37.5]
    # Fast confirmation prevents more bad items and loses fewer good items than a 30 s delay.
    assert points[0]["bad_prevented"] > points[2]["bad_prevented"]
    assert points[2]["good_lost"] > points[0]["good_lost"]


def test_fp_sweep_measures_wrong_response_cost_and_rate_limit_protection(tmp_path):
    points = fp_sweep(seeds=range(3), rates=(0.0, 0.10), topology="single", out=tmp_path)
    clean, noisy = points
    assert clean["wrong_actions_limited"] == 0 and clean["good_lost_limited"] == 0
    assert noisy["wrong_actions_unlimited"] > 0 and noisy["good_lost_unlimited"] > 0
    assert noisy["rate_limited_events"] > 0
    assert noisy["good_lost_limited"] <= noisy["good_lost_unlimited"]


def test_replay_with_sweeps_populates_both_topologies_and_tradeoff_curves(tmp_path, capsys):
    res = replay(seeds=range(1), operator_delays=(5,), out=tmp_path, include_sweeps=True)
    assert set(res["by_topology"]) == {"single", "parallel"}
    assert set(res["delay_sweep"]) == {"single", "parallel"}
    assert set(res["fp_sweep"]) == {"single", "parallel"}
    show(res)
    out = capsys.readouterr().out
    assert "break-even sweep" in out and "false-positive self-DoS sweep" in out
