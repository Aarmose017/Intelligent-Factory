"""Replay harness: every attack on fixed seeds, our layer on and off, and the Sprint 4 measures from the logs.

    python -m sim.replay            (writes logs/replay/results.json and prints the tables)

All times are simulation seconds. Measures that depend on things the Product Owner has not signed off
(the harm proxy, the time unit) are marked provisional in the output.
"""
import json
import pathlib
import random
import re
import statistics
import sys

from factorysimpy.nodes.machine import Machine

from actions.line import LineControl
from engine import log
from engine.policy import load_composite_rules, load_policy, load_settings
from engine.respond import Responder
from sim.attacks import (
    brute_force_io,
    device_shutdown,
    drift,
    pulse_evasion,
    skip_step,
    slow_drip_drift,
    spoof_plus_drift,
    spoof_report,
)
from sim.detector import BAND, detector
from sim.line import build, quiet

HORIZON = 200
SEEDS = range(10)
DELAY_SWEEP = (0, 2, 5, 10, 15, 20, 30, 60)
FP_RATES = (0.0, 0.01, 0.02, 0.05, 0.10)
CYCLE_TIME = {"single": 0.8, "parallel": 0.5}
ASSUMPTIONS = (
    "1 tick = 1 s (cycle ratios reported alongside seconds); "
    "3-tier output proxy (good / degraded / bad items); "
    "safe state = controlled drain-to-idle; operator delay swept 0-60 s"
)


def _skip_buffers(nodes):
    return (nodes["BUF1"], nodes["BUF2"]) if "BUF1" in nodes else (nodes["BUF1A"], nodes["BUF2A"])


# Same lengths as sim/scenario.py. The seed picks the start, so each run hits a different point in the line's
# cycle. The single-path line has one edge in and one out, so without this every seed gave the identical run.
ATTACKS = {
    "drift": lambda env, labels, n, start: drift(env, labels, n["MACHINE1"], start, start + 40),
    "skip_step": lambda env, labels, n, start: skip_step(env, labels, *_skip_buffers(n), "MACHINE1", start, start + 20),
    "brute_force_io": lambda env, labels, n, start: brute_force_io(env, labels, n["MACHINE1"], start, start + 30),
    "device_shutdown": lambda env, labels, n, start: device_shutdown(env, labels, n["MACHINE1"], start, start + 25),
    "spoof_report": lambda env, labels, n, start: spoof_report(env, labels, n["MACHINE1"], start, start + 25),
}


EVASION_ATTACKS = {
    "slow_drip_drift": (
        "Slow-drip drift (0.75 conf < 0.8 floor)",
        lambda env, labels, n, start: slow_drip_drift(env, labels, n["MACHINE1"], start, start + 40),
    ),
    "spoof_plus_drift": (
        "Compound spoof + sub-threshold drift",
        lambda env, labels, n, start: spoof_plus_drift(env, labels, n["MACHINE1"], start, start + 40),
    ),
    "pulse_evasion": (
        "Pulse evasion (4 s on / 12 s off > 10 s window)",
        lambda env, labels, n, start: pulse_evasion(env, labels, n["MACHINE1"], start, start + 64),
    ),
}


def one_run(attack, seed, layer_on, settings, logfile, topology="single",
            false_positive_rate=0.0, composite_rules=None, attack_fn=None):
    logfile.unlink(missing_ok=True)  # start clean so re-runs never mix old events into measures
    log.LOG = logfile
    env, nodes = build(seed, topology=topology)
    labels = []
    if attack_fn is not None:
        env.process(attack_fn(env, labels, nodes, random.Random(seed).uniform(15, 45)))
    elif attack:
        env.process(ATTACKS[attack](env, labels, nodes, random.Random(seed).uniform(15, 45)))
    control = LineControl(env, nodes) if layer_on else None
    responder = Responder(load_policy(), settings, env, control, composite_rules=composite_rules)
    auth_stops = (lambda: control.held.keys()) if control is not None else None
    env.process(detector(env, nodes, lambda a: responder.handle(a, env.now),
                         authorized_stops=auth_stops, false_positive_rate=false_positive_rate, seed=seed))
    with quiet():
        env.run(until=HORIZON)
    events = [json.loads(line) for line in logfile.read_text(encoding="utf-8").splitlines()] if logfile.exists() else []
    machines = [n for n in nodes.values() if isinstance(n, Machine)]
    received = nodes["SINK"].stats["num_item_received"]
    processed = sum(m.stats["num_item_processed"] for m in machines)
    bad = max(0, received - processed)  # items that reached the Sink without passing a machine
    degraded_raw = sum(1 for m in machines for d in m.stats["processing_delay"] if not BAND[0] <= d <= BAND[1])
    degraded = min(degraded_raw, max(0, received - bad))  # items processed out of spec (drift / oscillation)
    return {"attack": attack, "seed": seed, "layer_on": layer_on, "topology": topology, "labels": labels,
            "events": events, "incidents": responder.incidents.all, "good_items": received - bad - degraded,
            "degraded_items": degraded, "bad_items": bad, "window": settings["correlation_window"]}


def measures(run):
    """The per-run numbers, measured from the attack's start in its ground-truth label."""
    start = run["labels"][0]["start"] if run["labels"] else 0
    decisions = [e for e in run["events"] if e["event"] == "decision"]
    first = {}
    for d in decisions:
        first.setdefault(d["action"], d["t"] - start)
    alerts = [e["t"] for e in run["events"] if e.get("alert_id")]
    contained3 = [e["t"] for e in run["events"] if e["event"] == "contained" and e.get("tier") == 3]
    resolved = [e["t"] for e in run["events"] if e["event"] == "resolved"]
    disruptive = [i for i in run["incidents"] if (i["tier"] or 0) >= 2]
    actions = [d for d in decisions if d["action"] not in ("no_rule", "log_only")]
    label = run["labels"][0] if run["labels"] else None
    # A wrong response: any action with no attack running, or one of the wrong class, or one outside the attack
    # window plus the correlation window (late stale readings are absorbed within that window).
    wrong = [d for d in actions if label is None or d["incident_class"] != label["incident_class"]
             or not label["start"] <= d["t"] <= label["end"] + run["window"]]
    return {
        "detect_s": alerts[0] - start if alerts else None,
        "decide_s": first,
        "safe_state_s": contained3[0] - start if contained3 else None,
        "resolve_s": resolved[-1] - start if resolved else None,
        "recovered": sum(i["state"] == "resolved" for i in disruptive), "disruptive": len(disruptive),
        "duplicate_actions": sum(len(i["actions"]) - len(set(i["actions"])) for i in run["incidents"]),
        "wrong_actions": len(wrong),
        "good_items": run["good_items"], "degraded_items": run.get("degraded_items", 0), "bad_items": run["bad_items"],
    }


def summarise(values):
    values = [v for v in values if v is not None]
    return {"median": statistics.median(values), "worst": max(values), "n": len(values)} if values else None


def coverage():
    threat = pathlib.Path(__file__).resolve().parent.parent / "docs" / "threat-analysis.md"
    listed = set(re.findall(r"^### (T\d{4})", threat.read_text(encoding="utf-8"), re.M))
    acted = {r["technique"].split(".")[0] for r in load_policy()}
    return {"techniques_in_threat_analysis": len(listed), "with_a_policy_action": len(acted & listed),
            "covered": sorted(acted & listed), "not_covered": sorted(listed - acted)}


def _by_delay(seeds, operator_delays, out, topology):
    prefix = "" if topology == "single" else f"{topology}-"
    by_delay = {}
    for delay in operator_delays:
        settings = {**load_settings(), "operator_delay": delay}
        rows = {}
        for attack in (None, *ATTACKS):
            for layer_on in (True, False):
                runs = [measures(one_run(attack, s, layer_on, settings,
                                         out / f"{prefix}{attack}-{'on' if layer_on else 'off'}-{s}-d{delay}.jsonl",
                                         topology=topology))
                        for s in seeds]
                actions = sorted({a for m in runs for a in m["decide_s"]})
                rows[f"{attack or 'clean'} / layer {'on' if layer_on else 'off'}"] = {
                    "detect_s": summarise([m["detect_s"] for m in runs]),
                    "decide_s": {a: summarise([m["decide_s"].get(a) for m in runs]) for a in actions},
                    "safe_state_s": summarise([m["safe_state_s"] for m in runs]),
                    "resolve_s": summarise([m["resolve_s"] for m in runs]),
                    "recovery_rate": (sum(m["recovered"] for m in runs) / sum(m["disruptive"] for m in runs)
                                      if any(m["disruptive"] for m in runs) else None),
                    "duplicate_actions": sum(m["duplicate_actions"] for m in runs),
                    # Only counted with the layer on: with it off nothing is carried out.
                    "wrong_actions": sum(m["wrong_actions"] for m in runs) if layer_on else None,
                    "good_items": statistics.mean(m["good_items"] for m in runs),
                    "degraded_items": statistics.mean(m["degraded_items"] for m in runs),
                    "bad_items": statistics.mean(m["bad_items"] for m in runs),
                }
        by_delay[str(delay)] = rows
    return by_delay


def delay_sweep(seeds=SEEDS, delays=DELAY_SWEEP, topology="single", out=None):
    """Sweep Tier 3 operator confirmation delay to find the human-in-the-loop break-even point
    on skip_step (bad items prevented vs. good items lost)."""
    out = out or log.LOG.parent / "replay"
    out.mkdir(parents=True, exist_ok=True)
    live_log = log.LOG
    base_settings = load_settings()
    cycle = CYCLE_TIME[topology]
    points = []
    try:
        off_runs = [measures(one_run("skip_step", s, False, base_settings,
                                     out / f"_sweep-off-{topology}-{s}.jsonl", topology=topology))
                    for s in seeds]
        good_off = statistics.mean(m["good_items"] for m in off_runs)
        bad_off = statistics.mean(m["bad_items"] for m in off_runs)
        for d in delays:
            settings = {**base_settings, "operator_delay": d}
            on_runs = [measures(one_run("skip_step", s, True, settings,
                                        out / f"_sweep-on-{topology}-{s}-d{d}.jsonl", topology=topology))
                       for s in seeds]
            good_on = statistics.mean(m["good_items"] for m in on_runs)
            bad_on = statistics.mean(m["bad_items"] for m in on_runs)
            points.append({
                "operator_delay_s": d,
                "operator_delay_cycles": round(d / cycle, 1),
                "safe_state_s": summarise([m["safe_state_s"] for m in on_runs]),
                "resolve_s": summarise([m["resolve_s"] for m in on_runs]),
                "good_on": round(good_on, 2),
                "good_off": round(good_off, 2),
                "good_lost": round(max(0.0, good_off - good_on), 2),
                "bad_on": round(bad_on, 2),
                "bad_off": round(bad_off, 2),
                "bad_prevented": round(max(0.0, bad_off - bad_on), 2),
                "recovery_rate": (sum(m["recovered"] for m in on_runs) / sum(m["disruptive"] for m in on_runs)
                                  if any(m["disruptive"] for m in on_runs) else None),
            })
    finally:
        log.LOG = live_log
    return points


def fp_sweep(seeds=SEEDS, rates=FP_RATES, topology="single", out=None):
    """Measure the real cost of wrong responses on a clean line under increasing detector false-positive
    rates, comparing the configured rate limit (ON) against an unlimited response layer (OFF)."""
    out = out or log.LOG.parent / "replay"
    out.mkdir(parents=True, exist_ok=True)
    live_log = log.LOG
    base_settings = load_settings()
    unlimited_settings = {**base_settings, "rate_limit": {"max_actions": 10_000, "per_seconds": 60}}
    points = []
    try:
        clean_runs = [one_run(None, s, True, base_settings, out / f"_fp-clean-{topology}-{s}.jsonl",
                              topology=topology, false_positive_rate=0.0) for s in seeds]
        baseline_good = statistics.mean(r["good_items"] for r in clean_runs)
        for rate in rates:
            lim_raw = [one_run(None, s, True, base_settings,
                               out / f"_fp-lim-{topology}-{s}-{rate}.jsonl",
                               topology=topology, false_positive_rate=rate) for s in seeds]
            unlim_raw = [one_run(None, s, True, unlimited_settings,
                                 out / f"_fp-unlim-{topology}-{s}-{rate}.jsonl",
                                 topology=topology, false_positive_rate=rate) for s in seeds]
            lim_m = [measures(r) for r in lim_raw]
            unlim_m = [measures(r) for r in unlim_raw]
            good_lim = statistics.mean(r["good_items"] for r in lim_raw)
            good_unlim = statistics.mean(r["good_items"] for r in unlim_raw)
            throttled = statistics.mean(
                sum(1 for e in r["events"] if e.get("reason") == "rate_limited") for r in lim_raw
            )
            points.append({
                "fp_rate": rate,
                "baseline_good": round(baseline_good, 2),
                "good_limited": round(good_lim, 2),
                "good_unlimited": round(good_unlim, 2),
                "good_lost_limited": round(max(0.0, baseline_good - good_lim), 2),
                "good_lost_unlimited": round(max(0.0, baseline_good - good_unlim), 2),
                "wrong_actions_limited": round(statistics.mean(m["wrong_actions"] for m in lim_m), 2),
                "wrong_actions_unlimited": round(statistics.mean(m["wrong_actions"] for m in unlim_m), 2),
                "rate_limited_events": round(throttled, 2),
            })
    finally:
        log.LOG = live_log
    return points


def evasion_eval(seeds=SEEDS, topology="single", out=None):
    """Evaluate white-box adaptive attacks comparing static single-class rules against hardened
    composite + sustained-anomaly rules."""
    out = out or log.LOG.parent / "replay"
    out.mkdir(parents=True, exist_ok=True)
    live_log = log.LOG
    base_settings = load_settings()
    hardened_comp = load_composite_rules()
    rows = []
    try:
        for name, (desc, fn) in EVASION_ATTACKS.items():
            static_runs = [
                one_run(name, s, True, base_settings, out / f"_ev-static-{topology}-{name}-{s}.jsonl",
                        topology=topology, composite_rules=[], attack_fn=fn)
                for s in seeds
            ]
            hard_runs = [
                one_run(name, s, True, base_settings, out / f"_ev-hard-{topology}-{name}-{s}.jsonl",
                        topology=topology, composite_rules=hardened_comp, attack_fn=fn)
                for s in seeds
            ]
            static_deg = statistics.mean(r["degraded_items"] for r in static_runs)
            hard_deg = statistics.mean(r["degraded_items"] for r in hard_runs)
            static_iso = sum(any(e.get("action") == "isolate" for e in r["events"]) for r in static_runs) / len(seeds)
            hard_iso = sum(any(e.get("action") == "isolate" for e in r["events"]) for r in hard_runs) / len(seeds)
            hard_disp = [i for r in hard_runs for i in r["incidents"] if (i["tier"] or 0) >= 2]
            hard_rec = (sum(i["state"] == "resolved" for i in hard_disp) / len(hard_disp)) if hard_disp else None
            rows.append({
                "attack": name,
                "label": desc,
                "static_good": round(statistics.mean(r["good_items"] for r in static_runs), 2),
                "static_degraded": round(static_deg, 2),
                "static_isolated_rate": round(static_iso, 2),
                "hardened_good": round(statistics.mean(r["good_items"] for r in hard_runs), 2),
                "hardened_degraded": round(hard_deg, 2),
                "hardened_isolated_rate": round(hard_iso, 2),
                "hardened_recovery_rate": round(hard_rec, 2) if hard_rec is not None else None,
                "degraded_prevented": round(max(0.0, static_deg - hard_deg), 2),
            })
    finally:
        log.LOG = live_log
    return rows


def replay(seeds=SEEDS, operator_delays=(5, 30), out=None, topology="single", include_sweeps=False):
    out = out or log.LOG.parent / "replay"
    out.mkdir(parents=True, exist_ok=True)
    live_log = log.LOG
    results = {
        "assumptions": ASSUMPTIONS,
        "provisional": ASSUMPTIONS,
        "topology": topology,
        "cycle_time_s": CYCLE_TIME[topology],
        "horizon_s": HORIZON,
        "seeds": list(seeds),
        "coverage": coverage(),
        "by_delay": {},
    }
    try:
        results["by_delay"] = _by_delay(seeds, operator_delays, out, topology)
        if include_sweeps:
            other = "parallel" if topology == "single" else "single"
            results["by_topology"] = {
                topology: {"cycle_time_s": CYCLE_TIME[topology], "by_delay": results["by_delay"]},
                other: {"cycle_time_s": CYCLE_TIME[other], "by_delay": _by_delay(seeds, operator_delays, out, other)},
            }
            results["delay_sweep"] = {
                t: delay_sweep(seeds=seeds, topology=t, out=out) for t in ("single", "parallel")
            }
            results["fp_sweep"] = {
                t: fp_sweep(seeds=seeds, topology=t, out=out) for t in ("single", "parallel")
            }
            results["evasion"] = {
                t: evasion_eval(seeds=seeds, topology=t, out=out) for t in ("single", "parallel")
            }
    finally:
        log.LOG = live_log
    (out / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


def show(results):
    c = results["coverage"]
    cycle = results.get("cycle_time_s", 0.8)
    print(f"policy coverage: {c['with_a_policy_action']} of {c['techniques_in_threat_analysis']} threat-analysis "
          f"techniques have an action {c['covered']}")
    for delay, rows in results["by_delay"].items():
        print(f"\noperator delay {delay} s ({float(delay) / cycle:.1f} cycles)  [{results.get('assumptions', '')}]")
        for name, r in rows.items():
            fmt = lambda s: f"{s['median']:.1f}/{s['worst']:.1f}" if s else "-"
            decide = ", ".join(f"{a} {fmt(s)}" for a, s in r["decide_s"].items()) or "-"
            rate = f"{r['recovery_rate']:.0%}" if r["recovery_rate"] is not None else "-"
            print(f"  {name:28} detect {fmt(r['detect_s']):10} decide [{decide}]  safe state {fmt(r['safe_state_s']):10}"
                  f" resolved {fmt(r['resolve_s']):11}"
                  f" recovered {rate:5} dup {r['duplicate_actions']} wrong {r['wrong_actions'] if r['wrong_actions'] is not None else '-':>2}"
                  f"  good {r['good_items']:.0f} deg {r.get('degraded_items', 0):.0f} bad {r['bad_items']:.0f}")
    if "delay_sweep" in results:
        print("\noperator delay break-even sweep (skip_step, single line):")
        for p in results["delay_sweep"]["single"]:
            print(f"  delay {p['operator_delay_s']:2} s ({p['operator_delay_cycles']:5.1f} cyc)  "
                  f"bad prevented {p['bad_prevented']:4.1f}/{p['bad_off']:.1f}  good lost {p['good_lost']:5.1f}")
    if "fp_sweep" in results:
        print("\nfalse-positive self-DoS sweep (clean single line, rate limit ON vs OFF):")
        for p in results["fp_sweep"]["single"]:
            print(f"  fp {p['fp_rate']*100:4.1f}%  good lost: limited {p['good_lost_limited']:5.1f} vs unlimited {p['good_lost_unlimited']:5.1f}  "
                  f"wrong actions {p['wrong_actions_limited']:4.1f} vs {p['wrong_actions_unlimited']:4.1f}  throttled {p['rate_limited_events']:4.1f}")
    if "evasion" in results:
        print("\nadaptive white-box evasion evaluation (static rules vs composite/sustained rules, single line):")
        for p in results["evasion"]["single"]:
            print(f"  {p['attack']:18} degraded: {p['static_degraded']:5.1f} -> {p['hardened_degraded']:5.1f}  "
                  f"isolated: {p['static_isolated_rate']*100:3.0f}% -> {p['hardened_isolated_rate']*100:3.0f}%  "
                  f"saved {p['degraded_prevented']:5.1f} degraded")
    print("\n(median/worst seconds from attack start)")


if __name__ == "__main__":
    show(replay(include_sweeps=True))
    print("written:", log.LOG.parent / "replay" / "results.json", file=sys.stderr)
