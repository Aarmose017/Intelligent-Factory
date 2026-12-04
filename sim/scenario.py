"""Run one attack through the whole loop: inject, detect, decide, act, recover. Same seed, same result.

    python -m sim.scenario skip_step [single|parallel]
    (attacks: drift, skip_step, brute_force_io, device_shutdown, spoof_report, none)
"""
import json
import sys

from actions.line import LineControl
from engine import log
from engine.policy import load_policy, load_settings
from engine.respond import Responder
from sim.attacks import brute_force_io, device_shutdown, drift, skip_step, spoof_report
from sim.detector import detector
from sim.line import build, quiet


def _skip_buffers(nodes):
    return (nodes["BUF1"], nodes["BUF2"]) if "BUF1" in nodes else (nodes["BUF1A"], nodes["BUF2A"])


ATTACKS = {
    "drift": lambda env, labels, n: drift(env, labels, n["MACHINE1"], start=20, end=60),
    "skip_step": lambda env, labels, n: skip_step(env, labels, *_skip_buffers(n), "MACHINE1", start=20, end=40),
    "brute_force_io": lambda env, labels, n: brute_force_io(env, labels, n["MACHINE1"], start=20, end=50),
    "device_shutdown": lambda env, labels, n: device_shutdown(env, labels, n["MACHINE1"], start=20, end=45),
    "spoof_report": lambda env, labels, n: spoof_report(env, labels, n["MACHINE1"], start=20, end=45),
}


def run(attack=None, until=150, seed=0, topology="single", false_positive_rate=0.0):
    env, nodes = build(seed, topology=topology)
    labels = []
    if attack:
        env.process(ATTACKS[attack](env, labels, nodes))
    control = LineControl(env, nodes)
    responder = Responder(load_policy(), load_settings(), env, control)
    env.process(detector(env, nodes, lambda a: responder.handle(a, env.now),
                         authorized_stops=lambda: control.held.keys(),
                         false_positive_rate=false_positive_rate, seed=seed))
    with quiet():
        env.run(until=until)
    return responder, nodes, labels


if __name__ == "__main__":
    log.LOG = log.LOG.parent / "scenario.jsonl"  # keep simulation runs out of the live receiver's log
    attack = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] != "none" else None
    if attack is not None and attack not in ATTACKS:
        sys.exit(f"unknown attack {attack!r}; choose from {', '.join(ATTACKS)}, none")
    topology = sys.argv[2] if len(sys.argv) > 2 else "single"
    responder, nodes, labels = run(attack, topology=topology)
    with (log.LOG.parent / "labels.jsonl").open("a", encoding="utf-8") as f:
        f.writelines(json.dumps(label) + "\n" for label in labels)
    for i in responder.incidents.all:
        print(f"incident {i['id']} {i['incident_class']} {i['technique']} tier {i['tier']} {i['state']} | "
              f"opened {i['opened_at']} contained {i.get('contained_at')} resolved {i.get('resolved_at')} | "
              f"{i['alerts']} alerts, actions {i['actions']}")
    print("labels:", labels)
    print("sink received:", nodes["SINK"].stats["num_item_received"], "| log:", log.LOG)
