"""Live end-to-end bridge: FactorySimPy -> Detector -> mTLS HTTP Receiver -> Live LineControl.

Closes the gap between the simulation and the live FastAPI receiver by running the factory line
in real time (scaled by `factor`), POSTing schema-valid alerts over HTTP/mTLS to `receiver/main.py`,
and executing the returned action tier directly on the running line.

    # Against the running hardened Docker mTLS receiver, real time (100 s run):
    docker compose exec receiver python -m sim.live drift parallel

    # Closed-loop Modbus TCP mode (actuators & precondition checks execute over Modbus TCP FC03/FC05):
    docker compose exec receiver python -m sim.live drift parallel 1.0 --modbus
    docker compose exec receiver python -m sim.live skip_step parallel 1.0 --live-approval --modbus

    # Optional speed-up as a third argument, e.g. 0.1 = 10x. The receiver's correlation window and rate limit
    # stay in real seconds, so sped-up runs started back to back can interfere; restart the receiver between them.

    # Against a local uvicorn receiver:
    python -m sim.live skip_step single
"""
from datetime import datetime, timezone
import os
import sys
import time
import uuid

import httpx
import simpy
import simpy.rt

from actions.line import LineControl
from engine.policy import load_settings
from engine.tls import tls_context
from ot.plc import ModbusLineControl, VirtualPLC, modbus_detector
from sim.detector import BAND, detector
from sim.line import build, quiet
from sim.scenario import ATTACKS


def _live_sender(url, key, ctx):
    client = httpx.Client(verify=ctx) if ctx is not None else httpx.Client()
    headers = {"X-Alert-Key": key} if key else {}
    base = url.rsplit("/alert", 1)[0]

    def send(alert):
        t0 = time.perf_counter()
        r = client.post(url, json=alert, headers=headers, timeout=5)
        rtt_ms = (time.perf_counter() - t0) * 1000
        r.raise_for_status()
        return r.json(), rtt_ms

    def poll_approval(inc_id):
        r = client.get(f"{base}/approvals/{inc_id}", headers=headers, timeout=5)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()

    return send, poll_approval, client


def run_live(attack="drift", topology="parallel", until=100, seed=0, factor=1.0,
             send_fn=None, settings=None, live_approval=False, poll_fn=None, use_modbus=False):
    """Run a live attack scenario where every alert travels through the HTTP receiver and returned
    tiers drive LineControl (or a Modbus TCP VirtualPLC when use_modbus=True) on the running simulation.

    live_approval=True: Tier 3 waits for real operator approval via GET /approvals/{incident_id}
    (approve or deny with scripts/operator_cli.py) instead of a fixed operator_delay timeout.
    use_modbus=True: starts a local Modbus TCP VirtualPLC wrapping FactorySimPy and executes every
    Tier 2 isolate, Tier 3 safe state, precondition check, and resume over Modbus TCP (FC01/03/05).
    """
    s = settings or load_settings()
    env = simpy.rt.RealtimeEnvironment(factor=factor, strict=False) if factor > 0 else simpy.Environment()
    env, nodes = build(seed, topology=topology, env=env)
    labels = []
    if attack and attack != "none":
        env.process(ATTACKS[attack](env, labels, nodes))
    plc = None
    if use_modbus:
        plc = VirtualPLC(env, nodes, host="127.0.0.1", port=0).start()
        env.process(plc.scan_loop())
        machines = tuple(k for k in nodes if k.startswith("MACHINE"))
        control = ModbusLineControl(env, host=plc.host, port=plc.port, machines=machines)
    else:
        control = LineControl(env, nodes)
    run_tag = uuid.uuid4().hex[:6]

    client = None
    if send_fn is None:
        url = os.environ.get("ALERT_URL", "https://127.0.0.1:8000/alert" if os.environ.get("TLS_CA_CERT") else "http://127.0.0.1:8000/alert")
        key = os.environ.get("ALERT_KEY")
        send_fn, default_poll, client = _live_sender(url, key, tls_context())
        if poll_fn is None:
            poll_fn = default_poll

    acted_tier = {}      # incident_id -> highest tier already acted on locally
    active_tier = {}     # incident_id -> active disruptive tier while not yet resolved
    alert_counts = {}    # incident_id -> alerts observed for probe verification
    rtts = []
    timeline = []
    real_out = sys.stdout  # keep live status lines visible while quiet() silences FactorySimPy trace spam

    def _log(msg):
        line = f"[t={env.now:5.1f}s] {msg}"
        timeline.append(line)
        print(line, file=real_out, flush=True)

    def _recover(inc_id, tier):
        yield env.timeout(s["operator_delay"])
        while acted_tier.get(inc_id) == tier:
            control.restore_baseline()
            if use_modbus:
                yield env.timeout(0.2)  # allow VirtualPLC scan cycle to apply baseline coil
            window_start = env.now
            yield env.timeout(s["correlation_window"])
            if acted_tier.get(inc_id) != tier:
                return
            if control.at_baseline() and control.last_deviation_at <= window_start:
                if tier == 3 and control.stopped_at is not None:
                    before = alert_counts.get(inc_id, 0)
                    control.resume()
                    if use_modbus:
                        yield env.timeout(0.2)  # allow VirtualPLC scan cycle to apply resume coil
                    probe_s = s.get("probe_window", s["correlation_window"])
                    elapsed = 0.0
                    clean = True
                    while elapsed < probe_s:
                        step = min(s["check_period"], probe_s - elapsed)
                        yield env.timeout(step)
                        elapsed += step
                        if alert_counts.get(inc_id, 0) > before or not control.at_baseline():
                            _log(f"INCIDENT #{inc_id} probe failed (attack still active) -> re-stopping line")
                            control.safe_state()
                            while not control.drained():
                                yield env.timeout(s["check_period"])
                            clean = False
                            break
                    if not clean:
                        continue
                elif not any(oid != inc_id and t >= 2 for oid, t in active_tier.items()):
                    control.resume()
                active_tier.pop(inc_id, None)
                _log(f"INCIDENT #{inc_id} RECOVERED (line back at baseline)")
                return

    def _do_isolate(inc_id, subsystem):
        if subsystem not in control.machines:
            return
        yield control.isolate(subsystem)
        if acted_tier.get(inc_id) == 2:
            other = f" | MACHINE2 still running ({nodes['MACHINE2'].stats['num_item_processed']} processed)" if "MACHINE2" in nodes else ""
            _log(f"INCIDENT #{inc_id} CONTAINED: {subsystem} isolated{other}")
            yield from _recover(inc_id, 2)

    def _do_safe_state(inc_id):
        if live_approval and poll_fn is not None:
            _log(f"INCIDENT #{inc_id} AWAITING LIVE OPERATOR APPROVAL "
                 f"(run: python scripts/operator_cli.py approve {inc_id})")
            while True:
                yield env.timeout(0.5)
                row = poll_fn(inc_id)
                if not row:
                    continue
                if row["status"] == "approved":
                    _log(f"INCIDENT #{inc_id} OPERATOR APPROVED by {row.get('decided_by') or 'operator'} "
                         "-> draining line to safe state")
                    break
                if row["status"] in ("denied", "expired"):
                    _log(f"INCIDENT #{inc_id} OPERATOR {row['status'].upper()} -> keeping line running")
                    active_tier.pop(inc_id, None)
                    if row["status"] == "expired":
                        # Allow subsequent alerts that reopen an expired Tier 3 approval to re-enter polling.
                        acted_tier.pop(inc_id, None)
                    return
        else:
            yield env.timeout(s["operator_delay"])
            _log(f"INCIDENT #{inc_id} OPERATOR CONFIRMED -> draining line to safe state")
        control.safe_state()
        while not control.drained():
            yield env.timeout(s["check_period"])
        _log(f"INCIDENT #{inc_id} CONTAINED: line drained to safe state")
        yield from _recover(inc_id, 3)

    def on_alert(alert):
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        payload = {**alert, "alert_id": f"live-{run_tag}-{alert['alert_id']}",
                   "emitted_at": now_iso, "observed_at": now_iso}
        reply, rtt_ms = send_fn(payload)
        rtts.append(rtt_ms)
        inc_id = reply.get("incident_id")
        if inc_id is not None:
            alert_counts[inc_id] = alert_counts.get(inc_id, 0) + 1
        tier = reply.get("tier")
        if reply.get("decision") == "matched" and tier is not None and tier > acted_tier.get(inc_id, -1):
            acted_tier[inc_id] = tier
            _log(f"ALERT {payload['incident_class']} on {payload['affected_subsystem']} (conf {payload['confidence']}) "
                 f"-> RECEIVER {reply['rule']} Tier {tier} (inc #{inc_id}, {rtt_ms:.1f} ms)")
            if tier == 2:
                active_tier[inc_id] = 2
                env.process(_do_isolate(inc_id, payload["affected_subsystem"]))
            elif tier == 3:
                active_tier[inc_id] = 3
                env.process(_do_safe_state(inc_id))

    if use_modbus:
        env.process(modbus_detector(env, control, on_alert))
    else:
        env.process(detector(env, nodes, on_alert, authorized_stops=lambda: control.held.keys(), seed=seed))
    mode = f", modbus={plc.host}:{plc.port}" if plc is not None else ""
    _log(f"LIVE BRIDGE START: attack={attack}, topology={topology}, speed={1/factor:.0f}x{mode}" if factor > 0
         else f"LIVE BRIDGE START: attack={attack}, topology={topology}{mode}")
    modbus_stats = None
    try:
        with quiet():
            env.run(until=until)
    finally:
        if plc is not None:
            modbus_stats = {"client": control.stats(), "plc": plc.stats()}
            control.close()
            plc.stop()
        if client is not None:
            client.close()

    machines = [n for n in nodes.values() if n.id.startswith("MACHINE")]
    received = nodes["SINK"].stats["num_item_received"]
    processed = sum(m.stats["num_item_processed"] for m in machines)
    bad = max(0, received - processed)
    degraded = min(sum(1 for m in machines for d in m.stats["processing_delay"] if not BAND[0] <= d <= BAND[1]),
                   max(0, received - bad))
    good = received - bad - degraded
    mb_note = (f" | modbus_pkts={modbus_stats['client']['total_packets']} "
               f"(fc03={modbus_stats['client']['fc03']}, fc05={modbus_stats['client']['fc05']}, "
               f"p99={modbus_stats['client']['p99_rtt_ms']:.2f} ms)") if modbus_stats else ""
    _log(f"LIVE BRIDGE DONE: good={good} degraded={degraded} bad={bad} | alerts_sent={len(rtts)} "
         f"| median_rtt={(sorted(rtts)[len(rtts)//2] if rtts else 0):.1f} ms{mb_note}")
    out = {"good": good, "degraded": degraded, "bad": bad, "alerts_sent": len(rtts),
           "rtts_ms": rtts, "acted_tier": acted_tier, "timeline": timeline}
    if modbus_stats is not None:
        out["modbus"] = modbus_stats
    return out


if __name__ == "__main__":
    flags = {"--live-approval", "--modbus"}
    argv = [a for a in sys.argv[1:] if a not in flags]
    use_live_approval = "--live-approval" in sys.argv[1:]
    use_modbus = "--modbus" in sys.argv[1:]
    attack = argv[0] if len(argv) > 0 else "drift"
    topology = argv[1] if len(argv) > 1 else "parallel"
    factor = float(argv[2]) if len(argv) > 2 else 1.0
    # Auto-detect container mTLS certs when executed inside the hardened Docker receiver.
    if not os.environ.get("TLS_CA_CERT") and os.path.exists("/certs/ca.crt"):
        os.environ.setdefault("ALERT_URL", "https://127.0.0.1:8000/alert")
        os.environ["TLS_CA_CERT"] = "/certs/ca.crt"
        os.environ["TLS_CLIENT_CERT"] = "/certs/detector.crt"
        os.environ["TLS_CLIENT_KEY"] = "/certs/detector.key"
    run_live(attack=attack, topology=topology, factor=factor, live_approval=use_live_approval, use_modbus=use_modbus)
