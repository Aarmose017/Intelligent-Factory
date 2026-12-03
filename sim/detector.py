"""Stand-in for Team B's detector. Their repo has no detector yet (checked 2026-10-16), so this samples the
line and emits alerts in the shared schema. Replace it with their alerts once they exist."""
from datetime import datetime, timedelta, timezone
import random

from factorysimpy.edges.buffer import Buffer
from factorysimpy.nodes.machine import Machine

BAND = (0.9, 1.3)  # baseline processing_delay is 1.1
EPOCH = datetime(2026, 10, 1, tzinfo=timezone.utc)  # fixed origin so simulated ISO timestamps stay deterministic


def sim_iso(now):
    return (EPOCH + timedelta(seconds=now)).isoformat().replace("+00:00", "Z")


def alert(n, now, incident_class, confidence, subsystem, signal, expected_band, actual):
    ts = sim_iso(now)
    return {"schema_version": "1.0", "alert_id": f"sim-{n}", "emitted_at": ts, "observed_at": ts,
            "incident_class": incident_class, "confidence": round(confidence, 2), "affected_subsystem": subsystem,
            "observed_deviation": {"signal": signal, "expected_band": expected_band, "actual": actual}}


def detector(env, nodes, emit, period=1.0, authorized_stops=None, false_positive_rate=0.0, seed=0):
    """Sample all machines and buffers on single or parallel lines and emit schema-valid alerts.

    authorized_stops: optional callable returning subsystem ids currently isolated by our response layer,
    so authorized isolation is not misreported as an unexpected stoppage (T0816).
    false_positive_rate: optional per-tick probability of emitting a spurious false alert, used to measure
    the real cost of wrong responses under noisy detection.
    """
    machines = [n for n in nodes.values() if isinstance(n, Machine)]
    buffers = [n for n in nodes.values() if isinstance(n, Buffer)]
    in_bufs = {m.id: [b for b in buffers if b.dest_node is m] for m in machines}
    out_bufs = {m.id: [b for b in buffers if b.src_node is m] for m in machines}
    sink = nodes["SINK"]
    fp_rng = random.Random(seed + 10_000)

    n = skipped_before = 0
    prev_processed = {m.id: 0 for m in machines}
    stall_ticks = {m.id: 0 for m in machines}
    spoof_hist = {m.id: [] for m in machines}

    while True:
        yield env.timeout(period)
        stopped_by_us = set(authorized_stops()) if authorized_stops else set()

        for m in machines:
            delays = m.stats["processing_delay"]
            recent = delays[-8:]
            has_low = any(d < BAND[0] for d in recent)
            has_high = any(d > BAND[1] for d in recent)

            # T0806 Brute Force I/O (oscillation / undershoot) vs T0836 Modify Parameter (upward drift).
            if recent and ((has_low and has_high) or delays[-1] < BAND[0]):
                if not BAND[0] <= delays[-1] <= BAND[1]:
                    n += 1
                    conf = min(0.99, 0.6 + (max(recent) - min(recent)) / 3.0) if (has_low and has_high) else 0.5
                    emit(alert(n, env.now, "io_oscillation", conf, m.id,
                               "processing_delay_swing", list(BAND), round(max(recent) - min(recent), 2)))
            elif delays and not BAND[0] <= delays[-1] <= BAND[1]:
                n += 1
                mid = sum(BAND) / 2
                emit(alert(n, env.now, "sensor_drift", min(0.99, 0.5 + abs(delays[-1] - mid) / mid), m.id,
                           "processing_delay", list(BAND), delays[-1]))

            # T0816 Device Restart/Shutdown: zero progress while upstream buffer has items waiting.
            proc_now = m.stats["num_item_processed"]
            waiting = any(len(b.inbuiltstore.ready_items) > 0 for b in in_bufs[m.id])
            if m.id not in stopped_by_us and waiting and proc_now == prev_processed[m.id]:
                stall_ticks[m.id] += 1
            else:
                stall_ticks[m.id] = 0
            prev_processed[m.id] = proc_now
            # Scale threshold by current processing_delay so a legitimately slow drifting machine
            # is not misclassified as an unexpected stoppage.
            delay_val = m.processing_delay if isinstance(m.processing_delay, (int, float)) else BAND[1]
            stall_limit = max(4, int(delay_val * 2) + 1)
            if stall_ticks[m.id] >= stall_limit:
                n += 1
                emit(alert(n, env.now, "unexpected_stoppage", 0.85, m.id,
                           "machine_stall_ticks", [0, stall_limit - 1], stall_ticks[m.id]))

            # T1692.002 Spoof Reporting Message: claims BLOCKED_STATE while output buffer still has room
            # (2-of-4 sliding-window debounce filters 1-tick post-recovery burst transitions).
            out_has_room = any(
                len(b.inbuiltstore.ready_items) + len(b.inbuiltstore.reserved_items) < b.inbuiltstore.capacity
                for b in out_bufs[m.id]
            )
            hist = spoof_hist[m.id]
            hist.append(1 if (m.state == "BLOCKED_STATE" and out_has_room) else 0)
            if len(hist) > 4:
                hist.pop(0)
            if hist[-1] and sum(hist) >= 2:
                n += 1
                emit(alert(n, env.now, "telemetry_spoof", 0.85, m.id,
                           "reported_state_vs_output_buffer", ["PROCESSING_STATE", "IDLE_STATE"], m.state))

        # T0889 Modify Program: every item the Sink receives should have been processed by a machine first.
        total_processed = sum(m.stats["num_item_processed"] for m in machines)
        skipped = sink.stats["num_item_received"] - total_processed
        if skipped > skipped_before:
            n += 1
            emit(alert(n, env.now, "sequence_violation", 0.9, machines[0].id,
                       "items_skipping_machine", [0, 0], skipped - skipped_before))
        skipped_before = max(skipped, skipped_before)

        # Optional false-positive noise injection for measuring the cost of wrong responses.
        if false_positive_rate > 0 and fp_rng.random() < false_positive_rate:
            n += 1
            target = fp_rng.choice(machines).id
            cls = fp_rng.choice(("sensor_drift", "sequence_violation"))
            emit(alert(n, env.now, cls, 0.85, target, "false_positive_noise", list(BAND), 1.9))
