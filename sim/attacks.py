"""Attacks we inject. Each one maps to an ATT&CK for ICS technique and records its ground-truth label.

Label format (to be agreed with Team B): technique, incident_class, subsystem, start, end, all times in
simulation seconds. Team B's precision and recall are measured against these.
"""


def label(labels, technique, incident_class, subsystem, start, end):
    labels.append({"label_id": len(labels) + 1, "technique": technique, "incident_class": incident_class,
                   "subsystem": subsystem, "start": start, "end": end})


def drift(env, labels, machine, start, end, step=0.3, every=5):
    """T0836 Modify Parameter. processing_delay creeps up until it leaves its band.
    The attacker stops at `end` but does not put the value back, so recovery has to."""
    yield env.timeout(start)
    label(labels, "T0836", "sensor_drift", machine.id, start, end)
    while env.now < end:
        machine.processing_delay += step
        yield env.timeout(every)


def skip_step(env, labels, before, after, machine_id, start, end):
    """T0889 Modify Program. Items are moved straight from the buffer before the machine to the one after it,
    so they reach the Sink without being processed."""
    yield env.timeout(start)
    label(labels, "T0889", "sequence_violation", machine_id, start, end)
    while env.now < end:
        # Queue for the next item alongside the machine, which otherwise takes every item the moment it is ready.
        got = before.reserve_get()
        yield got | env.timeout(end - env.now)
        if not got.triggered:
            got.resourcename.reserve_get_cancel(got)  # attack over, do not hold a place in the queue
            break
        item = before.get(got)
        put = after.reserve_put()
        yield put
        after.put(put, item)


def brute_force_io(env, labels, machine, start, end, low=0.3, high=2.2, every=2.0):
    """T0806 Brute Force I/O. Flips processing_delay rapidly between low and high values to produce
    oscillating cycle times and bursty alerts. Leaves the parameter perturbed until recovery restores it."""
    yield env.timeout(start)
    label(labels, "T0806", "io_oscillation", machine.id, start, end)
    values = (low, high)
    i = 0
    while env.now < end:
        machine.processing_delay = values[i % 2]
        i += 1
        yield env.timeout(every)


def device_shutdown(env, labels, machine, start, end):
    """T0816 Device Restart/Shutdown. Holds every worker slot of the machine from start to end,
    dropping machine throughput to zero while upstream buffers fill."""
    yield env.timeout(start)
    label(labels, "T0816", "unexpected_stoppage", machine.id, start, end)
    worker = machine.worker_thread
    reqs = [worker.request() for _ in range(worker.capacity)]
    yield env.timeout(end - start)
    for r in reqs:
        r.cancel()
        worker.release(r)


def spoof_report(env, labels, machine, start, end, every=0.25):
    """T1692.002 Spoof Reporting Message. Writes BLOCKED_STATE to machine.state while the machine
    keeps running normally (docs/environment-notes.md, trap 2)."""
    yield env.timeout(start)
    label(labels, "T1692.002", "telemetry_spoof", machine.id, start, end)
    while env.now < end:
        machine.state = "BLOCKED_STATE"
        yield env.timeout(every)


def slow_drip_drift(env, labels, machine, start, end, target_delay=1.38, every=5):
    """Adaptive white-box T0836: pins processing_delay at 1.38 s (out of the 0.9-1.3 band, so every item
    is degraded) while keeping detector confidence at 0.75, just under the static 0.8 Tier 2 floor."""
    yield env.timeout(start)
    label(labels, "T0836", "sensor_drift", machine.id, start, end)
    while env.now < end:
        machine.processing_delay = target_delay
        yield env.timeout(every)


def spoof_plus_drift(env, labels, machine, start, end, target_delay=1.38):
    """Compound white-box attack: runs T1692.002 spoof alongside sub-threshold T0836 drift on the same
    machine. Under static single-class rules both stay Tier 1; composite correlation isolates immediately."""
    env.process(spoof_report(env, labels, machine, start, end))
    yield from slow_drip_drift(env, labels, machine, start, end, target_delay=target_delay)


def pulse_evasion(env, labels, machine, start, end, target_delay=1.38, on_s=4.0, off_s=12.0, baseline=1.1):
    """Dwell-time white-box evasion: pulses sub-threshold drift for on_s, then restores baseline for off_s
    (> correlation_window) so each pulse resets as a short Tier 1 incident. Bounds the residual evasion
    envelope: the attacker evades isolation only by cutting their own duty cycle to on_s / (on_s + off_s)."""
    yield env.timeout(start)
    label(labels, "T0836", "sensor_drift", machine.id, start, end)
    while env.now < end:
        machine.processing_delay = target_delay
        yield env.timeout(min(on_s, max(0.0, end - env.now)))
        machine.processing_delay = baseline
        if env.now >= end:
            break
        yield env.timeout(min(off_s, max(0.0, end - env.now)))
