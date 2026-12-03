# Evaluation results

Owner: Aykhan. Produced by `python -m sim.replay`. Every number below comes straight from that command (`logs/replay/results.json`) and reproduces identically on the same seeds.

## Evaluation assumptions

These are our team's modelling assumptions, not values taken from a real plant.

- **Time unit:** 1 simulation tick = 1 second. Because discrete-event ratios are unit-invariant, cycle multiples are reported alongside seconds (1 item cycle = 0.8 s on the single line, 0.5 s on the parallel line).
- **Harm proxy (3-tier output):** Sink output is split into `good_items` (processed within the 0.9 to 1.3 s band), `degraded_items` (processed out of spec during drift or oscillation), and `bad_items` (bypassed processing during skip-a-step). Physical wear and human safety functions (`T0879`, `T0880`) are not modelled in FactorySimPy.
- **Safe state:** Controlled drain-to-idle (stop the Source and let work-in-progress reach the Sink).
- **Operator confirmation delay:** Swept across `0, 2, 5, 10, 15, 20, 30, 60 s` rather than defended at one fixed value.

## How we measured

- Two topologies: Team B's single-machine line (`SRC -> BUF1 -> MACHINE1 -> BUF2 -> SINK`) and a dual-branch parallel line (`SRC -> BUF1A/B -> MACHINE1/2 -> BUF2A/B -> SINK`) so Tier 2 isolation can demonstrate partial production loss.
- Five ATT&CK for ICS attacks, each with a ground-truth label: `T0836` drift (40 s), `T0889` skip-a-step (20 s), `T0806` brute force I/O (30 s), `T0816` device shutdown (25 s), and `T1692.002` spoofed report (25 s).
- Alerts come from our stand-in detector (`sim/detector.py`), validated against `engine/schema.py`, since Team B does not have a working detector yet.
- 10 fixed seeds per case (200 s horizon). Every case runs paired with the response layer on and off.

## Main results (single line, 5 s operator delay)

Times are median / worst over 10 seeds, in seconds from attack start.

| Scenario | First alert | Safe state | Resolved | Recovery | Wrong | Good (on vs off) | Degraded (on vs off) | Bad (on vs off) |
|---|---|---|---|---|---|---|---|---|
| Clean baseline | - | - | - | - | 0 | 247 vs 247 | 0 vs 0 | 0 vs 0 |
| T0836 Drift | 0.9 / 1.3 | - | 52.3 / 53.3 | 100% | 0 | 184 vs 31 | 8 vs 199 | 0 vs 0 |
| T0806 Brute Force I/O | 0.9 / 1.3 | - | 39.6 / 40.4 | 100% | 0 | 200 vs 35 | 4 vs 213 | 0 vs 0 |
| T0889 Skip-a-step | 2.3 / 3.0 | 10.3 / 11.0 | 35.3 / 36.0 | 100% | 0 | 220 vs 235 | 0 vs 0 | 5 vs 12 |
| T0816 Device shutdown | 5.2 / 6.0 | - | 41.1 / 41.1 | 100% | 0 | 200 vs 219 | 0 vs 0 | 0 vs 0 |
| T1692.002 Spoof report | 2.3 / 3.2 | - | - (Tier 1) | - | 0 | 247 vs 247 | 0 vs 0 | 0 vs 0 |

On the **parallel 2-machine line** (`clean = 395 good items`), isolating `MACHINE1` during `T0836` drift keeps `346` good items (88% of baseline while `MACHINE2` keeps running) and cuts degraded items from `108` down to `6`. For `T0806`, degraded items drop from `170` to `3` while keeping `359` good items.

Policy coverage: **5 of 18** techniques in `docs/threat-analysis.md` (and **5 of 8** core techniques, 62.5%) have an active policy action (`T0806`, `T0816`, `T0836`, `T0889`, `T1692`). All four action tiers (0 to 3) are used across 7 rules.

## Operator delay break-even sweep (`T0889` skip-a-step, single line)

| Operator delay | Cycle multiples | Bad items prevented (of 12.0) | Good items lost |
|---|---|---|---|
| 0 s | 0.0 cycles | 7.9 | 23.1 |
| 2 s | 2.5 cycles | 9.3 | 8.9 |
| 5 s | 6.2 cycles | 7.3 | 14.5 |
| 10 s | 12.5 cycles | 4.3 | 23.9 |
| 15 s | 18.8 cycles | 1.0 | 33.2 |
| 20 s | 25.0 cycles | 0.4 | 40.3 |
| 30 s | 37.5 cycles | 0.4 | 52.8 |
| 60 s | 75.0 cycles | 0.4 | 90.3 |

Two findings stand out:
1. **Past ~15 s (~19 cycles), human-confirmed Tier 3 stops helping.** On a 20 s skip-a-step attack, waiting 15 s or longer prevents 1 item or fewer while costing 33 to 90 good items in downtime.
2. **At 0 s delay, recovery probes too soon.** Because the same delay governs the hold before recovery, a 0 s wait restarts into the live attack during the verification probe, catches the still-active attack, and triggers a second stop cycle, losing more good items than a 2 s hold.

## False-positive self-DoS sweep (clean single line, rate limit ON vs OFF)

Because the stand-in detector has zero background noise by default, we inject per-tick false-positive alerts (0% to 10%) on a clean line to measure the real cost of wrong responses.

| False-positive rate | Good lost (rate limit ON) | Good lost (rate limit OFF) | Wrong actions (ON vs OFF) | Disruptive actions throttled |
|---|---|---|---|---|
| 0.0% | 0.0 | 0.0 | 0.0 vs 0.0 | 0.0 |
| 1.0% | 36.2 | 36.2 | 2.2 vs 2.2 | 0.0 |
| 2.0% | 55.5 | 55.5 | 3.3 vs 3.3 | 0.1 |
| 5.0% | 91.0 | 91.0 | 5.7 vs 5.7 | 1.0 |
| 10.0% | 130.0 | 130.2 | 6.9 vs 6.8 | 3.2 |

Even a 1% per-tick false-positive rate costs 36.2 good items (about 15% of baseline output). The rate limit barely helps here: at 10% it throttles 3.2 actions per run and saves 0.2 good items. Tier 2 and Tier 3 each have their own budget of 2 per 60 s, so a run has to see more than 2 false actions of the same tier inside one minute before anything is throttled. Wrong-action count is slightly higher with the rate limit on because a throttled action becomes a Tier 1 operator alert, which still counts as a wrong action even though it does not stop the line. On the parallel 2-machine line at 10% FPR, the same rate limit throttles 8.7 actions per run and saves 25.2 good items (168.4 lost vs 193.6 unlimited).

## Adaptive white-box evasion (static rules vs composite/sustained rules)

A white-box attacker who reads `policy/policy.yaml` can try to stay under the static `0.8` Tier 2 floor or combine low-tier attacks. We tested three adaptive strategies across 10 fixed seeds comparing static single-class rules against our hardened composite rules (`spoof_with_drift` and `sustained_slow_drift`):

| Adaptive attack (single line) | Static isolated | Hardened isolated | Degraded (static -> hardened) | Good (static -> hardened) | Outcome |
|---|---|---|---|---|---|
| Slow-drip drift (`1.38 s`, `0.75 < 0.8` floor) | 0% | 100% | 213.3 -> 16.3 | 33.7 -> 188.7 | Closed (197.0 degraded prevented, 100% recovery) |
| Compound spoof + sub-threshold drift (`T1692.002 + T0836`) | 0% | 100% | 213.3 -> 4.0 | 33.7 -> 189.0 | Closed (209.3 degraded prevented, 100% recovery) |
| Pulse evasion (`4 s` on / `12 s` off `> 10 s` window) | 0% | 0% | 20.0 -> 20.0 | 227.0 -> 227.0 | Residual duty-cycle bound |

On the **parallel 2-machine line**, `slow_drip_drift` drops from `170` to `13` degraded (`350` good kept), `spoof_plus_drift` drops from `170` to `2` degraded (`351` good kept), and `pulse_evasion` is bounded at `16` degraded (`379` good). To evade our composite and sustained rules, an attacker must restore baseline for longer than the 10 s correlation window between short pulses, which forces a 25% duty cycle and caps degraded output to 20 items (single) / 16 items (parallel) instead of 213 / 170.

## Live mTLS latency budget (200 alerts, Docker receiver)

Measured with `docker compose exec receiver python scripts/bench_latency.py 200` over mandatory X.509 mTLS + `X-Alert-Key` + SQLite WAL persistence (`logs/state.db`) + SHA-256 hash-chained logging:

| Metric | p50 | p95 | p99 | max | Share of 800 ms single cycle (p99) | Share of 500 ms parallel cycle (p99) |
|---|---|---|---|---|---|---|
| End-to-end HTTP + mTLS RTT | 20.43 ms | 24.14 ms | 24.82 ms | 24.97 ms | 3.10% | 4.96% |
| Internal `decision_ms` | 10.91 ms | 14.63 ms | 15.26 ms | 15.57 ms | 1.91% | 3.05% |

## Limits

- Everything runs in FactorySimPy with our injected attacks and stand-in detector. Team B's detector is not part of these numbers.
- Five of 18 threat-analysis techniques (5 of 8 core) are implemented; the other 13 have no policy action yet.
- Good, degraded and bad items are process proxies and do not model physical wear or human safety.

## How to reproduce

    python -m sim.replay

This writes `logs/replay/results.json` and per-run logs in `logs/replay/`. The dashboard (`uvicorn ui.server:app --port 8050`) renders both topologies, all five attacks and both tradeoff curves directly from that file.
