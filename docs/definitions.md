# Shared definitions

Owner: Joshua. Drafted by Aykhan. An in-depth review is planned as future work. One or two lines each.

These have to match the code, the alert schema (`schema/sample_alert.json`), the
policy file, the threat analysis and the environment notes. If one of those
changes, change the definition here in the same pull request.

## The six terms on the card

**Alert.** One JSON message from Team B's detector saying a process signal left
its expected band. It has an `alert_id`, an `incident_class`, a `confidence`
between 0 and 1 and an `affected_subsystem`, in the format of
`schema/sample_alert.json`. The receiver and the folder replay check it in
`engine/schema.py`: `schema_version` "1.0", non-empty text for the id, class and
subsystem, `emitted_at` and `observed_at` in ISO 8601 with a timezone, and a
`confidence` that is a real number from 0 to 1. Anything else is rejected and
logged with the failing fields. Extra fields such as `observed_deviation` are
allowed. An unknown `incident_class` is not rejected. Like an alert whose
confidence is under every floor for its class, it matches no rule and gets
`unmatched_tier` from the policy file, which is 1 (alert operator), capped at
the lowest tier configured for that class so lower confidence never outranks a
tier 0 rule. Only 0 or 1 is allowed there, so an alert we have no rule for
never stops a machine.

**Incident.** What our layer treats as one problem on the line. It can be built
from many alerts and gets one record. An alert joins it if it has the same class
and subsystem and the incident is unresolved, or was resolved less than one
correlation window ago. A later alert only causes another action if it asks for a
higher tier. **Note:** moving up a tier replaces the earlier single-decision rule so
gradual drift can alert first and isolate once confidence crosses 0.8. On the live receiver no line is attached directly, so nothing contains or resolves an
incident inside FastAPI; incidents, seen `alert_id`s, rate-limit history, and pending Tier 3
operator approvals persist in SQLite (`logs/state.db`), and Tier 3 decisions open an
authenticated approval gate (`GET/POST /approvals`) polled by `sim/live.py --live-approval`
or decided via `scripts/operator_cli.py`. Every live incident ends when its alerts stop for
one correlation window, the way tier 0 and 1 incidents do on the line.

**Action tier.** How disruptive our response is, picked by the policy rule that
matches the incident. 0 log only, 1 alert the operator, 2 isolate the subsystem,
3 safe state with operator confirmation. When two rules match, the higher tier
wins. Tier 3 never runs without confirmation.

**Contained.** The action for the incident has run, its effect shows up in the
telemetry, and the deviation is not spreading to other subsystems. A logged
action is not enough on its own, because some changes to the simulation do not
take effect (environment notes, traps 1 to 3). Only tier 2 and 3 can contain an
incident, since tier 0 and 1 do not touch the line.

**Resolved.** The line is back to normal operation, the precondition check before
return to normal has passed (build step 8), and the incident is closed. The
precondition checks that parameters stayed at their normal values for a whole
correlation window, and for Tier 3 safe state also verifies a short live probe
window after resume with no new alerts, so neither parameter nor routing attacks
can restart the line while still active.

**Safe state.** The Source stops generating, every item already on the line
reaches the Sink, and every machine is idle. Nothing enters and nothing is left
in progress. This is built and tested (`actions/line.py`). It is what tier 3
drives the line to. Check it with counts, Sink received equal to Source
generated, not with the Source's `state`, which still reads `GENERATING_STATE`
after it has been stopped.

## Other terms we use

**Incident class.** The kind of deviation Team B reports, for example
`sensor_drift` or `sequence_violation`. It describes what the process did, not
who caused it. The policy matches on this field.

**Technique.** An ATT&CK for ICS technique ID, for example T0836, from
`docs/threat-analysis.md`. It describes the cause we injected. Team B cannot see
it, so it is used in our labels and in policy coverage, not in alerts.

**Subsystem.** One node on the line, named by its FactorySimPy `id`. The alert's
`affected_subsystem` has to use the same id the simulation uses, or our action
cannot find the node.

**Isolate.** The tier 2 action. Stop one subsystem so that items no longer flow
through it. We claim every worker slot of the machine, so it finishes what it holds
and takes nothing new, and releasing them restarts it. During safe state isolate
does nothing, because the line is already stopping. On a straight line this stops everything: the buffer
before it fills, the Source blocks and the Sink gets nothing. Partial production loss
holds on the parallel 2-machine topology (`sim/line.py`), where isolating `MACHINE1`
leaves `MACHINE2` running.

**Incident states.** Open, contained, resolved, in that order. An incident is
open from the moment we create it until it is contained, or resolved directly if
it needed no action.

**Decision.** The tier the policy picks for one incident, written as one line in
`logs/response.jsonl` when the decision is made. When no rule matches, the
decision is still logged with an empty rule (`null`), `reason: "no_rule_matched"`,
and `unmatched_tier` from `policy/policy.yaml` (currently 1, alert operator).

**Normal operation.** The line behaving like a baseline run, meaning the same
configuration and seed with no injection. Every signal stays inside the band seen
in the baseline.

**Operator delay.** A fixed, configurable wait between asking for tier 3 and
getting the confirmation. It stands in for a person, so replays give the same
result every time.

**Wrong response.** An action of tier 1 or higher that does not match an attack
in our labeled set: no attack was running, the incident class is wrong, or it came
outside the attack plus one correlation window. Its stoppage and downtime count
toward the cost of wrong responses.

**Time unit.** Our assumption: one simulation tick equals one second. On our single line (Team B's
topology) an item enters every 0.8 s and takes 1.1 s on one of 4 workers (about
75 items a minute); on the parallel line an item enters every 0.5 s. Because
discrete-event ratios are unit-invariant, cycle-time multiples are reported
alongside seconds in `docs/sprint4-results.md`.

## Timestamps

All four are in every log line and are UTC, ISO 8601.

| Field | Set by | Meaning |
|---|---|---|
| `observed_at` | Team B | when the detector saw the deviation |
| `emitted_at` | Team B | when the detector sent the alert |
| `received_at` | us | when the request reached our receiver |
| `logged_at` | us | when the decision was written |

`decision_ms` is our own time from receipt to decision, measured on a monotonic
clock. On the live receiver, time to decision is measured from `received_at`. In
the replay harness (`docs/sprint4-results.md`) every time is measured from the
attack's start in its ground-truth label instead, so it includes detection. Time
to safe state runs until the line is drained, operator delay included.
