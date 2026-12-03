# Contributions

This file says who owns each part of Team A's response layer and who built it.

## How the work was done

Most of the Sprint 3 and Sprint 4 work was done together in person, in team sessions.
The code was committed from Aykhan's GitHub account (`mamedli011`), so the git history
shows one author for most commits. It does not show who else was in the room. The
sprint cards below are the record of who worked on what.

The final hardening work in PR #6 was implemented by Aykhan. It is listed separately
at the end, with the owner of each area as its reviewer.

## Roles and areas

**Aykhan Mammadli, team lead.** Measurement and assurance, governance, and the attack
simulation and environment.

- Leads the team: sprint planning, the board, reviews and retrospectives, and communication with the Product Owner.
- Owns the ATT&CK for ICS threat analysis and the FactorySimPy environment notes.
- Owns the attack simulation: injecting the attacks, the labeled attack set and the scenario runs.
- Owns measurement: the replay harness, the measurements and the results.
- Owns assurance: testing, CI, the rate limit and watchdog, and checking that the docs match the code.
- Owns governance: AI disclosure, repo rules and the documents for his area.

**Joshua Aranzazu.** Detection contract and policy.

- Owns the alert schema, the contract between the two teams.
- Owns the policy table: rules, tiers and settings, built from the threat analysis.
- Owns the decision layer: incidents, correlation, suppression and incident states.
- Owns the shared definitions, the risk assessment and the standards mapping.

**Aaron Jeloni Moseley.** Response engineering.

- Owns the repository setup and CI.
- Owns the receiver that takes alerts in.
- Owns the actions on the line: isolate, safe state, the operator confirmation path and return to normal.
- Owns the security of the response layer itself, along with the mitigation and continuity planning.

## Sprint cards

Owner is the person whose area the card is in.

| Sprint | Card | Owner |
|---|---|---|
| 3 | Shared line and two attacks | Aykhan |
| 3 | Stand-in detector and scenario runner | Aykhan |
| 3 | Policy rewrite and incident record | Joshua |
| 3 | Correlation, suppression and rate limit | Joshua |
| 3 | Isolate, safe state and return to normal | Aaron |
| 3 | Watchdog and tests | Aykhan |
| 3 | Python 3.14 and pins | Aaron |
| 3 | Bug fixes: bad input and config | Aaron |
| 3 | Bug fixes: attack, detection, recovery | Aykhan |
| 4 | Replay harness, layer on and off | Aykhan |
| 4 | Sprint 4 measures and results | Aykhan |
| 4 | Full verification from scratch | Aykhan |
| 4 | Safe state undone by an overlapping incident | Aaron |

## Final hardening (PR #6), implemented by Aykhan

**Engine and policy.** Joshua's area, Joshua reviews.

- SQLite state store (`engine/store.py`). Seen alert ids, incidents, rate-limit history and pending tier 3 approvals survive a restart.
- Composite rules `spoof_with_drift` and `sustained_slow_drift` (`policy/policy.yaml`, `engine/policy.py`).
- Tier 3 waits for an operator decision in the responder (`engine/respond.py`, `engine/schema.py`).

**Receiver and actions.** Aaron's area, Aaron reviews.

- Mutual TLS (`engine/tls.py`, `scripts/gen_certs.py`) with separate alert, operator and viewer keys.
- Tier 3 approval routes in `receiver/main.py` and the operator tool `scripts/operator_cli.py`. Approvals expire and reopen.
- Startup checks: refuse to start without a key when `REQUIRE_AUTH` is set, or when the policy file hash does not match.
- Docker Compose stack (`Dockerfile`, `docker-compose.yml`) with non-root, read-only containers.
- Fixes for three inputs that made the receiver return a 500 instead of a 422, each with a regression test.

**Logging.** Aykhan's area.

- SHA-256 hash chain on every log line (`engine/log.py`) and a checker, `scripts/verify_log.py`.

**Simulation and measurement.** Aykhan's area.

- Parallel two-machine line (`sim/line.py`), where isolating one branch causes partial production loss.
- Live bridge from the simulation to the receiver over mutual TLS (`sim/live.py`).
- Operator delay sweep, false-positive sweep and the pulse evasion evaluation (`sim/replay.py`, `sim/attacks.py`).
- Latency benchmark (`scripts/bench_latency.py`), red-team self-test (`scripts/redteam_demo.py`) and the FactorySimPy check behind the environment notes (`scripts/check_factorysimpy.py`).

**Dashboard.** Aykhan's area.

- Read-only dashboard (`ui/server.py`, `ui/index.html`).

**Tests and docs.** Aykhan's area.

- `tests/test_advanced.py` and `tests/test_ui.py`, README and docs updated to match the code, `AI-DISCLOSURE.md` and `.github/CODEOWNERS`.

AI tool use is disclosed in `AI-DISCLOSURE.md`.
