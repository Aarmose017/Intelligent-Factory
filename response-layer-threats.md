# Response Layer Threats

Team work. Aaron, Joshua and Aykhan all contributed to this page.

The response layer receives alerts from the detector, applies a policy rule, and picks an action tier. Anyone who can interfere with it can defeat the whole slice without touching the factory. This page covers four ways that could happen, what the weakness is, and the controls implemented for each.

---

## 1. Tampering with `policy/policy.yaml`

**Weakness.** The policy file decides which tier each alert gets. Whoever can edit it controls the response. Changing one rule's tier lets an attacker:

- **Downgrade** a dangerous incident class to tier 0 or a low tier, so a real attack gets logged but not acted on. This is silent and hard to notice.
- **Upgrade** a common benign class to a high tier, so the line keeps tripping into safe mode.

Edit access exists at two levels: write access to the GitHub repo (any collaborator), and write access to the file on the machine running the service. Without integrity checks on startup, the service would load a modified file silently.

**Implemented controls.**
- `.github/CODEOWNERS` requires review on `/policy/` and `/engine/policy.py`.
- `docker-compose.yml` mounts `./policy:/app/policy:ro` into non-root, read-only containers.
- Both `load_policy()` and `load_settings()` validate rules, tiers, confidence bounds, and timings at startup.
- The receiver logs `policy_sha256` at startup, tags every live decision with `policy_sha256`, exposes it on `/health`, and refuses to start if `EXPECTED_POLICY_SHA256` is set and does not match.

---

## 2. Killing the process

**Weakness.** If the receiver stops, no alerts get a decision. What happens next depends on the failure mode:

- **Fail-open:** the line keeps running with no protection (confirmed in our design: the receiver does not sit inline on machine execution, so a receiver outage leaves the line running). An attacker who can stop the process, or crash it with bad input, switches our defence off.
- **Fail-closed:** the line stops. Safe, but then killing the process is a denial of service.

Running as a single unsupervised process without endpoint authentication would let anything that can reach the port talk to it or knock it offline.

**Implemented controls.**
- `docker-compose.yml` runs the receiver, watchdog, and dashboard as hardened non-root containers (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `restart: unless-stopped`, Docker healthcheck) on an internal OT network (`ot_internal`) with localhost-only port bindings for demos.
- `receiver/watchdog.py` runs in a separate container/process polling `/health` over mTLS and writing fail-open availability alerts to its own `logs/watchdog.jsonl`.
- Failure mode is explicitly **fail-open** for response-layer outages (alerts the operator, never stops the line) so killing our process cannot be abused as a denial of service.

---

## 3. False alerts used to force safe mode

**Weakness.** This turns our own defence into the attack. If an attacker can send alerts to the receiver, or fool the detector into producing them, they can trigger a high tier on demand and stop the line repeatedly. Today:

- Since Sprint 5 the endpoint can require a shared secret in an `X-Alert-Key` header, set through the `ALERT_KEY` environment variable and compared in constant time. Without the variable any sender is accepted, so it has to be set before the receiver runs on a shared network. A wrong or missing key gets a 401 and a log line, before the body is read.
- Tier 2 and 3 are rate limited (2 per 60 s per tier, set in `policy/policy.yaml`), persisted in SQLite `logs/state.db` across restarts.
- A repeated `alert_id` is rejected with a 409 (the last 10 000 ids are persisted in SQLite `logs/state.db` across restarts). Stale alerts can be rejected with `max_alert_age_s` in the policy file, but that is off until we know Team B's clock agrees with ours.
- A single alert with a high enough confidence can reach a high tier on its own.

Schema validation (Part 3, item 1) helps with malformed input but not with well-formed fake alerts.

**Implemented controls.**
- **Mutual TLS (mTLS) with isolated cert volumes** in `docker-compose.yml` (`uvicorn --ssl-cert-reqs 2`) + `scripts/gen_certs.py --split`: senders without a CA-signed client certificate are rejected at the TLS handshake before FastAPI reads a byte; `ca.key` is destroyed immediately after signing and each service (`receiver`, `watchdog`, `dashboard`) mounts only its own cert volume.
- **Fail-closed sender key + separation of duties:** `REQUIRE_AUTH=1` + `ALERT_KEY` (`X-Alert-Key`) for alert senders, a separate `OPERATOR_KEY` (`X-Operator-Key`, distinct `operator.crt`) for Tier 3 approval (`POST /approvals/{incident_id}`), and an ephemeral read-only `viewer.token` (`X-Viewer-Key`) for dashboard `GET /approvals` so a compromised detector or dashboard cannot self-approve a plant stop.
- **Persistent per-tier rate limiting** (2 per 60 s independently for Tier 2 and Tier 3, persisted in SQLite `logs/state.db` across restarts) so a Tier 2 flood or crash/restart cannot reset budgets or starve Tier 3 safe state.
- **Persistent replay & DoS bounds:** duplicate `alert_id` rejection (409, last 10 000 persisted in SQLite `logs/state.db`), stale and future-dated timestamp rejection (`max_alert_age_s` + 5 s future skew guard), streaming 16 KB request body cap (413, blocks chunked-encoding memory exhaustion), rejection-log write throttling (blocks 401/413 disk-fill floods), bounded in-memory incident history, and 128-character / non-control-char schema bounds.
- **Composite & sustained correlation:** `spoof_with_drift` and `sustained_slow_drift` in `policy/policy.yaml` close white-box threshold-hugging and compound spoof+drift evasion (evaluated in `docs/sprint4-results.md`).

**Tradeoff to state when presenting.** Every one of these slows or restricts response. Our false-positive sweep (`sim/replay.py`) quantifies this tradeoff directly: at 10% detector false-positive rate, rate limiting throttles 3.2 actions per run and saves only 0.2 good items, so against false alerts it is a weak protection on its own.

---

## 4. Tampering with the log

**Weakness.** `logs/response.jsonl` is a plain file we append to. Anyone with write access to it can:

- Edit or delete lines to hide that an attack, or a bad policy change, ever happened.
- Fabricate lines to blame something else.

Separately, the log records fields taken from incoming alerts. If those are written unsafely, an attacker can shape what appears in the log.

**Implemented controls.**
- **SHA-256 hash chaining (`engine/log.py`):** every log line records `prev_hash` and `entry_hash` over its canonical JSON payload and resumes cleanly from the tail of disk across restarts.
- **Tamper verification tool (`scripts/verify_log.py`):** verifies the full chain, rejects empty or truncated logs with zero chained entries (`--allow-empty` to opt out), and pinpoints the exact line number of any modified, inserted, or deleted entry.
- **Process isolation:** `receiver/watchdog.py` writes to its own `logs/watchdog.jsonl` so separate OS processes never race on `logs/response.jsonl`, and the dashboard container mounts `./logs:/app/logs:ro` read-only.
- **Separate log collector (`collector/main.py`):** the receiver sends every log line to a collector container that has its own volume (`logs_worm`) and only appends. The collector recomputes each hash and refuses an entry that does not continue its chain, so a wiped or rewritten local log is caught and the earlier copy survives. After a wipe it also refuses the receiver's new chain, so later entries exist only in the local log.
- The collector runs on the same Docker host as the receiver. It protects against someone who takes over the receiver container, not against someone who controls the host. Shipping to write-once storage on a separate machine remains future work.

---

## Summary

| Threat | What the attacker gains | First fix |
|---|---|---|
| Policy edit | Silent downgrade or forced safe mode | Required review on `policy/`, validation on load |
| Kill the process | Line unprotected or stopped | Decide fail-open vs fail-closed, add supervisor and heartbeat |
| False alerts | Denial of service via our own defence | Authenticated alerts, replay and rate checks |
| Log tampering | Evidence erased or forged | Hash-chained entries, copy in a separate collector container |

## Known limits

- In the Docker demo the receiver container holds both shared keys (`ALERT_KEY` and `OPERATOR_KEY`) and the detector and operator certificates, and the operator tool runs inside that container. The keys are separate, so a detector key cannot approve tier 3, but someone who takes over the receiver container has both. This is a demo shortcut. A real deployment would run the operator tool on the operator's own machine with its own certificate, and check approvals with a signature the receiver can verify but not create.
