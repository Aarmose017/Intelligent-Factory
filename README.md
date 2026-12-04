# Factory response layer

Team A, Intelligent Factory capstone (FIU). Receives process-telemetry alerts, correlates them into incidents, selects an action tier from YAML policy, acts on a simulated FactorySimPy production line, and writes tamper-evident JSON Lines logs.

Team: Aykhan Mammadli (lead), Joshua Aranzazu and Aaron Jeloni Moseley. Juan Carlos Perez Ojea was on the roster and inactive from October. Who owns and built what is in `CONTRIBUTIONS.md`.

## Setup

    python -m venv .venv
    .venv\Scripts\Activate.ps1      # Windows PowerShell
    source .venv/bin/activate       # Mac / Linux / Git Bash
    pip install -r requirements.txt

## Live receiver and stub

Start the receiver:

    uvicorn receiver.main:app --reload

Send a sample alert from a second terminal:

    python -m stub.send_alert

Every incoming alert is validated against `engine/schema.py` (strict types, UTC ISO 8601 timestamps, 128-char non-control-char text limit, streaming 16 KB body cap blocking chunked-encoding memory exhaustion). Bad alerts return `422`/`413` and are logged as `rejected` (rejection log writes are rate-capped at 50/s to block disk-fill floods). Duplicate `alert_id`s return `409`; stale or future-dated alerts (`> 5 s` skew) are rejected when `max_alert_age_s` is set in `policy/policy.yaml`. Good alerts go through correlation (bounded in-memory active history), suppression, static + composite escalation (`spoof_with_drift` and `sustained_slow_drift`), and per-tier rate limiting (Tier 2 and Tier 3 budgets are independent so a Tier 2 flood cannot starve Tier 3 safe state). Seen alert IDs, incidents, rate-limit history, and pending Tier 3 operator approvals persist in SQLite (`logs/state.db`) across restarts.

Environment variables for hardening:

    $env:ALERT_KEY = "pick-a-secret"           # required in X-Alert-Key header on /alert when set
    $env:OPERATOR_KEY = "pick-another-secret"  # separate key in X-Operator-Key for Tier 3 approve/deny
    $env:VIEWER_KEY = "optional-readonly-key"  # read-only X-Viewer-Key for GET /approvals (auto-generated in Docker)
    $env:REQUIRE_AUTH = "1"                    # fail closed at startup if ALERT_KEY is missing
    $env:EXPECTED_POLICY_SHA256 = "<sha256>"   # refuse to start if policy/policy.yaml hash differs

## Offline folder replay

Replay a folder of `.json` alert files in `emitted_at` order through the same contract and Responder:

    python -m receiver.folder path\to\alerts   # writes logs/folder.jsonl

## Simulation and measurements

Run one injected attack end to end (inject, detect, correlate, decide, act, verify recovery):

    python -m sim.scenario <attack> [single|parallel]

Supported attacks (5 of 8 core ATT&CK for ICS techniques, all 4 tiers 0-3 active across 7 policy rules plus 2 composite rules):

- `drift` (`T0836`, Tier 1 -> Tier 2 isolate)
- `skip_step` (`T0889`, Tier 3 controlled drain-to-idle safe state with operator confirmation + live recovery probe)
- `brute_force_io` (`T0806`, Tier 0 log -> Tier 2 isolate)
- `device_shutdown` (`T0816`, Tier 2 isolate)
- `spoof_report` (`T1692.002`, Tier 1 alert operator only, zero lost throughput)
- `none` (clean baseline)

Topologies: `single` (Team B's 1-machine line) and `parallel` (2-machine dual branch where Tier 2 isolation produces partial production loss). Scenario runs write `logs/scenario.jsonl` and `logs/labels.jsonl`, never `logs/response.jsonl`.

Run the full paired evaluation (10 fixed seeds, layer on vs. off, both topologies, 0-60 s operator-delay break-even sweep, 0%-10% false-positive self-DoS sweep, and white-box adaptive evasion evaluation):

    python -m sim.replay                       # writes logs/replay/results.json

## Read-only dashboard

    uvicorn ui.server:app --port 8050          # open http://127.0.0.1:8050

Serves the policy table, topology schematic (`single` vs. `parallel`), 3-tier output metrics (`good`, `degraded`, `bad` items + cycle-time multiples), break-even and false-positive tradeoff curves, adaptive evasion table, per-seed timelines, live Tier 3 approval status (via read-only `X-Viewer-Key`), and live receiver status/logs with HTTP security headers (CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`). Never writes to disk.

## Audit log verification and watchdog

Every log line in `engine/log.py` carries a SHA-256 hash chain (`prev_hash`, `entry_hash`) that resumes across restarts. Verify any JSONL log file (rejects empty/truncated logs by default; pass `--allow-empty` to opt out):

    python scripts/verify_log.py logs/response.jsonl
    python scripts/verify_log.py logs/replay/drift-on-0-d5.jsonl

External availability watchdog (fail-open: alerts operator, never stops the line, logs to `logs/watchdog.jsonl`):

    python -m receiver.watchdog

## Hardened Docker Compose with mTLS

Runs `cert-init`, `log-collector`, `receiver`, `watchdog`, and `dashboard` as non-root, read-only containers (`cap_drop: [ALL]`, `no-new-privileges`, `./policy:ro`, segmented `ot_internal` network) with mandatory X.509 Mutual TLS (`--ssl-cert-reqs 2`), isolated per-service cert volumes (`certs_receiver`, `certs_collector`, `certs_watchdog`, `certs_dashboard`, with CA private keys destroyed immediately after signing), a separate append-only log collector container with its own volume (`logs_worm`), and `REQUIRE_AUTH=1`:

    $env:ALERT_KEY = "pick-a-secret"           # detector key (compose refuses to start without it)
    $env:OPERATOR_KEY = "pick-another-secret"  # separate operator key for Tier 3 approve/deny
    docker compose up --build -d               # dashboard at http://127.0.0.1:8050

Verify mTLS, run the live end-to-end simulation bridge, interactive Tier 3 operator approval, red-team self-test, and latency benchmark:

    # Live real-time FactorySimPy -> mTLS Receiver -> Live LineControl (parallel 2-machine line)
    docker compose exec receiver python -m sim.live drift parallel

    # Closed-loop Modbus TCP mode (all telemetry polled via FC 03 registers, all actuators driven via FC 05 coils)
    docker compose exec receiver python -m sim.live drift parallel 1.0 --modbus

    # Live interactive Tier 3 approval demo (run skip_step in terminal 1, approve/deny in terminal 2):
    docker compose exec receiver python -m sim.live skip_step parallel 1.0 --live-approval
    docker compose exec receiver python scripts/operator_cli.py watch --operator aykhan

    # The bridge runs in real time by default (100 s). A third argument below 1 speeds it up, e.g. 0.1 = 10x,
    # but the receiver still counts its correlation window and rate limit in real seconds. Sped-up runs started
    # back to back can then merge into the previous run's incident or be rate limited. Restart the receiver
    # between sped-up runs.

    # 9-attack red-team self-test (mTLS, auth, DoS, replay, starvation, self-approval, policy/log tamper, log collector)
    docker compose exec receiver python scripts/redteam_demo.py

    # 200-alert live mTLS latency benchmark (p50/p95/p99 RTT & decision_ms vs. factory cycle time)
    docker compose exec receiver python scripts/bench_latency.py 200

Stop and remove containers and ephemeral cert volumes:

    docker compose down -v

## Poster

The submitted showcase poster is `poster/TeamA_IntelligentFactory_Poster_36x48.pdf`. Its chart numbers are read from the replay results. To rebuild it, run the replay first, then:

    python poster/make_poster.py logs/replay/results.json   # writes poster/poster.html, print it to PDF in Chrome

## Test

    pytest -q

## Layout

    schema/             alert schema sample, shared with Team B
    policy/             YAML policy table, composite rules, and settings, validated at startup (CODEOWNERS protected)
    engine/             schema, policy, incidents, responder, SQLite state store, hash-chained logger, mTLS context helper
    receiver/           FastAPI receiver (alerts + Tier 3 approval gate), offline folder replay, external watchdog
    collector/          append-only log collector in its own container, rejects tampered or restarted hash chains
    stub/               alert sender supporting X-Alert-Key and mTLS
    actions/            reversible isolate, drain-to-idle safe state, baseline verification and recovery
    ot/                 Modbus TCP (v1.1b3) codec, hardened server/client, and FactorySimPy VirtualPLC bridge
    sim/                single & parallel FactorySimPy lines, 5 ATT&CK + 3 evasion attacks, detector, scenario, replay & live bridge
    ui/                 read-only dashboard server (CSP + security headers) and single-page UI
    scripts/            verify_log.py, gen_certs.py, operator_cli.py, redteam_demo.py, bench_latency.py, check_factorysimpy.py
    tests/              unit, security, persistence, approval, replay, UI, and randomized multi-attack invariant tests
    docs/               definitions, threat analysis, environment notes, evaluation results
    response-layer-threats.md  response-layer threat model and implemented controls
    AI-DISCLOSURE.md    team AI tool usage and verification disclosure
    CONTRIBUTIONS.md    roles, sprint cards, and who implemented what
    poster/             submitted showcase poster (PDF) and the script and template that build it
    logs/               JSON Lines output and SQLite state.db (not committed)
    Dockerfile          hardened non-root Python 3.14 image
    docker-compose.yml  multi-service mTLS deployment with isolated per-service cert volumes
