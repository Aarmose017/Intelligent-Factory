import math
import pathlib

import yaml

# Anchored to the repo, not the working directory, like the log path.
DEFAULT_PATH = pathlib.Path(__file__).resolve().parent.parent / "policy" / "policy.yaml"


def _number(x):
    # bool is a subclass of int in Python, and True would otherwise count as confidence 1.0.
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def _load_yaml_doc(path):
    with open(path, encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    if not isinstance(doc, dict):
        raise ValueError(f"policy file {path} must be a YAML mapping")
    return doc


def load_policy(path=DEFAULT_PATH):
    """Read the policy table from YAML. Called once at startup, so a broken rule fails here, not mid-attack."""
    doc = _load_yaml_doc(path)
    rules = doc.get("rules")
    if not isinstance(rules, list):
        raise ValueError("policy rules must be a list")
    for i, r in enumerate(rules, 1):
        if not isinstance(r, dict):
            raise ValueError(f"policy rule {i}: must be a mapping")
        if not isinstance(r.get("incident_class"), str):
            raise ValueError(f"policy rule {i}: incident_class must be a name, got {r.get('incident_class')!r}")
        if not (_number(r.get("min_confidence")) and 0 <= r["min_confidence"] <= 1):
            raise ValueError(f"policy rule {i}: min_confidence must be a number from 0 to 1, got {r.get('min_confidence')!r}")
        if isinstance(r.get("tier"), bool) or r.get("tier") not in (0, 1, 2, 3):
            raise ValueError(f"policy rule {i}: tier must be 0, 1, 2 or 3, got {r.get('tier')!r}")
    return rules


def load_settings(path=DEFAULT_PATH):
    """Timings and limits from the same file, validated at startup so broken config fails loudly."""
    s = _load_yaml_doc(path).get("settings")
    if not isinstance(s, dict):
        raise ValueError("policy settings must be a mapping")
    for key in ("correlation_window", "check_period"):
        if not (_number(s.get(key)) and s[key] > 0):
            raise ValueError(f"policy setting {key} must be a positive number, got {s.get(key)!r}")
    if not (_number(s.get("operator_delay")) and s["operator_delay"] >= 0):
        raise ValueError(f"policy setting operator_delay must be >= 0, got {s.get('operator_delay')!r}")
    timeout = s.get("approval_timeout_s", 30)
    if not (_number(timeout) and timeout > 0):
        raise ValueError(f"policy setting approval_timeout_s must be > 0, got {timeout!r}")
    rl = s.get("rate_limit")
    if not isinstance(rl, dict):
        raise ValueError("policy setting rate_limit must be a mapping")
    if isinstance(rl.get("max_actions"), bool) or not isinstance(rl.get("max_actions"), int) or rl["max_actions"] < 1:
        raise ValueError(f"policy setting rate_limit.max_actions must be an integer >= 1, got {rl.get('max_actions')!r}")
    if not (_number(rl.get("per_seconds")) and rl["per_seconds"] > 0):
        raise ValueError(f"policy setting rate_limit.per_seconds must be > 0, got {rl.get('per_seconds')!r}")
    unmatched = s.get("unmatched_tier")
    if unmatched is not None and (isinstance(unmatched, bool) or unmatched not in (0, 1)):
        raise ValueError(f"policy setting unmatched_tier must be null, 0 or 1, got {unmatched!r}")
    age = s.get("max_alert_age_s")
    if age is not None and not (_number(age) and age > 0):
        raise ValueError(f"policy setting max_alert_age_s must be null or > 0, got {age!r}")
    allowed = s.get("allowed_subsystems")
    if allowed is not None and (not isinstance(allowed, list) or not all(isinstance(x, str) and x.strip() for x in allowed)):
        raise ValueError(f"policy setting allowed_subsystems must be null or a list of names, got {allowed!r}")
    return s


def pick_tier(alert, rules):
    """Return the matching rule with the highest tier, or None if nothing matches.
    A confidence that is not a number matches nothing, since it comes from outside our code."""
    confidence = alert.get("confidence", 0)
    if not _number(confidence):
        return None
    matches = [
        r for r in rules
        if r["incident_class"] == alert.get("incident_class")
        and confidence >= r["min_confidence"]
    ]
    if not matches:
        return None
    return max(matches, key=lambda r: r["tier"])


def load_composite_rules(path=DEFAULT_PATH):
    """Read and validate optional cross-class and sustained-anomaly escalation rules."""
    raw = _load_yaml_doc(path).get("composite_rules") or []
    if not isinstance(raw, list):
        raise ValueError("composite_rules must be a list")
    for i, r in enumerate(raw, 1):
        if not isinstance(r, dict):
            raise ValueError(f"composite rule {i}: must be a mapping")
        if not isinstance(r.get("name"), str) or not r["name"]:
            raise ValueError(f"composite rule {i}: name must be non-empty text")
        kind = r.get("kind")
        if kind not in ("cross_class", "sustained"):
            raise ValueError(f"composite rule {i}: unknown kind {kind!r}")
        if not isinstance(r.get("target_class"), str) or not r["target_class"]:
            raise ValueError(f"composite rule {i}: target_class must be non-empty text")
        if isinstance(r.get("tier"), bool) or r.get("tier") not in (0, 1, 2, 3):
            raise ValueError(f"composite rule {i}: tier must be 0, 1, 2 or 3, got {r.get('tier')!r}")
        if kind == "cross_class":
            if not isinstance(r.get("with_class"), str) or not r["with_class"]:
                raise ValueError(f"composite rule {i}: with_class must be non-empty text")
            if r.get("scope", "same_subsystem") not in ("same_subsystem", "any_subsystem"):
                raise ValueError(f"composite rule {i}: invalid scope {r.get('scope')!r}")
        else:
            if not (_number(r.get("min_duration_s")) and r["min_duration_s"] > 0):
                raise ValueError(f"composite rule {i}: min_duration_s must be > 0")
            ma = r.get("min_alerts", 1)
            if isinstance(ma, bool) or not isinstance(ma, int) or ma < 1:
                raise ValueError(f"composite rule {i}: min_alerts must be an integer >= 1")
    return raw


def pick_composite(inc, alert, all_incidents, composite_rules, window, now, rules=None):
    """Return the highest-tier composite rule triggered by this alert + open incident state, or None.

    Enforces minimum confidence floors so zero/sub-floor noise alerts can never escalate to Tier 2+:
    - Incoming alert must meet the composite rule's min_confidence (or the lowest floor configured for
      target_class in `rules` when omitted).
    - Cross-class partner incidents must have actually matched a rule (`technique is not None`).
    - Sustained rules require qualified alerts meeting the target class floor (`qualified_alerts` / `first_qualified_at`).
    """
    if not composite_rules or not _number(alert.get("confidence")):
        return None
    cls = alert.get("incident_class")
    conf = alert["confidence"]
    class_floor = None
    if rules:
        floors = [r["min_confidence"] for r in rules if r["incident_class"] == cls]
        if floors:
            class_floor = min(floors)
    matches = []
    for cr in composite_rules:
        if cr["target_class"] != cls:
            continue
        floor = cr.get("min_confidence", class_floor)
        if floor is not None and conf < floor:
            continue
        if cr["kind"] == "cross_class":
            same_sub = cr.get("scope", "same_subsystem") == "same_subsystem"
            partner = any(
                other is not inc
                and other["incident_class"] == cr["with_class"]
                and other["state"] != "resolved"
                and other.get("technique") is not None
                and now - other["last_alert"] <= window
                and (not same_sub or other["subsystem"] == inc["subsystem"])
                for other in all_incidents
            )
            if partner:
                matches.append(cr)
        elif cr["kind"] == "sustained":
            q_alerts = inc.get("qualified_alerts", inc["alerts"])
            q_opened = inc.get("first_qualified_at", inc["opened_at"])
            if (inc["state"] == "open"
                    and q_opened is not None
                    and now - q_opened >= cr["min_duration_s"]
                    and q_alerts >= cr.get("min_alerts", 1)):
                matches.append(cr)
    return max(matches, key=lambda r: r["tier"]) if matches else None
