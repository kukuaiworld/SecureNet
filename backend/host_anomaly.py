"""Explainable host behavioural anomaly detection and risk scoring (Task 06B).

Separates statistical resource/behavioural anomalies from confirmed malicious
classification. Missing Windows Security Event Logs reduce telemetry coverage
without independently increasing threat risk.
"""
import math

CLASS_NORMAL = "Normal"
CLASS_INSUFFICIENT = "Insufficient evidence"
CLASS_RESOURCE = "Resource anomaly"
CLASS_BEHAVIOURAL = "Behavioural anomaly"
CLASS_CORRELATED = "Correlated suspicious activity"
CLASS_HIGH_RISK = "High-risk security evidence"

# Per-feature weights (bounded contribution to [0, 100] risk score)
_FEATURE_WEIGHTS = {
    "cpu_mean_pct": (3.5, 18, "CPU utilization"),
    "mem_growth_per_s": (3.5, 16, "Memory growth rate"),
    "proc_create_rate_per_min": (3.0, 22, "Process creation rate"),
    "proc_churn_rate_per_min": (3.2, 18, "Process churn rate"),
    "net_active_mean": (3.0, 18, "Active TCP connections"),
    "net_dest_diversity_mean": (3.0, 20, "Destination diversity"),
    "net_sent_mean_bps": (3.0, 22, "Outbound network throughput"),
    "disk_write_mean_bps": (3.5, 16, "Disk write throughput"),
    "auth_fail_rate_per_min": (2.5, 26, "Authentication failure rate"),
    "priv_event_rate_per_min": (2.5, 28, "Privilege event rate"),
    "event_burstiness": (3.0, 12, "Temporal event burstiness"),
}

_RESOURCE_KEYS = frozenset({"cpu_mean_pct", "mem_growth_per_s", "disk_write_mean_bps"})
_PROCESS_KEYS = frozenset({"proc_create_rate_per_min", "proc_churn_rate_per_min"})
_NETWORK_KEYS = frozenset({"net_active_mean", "net_dest_diversity_mean", "net_sent_mean_bps"})
_SECURITY_KEYS = frozenset({"auth_fail_rate_per_min", "priv_event_rate_per_min"})


def _compute_coverage(health: dict | None) -> float:
    if not isinstance(health, dict) or not health:
        return 0.5
    core = ("cpu", "memory", "disk", "network", "process", "windows_events")
    available = sum(1 for k in core if health.get(k) in ("AVAILABLE", "NO_MATCHING_EVENTS"))
    return round(available / float(len(core)), 3)


def evaluate_host_behaviour(
    behaviour: dict,
    baseline,
    *,
    health: dict | None = None,
    now_ts: float | None = None,
    cooldown_state: dict | None = None,
    cooldown_seconds: float = 60.0,
    update_baseline: bool = True,
    synthetic: bool = False,
) -> dict:
    """Score host_behaviour_v1 features against baseline with structured explanations.

    Always scores BEFORE updating the baseline to prevent self-normalization.
    """
    feats = behaviour.get("features") or {}
    window_s = int(behaviour.get("window_seconds", 300))
    coverage = _compute_coverage(health)
    base_state = baseline.state(now_ts=now_ts)
    base_conf = baseline.confidence(now_ts=now_ts)

    # Check high-signal Windows security evidence independently of baseline readiness
    dfd_item = feats.get("defender_alert_count") or {}
    dfd_val = dfd_item.get("value")
    defender_hit = isinstance(dfd_val, (int, float)) and dfd_val >= 1

    explanations: list[dict] = []
    triggered_domains: set[str] = set()
    raw_score = 0.0

    # Score against existing baseline BEFORE any update
    for key, (z_thresh, max_pts, label) in _FEATURE_WEIGHTS.items():
        item = feats.get(key) or {}
        val = item.get("value")
        unit = item.get("unit", "")
        scored = baseline.score_feature(key, val)
        if scored is None:
            continue
        z = abs(scored["robust_z"])
        # Require positive spike (or high burstiness) for directional workload metrics
        directional_ok = scored["robust_z"] >= z_thresh
        if key in ("cpu_mean_pct", "mem_growth_per_s", "disk_write_mean_bps", "net_sent_mean_bps",
                   "proc_create_rate_per_min", "proc_churn_rate_per_min", "net_active_mean",
                   "net_dest_diversity_mean", "auth_fail_rate_per_min", "priv_event_rate_per_min"):
            is_anom = directional_ok
        else:
            is_anom = z >= z_thresh
        if not is_anom:
            continue

        # Scale contribution smoothly above threshold, capped at max_pts
        ratio = min(2.0, (z - z_thresh + 0.5) / 2.0)
        pts = round(max_pts * min(1.0, max(0.35, ratio)), 1)
        raw_score += pts
        if key in _RESOURCE_KEYS:
            triggered_domains.add("resource")
        elif key in _PROCESS_KEYS:
            triggered_domains.add("process")
        elif key in _NETWORK_KEYS:
            triggered_domains.add("network")
        elif key in _SECURITY_KEYS:
            triggered_domains.add("security")

        explanations.append({
            "feature": key,
            "label": label,
            "observed": scored["observed"],
            "expected": scored["expected"],
            "unit": unit,
            "deviation_z": scored["robust_z"],
            "window_seconds": window_s,
            "contribution": pts,
            "confidence": base_conf,
            "coverage": coverage,
            "evidence_ref": f"{behaviour.get('device_id', '')}:{window_s}:{key}",
            "explanation": (
                f"{label} observed {scored['observed']} {unit} vs baseline "
                f"{scored['expected']} {unit} (robust z={scored['robust_z']})"
            ),
        })

    if defender_hit:
        triggered_domains.add("security")
        pts = 55.0
        raw_score += pts
        explanations.append({
            "feature": "defender_alert_count",
            "label": "Windows Defender alert",
            "observed": dfd_val,
            "expected": 0,
            "unit": "count",
            "deviation_z": None,
            "window_seconds": window_s,
            "contribution": pts,
            "confidence": 1.0,
            "coverage": coverage,
            "evidence_ref": f"{behaviour.get('device_id', '')}:{window_s}:defender_alert_count",
            "explanation": f"Windows Defender recorded {int(dfd_val)} alert(s) in the last {window_s}s window",
        })

    # Multi-signal correlation bonus (bounded, requires >=2 independent domains)
    correlation_bonus = 0.0
    if len(triggered_domains) >= 2:
        correlation_bonus = min(20.0, 8.0 * (len(triggered_domains) - 1))
        raw_score += correlation_bonus

    score = int(round(min(100.0, max(0.0, raw_score))))

    # Contextual classification
    if base_state in ("UNINITIALIZED", "WARMING_UP") and not defender_hit:
        classification = CLASS_INSUFFICIENT
    elif defender_hit or ("security" in triggered_domains and len(triggered_domains) >= 2):
        classification = CLASS_HIGH_RISK
    elif len(triggered_domains) >= 2 and score >= 35:
        classification = CLASS_CORRELATED
    elif ("process" in triggered_domains or "network" in triggered_domains or "security" in triggered_domains) and score >= 15:
        classification = CLASS_BEHAVIOURAL
    elif triggered_domains == {"resource"} and score >= 12:
        classification = CLASS_RESOURCE
    else:
        classification = CLASS_NORMAL

    # Optional cooldown suppression to prevent alert storms for identical domain sets
    suppressed = False
    if cooldown_state is not None and now_ts is not None and classification not in (CLASS_NORMAL, CLASS_INSUFFICIENT):
        sig_key = ",".join(sorted(triggered_domains)) or "none"
        last_alert_ts = cooldown_state.get(sig_key)
        if last_alert_ts is not None and (float(now_ts) - float(last_alert_ts)) < cooldown_seconds:
            suppressed = True
        else:
            cooldown_state[sig_key] = float(now_ts)

    # Update baseline ONLY after scoring and ONLY if clean
    suspicious = classification in (CLASS_CORRELATED, CLASS_HIGH_RISK) or score >= 45
    updated = False
    if update_baseline:
        ts_val = float(now_ts) if now_ts is not None else (baseline._last_ts or 0.0) + 1.0
        updated = baseline.update(
            feats,
            ts_val,
            synthetic=synthetic,
            malicious=defender_hit,
            suspicious=suspicious,
            valid=behaviour.get("training_eligible", True),
        )

    return {
        "device_id": behaviour.get("device_id", ""),
        "window_seconds": window_s,
        "risk_score": score,
        "classification": classification,
        "triggered_domains": sorted(triggered_domains),
        "correlation_bonus": round(correlation_bonus, 1),
        "explanations": explanations,
        "baseline_state": base_state,
        "confidence": base_conf,
        "coverage": coverage,
        "cooldown_suppressed": suppressed,
        "baseline_updated": updated,
        "synthetic": bool(synthetic),
    }


def decay_risk(previous_score: float, elapsed_seconds: float, half_life_seconds: float = 300.0) -> float:
    """Apply exponential decay to current host risk (never mutates historical confirmed incident severity)."""
    if previous_score <= 0 or elapsed_seconds <= 0 or half_life_seconds <= 0:
        return max(0.0, float(previous_score))
    return round(float(previous_score) * math.pow(0.5, float(elapsed_seconds) / float(half_life_seconds)), 2)
