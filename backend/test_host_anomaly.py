"""Unit tests for backend/host_anomaly.py and host_eval.py (Task 06B)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_baseline as hb
import host_anomaly as ha
import host_eval


def _ready_baseline():
    b = hb.DeviceBaseline("dev000000001", min_samples=10, min_duration_seconds=0.0, provisional=True)
    for i in range(15):
        j = (i % 3) - 1
        b.update({
            "cpu_mean_pct": {"value": 20.0 + j * 3.0},
            "proc_create_rate_per_min": {"value": 3.0 + (i % 2)},
            "net_sent_mean_bps": {"value": 10000.0 + j * 1500.0},
            "auth_fail_rate_per_min": {"value": 0.0},
        }, ts=1000.0 + i * 30.0)
    return b


def test_single_cpu_spike_vs_correlated_activity_and_coverage():
    b = _ready_baseline()
    # Single CPU spike -> Resource anomaly only, NOT high-risk incident
    r_cpu = ha.evaluate_host_behaviour(
        {"device_id": "dev000000001", "window_seconds": 300, "features": {"cpu_mean_pct": {"value": 90.0, "unit": "percent"}}},
        b,
        health={"cpu": "AVAILABLE", "memory": "AVAILABLE", "disk": "AVAILABLE", "network": "AVAILABLE", "process": "AVAILABLE", "windows_events": "ACCESS_DENIED"},
        now_ts=2000.0,
        update_baseline=False,
    )
    assert r_cpu["classification"] == ha.CLASS_RESOURCE
    assert r_cpu["coverage"] < 1.0  # ACCESS_DENIED reduces coverage without raising risk

    # Unavailable Windows Security logs on normal data MUST produce score 0
    r_norm = ha.evaluate_host_behaviour(
        {"device_id": "dev000000001", "window_seconds": 300, "features": {"cpu_mean_pct": {"value": 21.0, "unit": "percent"}}},
        b,
        health={"cpu": "AVAILABLE", "windows_events": "ACCESS_DENIED"},
        now_ts=2010.0,
        update_baseline=False,
    )
    assert r_norm["risk_score"] == 0
    assert r_norm["classification"] == ha.CLASS_NORMAL

    # Multi-signal correlation (process + network + CPU)
    cooldown = {}
    r_corr = ha.evaluate_host_behaviour(
        {"device_id": "dev000000001", "window_seconds": 300, "features": {
            "cpu_mean_pct": {"value": 85.0, "unit": "percent"},
            "proc_create_rate_per_min": {"value": 30.0, "unit": "count/min"},
            "net_sent_mean_bps": {"value": 500000.0, "unit": "bytes/s"},
        }},
        b, now_ts=2020.0, cooldown_state=cooldown, cooldown_seconds=60.0, update_baseline=False,
    )
    assert r_corr["classification"] == ha.CLASS_CORRELATED
    assert r_corr["correlation_bonus"] > 0
    assert r_corr["cooldown_suppressed"] is False
    assert len(r_corr["explanations"]) == 3

    # Cooldown suppresses repeated identical alert storm
    r_corr2 = ha.evaluate_host_behaviour(
        {"device_id": "dev000000001", "window_seconds": 300, "features": {
            "cpu_mean_pct": {"value": 85.0, "unit": "percent"},
            "proc_create_rate_per_min": {"value": 30.0, "unit": "count/min"},
            "net_sent_mean_bps": {"value": 500000.0, "unit": "bytes/s"},
        }},
        b, now_ts=2030.0, cooldown_state=cooldown, cooldown_seconds=60.0, update_baseline=False,
    )
    assert r_corr2["cooldown_suppressed"] is True

    # Exponential decay
    assert ha.decay_risk(80.0, 300.0, 300.0) == 40.0


def test_synthetic_evaluation_suite_reproducible():
    ev = host_eval.run_synthetic_evaluation()
    assert ev["synthetic_evaluation"] is True
    assert ev["sequences"] == 1080
    assert ev["tp"] == 420
    assert ev["fn"] == 0
    assert ev["recall"] == 1.0
    assert ev["f1_score"] >= 0.80
