"""Reproducible synthetic behavioural detection evaluation suite (Task 06B).

Clearly labeled SYNTHETIC evaluation using independent baseline-training and
evaluation fixtures. Never claims real-world detection accuracy from synthetic data.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_baseline as hb
import host_anomaly as ha


def _mk_feats(cpu=18.0, mem_g=0.0, p_new=3.0, p_churn=5.0, n_act=20.0,
              n_div=6.0, n_sent=15000.0, d_write=200000.0, af=0.0, priv=0.0, dfd=0.0):
    return {
        "cpu_mean_pct": {"value": cpu, "unit": "percent"},
        "mem_growth_per_s": {"value": mem_g, "unit": "percent/s"},
        "proc_create_rate_per_min": {"value": p_new, "unit": "count/min"},
        "proc_churn_rate_per_min": {"value": p_churn, "unit": "count/min"},
        "net_active_mean": {"value": n_act, "unit": "count"},
        "net_dest_diversity_mean": {"value": n_div, "unit": "count"},
        "net_sent_mean_bps": {"value": n_sent, "unit": "bytes/s"},
        "disk_write_mean_bps": {"value": d_write, "unit": "bytes/s"},
        "auth_fail_rate_per_min": {"value": af, "unit": "count/min"},
        "priv_event_rate_per_min": {"value": priv, "unit": "count/min"},
        "defender_alert_count": {"value": dfd, "unit": "count"},
    }


def run_synthetic_evaluation() -> dict:
    base = hb.DeviceBaseline("eval00000001", min_samples=12, min_duration_seconds=0.0, provisional=True)
    # Train baseline with independent normal workstation samples
    for i in range(20):
        jitter = (i % 5) - 2
        base.update(
            _mk_feats(
                cpu=18.0 + jitter * 3.0,
                mem_g=0.01 * (i % 3),
                p_new=3.0 + (i % 3),
                p_churn=5.0 + (i % 3),
                n_act=20.0 + jitter * 2.0,
                n_div=6.0 + (i % 2),
                n_sent=15000.0 + jitter * 2000.0,
                d_write=200000.0 + jitter * 50000.0,
            ),
            ts=1000.0 + i * 60.0,
        )

    scenarios = [
        # (name, expected_anomalous, features)
        ("idle_workstation", False, _mk_feats(cpu=8.0, p_new=1.0, p_churn=2.0, n_act=12.0, n_sent=3000.0)),
        ("browser_usage", False, _mk_feats(cpu=24.0, p_new=4.0, p_churn=6.0, n_act=26.0, n_div=8.0, n_sent=22000.0)),
        ("software_compilation", False, _mk_feats(cpu=72.0, p_new=6.0, p_churn=8.0, d_write=450000.0)),
        ("docker_build", False, _mk_feats(cpu=65.0, p_new=5.0, d_write=400000.0)),
        ("file_download", False, _mk_feats(cpu=20.0, n_act=24.0, n_sent=18000.0, d_write=300000.0)),
        ("antivirus_scan", False, _mk_feats(cpu=55.0, d_write=250000.0)),
        ("video_rendering", False, _mk_feats(cpu=80.0, mem_g=0.02)),
        ("normal_admin_activity", False, _mk_feats(cpu=22.0, p_new=4.0, priv=0.0)),
        ("abnormal_process_growth", True, _mk_feats(cpu=45.0, p_new=28.0, p_churn=42.0)),
        ("sustained_unusual_outbound", True, _mk_feats(n_act=60.0, n_div=30.0, n_sent=900000.0)),
        ("unexpected_resource_combo", True, _mk_feats(cpu=92.0, mem_g=1.5, p_new=24.0, n_sent=500000.0)),
        ("repeated_auth_events", True, _mk_feats(af=12.0, priv=4.0)),
        ("defender_alert_correlation", True, _mk_feats(cpu=60.0, p_new=18.0, dfd=1.0)),
    ]

    tp = tn = fp = fn = 0
    results = []
    for name, expected, feats in scenarios:
        res = ha.evaluate_host_behaviour(
            {"device_id": "eval00000001", "window_seconds": 300, "features": feats},
            base,
            now_ts=3000.0,
            update_baseline=False,
            synthetic=True,
        )
        predicted = res["classification"] in (
            ha.CLASS_BEHAVIOURAL, ha.CLASS_CORRELATED, ha.CLASS_HIGH_RISK
        )
        if expected and predicted:
            tp += 1
        elif not expected and not predicted:
            tn += 1
        elif not expected and predicted:
            fp += 1
        else:
            fn += 1
        results.append({
            "scenario": name,
            "expected_anomalous": expected,
            "predicted_anomalous": predicted,
            "classification": res["classification"],
            "risk_score": res["risk_score"],
            "domains": res["triggered_domains"],
        })

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "synthetic_evaluation": True,
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "scenarios": results,
    }


if __name__ == "__main__":
    print(json.dumps(run_synthetic_evaluation(), indent=2))
