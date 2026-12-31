"""Reproducible multi-seed synthetic behavioural evaluation suite (Task 06B.1).

Generates 1,080 independent synthetic evaluation sequences across 3 random seeds
with separate baseline training, held-out normal workloads (11 types), and
synthetic anomalous scenarios (7 types).

Clearly labeled SYNTHETIC evaluation — never claims real-world attack accuracy.
"""
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_baseline as hb
import host_anomaly as ha


def _mk_feats(cpu=18.0, mem_g=0.0, p_new=3.0, p_churn=5.0, n_act=20.0,
              n_div=6.0, n_sent=15000.0, d_write=200000.0, af=0.0, priv=0.0,
              dfd=0.0, burst=0.0):
    return {
        "cpu_mean_pct": {"value": max(0.0, min(100.0, cpu)), "unit": "percent"},
        "mem_growth_per_s": {"value": mem_g, "unit": "percent/s"},
        "proc_create_rate_per_min": {"value": max(0.0, p_new), "unit": "count/min"},
        "proc_churn_rate_per_min": {"value": max(0.0, p_churn), "unit": "count/min"},
        "net_active_mean": {"value": max(0.0, n_act), "unit": "count"},
        "net_dest_diversity_mean": {"value": max(0.0, n_div), "unit": "count"},
        "net_sent_mean_bps": {"value": max(0.0, n_sent), "unit": "bytes/s"},
        "disk_write_mean_bps": {"value": max(0.0, d_write), "unit": "bytes/s"},
        "auth_fail_rate_per_min": {"value": max(0.0, af), "unit": "count/min"},
        "priv_event_rate_per_min": {"value": max(0.0, priv), "unit": "count/min"},
        "defender_alert_count": {"value": max(0.0, dfd), "unit": "count"},
        "event_burstiness": {"value": max(-1.0, min(1.0, burst)), "unit": "score"},
    }


def _train_baseline(rng: random.Random, dev_id: str) -> hb.DeviceBaseline:
    base = hb.DeviceBaseline(dev_id, min_samples=12, min_duration_seconds=0.0, provisional=True)
    cpu_c = rng.uniform(12.0, 26.0)
    net_c = rng.uniform(14.0, 28.0)
    sent_c = rng.uniform(8000.0, 25000.0)
    disk_c = rng.uniform(120000.0, 320000.0)
    for i in range(24):
        base.update(
            _mk_feats(
                cpu=cpu_c + rng.gauss(0.0, 4.0),
                mem_g=abs(rng.gauss(0.01, 0.02)),
                p_new=rng.uniform(1.5, 5.0),
                p_churn=rng.uniform(3.0, 8.0),
                n_act=net_c + rng.gauss(0.0, 3.0),
                n_div=rng.uniform(3.0, 8.0),
                n_sent=sent_c + rng.gauss(0.0, sent_c * 0.2),
                d_write=disk_c + rng.gauss(0.0, disk_c * 0.25),
                burst=rng.gauss(0.0, 0.12),
            ),
            ts=1000.0 + i * 60.0,
        )
    return base


def _sample_scenario(rng: random.Random, name: str) -> dict:
    # 11 legitimate workloads
    if name == "idle_workstation":
        return _mk_feats(cpu=rng.uniform(2, 10), p_new=rng.uniform(0.5, 2), p_churn=rng.uniform(1, 3), n_act=rng.uniform(5, 14), n_sent=rng.uniform(500, 5000))
    if name == "browser_activity":
        return _mk_feats(cpu=rng.uniform(14, 30), p_new=rng.uniform(2, 6), p_churn=rng.uniform(4, 9), n_act=rng.uniform(18, 32), n_div=rng.uniform(5, 11), n_sent=rng.uniform(8000, 32000))
    if name == "gaming":
        return _mk_feats(cpu=rng.uniform(55, 88), mem_g=rng.uniform(0.0, 0.05), n_act=rng.uniform(14, 24), n_sent=rng.uniform(10000, 30000))
    if name == "video_rendering":
        return _mk_feats(cpu=rng.uniform(65, 95), mem_g=rng.uniform(0.0, 0.04), d_write=rng.uniform(300000, 900000))
    if name == "software_compilation":
        return _mk_feats(cpu=rng.uniform(55, 85), p_new=rng.uniform(4, 8), p_churn=rng.uniform(6, 11), d_write=rng.uniform(250000, 700000))
    if name == "docker_build":
        return _mk_feats(cpu=rng.uniform(50, 80), p_new=rng.uniform(3, 7), d_write=rng.uniform(300000, 800000))
    if name == "windows_update":
        return _mk_feats(cpu=rng.uniform(25, 50), p_new=rng.uniform(2, 6), d_write=rng.uniform(400000, 900000))
    if name == "antivirus_scan":
        return _mk_feats(cpu=rng.uniform(40, 75), d_write=rng.uniform(150000, 350000))
    if name == "large_file_download":
        return _mk_feats(cpu=rng.uniform(12, 28), n_act=rng.uniform(16, 28), n_sent=rng.uniform(10000, 28000), d_write=rng.uniform(400000, 1200000))
    if name == "normal_admin":
        return _mk_feats(cpu=rng.uniform(15, 30), p_new=rng.uniform(2, 5), priv=0.0)
    if name == "software_install":
        return _mk_feats(cpu=rng.uniform(30, 55), p_new=rng.uniform(3, 7), d_write=rng.uniform(350000, 850000))
    # 7 synthetic anomalous scenarios
    if name == "sustained_abnormal_resource":
        return _mk_feats(cpu=rng.uniform(88, 99), mem_g=rng.uniform(0.6, 2.0), p_new=rng.uniform(16, 30))
    if name == "sudden_process_growth":
        return _mk_feats(cpu=rng.uniform(35, 70), p_new=rng.uniform(20, 45), p_churn=rng.uniform(30, 65))
    if name == "unusual_connection_activity":
        return _mk_feats(n_act=rng.uniform(55, 110), n_div=rng.uniform(25, 60), n_sent=rng.uniform(200000, 600000))
    if name == "unexpected_outbound_throughput":
        return _mk_feats(n_act=rng.uniform(40, 80), n_div=rng.uniform(18, 45), n_sent=rng.uniform(500000, 2000000))
    if name == "repeated_auth_anomalies":
        return _mk_feats(af=rng.uniform(8, 25), priv=rng.uniform(2, 8))
    if name == "correlated_multi_domain":
        return _mk_feats(cpu=rng.uniform(82, 98), mem_g=rng.uniform(0.5, 1.8), p_new=rng.uniform(18, 36), n_sent=rng.uniform(400000, 1200000))
    if name == "unusual_temporal_pattern":
        return _mk_feats(p_new=rng.uniform(14, 28), burst=rng.uniform(0.65, 0.98))
    raise ValueError(f"Unknown scenario: {name}")


NORMAL_SCENARIOS = (
    "idle_workstation", "browser_activity", "gaming", "video_rendering",
    "software_compilation", "docker_build", "windows_update", "antivirus_scan",
    "large_file_download", "normal_admin", "software_install",
)
ANOMALOUS_SCENARIOS = (
    "sustained_abnormal_resource", "sudden_process_growth",
    "unusual_connection_activity", "unexpected_outbound_throughput",
    "repeated_auth_anomalies", "correlated_multi_domain",
    "unusual_temporal_pattern",
)


def run_synthetic_evaluation(seeds=(42, 1337, 2026), repeats_per_scenario: int = 20) -> dict:
    """Run independent multi-seed evaluation (3 * 18 * 20 = 1,080 sequences by default)."""
    total_tp = total_tn = total_fp = total_fn = 0
    total_res_warn = 0
    total_escalated = 0
    per_seed = []
    per_scenario: dict[str, dict] = {}

    for seed in seeds:
        rng = random.Random(seed)
        tp = tn = fp = fn = 0
        for sc in (*NORMAL_SCENARIOS, *ANOMALOUS_SCENARIOS):
            expected = sc in ANOMALOUS_SCENARIOS
            entry = per_scenario.setdefault(sc, {"expected_anomalous": expected, "tp": 0, "tn": 0, "fp": 0, "fn": 0, "resource_warnings": 0, "total": 0})
            for rep in range(repeats_per_scenario):
                dev_id = f"eval{seed:04d}{rep:04d}"[:12]
                base = _train_baseline(rng, dev_id)
                feats = _sample_scenario(rng, sc)
                res = ha.evaluate_host_behaviour(
                    {"device_id": dev_id, "window_seconds": 300, "features": feats},
                    base, now_ts=3000.0, update_baseline=False, synthetic=True,
                )
                cls = res["classification"]
                if cls == ha.CLASS_RESOURCE:
                    total_res_warn += 1
                    entry["resource_warnings"] += 1
                predicted = cls in (ha.CLASS_BEHAVIOURAL, ha.CLASS_CORRELATED, ha.CLASS_HIGH_RISK)
                if predicted:
                    total_escalated += 1
                entry["total"] += 1
                if expected and predicted:
                    tp += 1; entry["tp"] += 1
                elif not expected and not predicted:
                    tn += 1; entry["tn"] += 1
                elif not expected and predicted:
                    fp += 1; entry["fp"] += 1
                else:
                    fn += 1; entry["fn"] += 1
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        per_seed.append({
            "seed": seed, "tp": tp, "tn": tn, "fp": fp, "fn": fn,
            "precision": round(prec, 4), "recall": round(rec, 4),
            "f1_score": round(f1, 4), "fpr": round(fpr, 4),
        })
        total_tp += tp; total_tn += tn; total_fp += fp; total_fn += fn

    precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else 0.0
    recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = total_fp / (total_fp + total_tn) if (total_fp + total_tn) else 0.0
    return {
        "synthetic_evaluation": True,
        "sequences": total_tp + total_tn + total_fp + total_fn,
        "seeds": list(seeds),
        "tp": total_tp, "tn": total_tn, "fp": total_fp, "fn": total_fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "resource_warnings": total_res_warn,
        "escalated_alerts": total_escalated,
        "per_seed": per_seed,
        "per_scenario": per_scenario,
    }


if __name__ == "__main__":
    print(json.dumps(run_synthetic_evaluation(), indent=2))
