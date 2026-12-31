"""End-to-end behavioural pipeline integration test (Task 06B)."""
from datetime import datetime, timezone
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_features as hf
import host_baseline as hb
import host_anomaly as ha


def _snap(ts_s: float, dev: str, cpu: float, p_new: int = 2, n_sent: float = 5000.0, synthetic: bool = False):
    return {
        "schema_version": "host_telemetry_v1",
        "device_id": dev,
        "ts": datetime.fromtimestamp(ts_s, tz=timezone.utc).isoformat(),
        "cpu": {"percent": cpu},
        "memory": {"percent": 55.0, "swap_percent": 5.0},
        "disk": {"read_bytes_per_sec": 10000.0, "write_bytes_per_sec": 5000.0},
        "network_io": {"bytes_sent_per_sec": n_sent, "bytes_recv_per_sec": 20000.0},
        "network": {"active_count": 20, "observed_new_count": 2, "observed_closed_count": 1, "unique_destinations": 5},
        "process": {"active_count": 120, "new_count": p_new, "terminated_count": 1, "short_lived_count": 0, "categories": {"system": 60}},
        "health": {"cpu": "AVAILABLE", "memory": "AVAILABLE", "disk": "AVAILABLE", "network": "AVAILABLE", "process": "AVAILABLE", "windows_events": "ACCESS_DENIED"},
        "synthetic": synthetic,
    }


def test_full_behaviour_pipeline_score_before_update_and_restart_recovery(tmp_path):
    dev_a = "aaaaaaaaaaaa"
    dev_b = "bbbbbbbbbbbb"
    ext = hf.HostFeatureExtractor()
    store = hb.BaselineStore(path=tmp_path / "base.json", min_samples=10, min_duration_seconds=0.0, provisional=True)

    t0 = 1700000000.0
    for i in range(15):
        s = _snap(t0 + i * 30.0, dev_a, cpu=20.0 + (i % 3) * 2.0, p_new=2 + (i % 2))
        ext.ingest(s)
        beh = ext.extract(dev_a, window_seconds=300, now_ts=t0 + i * 30.0)
        res = ha.evaluate_host_behaviour(beh, store.get(dev_a), health=s["health"], now_ts=t0 + i * 30.0)
        if i >= 12:
            assert res["classification"] == ha.CLASS_NORMAL

    # Device B remains isolated and UNINITIALIZED
    assert store.get(dev_b).state() == hb.STATE_UNINITIALIZED

    # Anomalous burst must NOT contaminate baseline (score-before-update + exclusion)
    before_count = store.get(dev_a).summary()["sample_count"]
    s_anom = _snap(t0 + 16 * 30.0, dev_a, cpu=95.0, p_new=40, n_sent=800000.0)
    ext.ingest(s_anom)
    beh_anom = ext.extract(dev_a, window_seconds=300, now_ts=t0 + 16 * 30.0)
    res_anom = ha.evaluate_host_behaviour(beh_anom, store.get(dev_a), health=s_anom["health"], now_ts=t0 + 16 * 30.0)
    assert res_anom["classification"] == ha.CLASS_CORRELATED
    assert res_anom["baseline_updated"] is False
    assert store.get(dev_a).summary()["sample_count"] == before_count
    assert res_anom["coverage"] < 1.0

    # Restart recovery
    store.save()
    restored = hb.BaselineStore(path=tmp_path / "base.json")
    restored.load()
    assert restored.get(dev_a).summary()["sample_count"] == before_count
    assert restored.get(dev_a).state() == hb.STATE_READY
