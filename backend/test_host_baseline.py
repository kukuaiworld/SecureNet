"""Unit tests for backend/host_baseline.py (Task 06B)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_baseline as hb


def test_baseline_lifecycle_and_zero_variance():
    b = hb.DeviceBaseline("dev000000001", min_samples=6, min_duration_seconds=300.0)
    assert b.state() == hb.STATE_UNINITIALIZED

    for i in range(2):
        assert b.update({"cpu_mean_pct": {"value": 20.0}}, ts=100.0 + i * 60) is True
    assert b.state() == hb.STATE_WARMING_UP

    # Flat zero-variance series must never divide by zero
    for i in range(2, 6):
        b.update({"cpu_mean_pct": {"value": 20.0}}, ts=100.0 + i * 60)
    assert b.state() == hb.STATE_READY
    scored = b.score_feature("cpu_mean_pct", 20.0)
    assert scored["robust_z"] == 0.0
    assert b.state(now_ts=100.0 + 100000) == hb.STATE_STALE


def test_contamination_protection_and_persistence(tmp_path):
    store = hb.BaselineStore(path=tmp_path / "baselines.json", min_samples=4, min_duration_seconds=0.0, provisional=True)
    b = store.get("devAAAAAAAAA")
    for i in range(4):
        b.update({"cpu_mean_pct": {"value": 15.0 + i}}, ts=1000.0 + i * 10)
    # Excluded categories must never update baseline
    assert b.update({"cpu_mean_pct": {"value": 99.0}}, ts=1050.0, synthetic=True) is False
    assert b.update({"cpu_mean_pct": {"value": 99.0}}, ts=1060.0, malicious=True) is False
    assert b.update({"cpu_mean_pct": {"value": 99.0}}, ts=1070.0, suspicious=True) is False
    assert b.update({"cpu_mean_pct": {"value": 99.0}}, ts=1020.0) is False  # duplicate/out-of-order
    assert b.summary()["excluded_count"] == 4

    store.save()
    reloaded = hb.BaselineStore(path=tmp_path / "baselines.json")
    reloaded.load()
    r = reloaded.get("devAAAAAAAAA")
    assert r.summary()["sample_count"] == 4
    assert r.score_feature("cpu_mean_pct", 99.0)["robust_z"] > 10.0
