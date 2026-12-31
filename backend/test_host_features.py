"""Unit tests for backend/host_features.py (Task 06B)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_features as hf


def _snap(ts, dev="abcdef123456", cpu=20.0, mem=50.0, p_new=2, p_term=1, n_act=15, n_sent=1000.0, synthetic=False):
    return {
        "schema_version": "host_telemetry_v1",
        "device_id": dev,
        "ts": ts,
        "cpu": {"percent": cpu},
        "memory": {"percent": mem, "swap_percent": 5.0},
        "disk": {"read_bytes_per_sec": 5000.0, "write_bytes_per_sec": 2000.0},
        "network_io": {"bytes_sent_per_sec": n_sent, "bytes_recv_per_sec": 4000.0},
        "network": {"active_count": n_act, "observed_new_count": 3, "observed_closed_count": 2, "unique_destinations": 5},
        "process": {"active_count": 100, "new_count": p_new, "terminated_count": p_term, "short_lived_count": 1, "categories": {"system": 50, "browser": 10}},
        "synthetic": synthetic,
    }


def test_feature_calculation_and_rolling_window_expiry():
    ext = hf.HostFeatureExtractor()
    for i in range(6):
        ts = f"2026-12-31T12:0{i}:00+00:00"
        assert ext.ingest(_snap(ts, cpu=20.0 + i * 5.0)) is True
    # Duplicate ignored
    assert ext.ingest(_snap("2026-12-31T12:05:00+00:00", cpu=99.0)) is False

    res = ext.extract("abcdef123456", window_seconds=180)
    assert res["schema_version"] == "host_behaviour_v1"
    assert res["sample_count"] == 4  # 12:02, 12:03, 12:04, 12:05
    assert res["features"]["cpu_mean_pct"]["value"] == 37.5
    assert res["features"]["cpu_mean_pct"]["unit"] == "percent"
    assert res["features"]["cpu_mean_pct"]["availability"] == "available"


def test_out_of_order_missing_values_and_device_isolation():
    ext = hf.HostFeatureExtractor()
    ext.ingest(_snap("2026-12-31T12:02:00+00:00", dev="dev111111111", cpu=30.0))
    ext.ingest(_snap("2026-12-31T12:00:00+00:00", dev="dev111111111", cpu=10.0))
    ext.ingest(_snap("2026-12-31T12:01:00+00:00", dev="dev222222222", cpu=90.0))

    r1 = ext.extract("dev111111111", window_seconds=300)
    r2 = ext.extract("dev222222222", window_seconds=300)
    assert r1["features"]["cpu_mean_pct"]["value"] == 20.0
    assert r2["features"]["cpu_mean_pct"]["value"] == 90.0
    # Missing security data reported unavailable, never invented as zero
    assert r1["features"]["auth_fail_rate_per_min"]["value"] is None
    assert r1["features"]["auth_fail_rate_per_min"]["availability"] == "unavailable"


def test_synthetic_flag_marks_ineligible_for_training():
    ext = hf.HostFeatureExtractor()
    ext.ingest(_snap("2026-12-31T12:00:00+00:00", synthetic=True))
    ext.ingest(_snap("2026-12-31T12:01:00+00:00", synthetic=True))
    res = ext.extract("abcdef123456", window_seconds=300)
    assert res["training_eligible"] is False
