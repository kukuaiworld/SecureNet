"""Persistence, idempotency, decay purity, and window semantics tests (Task 06B.1)."""
from datetime import datetime, timezone
import json
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_features as hf
import host_baseline as hb
import host_anomaly as ha


def test_baseline_serialization_roundtrip_and_version_check():
    b = hb.DeviceBaseline("dev000000001", min_samples=6, min_duration_seconds=300.0)
    for i in range(6):
        b.update({"cpu_mean_pct": {"value": 20.0 + i}}, ts=1000.0 + i * 60.0)
    raw = b.to_dict()
    assert raw["version"] == hb.BASELINE_VERSION
    encoded = json.dumps(raw)
    restored = hb.DeviceBaseline.from_dict(json.loads(encoded))
    assert restored.summary(now_ts=1300.0)["sample_count"] == 6
    assert restored.state(now_ts=1300.0) == hb.STATE_READY

    bad = dict(raw, version="unknown_v9")
    try:
        hb.DeviceBaseline.from_dict(bad)
        raise AssertionError("Expected ValueError for unsupported version")
    except ValueError:
        pass


def test_risk_decay_is_deterministic_and_pure():
    score = 80.0
    assert ha.decay_risk(score, 0.0, 300.0) == 80.0
    assert ha.decay_risk(score, 300.0, 300.0) == 40.0
    assert ha.decay_risk(score, 600.0, 300.0) == 20.0
    # Repeated calls with same inputs return identical output (no hidden mutation)
    assert ha.decay_risk(score, 300.0, 300.0) == 40.0


def test_short_window_single_sample_marks_variance_unavailable():
    ext = hf.HostFeatureExtractor()
    ext.ingest({
        "schema_version": "host_telemetry_v1",
        "device_id": "dev000000001",
        "ts": datetime.fromtimestamp(1700000000.0, tz=timezone.utc).isoformat(),
        "cpu": {"percent": 25.0},
    })
    res = ext.extract("dev000000001", window_seconds=10)
    assert res["sample_count"] == 1
    assert res["window_supported"] is False
    assert res["features"]["cpu_var"]["value"] is None
    assert res["features"]["cpu_var"]["availability"] == "unavailable"
    assert res["features"]["cpu_roc_per_s"]["value"] is None


def test_concurrent_feature_ingestion_multi_device():
    ext = hf.HostFeatureExtractor(max_history=200)
    errors = []

    def worker(dev_idx):
        try:
            dev = f"dev{dev_idx:09d}"
            for i in range(25):
                ext.ingest({
                    "device_id": dev,
                    "ts": datetime.fromtimestamp(1700000000.0 + i * 5.0, tz=timezone.utc).isoformat(),
                    "cpu": {"percent": 15.0 + (i % 5)},
                })
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    for i in range(8):
        assert ext.extract(f"dev{i:09d}", window_seconds=300)["sample_count"] == 25


def test_sql_migration_file_valid_chain():
    mig_path = Path(__file__).resolve().parent / "migrations" / "versions" / "0003_device_baselines.py"
    text = mig_path.read_text(encoding="utf-8")
    assert 'revision = "0003_device_baselines"' in text
    assert 'down_revision = "0002_indexes"' in text
    assert "device_baselines" in text
