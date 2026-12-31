"""Unit tests for backend/host_telemetry.py (Task 06A/06A.1)."""
import math
import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_monitor as hm
import host_telemetry as ht


def test_build_and_validate_host_telemetry_v1():
    mon = hm.HostMonitor()
    sample = mon.sample()
    payload = ht.build_host_telemetry(
        "abcdef123456",
        sample,
        windows_channel_health={"security": "ACCESS_DENIED", "defender": "AVAILABLE"},
        synthetic=True,
    )
    assert payload["schema_version"] == "host_telemetry_v1"
    assert payload["synthetic"] is True
    assert payload["health"]["windows_events"] == "ACCESS_DENIED"
    # Missing process component must keep data_quality == "partial"
    assert payload["data_quality"] == "partial"
    ht.validate_host_telemetry(payload)


def test_rejects_nan_infinity_and_oversized():
    mon = hm.HostMonitor()
    payload = ht.build_host_telemetry("abcdef123456", mon.sample())

    bad_nan = dict(payload)
    bad_nan["cpu"] = dict(payload["cpu"], percent=math.nan)
    with pytest.raises(ValueError):
        ht.validate_host_telemetry(bad_nan)

    bad_inf = dict(payload)
    bad_inf["cpu"] = dict(payload["cpu"], frequency_mhz=math.inf)
    with pytest.raises(ValueError):
        ht.validate_host_telemetry(bad_inf)

    with pytest.raises(ValueError):
        ht.validate_host_telemetry(payload, max_bytes=32)


def test_rejects_naive_timestamp_and_normalizes_offset_to_utc():
    mon = hm.HostMonitor()
    payload = ht.build_host_telemetry("abcdef123456", mon.sample())

    naive = dict(payload, ts="2026-12-31T12:00:00")
    with pytest.raises(ValueError, match="timezone-aware"):
        ht.validate_host_telemetry(naive)

    offset = dict(payload, ts="2026-12-31T17:30:00+05:30")
    cleaned = ht.validate_host_telemetry(offset)
    assert cleaned["ts"] == "2026-12-31T12:00:00+00:00"


def test_rejects_booleans_as_numbers_and_sensitive_fields():
    mon = hm.HostMonitor()
    payload = ht.build_host_telemetry("abcdef123456", mon.sample())

    bad_bool = dict(payload)
    bad_bool["cpu"] = dict(payload["cpu"], percent=True)
    with pytest.raises(ValueError):
        ht.validate_host_telemetry(bad_bool)

    bad_secret = dict(payload)
    bad_secret["cpu"] = dict(payload["cpu"], password="leak")
    with pytest.raises(ValueError, match="Forbidden sensitive field"):
        ht.validate_host_telemetry(bad_secret)

    bad_comp = dict(payload)
    bad_comp["health"] = dict(payload["health"], unknown_component="AVAILABLE")
    with pytest.raises(ValueError, match="Unsupported health component"):
        ht.validate_host_telemetry(bad_comp)


def test_complete_quality_requires_all_core_components():
    health_missing = {
        "cpu": "AVAILABLE",
        "memory": "AVAILABLE",
        "disk": "AVAILABLE",
        "network": "AVAILABLE",
    }
    assert ht.compute_data_quality(health_missing) == "partial"

    health_full = dict(health_missing, process="AVAILABLE")
    assert ht.compute_data_quality(health_full) == "complete"


def test_config_validation(monkeypatch):
    monkeypatch.setenv("HOST_SAMPLE_INTERVAL_SECONDS", "20")
    monkeypatch.setenv("HOST_UPLOAD_INTERVAL_SECONDS", "10")
    with pytest.raises(ValueError):
        ht.load_host_monitor_config()

    monkeypatch.setenv("HOST_UPLOAD_INTERVAL_SECONDS", "30")
    cfg = ht.load_host_monitor_config()
    assert cfg["sample_interval"] == 20.0
    assert cfg["upload_interval"] == 30.0
