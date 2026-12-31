"""Unit tests for backend/host_telemetry.py (Task 06A)."""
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


def test_config_validation(monkeypatch):
    monkeypatch.setenv("HOST_SAMPLE_INTERVAL_SECONDS", "20")
    monkeypatch.setenv("HOST_UPLOAD_INTERVAL_SECONDS", "10")
    with pytest.raises(ValueError):
        ht.load_host_monitor_config()

    monkeypatch.setenv("HOST_UPLOAD_INTERVAL_SECONDS", "30")
    cfg = ht.load_host_monitor_config()
    assert cfg["sample_interval"] == 20.0
    assert cfg["upload_interval"] == 30.0
