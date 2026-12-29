"""Windows Event Log permission diagnostics and guidance tests (Task 05)."""
import json
import os
import subprocess
from types import SimpleNamespace

import windows_diagnostics as wd


def test_all_nine_statuses_and_error_classification():
    expected = {
        wd.AVAILABLE,
        wd.ACCESS_DENIED,
        wd.NO_MATCHING_EVENTS,
        wd.CHANNEL_DISABLED,
        wd.CHANNEL_UNAVAILABLE,
        wd.DEPENDENCY_MISSING,
        wd.QUERY_TIMEOUT,
        wd.UNSUPPORTED_PLATFORM,
        wd.UNKNOWN_ERROR,
    }
    assert wd.ALL_STATUSES == expected
    assert wd.classify_channel_error("NoMatchingEventsFound") == wd.NO_MATCHING_EVENTS
    assert wd.classify_channel_error("UnauthorizedAccessException: Access is denied") == wd.ACCESS_DENIED
    assert wd.classify_channel_error("LogInfoUnavailable,GetWinEventCommand") == wd.ACCESS_DENIED
    assert wd.classify_channel_error("There is not an event log on the computer") == wd.CHANNEL_UNAVAILABLE
    assert wd.classify_channel_error("Channel is disabled") == wd.CHANNEL_DISABLED
    assert wd.classify_channel_error("FileNotFound: powershell missing") == wd.DEPENDENCY_MISSING
    assert wd.classify_channel_error("Operation timed out") == wd.QUERY_TIMEOUT
    assert wd.classify_channel_error("Unsupported platform") == wd.UNSUPPORTED_PLATFORM
    assert wd.classify_channel_error("Something unexpected") == wd.UNKNOWN_ERROR
    assert wd.classify_channel_error("") == wd.UNKNOWN_ERROR


def test_diagnose_all_channels_partial_coverage_and_guidance():
    responses = [
        SimpleNamespace(returncode=0, stdout=json.dumps({"in_event_log_readers": False, "in_administrators": False}), stderr=""),
        SimpleNamespace(returncode=1, stdout="", stderr="LogInfoUnavailable,GetWinEventCommand"),
        SimpleNamespace(returncode=0, stdout="AVAILABLE\n", stderr=""),
        SimpleNamespace(returncode=0, stdout="NO_MATCHING_EVENTS\n", stderr=""),
        SimpleNamespace(returncode=0, stdout="CHANNEL_DISABLED\n", stderr=""),
    ]
    idx = {"i": 0}

    def fake_runner(*args, **kwargs):
        out = responses[idx["i"]]
        idx["i"] += 1
        return out

    diag = wd.diagnose_all_channels(runner=fake_runner)
    assert diag["membership"]["in_event_log_readers"] is False
    assert diag["channels"] == {
        "security": wd.ACCESS_DENIED,
        "defender": wd.AVAILABLE,
        "system": wd.NO_MATCHING_EVENTS,
        "application": wd.CHANNEL_DISABLED,
    }
    assert diag["coverage"] == {"available": 2, "total": 4, "percent": 50, "status": "partial"}
    guidance = diag["guidance"]
    assert len(guidance) == 2
    assert guidance[0]["channel"] == "security" and guidance[0]["status"] == wd.ACCESS_DENIED
    assert guidance[1]["channel"] == "application" and guidance[1]["status"] == wd.CHANNEL_DISABLED
    # No real username or SID in guidance
    rendered = json.dumps(guidance)
    assert "S-1-5-" not in rendered
    assert "<collector-account>" in rendered


def test_runner_error_modes_timeout_missing_and_non_windows():
    def raise_timeout(*a, **kw):
        raise subprocess.TimeoutExpired(cmd="powershell.exe", timeout=1)

    def raise_missing(*a, **kw):
        raise FileNotFoundError("powershell.exe")

    assert wd.probe_channel("System", runner=raise_timeout) == wd.QUERY_TIMEOUT
    assert wd.probe_channel("System", runner=raise_missing) == wd.DEPENDENCY_MISSING
    assert wd.check_event_log_readers(runner=raise_timeout)["status"] == wd.QUERY_TIMEOUT
    assert wd.check_event_log_readers(runner=raise_missing)["status"] == wd.DEPENDENCY_MISSING


def test_live_readonly_diagnostics_on_windows_when_available():
    if os.name != "nt":
        assert wd.probe_channel("System") == wd.UNSUPPORTED_PLATFORM
        return
    mem = wd.check_event_log_readers(timeout=10)
    assert mem["supported"] is True and isinstance(mem["in_event_log_readers"], bool)
    st_sys = wd.probe_channel("System", timeout=10)
    assert st_sys in wd.ALL_STATUSES
