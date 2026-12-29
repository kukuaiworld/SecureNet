"""Windows Event Log normalization, checkpoints, overflow, and detection rules (Task 05)."""
import json
import os
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import agent
import windows_diagnostics as wd
import windows_events as we

DEVICE = "d" * 12


def _make_row(ts, kind, source="windows", ip="192.0.2.1", ctx=None, target="t", authorized=True, sensitive=False, size=0, eid="e1"):
    return SimpleNamespace(
        id=eid, source=source, external=eid, actor=f"host.{DEVICE}",
        ts=ts, kind=kind, ip=ip, size=size, target=target,
        authorized=authorized, sensitive=sensitive, context=ctx or {"layer": "host", "device": DEVICE},
    )


def test_all_22_required_event_ids_normalize_cleanly_without_secrets():
    expected_counts = {"security": 11, "defender": 4, "system": 4, "application": 3}
    assert {k: len(v) for k, v in we.CHANNEL_EVENTS.items()} == expected_counts
    assert sum(len(v) for v in we.CHANNEL_EVENTS.values()) == 22

    now_ms = int(time.time() * 1000)
    for ch_key, events_map in we.CHANNEL_EVENTS.items():
        for eid, (kind, category, _label) in events_map.items():
            raw = {
                "id": eid, "record": 100 + eid, "stamp": now_ms,
                "actor": "DOMAIN\\alice.secret",
                "CommandLine": "secret.exe --password=leaked",
                "password": "should-never-appear",
                "token": "raw-token-value",
                "xml": "<Event>secret</Event>",
            }
            ev = we.normalize_raw_event(DEVICE, ch_key, raw, synthetic=False)
            assert ev is not None, (ch_key, eid)
            assert ev["kind"] == kind
            assert ev["actor"] == f"host.{DEVICE}"
            assert ev["ts"].endswith("+00:00")
            assert ev["context"]["channel"] == ch_key
            assert ev["context"]["event_id"] == eid
            assert ev["context"]["event_category"] == category
            assert ev["context"]["synthetic"] is False
            serialized = json.dumps(ev)
            assert "alice.secret" not in serialized
            assert "leaked" not in serialized
            assert "raw-token-value" not in serialized
            assert "<Event>" not in serialized

    # Synthetic tagging + deterministic anonymized actor reference
    syn = we.normalize_raw_event(DEVICE, "security", {"id": 4625, "record": 1, "stamp": now_ms}, synthetic=True)
    assert syn["external"].startswith("syn-") and syn["context"]["synthetic"] is True
    h1 = we.anonymize_actor("DOMAIN\\UserOne", DEVICE)
    h2 = we.anonymize_actor("domain\\userone", DEVICE)
    assert h1 == h2 and h1.startswith("win.") and "userone" not in h1


def test_routine_noise_filtering_and_collector_checkpoints_overflow_and_recovery():
    now_ms = int(time.time() * 1000)
    # Routine SYSTEM / machine account 4624/4672/4688 skipped; high-signal events kept
    assert we.is_routine_noise("security", 4624, raw_actor="SYSTEM") is True
    assert we.is_routine_noise("security", 4672, raw_actor="LOCAL SERVICE") is True
    assert we.is_routine_noise("security", 4688, raw_actor="WORKSTATION$") is True
    assert we.is_routine_noise("security", 4625, raw_actor="SYSTEM") is False
    assert we.is_routine_noise("security", 1102, raw_actor="SYSTEM") is False
    assert we.is_routine_noise("security", 4720, raw_actor="admin") is False

    # Build script includes rotation reset ($start -gt $end -> 0)
    script = we._build_query_script("Security", [4625, 1102], 500, 50)
    assert "if ($start -gt $end) { $start=0 }" in script
    assert "EventID=4625 or EventID=1102" in script

    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "agent.db"
        q = agent.EventQueue(db_path, max_size=10)
        try:
            # Batch 1: 2 events collected, independent checkpoint stored
            batch1 = SimpleNamespace(
                returncode=0, stderr="",
                stdout=json.dumps({
                    "status": wd.AVAILABLE,
                    "items": [
                        {"id": 1116, "record": 10, "stamp": now_ms - 2000},
                        {"id": 5001, "record": 11, "stamp": now_ms - 1000},
                    ],
                    "high": 11,
                }),
            )
            r1 = we.collect_channel(q, DEVICE, "defender", runner=lambda *a, **kw: batch1)
            assert r1["status"] == wd.AVAILABLE and r1["collected"] == 2
            assert q.get_checkpoint(we.CHANNEL_NAMES["defender"]) == 11
            assert q.get_checkpoint(we.CHANNEL_NAMES["system"]) is None

            # Duplicate replay does not increase pending_count
            r1_dup = we.collect_channel(q, DEVICE, "defender", runner=lambda *a, **kw: batch1)
            assert q.stats()["pending_count"] == 2

            # NO_MATCHING_EVENTS advances checkpoint cleanly
            empty = SimpleNamespace(
                returncode=0, stderr="",
                stdout=json.dumps({"status": wd.NO_MATCHING_EVENTS, "items": [], "high": 25}),
            )
            r2 = we.collect_channel(q, DEVICE, "defender", runner=lambda *a, **kw: empty)
            assert r2["status"] == wd.NO_MATCHING_EVENTS and r2["collected"] == 0
            assert q.get_checkpoint(we.CHANNEL_NAMES["defender"]) == 25

            # Error modes do not wipe existing checkpoint
            denied = SimpleNamespace(returncode=1, stdout="", stderr="UnauthorizedAccessException")
            assert we.collect_channel(q, DEVICE, "defender", runner=lambda *a, **kw: denied)["status"] == wd.ACCESS_DENIED
            assert q.get_checkpoint(we.CHANNEL_NAMES["defender"]) == 25
            assert we.collect_channel(q, DEVICE, "defender", runner=lambda *a, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired("ps", 1)))["status"] == wd.QUERY_TIMEOUT

            # Overflow leaves checkpoint unchanged
            big_items = [{"id": 1116, "record": 30 + i, "stamp": now_ms + i} for i in range(12)]
            overflow_resp = SimpleNamespace(
                returncode=0, stderr="",
                stdout=json.dumps({"status": wd.AVAILABLE, "items": big_items, "high": 45}),
            )
            ro = we.collect_channel(q, DEVICE, "defender", runner=lambda *a, **kw: overflow_resp)
            assert ro["error_detail"] == "queue_overflow"
            assert q.get_checkpoint(we.CHANNEL_NAMES["defender"]) == 25
            assert q.stats()["overflow_count"] >= 1
        finally:
            q.close()

        # Restart recovery: queued events and checkpoints survive reopen
        q2 = agent.EventQueue(db_path, max_size=10)
        try:
            assert q2.stats()["pending_count"] == 10
            assert q2.get_checkpoint(we.CHANNEL_NAMES["defender"]) == 25
        finally:
            q2.close()


def test_windows_defensive_detection_rules_and_no_ordinary_false_positives():
    os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
    import detector

    base = time.time() - 60
    cases = [
        ("privilege_change", 1102, "Windows security audit log cleared", 96),
        ("defender_alert", 5001, "Windows Defender protection disabled", 94),
        ("defender_alert", 1116, "Windows Defender detection", 98),
        ("defender_alert", 1117, "Windows Defender threat remediation", 85),
        ("defender_alert", 5007, "Windows Defender configuration changed", 70),
        ("login_failed", 4740, "Windows account lockout detected", 78),
        ("privilege_change", 4720, "Windows local account created", 75),
        ("privilege_change", 4726, "Windows local account deleted", 78),
        ("privilege_change", 4728, "Windows group membership changed", 80),
        ("privilege_change", 4732, "Windows group membership changed", 80),
        ("privilege_change", 7045, "Windows service installed", 72),
    ]
    for kind, eid, title, min_score in cases:
        ev = _make_row(base, kind, ctx={"layer": "host", "device": DEVICE, "event_id": eid}, eid=f"e-{eid}")
        _, score, evidence = detector.detect([ev], model=None, related=[ev])
        assert title in evidence["signals"], (eid, evidence["signals"])
        assert score >= min_score

    # Repeated 4672 triggers; single 4672 does not
    one_4672 = _make_row(base, "privilege_change", ctx={"layer": "host", "device": DEVICE, "event_id": 4672}, eid="p0")
    assert detector.detect([one_4672], model=None, related=[one_4672])[2]["signals"] == {}
    five_4672 = [_make_row(base + i, "privilege_change", ctx={"layer": "host", "device": DEVICE, "event_id": 4672}, eid=f"p{i}") for i in range(5)]
    assert "Repeated Windows privilege assignments" in detector.detect(five_4672, model=None, related=five_4672)[2]["signals"]

    # Repeated 4625 -> 4624 triggers sequence detection
    seq = [_make_row(base + i, "login_failed", ctx={"layer": "host", "device": DEVICE, "event_id": 4625}, eid=f"f{i}") for i in range(3)]
    seq.append(_make_row(base + 10, "login_success", ctx={"layer": "host", "device": DEVICE, "event_id": 4624}, eid="ok1"))
    _, seq_score, seq_ev = detector.detect(seq, model=None, related=seq)
    assert "Failed attempts followed by access" in seq_ev["signals"] and seq_score >= 90

    # Ordinary background events produce zero alert signals
    for kind, eid in (("login_success", 4624), ("access", 4688), ("snapshot", 6005), ("snapshot", 6006), ("access", 1000), ("access", 1002), ("access", 11707)):
        ev = _make_row(base, kind, ctx={"layer": "host", "device": DEVICE, "event_id": eid}, eid=f"n-{eid}")
        _, score, evidence = detector.detect([ev], model=None, related=[ev])
        assert score == 0 and evidence["signals"] == {}, (eid, score, evidence)
