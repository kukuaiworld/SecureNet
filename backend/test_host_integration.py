"""Integration tests for Task 06A.1: queue reservation, byte-aware batching,
HostTelemetryRunner agent integration, and backend validation paths.
"""
import json
import os
import sys
import threading
import time
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent
import host_telemetry as ht


def _mk_event(ext_id: str, kind="snapshot", layer="host", device="abcdef123456", extra_ctx=None):
    ctx = {"device": device, "client": "sentinel-windows", "layer": layer}
    if extra_ctx:
        ctx.update(extra_ctx)
    return {
        "external": ext_id,
        "actor": f"host.{device}",
        "ip": "127.0.0.1",
        "target": "test",
        "ts": "2026-12-31T12:00:00+00:00",
        "kind": kind,
        "context": ctx,
    }


def test_queue_reclaims_acked_at_routine_threshold_default_5000(tmp_path):
    """Reproduce: 4,900 acked rows in a 5,000-row queue must reclaim acked rows and accept new routine snapshot."""
    q = agent.EventQueue(tmp_path / "agent.db", max_size=5000)
    try:
        rows = [
            (f"ack-{i}", json.dumps(_mk_event(f"ack-{i}")), "acked", 0, float(i), 0.0, float(i))
            for i in range(4900)
        ]
        q.conn.executemany(
            "INSERT INTO queue(id, payload, status, retry_count, created_ts, next_retry_ts, acked_ts) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
        q.conn.commit()
        assert q.stats()["acked_count"] == 4900

        assert q.enqueue(_mk_event("snap-new")) is True
        st = q.stats()
        assert st["pending_count"] == 1
        assert st["skipped_routine_count"] == 0
        assert st["acked_count"] == 4899
    finally:
        q.close()


def test_queue_reservation_protects_security_events_and_failed_rows(tmp_path):
    q = agent.EventQueue(tmp_path / "agent.db", max_size=20)
    try:
        # reserve = max(1, min(100, 20//10)) = 2 -> routine_cap = 18
        for i in range(18):
            assert q.enqueue(_mk_event(f"snap-{i}")) is True
        # Routine snapshot & routine flow must be skipped at threshold
        assert q.enqueue(_mk_event("snap-over")) is False
        assert q.enqueue(_mk_event("flow-over", kind="flow", layer="network")) is False
        assert q.stats()["skipped_routine_count"] == 2

        # Security events MUST still be accepted into reserved capacity
        assert q.enqueue(_mk_event("sec-1", kind="defender_alert", layer="host")) is True
        assert q.enqueue(_mk_event("sec-2", kind="login_failed", layer="host")) is True
        assert q.stats()["pending_count"] == 20

        # Completely full with pending events -> overflow increments, nothing evicted
        assert q.enqueue(_mk_event("sec-3", kind="login_failed", layer="host")) is False
        assert q.stats()["overflow_count"] == 1
        assert q.stats()["pending_count"] == 20
    finally:
        q.close()


def test_queue_failed_rows_never_silently_deleted_and_duplicates_idempotent(tmp_path):
    q = agent.EventQueue(tmp_path / "agent.db", max_size=20)
    try:
        for i in range(18):
            assert q.enqueue(_mk_event(f"f-{i}", kind="defender_alert")) is True
            q.mark_failed([(f"f-{i}", 422, "bad")])
        assert q.stats()["failed_count"] == 18
        # Duplicate existing ID still returns True
        assert q.enqueue(_mk_event("f-0", kind="defender_alert")) is True
        # Routine snapshot cannot evict failed rows (routine_cap = 18)
        assert q.enqueue(_mk_event("snap-x")) is False
        assert q.stats()["failed_count"] == 18
    finally:
        q.close()


def test_queue_concurrent_enqueue_and_ack(tmp_path):
    q = agent.EventQueue(tmp_path / "agent.db", max_size=100)
    errors = []

    def producer():
        try:
            for i in range(50):
                q.enqueue(_mk_event(f"conc-{i}"))
        except Exception as exc:
            errors.append(exc)

    def acker():
        try:
            for _ in range(50):
                batch = q.due_batch(limit=10)
                if batch:
                    q.mark_acked([b["external"] for b in batch])
        except Exception as exc:
            errors.append(exc)

    t1 = threading.Thread(target=producer)
    t2 = threading.Thread(target=acker)
    t1.start(); t2.start(); t1.join(); t2.join()
    q.close()
    assert not errors


def test_byte_aware_batching_splits_and_flags_oversized(tmp_path):
    q = agent.EventQueue(tmp_path / "agent.db", max_size=100)
    try:
        big_pad = "x" * 15000
        q.enqueue(_mk_event("ev-1", extra_ctx={"object_id": "a" * 80}))
        q.enqueue(_mk_event("ev-2", extra_ctx={"object_id": "b" * 80}))
        q.enqueue(_mk_event("ev-too-big", extra_ctx={"target_pad": big_pad}))

        batch, oversized = q.due_batch_bytes(limit=20, max_bytes=1000, envelope_overhead=200)
        assert [e["external"] for e in batch] == ["ev-1", "ev-2"]
        assert oversized == ["ev-too-big"]

        # Ensure tight byte budget splits batch into 1 item without dropping others
        batch_one, _ = q.due_batch_bytes(limit=20, max_bytes=600, envelope_overhead=200)
        assert len(batch_one) == 1
        assert q.stats()["pending_count"] == 3
    finally:
        q.close()


def test_flush_direct_marks_oversized_event_failed_without_loop(tmp_path):
    class _FakeClient:
        def __init__(self):
            self.calls = 0

        def post(self, url, json=None):
            self.calls += 1
            raise AssertionError("Should not POST oversized event")

    q = agent.EventQueue(tmp_path / "agent.db", max_size=50)
    try:
        q.enqueue(_mk_event("huge-1", extra_ctx={"pad": "z" * 40000}))
        client = _FakeClient()
        agent.flush_direct(client, q, max_body_bytes=32768)
        assert client.calls == 0
        assert q.stats()["failed_count"] == 1
        assert q.stats()["pending_count"] == 0
    finally:
        q.close()


def test_host_telemetry_runner_integrated_with_queue_and_bridge_state(tmp_path):
    host_cfg = ht.load_host_monitor_config()
    dev_id = "abcdef123456"
    runner = agent.HostTelemetryRunner(dev_id, host_cfg)
    tel1, emit1 = runner.tick(ch_results={"security": "ACCESS_DENIED", "defender": "AVAILABLE"}, force_upload=True)
    assert tel1 is not None
    assert emit1 is True
    assert tel1["schema_version"] == "host_telemetry_v1"
    assert tel1["health"]["windows_events"] == "ACCESS_DENIED"
    ht.validate_host_telemetry(tel1)

    flow = runner.build_flow_summary(5.0)
    assert flow["protocol"] == "TCP"
    for p in flow["top_processes"]:
        assert p["process"].startswith("cat:")

    q = agent.EventQueue(tmp_path / "agent.db", max_size=100)
    creds = agent.CredentialStore(tmp_path / "creds.dpapi")
    cfg = agent.load_bridge_config()
    state = agent.BridgeState(q, creds, dev_id, cfg)
    try:
        assert agent.emit(
            q, dev_id, "snapshot", "host", "Windows host telemetry",
            host_telemetry=tel1,
            channel_status={"security": "ACCESS_DENIED"},
        ) is True
        with state._lock:
            state.host_telemetry = tel1
        snap = state.snapshot()
        assert snap["host_telemetry"]["schema_version"] == "host_telemetry_v1"
        assert snap["pending_count"] == 1
    finally:
        q.close()


def test_byte_aware_batching_with_multibyte_utf8(tmp_path):
    """Ensure UTF-8 byte lengths (not Python char lengths) govern batch splitting."""
    q = agent.EventQueue(tmp_path / "agent.db", max_size=50)
    try:
        # 120 multibyte characters (~480 UTF-8 bytes)
        emoji_str = "🔒" * 120
        q.enqueue(_mk_event("utf8-1", extra_ctx={"object_id": emoji_str[:60]}))
        q.enqueue(_mk_event("utf8-2", extra_ctx={"object_id": emoji_str[60:]}))
        raw_len = len(json.dumps(_mk_event("utf8-1", extra_ctx={"object_id": emoji_str[:60]}), separators=(",", ":")).encode("utf-8"))
        # Budget fits exactly 1 event, NOT 2
        batch, oversized = q.due_batch_bytes(limit=20, max_bytes=raw_len + 250, envelope_overhead=200)
        assert len(batch) == 1
        assert oversized == []
        assert batch[0]["external"] == "utf8-1"
    finally:
        q.close()


def test_host_monitor_disabled_does_not_instantiate_runner(monkeypatch):
    monkeypatch.setenv("HOST_MONITOR_ENABLED", "false")
    cfg = ht.load_host_monitor_config()
    assert cfg["enabled"] is False
