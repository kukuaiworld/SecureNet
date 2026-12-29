"""Windows bridge security, pairing, durable queue, receipt, and recovery tests (Task 03D)."""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

import agent

ROOT = Path(__file__).resolve().parent
TRUSTED = "http://127.0.0.1:8000"
DEVICE_A = "a" * 12
DEVICE_B = "b" * 12


def _run_isolated(script, env_extra=None):
    env = {
        k: v for k, v in os.environ.items()
        if k not in (
            "SECURENET_HOSTED", "VERCEL", "DEMO", "HTTPS",
            "TRUSTED_PROXIES", "TRUSTED_ORIGINS", "BRIDGE_TRUSTED_ORIGINS",
            "BRIDGE_PORT", "BRIDGE_PAIRING_TTL_SECONDS", "BRIDGE_SESSION_TTL_SECONDS",
            "DEVICE_RECEIPT_KEY",
        )
        and not k.startswith(("RATE_", "MAX_", "REQUEST_BODY_", "INCIDENT_VIEW_"))
    }
    if env_extra:
        env.update(env_extra)
    result = subprocess.run(
        [sys.executable, "-B", "-c", textwrap.dedent(script)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert result.returncode == 0, f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
    return result.stdout


def _base_env(tmp_path, **extra):
    env = {
        "DATABASE_URL": "sqlite:///" + (tmp_path / "bridge_sec.db").as_posix(),
        "MODEL_DIR": str(tmp_path / "models"),
        "DEMO": "0",
        "SOURCE_KEY": "b" * 32,
        "ADMIN_PASSWORD": "admin-bridge-sec-password-1",
        "ANALYST_PASSWORD": "analyst-bridge-sec-password-1",
        "VIEWER_PASSWORD": "viewer-bridge-sec-password-1",
        "TRUSTED_ORIGINS": f"{TRUSTED},http://localhost:8000",
    }
    env.update(extra)
    return env


def _make_event(device_id, external, kind="snapshot", layer="host", ts=None):
    stamp = datetime.fromtimestamp(time.time() if ts is None else ts, timezone.utc).isoformat()
    ctx = {"device": device_id, "client": "sentinel-windows", "layer": layer}
    if kind == "snapshot":
        ctx.update(processes=10, started=1, security_log=False, defender_log=True)
    elif kind == "flow":
        ctx.update(protocol="TCP", duration=15.0, connections=3, destinations=2, ports=2, sent=100, received=200)
    return {
        "external": external,
        "actor": f"host.{device_id}",
        "ip": "127.0.0.1",
        "target": "Windows processes",
        "ts": stamp,
        "kind": kind,
        "context": ctx,
    }


def _bridge_fixture(tmp_path, **cfg_overrides):
    clock = {"t": time.time()}
    cfg = {
        "host": "127.0.0.1",
        "port": 0,
        "trusted_origins": frozenset({TRUSTED}),
        "timeout_seconds": 3.0,
        "max_body_bytes": 4096,
        "rate_limit": 20,
        "rate_window": 60,
        "pairing_rate_limit": 3,
        "pairing_rate_window": 300,
        "session_ttl": 60,
        "max_batch": 20,
        "receipt_max_age": 300,
        "queue_max": 20,
        "db_path": Path(tmp_path) / "agent.db",
        "cred_path": Path(tmp_path) / "agent-creds.dpapi",
    }
    cfg.update(cfg_overrides)
    q = agent.EventQueue(cfg["db_path"], max_size=cfg["queue_max"])
    creds = agent.CredentialStore(cfg["cred_path"])
    state = agent.BridgeState(
        q, creds, DEVICE_A, cfg,
        local_approval="APPROVE-TEST-1234",
        clock=lambda: clock["t"],
    )
    server = agent.create_bridge_server(state, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    base = f"http://{host}:{port}"
    return server, thread, state, q, creds, clock, base, f"{host}:{port}"


def _close_bridge(server, thread, q):
    server.shutdown()
    server.server_close()
    thread.join(timeout=3)
    q.close()


def test_loopback_binding_host_origin_auth_ratelimit_and_oversized():
    with pytest.raises(ValueError):
        agent.validate_loopback_host("0.0.0.0")
    with pytest.raises(ValueError):
        agent.validate_loopback_host("::")
    with pytest.raises(ValueError):
        agent.validate_loopback_host("192.168.1.5")
    with pytest.raises(ValueError):
        agent.parse_trusted_origins("https://*.example.com")

    with tempfile.TemporaryDirectory() as tmp:
        server, thread, state, q, creds, clock, base, host_hdr = _bridge_fixture(
            tmp, max_body_bytes=512, rate_limit=4, pairing_rate_limit=2
        )
        try:
            # 11. Loopback-only binding rejected for 0.0.0.0 and confirmed for 127.0.0.1
            with pytest.raises(ValueError):
                agent.create_bridge_server(state, host="0.0.0.0", port=0)
            assert server.server_address[0] == "127.0.0.1"

            with httpx.Client(trust_env=False, timeout=5) as c:
                # 10. Invalid Host header
                r_host = c.get(f"{base}/status", headers={"Host": "evil.example:18761", "Origin": TRUSTED})
                assert r_host.status_code == 403

                # 9. Missing Origin header
                r_no_origin = c.get(f"{base}/status", headers={"Host": host_hdr})
                assert r_no_origin.status_code == 403

                # 8. Untrusted Origin header (GET and OPTIONS)
                r_bad_origin = c.get(f"{base}/status", headers={"Host": host_hdr, "Origin": "https://evil.example"})
                assert r_bad_origin.status_code == 403
                r_bad_opt = c.options(f"{base}/samples", headers={"Host": host_hdr, "Origin": "https://evil.example"})
                assert r_bad_opt.status_code == 403

                # Static legacy header never grants access; GET /samples never deletes
                q.enqueue(_make_event(DEVICE_A, "evt-ro-1"), created_ts=clock["t"])
                r_static = c.get(
                    f"{base}/samples",
                    headers={"Host": host_hdr, "Origin": TRUSTED, "X-Sentinel": "1", "X-Ack": "evt-ro-1"},
                )
                assert r_static.status_code == 401
                assert q.stats()["pending_count"] == 1

                # 1. Unauthorized bridge access across protected routes
                for path in ("/status", "/samples"):
                    assert c.get(f"{base}{path}", headers={"Host": host_hdr, "Origin": TRUSTED}).status_code == 401
                for path in ("/pair/complete", "/ack", "/disconnect", "/unpair"):
                    assert c.post(f"{base}{path}", headers={"Host": host_hdr, "Origin": TRUSTED}, json={}).status_code == 401

                # 13. Oversized bridge request (413)
                r_big = c.post(
                    f"{base}/pair",
                    headers={"Host": host_hdr, "Origin": TRUSTED},
                    json={"approval_code": "x" * 2048},
                )
                assert r_big.status_code == 413

                # 12. Rate limiting on pairing (429 + Retry-After) from a fresh window
                clock["t"] += 301
                r_p1 = c.post(f"{base}/pair", headers={"Host": host_hdr, "Origin": TRUSTED}, json={"approval_code": "wrong"})
                assert r_p1.status_code == 403
                r_p2 = c.post(f"{base}/pair", headers={"Host": host_hdr, "Origin": TRUSTED}, json={"approval_code": "wrong"})
                assert r_p2.status_code == 403
                r_p3 = c.post(f"{base}/pair", headers={"Host": host_hdr, "Origin": TRUSTED}, json={"approval_code": "wrong"})
                assert r_p3.status_code == 429
                assert int(r_p3.headers.get("Retry-After", "0")) >= 1

                # Rate limiting on /status after advancing pairing window
                clock["t"] += 301
                assert c.post(f"{base}/pair", headers={"Host": host_hdr, "Origin": TRUSTED}, json={"approval_code": "wrong"}).status_code == 403
                r_ok_pair = c.post(f"{base}/pair", headers={"Host": host_hdr, "Origin": TRUSTED}, json={"approval_code": "APPROVE-TEST-1234"})
                assert r_ok_pair.status_code == 200
                tok = r_ok_pair.json()["bridge_token"]

                # Wrong token rejected with 403
                assert c.get(f"{base}/status", headers={"Host": host_hdr, "Origin": TRUSTED, "X-Bridge-Token": "bad-tok"}).status_code == 403
                # Security headers & read-only GET /samples with X-Ack ignored
                r_samp = c.get(
                    f"{base}/samples?ack=evt-ro-1",
                    headers={"Host": host_hdr, "Origin": TRUSTED, "X-Bridge-Token": tok, "X-Ack": "evt-ro-1"},
                )
                assert r_samp.status_code == 200
                assert r_samp.headers.get("X-Content-Type-Options") == "nosniff"
                assert r_samp.headers.get("Cache-Control") == "no-store"
                assert r_samp.headers.get("Access-Control-Allow-Private-Network") == "true"
                assert len(r_samp.json()["events"]) == 1
                assert q.stats()["pending_count"] == 1

                # 7. Session expiration
                clock["t"] += 61
                assert c.get(f"{base}/status", headers={"Host": host_hdr, "Origin": TRUSTED, "X-Bridge-Token": tok}).status_code == 401

                # 12b. General endpoint rate limit
                clock["t"] += 61
                statuses = [
                    c.get(f"{base}/status", headers={"Host": host_hdr, "Origin": TRUSTED}).status_code
                    for _ in range(5)
                ]
                assert 429 in statuses
        finally:
            _close_bridge(server, thread, q)


def test_persistent_queue_migration_capacity_restart_and_direct_recovery():
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "legacy.db"
        # Seed legacy 2-column agent.db schema
        conn = sqlite3.connect(str(db_path))
        conn.execute("CREATE TABLE queue (id TEXT PRIMARY KEY, payload TEXT)")
        legacy_evt = _make_event(DEVICE_A, "legacy-1")
        conn.execute("INSERT INTO queue VALUES (?, ?)", ("legacy-1", json.dumps(legacy_evt)))
        conn.execute("CREATE TABLE checkpoints (channel TEXT PRIMARY KEY, record INTEGER)")
        conn.execute("INSERT INTO checkpoints VALUES ('Defender', 42)")
        conn.commit()
        conn.close()

        # 19. Migration & persistence across reopen
        q = agent.EventQueue(db_path, max_size=10)
        assert q.get_checkpoint("Defender") == 42
        assert len(q.due_batch(limit=10)) == 1
        assert q.stats()["pending_count"] == 1
        q.close()

        q = agent.EventQueue(db_path, max_size=10)
        try:
            # 23. Queue capacity limits + overflow counter (undelivered events never dropped)
            for i in range(9):
                assert q.enqueue(_make_event(DEVICE_A, f"cap-{i}")) is True
            assert q.stats()["pending_count"] == 10
            assert q.enqueue(_make_event(DEVICE_A, "overflow-1")) is False
            assert q.stats()["overflow_count"] == 1
            assert q.stats()["pending_count"] == 10

            # Prunes acked rows first when making space
            q.mark_acked(["legacy-1"])
            assert q.enqueue(_make_event(DEVICE_A, "after-ack-1")) is True
            assert q.stats()["pending_count"] == 10

            # 21 & 22. Backend unavailable recovery + Retry-After handling in direct mode
            calls = []
            req = httpx.Request("POST", "http://127.0.0.1:8000/api/events")

            class FakeClient:
                def __init__(self, fail_first=True):
                    self.fail_first = fail_first

                def post(self, path, json):
                    calls.append(json["external"])
                    if self.fail_first:
                        return httpx.Response(503, headers={"Retry-After": "12"}, request=req)
                    return httpx.Response(202, json={"id": "ok", "duplicate": False}, request=req)

            t0 = time.time()
            wait = agent.flush_direct(FakeClient(fail_first=True), q, now_ts=t0)
            assert wait >= 12.0
            assert q.stats()["pending_count"] == 10
            assert q.stats()["retry_count"] >= 1
            # Not due before Retry-After elapses
            assert len(q.due_batch(limit=20, now_ts=t0 + 5)) == 9
            # Deliver all after recovery
            assert agent.flush_direct(FakeClient(fail_first=False), q, now_ts=t0 + wait + 1) == 0.0
            assert q.stats()["pending_count"] == 0
            assert q.stats()["acked_count"] == 10
            # Permanent 422 marks failed visibly without stalling queue head
            q.enqueue(_make_event(DEVICE_A, "bad-perm-1"), created_ts=t0 + 100)
            q.enqueue(_make_event(DEVICE_A, "good-after-bad"), created_ts=t0 + 101)

            class PartialClient:
                def post(self, path, json):
                    if json["external"] == "bad-perm-1":
                        return httpx.Response(422, json={"detail": "bad"}, request=req)
                    return httpx.Response(202, json={"id": "ok"}, request=req)

            assert agent.flush_direct(PartialClient(), q, now_ts=t0 + 200) == 0.0
            assert q.stats()["failed_count"] == 1
            assert q.stats()["pending_count"] == 0
        finally:
            q.close()


def test_receipts_cross_device_restart_unpair_and_end_to_end_backend():
    with tempfile.TemporaryDirectory() as tmp:
        _run_isolated(
            """
            import json
            import threading
            import time
            from datetime import datetime, timezone
            from pathlib import Path
            import httpx
            from fastapi.testclient import TestClient
            import api
            import agent
            from db import engine, audit, select

            TRUSTED = "http://127.0.0.1:8000"
            DEV_A = "a" * 12
            DEV_B = "b" * 12

            def make_evt(dev, ext, valid=True):
                return {
                    "external": ext,
                    "actor": f"host.{dev}" if valid else "host.mismatch",
                    "ip": "127.0.0.1",
                    "target": "Windows processes",
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "kind": "snapshot",
                    "context": {
                        "device": dev,
                        "client": "sentinel-windows",
                        "layer": "host",
                        "processes": 12,
                        "started": 1,
                        "security_log": False,
                        "defender_log": True,
                    },
                }

            def login(client, role, password):
                r_csrf = client.get("/api/csrf")
                assert r_csrf.status_code == 200
                r = client.post(
                    "/api/login",
                    json={"role": role, "password": password},
                    headers={"X-CSRF-Token": r_csrf.json()["csrf"], "Origin": TRUSTED},
                )
                assert r.status_code == 200, r.text
                return {"X-CSRF-Token": r.json()["csrf"], "Origin": TRUSTED}

            tmp_root = Path(r"{TMP}")
            clock = {"t": time.time()}
            cfg = {
                "host": "127.0.0.1",
                "port": 0,
                "trusted_origins": frozenset({TRUSTED}),
                "timeout_seconds": 3.0,
                "max_body_bytes": 65536,
                "rate_limit": 100,
                "rate_window": 60,
                "pairing_rate_limit": 10,
                "pairing_rate_window": 300,
                "session_ttl": 300,
                "max_batch": 20,
                "receipt_max_age": 300,
                "queue_max": 50,
                "db_path": tmp_root / "bridge.db",
                "cred_path": tmp_root / "creds.dpapi",
            }
            q = agent.EventQueue(cfg["db_path"], max_size=50)
            creds = agent.CredentialStore(cfg["cred_path"])
            state = agent.BridgeState(q, creds, DEV_A, cfg, local_approval="LOCAL-OK-1", clock=lambda: clock["t"])
            srv = agent.create_bridge_server(state, host="127.0.0.1", port=0)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            hdr_host = f"127.0.0.1:{srv.server_address[1]}"

            try:
                with TestClient(api.app, base_url=TRUSTED) as client, httpx.Client(trust_env=False, timeout=5) as br:
                    # 25 & 26. RBAC and CSRF checks
                    viewer_hdr = login(client, "viewer", "viewer-bridge-sec-password-1")
                    assert client.post("/api/devices/pairing", headers=viewer_hdr).status_code == 403
                    assert client.get("/api/devices").json()["delivery_history"] == []
                    client.post("/api/logout", headers=viewer_hdr)

                    analyst_hdr = login(client, "analyst", "analyst-bridge-sec-password-1")
                    assert client.post("/api/devices/pairing", headers=analyst_hdr).status_code == 403
                    assert "delivery_history" in client.get("/api/devices").json()
                    client.post("/api/logout", headers=analyst_hdr)

                    admin_hdr = login(client, "admin", "admin-bridge-sec-password-1")
                    assert client.post("/api/devices/pairing", headers={"Origin": TRUSTED}).status_code == 403

                    # 2. Successful authorized pairing
                    p_res = client.post("/api/devices/pairing", headers=admin_hdr)
                    assert p_res.status_code == 200
                    pairing_code = p_res.json()["pairing_code"]

                    b_pair = br.post(f"{base}/pair", headers={"Host": hdr_host, "Origin": TRUSTED}, json={"approval_code": "LOCAL-OK-1"})
                    assert b_pair.status_code == 200
                    btok = b_pair.json()["bridge_token"]
                    bhdr = {"Host": hdr_host, "Origin": TRUSTED, "X-Bridge-Token": btok}

                    # 14. Unauthorized / unpaired ack fails
                    assert br.post(f"{base}/ack", headers={"Host": hdr_host, "Origin": TRUSTED}, json={}).status_code == 401
                    assert br.post(f"{base}/ack", headers=bhdr, json={}).status_code == 403

                    confirm = client.post("/api/devices/confirm", headers=admin_hdr, json={
                        "pairing_code": pairing_code,
                        "device_id": DEV_A,
                        "label": "Test PC",
                        "bridge_token": btok,
                        "paired_origin": TRUSTED,
                    })
                    assert confirm.status_code == 200, confirm.text
                    cdata = confirm.json()
                    comp = br.post(f"{base}/pair/complete", headers=bhdr, json={
                        "device_id": cdata["device_id"],
                        "key_version": cdata["key_version"],
                        "receipt_key": cdata["receipt_key"],
                        "paired_origin": cdata["paired_origin"],
                        "session_expires_at": cdata["session_expires_at"],
                    })
                    assert comp.status_code == 200

                    # 27. DPAPI credential file does not store plaintext receipt_key or bridge_token
                    raw_cred = cfg["cred_path"].read_bytes()
                    assert cdata["receipt_key"].encode() not in raw_cred
                    assert btok.encode() not in raw_cred
                    assert btok not in json.dumps(client.get("/api/devices").json())
                    assert cdata["receipt_key"] not in json.dumps(client.get("/api/devices").json())
                    assert cdata["receipt_key"] not in json.dumps(br.get(f"{base}/status", headers=bhdr).json())
                    assert pairing_code not in json.dumps(client.get("/api/devices").json())
                    with engine.connect() as conn:
                        audit_dump = json.dumps([dict(r) for r in conn.execute(select(audit)).mappings()])
                    for secret_val in (btok, cdata["receipt_key"], pairing_code, "LOCAL-OK-1"):
                        assert secret_val not in audit_dump

                    # 4. Reused pairing code rejected (409)
                    reuse = client.post("/api/devices/confirm", headers=admin_hdr, json={
                        "pairing_code": pairing_code,
                        "device_id": DEV_A,
                        "bridge_token": "r" * 40,
                        "paired_origin": TRUSTED,
                    })
                    assert reuse.status_code == 409

                    # 3. Expired pairing code rejected (409)
                    p_exp = client.post("/api/devices/pairing", headers=admin_hdr).json()["pairing_code"]
                    real_now = api.now
                    api.now = lambda: real_now() + 360
                    try:
                        exp_res = client.post("/api/devices/confirm", headers=admin_hdr, json={
                            "pairing_code": p_exp,
                            "device_id": DEV_A,
                            "bridge_token": "e" * 40,
                            "paired_origin": TRUSTED,
                        })
                        assert exp_res.status_code == 409
                    finally:
                        api.now = real_now

                    # 5. Invalid device credentials rejected
                    bad_win = client.post("/api/windows", headers=admin_hdr, json={
                        "device_id": DEV_A,
                        "bridge_token": "wrong-token-" + "x" * 32,
                        "status": {},
                        "events": [],
                    })
                    assert bad_win.status_code == 403

                    # 18. Partial batch acknowledgement + 15. Duplicate ack + 17. Invalid receipts
                    q.enqueue(make_evt(DEV_A, "batch-ok-1", valid=True), created_ts=clock["t"])
                    q.enqueue(make_evt(DEV_A, "batch-bad-1", valid=False), created_ts=clock["t"])
                    samples = br.get(f"{base}/samples", headers=bhdr).json()["events"]
                    assert len(samples) == 2

                    up = client.post("/api/windows", headers=admin_hdr, json={
                        "device_id": DEV_A,
                        "bridge_token": btok,
                        "status": {"pending_count": 2, "retry_count": 0, "failed_count": 0, "queue_capacity": 50, "security_log": False, "defender_log": True},
                        "events": samples,
                    })
                    assert up.status_code == 202, up.text
                    ures = up.json()
                    assert ures["accepted"] == 1
                    assert len(ures["rejected"]) == 1
                    receipt = ures["receipt"]

                    # 17. Tampered sig, wrong origin, stale ts, wrong key_version rejected without acking
                    for mutate in (
                        lambda r: {**r, "sig": "0" * 64},
                        lambda r: {**r, "origin": "http://localhost:8000"},
                        lambda r: {**r, "ts": r["ts"] - 600},
                        lambda r: {**r, "key_version": r["key_version"] + 1},
                    ):
                        assert br.post(f"{base}/ack", headers=bhdr, json={"receipt": mutate(receipt)}).status_code == 403
                    assert q.stats()["pending_count"] == 2

                    # 16. Cross-device isolation
                    p_b = client.post("/api/devices/pairing", headers=admin_hdr).json()["pairing_code"]
                    c_b = client.post("/api/devices/confirm", headers=admin_hdr, json={
                        "pairing_code": p_b,
                        "device_id": DEV_B,
                        "bridge_token": "B" * 40,
                        "paired_origin": TRUSTED,
                    }).json()
                    assert client.post("/api/windows", headers=admin_hdr, json={
                        "device_id": DEV_B,
                        "bridge_token": btok,
                        "status": {},
                        "events": [],
                    }).status_code == 403
                    dev_b_receipt = api._sign_receipt(DEV_B, TRUSTED, ["batch-ok-1"], int(clock["t"]), c_b["key_version"])
                    assert br.post(f"{base}/ack", headers=bhdr, json={"receipt": dev_b_receipt}).status_code == 403

                    # Apply valid partial ack + rejected entry
                    ack1 = br.post(f"{base}/ack", headers=bhdr, json={"receipt": receipt, "rejected": ures["rejected"]})
                    assert ack1.status_code == 200
                    assert ack1.json()["acked"] == 1
                    assert ack1.json()["failed"] == 1
                    assert ack1.json()["pending_count"] == 0

                    # 15. Duplicate acknowledgement is idempotent
                    ack2 = br.post(f"{base}/ack", headers=bhdr, json={"receipt": receipt})
                    assert ack2.status_code == 200
                    assert ack2.json()["acked"] == 0

                    # 22. Retry-After handling via POST /ack
                    q.enqueue(make_evt(DEV_A, "retry-evt-1", valid=True), created_ts=clock["t"])
                    r_ack = br.post(f"{base}/ack", headers=bhdr, json={
                        "retry_status": 429, "retry_after": 15, "pending_ids": ["retry-evt-1"]
                    })
                    assert r_ack.status_code == 200
                    assert q.due_batch(limit=10, now_ts=clock["t"] + 5) == []
                    assert len(q.due_batch(limit=10, now_ts=clock["t"] + 20)) == 1

                    # Viewer redaction check on /api/devices
                    client.post("/api/logout", headers=admin_hdr)
                    v_hdr = login(client, "viewer", "viewer-bridge-sec-password-1")
                    v_dev = client.get("/api/devices").json()["devices"][0]
                    for hidden in ("key_version", "paired_by", "paired_origin", "session_expires_at", "token_hash"):
                        assert hidden not in v_dev
                    client.post("/api/logout", headers=v_hdr)
                    admin_hdr = login(client, "admin", "admin-bridge-sec-password-1")

                    # 6. Revoked bridge session
                    assert client.post(f"/api/devices/{DEV_A}/revoke", headers=admin_hdr).status_code == 200
                    assert client.post("/api/windows", headers=admin_hdr, json={
                        "device_id": DEV_A, "bridge_token": btok, "status": {}, "events": []
                    }).status_code == 401
                    assert br.post(f"{base}/disconnect", headers=bhdr).status_code == 200
                    assert br.get(f"{base}/status", headers=bhdr).status_code == 401

                    # 20. Agent restart recovery (DPAPI + SQLite preserved; fresh session required)
                    state2 = agent.BridgeState(q, creds, DEV_A, cfg, local_approval="LOCAL-OK-2", clock=lambda: clock["t"])
                    snap2 = state2.snapshot()
                    assert snap2["paired"] is True
                    assert snap2["session_active"] is False
                    assert snap2["pending_count"] == 1

                    # 28. Safe device unpairing (DPAPI deleted, key_version bumped, undelivered queue retained)
                    old_kv = cdata["key_version"]
                    assert client.post(f"/api/devices/{DEV_A}/unpair", headers=admin_hdr).status_code == 200
                    dev_after = [d for d in client.get("/api/devices").json()["devices"] if d["id"] == DEV_A][0]
                    assert dev_after["status"] == "unpaired"
                    assert dev_after["key_version"] == old_kv + 1

                    b_pair2 = br.post(f"{base}/pair", headers={"Host": hdr_host, "Origin": TRUSTED}, json={"approval_code": "LOCAL-OK-1"})
                    btok2 = b_pair2.json()["bridge_token"]
                    assert br.post(f"{base}/unpair", headers={"Host": hdr_host, "Origin": TRUSTED, "X-Bridge-Token": btok2}).status_code == 200
                    assert not cfg["cred_path"].exists()
                    assert q.stats()["pending_count"] == 1
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=3)
                q.close()
            """.replace("{TMP}", tmp),
            env_extra=_base_env(Path(tmp)),
        )


def test_frontend_bridge_lna_and_no_insecure_storage():
    # 24. Browser permission denial / LNA guidance and hygiene checks
    src = (ROOT / "web" / "app.jsx").read_text(encoding="utf-8")
    assert "local-network-access" in src
    assert "Local Network Access" in src
    assert "localStorage" not in src
    assert "sessionStorage" not in src
    assert "X-Sentinel" not in src
    assert "secure-net-blond.vercel.app" not in src
    assert "X-Bridge-Token" in src
    assert "View Delivery History" in src
