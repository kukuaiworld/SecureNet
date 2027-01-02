"""Windows bridge security, Ed25519 receipt trust boundaries, pairing, queue, and recovery tests (Task 03D / 03D.1)."""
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

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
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
            "BRIDGE_APPROVAL_TTL_SECONDS", "BRIDGE_RECEIPT_PUBLIC_KEY",
            "DEVICE_RECEIPT_KEY", "SENTINEL_URL", "FRONTEND_PORT",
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
        "receipt_public_key": None,
        "approval_ttl": 300,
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


def test_loopback_binding_host_origin_auth_cors_ratelimit_and_approval_lifecycle():
    with pytest.raises(ValueError):
        agent.validate_loopback_host("0.0.0.0")
    with pytest.raises(ValueError):
        agent.validate_loopback_host("::")
    with pytest.raises(ValueError):
        agent.validate_loopback_host("192.168.1.5")
    with pytest.raises(ValueError):
        agent.parse_trusted_origins("https://*.example.com")
    # No hardcoded deployment-specific Vercel hostname in defaults
    assert not any("vercel.app" in o for o in agent._default_trusted_origins())

    with tempfile.TemporaryDirectory() as tmp:
        server, thread, state, q, creds, clock, base, host_hdr = _bridge_fixture(
            tmp, max_body_bytes=512, rate_limit=4, pairing_rate_limit=2, approval_ttl=60
        )
        try:
            with pytest.raises(ValueError):
                agent.create_bridge_server(state, host="0.0.0.0", port=0)
            assert server.server_address[0] == "127.0.0.1"

            with httpx.Client(trust_env=False, timeout=5) as c:
                # Invalid Host, missing Origin, untrusted Origin
                assert c.get(f"{base}/status", headers={"Host": "evil.example:18761", "Origin": TRUSTED}).status_code == 403
                assert c.get(f"{base}/status", headers={"Host": host_hdr}).status_code == 403
                assert c.get(f"{base}/status", headers={"Host": host_hdr, "Origin": "https://evil.example"}).status_code == 403
                r_opt = c.options(f"{base}/samples", headers={"Host": host_hdr, "Origin": TRUSTED})
                assert r_opt.status_code == 204
                # Invalid Access-Control-Allow-Credentials: false must be omitted completely
                assert "access-control-allow-credentials" not in {k.lower() for k in r_opt.headers}
                assert c.options(f"{base}/samples", headers={"Host": host_hdr, "Origin": "https://evil.example"}).status_code == 403

                # Static legacy header never grants access; GET /samples never deletes
                q.enqueue(_make_event(DEVICE_A, "evt-ro-1"), created_ts=clock["t"])
                assert c.get(
                    f"{base}/samples",
                    headers={"Host": host_hdr, "Origin": TRUSTED, "X-Sentinel": "1", "X-Ack": "evt-ro-1"},
                ).status_code == 401
                assert q.stats()["pending_count"] == 1

                # Unauthorized bridge access across protected routes
                for path in ("/status", "/samples"):
                    assert c.get(f"{base}{path}", headers={"Host": host_hdr, "Origin": TRUSTED}).status_code == 401
                for path in ("/pair/complete", "/ack", "/disconnect", "/unpair"):
                    assert c.post(f"{base}{path}", headers={"Host": host_hdr, "Origin": TRUSTED}, json={}).status_code == 401

                # Oversized bridge request (413)
                assert c.post(
                    f"{base}/pair",
                    headers={"Host": host_hdr, "Origin": TRUSTED},
                    json={"approval_code": "x" * 2048},
                ).status_code == 413

                # Rate limiting on pairing (429 + Retry-After)
                clock["t"] += 301
                assert c.post(f"{base}/pair", headers={"Host": host_hdr, "Origin": TRUSTED}, json={"approval_code": "wrong"}).status_code == 403
                assert c.post(f"{base}/pair", headers={"Host": host_hdr, "Origin": TRUSTED}, json={"approval_code": "wrong"}).status_code == 403
                r_p3 = c.post(f"{base}/pair", headers={"Host": host_hdr, "Origin": TRUSTED}, json={"approval_code": "wrong"})
                assert r_p3.status_code == 429 and int(r_p3.headers.get("Retry-After", "0")) >= 1

                # Expired approval code rejected (fresh rate-limit window)
                clock["t"] += 301
                assert c.post(f"{base}/pair", headers={"Host": host_hdr, "Origin": TRUSTED}, json={"approval_code": "APPROVE-TEST-1234"}).status_code == 403

                # Fresh approval code expires after approval_ttl
                fresh = state.rotate_approval_code(emit_callback=False)
                clock["t"] += 301
                r_ok = c.post(f"{base}/pair", headers={"Host": host_hdr, "Origin": TRUSTED}, json={"approval_code": fresh})
                assert r_ok.status_code == 403

                # Fresh approval code works ONCE, cannot be replayed
                clock["t"] += 301
                fresh2 = state.rotate_approval_code(emit_callback=False)
                r_ok2 = c.post(f"{base}/pair", headers={"Host": host_hdr, "Origin": TRUSTED}, json={"approval_code": fresh2})
                assert r_ok2.status_code == 200
                tok = r_ok2.json()["bridge_token"]
                assert "access-control-allow-credentials" not in {k.lower() for k in r_ok2.headers}

                # Replay of same approval code rejected (single-use)
                assert c.post(f"{base}/pair", headers={"Host": host_hdr, "Origin": TRUSTED}, json={"approval_code": fresh2}).status_code == 403

                # Wrong token rejected; valid token reads /samples cleanly without mutating queue
                assert c.get(f"{base}/status", headers={"Host": host_hdr, "Origin": TRUSTED, "X-Bridge-Token": "bad-tok"}).status_code == 403
                r_samp = c.get(
                    f"{base}/samples?ack=evt-ro-1",
                    headers={"Host": host_hdr, "Origin": TRUSTED, "X-Bridge-Token": tok, "X-Ack": "evt-ro-1"},
                )
                assert r_samp.status_code == 200
                assert "access-control-allow-credentials" not in {k.lower() for k in r_samp.headers}
                assert r_samp.headers.get("X-Content-Type-Options") == "nosniff"
                assert r_samp.headers.get("Cache-Control") == "no-store"
                assert r_samp.headers.get("Access-Control-Allow-Private-Network") == "true"
                assert len(r_samp.json()["events"]) == 1
                assert q.stats()["pending_count"] == 1

                # Session expiration
                clock["t"] += 61
                assert c.get(f"{base}/status", headers={"Host": host_hdr, "Origin": TRUSTED, "X-Bridge-Token": tok}).status_code == 401

                # General endpoint rate limit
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
        conn = sqlite3.connect(str(db_path))
        conn.execute("CREATE TABLE queue (id TEXT PRIMARY KEY, payload TEXT)")
        legacy_evt = _make_event(DEVICE_A, "legacy-1")
        conn.execute("INSERT INTO queue VALUES (?, ?)", ("legacy-1", json.dumps(legacy_evt)))
        conn.execute("CREATE TABLE checkpoints (channel TEXT PRIMARY KEY, record INTEGER)")
        conn.execute("INSERT INTO checkpoints VALUES ('Defender', 42)")
        conn.commit()
        conn.close()

        q = agent.EventQueue(db_path, max_size=10)
        assert q.get_checkpoint("Defender") == 42
        assert len(q.due_batch(limit=10)) == 1
        assert q.stats()["pending_count"] == 1
        q.close()

        q = agent.EventQueue(db_path, max_size=10)
        try:
            for i in range(9):
                assert q.enqueue(_make_event(DEVICE_A, f"cap-{i}")) is True
            assert q.stats()["pending_count"] == 10
            assert q.enqueue(_make_event(DEVICE_A, "overflow-1")) is False
            assert q.stats()["overflow_count"] == 1
            assert q.stats()["pending_count"] == 10

            q.mark_acked(["legacy-1"])
            assert q.enqueue(_make_event(DEVICE_A, "after-ack-1")) is True
            assert q.stats()["pending_count"] == 10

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
            assert len(q.due_batch(limit=20, now_ts=t0 + 5)) == 9
            assert agent.flush_direct(FakeClient(fail_first=False), q, now_ts=t0 + wait + 1) == 0.0
            assert q.stats()["pending_count"] == 0
            assert q.stats()["acked_count"] == 10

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


def test_ed25519_receipts_trust_boundaries_pinning_rotation_and_backend_e2e():
    with tempfile.TemporaryDirectory() as tmp:
        _run_isolated(
            """
            import copy
            import json
            import threading
            import time
            from datetime import datetime, timezone
            from pathlib import Path
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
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
                "receipt_public_key": None,
                "approval_ttl": 300,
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

            # Separate attacker Ed25519 key pair (cannot forge backend receipts)
            evil_priv = Ed25519PrivateKey.generate()
            evil_pub_hex = evil_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

            try:
                with TestClient(api.app, base_url=TRUSTED) as client, httpx.Client(trust_env=False, timeout=5) as br:
                    # RBAC and CSRF checks
                    viewer_hdr = login(client, "viewer", "viewer-bridge-sec-password-1")
                    assert client.post("/api/devices/pairing", headers=viewer_hdr).status_code == 403
                    v_devs = client.get("/api/devices").json()
                    assert v_devs["delivery_history"] == [] and v_devs["receipt_key_fingerprint"] is None
                    client.post("/api/logout", headers=viewer_hdr)

                    analyst_hdr = login(client, "analyst", "analyst-bridge-sec-password-1")
                    assert client.post("/api/devices/pairing", headers=analyst_hdr).status_code == 403
                    a_devs = client.get("/api/devices").json()
                    assert "delivery_history" in a_devs and a_devs["receipt_key_fingerprint"] == api.RECEIPT_KEY_FINGERPRINT
                    client.post("/api/logout", headers=analyst_hdr)

                    admin_hdr = login(client, "admin", "admin-bridge-sec-password-1")
                    assert client.post("/api/devices/pairing", headers={"Origin": TRUSTED}).status_code == 403

                    # Successful authorized pairing — browser receives ONLY public key, never signing secret
                    p_res = client.post("/api/devices/pairing", headers=admin_hdr)
                    assert p_res.status_code == 200
                    pairing_code = p_res.json()["pairing_code"]

                    b_pair = br.post(f"{base}/pair", headers={"Host": hdr_host, "Origin": TRUSTED}, json={"approval_code": "LOCAL-OK-1"})
                    assert b_pair.status_code == 200
                    btok = b_pair.json()["bridge_token"]
                    bhdr = {"Host": hdr_host, "Origin": TRUSTED, "X-Bridge-Token": btok}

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
                    assert "receipt_key" not in cdata
                    assert cdata["receipt_public_key"] == api.RECEIPT_PUBLIC_KEY_HEX
                    assert cdata["receipt_key_fingerprint"] == api.RECEIPT_KEY_FINGERPRINT

                    comp = br.post(f"{base}/pair/complete", headers=bhdr, json={
                        "device_id": cdata["device_id"],
                        "key_version": cdata["key_version"],
                        "receipt_public_key": cdata["receipt_public_key"],
                        "paired_origin": cdata["paired_origin"],
                        "session_expires_at": cdata["session_expires_at"],
                    })
                    assert comp.status_code == 200
                    assert comp.json()["receipt_key_fingerprint"] == api.RECEIPT_KEY_FINGERPRINT

                    # Active session CANNOT call /pair/complete again to swap the receipt public key
                    swap_try = br.post(f"{base}/pair/complete", headers=bhdr, json={
                        "device_id": cdata["device_id"],
                        "key_version": cdata["key_version"] + 1,
                        "receipt_public_key": evil_pub_hex,
                        "paired_origin": cdata["paired_origin"],
                    })
                    assert swap_try.status_code == 403

                    # DPAPI file & API & audit logs never contain plaintext tokens/codes/private key
                    raw_cred = cfg["cred_path"].read_bytes()
                    assert cdata["receipt_public_key"].encode() not in raw_cred
                    assert btok.encode() not in raw_cred
                    assert btok not in json.dumps(client.get("/api/devices").json())
                    assert pairing_code not in json.dumps(client.get("/api/devices").json())
                    with engine.connect() as conn:
                        audit_dump = json.dumps([dict(r) for r in conn.execute(select(audit)).mappings()])
                    for secret_val in (btok, pairing_code, "LOCAL-OK-1"):
                        assert secret_val not in audit_dump

                    # Reused & expired pairing codes rejected (409)
                    assert client.post("/api/devices/confirm", headers=admin_hdr, json={
                        "pairing_code": pairing_code, "device_id": DEV_A, "bridge_token": "r" * 40, "paired_origin": TRUSTED,
                    }).status_code == 409
                    p_exp = client.post("/api/devices/pairing", headers=admin_hdr).json()["pairing_code"]
                    real_now = api.now
                    api.now = lambda: real_now() + 360
                    try:
                        assert client.post("/api/devices/confirm", headers=admin_hdr, json={
                            "pairing_code": p_exp, "device_id": DEV_A, "bridge_token": "e" * 40, "paired_origin": TRUSTED,
                        }).status_code == 409
                    finally:
                        api.now = real_now

                    # Invalid device credentials rejected
                    assert client.post("/api/windows", headers=admin_hdr, json={
                        "device_id": DEV_A, "bridge_token": "wrong-token-" + "x" * 32, "status": {}, "events": [],
                    }).status_code == 403

                    # Enqueue 1 valid + 1 invalid event
                    q.enqueue(make_evt(DEV_A, "batch-ok-1", valid=True), created_ts=clock["t"])
                    q.enqueue(make_evt(DEV_A, "batch-bad-1", valid=False), created_ts=clock["t"])
                    samples = br.get(f"{base}/samples", headers=bhdr).json()["events"]
                    assert len(samples) == 2

                    # Unsigned browser rejected list MUST be ignored (cannot mark undelivered events failed!)
                    spoof_rej = br.post(f"{base}/ack", headers=bhdr, json={
                        "rejected": [{"external": "batch-ok-1", "status": 422, "detail": "spoofed"}],
                    })
                    assert spoof_rej.status_code == 200 and spoof_rej.json()["failed"] == 0
                    assert q.stats()["pending_count"] == 2 and q.stats()["failed_count"] == 0

                    # Upload partial batch -> backend signs BOTH accepted and rejected inside receipt
                    up = client.post("/api/windows", headers=admin_hdr, json={
                        "device_id": DEV_A,
                        "bridge_token": btok,
                        "status": {"pending_count": 2, "retry_count": 0, "failed_count": 0, "queue_capacity": 50, "security_log": False, "defender_log": True},
                        "events": samples,
                    })
                    assert up.status_code == 202, up.text
                    ures = up.json()
                    assert ures["accepted"] == 1 and len(ures["rejected"]) == 1
                    receipt = ures["receipt"]
                    assert receipt["payload"]["accepted_ids"] == ["batch-ok-1"]
                    assert receipt["payload"]["rejected"] == [{"external": "batch-bad-1", "status": 422}]

                    # Attacker-signed forged receipt rejected (403)
                    forged_payload = copy.deepcopy(receipt["payload"])
                    forged_sig = evil_priv.sign(json.dumps(forged_payload, sort_keys=True, separators=(",", ":")).encode()).hex()
                    assert br.post(f"{base}/ack", headers=bhdr, json={"receipt": {"payload": forged_payload, "sig": forged_sig}}).status_code == 403

                    # Tampered payload/sig, wrong origin, stale ts, wrong key_version rejected
                    def mutate(orig, fn):
                        dup = copy.deepcopy(orig)
                        fn(dup)
                        return dup

                    for bad in (
                        mutate(receipt, lambda r: r.__setitem__("sig", "0" * 128)),
                        mutate(receipt, lambda r: r["payload"].__setitem__("origin", "http://localhost:8000")),
                        mutate(receipt, lambda r: r["payload"].__setitem__("ts", r["payload"]["ts"] - 600)),
                        mutate(receipt, lambda r: r["payload"].__setitem__("key_version", r["payload"]["key_version"] + 1)),
                        mutate(receipt, lambda r: r["payload"]["accepted_ids"].append("batch-bad-1")),
                    ):
                        assert br.post(f"{base}/ack", headers=bhdr, json={"receipt": bad}).status_code == 403
                    assert q.stats()["pending_count"] == 2

                    # Cross-device isolation
                    p_b = client.post("/api/devices/pairing", headers=admin_hdr).json()["pairing_code"]
                    c_b = client.post("/api/devices/confirm", headers=admin_hdr, json={
                        "pairing_code": p_b, "device_id": DEV_B, "bridge_token": "B" * 40, "paired_origin": TRUSTED,
                    }).json()
                    assert client.post("/api/windows", headers=admin_hdr, json={
                        "device_id": DEV_B, "bridge_token": btok, "status": {}, "events": [],
                    }).status_code == 403
                    dev_b_receipt = api._sign_receipt(DEV_B, TRUSTED, ["batch-ok-1"], [], int(clock["t"]), c_b["key_version"])
                    assert br.post(f"{base}/ack", headers=bhdr, json={"receipt": dev_b_receipt}).status_code == 403

                    # Valid Ed25519 receipt acks valid AND marks rejected failed in one atomic step
                    ack1 = br.post(f"{base}/ack", headers=bhdr, json={"receipt": receipt})
                    assert ack1.status_code == 200
                    assert ack1.json()["acked"] == 1 and ack1.json()["failed"] == 1 and ack1.json()["pending_count"] == 0

                    # Duplicate acknowledgement is idempotent
                    ack2 = br.post(f"{base}/ack", headers=bhdr, json={"receipt": receipt})
                    assert ack2.status_code == 200 and ack2.json()["acked"] == 0 and ack2.json()["failed"] == 0

                    # Pending event survives credential rotation + old key_version receipt rejected + downgrade rejected
                    q.enqueue(make_evt(DEV_A, "survive-rot-1", valid=True), created_ts=clock["t"])
                    fresh_rot = state.rotate_approval_code(emit_callback=False)
                    b_pair_rot = br.post(f"{base}/pair", headers={"Host": hdr_host, "Origin": TRUSTED}, json={"approval_code": fresh_rot}).json()
                    btok_rot = b_pair_rot["bridge_token"]
                    bhdr_rot = {"Host": hdr_host, "Origin": TRUSTED, "X-Bridge-Token": btok_rot}
                    rot = client.post(f"/api/devices/{DEV_A}/rotate", headers=admin_hdr, json={"bridge_token": btok_rot}).json()
                    assert "receipt_key" not in rot and rot["key_version"] == cdata["key_version"] + 1
                    assert br.post(f"{base}/pair/complete", headers=bhdr_rot, json={
                        "device_id": DEV_A, "key_version": rot["key_version"],
                        "receipt_public_key": rot["receipt_public_key"], "paired_origin": rot["paired_origin"],
                        "session_expires_at": rot["session_expires_at"],
                    }).status_code == 200
                    assert q.stats()["pending_count"] == 1
                    # Upload & ack with new key_version receipt
                    rot_samples = br.get(f"{base}/samples", headers=bhdr_rot).json()["events"]
                    rot_up = client.post("/api/windows", headers=admin_hdr, json={
                        "device_id": DEV_A, "bridge_token": btok_rot, "status": {"pending_count": 1, "queue_capacity": 50}, "events": rot_samples,
                    }).json()
                    assert br.post(f"{base}/ack", headers=bhdr_rot, json={"receipt": rot_up["receipt"]}).json()["acked"] == 1
                    assert q.stats()["pending_count"] == 0

                    # Key version downgrade rejected on fresh approval session
                    fresh_dg = state.rotate_approval_code(emit_callback=False)
                    btok_dg = br.post(f"{base}/pair", headers={"Host": hdr_host, "Origin": TRUSTED}, json={"approval_code": fresh_dg}).json()["bridge_token"]
                    bhdr_dg = {"Host": hdr_host, "Origin": TRUSTED, "X-Bridge-Token": btok_dg}
                    assert br.post(f"{base}/pair/complete", headers=bhdr_dg, json={
                        "device_id": DEV_A, "key_version": cdata["key_version"],
                        "receipt_public_key": rot["receipt_public_key"], "paired_origin": rot["paired_origin"],
                    }).status_code == 409
                    assert br.post(f"{base}/pair/complete", headers=bhdr_dg, json={
                        "device_id": DEV_A, "key_version": rot["key_version"],
                        "receipt_public_key": rot["receipt_public_key"], "paired_origin": rot["paired_origin"],
                        "session_expires_at": rot["session_expires_at"],
                    }).status_code == 200
                    # Keep bhdr_rot updated to the active bridge token for subsequent ack/revoke assertions
                    bhdr_rot = bhdr_dg
                    btok_rot = btok_dg

                    # Pinned receipt public key rejects mismatched key during /pair/complete
                    cfg_pin = {**cfg, "receipt_public_key": api.RECEIPT_PUBLIC_KEY_HEX}
                    state_pin = agent.BridgeState(q, creds, DEV_A, cfg_pin, local_approval="PIN-1", clock=lambda: clock["t"])
                    code_s, resp_s = state_pin.start_session("PIN-1", TRUSTED)
                    assert code_s == 200
                    c_bad_pin, _ = state_pin.complete_pairing({
                        "device_id": DEV_A, "key_version": rot["key_version"] + 1,
                        "receipt_public_key": evil_pub_hex, "paired_origin": TRUSTED,
                    }, TRUSTED)
                    assert c_bad_pin == 403

                    # Retry-After handling via POST /ack
                    q.enqueue(make_evt(DEV_A, "retry-evt-1", valid=True), created_ts=clock["t"])
                    r_ack = br.post(f"{base}/ack", headers=bhdr_rot, json={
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

                    # Revoked bridge session
                    assert client.post(f"/api/devices/{DEV_A}/revoke", headers=admin_hdr).status_code == 200
                    assert client.post("/api/windows", headers=admin_hdr, json={
                        "device_id": DEV_A, "bridge_token": btok_rot, "status": {}, "events": []
                    }).status_code == 401
                    assert br.post(f"{base}/disconnect", headers=bhdr_rot).status_code == 200
                    assert br.get(f"{base}/status", headers=bhdr_rot).status_code == 401

                    # Agent restart recovery (DPAPI + SQLite preserved; fresh session required)
                    state2 = agent.BridgeState(q, creds, DEV_A, cfg, local_approval="LOCAL-OK-2", clock=lambda: clock["t"])
                    snap2 = state2.snapshot()
                    assert snap2["paired"] is True and snap2["session_active"] is False and snap2["pending_count"] == 1

                    # Safe device unpairing (DPAPI deleted, key_version bumped, undelivered queue retained)
                    old_kv = rot["key_version"]
                    assert client.post(f"/api/devices/{DEV_A}/unpair", headers=admin_hdr).status_code == 200
                    dev_after = [d for d in client.get("/api/devices").json()["devices"] if d["id"] == DEV_A][0]
                    assert dev_after["status"] == "unpaired" and dev_after["key_version"] == old_kv + 1

                    fresh_unpair = state.rotate_approval_code(emit_callback=False)
                    btok2 = br.post(f"{base}/pair", headers={"Host": hdr_host, "Origin": TRUSTED}, json={"approval_code": fresh_unpair}).json()["bridge_token"]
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


def test_login_monitor_uses_one_time_admin_proof(tmp_path):
    _run_isolated("""
        import agent, api, httpx, threading
        from fastapi.testclient import TestClient
        origin = "http://127.0.0.1:8000"
        cfg = agent.load_bridge_config()
        queue = agent.EventQueue(cfg["db_path"], max_size=20)
        state = agent.BridgeState(queue, agent.CredentialStore(cfg["cred_path"]), "a"*12, cfg)
        server = agent.create_bridge_server(state, host="127.0.0.1", port=0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with TestClient(api.app, base_url=origin) as app, httpx.Client(
                base_url=f"http://127.0.0.1:{server.server_port}", headers={"Origin":origin}, trust_env=False
            ) as local:
                assert local.post('/auto',json={'auto':'challenge'}).status_code == 403
                cfg.update(auto_origin=origin, receipt_public_key=app.get('/api/monitor-key').json()['public_key'])
                challenge = local.post('/auto',json={'auto':'challenge'}).json()
                for role in ('viewer','admin'):
                    login = app.post('/api/login',headers={'Origin':origin,'X-CSRF-Token':app.get('/api/csrf').json()['csrf']},
                                     json={'role':role,'password':role+'-bridge-sec-password-1'})
                    headers = {'Origin':origin,'X-CSRF-Token':login.json()['csrf']}
                    ticket = app.post('/api/devices/auto',json=challenge,headers=headers)
                    assert ticket.status_code == (403 if role=='viewer' else 200)
                proof = {'proof':ticket.json()['proof']}
                assert local.post('/auto',json={'proof':'0'*128}).status_code == 403
                session = local.post('/auto',json=proof).json()
                assert local.post('/auto',json=proof).status_code == 403
                confirm = app.post('/api/devices/confirm',headers=headers,json={
                    'pairing_code':ticket.json()['pairing_code'],'device_id':session['device_id'],
                    'label':'Test PC','bridge_token':session['bridge_token'],'paired_origin':origin})
                assert confirm.status_code == 200
                token = {'X-Bridge-Token':session['bridge_token']}
                assert local.post('/pair/complete',headers=token,json=confirm.json()).status_code == 200
                assert local.get('/samples',headers=token).status_code == 200
                assert local.post('/unpair',headers=token,json={}).status_code == 200
                assert local.post('/auto',json={'auto':'challenge'}).status_code == 403
        finally:
            server.shutdown()
            server.server_close()
            queue.close()
    """, _base_env(tmp_path, AGENT_DB_PATH=str(tmp_path/'agent.db'), AGENT_CRED_PATH=str(tmp_path/'test.dpapi')))


def test_frontend_bridge_lna_and_no_insecure_storage():
    src = (ROOT.parent / "web" / "app.jsx").read_text(encoding="utf-8")
    assert "local-network-access" in src
    assert "Local Network Access" in src
    assert "localStorage" not in src
    assert "sessionStorage" not in src
    assert "X-Sentinel" not in src
    assert "secure-net-blond.vercel.app" not in src
    assert "18761" not in src
    assert "receipt_public_key" in src
    assert "receipt_key:" not in src
    assert "X-Bridge-Token" in src
    assert "View Delivery History" in src
    assert "Receipt key fingerprint" in src
