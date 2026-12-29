"""Windows telemetry merge, DB fallback, device isolation, RBAC guidance, synthetic exclusion, and DPAPI tests (Task 05)."""
import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import agent

ROOT = Path(__file__).resolve().parent


def test_windows_telemetry_merge_fallback_isolation_rbac_and_synthetic_exclusion():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        env = {
            k: v for k, v in os.environ.items()
            if k not in ("SECURENET_HOSTED", "VERCEL", "DEMO", "HTTPS", "TRUSTED_ORIGINS", "TRUSTED_PROXIES")
            and not k.startswith(("RATE_", "MAX_", "REQUEST_BODY_", "INCIDENT_VIEW_"))
        }
        env.update({
            "DATABASE_URL": "sqlite:///" + (tmp / "win_int.db").as_posix(),
            "MODEL_DIR": str(tmp / "models"),
            "DEMO": "0",
            "SOURCE_KEY": "w" * 32,
            "ADMIN_PASSWORD": "admin-win-int-password-1",
            "ANALYST_PASSWORD": "analyst-win-int-password-1",
            "VIEWER_PASSWORD": "viewer-win-int-password-1",
            "TRUSTED_ORIGINS": "http://127.0.0.1:8000",
        })
        proc = subprocess.run(
            [sys.executable, "-B", "-c", textwrap.dedent("""
                import os, time
                from datetime import datetime, timezone
                from fastapi.testclient import TestClient
                from sqlalchemy import select, func
                import api, db, worker

                with TestClient(api.app, base_url="http://127.0.0.1:8000") as client:
                    def login(role, pw):
                        pre = client.get("/api/csrf").json()["csrf"]
                        r = client.post("/api/login", json={"role": role, "password": pw},
                                        headers={"X-CSRF-Token": pre, "Origin": "http://127.0.0.1:8000"})
                        assert r.status_code == 200
                        return {"X-CSRF-Token": r.json()["csrf"], "Origin": "http://127.0.0.1:8000"}

                    adm = login("admin", os.environ["ADMIN_PASSWORD"])
                    dev_a, dev_b = "a" * 12, "b" * 12
                    tok_a, tok_b = "t" * 40, "u" * 40
                    for dev_id, tok in ((dev_a, tok_a), (dev_b, tok_b)):
                        pc = client.post("/api/devices/pairing", headers=adm).json()["pairing_code"]
                        cf = client.post("/api/devices/confirm", headers=adm, json={
                            "pairing_code": pc, "device_id": dev_id, "label": f"PC-{dev_id[:2]}",
                            "bridge_token": tok, "paired_origin": "http://127.0.0.1:8000",
                        })
                        assert cf.status_code == 200

                    now_ts = time.time() - 5
                    iso = datetime.fromtimestamp(now_ts, timezone.utc).isoformat()
                    full_ch = {
                        "security": "ACCESS_DENIED",
                        "defender": "AVAILABLE",
                        "system": "NO_MATCHING_EVENTS",
                        "application": "AVAILABLE",
                    }
                    # 1. Invalid channel_status rejected with 422
                    bad = client.post("/api/windows", headers=adm, json={
                        "device_id": dev_a, "bridge_token": tok_a,
                        "status": {"channel_status": {"bogus": "AVAILABLE"}},
                        "events": [],
                    })
                    assert bad.status_code == 422

                    # 2. Full update on Device A + snapshot + synthetic defender alert
                    up1 = client.post("/api/windows", headers=adm, json={
                        "device_id": dev_a, "bridge_token": tok_a,
                        "status": {
                            "pending_count": 3, "retry_count": 1, "failed_count": 0, "queue_capacity": 500,
                            "security_log": False, "defender_log": True,
                            "channel_status": full_ch, "in_event_log_readers": False,
                            "last_collection_ts": now_ts, "collected_events": 17,
                        },
                        "events": [
                            {
                                "external": "snap-a-1", "actor": f"host.{dev_a}", "ip": "127.0.0.1",
                                "target": "Windows processes", "ts": iso, "kind": "snapshot",
                                "context": {
                                    "device": dev_a, "client": "sentinel-windows", "layer": "host",
                                    "processes": 12, "started": 1, "security_log": False, "defender_log": True,
                                    "channel_status": full_ch, "last_collection_ts": now_ts, "collected_events": 17,
                                },
                            },
                            {
                                "external": "syn-a-1116", "actor": f"host.{dev_a}", "ip": "127.0.0.1",
                                "target": "Windows Defender malware detection (1116)", "ts": iso, "kind": "defender_alert",
                                "context": {
                                    "device": dev_a, "client": "sentinel-windows", "layer": "host",
                                    "channel": "defender", "event_id": 1116, "event_category": "defender",
                                    "synthetic": True,
                                },
                            },
                        ],
                    })
                    assert up1.status_code == 202 and up1.json()["accepted"] == 2

                    # 3. Minimal status update preserves prior channel_status, defender_log, last_collection_ts, collected_events
                    up2 = client.post("/api/windows", headers=adm, json={
                        "device_id": dev_a, "bridge_token": tok_a,
                        "status": {"pending_count": 1},
                        "events": [],
                    })
                    assert up2.status_code == 202
                    dlist = client.get("/api/devices").json()
                    da = next(d for d in dlist["devices"] if d["id"] == dev_a)
                    db_dev = next(d for d in dlist["devices"] if d["id"] == dev_b)
                    assert da["pending_count"] == 1
                    assert da["channel_status"] == full_ch
                    assert da["defender_log"] is True and da["security_log"] is False
                    assert da["collected_events"] == 17
                    assert da["monitoring_coverage"] == {"available": 3, "total": 4, "percent": 75, "status": "partial"}
                    assert dlist["permission_guidance"] and dlist["permission_guidance"][0]["channel"] == "security"
                    # Device B stays completely isolated
                    assert db_dev["channel_status"] == {} and db_dev["collected_events"] == 0

                    # 4. DB-backed fallback after clearing in-memory cache (simulates API restart)
                    api._device_telemetry_cache.clear()
                    dlist2 = client.get("/api/devices").json()
                    da2 = next(d for d in dlist2["devices"] if d["id"] == dev_a)
                    assert da2["channel_status"] == full_ch and da2["collected_events"] == 17
                    assert da2["monitoring_coverage"]["percent"] == 75

                    # 5. Synthetic incident excluded from ML training labels
                    while worker.step():
                        pass
                    with db.engine.connect() as c:
                        inc = c.execute(select(db.cases).where(db.cases.c.actor == f"host.{dev_a}")).one()
                        assert inc.evidence.get("synthetic") is True
                        inc_id = inc.id
                    rev = client.post(f"/api/incidents/{inc_id}", headers=adm,
                                      json={"action": "malicious", "note": "Synthetic fixture verification"})
                    assert rev.status_code == 200 and rev.json().get("label_excluded") is True
                    with db.engine.connect() as c:
                        assert c.scalar(select(func.count()).select_from(db.labels)) == 0
                        aud = c.scalar(select(db.audit.c.note).where(db.audit.c.target == inc_id, db.audit.c.action == "malicious"))
                        assert "synthetic; excluded from training" in aud

                    # 6. RBAC: viewer & analyst MUST NOT receive admin-only permission_guidance
                    client.post("/api/logout", headers=adm)
                    ah = login("analyst", os.environ["ANALYST_PASSWORD"])
                    ad = client.get("/api/devices").json()
                    assert "permission_guidance" not in ad
                    assert "delivery_history" in ad
                    client.post("/api/logout", headers=ad if False else ah)

                    vh = login("viewer", os.environ["VIEWER_PASSWORD"])
                    vd = client.get("/api/devices").json()
                    assert "permission_guidance" not in vd
                    assert vd["receipt_key_fingerprint"] is None and vd["delivery_history"] == []
                    client.post("/api/logout", headers=vh)
                db.engine.dispose()
                print("WIN_INT_OK")
            """)],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
        )
        assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def test_credential_store_platform_protection():
    pk = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "creds.bin"
        store = agent.CredentialStore(p)
        payload = {
            "device_id": "a" * 12,
            "key_version": 1,
            "receipt_public_key": pk,
            "paired_origin": "http://127.0.0.1:8000",
            "paired_ts": 100.0,
            "label": "Test PC",
        }
        store.save(payload)
        raw = p.read_bytes()
        if os.name == "nt":
            # Windows DPAPI encrypts at rest so plaintext identifiers/public key do not appear in file bytes.
            assert pk.encode() not in raw
            assert b"Test PC" not in raw
        else:
            assert (os.stat(p).st_mode & 0o777) == 0o600
        loaded = store.load()
        assert loaded == payload
