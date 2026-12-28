"""Run separately. Simulate hosted policy with an isolated in-memory database."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import sqlalchemy as sa
from fastapi.testclient import TestClient
from sqlalchemy.pool import StaticPool
import pytest


def check():
    engine = sa.create_engine("sqlite://", poolclass=StaticPool,
                              connect_args={"check_same_thread": False})
    names = ["ADMIN_PASSWORD", "VIEWER_PASSWORD", "ANALYST_PASSWORD", "SOURCE_KEY", "MODEL_SIGNING_KEY"]
    fixtures = {name: "0123456789abcdef" * 3 + "fedcba987654321" + str(i) for i, name in enumerate(names)}
    os.environ.update(fixtures, SECURENET_HOSTED="1", DEMO="0",
                      DATABASE_URL="postgresql://db.invalid/test?sslmode=verify-full")
    with patch("sqlalchemy.create_engine", return_value=engine):
        import api, db, detector, worker
    assert db.hosted
    for url in ("sqlite://", "postgres://db.invalid/test?sslmode=require"):
        with pytest.raises(RuntimeError):
            db.database_url(url)
    for bad in ("demo", "synthetic-0123456789-abcdefghijk-0"):
        with patch.dict(os.environ, ADMIN_PASSWORD=bad):
            with pytest.raises(RuntimeError):
                detector.secret("ADMIN_PASSWORD")
    ca = Path("/etc/ssl/certs/ca-certificates.crt")
    assert db.database_url(os.environ["DATABASE_URL"]).query["sslrootcert"] == (str(ca) if ca.is_file() else "system")
    with TestClient(api.app, base_url="https://test.invalid") as client:
        r_health = client.get("/health")
        assert r_health.status_code == 200
        h = r_health.json()
        assert h == {"ok": True, "database": {"ok": True}, "model": {"ok": True}, "worker": {"ok": False}}
        assert client.get("/health?require_worker=true").status_code == 503
        for path in ("/", "/app.js", "/app.css"):
            assert client.get(path).text == "fixture"
        assert client.get("/db.py").status_code == 404
        assert client.get("/api/dashboard").status_code == 401
        assert client.post("/api/windows",json=[]).status_code == 401
        assert api.app.openapi_url is None
        event = dict(external="fixture", actor="tester", kind="access",
                     ts="2025-01-01T00:00:00Z", ip="192.0.2.1")
        assert client.post("/api/events", json=event).status_code == 403
        headers = {"X-Source-Key": fixtures["SOURCE_KEY"]}
        assert client.post("/api/events", json=event, headers=headers).status_code == 202
        assert worker.step()
        with engine.connect() as c:
            assert c.scalar(sa.select(db.events.c.score)) is not None
        event.update(kind="flow", context={"flow_features":{"fixture":1}})
        assert client.post("/api/events", json=event, headers=headers).status_code == 503
        pre_csrf = client.get("/api/csrf").json()["csrf"]
        response = client.post("/api/login", json={"role":"admin","password":fixtures["ADMIN_PASSWORD"]},
                               headers={"X-CSRF-Token": pre_csrf})
        assert response.status_code == 200 and "secure" in response.headers["set-cookie"].lower()
        csrf_hdr = {"X-CSRF-Token": response.json()["csrf"]}
        sample=dict(event,external="pc1",actor="host.pc",kind="snapshot",
                    context=dict(layer="host",device="pc",client="sentinel-windows"))
        assert client.post("/api/windows",json=[event],headers=csrf_hdr).status_code==422
        for _ in range(2):
            assert client.post("/api/windows",json=[sample],headers=csrf_hdr).status_code==202
        assert worker.step()
        assert "no-store" in response.headers["cache-control"]
        assert client.post("/api/replay", json={}, headers=csrf_hdr).status_code in (403,404)
        assert client.post("/api/logout", headers={"Sec-Fetch-Site":"cross-site"}).status_code == 403
        detector.deserialize.cache_clear()
        assert worker.step()
        assert client.get("/health?require_worker=true").json()["worker"]["ok"] is True
        with engine.begin() as c:
            assert not c.scalar(sa.select(sa.func.count()).select_from(db.jobs))
            model = db.active(c)
            c.execute(db.artifacts.update().values(payload=b"corrupt"))
            with pytest.raises(RuntimeError, match="integrity"):
                detector.load(model.id, model.digest, c)
        r_bad = client.get("/health")
        assert r_bad.status_code == 503
        assert r_bad.json()["ok"] is False and r_bad.json()["model"]["ok"] is False
    print("Hosted checks passed")


if __name__ == "__main__":
    from contextlib import chdir
    with TemporaryDirectory() as tmp, chdir(tmp):
        Path("dist").mkdir()
        for name in ("index.html", "app.js", "app.css"):
            Path("dist", name).write_text("fixture")
        check()
