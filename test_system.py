import os
import tempfile
from pathlib import Path

tmp = tempfile.TemporaryDirectory()
os.environ.update(DATABASE_URL="sqlite:///"+Path(tmp.name, "data.db").as_posix(),
                  MODEL_DIR=str(Path(tmp.name, "artifacts")), DEMO="1", SOURCE_KEY="x"*32)
for role in ("ADMIN","VIEWER","ANALYST"):
    os.environ[role+"_PASSWORD"] = "test-password-"+role

from fastapi.testclient import TestClient
from api import app
from worker import step
from db import engine


def signin(client, role):
    pre = client.get("/api/csrf").json()["csrf"]
    response = client.post("/api/login", json=dict(role=role, password="test-password-"+role.upper()),
                           headers={"X-CSRF-Token": pre})
    assert response.status_code == 200, response.text
    client.headers["X-CSRF-Token"] = response.json()["csrf"]


def test_lifecycle():
    with TestClient(app) as client:
        assert client.get("/api/dashboard").status_code == 401
        headers = {"x-source-key": "x"*32}
        data = dict(external="evt-1", actor="KAI", ts="2025-01-01T00:00:00Z", kind="access",
                    ip="192.0.2.1", authorized=False, target="private")
        assert client.post("/api/events", json=data).status_code == 403
        assert client.post("/api/events", headers=headers, json=data).json()["duplicate"] is False
        assert client.post("/api/events", headers=headers, json=data).json()["duplicate"] is True
        assert client.post("/api/events", headers=headers, json=dict(data, actor="y")).status_code == 409
        assert client.post("/api/events", headers=headers, json=dict(data, kind="other")).status_code == 422
        while step():
            pass
        signin(client, "viewer")
        assert step()  # the console login is collected automatically
        def dashboard():
            return client.get("/api/dashboard").json()
        state = dashboard()
        assert state["failed"] == state["pending"] == 0
        incidents = state["incidents"]
        assert len(incidents) >= 11
        assert any("elevation" in str(i["evidence"]) for i in incidents)
        assert any("followed by access" in str(i["evidence"]) for i in incidents)
        assert incidents[-1]["actor"] == "kai"
        paths = ["/api/incidents/"+i["id"] for i in incidents]
        assert client.get(paths[0]).json()["events"]
        while step():
            pass
        stream=dashboard()["stream"]
        # Viewer receives redacted context without internal PIDs, threads, request IDs, or token fingerprints
        viewer_console=[e for e in stream if e["source"]=="console" and (e["context"] or {}).get("layer")=="host"]
        assert all("process_id" not in e["context"] and "threads" not in e["context"] for e in viewer_console)
        assert all("token_fingerprint" not in (e["context"] or {}) and "request_id" not in (e["context"] or {}) for e in stream)
        assert dashboard()["database"] is None
        def act(i, action):
            return client.post(paths[i], json=dict(action=action, note="Test reason")).status_code
        assert act(0, "malicious") == 403
        assert act(0, "flagged") == 200
        assert dashboard()["labels"] == 0
        signin(client, "analyst")
        stream=dashboard()["stream"]
        request=next(e for e in stream if (e["context"] or {}).get("request_id"))
        trace=client.get("/api/session",params={"key":request["session"]}).json()
        assert {e["context"]["layer"] for e in trace}=={"application","api","network","host"}
        assert len({e["context"]["request_id"] for e in trace if e["context"]["request_id"]})==1
        assert any(e["context"]["process_id"]>0 for e in trace)
        assert all("token_fingerprint" not in (e["context"] or {}) for e in trace)
        assert act(0, "inconclusive") == 200
        assert dashboard()["labels"] == 0
        assert client.post("/api/train").status_code == 403
        for i in range(4):
            assert act(i, "benign" if i%2 == 0 else "malicious") == 200
        assert act(0, "malicious") == 409
        signin(client, "admin")
        old = dashboard()["models"][0]["id"]
        new = client.post("/api/train").json()["id"]
        assert dashboard()["models"][0]["state"] == "candidate"
        assert client.post("/api/models/"+new+"/approve").status_code == 200
        assert client.post("/api/models/"+old+"/rollback").status_code == 200
        assert [m["id"] for m in dashboard()["models"] if m["state"] == "active"] == [old]
        while step():
            pass
        for index, kind in [(2,"download"),(0,"login_success"),(1,"privilege_change")]:
            item = dict(data, external="late"+str(index), actor="late", authorized=True,
                        kind=kind, ts=f"2025-01-02T00:00:0{index}Z")
            assert client.post("/api/events", headers=headers, json=item).status_code == 202
            assert step()
        late = [i for i in dashboard()["incidents"] if i["actor"] == "late"]
        assert len(late) == 1 and "elevation" in str(late[0]["evidence"])
        from unittest.mock import patch
        client.post("/api/events", headers=headers, json=dict(data, external="dead"))
        with patch("worker.process", side_effect=RuntimeError("simulated failure")):
            for _ in range(5):
                assert step()
        assert not step()
        assert dashboard()["failed"] == 1
        assert dashboard()["audit"][0]["action"] == "failed"
        for index,kind in enumerate(["login_success","token_change"]+["access"]*5+["privilege_change","download"]):
            item=dict(data,actor="ordered",authorized=True,kind=kind,external=f"ordered-{index}",
                      size=2000000 if kind=="download" else 0,
                      context={"layer":"network" if kind=="download" else "api","session_id":"same",
                               "object_id":str(index) if kind=="access" else ""},
                      ts=f"2025-03-02T00:00:0{index}Z")
            assert client.post("/api/events",headers=headers,json=item).status_code==202
            assert step()
        result=next(i for i in dashboard()["incidents"] if i["actor"]=="ordered")
        assert "object burst" in result["title"]
        assert result["evidence"]["layers"]==["api","network"]
        assert len(client.get("/api/session",params={"key":result["session"]}).json())==9
        assert client.post("/api/logout").status_code == 200
        assert client.get("/api/dashboard").status_code == 401
    engine.dispose()

def test_host_baseline_and_weak_context():
    from types import SimpleNamespace
    from detector import detect
    def sample(i,n):
        return SimpleNamespace(ts=i*15,source="windows",kind="flow",ip="127.0.0.1",
            authorized=True,sensitive=False,target="TCP",size=0,id=str(i),
            context=dict(device="one",layer="network",connections=n))
    baseline=[sample(i,24) for i in range(20)]
    assert detect(baseline,None)[1]==0
    _,risk,evidence=detect(baseline+[sample(20,120)],None)
    assert risk>=65 and evidence["deviations"]["connections"]["median"]==24

def test_adaptive_pattern_and_identity_boundaries():
    from types import SimpleNamespace
    from detector import detect
    from worker import identity
    from unittest.mock import patch
    history=[SimpleNamespace(ts=min(i,6)*3+max(0,i-6)*.2,source="gateway",kind="access",
        authorized=True,target="resource/"+str(i),size=0,id=str(i),ip="192.0.2.1",sensitive=False,
        context=dict(layer="api",status=429 if i<3 else 200,object_id=str(i),session_id="A"))
        for i in range(12)]
    assert identity(history[0])!=identity(SimpleNamespace(context=dict(device="A")))
    with patch("detector.anomaly",return_value=0):
        assert "Adaptive automation pattern" in detect(history,None)[2]["signals"]
        for item in history:
            item.context["status"]=200
        assert "Adaptive automation pattern" not in detect(history,None)[2]["signals"]

def test_device_isolation_forest():
    from detector import device_model
    rows=[dict(connections=40+i%10,ports=4+i%3,destinations=15+i%4,sent=1500+i*25,received=900+i*8)
          for i in range(60)]
    spike=dict(rows[-1],connections=200,destinations=200,ports=60,sent=300000000,received=4000000)
    score,limit,fields=device_model(rows,spike)
    normal,_,_=device_model(rows,rows[22])
    assert score>normal and normal<=limit and len(fields)==5

