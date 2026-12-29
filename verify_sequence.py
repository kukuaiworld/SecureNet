"""Synthetic metadata test only. Sends no requests to any third-party application."""
import os
import time
import uuid
from pathlib import Path
import httpx

def verify():
    env_path = Path(os.getenv("SENTINEL_ENV_FILE", ".env"))
    env=dict(line.strip().split("=",1) for line in env_path.read_text(encoding="utf-8").splitlines()
             if "=" in line and not line.strip().startswith("#"))
    base_url=os.getenv("SENTINEL_URL","http://127.0.0.1:8080").rstrip("/")+"/api/"
    with httpx.Client(base_url=base_url,trust_env=False) as c:
        pre = c.get("csrf").raise_for_status().json()["csrf"]
        r_login = c.post("login",json=dict(role="viewer",password=env["VIEWER_PASSWORD"]),headers={"X-CSRF-Token":pre})
        r_login.raise_for_status()
        csrf = {"X-CSRF-Token": r_login.json()["csrf"]}
        try:
            assert c.get("dashboard").json()["demo"]
            tag=uuid.uuid4().hex[:10]
            base=time.time()-15
            started=time.monotonic()
            ids=[]
            for i,kind in enumerate(["login_success","token_change"]+["access"]*5+["privilege_change","download"]):
                layer={"login_success":"application","privilege_change":"host","download":"network"}.get(kind,"api")
                body=dict(actor="fixture."+tag,ip="192.0.2.24",external=tag+str(i),
                          ts=base+i,kind=kind,size=2000000 if kind=="download" else 0,
                          target="Synthetic sequence test",
                          context=dict(session_id=tag,layer=layer,client="test-fixture",
                                       object_id=str(i) if kind=="access" else ""))
                ids.append(c.post("events",json=body,headers={"X-Source-Key":env["SOURCE_KEY"]}).raise_for_status().json()["id"])
            while time.monotonic()-started<30:
                rows=c.get("dashboard").raise_for_status().json()["incidents"]
                hit=next((x for x in rows if x["actor"]=="fixture."+tag and x["evidence"]["trigger"]==ids[-1]),None)
                if hit:
                    assert hit["evidence"]["event_ids"]==ids
                    assert len(hit["evidence"]["layers"])==4
                    assert "object burst" in hit["title"]
                    print(hit["actor"],hit["title"],hit["score"],round(time.monotonic()-started,2),"seconds")
                    return
                time.sleep(.25)
            raise RuntimeError("No matching sequence in 30s")
        finally:
            c.post("logout",headers=csrf)

if __name__=="__main__":
    verify()
