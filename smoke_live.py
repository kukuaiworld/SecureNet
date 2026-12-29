"""Explicit demo-only check against SENTINEL_URL (default http://127.0.0.1:8080). Creates a synthetic reviewed incident."""
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import httpx


def main():
    env_path = Path(os.getenv("SENTINEL_ENV_FILE", ".env"))
    env = dict(line.strip().split("=", 1) for line in env_path.read_text(encoding="utf-8").splitlines()
               if "=" in line and not line.strip().startswith("#"))
    base_url = os.getenv("SENTINEL_URL", "http://127.0.0.1:8080").rstrip("/") + "/api/"
    expected_db = os.getenv("SENTINEL_EXPECT_DB", "postgresql")
    with httpx.Client(base_url=base_url, trust_env=False) as client:
        csrf = {"token": ""}
        def login(role):
            pre = client.get("csrf").raise_for_status().json()["csrf"]
            r = client.post("login", json={"role": role, "password": env[role.upper()+"_PASSWORD"]},
                            headers={"X-CSRF-Token": pre})
            r.raise_for_status()
            csrf["token"] = r.json()["csrf"]

        def hdr():
            return {"X-CSRF-Token": csrf["token"]}

        def status():
            return client.get("dashboard").raise_for_status().json()

        login("viewer")
        before = status()
        assert before["demo"]
        actor = "test." + uuid4().hex[:8]
        key = {"X-Source-Key": env["SOURCE_KEY"]}
        start = time.monotonic()
        def send(i):
            payload = dict(external=actor+str(i), actor=actor, ip="192.0.2.82",
                           ts=datetime.fromtimestamp(base+i, timezone.utc).isoformat(),
                           kind="login_failed" if i < 3 else "login_success")
            return client.post("events", headers=key, json=payload).raise_for_status().json()
        base = int(time.time())-5
        with ThreadPoolExecutor(5) as pool:
            results = list(pool.map(send, [3, 1, 2, 0, 3]))
        assert sum(r["duplicate"] for r in results) == 1
        while time.monotonic()-start < 20:
            state = status()
            matches = [r for r in state["incidents"] if r["actor"] == actor]
            if matches and not state["pending"]:
                break
            time.sleep(.2)
        assert len(matches) == 1 and not state["failed"] and not state["pending"]
        assert len([e for e in state["stream"] if e["actor"]==actor]) == 4
        assert state["clock"]-state["worker"] < 16
        path = "incidents/"+matches[0]["id"]
        assert len(client.get(path).json()["events"]) == 4
        print(actor, "detected in", round(time.monotonic()-start, 2), "seconds", matches[0]["title"])
        body = dict(action="inconclusive", note="Synthetic live integration test")
        assert client.post(path, json=body, headers=hdr()).status_code == 403
        client.post(path, json=dict(body, action="flagged"), headers=hdr()).raise_for_status()
        assert any(r["id"]==matches[0]["id"] and r["status"]=="flagged" for r in status()["incidents"])
        client.post("logout", headers=hdr()).raise_for_status()
        login("analyst")
        assert status()["database"] == expected_db
        client.post(path, json=body, headers=hdr()).raise_for_status()
        assert status()["labels"] == before["labels"]
        assert client.get(path).json()["history"][-1]["action"] == "inconclusive"
        client.post("logout", headers=hdr()).raise_for_status()
        print("Review, permissions, audit and label isolation passed")


if __name__ == "__main__":
    main()
