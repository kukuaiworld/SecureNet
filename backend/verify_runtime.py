"""Repeatable runtime verification for a running Sentinel IDS instance."""
import argparse
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]


def read_env(path):
    values = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if "=" in stripped and not stripped.startswith("#"):
            key, value = stripped.split("=", 1)
            values[key.strip()] = value
    return values


def source_digest(root):
    h = hashlib.sha256()
    for name in ("api.py", "db.py", "detector.py", "worker.py"):
        path = root / name
        if path.is_file():
            h.update(name.encode())
            h.update(b"\0")
            h.update(path.read_bytes())
            h.update(b"\0")
    return h.hexdigest()


def verify(base_url, wait_seconds=0, skip_auth=False, check_disk=True):
    base_url = base_url.rstrip("/")
    pkg_version = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))["version"]
    expected_source = source_digest(ROOT / "backend") if check_disk else None
    env = read_env(Path(os.getenv("SENTINEL_ENV_FILE", str(ROOT / ".env"))))

    with httpx.Client(base_url=base_url, trust_env=False, timeout=5) as client:
        deadline = time.monotonic() + wait_seconds
        health_resp = None
        while True:
            try:
                health_resp = client.get("/health", params={"require_worker": "true"})
                if health_resp.status_code == 200:
                    break
            except httpx.HTTPError:
                health_resp = None
            if time.monotonic() >= deadline:
                break
            time.sleep(1)

        if health_resp is None:
            raise SystemExit(f"FAIL: Could not reach {base_url}/health")
        health = health_resp.json()
        if health_resp.status_code != 200 or not health.get("ok"):
            raise SystemExit(f"FAIL: /health?require_worker=true returned {health_resp.status_code}: {health}")
        assert health["database"]["ok"], f"Database unhealthy: {health}"
        assert health["model"]["ok"], f"Model unhealthy: {health}"
        assert health["worker"]["ok"], f"Worker unhealthy: {health}"
        print(
            f"PASS: /health ok | db={health['database'].get('dialect', 'ok')} "
            f"| model={health['model'].get('state', 'ok')} "
            f"| worker_age={health['worker'].get('age_seconds')}s"
        )

        if "version" in health:
            assert health["version"] == pkg_version, (
                f"Backend version {health['version']} != package.json {pkg_version}"
            )
            assert health["frontend_version"] == pkg_version and health["version_match"], (
                f"Frontend version mismatch: {health['frontend_version']} != {pkg_version}"
            )
            print(f"PASS: backend/frontend version match ({pkg_version})")

        if expected_source and "source_sha256" in health:
            assert health["source_sha256"] == expected_source, (
                f"Running backend code hash {health['source_sha256']} != disk {expected_source}"
            )
            print(f"PASS: runtime backend source hash matches disk ({expected_source[:12]})")

        root_resp = client.get("/")
        root_resp.raise_for_status()
        meta_match = re.search(
            r'<meta\s+name="sentinel-version"\s+content="([^"]+)"', root_resp.text
        )
        assert meta_match and meta_match.group(1) == pkg_version, (
            f"Served index.html sentinel-version meta missing or mismatched (expected {pkg_version})"
        )
        ver_resp = client.get("/version.json")
        ver_resp.raise_for_status()
        manifest = ver_resp.json()
        assert manifest.get("version") == pkg_version, f"/version.json mismatch: {manifest}"
        for asset, path in (("index.html", "/"), ("app.js", "/app.js"), ("app.css", "/app.css")):
            resp = root_resp if path == "/" else client.get(path)
            resp.raise_for_status()
            actual_hash = hashlib.sha256(resp.content).hexdigest()
            assert actual_hash == manifest["assets"][asset], (
                f"Served {asset} hash mismatch against /version.json"
            )
            if check_disk:
                disk_hash = hashlib.sha256((ROOT / "dist" / asset).read_bytes()).hexdigest()
                assert actual_hash == disk_hash, f"Served {asset} does not match dist/{asset}"
        print("PASS: served UI assets match /version.json and dist/")

        oa_resp = client.get("/openapi.json")
        if oa_resp.status_code == 200 and "application/json" in oa_resp.headers.get("content-type", ""):
            paths = oa_resp.json().get("paths", {})
            assert "/api/windows" in paths and "post" in paths["/api/windows"], (
                "POST /api/windows not registered in /openapi.json"
            )
            print("PASS: POST /api/windows registered in /openapi.json")
        unauth_win = client.post("/api/windows", json=[])
        assert unauth_win.status_code == 401, (
            f"Expected 401 for unauthenticated POST /api/windows, got {unauth_win.status_code}"
        )
        assert client.get("/api/dashboard").status_code == 401
        print("PASS: unauthenticated /api/windows and /api/dashboard return 401")

        if not skip_auth:
            password = os.getenv("VIEWER_PASSWORD") or env.get("VIEWER_PASSWORD")
            if not password:
                raise SystemExit("FAIL: VIEWER_PASSWORD missing from environment and .env")
            pre_csrf = client.get("/api/csrf").raise_for_status().json()["csrf"]
            login_resp = client.post(
                "/api/login",
                json={"role": "viewer", "password": password},
                headers={"X-CSRF-Token": pre_csrf},
            )
            assert login_resp.status_code == 200, f"Login failed: {login_resp.status_code}"
            session_csrf = login_resp.json()["csrf"]
            dash_resp = client.get("/api/dashboard")
            assert dash_resp.status_code == 200, f"Dashboard failed: {dash_resp.status_code}"
            dash = dash_resp.json()
            assert dash["worker"] is not None and (dash["clock"] - dash["worker"]) < 16
            assert len(dash["models"]) >= 1
            assert "no-store" in dash_resp.headers.get("cache-control", "")
            assert root_resp.headers.get("x-frame-options") == "DENY"
            assert root_resp.headers.get("x-content-type-options") == "nosniff"
            assert "default-src 'none'" in root_resp.headers.get("content-security-policy", "")
            logout_resp = client.post("/api/logout", headers={"X-CSRF-Token": session_csrf})
            assert logout_resp.status_code == 200, f"Logout failed: {logout_resp.status_code}"
            assert client.get("/api/dashboard").status_code == 401
            print(
                f"PASS: auth/dashboard/logout + security headers verified "
                f"(db={dash['database'] or 'redacted'}, events={dash['events']}, incidents={len(dash['incidents'])}, "
                f"models={len(dash['models'])})"
            )


def main():
    parser = argparse.ArgumentParser(description="Verify a running Sentinel IDS instance.")
    parser.add_argument(
        "--url",
        default=os.getenv("SENTINEL_URL", "http://127.0.0.1:8000"),
        help="Base URL of Sentinel IDS (default: SENTINEL_URL or http://127.0.0.1:8000)",
    )
    parser.add_argument("--wait", type=int, default=0, help="Seconds to wait for healthy worker")
    parser.add_argument("--skip-auth", action="store_true", help="Skip login/logout probe")
    parser.add_argument(
        "--no-disk-check",
        action="store_true",
        help="Skip comparing served hashes against local dist/ and source files",
    )
    args = parser.parse_args()
    verify(args.url, wait_seconds=args.wait, skip_auth=args.skip_auth, check_disk=not args.no_disk_check)


if __name__ == "__main__":
    main()
