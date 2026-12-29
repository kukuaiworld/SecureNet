"""Structured, privacy-preserving Windows Event Log catalog and collector (Task 05).

Pure-Python module usable on both Windows collectors and Linux backend/tests.
Never collects passwords, raw command lines, authentication tokens, or raw XML payloads.
"""
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import subprocess
import time

DEFAULT_POLL_INTERVAL = 15.0
DEFAULT_BATCH_SIZE = 100
DEFAULT_QUERY_TIMEOUT = 10.0

CHANNEL_NAMES = {
    "security": "Security",
    "defender": "Microsoft-Windows-Windows Defender/Operational",
    "system": "System",
    "application": "Application",
}

SHORT_CHANNELS = {v.lower(): k for k, v in CHANNEL_NAMES.items()}

# Canonical mapping: channel_key -> { event_id: (event_kind, category, label) }
CHANNEL_EVENTS = {
    "security": {
        4624: ("login_success", "authentication", "Windows logon success"),
        4625: ("login_failed", "authentication", "Windows logon failure"),
        4648: ("login_success", "authentication", "Windows explicit credential logon"),
        4672: ("privilege_change", "privilege", "Windows special privileges assigned"),
        4688: ("access", "process", "Windows process creation"),
        4720: ("privilege_change", "account", "Windows account created"),
        4726: ("privilege_change", "account", "Windows account deleted"),
        4728: ("privilege_change", "account", "Windows global group membership changed"),
        4732: ("privilege_change", "account", "Windows local group membership changed"),
        4740: ("login_failed", "account", "Windows account lockout"),
        1102: ("privilege_change", "audit", "Windows security audit log cleared"),
    },
    "defender": {
        1116: ("defender_alert", "defender", "Windows Defender malware detection"),
        1117: ("defender_alert", "defender", "Windows Defender threat remediation"),
        5001: ("defender_alert", "defender", "Windows Defender real-time protection disabled"),
        5007: ("defender_alert", "defender", "Windows Defender configuration changed"),
    },
    "system": {
        7045: ("privilege_change", "system", "Windows service installed"),
        6005: ("snapshot", "system", "Windows event log service started"),
        6006: ("snapshot", "system", "Windows event log service stopped"),
        6008: ("snapshot", "system", "Windows unexpected shutdown"),
    },
    "application": {
        1000: ("access", "application", "Windows application crash"),
        1002: ("access", "application", "Windows application hang"),
        11707: ("access", "application", "Windows installer completed"),
    },
}

VALID_CATEGORIES = frozenset({
    "authentication", "privilege", "process", "account",
    "audit", "defender", "system", "application", "network", "host",
})

# High-signal events kept even for system/service principals; routine noise skipped.
_ALWAYS_KEEP_EVENT_IDS = frozenset({
    4625, 4720, 4726, 4728, 4732, 4740, 1102,
    1116, 1117, 5001, 5007,
    7045, 6005, 6006, 6008,
    1000, 1002, 11707,
})

_ROUTINE_ACCOUNTS = frozenset({
    "", "-", "system", "local service", "network service",
    "dwm-1", "umfd-0", "umfd-1", "anonymous logon",
})

_FORBIDDEN_FIELDS = frozenset({
    "commandline", "command_line", "password", "passwd", "secret",
    "token", "credential", "xml", "raw_xml", "subjectusersid", "targetusersid",
})

_ACTOR_SAFE_RE = re.compile(r"^[A-Za-z0-9_@.-]{1,100}$")


def anonymize_actor(raw_actor: str, device_id: str) -> str:
    """Return a deterministic privacy-preserving actor reference without raw Windows usernames."""
    text_val = (raw_actor or "").strip().lower()
    if not text_val or text_val in ("-", "n/a"):
        return f"host.{device_id}"
    digest = hashlib.sha256(f"{device_id}:{text_val}".encode("utf-8")).hexdigest()[:12]
    return f"win.{digest}"


def is_routine_noise(channel_key: str, event_id: int, raw_actor: str = "", logon_type=None) -> bool:
    """Filter routine Windows background chatter to limit false positives and queue pressure."""
    if event_id in _ALWAYS_KEEP_EVENT_IDS:
        return False
    acct = (raw_actor or "").strip().lower()
    if acct in _ROUTINE_ACCOUNTS or acct.endswith("$"):
        return True
    if channel_key == "security" and event_id == 4624 and str(logon_type or "") in ("0", "5"):
        return True
    return False


def build_external_id(device_id: str, channel_key: str, event_id: int, record_id: int,
                      ts_ms: int, synthetic: bool = False) -> str:
    """Build a deterministic bounded external event ID for deduplication across retries."""
    prefix = "syn-" if synthetic else ""
    raw = f"{prefix}{device_id}-{channel_key[:3]}-{int(event_id)}-{int(record_id)}-{int(ts_ms)}"
    return raw[:100]


def normalize_raw_event(device_id: str, channel_key: str, raw: dict, synthetic: bool = False):
    """Normalize a raw event dict into a Sentinel API Event payload (or None if skipped)."""
    ck = str(channel_key or "").strip().lower()
    if ck not in CHANNEL_EVENTS:
        return None
    try:
        event_id = int(raw["id"])
        record_id = int(raw["record"])
        ts_ms = int(raw["stamp"])
    except (KeyError, TypeError, ValueError):
        return None
    mapping = CHANNEL_EVENTS[ck].get(event_id)
    if not mapping:
        return None
    kind, category, label = mapping

    # Never propagate secrets, raw command lines, passwords, or XML payloads.
    cleaned = {
        str(k).lower(): v for k, v in raw.items()
        if str(k).lower() not in _FORBIDDEN_FIELDS
    }
    raw_actor = str(cleaned.get("actor", "") or "")
    if not synthetic and is_routine_noise(ck, event_id, raw_actor=raw_actor, logon_type=cleaned.get("logon_type")):
        return None

    ts_iso = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).isoformat()
    ext_id = build_external_id(device_id, ck, event_id, record_id, ts_ms, synthetic=synthetic)
    # Keep host.<device_id> for Windows backend envelope validation while preserving category context.
    actor = f"host.{device_id}"
    if not _ACTOR_SAFE_RE.fullmatch(actor):
        return None
    target = f"{label} ({event_id})"[:180]
    ctx = {
        "device": device_id,
        "client": "sentinel-windows",
        "layer": "host",
        "channel": ck,
        "event_id": event_id,
        "event_category": category,
        "object_id": f"win:{ck}:{event_id}:{record_id}"[:96],
        "synthetic": bool(synthetic),
    }
    if raw_actor and not synthetic:
        ctx["session_id"] = ""  # Never leak raw account names; hashed reference only if needed in future.
        _ = anonymize_actor(raw_actor, device_id)
    return {
        "external": ext_id,
        "actor": actor,
        "ip": "127.0.0.1",
        "target": target,
        "ts": ts_iso,
        "kind": kind,
        "context": ctx,
    }


def _env_bounded(name, default, minimum, maximum, cast):
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = cast(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, val))


def load_collector_settings():
    return {
        "poll_interval": _env_bounded("AGENT_POLL_INTERVAL_SECONDS", DEFAULT_POLL_INTERVAL, 5.0, 300.0, float),
        "batch_size": _env_bounded("AGENT_EVENT_BATCH_SIZE", DEFAULT_BATCH_SIZE, 1, 100, int),
        "query_timeout": _env_bounded("AGENT_QUERY_TIMEOUT_SECONDS", DEFAULT_QUERY_TIMEOUT, 1.0, 30.0, float),
    }


def _build_query_script(channel_name: str, event_ids: list[int], start_record, batch_size: int) -> str:
    safe_channel = channel_name.replace("'", "''")
    codes = " or ".join(f"EventID={int(n)}" for n in event_ids)
    start_expr = str(int(start_record)) if start_record is not None else "$end"
    return f"""
    $ErrorActionPreference='Stop'
    $channel='{safe_channel}'
    $info=Get-WinEvent -ListLog $channel -ErrorAction Stop
    if (-not $info.IsEnabled) {{
      @{{status='CHANNEL_DISABLED';items=@();high=0}} | ConvertTo-Json -Compress -Depth 4
      exit 0
    }}
    $latest=$null
    try {{ $latest=Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction Stop }} catch {{
      if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {{
        @{{status='NO_MATCHING_EVENTS';items=@();high=0}} | ConvertTo-Json -Compress -Depth 4
        exit 0
      }}
      throw
    }}
    $end=[int64]$latest.RecordId
    $start=[int64]({start_expr})
    if ($start -gt $end) {{ $start=0 }}
    $query='*[System[({codes}) and EventRecordID > '+$start+' and EventRecordID <= '+$end+']]'
    $items=@()
    $st='AVAILABLE'
    try {{
      $items=@(Get-WinEvent -LogName $channel -FilterXPath $query -Oldest -MaxEvents {int(batch_size)} -ErrorAction Stop |
        ForEach-Object {{
          @{{id=[int]$_.Id; record=[int64]$_.RecordId; stamp=([DateTimeOffset]$_.TimeCreated).ToUnixTimeMilliseconds()}}
        }})
      if ($items.Count -eq 0) {{ $st='NO_MATCHING_EVENTS' }}
    }} catch {{
      if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {{
        $st='NO_MATCHING_EVENTS'
      }} else {{
        throw
      }}
    }}
    if ($items.Count -eq {int(batch_size)}) {{ $end=[int64]$items[-1].record }}
    @{{status=$st;items=$items;high=$end}} | ConvertTo-Json -Compress -Depth 4
    """


def collect_channel(queue, device_id: str, channel_key: str,
                    batch_size: int = DEFAULT_BATCH_SIZE,
                    timeout_seconds: float = DEFAULT_QUERY_TIMEOUT,
                    runner=None):
    """Collect incremental events for one channel with rotation recovery and typed status.

    Returns dict: {channel, status, collected, high_record, error_detail}
    """
    from windows_diagnostics import (
        AVAILABLE, NO_MATCHING_EVENTS, CHANNEL_DISABLED,
        DEPENDENCY_MISSING, QUERY_TIMEOUT, UNSUPPORTED_PLATFORM,
        classify_channel_error,
    )

    ck = str(channel_key or "").strip().lower()
    if ck not in CHANNEL_NAMES:
        raise ValueError(f"Unsupported channel key: {channel_key}")
    channel_name = CHANNEL_NAMES[ck]
    codes = sorted(CHANNEL_EVENTS[ck].keys())
    last = queue.get_checkpoint(channel_name)

    if runner is None and os.name != "nt":
        return {"channel": ck, "status": UNSUPPORTED_PLATFORM, "collected": 0, "high_record": last, "error_detail": "Non-Windows platform"}

    script = _build_query_script(channel_name, codes, last, max(1, min(100, int(batch_size))))
    exec_fn = runner or subprocess.run
    try:
        proc = exec_fn(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=max(1.0, min(30.0, float(timeout_seconds))),
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except FileNotFoundError:
        return {"channel": ck, "status": DEPENDENCY_MISSING, "collected": 0, "high_record": last, "error_detail": "powershell.exe not found"}
    except subprocess.TimeoutExpired:
        return {"channel": ck, "status": QUERY_TIMEOUT, "collected": 0, "high_record": last, "error_detail": "Query timed out"}
    except OSError:
        return {"channel": ck, "status": DEPENDENCY_MISSING, "collected": 0, "high_record": last, "error_detail": "Unable to launch PowerShell"}

    if getattr(proc, "returncode", 0) != 0:
        status = classify_channel_error(getattr(proc, "stderr", "") or "")
        return {"channel": ck, "status": status, "collected": 0, "high_record": last, "error_detail": status}

    try:
        result = json.loads((getattr(proc, "stdout", "") or "").strip() or "{}")
    except ValueError:
        return {"channel": ck, "status": "UNKNOWN_ERROR", "collected": 0, "high_record": last, "error_detail": "Invalid JSON output"}

    status = str(result.get("status") or AVAILABLE)
    if status == CHANNEL_DISABLED:
        return {"channel": ck, "status": CHANNEL_DISABLED, "collected": 0, "high_record": last, "error_detail": ""}

    items = result.get("items") or []
    collected = 0
    overflow = False
    for raw in items:
        ev = normalize_raw_event(device_id, ck, raw, synthetic=False)
        if not ev:
            continue
        ok = queue.enqueue(ev, created_ts=time.time())
        if ok:
            collected += 1
        else:
            overflow = True
            break

    high = result.get("high")
    if not overflow and isinstance(high, int) and not isinstance(high, bool) and high >= 0:
        # Advance checkpoint only when events were durably enqueued (or no matching events).
        queue.set_checkpoint(channel_name, high)
    elif overflow:
        return {"channel": ck, "status": AVAILABLE, "collected": collected, "high_record": last, "error_detail": "queue_overflow"}

    if status not in (AVAILABLE, NO_MATCHING_EVENTS):
        status = AVAILABLE if collected else NO_MATCHING_EVENTS
    return {"channel": ck, "status": status, "collected": collected, "high_record": high, "error_detail": ""}
