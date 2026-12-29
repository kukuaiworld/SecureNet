"""Read-only Windows Event Log permission diagnostics and guidance (Task 05).

Never modifies Windows permissions, local group membership, Event Log ACLs,
registry security settings, audit policies, or group policies.
"""
import json
import os
import subprocess

AVAILABLE = "AVAILABLE"
ACCESS_DENIED = "ACCESS_DENIED"
NO_MATCHING_EVENTS = "NO_MATCHING_EVENTS"
CHANNEL_DISABLED = "CHANNEL_DISABLED"
CHANNEL_UNAVAILABLE = "CHANNEL_UNAVAILABLE"
DEPENDENCY_MISSING = "DEPENDENCY_MISSING"
QUERY_TIMEOUT = "QUERY_TIMEOUT"
UNSUPPORTED_PLATFORM = "UNSUPPORTED_PLATFORM"
UNKNOWN_ERROR = "UNKNOWN_ERROR"

ALL_STATUSES = frozenset({
    AVAILABLE,
    ACCESS_DENIED,
    NO_MATCHING_EVENTS,
    CHANNEL_DISABLED,
    CHANNEL_UNAVAILABLE,
    DEPENDENCY_MISSING,
    QUERY_TIMEOUT,
    UNSUPPORTED_PLATFORM,
    UNKNOWN_ERROR,
})

HEALTHY_STATUSES = frozenset({AVAILABLE, NO_MATCHING_EVENTS})

DEFAULT_CHANNELS = {
    "security": "Security",
    "defender": "Microsoft-Windows-Windows Defender/Operational",
    "system": "System",
    "application": "Application",
}


def classify_channel_error(detail: str) -> str:
    """Classify a PowerShell/WinEvent error string into a canonical diagnostic status."""
    text_val = str(detail or "").lower()
    if not text_val:
        return UNKNOWN_ERROR
    if "nomatchingeventsfound" in text_val or "no events were found" in text_val:
        return NO_MATCHING_EVENTS
    if "timed out" in text_val or "timeout" in text_val:
        return QUERY_TIMEOUT
    if "not supported" in text_val or "unsupported platform" in text_val:
        return UNSUPPORTED_PLATFORM
    if "not recognized" in text_val or "filenotfound" in text_val or "dependency" in text_val:
        return DEPENDENCY_MISSING
    if "disabled" in text_val:
        return CHANNEL_DISABLED
    if any(tok in text_val for tok in (
        "unauthorizedaccess", "access is denied", "access denied",
        "loginfo_unavailable", "loginfounavailable", "attempted to perform an unauthorized",
        "privilege is not held", "security exception",
    )):
        return ACCESS_DENIED
    if any(tok in text_val for tok in (
        "lognotfound", "no logs found", "does not exist", "could not be found",
        "channel not found", "there is not an event log",
    )):
        return CHANNEL_UNAVAILABLE
    return UNKNOWN_ERROR


def check_event_log_readers(timeout: float = 8.0, runner=None) -> dict:
    """Check read-only Event Log Readers / Administrators membership without returning usernames or SIDs."""
    if runner is None and os.name != "nt":
        return {"supported": False, "in_event_log_readers": None, "in_administrators": None, "status": UNSUPPORTED_PLATFORM}
    script = """
    $groups = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).Groups | ForEach-Object {
      try { $_.Translate([System.Security.Principal.NTAccount]).Value } catch { '' }
    }
    @{
      in_event_log_readers = [bool]($groups | Where-Object { $_ -like '*Event Log Readers' })
      in_administrators = [bool]($groups | Where-Object { $_ -like '*Administrators' })
    } | ConvertTo-Json -Compress
    """
    exec_fn = runner or subprocess.run
    try:
        proc = exec_fn(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=max(1.0, min(20.0, float(timeout))),
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except FileNotFoundError:
        return {"supported": True, "in_event_log_readers": None, "in_administrators": None, "status": DEPENDENCY_MISSING}
    except subprocess.TimeoutExpired:
        return {"supported": True, "in_event_log_readers": None, "in_administrators": None, "status": QUERY_TIMEOUT}
    except OSError:
        return {"supported": True, "in_event_log_readers": None, "in_administrators": None, "status": UNKNOWN_ERROR}
    if getattr(proc, "returncode", 0) != 0:
        return {"supported": True, "in_event_log_readers": None, "in_administrators": None, "status": UNKNOWN_ERROR}
    try:
        data = json.loads((getattr(proc, "stdout", "") or "").strip() or "{}")
    except ValueError:
        return {"supported": True, "in_event_log_readers": None, "in_administrators": None, "status": UNKNOWN_ERROR}
    return {
        "supported": True,
        "in_event_log_readers": bool(data.get("in_event_log_readers")),
        "in_administrators": bool(data.get("in_administrators")),
        "status": AVAILABLE,
    }


def probe_channel(channel_name: str, timeout: float = 8.0, runner=None) -> str:
    """Perform a read-only accessibility probe for one Windows Event Log channel."""
    if runner is None and os.name != "nt":
        return UNSUPPORTED_PLATFORM
    safe_ch = channel_name.replace("'", "''")
    script = f"""
    $ErrorActionPreference='Stop'
    $ch='{safe_ch}'
    $info=Get-WinEvent -ListLog $ch -ErrorAction Stop
    if (-not $info.IsEnabled) {{ Write-Output 'CHANNEL_DISABLED'; exit 0 }}
    try {{
      $null=Get-WinEvent -LogName $ch -MaxEvents 1 -ErrorAction Stop
      Write-Output 'AVAILABLE'
    }} catch {{
      if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {{
        Write-Output 'NO_MATCHING_EVENTS'
      }} else {{
        throw
      }}
    }}
    """
    exec_fn = runner or subprocess.run
    try:
        proc = exec_fn(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=max(1.0, min(20.0, float(timeout))),
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except FileNotFoundError:
        return DEPENDENCY_MISSING
    except subprocess.TimeoutExpired:
        return QUERY_TIMEOUT
    except OSError:
        return DEPENDENCY_MISSING
    if getattr(proc, "returncode", 0) != 0:
        return classify_channel_error(getattr(proc, "stderr", "") or "")
    out = (getattr(proc, "stdout", "") or "").strip().splitlines()
    last = out[-1].strip().upper() if out else ""
    return last if last in ALL_STATUSES else UNKNOWN_ERROR


def diagnose_all_channels(timeout: float = 8.0, runner=None) -> dict:
    """Return read-only diagnostics across Security, Defender, System, and Application channels."""
    membership = check_event_log_readers(timeout=timeout, runner=runner)
    channels = {
        key: probe_channel(name, timeout=timeout, runner=runner)
        for key, name in DEFAULT_CHANNELS.items()
    }
    coverage = compute_monitoring_coverage(channels)
    return {
        "membership": membership,
        "channels": channels,
        "coverage": coverage,
        "guidance": build_permission_guidance(channels, membership.get("in_event_log_readers")),
    }


def compute_monitoring_coverage(channel_statuses: dict) -> dict:
    """Compute monitoring coverage summary across the 4 Windows channels."""
    total = len(DEFAULT_CHANNELS)
    available = sum(
        1 for key in DEFAULT_CHANNELS
        if (channel_statuses or {}).get(key) in HEALTHY_STATUSES
    )
    pct = round((available / total) * 100) if total else 0
    if available == total:
        overall = "full"
    elif available > 0:
        overall = "partial"
    else:
        overall = "unavailable"
    return {"available": available, "total": total, "percent": pct, "status": overall}


def build_permission_guidance(channel_statuses: dict, in_event_log_readers=None) -> list[dict]:
    """Return administrator-reviewed read-only remediation guidance (never auto-applies changes)."""
    guidance = []
    st = channel_statuses or {}
    if st.get("security") == ACCESS_DENIED:
        note = (
            "The collector account is not a member of 'Event Log Readers'. "
            "Have an administrator review whether least-privilege membership is appropriate, "
            "then sign out and back in so the updated token takes effect."
            if in_event_log_readers is False
            else "Security channel access is denied by ACL or policy. Have an administrator review "
                 "Event Log channel permissions and local/group audit policy before making changes."
        )
        guidance.append({
            "channel": "security",
            "status": ACCESS_DENIED,
            "summary": "Security event log access denied (partial monitoring continues).",
            "action": note,
            "admin_command_example": "Review-only: Add-LocalGroupMember -Group 'Event Log Readers' -Member '<collector-account>' (requires admin approval; sign out/in afterward)",
        })
    for key in ("defender", "system", "application"):
        cur = st.get(key)
        if cur == ACCESS_DENIED:
            guidance.append({
                "channel": key,
                "status": ACCESS_DENIED,
                "summary": f"{key.title()} event log access denied.",
                "action": "Have an administrator review read-only Event Log ACLs or group policies for this channel.",
                "admin_command_example": "",
            })
        elif cur == CHANNEL_DISABLED:
            guidance.append({
                "channel": key,
                "status": CHANNEL_DISABLED,
                "summary": f"{key.title()} event log channel is disabled.",
                "action": "Have an administrator confirm whether this Windows Event Log channel should remain enabled.",
                "admin_command_example": "",
            })
        elif cur == CHANNEL_UNAVAILABLE:
            guidance.append({
                "channel": key,
                "status": CHANNEL_UNAVAILABLE,
                "summary": f"{key.title()} event log channel is unavailable on this host.",
                "action": "Confirm the corresponding Windows component/service is installed on this host.",
                "admin_command_example": "",
            })
        elif cur == QUERY_TIMEOUT:
            guidance.append({
                "channel": key,
                "status": QUERY_TIMEOUT,
                "summary": f"{key.title()} event log query timed out.",
                "action": "Increase AGENT_QUERY_TIMEOUT_SECONDS or reduce AGENT_EVENT_BATCH_SIZE and re-test.",
                "admin_command_example": "",
            })
        elif cur == DEPENDENCY_MISSING:
            guidance.append({
                "channel": key,
                "status": DEPENDENCY_MISSING,
                "summary": f"Required local tooling unavailable for {key} channel.",
                "action": "Verify powershell.exe and Get-WinEvent are available on this Windows host.",
                "admin_command_example": "",
            })
    return guidance
