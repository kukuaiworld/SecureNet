"""Versioned host_telemetry_v1 schema, validation, and configuration (Task 06A/06A.1).

Pure-Python module with zero psutil or Windows-only dependencies so backend
API containers can validate telemetry without installing agent dependencies.

Kept independent from the UNSW-NB15 network-flow ML feature schema.
Never alters ML feature vector dimensions or retrains models.
"""
from datetime import datetime, timezone
import json
import math
import os
import re

SCHEMA_VERSION = "host_telemetry_v1"

_DEVICE_RE = re.compile(r"^[a-f0-9]{12,64}$")
_SAFE_ERROR_RE = re.compile(r"^[A-Za-z0-9_.:/\- ]{1,120}$")
_VALID_HEALTH = frozenset({
    "AVAILABLE",
    "WARMING_UP",
    "PARTIAL",
    "ACCESS_DENIED",
    "UNAVAILABLE",
    "STALE",
    "COLLECTION_ERROR",
})
CORE_HEALTH_COMPONENTS = frozenset({"cpu", "memory", "disk", "network", "process"})
SUPPORTED_HEALTH_COMPONENTS = CORE_HEALTH_COMPONENTS | frozenset({"windows_events"})

_FORBIDDEN_KEYS = frozenset({
    "password", "passwd", "secret", "token", "bridge_token", "credential",
    "commandline", "command_line", "cmdline", "environ", "env_vars",
    "clipboard", "keystroke", "keystrokes", "screenshot", "browser_history",
    "remote_ip", "raddr", "laddr", "packet_payload", "raw_xml", "xml",
    "cookie", "authorization", "private_key", "signing_key",
})

# Default collection & upload intervals (seconds)
DEFAULT_SAMPLE_INTERVAL = 5.0
DEFAULT_PROCESS_INTERVAL = 10.0
DEFAULT_NETWORK_INTERVAL = 10.0
DEFAULT_UPLOAD_INTERVAL = 15.0
DEFAULT_HISTORY_MAX_SAMPLES = 120
DEFAULT_MAX_PAYLOAD_BYTES = 16384


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    val = raw.strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"Invalid boolean for {name}: {raw!r}")


def _env_float(name: str, default: float, minimum: float, maximum: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid float for {name}: {raw!r}") from exc
    if not math.isfinite(val) or not (minimum <= val <= maximum):
        raise ValueError(f"{name} must be a finite number between {minimum} and {maximum}")
    return val


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid integer for {name}: {raw!r}") from exc
    if not (minimum <= val <= maximum):
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return val


def load_host_monitor_config(bridge_max_body_bytes: int = 65536) -> dict:
    """Load and validate host monitoring settings against bridge/payload constraints."""
    cfg = {
        "enabled": _env_bool("HOST_MONITOR_ENABLED", True),
        "sample_interval": _env_float("HOST_SAMPLE_INTERVAL_SECONDS", DEFAULT_SAMPLE_INTERVAL, 1.0, 300.0),
        "upload_interval": _env_float("HOST_UPLOAD_INTERVAL_SECONDS", DEFAULT_UPLOAD_INTERVAL, 5.0, 600.0),
        "process_interval": _env_float("HOST_PROCESS_INTERVAL_SECONDS", DEFAULT_PROCESS_INTERVAL, 2.0, 300.0),
        "network_interval": _env_float("HOST_NETWORK_INTERVAL_SECONDS", DEFAULT_NETWORK_INTERVAL, 2.0, 300.0),
        "history_max_samples": _env_int("HOST_HISTORY_MAX_SAMPLES", DEFAULT_HISTORY_MAX_SAMPLES, 2, 1000),
        "max_payload_bytes": _env_int("HOST_MAX_PAYLOAD_BYTES", DEFAULT_MAX_PAYLOAD_BYTES, 1024, 65536),
    }
    if cfg["upload_interval"] < cfg["sample_interval"]:
        raise ValueError("HOST_UPLOAD_INTERVAL_SECONDS must be >= HOST_SAMPLE_INTERVAL_SECONDS")
    if cfg["max_payload_bytes"] > bridge_max_body_bytes:
        raise ValueError(
            f"HOST_MAX_PAYLOAD_BYTES ({cfg['max_payload_bytes']}) exceeds BRIDGE_MAX_BODY_BYTES ({bridge_max_body_bytes})"
        )
    return cfg


def parse_utc_timestamp(ts: str) -> datetime:
    """Parse an ISO-8601 timestamp, requiring explicit timezone info, normalized to UTC."""
    if not isinstance(ts, str) or not ts.strip():
        raise ValueError("Missing observation timestamp ts")
    raw = ts.strip()
    if len(raw) > 64:
        raise ValueError("Observation timestamp ts too long")
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Invalid ISO timestamp for ts") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("Observation timestamp ts must be timezone-aware")
    return dt.astimezone(timezone.utc)


def compute_data_quality(health: dict) -> str:
    """Return 'complete' only when all core components are present and AVAILABLE."""
    if not isinstance(health, dict):
        return "partial"
    if not CORE_HEALTH_COMPONENTS.issubset(health.keys()):
        return "partial"
    return "complete" if all(v == "AVAILABLE" for v in health.values()) else "partial"


def _validate_structure(obj, path="root", depth=0):
    """Reject non-finite floats, forbidden sensitive keys, excessive nesting, and unbounded containers."""
    if depth > 6:
        raise ValueError(f"Nesting too deep at {path}")
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError(f"Non-finite float at {path}")
    elif isinstance(obj, dict):
        if len(obj) > 32:
            raise ValueError(f"Dictionary too large at {path} (max 32 keys)")
        for k, v in obj.items():
            if not isinstance(k, str) or len(k) > 64:
                raise ValueError(f"Invalid key at {path}")
            if k.strip().lower() in _FORBIDDEN_KEYS:
                raise ValueError(f"Forbidden sensitive field at {path}.{k}")
            _validate_structure(v, f"{path}.{k}", depth + 1)
    elif isinstance(obj, list):
        if len(obj) > 128:
            raise ValueError(f"Array too large at {path} (max 128)")
        for i, v in enumerate(obj):
            _validate_structure(v, f"{path}[{i}]", depth + 1)
    elif isinstance(obj, str):
        if len(obj) > 256:
            raise ValueError(f"String too long at {path}")
    elif obj is None or isinstance(obj, (bool, int)):
        return
    else:
        raise ValueError(f"Unsupported value type at {path}")


def _check_percent(val, name: str):
    if val is None:
        return
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
        raise ValueError(f"Invalid percent for {name}")
    if not (0.0 <= float(val) <= 100.0):
        raise ValueError(f"{name} must be between 0 and 100")


def _check_nonneg(val, name: str):
    if val is None:
        return
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
        raise ValueError(f"Invalid numeric value for {name}")
    if float(val) < 0.0:
        raise ValueError(f"{name} must be non-negative")


def _check_optional_dict(val, name: str):
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise ValueError(f"{name} must be an object or null")
    return val


def validate_host_telemetry(payload: dict, max_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES) -> dict:
    """Validate a host_telemetry_v1 dictionary strictly and normalize ts to UTC."""
    if not isinstance(payload, dict):
        raise ValueError("host telemetry payload must be a dict")
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"Unsupported schema_version: {payload.get('schema_version')!r}")
    dev = payload.get("device_id")
    if not isinstance(dev, str) or not _DEVICE_RE.fullmatch(dev):
        raise ValueError("Invalid device_id")

    dt_utc = parse_utc_timestamp(payload.get("ts"))
    _validate_structure(payload)

    interval = payload.get("sampling_interval_seconds")
    if interval is not None:
        _check_nonneg(interval, "sampling_interval_seconds")
        if float(interval) > 86400.0:
            raise ValueError("sampling_interval_seconds exceeds 86400")

    synthetic = payload.get("synthetic", False)
    if not isinstance(synthetic, bool):
        raise ValueError("synthetic must be a boolean")

    source = payload.get("source", "")
    if not isinstance(source, str) or len(source) > 64:
        raise ValueError("Invalid source")

    cpu = _check_optional_dict(payload.get("cpu"), "cpu")
    _check_percent(cpu.get("percent"), "cpu.percent")
    per_core = cpu.get("per_core")
    if per_core is not None:
        if not isinstance(per_core, list):
            raise ValueError("cpu.per_core must be a list")
        for i, core in enumerate(per_core):
            _check_percent(core, f"cpu.per_core[{i}]")
    _check_nonneg(cpu.get("logical_count"), "cpu.logical_count")
    _check_nonneg(cpu.get("physical_count"), "cpu.physical_count")
    _check_nonneg(cpu.get("frequency_mhz"), "cpu.frequency_mhz")
    times_pct = cpu.get("times_percent")
    if times_pct is not None:
        if not isinstance(times_pct, dict):
            raise ValueError("cpu.times_percent must be an object or null")
        for k, v in times_pct.items():
            _check_percent(v, f"cpu.times_percent.{k}")

    memory = _check_optional_dict(payload.get("memory"), "memory")
    _check_percent(memory.get("percent"), "memory.percent")
    _check_percent(memory.get("swap_percent"), "memory.swap_percent")
    for k in ("total_bytes", "available_bytes", "used_bytes", "swap_total_bytes", "swap_used_bytes"):
        _check_nonneg(memory.get(k), f"memory.{k}")
    used_delta = memory.get("used_delta_bytes")
    if used_delta is not None and (isinstance(used_delta, bool) or not isinstance(used_delta, (int, float)) or not math.isfinite(used_delta)):
        raise ValueError("Invalid numeric value for memory.used_delta_bytes")

    disk = _check_optional_dict(payload.get("disk"), "disk")
    _check_percent(disk.get("percent"), "disk.percent")
    for k in ("total_bytes", "free_bytes", "used_bytes", "read_bytes_per_sec", "write_bytes_per_sec", "read_ops_per_sec", "write_ops_per_sec"):
        _check_nonneg(disk.get(k), f"disk.{k}")

    net_io = _check_optional_dict(payload.get("network_io"), "network_io")
    for k in ("bytes_sent_per_sec", "bytes_recv_per_sec", "packets_sent_per_sec", "packets_recv_per_sec", "errin", "errout", "dropin", "dropout"):
        _check_nonneg(net_io.get(k), f"network_io.{k}")

    net = _check_optional_dict(payload.get("network"), "network")
    for k in ("active_count", "established_count", "listening_count", "observed_new_count",
              "observed_closed_count", "avg_observed_duration_seconds", "local_count",
              "external_count", "unique_destinations", "unique_remote_ports", "trend_samples"):
        _check_nonneg(net.get(k), f"network.{k}")

    proc = _check_optional_dict(payload.get("process"), "process")
    for k in ("active_count", "new_count", "terminated_count", "short_lived_count",
              "total_threads", "missing_parent_count", "avg_lifetime_seconds",
              "access_denied_count", "vanished_count"):
        _check_nonneg(proc.get(k), f"process.{k}")
    td = proc.get("thread_delta")
    if td is not None and (isinstance(td, bool) or not isinstance(td, int)):
        raise ValueError("Invalid integer for process.thread_delta")

    system = _check_optional_dict(payload.get("system"), "system")
    for k in ("boot_time", "uptime_seconds", "active_processes"):
        _check_nonneg(system.get(k), f"system.{k}")

    overhead = _check_optional_dict(payload.get("agent_overhead"), "agent_overhead")
    for k in ("cpu_percent", "memory_rss_bytes", "thread_count", "collection_ms"):
        _check_nonneg(overhead.get(k), f"agent_overhead.{k}")

    health = payload.get("health")
    if not isinstance(health, dict):
        raise ValueError("health must be a dict")
    for comp, st in health.items():
        if comp not in SUPPORTED_HEALTH_COMPONENTS:
            raise ValueError(f"Unsupported health component: {comp!r}")
        if st not in _VALID_HEALTH:
            raise ValueError(f"Invalid health status {st!r} for {comp}")

    errors = payload.get("errors", [])
    if not isinstance(errors, list) or len(errors) > 16:
        raise ValueError("errors must be a list with at most 16 items")
    for err in errors:
        if not isinstance(err, str) or not _SAFE_ERROR_RE.fullmatch(err):
            raise ValueError("Invalid error entry in host telemetry")

    normalized = dict(payload)
    normalized["ts"] = dt_utc.isoformat()
    normalized["data_quality"] = compute_data_quality(health)
    normalized["synthetic"] = synthetic

    encoded = json.dumps(normalized, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(encoded) > max_bytes:
        raise ValueError(f"host telemetry payload exceeds {max_bytes} bytes ({len(encoded)} bytes)")
    return normalized


def build_host_telemetry(
    device_id: str,
    host_sample: dict,
    process_sample: dict | None = None,
    network_sample: dict | None = None,
    *,
    windows_channel_health: dict[str, str] | None = None,
    synthetic: bool = False,
    source: str = "sentinel-windows-host-monitor",
    max_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
) -> dict:
    """Assemble and validate a versioned host_telemetry_v1 snapshot."""
    health = dict(host_sample.get("health") or {})
    errors = list(host_sample.get("errors") or [])

    if process_sample is not None:
        health["process"] = process_sample.get("status", "UNAVAILABLE")
        errors.extend(process_sample.get("errors") or [])
    if network_sample is not None:
        # Combine IO + connection status conservatively
        io_st = health.get("network", "UNAVAILABLE")
        conn_st = network_sample.get("status", "UNAVAILABLE")
        if io_st == "AVAILABLE" and conn_st == "AVAILABLE":
            health["network"] = "AVAILABLE"
        elif "ACCESS_DENIED" in (io_st, conn_st):
            health["network"] = "ACCESS_DENIED"
        elif io_st in ("AVAILABLE", "WARMING_UP") or conn_st in ("AVAILABLE", "WARMING_UP"):
            health["network"] = "PARTIAL"
        errors.extend(network_sample.get("errors") or [])
    if windows_channel_health is not None:
        sec_st = windows_channel_health.get("security")
        if sec_st == "ACCESS_DENIED":
            health["windows_events"] = "ACCESS_DENIED"
        elif any(v in ("AVAILABLE", "NO_MATCHING_EVENTS") for v in windows_channel_health.values()):
            health["windows_events"] = "PARTIAL" if sec_st not in ("AVAILABLE", "NO_MATCHING_EVENTS") else "AVAILABLE"
        else:
            health["windows_events"] = "UNAVAILABLE"

    safe_errors = [
        str(e)[:120] for e in errors
        if isinstance(e, str) and _SAFE_ERROR_RE.fullmatch(str(e)[:120])
    ][:16]

    payload = {
        "schema_version": SCHEMA_VERSION,
        "device_id": str(device_id),
        "ts": host_sample.get("ts") or datetime.now(timezone.utc).isoformat(),
        "sampling_interval_seconds": host_sample.get("interval_seconds"),
        "cpu": host_sample.get("cpu") or {},
        "memory": host_sample.get("memory") or {},
        "disk": host_sample.get("disk") or {},
        "network_io": host_sample.get("network_io") or {},
        "network": network_sample,
        "process": process_sample,
        "system": host_sample.get("system") or {},
        "agent_overhead": host_sample.get("agent_overhead") or {},
        "health": health,
        "errors": safe_errors,
        "data_quality": compute_data_quality(health),
        "source": str(source)[:64],
        "synthetic": bool(synthetic),
    }
    return validate_host_telemetry(payload, max_bytes=max_bytes)
