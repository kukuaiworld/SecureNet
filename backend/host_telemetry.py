"""Versioned host_telemetry_v1 schema, validation, and configuration (Task 06A).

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
_VALID_HEALTH = frozenset({
    "AVAILABLE",
    "WARMING_UP",
    "PARTIAL",
    "ACCESS_DENIED",
    "UNAVAILABLE",
    "STALE",
    "COLLECTION_ERROR",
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


def _reject_non_finite(obj, path="root"):
    """Raise ValueError if payload contains NaN or Infinity anywhere."""
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError(f"Non-finite float at {path}")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _reject_non_finite(v, f"{path}.{k}")
    elif isinstance(obj, list):
        if len(obj) > 128:
            raise ValueError(f"Array too large at {path} (max 128)")
        for i, v in enumerate(obj):
            _reject_non_finite(v, f"{path}[{i}]")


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


def validate_host_telemetry(payload: dict, max_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES) -> dict:
    """Validate a host_telemetry_v1 dictionary strictly."""
    if not isinstance(payload, dict):
        raise ValueError("host telemetry payload must be a dict")
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"Unsupported schema_version: {payload.get('schema_version')!r}")
    dev = payload.get("device_id")
    if not isinstance(dev, str) or not _DEVICE_RE.fullmatch(dev):
        raise ValueError("Invalid device_id")
    ts = payload.get("ts")
    if not isinstance(ts, str) or not ts.strip():
        raise ValueError("Missing observation timestamp ts")
    # Ensure valid ISO timestamp
    try:
        datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Invalid ISO timestamp for ts") from exc

    _reject_non_finite(payload)

    cpu = payload.get("cpu") or {}
    if isinstance(cpu, dict):
        _check_percent(cpu.get("percent"), "cpu.percent")
        for i, core in enumerate(cpu.get("per_core") or []):
            _check_percent(core, f"cpu.per_core[{i}]")
        _check_nonneg(cpu.get("frequency_mhz"), "cpu.frequency_mhz")

    memory = payload.get("memory") or {}
    if isinstance(memory, dict):
        _check_percent(memory.get("percent"), "memory.percent")
        _check_percent(memory.get("swap_percent"), "memory.swap_percent")
        for k in ("total_bytes", "available_bytes", "used_bytes", "swap_total_bytes", "swap_used_bytes"):
            _check_nonneg(memory.get(k), f"memory.{k}")

    disk = payload.get("disk") or {}
    if isinstance(disk, dict):
        _check_percent(disk.get("percent"), "disk.percent")
        for k in ("total_bytes", "free_bytes", "used_bytes", "read_bytes_per_sec", "write_bytes_per_sec", "read_ops_per_sec", "write_ops_per_sec"):
            _check_nonneg(disk.get(k), f"disk.{k}")

    net = payload.get("network_io") or {}
    if isinstance(net, dict):
        for k in ("bytes_sent_per_sec", "bytes_recv_per_sec", "packets_sent_per_sec", "packets_recv_per_sec", "errin", "errout", "dropin", "dropout"):
            _check_nonneg(net.get(k), f"network_io.{k}")

    health = payload.get("health") or {}
    if not isinstance(health, dict):
        raise ValueError("health must be a dict")
    for comp, st in health.items():
        if st not in _VALID_HEALTH:
            raise ValueError(f"Invalid health status {st!r} for {comp}")

    encoded = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(encoded) > max_bytes:
        raise ValueError(f"host telemetry payload exceeds {max_bytes} bytes ({len(encoded)} bytes)")
    return payload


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
        "errors": errors[:16],
        "data_quality": "complete" if all(v == "AVAILABLE" for v in health.values()) else "partial",
        "source": str(source)[:64],
        "synthetic": bool(synthetic),
    }
    return validate_host_telemetry(payload, max_bytes=max_bytes)
