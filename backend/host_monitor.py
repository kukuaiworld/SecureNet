"""Modular, non-blocking host resource monitoring engine (Task 06A).

Collects CPU, memory, disk, network I/O, system uptime, and agent overhead
using psutil and monotonic clocks for rate calculations.

Privacy & safety:
- Never collects passwords, tokens, keystrokes, clipboard, or file contents.
- Never reports unavailable metrics as zero; uses None and typed health states.
- Bounded in-memory history deque.
- Handles counter resets, sleep/resume, restart, and permission errors.
"""
from collections import deque
from datetime import datetime, timezone
import math
import os
import time

import psutil

# Canonical collection health states
STATUS_AVAILABLE = "AVAILABLE"
STATUS_WARMING_UP = "WARMING_UP"
STATUS_PARTIAL = "PARTIAL"
STATUS_ACCESS_DENIED = "ACCESS_DENIED"
STATUS_UNAVAILABLE = "UNAVAILABLE"
STATUS_STALE = "STALE"
STATUS_ERROR = "COLLECTION_ERROR"

# Maximum clock jump / sleep gap multiplier before resetting rate baselines
_MAX_GAP_MULTIPLIER = 6.0
_MIN_GAP_SECONDS = 0.05


def _safe_float(value, minimum=None, maximum=None, digits=2):
    """Return rounded finite float within bounds, or None if invalid/unavailable."""
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num):
        return None
    if minimum is not None and num < minimum:
        return None
    if maximum is not None and num > maximum:
        return None
    return round(num, digits) if digits is not None else num


def _safe_int(value, minimum=0):
    if value is None or isinstance(value, bool):
        return None
    try:
        num = int(value)
    except (TypeError, ValueError):
        return None
    if minimum is not None and num < minimum:
        return None
    return num


def _counter_rate(current, previous, dt: float):
    """Compute per-second rate from monotonic counters; return None on reset or invalid dt."""
    if current is None or previous is None or dt is None or dt < _MIN_GAP_SECONDS:
        return None
    if current < previous:
        # Counter wrapped or system restarted
        return None
    return _safe_float((current - previous) / dt, minimum=0.0, digits=2)


def _disk_root() -> str:
    if os.name == "nt":
        drive = os.environ.get("SystemDrive") or "C:"
        return drive if drive.endswith("\\") else drive + "\\"
    return "/"


class HostMonitor:
    """Non-blocking, bounded-memory host resource collector."""

    def __init__(
        self,
        history_max_samples: int = 120,
        sample_interval: float = 5.0,
        psutil_mod=None,
        mono_clock=None,
        wall_clock=None,
        disk_path: str | None = None,
    ):
        self.psutil = psutil_mod or psutil
        self.mono_clock = mono_clock or time.monotonic
        self.wall_clock = wall_clock or time.time
        self.sample_interval = max(1.0, float(sample_interval))
        self.history_max_samples = max(2, min(1000, int(history_max_samples)))
        self.disk_path = disk_path or _disk_root()

        self._history = deque(maxlen=self.history_max_samples)
        self._last_mono = None
        self._last_boot_time = None
        self._last_disk_io = None
        self._last_net_io = None
        self._last_mem_used = None
        self._primed_cpu = False
        self._sample_count = 0
        self._error_count = 0
        try:
            self._proc = self.psutil.Process(os.getpid())
        except Exception:
            self._proc = None

    def _prime_cpu(self):
        if self._primed_cpu:
            return
        try:
            self.psutil.cpu_percent(interval=None)
            self.psutil.cpu_percent(interval=None, percpu=True)
            if self._proc is not None:
                self._proc.cpu_percent(interval=None)
        except Exception:
            pass
        self._primed_cpu = True

    def _reset_rate_baselines(self):
        self._last_disk_io = None
        self._last_net_io = None
        self._last_mem_used = None

    def _collect_cpu(self, errors: list[str], health: dict):
        data = {
            "percent": None,
            "per_core": [],
            "logical_count": None,
            "physical_count": None,
            "frequency_mhz": None,
            "times_percent": None,
        }
        try:
            if not self._primed_cpu:
                self._prime_cpu()
                health["cpu"] = STATUS_WARMING_UP
            else:
                overall = _safe_float(self.psutil.cpu_percent(interval=None), 0.0, 100.0)
                data["percent"] = overall
                try:
                    cores = self.psutil.cpu_percent(interval=None, percpu=True)
                    if isinstance(cores, (list, tuple)):
                        data["per_core"] = [
                            v for v in (_safe_float(c, 0.0, 100.0) for c in cores[:128])
                            if v is not None
                        ]
                except Exception:
                    pass
                health["cpu"] = STATUS_AVAILABLE if overall is not None else STATUS_PARTIAL
        except getattr(self.psutil, "AccessDenied", PermissionError):
            health["cpu"] = STATUS_ACCESS_DENIED
            errors.append("cpu:access_denied")
        except Exception:
            health["cpu"] = STATUS_ERROR
            errors.append("cpu:collection_error")

        try:
            data["logical_count"] = _safe_int(self.psutil.cpu_count(logical=True), 1)
            data["physical_count"] = _safe_int(self.psutil.cpu_count(logical=False), 1)
        except Exception:
            pass

        try:
            freq = self.psutil.cpu_freq()
            if freq is not None:
                data["frequency_mhz"] = _safe_float(getattr(freq, "current", None), 0.0, 100000.0, digits=1)
        except Exception:
            pass

        try:
            times = self.psutil.cpu_times_percent(interval=None)
            if times is not None and self._sample_count > 0:
                tp = {}
                for field in ("user", "system", "idle", "iowait", "interrupt", "dpc"):
                    if hasattr(times, field):
                        val = _safe_float(getattr(times, field), 0.0, 100.0)
                        if val is not None:
                            tp[field] = val
                if tp:
                    data["times_percent"] = tp
        except Exception:
            pass

        return data

    def _collect_memory(self, errors: list[str], health: dict):
        data = {
            "total_bytes": None,
            "available_bytes": None,
            "used_bytes": None,
            "percent": None,
            "used_delta_bytes": None,
            "swap_total_bytes": None,
            "swap_used_bytes": None,
            "swap_percent": None,
        }
        try:
            vm = self.psutil.virtual_memory()
            data["total_bytes"] = _safe_int(getattr(vm, "total", None), 0)
            data["available_bytes"] = _safe_int(getattr(vm, "available", None), 0)
            used = _safe_int(getattr(vm, "used", None), 0)
            data["used_bytes"] = used
            data["percent"] = _safe_float(getattr(vm, "percent", None), 0.0, 100.0)
            if used is not None and self._last_mem_used is not None:
                data["used_delta_bytes"] = int(used - self._last_mem_used)
            self._last_mem_used = used
            health["memory"] = STATUS_AVAILABLE if data["percent"] is not None else STATUS_PARTIAL
        except getattr(self.psutil, "AccessDenied", PermissionError):
            health["memory"] = STATUS_ACCESS_DENIED
            errors.append("memory:access_denied")
        except Exception:
            health["memory"] = STATUS_ERROR
            errors.append("memory:collection_error")

        try:
            sw = self.psutil.swap_memory()
            data["swap_total_bytes"] = _safe_int(getattr(sw, "total", None), 0)
            data["swap_used_bytes"] = _safe_int(getattr(sw, "used", None), 0)
            data["swap_percent"] = _safe_float(getattr(sw, "percent", None), 0.0, 100.0)
        except Exception:
            pass

        return data

    def _collect_disk(self, dt, errors: list[str], health: dict):
        data = {
            "total_bytes": None,
            "free_bytes": None,
            "used_bytes": None,
            "percent": None,
            "read_bytes_per_sec": None,
            "write_bytes_per_sec": None,
            "read_ops_per_sec": None,
            "write_ops_per_sec": None,
        }
        has_usage = False
        try:
            du = self.psutil.disk_usage(self.disk_path)
            data["total_bytes"] = _safe_int(getattr(du, "total", None), 0)
            data["free_bytes"] = _safe_int(getattr(du, "free", None), 0)
            data["used_bytes"] = _safe_int(getattr(du, "used", None), 0)
            data["percent"] = _safe_float(getattr(du, "percent", None), 0.0, 100.0)
            has_usage = data["percent"] is not None
        except getattr(self.psutil, "AccessDenied", PermissionError):
            errors.append("disk_usage:access_denied")
        except Exception:
            errors.append("disk_usage:collection_error")

        has_io = False
        try:
            dio = self.psutil.disk_io_counters()
            if dio is not None:
                if self._last_disk_io is not None and dt is not None:
                    data["read_bytes_per_sec"] = _counter_rate(dio.read_bytes, self._last_disk_io.read_bytes, dt)
                    data["write_bytes_per_sec"] = _counter_rate(dio.write_bytes, self._last_disk_io.write_bytes, dt)
                    data["read_ops_per_sec"] = _counter_rate(dio.read_count, self._last_disk_io.read_count, dt)
                    data["write_ops_per_sec"] = _counter_rate(dio.write_count, self._last_disk_io.write_count, dt)
                    has_io = data["read_bytes_per_sec"] is not None
                self._last_disk_io = dio
        except getattr(self.psutil, "AccessDenied", PermissionError):
            errors.append("disk_io:access_denied")
        except Exception:
            errors.append("disk_io:collection_error")

        if has_usage and has_io:
            health["disk"] = STATUS_AVAILABLE
        elif has_usage and self._last_disk_io is not None and dt is None:
            health["disk"] = STATUS_WARMING_UP
        elif has_usage or has_io:
            health["disk"] = STATUS_PARTIAL
        else:
            health["disk"] = STATUS_UNAVAILABLE

        return data

    def _collect_network_io(self, dt, errors: list[str], health: dict):
        data = {
            "bytes_sent_per_sec": None,
            "bytes_recv_per_sec": None,
            "packets_sent_per_sec": None,
            "packets_recv_per_sec": None,
            "errin": None,
            "errout": None,
            "dropin": None,
            "dropout": None,
        }
        try:
            nio = self.psutil.net_io_counters()
            if nio is None:
                health["network"] = STATUS_UNAVAILABLE
                return data
            data["errin"] = _safe_int(getattr(nio, "errin", None), 0)
            data["errout"] = _safe_int(getattr(nio, "errout", None), 0)
            data["dropin"] = _safe_int(getattr(nio, "dropin", None), 0)
            data["dropout"] = _safe_int(getattr(nio, "dropout", None), 0)
            if self._last_net_io is not None and dt is not None:
                data["bytes_sent_per_sec"] = _counter_rate(nio.bytes_sent, self._last_net_io.bytes_sent, dt)
                data["bytes_recv_per_sec"] = _counter_rate(nio.bytes_recv, self._last_net_io.bytes_recv, dt)
                data["packets_sent_per_sec"] = _counter_rate(nio.packets_sent, self._last_net_io.packets_sent, dt)
                data["packets_recv_per_sec"] = _counter_rate(nio.packets_recv, self._last_net_io.packets_recv, dt)
                if data["bytes_sent_per_sec"] is not None or data["bytes_recv_per_sec"] is not None:
                    health["network"] = STATUS_AVAILABLE
                else:
                    health["network"] = STATUS_PARTIAL
            else:
                health["network"] = STATUS_WARMING_UP
            self._last_net_io = nio
        except getattr(self.psutil, "AccessDenied", PermissionError):
            health["network"] = STATUS_ACCESS_DENIED
            errors.append("network_io:access_denied")
        except Exception:
            health["network"] = STATUS_ERROR
            errors.append("network_io:collection_error")
        return data

    def _collect_system(self, wall_ts: float):
        boot_time = None
        uptime = None
        try:
            boot_time = _safe_float(self.psutil.boot_time(), 0.0, wall_ts + 60.0, digits=1)
            if boot_time is not None:
                uptime = _safe_float(max(0.0, wall_ts - boot_time), 0.0, digits=1)
        except Exception:
            pass

        active_procs = None
        try:
            active_procs = len(self.psutil.pids())
        except Exception:
            pass

        agent_cpu = None
        agent_mem_bytes = None
        agent_threads = None
        if self._proc is not None:
            try:
                if self._sample_count > 0:
                    agent_cpu = _safe_float(self._proc.cpu_percent(interval=None), 0.0, 10000.0)
                mem_info = self._proc.memory_info()
                agent_mem_bytes = _safe_int(getattr(mem_info, "rss", None), 0)
                agent_threads = _safe_int(self._proc.num_threads(), 1)
            except Exception:
                pass

        return (
            {
                "boot_time": boot_time,
                "uptime_seconds": uptime,
                "active_processes": active_procs,
            },
            {
                "cpu_percent": agent_cpu,
                "memory_rss_bytes": agent_mem_bytes,
                "thread_count": agent_threads,
            },
        )

    def sample(self) -> dict:
        """Collect one non-blocking host telemetry sample."""
        t0 = self.mono_clock()
        wall_ts = float(self.wall_clock())
        dt = None
        restarted = False
        if self._last_mono is not None:
            gap = t0 - self._last_mono
            if gap <= 0 or gap > max(60.0, self.sample_interval * _MAX_GAP_MULTIPLIER):
                # Clock reset or system sleep/resume — discard rate baselines for this tick
                self._reset_rate_baselines()
            else:
                dt = gap

        errors: list[str] = []
        health: dict[str, str] = {}

        system, overhead = self._collect_system(wall_ts)
        boot_time = system["boot_time"]
        if boot_time is not None and self._last_boot_time is not None and abs(boot_time - self._last_boot_time) > 5.0:
            self._reset_rate_baselines()
            dt = None
            restarted = True
        if boot_time is not None:
            self._last_boot_time = boot_time

        cpu = self._collect_cpu(errors, health)
        memory = self._collect_memory(errors, health)
        disk = self._collect_disk(dt, errors, health)
        network_io = self._collect_network_io(dt, errors, health)

        self._last_mono = t0
        self._sample_count += 1
        self._error_count += len(errors)

        duration_ms = _safe_float((self.mono_clock() - t0) * 1000.0, 0.0, digits=2)
        if duration_ms is not None:
            overhead["collection_ms"] = duration_ms

        snap = {
            "ts": datetime.fromtimestamp(wall_ts, tz=timezone.utc).isoformat(),
            "wall_ts": wall_ts,
            "interval_seconds": _safe_float(dt, 0.0, digits=3) if dt is not None else None,
            "restarted": restarted,
            "cpu": cpu,
            "memory": memory,
            "disk": disk,
            "network_io": network_io,
            "system": system,
            "agent_overhead": overhead,
            "health": health,
            "errors": errors[:16],
        }
        self._history.append({
            "ts": snap["ts"],
            "cpu_percent": cpu["percent"],
            "memory_percent": memory["percent"],
            "disk_percent": disk["percent"],
            "net_sent_bps": network_io["bytes_sent_per_sec"],
            "net_recv_bps": network_io["bytes_recv_per_sec"],
        })
        return snap

    def history(self, limit: int = 20) -> list[dict]:
        """Return bounded recent summary points for trend visualization."""
        n = max(1, min(self.history_max_samples, int(limit)))
        items = list(self._history)
        return items[-n:]

    @property
    def sample_count(self) -> int:
        return self._sample_count

    @property
    def error_count(self) -> int:
        return self._error_count
