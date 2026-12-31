"""Passive, privacy-preserving process lifecycle monitor (Task 06A).

Tracks observed process creations, terminations, short-lived processes,
coarse process categories, parent-child category summaries, and aggregate
CPU/memory/thread metrics using (pid, create_time) to handle PID reuse safely.

Privacy guarantees:
- Never collects command-line arguments, environment variables, passwords,
  tokens, keystrokes, clipboard, screenshots, or process memory contents.
- Never terminates, suspends, or modifies any process.
- Uses coarse process categories and pseudonymous references only.

Known limitation:
- Sampled polling cannot observe processes that both start and exit completely
  between two consecutive sampling intervals.
"""
import math
import time

import psutil

STATUS_AVAILABLE = "AVAILABLE"
STATUS_WARMING_UP = "WARMING_UP"
STATUS_PARTIAL = "PARTIAL"
STATUS_ACCESS_DENIED = "ACCESS_DENIED"
STATUS_ERROR = "COLLECTION_ERROR"

# Coarse category keywords (matched on lowercase executable basename only)
_CATEGORY_RULES = (
    ("system", (
        "system", "svchost", "csrss", "lsass", "wininit", "winlogon", "smss",
        "services", "dwm", "explorer", "ntoskrnl", "registry", "idle", "spoolsv",
        "conhost", "fontdrvhost", "sihost", "ctfmon", "taskhostw", "runtimebroker",
    )),
    ("security", (
        "msmpeng", "nissrv", "securityhealth", "defender", "antivirus",
        "sentinel", "edr", "firewall", "smartscreen", "wscsvc",
    )),
    ("browser", (
        "chrome", "msedge", "firefox", "brave", "opera", "safari", "vivaldi", "edge",
    )),
    ("shell", (
        "powershell", "pwsh", "cmd", "bash", "sh", "zsh", "wsl", "windowsterminal",
    )),
    ("dev_tool", (
        "python", "node", "code", "git", "docker", "java", "go", "rustc", "cargo",
        "devenv", "pytest", "npm", "pip", "dotnet", "msbuild", "clang", "gcc",
    )),
    ("network", (
        "curl", "wget", "ssh", "scp", "sftp", "rdp", "mstsc", "nginx", "apache",
        "caddy", "vpn", "wireguard", "tailscale",
    )),
    ("service", (
        "postgres", "mysqld", "mongod", "redis", "sqlite", "sqlservr", "w3wp",
    )),
)

VALID_CATEGORIES = frozenset(
    {name for name, _ in _CATEGORY_RULES} | {"other"}
)


def classify_process_name(name: str | None) -> str:
    """Map an executable basename into a coarse privacy-safe category."""
    if not name:
        return "other"
    base = str(name).strip().lower()
    for ext in (".exe", ".com", ".bat", ".cmd", ".ps1"):
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    for category, tokens in _CATEGORY_RULES:
        if any(base == tok or base.startswith(tok) for tok in tokens):
            return category
    return "other"


class ProcessMonitor:
    """Bounded, passive process lifecycle monitor using (pid, create_time) identity."""

    def __init__(
        self,
        short_lived_seconds: float = 30.0,
        max_tracked: int = 2048,
        psutil_mod=None,
        wall_clock=None,
    ):
        self.psutil = psutil_mod or psutil
        self.wall_clock = wall_clock or time.time
        self.short_lived_seconds = max(1.0, float(short_lived_seconds))
        self.max_tracked = max(32, min(10000, int(max_tracked)))
        self._known: dict[tuple[int, int], dict] = {}
        self._proc_cache: dict[tuple[int, int], object] = {}
        self._last_total_threads: int | None = None
        self._initialized = False
        self._last_boot_time: float | None = None

    def _safe_boot_time(self):
        try:
            bt = self.psutil.boot_time()
            return float(bt) if bt is not None else None
        except Exception:
            return None

    def sample(self) -> dict:
        """Perform one passive, privacy-preserving process snapshot."""
        now_ts = float(self.wall_clock())
        boot_time = self._safe_boot_time()
        restarted = False
        if boot_time is not None and self._last_boot_time is not None and abs(boot_time - self._last_boot_time) > 5.0:
            self._known.clear()
            self._initialized = False
            self._last_total_threads = None
            restarted = True
        if boot_time is not None:
            self._last_boot_time = boot_time

        current: dict[tuple[int, int], dict] = {}
        category_counts: dict[str, int] = {}
        category_cpu: dict[str, float] = {}
        category_mem: dict[str, int] = {}
        parent_child_pairs: dict[str, int] = {}
        total_threads = 0
        access_denied_count = 0
        vanished_count = 0
        missing_parent_count = 0
        errors: list[str] = []

        # Reuse cached Process handles with oneshot() for significantly lower Windows syscall overhead.
        try:
            pids = self.psutil.pids() if hasattr(self.psutil, "pids") else None
        except Exception:
            pids = None

        pid_to_cat: dict[int, str] = {}
        new_proc_cache: dict[tuple[int, int], object] = {}
        if pids is not None and hasattr(self.psutil, "Process"):
            pid_cache_by_pid = {k[0]: (k, v) for k, v in self._proc_cache.items()}
            iterable = pids[: self.max_tracked]
            for pid in iterable:
                if len(current) >= self.max_tracked:
                    break
                try:
                    cached_entry = pid_cache_by_pid.get(int(pid))
                    proc = cached_entry[1] if cached_entry is not None else self.psutil.Process(int(pid))
                    cm = proc.oneshot() if hasattr(proc, "oneshot") else None
                    if cm is not None:
                        cm.__enter__()
                    try:
                        ct_raw = proc.create_time()
                        ct_key = int(round(float(ct_raw) * 1000)) if ct_raw is not None else 0
                        key = (int(pid), ct_key)
                        if cached_entry is not None and cached_entry[0] != key:
                            # PID reused — instantiate fresh handle so cpu_percent baseline resets cleanly
                            proc = self.psutil.Process(int(pid))
                            if hasattr(proc, "oneshot"):
                                if cm is not None:
                                    cm.__exit__(None, None, None)
                                cm = proc.oneshot()
                                cm.__enter__()
                        name = proc.name()
                        ppid = proc.ppid()
                        threads = proc.num_threads()
                        mem_info = proc.memory_info()
                        cpu_val = proc.cpu_percent(interval=None)
                    finally:
                        if cm is not None:
                            cm.__exit__(None, None, None)
                    cat = classify_process_name(name)
                    rss = int(getattr(mem_info, "rss", 0) or 0) if mem_info is not None else 0
                    # Exclude Windows System Idle Process (PID 0) from active workload CPU aggregation
                    is_idle = (int(pid) == 0) or str(name or "").strip().lower() in ("system idle process", "idle")
                    cpu_f = (
                        0.0
                        if is_idle
                        else (
                            float(cpu_val)
                            if isinstance(cpu_val, (int, float))
                            and not isinstance(cpu_val, bool)
                            and math.isfinite(cpu_val)
                            and cpu_val >= 0
                            else 0.0
                        )
                    )
                    new_proc_cache[key] = proc
                    current[key] = {
                        "pid": int(pid),
                        "ppid": int(ppid) if isinstance(ppid, int) else None,
                        "cat": cat,
                        "seen_ts": self._known[key]["seen_ts"] if key in self._known else now_ts,
                        "create_ts": float(ct_raw) if ct_raw is not None else now_ts,
                    }
                    pid_to_cat[int(pid)] = cat
                    category_counts[cat] = category_counts.get(cat, 0) + 1
                    category_cpu[cat] = round(category_cpu.get(cat, 0.0) + cpu_f, 2)
                    category_mem[cat] = category_mem.get(cat, 0) + max(0, rss)
                    if isinstance(threads, int) and threads > 0:
                        total_threads += threads
                except getattr(self.psutil, "AccessDenied", PermissionError):
                    access_denied_count += 1
                except getattr(self.psutil, "NoSuchProcess", LookupError):
                    vanished_count += 1
                except Exception:
                    vanished_count += 1
            self._proc_cache = new_proc_cache
        else:
            # Fallback for fake psutil implementations exposing only process_iter()
            try:
                iterator = self.psutil.process_iter(
                    attrs=["pid", "ppid", "name", "create_time", "num_threads", "memory_info", "cpu_percent"]
                )
            except Exception:
                return {
                    "status": STATUS_ERROR,
                    "active_count": None,
                    "new_count": None,
                    "terminated_count": None,
                    "short_lived_count": None,
                    "total_threads": None,
                    "thread_delta": None,
                    "categories": {},
                    "category_cpu_percent": {},
                    "category_memory_bytes": {},
                    "parent_child_summary": {},
                    "avg_lifetime_seconds": None,
                    "access_denied_count": 0,
                    "vanished_count": 0,
                    "restarted": restarted,
                    "errors": ["process_iter:failed"],
                }
            for proc in iterator:
                if len(current) >= self.max_tracked:
                    break
                try:
                    info = proc.info
                    pid = int(info["pid"])
                    ct_raw = info.get("create_time")
                    ct_key = int(round(float(ct_raw) * 1000)) if ct_raw is not None else 0
                    key = (pid, ct_key)
                    cat = classify_process_name(info.get("name"))
                    ppid = info.get("ppid")
                    threads = info.get("num_threads")
                    mem_info = info.get("memory_info")
                    rss = int(getattr(mem_info, "rss", 0) or 0) if mem_info is not None else 0
                    cpu_val = info.get("cpu_percent")
                    cpu_f = float(cpu_val) if isinstance(cpu_val, (int, float)) and not isinstance(cpu_val, bool) and math.isfinite(cpu_val) and cpu_val >= 0 else 0.0

                    current[key] = {
                        "pid": pid,
                        "ppid": int(ppid) if isinstance(ppid, int) else None,
                        "cat": cat,
                        "seen_ts": self._known[key]["seen_ts"] if key in self._known else now_ts,
                        "create_ts": float(ct_raw) if ct_raw is not None else now_ts,
                    }
                    pid_to_cat[pid] = cat
                    category_counts[cat] = category_counts.get(cat, 0) + 1
                    category_cpu[cat] = round(category_cpu.get(cat, 0.0) + cpu_f, 2)
                    category_mem[cat] = category_mem.get(cat, 0) + max(0, rss)
                    if isinstance(threads, int) and threads > 0:
                        total_threads += threads
                except getattr(self.psutil, "AccessDenied", PermissionError):
                    access_denied_count += 1
                except getattr(self.psutil, "NoSuchProcess", LookupError):
                    vanished_count += 1
                except Exception:
                    vanished_count += 1

        # Build coarse parent-child category summary (bounded to top 12)
        for entry in current.values():
            ppid = entry["ppid"]
            if ppid is None or ppid <= 0:
                continue
            parent_cat = pid_to_cat.get(ppid)
            if parent_cat is None:
                missing_parent_count += 1
                continue
            pair = f"{parent_cat}->{entry['cat']}"
            parent_child_pairs[pair] = parent_child_pairs.get(pair, 0) + 1

        top_pairs = dict(
            sorted(parent_child_pairs.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
        )

        if self._initialized:
            new_keys = current.keys() - self._known.keys()
            gone_keys = self._known.keys() - current.keys()
            new_count = len(new_keys)
            terminated_count = len(gone_keys)
            short_lived = 0
            for k in gone_keys:
                rec = self._known[k]
                age = max(0.0, now_ts - rec["seen_ts"])
                if age <= self.short_lived_seconds:
                    short_lived += 1
            thread_delta = (total_threads - self._last_total_threads) if self._last_total_threads is not None else None
            status = STATUS_PARTIAL if access_denied_count > 0 and not current else STATUS_AVAILABLE
        else:
            new_count = None
            terminated_count = None
            short_lived = None
            thread_delta = None
            status = STATUS_WARMING_UP
            self._initialized = True

        # Average observed lifetime for currently active processes (bounded)
        if current:
            lifetimes = [max(0.0, now_ts - e["create_ts"]) for e in current.values()]
            avg_lifetime = round(sum(lifetimes) / len(lifetimes), 1)
        else:
            avg_lifetime = None

        self._known = current
        self._last_total_threads = total_threads

        if access_denied_count > 0 and not current:
            status = STATUS_ACCESS_DENIED
            errors.append("process:access_denied")

        return {
            "status": status,
            "active_count": len(current),
            "new_count": new_count,
            "terminated_count": terminated_count,
            "short_lived_count": short_lived,
            "total_threads": total_threads if total_threads > 0 or not current else None,
            "thread_delta": thread_delta,
            "categories": category_counts,
            "category_cpu_percent": category_cpu,
            "category_memory_bytes": category_mem,
            "parent_child_summary": top_pairs,
            "missing_parent_count": missing_parent_count,
            "avg_lifetime_seconds": avg_lifetime,
            "access_denied_count": access_denied_count,
            "vanished_count": vanished_count,
            "restarted": restarted,
            "errors": errors,
        }
