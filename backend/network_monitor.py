"""Passive, privacy-preserving local network metadata monitor (Task 06A).

Collects aggregate connection state counts, observed connection churn,
local vs external ratios, and privacy-preserving destination diversity
without sending raw remote IP addresses or inspecting packet contents.

No active scanning, probing, packet injection, or traffic decryption.
"""
from collections import deque
import hashlib
import ipaddress
import time

import psutil

STATUS_AVAILABLE = "AVAILABLE"
STATUS_WARMING_UP = "WARMING_UP"
STATUS_PARTIAL = "PARTIAL"
STATUS_ACCESS_DENIED = "ACCESS_DENIED"
STATUS_UNAVAILABLE = "UNAVAILABLE"
STATUS_ERROR = "COLLECTION_ERROR"

_KNOWN_TCP_STATES = frozenset({
    "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2",
    "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING", "NONE",
})


def _is_local_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_unspecified
    except ValueError:
        return False


def _hash_endpoint(ip_str: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{ip_str}".encode("utf-8")).hexdigest()[:12]


class NetworkMonitor:
    """Passive aggregate TCP/socket metadata collector."""

    def __init__(
        self,
        max_tracked: int = 4096,
        history_max: int = 60,
        psutil_mod=None,
        mono_clock=None,
        salt: str = "sentinel-host",
    ):
        self.psutil = psutil_mod or psutil
        self.mono_clock = mono_clock or time.monotonic
        self.max_tracked = max(64, min(20000, int(max_tracked)))
        self._salt = str(salt)
        self._known: dict[tuple, float] = {}
        self._history = deque(maxlen=max(2, min(500, int(history_max))))
        self._initialized = False

    def sample(self) -> dict:
        """Collect one aggregate passive network metadata snapshot."""
        tick = float(self.mono_clock())
        try:
            conns = self.psutil.net_connections(kind="tcp")
        except getattr(self.psutil, "AccessDenied", PermissionError):
            return self._empty(STATUS_ACCESS_DENIED, ["network_connections:access_denied"])
        except NotImplementedError:
            return self._empty(STATUS_UNAVAILABLE, ["network_connections:unavailable"])
        except Exception:
            return self._empty(STATUS_ERROR, ["network_connections:collection_error"])

        state_counts: dict[str, int] = {}
        local_count = 0
        external_count = 0
        listening_count = 0
        established_count = 0
        dest_hashes: set[str] = set()
        dest_ports: set[int] = set()
        current_keys: dict[tuple, float] = {}

        for c in conns[: self.max_tracked]:
            st = str(getattr(c, "status", "NONE") or "NONE").upper()
            if st not in _KNOWN_TCP_STATES:
                st = "NONE"
            state_counts[st] = state_counts.get(st, 0) + 1
            if st == "LISTEN":
                listening_count += 1
            elif st == "ESTABLISHED":
                established_count += 1

            raddr = getattr(c, "raddr", None)
            if raddr:
                rip = getattr(raddr, "ip", None)
                rport = getattr(raddr, "port", None)
                if rip:
                    if _is_local_ip(rip):
                        local_count += 1
                    else:
                        external_count += 1
                    dest_hashes.add(_hash_endpoint(rip, self._salt))
                if isinstance(rport, int) and 0 < rport <= 65535:
                    dest_ports.add(rport)
                laddr = getattr(c, "laddr", None)
                lport = getattr(laddr, "port", None) if laddr else None
                key = (getattr(c, "pid", None), lport, _hash_endpoint(rip or "", self._salt), rport)
                current_keys[key] = self._known.get(key, tick)

        if self._initialized:
            new_keys = current_keys.keys() - self._known.keys()
            closed_keys = self._known.keys() - current_keys.keys()
            observed_new = len(new_keys)
            observed_closed = len(closed_keys)
            status = STATUS_AVAILABLE
        else:
            observed_new = None
            observed_closed = None
            status = STATUS_WARMING_UP
            self._initialized = True

        # Average observed duration of currently tracked active connections
        if current_keys:
            durations = [max(0.0, tick - first_seen) for first_seen in current_keys.values()]
            avg_duration = round(sum(durations) / len(durations), 2)
        else:
            avg_duration = None

        self._known = current_keys
        active_count = len(current_keys)
        self._history.append({
            "active": active_count,
            "established": established_count,
            "listening": listening_count,
            "external": external_count,
        })

        return {
            "status": status,
            "active_count": active_count,
            "established_count": established_count,
            "listening_count": listening_count,
            "tcp_states": state_counts,
            "observed_new_count": observed_new,
            "observed_closed_count": observed_closed,
            "avg_observed_duration_seconds": avg_duration,
            "local_count": local_count,
            "external_count": external_count,
            "unique_destinations": len(dest_hashes),
            "unique_remote_ports": len(dest_ports),
            "trend_samples": len(self._history),
            "errors": [],
        }

    def _empty(self, status: str, errors: list[str]) -> dict:
        return {
            "status": status,
            "active_count": None,
            "established_count": None,
            "listening_count": None,
            "tcp_states": {},
            "observed_new_count": None,
            "observed_closed_count": None,
            "avg_observed_duration_seconds": None,
            "local_count": None,
            "external_count": None,
            "unique_destinations": None,
            "unique_remote_ports": None,
            "trend_samples": len(self._history),
            "errors": errors,
        }
