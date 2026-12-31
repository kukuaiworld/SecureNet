"""Unit tests for backend/network_monitor.py (Task 06A)."""
from types import SimpleNamespace
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import network_monitor as nm


class _FakePsutil:
    AccessDenied = PermissionError

    def __init__(self, conns):
        self.conns = conns
        self.deny = False

    def net_connections(self, kind="tcp"):
        if self.deny:
            raise PermissionError("denied")
        return list(self.conns)


def _conn(status, pid, lport, rip=None, rport=None):
    return SimpleNamespace(
        status=status,
        pid=pid,
        laddr=SimpleNamespace(ip="127.0.0.1", port=lport),
        raddr=SimpleNamespace(ip=rip, port=rport) if rip else None,
    )


def test_network_monitor_aggregates_without_raw_ips():
    fp = _FakePsutil([
        _conn("LISTEN", 1, 8080),
        _conn("ESTABLISHED", 2, 50001, "127.0.0.1", 8080),
        _conn("ESTABLISHED", 3, 50002, "93.184.216.34", 443),
    ])
    t = [10.0]
    mon = nm.NetworkMonitor(psutil_mod=fp, mono_clock=lambda: t[0])

    s1 = mon.sample()
    assert s1["status"] == nm.STATUS_WARMING_UP
    assert s1["listening_count"] == 1
    assert s1["established_count"] == 2
    assert s1["local_count"] == 1
    assert s1["external_count"] == 1
    assert s1["unique_destinations"] == 2
    assert "93.184.216.34" not in str(s1)

    t[0] = 20.0
    fp.conns.append(_conn("ESTABLISHED", 4, 50003, "93.184.216.34", 443))
    s2 = mon.sample()
    assert s2["status"] == nm.STATUS_AVAILABLE
    assert s2["observed_new_count"] == 1
    assert s2["observed_closed_count"] == 0

    fp.deny = True
    s3 = mon.sample()
    assert s3["status"] == nm.STATUS_ACCESS_DENIED
    assert s3["active_count"] is None
