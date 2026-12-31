"""Unit tests for backend/host_monitor.py (Task 06A)."""
from types import SimpleNamespace
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_monitor as hm


class _FakeClock:
    def __init__(self, start=100.0):
        self.t = start

    def __call__(self):
        return self.t


class _FakePsutil:
    AccessDenied = PermissionError

    def __init__(self):
        self.cpu_val = 25.0
        self.per_core = [20.0, 30.0]
        self.mem_used = 4000
        self.disk_read = 1000
        self.disk_write = 2000
        self.net_sent = 500
        self.net_recv = 1500
        self.boot = 1000.0
        self.deny_cpu = False

    def cpu_percent(self, interval=None, percpu=False):
        if self.deny_cpu:
            raise PermissionError("denied")
        return list(self.per_core) if percpu else self.cpu_val

    def cpu_count(self, logical=True):
        return 4 if logical else 2

    def cpu_freq(self):
        return SimpleNamespace(current=2400.0)

    def cpu_times_percent(self, interval=None):
        return SimpleNamespace(user=10.0, system=5.0, idle=85.0)

    def virtual_memory(self):
        return SimpleNamespace(total=8000, available=8000 - self.mem_used, used=self.mem_used, percent=50.0)

    def swap_memory(self):
        return SimpleNamespace(total=2000, used=200, percent=10.0)

    def disk_usage(self, path):
        return SimpleNamespace(total=100000, free=40000, used=60000, percent=60.0)

    def disk_io_counters(self):
        return SimpleNamespace(
            read_bytes=self.disk_read, write_bytes=self.disk_write,
            read_count=10, write_count=20,
        )

    def net_io_counters(self):
        return SimpleNamespace(
            bytes_sent=self.net_sent, bytes_recv=self.net_recv,
            packets_sent=5, packets_recv=15,
            errin=0, errout=0, dropin=0, dropout=0,
        )

    def boot_time(self):
        return self.boot

    def pids(self):
        return [1, 2, 3, 4]

    def Process(self, pid):
        return SimpleNamespace(
            cpu_percent=lambda interval=None: 0.5,
            memory_info=lambda: SimpleNamespace(rss=123456),
            num_threads=lambda: 2,
        )


def test_first_sample_warms_up_and_second_computes_rates():
    fp = _FakePsutil()
    mono = _FakeClock(100.0)
    wall = _FakeClock(2000.0)
    mon = hm.HostMonitor(psutil_mod=fp, mono_clock=mono, wall_clock=wall)

    s1 = mon.sample()
    assert s1["health"]["cpu"] == hm.STATUS_WARMING_UP
    assert s1["cpu"]["percent"] is None
    assert s1["disk"]["read_bytes_per_sec"] is None
    assert s1["network_io"]["bytes_sent_per_sec"] is None

    mono.t += 5.0
    wall.t += 5.0
    fp.disk_read += 5000
    fp.net_sent += 1000
    fp.mem_used = 4500

    s2 = mon.sample()
    assert s2["health"]["cpu"] == hm.STATUS_AVAILABLE
    assert s2["cpu"]["percent"] == 25.0
    assert s2["disk"]["read_bytes_per_sec"] == 1000.0
    assert s2["network_io"]["bytes_sent_per_sec"] == 200.0
    assert s2["memory"]["used_delta_bytes"] == 500
    assert len(mon.history()) == 2


def test_counter_reset_and_permission_denied():
    fp = _FakePsutil()
    mono = _FakeClock(10.0)
    wall = _FakeClock(2000.0)
    mon = hm.HostMonitor(psutil_mod=fp, mono_clock=mono, wall_clock=wall)
    mon.sample()

    # Simulate counter reset (values decrease) + CPU access denied
    mono.t += 5.0
    wall.t += 5.0
    fp.net_sent = 10
    fp.deny_cpu = True

    s2 = mon.sample()
    assert s2["network_io"]["bytes_sent_per_sec"] is None
    assert s2["health"]["cpu"] == hm.STATUS_ACCESS_DENIED
    assert "cpu:access_denied" in s2["errors"]


def test_live_host_monitor_smoke():
    mon = hm.HostMonitor()
    s1 = mon.sample()
    assert s1["memory"]["total_bytes"] > 0
    assert s1["system"]["active_processes"] > 0
    assert s1["agent_overhead"]["memory_rss_bytes"] > 0
