"""Unit tests for backend/process_monitor.py (Task 06A)."""
from types import SimpleNamespace
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import process_monitor as pm


class _FakeProc:
    def __init__(self, info, exc=None):
        self._info = info
        self._exc = exc

    @property
    def info(self):
        if self._exc:
            raise self._exc
        return self._info


class _FakePsutil:
    AccessDenied = PermissionError
    NoSuchProcess = LookupError

    def __init__(self):
        self.procs = []
        self.boot = 1000.0

    def boot_time(self):
        return self.boot

    def process_iter(self, attrs=None):
        return iter(self.procs)


def _mk_proc(pid, name, ct, ppid=1, threads=2, rss=1024, cpu=1.0):
    return _FakeProc({
        "pid": pid, "ppid": ppid, "name": name, "create_time": ct,
        "num_threads": threads, "memory_info": SimpleNamespace(rss=rss), "cpu_percent": cpu,
    })


def test_process_creation_termination_and_pid_reuse():
    fp = _FakePsutil()
    t = [2000.0]
    mon = pm.ProcessMonitor(psutil_mod=fp, wall_clock=lambda: t[0])

    fp.procs = [
        _mk_proc(100, "chrome.exe", 1900.0),
        _mk_proc(200, "python.exe", 1950.0, ppid=100),
        _FakeProc({}, exc=PermissionError("denied")),
        _FakeProc({}, exc=LookupError("gone")),
    ]
    s1 = mon.sample()
    assert s1["status"] == pm.STATUS_WARMING_UP
    assert s1["active_count"] == 2
    assert s1["access_denied_count"] == 1
    assert s1["vanished_count"] == 1
    assert s1["categories"]["browser"] == 1
    assert s1["categories"]["dev_tool"] == 1
    assert s1["parent_child_summary"] == {"browser->dev_tool": 1}

    # PID 200 reused with new create_time -> counts as 1 new + 1 terminated
    t[0] = 2010.0
    fp.procs = [
        _mk_proc(100, "chrome.exe", 1900.0),
        _mk_proc(200, "powershell.exe", 2008.0, ppid=100),
    ]
    s2 = mon.sample()
    assert s2["status"] == pm.STATUS_AVAILABLE
    assert s2["new_count"] == 1
    assert s2["terminated_count"] == 1
    assert s2["short_lived_count"] == 1
    assert s2["categories"]["shell"] == 1


def test_classify_process_name():
    assert pm.classify_process_name("MsMpEng.exe") == "security"
    assert pm.classify_process_name("svchost.exe") == "system"
    assert pm.classify_process_name("unknown_app_xyz.exe") == "other"
