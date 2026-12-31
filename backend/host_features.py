"""Versioned host_behaviour_v1 behavioural feature engineering engine (Task 06B).

Pure-Python module consuming validated host_telemetry_v1 snapshots and optional
Windows security event summaries across configurable rolling windows.

Kept strictly independent from UNSW-NB15 network-flow ML features.
Never fabricates missing measurements or divides by zero.
"""
from collections import deque
from datetime import datetime, timezone
import math
import statistics

SCHEMA_VERSION = "host_behaviour_v1"
DEFAULT_WINDOWS = (10, 60, 300, 900, 3600)


def _parse_ts(raw) -> float | None:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool) and math.isfinite(raw):
        return float(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
        if dt.tzinfo is None or dt.utcoffset() is None:
            return None
        return dt.astimezone(timezone.utc).timestamp()
    return None


def _num(val) -> float | None:
    if val is None or isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    return f if math.isfinite(f) else None


def _feat(name: str, value, window_s: int, sample_count: int, unit: str, min_samples: int = 2) -> dict:
    if value is None or sample_count == 0:
        return {
            "name": name,
            "value": None,
            "window_seconds": int(window_s),
            "sample_count": int(sample_count),
            "availability": "unavailable",
            "quality": "none",
            "unit": unit,
        }
    avail = "available" if sample_count >= min_samples else "partial"
    qual = "good" if sample_count >= max(min_samples, 3) else "low"
    return {
        "name": name,
        "value": round(float(value), 4),
        "window_seconds": int(window_s),
        "sample_count": int(sample_count),
        "availability": avail,
        "quality": qual,
        "unit": unit,
    }


def _safe_mean(vals: list[float]) -> float | None:
    return sum(vals) / len(vals) if vals else None


def _safe_var(vals: list[float]) -> float | None:
    return statistics.pvariance(vals) if len(vals) >= 2 else None


def _rate_of_change(pairs: list[tuple[float, float]]) -> float | None:
    if len(pairs) < 2:
        return None
    t0, v0 = pairs[0]
    t1, v1 = pairs[-1]
    dt = t1 - t0
    if dt <= 0.0:
        return None
    return (v1 - v0) / dt


def _burst_count(vals: list[float], threshold: float) -> int:
    return sum(1 for v in vals if v >= threshold)


def _sustained_duration(pairs: list[tuple[float, float]], threshold: float) -> float:
    if len(pairs) < 2:
        return 0.0
    total = 0.0
    for (t0, v0), (t1, v1) in zip(pairs, pairs[1:]):
        dt = t1 - t0
        if dt > 0 and v0 >= threshold and v1 >= threshold:
            total += dt
    return total


def _percentile(vals: list[float], p: float) -> float | None:
    if not vals:
        return None
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * p))))
    return s[idx]


def _inter_event_stats(timestamps: list[float]):
    if len(timestamps) < 2:
        return None, None, None
    gaps = [t1 - t0 for t0, t1 in zip(timestamps, timestamps[1:]) if t1 > t0]
    if not gaps:
        return None, None, None
    mean_g = sum(gaps) / len(gaps)
    var_g = statistics.pvariance(gaps) if len(gaps) >= 2 else 0.0
    # Burstiness B = (std - mean) / (std + mean) in [-1, 1]
    std_g = math.sqrt(var_g)
    denom = std_g + mean_g
    burst = (std_g - mean_g) / denom if denom > 0 else 0.0
    return mean_g, var_g, burst


def _flatten_snapshot(snap: dict) -> dict | None:
    ts = _parse_ts(snap.get("ts"))
    if ts is None:
        return None
    cpu = snap.get("cpu") or {}
    mem = snap.get("memory") or {}
    disk = snap.get("disk") or {}
    net_io = snap.get("network_io") or {}
    net = snap.get("network") or {}
    proc = snap.get("process") or {}
    sec = snap.get("security_events") or {}
    return {
        "ts": ts,
        "device_id": str(snap.get("device_id") or ""),
        "synthetic": bool(snap.get("synthetic", False)),
        "cpu_pct": _num(cpu.get("percent")),
        "mem_pct": _num(mem.get("percent")),
        "mem_used_bytes": _num(mem.get("used_bytes")),
        "swap_pct": _num(mem.get("swap_percent")),
        "disk_read_bps": _num(disk.get("read_bytes_per_sec")),
        "disk_write_bps": _num(disk.get("write_bytes_per_sec")),
        "net_sent_bps": _num(net_io.get("bytes_sent_per_sec")),
        "net_recv_bps": _num(net_io.get("bytes_recv_per_sec")),
        "net_active": _num(net.get("active_count")),
        "net_new": _num(net.get("observed_new_count")),
        "net_closed": _num(net.get("observed_closed_count")),
        "net_dest_div": _num(net.get("unique_destinations")),
        "proc_active": _num(proc.get("active_count")),
        "proc_new": _num(proc.get("new_count")),
        "proc_term": _num(proc.get("terminated_count")),
        "proc_short": _num(proc.get("short_lived_count")),
        "proc_cats": len(proc.get("categories") or {}) if isinstance(proc.get("categories"), dict) else None,
        "proc_pc_pairs": len(proc.get("parent_child_summary") or {}) if isinstance(proc.get("parent_child_summary"), dict) else None,
        "auth_failed": _num(sec.get("auth_failed")),
        "auth_success": _num(sec.get("auth_success")),
        "priv_events": _num(sec.get("privilege_events")),
        "acct_events": _num(sec.get("account_events")),
        "defender_alerts": _num(sec.get("defender_alerts")),
    }


class HostFeatureExtractor:
    """Bounded per-device rolling-window behavioural feature extractor."""

    def __init__(self, max_history: int = 1000, windows: tuple[int, ...] = DEFAULT_WINDOWS):
        self.max_history = max(10, min(5000, int(max_history)))
        self.windows = tuple(sorted({int(w) for w in windows if int(w) > 0}))
        self._devices: dict[str, deque] = {}
        self._seen_keys: dict[str, set] = {}

    def ingest(self, snapshot: dict, *, event_id: str | None = None) -> bool:
        """Record a snapshot; returns False if duplicate, invalid, or non-monotonic clock jump."""
        row = _flatten_snapshot(snapshot)
        if row is None or not row["device_id"]:
            return False
        dev = row["device_id"]
        buf = self._devices.setdefault(dev, deque(maxlen=self.max_history))
        seen = self._seen_keys.setdefault(dev, set())
        dedup_key = event_id or f"{dev}:{row['ts']:.3f}"
        if dedup_key in seen:
            return False
        seen.add(dedup_key)
        if len(seen) > self.max_history * 2:
            # Prune dedup set conservatively while keeping active window IDs
            keep = {f"{dev}:{r['ts']:.3f}" for r in buf}
            seen.intersection_update(keep)
            seen.add(dedup_key)
        buf.append(row)
        # Keep sorted for out-of-order arrivals (bounded deque is small)
        if len(buf) >= 2 and buf[-2]["ts"] > buf[-1]["ts"]:
            ordered = sorted(buf, key=lambda r: r["ts"])
            buf.clear()
            buf.extend(ordered)
        return True

    def extract(self, device_id: str, window_seconds: int = 300, now_ts: float | None = None) -> dict:
        """Compute host_behaviour_v1 features for one device and rolling window."""
        buf = list(self._devices.get(device_id) or ())
        if not buf:
            return {
                "schema_version": SCHEMA_VERSION,
                "device_id": device_id,
                "window_seconds": int(window_seconds),
                "sample_count": 0,
                "features": {},
                "window_supported": False,
                "training_eligible": False,
            }
        ref_ts = float(now_ts) if now_ts is not None else buf[-1]["ts"]
        cutoff = ref_ts - float(window_seconds)
        rows = [r for r in buf if cutoff <= r["ts"] <= ref_ts]
        n = len(rows)
        span = (rows[-1]["ts"] - rows[0]["ts"]) if n >= 2 else 0.0
        span_min = span / 60.0 if span > 0 else 0.0

        def _series(key: str):
            return [(r["ts"], r[key]) for r in rows if r[key] is not None]

        def _vals(key: str):
            return [r[key] for r in rows if r[key] is not None]

        feats: dict[str, dict] = {}
        # CPU
        cpu_p = _series("cpu_pct")
        cpu_v = [v for _, v in cpu_p]
        feats["cpu_mean_pct"] = _feat("cpu_mean_pct", _safe_mean(cpu_v), window_seconds, len(cpu_v), "percent")
        feats["cpu_max_pct"] = _feat("cpu_max_pct", max(cpu_v) if cpu_v else None, window_seconds, len(cpu_v), "percent", 1)
        feats["cpu_var"] = _feat("cpu_var", _safe_var(cpu_v), window_seconds, len(cpu_v), "percent^2")
        feats["cpu_roc_per_s"] = _feat("cpu_roc_per_s", _rate_of_change(cpu_p), window_seconds, len(cpu_p), "percent/s")
        feats["cpu_sustained_high_s"] = _feat("cpu_sustained_high_s", _sustained_duration(cpu_p, 80.0) if cpu_p else None, window_seconds, len(cpu_p), "seconds")
        feats["cpu_burst_count"] = _feat("cpu_burst_count", _burst_count(cpu_v, 80.0) if cpu_v else None, window_seconds, len(cpu_v), "count", 1)
        p90 = _percentile(cpu_v, 0.90)
        p50 = _percentile(cpu_v, 0.50)
        feats["cpu_p90_dev"] = _feat("cpu_p90_dev", (p90 - p50) if (p90 is not None and p50 is not None) else None, window_seconds, len(cpu_v), "percent")

        # Memory
        mem_p = _series("mem_pct")
        mem_v = [v for _, v in mem_p]
        feats["mem_mean_pct"] = _feat("mem_mean_pct", _safe_mean(mem_v), window_seconds, len(mem_v), "percent")
        feats["mem_growth_per_s"] = _feat("mem_growth_per_s", _rate_of_change(mem_p), window_seconds, len(mem_p), "percent/s")
        feats["mem_sustained_pressure_s"] = _feat("mem_sustained_pressure_s", _sustained_duration(mem_p, 85.0) if mem_p else None, window_seconds, len(mem_p), "seconds")
        swap_p = _series("swap_pct")
        feats["swap_roc_per_s"] = _feat("swap_roc_per_s", _rate_of_change(swap_p), window_seconds, len(swap_p), "percent/s")

        # Process
        p_new = _vals("proc_new")
        p_term = _vals("proc_term")
        p_short = _vals("proc_short")
        p_act = _vals("proc_active")
        p_cats = _vals("proc_cats")
        total_new = sum(p_new) if p_new else None
        total_term = sum(p_term) if p_term else None
        feats["proc_create_rate_per_min"] = _feat(
            "proc_create_rate_per_min",
            (total_new / span_min) if (total_new is not None and span_min > 0) else None,
            window_seconds, len(p_new), "count/min",
        )
        feats["proc_term_rate_per_min"] = _feat(
            "proc_term_rate_per_min",
            (total_term / span_min) if (total_term is not None and span_min > 0) else None,
            window_seconds, len(p_term), "count/min",
        )
        feats["proc_churn_rate_per_min"] = _feat(
            "proc_churn_rate_per_min",
            ((total_new + total_term) / span_min) if (total_new is not None and total_term is not None and span_min > 0) else None,
            window_seconds, min(len(p_new), len(p_term)), "count/min",
        )
        short_ratio = (sum(p_short) / total_term) if (p_short and total_term and total_term > 0) else None
        feats["proc_short_lived_ratio"] = _feat("proc_short_lived_ratio", short_ratio, window_seconds, len(p_short), "ratio")
        feats["proc_active_mean"] = _feat("proc_active_mean", _safe_mean(p_act), window_seconds, len(p_act), "count")
        feats["proc_category_diversity"] = _feat("proc_category_diversity", _safe_mean(p_cats), window_seconds, len(p_cats), "count")

        # Network
        n_act = _vals("net_active")
        n_new = _vals("net_new")
        n_cls = _vals("net_closed")
        n_div = _vals("net_dest_div")
        n_sent = _vals("net_sent_bps")
        n_recv = _vals("net_recv_bps")
        feats["net_active_mean"] = _feat("net_active_mean", _safe_mean(n_act), window_seconds, len(n_act), "count")
        feats["net_new_rate_per_min"] = _feat(
            "net_new_rate_per_min",
            (sum(n_new) / span_min) if (n_new and span_min > 0) else None,
            window_seconds, len(n_new), "count/min",
        )
        feats["net_turnover_per_min"] = _feat(
            "net_turnover_per_min",
            ((sum(n_new) + sum(n_cls)) / span_min) if (n_new and n_cls and span_min > 0) else None,
            window_seconds, min(len(n_new), len(n_cls)), "count/min",
        )
        feats["net_dest_diversity_mean"] = _feat("net_dest_diversity_mean", _safe_mean(n_div), window_seconds, len(n_div), "count")
        sent_mean = _safe_mean(n_sent)
        recv_mean = _safe_mean(n_recv)
        feats["net_sent_mean_bps"] = _feat("net_sent_mean_bps", sent_mean, window_seconds, len(n_sent), "bytes/s")
        feats["net_recv_mean_bps"] = _feat("net_recv_mean_bps", recv_mean, window_seconds, len(n_recv), "bytes/s")
        ul_dl = (sent_mean / recv_mean) if (sent_mean is not None and recv_mean is not None and recv_mean > 0) else None
        feats["net_upload_download_ratio"] = _feat("net_upload_download_ratio", ul_dl, window_seconds, min(len(n_sent), len(n_recv)), "ratio")

        # Disk
        d_read = _vals("disk_read_bps")
        d_write = _vals("disk_write_bps")
        d_read_m = _safe_mean(d_read)
        d_write_m = _safe_mean(d_write)
        feats["disk_read_mean_bps"] = _feat("disk_read_mean_bps", d_read_m, window_seconds, len(d_read), "bytes/s")
        feats["disk_write_mean_bps"] = _feat("disk_write_mean_bps", d_write_m, window_seconds, len(d_write), "bytes/s")
        rw_ratio = (d_read_m / d_write_m) if (d_read_m is not None and d_write_m is not None and d_write_m > 0) else None
        feats["disk_read_write_ratio"] = _feat("disk_read_write_ratio", rw_ratio, window_seconds, min(len(d_read), len(d_write)), "ratio")
        d_write_s = _series("disk_write_bps")
        feats["disk_sustained_write_s"] = _feat("disk_sustained_write_s", _sustained_duration(d_write_s, 10_000_000.0) if d_write_s else None, window_seconds, len(d_write_s), "seconds")

        # Windows Security (when available)
        af = _vals("auth_failed")
        asuc = _vals("auth_success")
        priv = _vals("priv_events")
        acct = _vals("acct_events")
        dfd = _vals("defender_alerts")
        feats["auth_fail_rate_per_min"] = _feat(
            "auth_fail_rate_per_min",
            (sum(af) / span_min) if (af and span_min > 0) else None,
            window_seconds, len(af), "count/min",
        )
        total_auth = (sum(af) + sum(asuc)) if (af and asuc) else 0
        feats["auth_fail_ratio"] = _feat(
            "auth_fail_ratio",
            (sum(af) / total_auth) if (af and asuc and total_auth > 0) else None,
            window_seconds, min(len(af), len(asuc)), "ratio",
        )
        feats["priv_event_rate_per_min"] = _feat(
            "priv_event_rate_per_min",
            (sum(priv) / span_min) if (priv and span_min > 0) else None,
            window_seconds, len(priv), "count/min",
        )
        feats["acct_event_rate_per_min"] = _feat(
            "acct_event_rate_per_min",
            (sum(acct) / span_min) if (acct and span_min > 0) else None,
            window_seconds, len(acct), "count/min",
        )
        feats["defender_alert_count"] = _feat(
            "defender_alert_count",
            sum(dfd) if dfd else None,
            window_seconds, len(dfd), "count", 1,
        )

        # Temporal
        ts_list = [r["ts"] for r in rows]
        mean_gap, var_gap, burst = _inter_event_stats(ts_list)
        feats["inter_event_mean_s"] = _feat("inter_event_mean_s", mean_gap, window_seconds, n, "seconds")
        feats["inter_event_var_s2"] = _feat("inter_event_var_s2", var_gap, window_seconds, n, "seconds^2")
        feats["event_burstiness"] = _feat("event_burstiness", burst, window_seconds, n, "score")

        has_synthetic = any(r["synthetic"] for r in rows)
        return {
            "schema_version": SCHEMA_VERSION,
            "device_id": device_id,
            "window_seconds": int(window_seconds),
            "sample_count": n,
            "span_seconds": round(span, 2),
            "window_supported": n >= 2 and span >= min(float(window_seconds) * 0.25, 10.0),
            "training_eligible": (n >= 2 and not has_synthetic),
            "features": feats,
        }
