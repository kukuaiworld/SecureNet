"""Adaptive, interpretable, device-specific statistical baseline engine (Task 06B).

Maintains independent rolling baselines per device using median, MAD, IQR,
EWMA, and rolling percentiles with score-before-update contamination protection.
"""
from collections import deque
import json
import math
from pathlib import Path
import tempfile
import os
import time

BASELINE_VERSION = "host_baseline_v1"

STATE_UNINITIALIZED = "UNINITIALIZED"
STATE_WARMING_UP = "WARMING_UP"
STATE_LEARNING = "LEARNING"
STATE_READY = "READY"
STATE_STALE = "STALE"
STATE_INSUFFICIENT = "INSUFFICIENT_DATA"

# Minimum scale floor to prevent division by zero on flat/zero-variance metrics
_MIN_MAD_FLOOR = 1e-3
_MAD_TO_SIGMA = 1.4826


def _median(vals: list[float]) -> float:
    s = sorted(vals)
    n = len(s)
    mid = n // 2
    return (s[mid - 1] + s[mid]) / 2.0 if n % 2 == 0 else s[mid]


def _percentile(vals: list[float], p: float) -> float:
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * p))))
    return s[idx]


def _robust_stats(vals: list[float]) -> dict:
    med = _median(vals)
    abs_dev = [abs(v - med) for v in vals]
    mad = _median(abs_dev)
    q1 = _percentile(vals, 0.25)
    q3 = _percentile(vals, 0.75)
    return {
        "median": round(med, 4),
        "mad": round(mad, 4),
        "iqr": round(max(0.0, q3 - q1), 4),
        "p90": round(_percentile(vals, 0.90), 4),
        "p95": round(_percentile(vals, 0.95), 4),
        "count": len(vals),
    }


class DeviceBaseline:
    """Bounded per-device statistical baseline with contamination protection."""

    def __init__(
        self,
        device_id: str,
        *,
        min_samples: int = 12,
        min_duration_seconds: float = 3600.0,
        stale_after_seconds: float = 86400.0,
        max_history: int = 240,
        ewma_alpha: float = 0.2,
        provisional: bool = False,
    ):
        self.device_id = str(device_id)
        self.min_samples = max(3, int(min_samples))
        self.min_duration_seconds = max(0.0, float(min_duration_seconds))
        self.stale_after_seconds = max(60.0, float(stale_after_seconds))
        self.max_history = max(self.min_samples, min(2000, int(max_history)))
        self.ewma_alpha = max(0.01, min(0.9, float(ewma_alpha)))
        self.provisional = bool(provisional)

        self._history: dict[str, deque] = {}
        self._ewma: dict[str, float] = {}
        self._first_ts: float | None = None
        self._last_ts: float | None = None
        self._sample_count = 0
        self._excluded_count = 0

    def state(self, now_ts: float | None = None) -> str:
        if self._sample_count == 0 or self._last_ts is None:
            return STATE_UNINITIALIZED
        if now_ts is not None and (float(now_ts) - self._last_ts) > self.stale_after_seconds:
            return STATE_STALE
        if self._sample_count < 3:
            return STATE_WARMING_UP
        span = (self._last_ts - self._first_ts) if self._first_ts is not None else 0.0
        if self._sample_count < self.min_samples:
            return STATE_LEARNING
        if not self.provisional and span < self.min_duration_seconds:
            return STATE_LEARNING
        return STATE_READY

    def confidence(self, now_ts: float | None = None) -> float:
        st = self.state(now_ts=now_ts)
        if st in (STATE_UNINITIALIZED, STATE_INSUFFICIENT):
            return 0.0
        sample_factor = min(1.0, self._sample_count / float(self.min_samples))
        if self.provisional or self.min_duration_seconds <= 0:
            dur_factor = 0.65  # Short demo baselines capped below mature confidence
        else:
            span = max(0.0, (self._last_ts or 0.0) - (self._first_ts or 0.0))
            dur_factor = min(1.0, span / self.min_duration_seconds)
        conf = sample_factor * (0.4 + 0.6 * dur_factor)
        if st == STATE_STALE:
            conf *= 0.5
        return round(min(1.0, max(0.0, conf)), 3)

    def score_feature(self, name: str, value: float | None) -> dict | None:
        """Compute robust z-score deviation against the EXISTING baseline (never mutates state)."""
        if value is None or isinstance(value, bool) or not math.isfinite(float(value)):
            return None
        hist = self._history.get(name)
        if not hist or len(hist) < 3:
            return None
        stats = _robust_stats(list(hist))
        scale = max(stats["mad"] * _MAD_TO_SIGMA, stats["iqr"] * 0.7413, _MIN_MAD_FLOOR)
        z = (float(value) - stats["median"]) / scale
        return {
            "feature": name,
            "observed": round(float(value), 4),
            "expected": stats["median"],
            "mad": stats["mad"],
            "iqr": stats["iqr"],
            "p95": stats["p95"],
            "robust_z": round(z, 3),
            "sample_count": stats["count"],
        }

    def update(
        self,
        feature_map: dict,
        ts: float,
        *,
        synthetic: bool = False,
        malicious: bool = False,
        suspicious: bool = False,
        valid: bool = True,
    ) -> bool:
        """Update baseline ONLY if observation is clean and eligible (call score_feature first!)."""
        if synthetic or malicious or suspicious or not valid:
            self._excluded_count += 1
            return False
        if not isinstance(feature_map, dict) or not math.isfinite(float(ts)):
            self._excluded_count += 1
            return False
        t = float(ts)
        if self._last_ts is not None and t <= self._last_ts:
            # Duplicate or out-of-order observation
            self._excluded_count += 1
            return False

        updated_any = False
        for name, item in feature_map.items():
            val = item.get("value") if isinstance(item, dict) else item
            if val is None or isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
                continue
            f = float(val)
            buf = self._history.setdefault(name, deque(maxlen=self.max_history))
            buf.append(f)
            prev_ewma = self._ewma.get(name)
            self._ewma[name] = f if prev_ewma is None else (self.ewma_alpha * f + (1.0 - self.ewma_alpha) * prev_ewma)
            updated_any = True

        if not updated_any:
            return False
        if self._first_ts is None:
            self._first_ts = t
        self._last_ts = t
        self._sample_count += 1
        return True

    def summary(self, now_ts: float | None = None) -> dict:
        return {
            "version": BASELINE_VERSION,
            "device_id": self.device_id,
            "state": self.state(now_ts=now_ts),
            "provisional": self.provisional,
            "confidence": self.confidence(now_ts=now_ts),
            "sample_count": self._sample_count,
            "excluded_count": self._excluded_count,
            "first_ts": self._first_ts,
            "last_ts": self._last_ts,
            "tracked_features": len(self._history),
        }

    def to_dict(self) -> dict:
        return {
            "version": BASELINE_VERSION,
            "device_id": self.device_id,
            "min_samples": self.min_samples,
            "min_duration_seconds": self.min_duration_seconds,
            "stale_after_seconds": self.stale_after_seconds,
            "max_history": self.max_history,
            "ewma_alpha": self.ewma_alpha,
            "provisional": self.provisional,
            "first_ts": self._first_ts,
            "last_ts": self._last_ts,
            "sample_count": self._sample_count,
            "excluded_count": self._excluded_count,
            "ewma": dict(self._ewma),
            "history": {k: list(v) for k, v in self._history.items()},
        }

    @classmethod
    def from_dict(cls, data: dict) -> "DeviceBaseline":
        if not isinstance(data, dict) or data.get("version") != BASELINE_VERSION:
            raise ValueError("Unsupported baseline version")
        obj = cls(
            data["device_id"],
            min_samples=data.get("min_samples", 12),
            min_duration_seconds=data.get("min_duration_seconds", 3600.0),
            stale_after_seconds=data.get("stale_after_seconds", 86400.0),
            max_history=data.get("max_history", 240),
            ewma_alpha=data.get("ewma_alpha", 0.2),
            provisional=data.get("provisional", False),
        )
        obj._first_ts = data.get("first_ts")
        obj._last_ts = data.get("last_ts")
        obj._sample_count = int(data.get("sample_count", 0))
        obj._excluded_count = int(data.get("excluded_count", 0))
        obj._ewma = {str(k): float(v) for k, v in (data.get("ewma") or {}).items()}
        for k, vals in (data.get("history") or {}).items():
            if isinstance(vals, list):
                obj._history[str(k)] = deque(
                    (float(v) for v in vals[-obj.max_history :]),
                    maxlen=obj.max_history,
                )
        return obj


class BaselineStore:
    """Device-isolated baseline registry with atomic JSON persistence."""

    def __init__(self, path: Path | None = None, **default_opts):
        self.path = Path(path) if path else None
        self.default_opts = default_opts
        self._devices: dict[str, DeviceBaseline] = {}

    def get(self, device_id: str) -> DeviceBaseline:
        dev = str(device_id)
        if dev not in self._devices:
            self._devices[dev] = DeviceBaseline(dev, **self.default_opts)
        return self._devices[dev]

    def save(self):
        if self.path is None:
            return
        payload = {"version": BASELINE_VERSION, "saved_ts": time.time(), "devices": {k: v.to_dict() for k, v in self._devices.items()}}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".base-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, separators=(",", ":"))
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def load(self):
        if self.path is None or not self.path.is_file():
            return
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("version") != BASELINE_VERSION:
            return
        for dev_id, raw in (data.get("devices") or {}).items():
            self._devices[str(dev_id)] = DeviceBaseline.from_dict(raw)


def load_device_state_db(conn, table, device_id: str, **default_opts):
    """Load authoritative DeviceBaseline, assessment, and cooldown state from SQLAlchemy table."""
    from sqlalchemy import select
    row = conn.execute(select(table).where(table.c.device_id == str(device_id))).mappings().first()
    if not row:
        return DeviceBaseline(device_id, **default_opts), None, {}, None
    try:
        base = DeviceBaseline.from_dict(row["baseline_json"])
    except (TypeError, ValueError):
        base = DeviceBaseline(device_id, **default_opts)
    assessment = row["assessment_json"] if isinstance(row["assessment_json"], dict) else None
    cooldown = dict(row["cooldown_json"]) if isinstance(row["cooldown_json"], dict) else {}
    return base, assessment, cooldown, row["last_obs_ts"]


def save_device_state_db(conn, table, device_id: str, baseline: DeviceBaseline,
                         assessment: dict | None, cooldown: dict, obs_ts: float,
                         updated_ts: float | None = None) -> bool:
    """Atomically upsert behavioural state, refusing to overwrite newer observations."""
    from sqlalchemy import select, update
    dev = str(device_id)
    existing = conn.execute(select(table.c.last_obs_ts).where(table.c.device_id == dev)).first()
    if existing is not None and existing[0] is not None and float(obs_ts) < float(existing[0]):
        return False
    stamp = float(time.time() if updated_ts is None else updated_ts)
    values = {
        "version": BASELINE_VERSION,
        "state": baseline.state(now_ts=obs_ts),
        "sample_count": baseline._sample_count,
        "confidence": baseline.confidence(now_ts=obs_ts),
        "last_obs_ts": float(obs_ts),
        "updated_ts": stamp,
        "risk_score": int((assessment or {}).get("risk_score", 0)),
        "classification": str((assessment or {}).get("classification", "Normal"))[:64],
        "baseline_json": baseline.to_dict(),
        "assessment_json": assessment,
        "cooldown_json": dict(cooldown or {}),
    }
    if existing is None:
        conn.execute(table.insert().values(device_id=dev, **values))
    else:
        conn.execute(update(table).where(table.c.device_id == dev).values(**values))
    return True
