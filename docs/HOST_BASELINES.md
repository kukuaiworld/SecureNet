# Adaptive Device Baselines (`host_baseline_v1`)

Implemented in `backend/host_baseline.py` (pure Python, atomic JSON persistence).

- **Per-device isolation:** Independent rolling history, EWMA, and state per `device_id`.
- **Robust statistics:** Rolling median, MAD (median absolute deviation), IQR, EWMA, and `p90`/`p95` percentiles with a minimum scale floor (`1e-3`) for zero-variance safety.
- **Lifecycle states:** `UNINITIALIZED`, `WARMING_UP`, `LEARNING`, `READY`, `STALE`, `INSUFFICIENT_DATA`.
- **Maturity & provisional mode:** Short demonstration baselines are explicitly flagged `provisional=True` and capped below mature confidence (`0.65` duration factor).
- **Contamination prevention:** Always scores against the existing baseline **before** considering an update; excludes `synthetic`, `malicious`, `suspicious`, invalid, and duplicate/out-of-order observations.
