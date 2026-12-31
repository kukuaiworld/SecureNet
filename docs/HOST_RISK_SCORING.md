# Host Risk Scoring (`Task 06B.1`)

Implemented in `backend/host_anomaly.py` and exposed read-only via `GET /api/devices/{device_id}/behaviour`.

- **Bounded range:** `0–100`.
- **Separated concepts:**
  - `current_risk_score`: elapsed-time exponentially decayed host risk (`half_life=300s`), computed purely on read without mutating DB state.
  - `assessment.risk_score`: raw snapshot score at observation time.
  - `baseline.confidence`: maturity- and duration-weighted baseline confidence (`0.0–1.0`).
  - `assessment.coverage`: fraction of core telemetry channels available (`ACCESS_DENIED` lowers coverage without raising risk).
  - Historical confirmed incident severity is never mutated by host risk decay.
- **Correlation bonus:** bounded to `<= 20.0` when `>= 2` independent domains trigger simultaneously.
- **Cooldown:** persisted in `device_baselines.cooldown_json` so repeated identical domain alerts are suppressed across restarts.
