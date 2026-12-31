# Explainable Host Anomaly Detection & Risk Scoring

Implemented in `backend/host_anomaly.py`.

- **Classifications:** `Normal`, `Insufficient evidence`, `Resource anomaly`, `Behavioural anomaly`, `Correlated suspicious activity`, `High-risk security evidence`.
- **Contextual reasoning:** Single transient CPU/resource spikes classify as `Resource anomaly` (never high-risk security incidents alone). Multi-domain corroboration adds a bounded correlation bonus (`<= 20`).
- **Explanations:** Each contributing signal includes `feature`, `label`, `observed`, `expected`, `unit`, `deviation_z`, `window_seconds`, `contribution`, `confidence`, `coverage`, `evidence_ref`, and a human-readable `explanation`.
- **Coverage neutrality:** Unavailable Windows Security Event Logs (`ACCESS_DENIED`) reduce `coverage` without independently increasing `risk_score`.
- **Cooldown & decay:** Alert cooldown suppresses identical repeated domain alerts; `decay_risk()` decays current host risk exponentially without mutating historical confirmed incident severity.
- **API:** Exposed via authenticated `GET /api/devices/{device_id}/behaviour?window=300` (bounded, privacy-safe, zero raw process names/usernames/IPs).
