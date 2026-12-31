# Host Behavioural Detection Evaluation (SYNTHETIC)

> **Important:** All results below come from **deterministic synthetic fixtures** in `backend/host_eval.py`. They do **not** represent real-world attack detection accuracy.

Run via `python backend/host_eval.py`.

## Aggregate Metrics (Synthetic Fixtures)

| Metric | Value |
| --- | --- |
| True Positives (TP) | `5` |
| True Negatives (TN) | `8` |
| False Positives (FP) | `0` |
| False Negatives (FN) | `0` |
| Precision | `1.0` |
| Recall | `1.0` |
| F1 Score | `1.0` |
| False Positive Rate | `0.0` |

## Per-Scenario Summary

| Scenario | Expected Anomalous | Predicted | Classification | Risk Score |
| --- | --- | --- | --- | --- |
| `idle_workstation` | No | No | Normal | `0` |
| `browser_usage` | No | No | Normal | `0` |
| `software_compilation` | No | No | Resource anomaly | `18` |
| `docker_build` | No | No | Resource anomaly | `18` |
| `file_download` | No | No | Normal | `0` |
| `antivirus_scan` | No | No | Resource anomaly | `18` |
| `video_rendering` | No | No | Resource anomaly | `18` |
| `normal_admin_activity` | No | No | Normal | `0` |
| `abnormal_process_growth` | Yes | Yes | Correlated suspicious activity | `66` |
| `sustained_unusual_outbound` | Yes | Yes | Behavioural anomaly | `60` |
| `unexpected_resource_combo` | Yes | Yes | Correlated suspicious activity | `94` |
| `repeated_auth_events` | Yes | Yes | Behavioural anomaly | `54` |
| `defender_alert_correlation` | Yes | Yes | High-risk security evidence | `100` |
