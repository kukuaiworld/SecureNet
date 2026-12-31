# Host Behavioural Detection Evaluation (SYNTHETIC — Task 06B.1)

> **Important:** All results below come from **deterministic multi-seed synthetic fixtures** in `backend/host_eval.py`. They do **not** represent real-world detection accuracy. No thresholds were tuned on the held-out evaluation seeds.

Run via `python backend/host_eval.py`.

## Aggregate Metrics (1,080 Sequences Across 3 Seeds)

Seeds: `42`, `1337`, `2026` (`20` repeats × `18` scenarios × `3` seeds = `1,080` independent sequences).

| Metric | Value |
| --- | --- |
| Total sequences | `1,080` |
| True Positives (TP) | `420` |
| True Negatives (TN) | `523` |
| False Positives (FP) | `137` |
| False Negatives (FN) | `0` |
| Precision | `0.7540` |
| Recall | `1.0000` |
| F1 Score | `0.8598` |
| False Positive Rate (FPR) | `0.2076` |
| Resource warnings (not escalated) | `370` |
| Escalated alerts | `557` |

## Per-Seed Variation

| Seed | TP | TN | FP | FN | Precision | Recall | F1 | FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `42` | `140` | `182` | `38` | `0` | `0.7865` | `1.0` | `0.8805` | `0.1727` |
| `1337` | `140` | `173` | `47` | `0` | `0.7487` | `1.0` | `0.8563` | `0.2136` |
| `2026` | `140` | `168` | `52` | `0` | `0.7292` | `1.0` | `0.8434` | `0.2364` |

## Key False-Positive Finding

Expanding from 13 deterministic scenarios (`FP=0`) to 1,080 noisy multi-seed sequences exposed **`FP=137` (`FPR=20.76%`)**, concentrated in `browser_activity` (`30/60`), `software_compilation` (`26/60`), `large_file_download` (`18/60`), and `gaming` (`17/60`). This occurs because narrow uniform synthetic baselines yield low MAD/IQR scales, so normal upper-range variation triggers `robust_z >= 3.0`. All 7 synthetic anomalous scenarios achieved `60/60` recall (`FN=0`).

## Scalability Benchmark (1–100 Devices)

| Devices | Observations | Total Time | Latency / Obs | Baseline JSON / Device |
| --- | --- | --- | --- | --- |
| `1` | `12` | `4.43 ms` | `0.369 ms` | `3,612 bytes` |
| `10` | `120` | `37.65 ms` | `0.314 ms` | `3,612 bytes` |
| `50` | `600` | `179.06 ms` | `0.298 ms` | `3,612 bytes` |
| `100` | `1,200` | `357.30 ms` | `0.298 ms` | `3,612 bytes` |
