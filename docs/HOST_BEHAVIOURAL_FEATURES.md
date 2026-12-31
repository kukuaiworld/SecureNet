# Host Behavioural Features (`host_behaviour_v1`)

Implemented in `backend/host_features.py` (pure Python, zero `psutil` dependency).

- **Independent from UNSW-NB15:** Never mixed with network-flow ML features or Isolation Forest dimensions.
- **Rolling windows:** `10s`, `60s`, `300s`, `900s`, `3600s`.
- **Feature metadata:** Every feature emits `name`, `value`, `window_seconds`, `sample_count`, `availability`, `quality`, and `unit`.
- **Domains covered:**
  - CPU (`cpu_mean_pct`, `cpu_max_pct`, `cpu_var`, `cpu_roc_per_s`, `cpu_sustained_high_s`, `cpu_burst_count`, `cpu_p90_dev`)
  - Memory (`mem_mean_pct`, `mem_growth_per_s`, `mem_sustained_pressure_s`, `swap_roc_per_s`)
  - Process (`proc_create_rate_per_min`, `proc_term_rate_per_min`, `proc_churn_rate_per_min`, `proc_short_lived_ratio`, `proc_active_mean`, `proc_category_diversity`)
  - Network (`net_active_mean`, `net_new_rate_per_min`, `net_turnover_per_min`, `net_dest_diversity_mean`, `net_sent_mean_bps`, `net_recv_mean_bps`, `net_upload_download_ratio`)
  - Disk (`disk_read_mean_bps`, `disk_write_mean_bps`, `disk_read_write_ratio`, `disk_sustained_write_s`)
  - Windows Security (`auth_fail_rate_per_min`, `auth_fail_ratio`, `priv_event_rate_per_min`, `acct_event_rate_per_min`, `defender_alert_count`)
  - Temporal (`inter_event_mean_s`, `inter_event_var_s2`, `event_burstiness`)
- **Missing data & edge cases:** Zero denominators, unavailable metrics, duplicate timestamps, and out-of-order arrivals are handled safely without inventing values.
