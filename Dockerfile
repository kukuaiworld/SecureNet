FROM node:24-alpine AS ui
WORKDIR /ui
COPY package*.json .
RUN npm ci --omit=dev
COPY web web
RUN npm run build
FROM nginx:alpine AS frontend
ENV BRIDGE_PORT=18761
ENV NGINX_ENVSUBST_FILTER=^BRIDGE_PORT$
COPY nginx.conf /etc/nginx/templates/default.conf.template
COPY --from=ui /ui/dist /usr/share/nginx/html
FROM python:3.12-slim AS runtime
WORKDIR /app
RUN useradd -m sentinel && mkdir models backups && chown sentinel models backups
ENV VIRTUAL_ENV=/home/sentinel/venv
ENV PATH="$VIRTUAL_ENV/bin:$PATH"
USER sentinel
COPY backend/requirements.txt .
RUN python -m venv "$VIRTUAL_ENV" && python -m pip install --no-cache-dir -r requirements.txt
COPY --chown=sentinel:sentinel backend/api.py backend/db.py backend/detector.py backend/worker.py backend/benchmark.py backend/migrate.py backend/backup_common.py backend/retention.py backend/windows_events.py backend/windows_diagnostics.py backend/host_telemetry.py backend/host_features.py backend/host_baseline.py backend/host_anomaly.py backend/alembic.ini ./
COPY --chown=sentinel:sentinel backend/migrations ./migrations
COPY backend/request_model.py backend/detection_input.py backend/request9.json backend/infiltration9.json ./
COPY --chown=sentinel:sentinel backend/benchmark.json flow.jobli[b] ./
COPY --chown=sentinel:sentinel --from=ui /ui/dist dist
CMD ["uvicorn","api:app","--host","0.0.0.0","--port","8000","--no-server-header"]

FROM python:3.12-slim AS backup
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends postgresql-client && rm -rf /var/lib/apt/lists/*
RUN useradd -m sentinel && mkdir backups models && chown sentinel backups models && chmod 700 backups
ENV VIRTUAL_ENV=/home/sentinel/venv
ENV PATH="$VIRTUAL_ENV/bin:$PATH"
USER sentinel
COPY backend/requirements.txt .
RUN python -m venv "$VIRTUAL_ENV" && python -m pip install --no-cache-dir -r requirements.txt
COPY --chown=sentinel:sentinel backend/backup_common.py backend/verify_backup.py backend/backup.py backend/restore.py backend/retention.py backend/backup_scheduler.py backend/alembic.ini ./
COPY --chown=sentinel:sentinel backend/migrations ./migrations
CMD ["python","backup_scheduler.py"]
