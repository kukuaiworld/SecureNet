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
FROM python:3.12-slim
WORKDIR /app
RUN useradd -m sentinel && mkdir models && chown sentinel models
ENV VIRTUAL_ENV=/home/sentinel/venv
ENV PATH="$VIRTUAL_ENV/bin:$PATH"
USER sentinel
COPY requirements.txt .
RUN python -m venv "$VIRTUAL_ENV" && python -m pip install --no-cache-dir -r requirements.txt
COPY --chown=sentinel:sentinel api.py db.py detector.py worker.py benchmark.py migrate.py alembic.ini ./
COPY --chown=sentinel:sentinel migrations ./migrations
COPY --chown=sentinel:sentinel benchmark.json flow.jobli[b] ./
COPY --chown=sentinel:sentinel --from=ui /ui/dist dist
CMD ["uvicorn","api:app","--host","0.0.0.0","--port","8000","--no-server-header"]
