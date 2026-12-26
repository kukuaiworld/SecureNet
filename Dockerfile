FROM node:24-alpine AS ui
WORKDIR /ui
COPY package*.json .
RUN npm ci
COPY web web
RUN npm run build
FROM nginx:alpine AS frontend
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=ui /ui/dist /usr/share/nginx/html
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -m sentinel && mkdir models && chown sentinel models
COPY *.py .
COPY benchmark.json flow.jobli[b] ./
COPY --from=ui /ui/dist dist
USER sentinel
CMD ["uvicorn","api:app","--host","0.0.0.0","--port","8000"]
