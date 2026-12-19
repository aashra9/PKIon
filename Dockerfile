FROM node:22-slim AS dashboard

WORKDIR /dashboard
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci
COPY dashboard/ ./
RUN npm run build

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PKION_HOME=/data/pki \
    PKION_DASHBOARD_DIR=/app/dashboard/dist

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir .

COPY --from=dashboard /dashboard/dist /app/dashboard/dist

RUN useradd --create-home --uid 10001 pkion \
    && mkdir -p /data/pki \
    && chown -R pkion:pkion /data
USER pkion

EXPOSE 8000

CMD ["uvicorn", "pkion.api:app", "--host", "0.0.0.0", "--port", "8000"]
