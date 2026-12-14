FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    APP_ENV=production \
    PORT=5000

# libzbar0: QR decoding (pyzbar). curl: container health check.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libzbar0 curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
# Run as an unprivileged user.
RUN useradd --create-home --uid 10001 app && mkdir -p /app/instance && chown -R app:app /app
USER app

EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD curl -fsS "http://127.0.0.1:${PORT}/healthz" || exit 1

# gthread workers: SSE progress streams hold a thread, not a whole worker.
CMD gunicorn --bind "0.0.0.0:${PORT}" --workers "${WEB_CONCURRENCY:-2}" --worker-class gthread --threads 8 \
    --timeout 120 --graceful-timeout 30 --access-logfile - app:app
