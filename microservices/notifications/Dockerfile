# Notification and Alert Management (service 8) - owner: Farid Abi Doumit
# Build from the repository root: docker build -f microservices/notifications/Dockerfile -t sprint2-notifications .
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATABASE_PATH=/data/security.db

WORKDIR /srv/app

# Dependencies change less often than code, so they are installed in an earlier, cached layer.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# The volume copies this directory's owner when it is first used, so the service can write to it.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin service \
    && mkdir /data \
    && chown service:service /data

COPY app.py auth.py cache.py config.py errors.py rate_limit.py redis_client.py \
     runtime.py service_registry.py validation.py ./
COPY database ./database
COPY services ./services
COPY scripts/hold_database_lock.py ./scripts/
COPY microservices/notifications/wsgi.py ./

USER service
VOLUME ["/data"]
EXPOSE 8008

HEALTHCHECK --interval=15s --timeout=12s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8008/health/ready', timeout=11)"]

# One process keeps local cache and rate-limit state consistent when Redis is not used.
CMD ["gunicorn", "--bind", "0.0.0.0:8008", "--workers", "1", "--threads", "8", "--worker-tmp-dir", "/dev/shm", "--access-logfile", "-", "wsgi:app"]
