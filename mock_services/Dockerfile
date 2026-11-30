# Mock external providers for local demonstrations. docker-compose.yml chooses which one to start.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/mocks

RUN pip install --no-cache-dir "Flask==3.1.3" "gunicorn>=23,<26" \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin service

COPY threat_feed.py notification_provider.py ./
USER service
