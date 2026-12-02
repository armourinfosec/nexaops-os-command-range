# syntax=docker/dockerfile:1
# OpsRange Academy — training dashboard for the NexaOps command injection range.
# Build context: app/ (lab manifests, walkthroughs, docs and the agent lab modules
# are baked in so the dashboard can show objectives, walkthroughs and code excerpts).
#   docker build --network host -f services/academy/Dockerfile -t nexaops-osci-lab/academy:1.0 .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY services/academy/requirements.txt /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt && rm /tmp/requirements.txt

RUN groupadd -g 10001 academy && useradd -u 10001 -g 10001 -M -d /srv/academy -s /usr/sbin/nologin academy

WORKDIR /srv/academy
COPY services/academy/academy /srv/academy/academy
COPY services/academy/tests /srv/academy/tests
COPY labs /srv/labs
COPY docs /srv/docs
# Agent lab modules (vulnerable/secure code shown side by side). Copied through a
# bind mount so the build does not fail when the folder is not present yet.
RUN --mount=type=bind,source=services,target=/mnt/services \
    mkdir -p /srv/agent-src && \
    if [ -d /mnt/services/agent/nexaops_agent/labs ]; then \
      cp /mnt/services/agent/nexaops_agent/labs/*.py /srv/agent-src/ 2>/dev/null || true; \
    fi && \
    mkdir -p /data && chown 10001:10001 /data && \
    chmod -R a+rX /srv/academy /srv/labs /srv/docs /srv/agent-src

ENV LABS_DIR=/srv/labs \
    AGENT_SOURCE_DIR=/srv/agent-src \
    DATABASE_PATH=/data/academy.db

USER 10001:10001
EXPOSE 8100
VOLUME ["/data"]
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=6 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8100/healthz', timeout=2).status == 200 else 1)"]
# 32 threads per worker: every browser holds one /__solve/events stream per origin (one per tab without shared
# workers). Even with 16+ streams on one worker, Academy pages keep free threads.
CMD ["gunicorn", "--bind", "0.0.0.0:8100", "--workers", "2", "--threads", "32", "--timeout", "60", \
     "--graceful-timeout", "5", "--worker-tmp-dir", "/tmp", "--access-logfile", "-", "academy.wsgi:app"]
