# NexaOps Infrastructure Manager — web application and job runner.
# Build context: repository root (app/).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --gid 10001 nexaops \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin nexaops

COPY services/web/requirements.txt /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt && rm /tmp/requirements.txt

WORKDIR /opt/nexaops-web
COPY services/web/nexaops ./nexaops
COPY services/web/db ./db
COPY services/web/tests ./tests
RUN python -m compileall -q nexaops \
 && chmod -R a-w /opt/nexaops-web \
 && mkdir -p /data && chown 10001:10001 /data

ENV DATABASE_PATH=/data/nexaops.db \
    LIBRARY_DIR=/data/library

USER 10001:10001
EXPOSE 8000
VOLUME ["/data"]

HEALTHCHECK --interval=10s --timeout=4s --start-period=20s --retries=6 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"]

CMD ["gunicorn", "--preload", "-w", "2", "--threads", "4", "-b", "0.0.0.0:8000", "--timeout", "180", \
     "--worker-tmp-dir", "/dev/shm", "--access-logfile", "-", "nexaops.wsgi:app"]
