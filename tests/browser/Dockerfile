# Browser tests: a real headless Chromium (Debian package) driven over the DevTools protocol, on the lab network.
FROM python:3.12-slim
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends chromium fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "pytest==8.*" "requests==2.32.*" "websocket-client==1.8.*"
COPY tests/browser /opt/browser
WORKDIR /opt/browser
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 HOME=/tmp CHROMIUM=/usr/bin/chromium
CMD ["python", "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider", "/opt/browser"]
