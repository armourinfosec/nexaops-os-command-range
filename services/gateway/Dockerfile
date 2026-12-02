# NexaOps range gateway (nginx). Runs unprivileged: listens on 8480/8490 only, writes only to /tmp.
#   docker build -f services/gateway/Dockerfile -t nexaops-osci-lab/gateway:1.0 .
FROM nginx:1.27-alpine
COPY services/gateway/nginx.conf /etc/nginx/nginx.conf
USER 101:101
EXPOSE 8480 8490
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=6 \
  CMD wget -q -O /dev/null http://127.0.0.1:8490/healthz || exit 1
CMD ["nginx", "-g", "daemon off;"]
