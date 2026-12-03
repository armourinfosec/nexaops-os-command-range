# End-to-end tests: drive NexaOps and the Academy over HTTP from inside the lab network.
FROM python:3.12-slim
RUN pip install --no-cache-dir "requests==2.32.*" "pytest==8.*"
COPY tests/e2e /opt/e2e
# The labs' solution scripts (labs/<id>/solve.py): the Very Hard and Insane labs' tests run them end to end.
COPY labs /opt/labs
# The shared solve-notification files the academy ships, to compare what the gateway serves byte for byte.
COPY services/academy/academy/solve /opt/e2e-shared/solve
WORKDIR /opt/e2e
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rA", "/opt/e2e"]
