FROM python@sha256:7415fbc3c9e4979cc717d92377ab2bc7b2b4a2af1ac03cc52b5f3f88efedaf3a

RUN apk upgrade --no-cache

RUN addgroup -S -g 10001 agentbb && \
    adduser -S -D -H -u 10001 -G agentbb -s /sbin/nologin agentbb
WORKDIR /app
COPY services/graph-builder/requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock && \
    python -m pip check && \
    python -m pip uninstall -y setuptools wheel && \
    python -m pip uninstall -y pip
COPY packages /app/packages
COPY services/graph-builder /app/graph_builder
WORKDIR /app/graph_builder
ENV PYTHONPATH=/app
USER 10001:10001

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8600", "--no-access-log"]
