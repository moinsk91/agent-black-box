FROM python@sha256:b64631e04e4920160c50fbe8d8df828f7f35f06f425cb44aa09bca53e708a35a

RUN apk upgrade --no-cache

RUN addgroup -S -g 10001 agentbb && \
    adduser -S -D -H -u 10001 -G agentbb -s /sbin/nologin agentbb
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/workspace

WORKDIR /workspace

COPY services/swarm-engine/requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock && \
    python -m pip check && \
    python -m pip uninstall -y setuptools wheel && \
    python -m pip uninstall -y pip

COPY packages ./packages
COPY services/swarm-engine/app ./app
COPY services/swarm-engine/test_swarm_engine.py ./test_swarm_engine.py

EXPOSE 8900

USER 10001:10001

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8900", "--no-access-log"]
