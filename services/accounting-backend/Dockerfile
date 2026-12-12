FROM python@sha256:b64631e04e4920160c50fbe8d8df828f7f35f06f425cb44aa09bca53e708a35a

RUN apk upgrade --no-cache

RUN addgroup -S -g 10001 agentbb && \
    adduser -S -D -H -u 10001 -G agentbb -s /sbin/nologin agentbb
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /workspace

ENV PYTHONPATH=/workspace

COPY services/accounting-backend/requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock

COPY packages ./packages
COPY scripts/postgres_migrate.py ./scripts/postgres_migrate.py
COPY infrastructure/postgres/migrations ./infrastructure/postgres/migrations
COPY services/accounting-backend/app ./app
COPY services/accounting-backend/test_accounting.py ./test_accounting.py

EXPOSE 8100

USER 10001:10001

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8100", "--no-access-log"]
