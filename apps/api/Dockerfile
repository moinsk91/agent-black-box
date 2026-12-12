FROM python@sha256:b64631e04e4920160c50fbe8d8df828f7f35f06f425cb44aa09bca53e708a35a

RUN apk upgrade --no-cache

RUN addgroup -S -g 10001 agentbb && \
    adduser -S -D -H -u 10001 -G agentbb -s /sbin/nologin agentbb
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/workspace

WORKDIR /workspace

COPY apps/api/requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock

COPY packages ./packages
COPY apps/api/app ./app
COPY apps/api/test_events.py ./test_events.py
COPY apps/api/test_main.py ./test_main.py

EXPOSE 8000

USER 10001:10001

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
