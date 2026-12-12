FROM python@sha256:b64631e04e4920160c50fbe8d8df828f7f35f06f425cb44aa09bca53e708a35a

RUN apk upgrade --no-cache

RUN addgroup -S -g 10001 agentbb && \
    adduser -S -D -H -u 10001 -G agentbb -s /sbin/nologin agentbb
RUN mkdir -p /data && chown 10001:10001 /data
WORKDIR /app
COPY services/detection-engine/requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock
COPY packages /app/packages
COPY services/detection-engine/app /app/app
COPY services/detection-engine/test_detection_engine.py /app/test_detection_engine.py
EXPOSE 8700
USER 10001:10001

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8700", "--no-access-log"]
