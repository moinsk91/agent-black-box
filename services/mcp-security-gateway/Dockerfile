FROM python@sha256:b64631e04e4920160c50fbe8d8df828f7f35f06f425cb44aa09bca53e708a35a

RUN apk upgrade --no-cache

RUN addgroup -S -g 10001 abbx && \
    adduser -S -D -H -u 10001 -G abbx -s /sbin/nologin abbx

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/services/mcp-security-gateway/src \
    APP_ENV=development \
    GATEWAY_BIND_HOST=127.0.0.1 \
    GATEWAY_BIND_PORT=8550

WORKDIR /app

COPY apps/api/requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock && rm -f /tmp/requirements.lock

COPY packages /app/packages
COPY contracts /app/contracts
COPY services/mcp-security-gateway/src /app/services/mcp-security-gateway/src

RUN chown -R 10001:10001 /app
USER 10001:10001

EXPOSE 8550
CMD ["python", "-c", "print('ABBX Generic MCP Security Gateway ready (OBSERVE default; configure upstream target explicitly)')"]
