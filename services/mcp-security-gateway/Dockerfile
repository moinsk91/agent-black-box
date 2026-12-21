FROM python:3.12-slim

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

RUN useradd --create-home --shell /usr/sbin/nologin abbx && chown -R abbx:abbx /app
USER abbx

EXPOSE 8550
CMD ["python", "-c", "print('ABBX Generic MCP Security Gateway ready (OBSERVE default; configure upstream target explicitly)')"]
