FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SECPROBE_DB_PATH=/app/data/secprobe_history.db \
    PORT=8770

COPY pyproject.toml ./
COPY secprobe/ ./secprobe/

RUN pip install --no-cache-dir . && mkdir -p /app/data

EXPOSE 8770

CMD ["sh", "-c", "secprobe serve --host 0.0.0.0 --port ${PORT:-8770}"]
