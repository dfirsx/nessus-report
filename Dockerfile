FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY app/ ./app/
COPY static/ ./static/
COPY data/list_findings_vapt_v4.xlsx ./data/list_findings_vapt_v4.xlsx

RUN useradd --uid 1000 --create-home appuser \
 && mkdir -p /app/data /app/logs \
 && chown -R appuser:appuser /app

USER appuser
EXPOSE 1340

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS -u "$PUBLIC_USER:$PUBLIC_PASSWORD" http://127.0.0.1:1340/api/health >/dev/null || exit 1

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "1340"]
