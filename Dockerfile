FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin appuser

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=appuser:appuser actions/ actions/
COPY --chown=appuser:appuser collector/ collector/
COPY --chown=appuser:appuser engine/ engine/
COPY --chown=appuser:appuser ot/ ot/
COPY --chown=appuser:appuser policy/ policy/
COPY --chown=appuser:appuser receiver/ receiver/
COPY --chown=appuser:appuser schema/ schema/
COPY --chown=appuser:appuser scripts/ scripts/
COPY --chown=appuser:appuser sim/ sim/
COPY --chown=appuser:appuser stub/ stub/
COPY --chown=appuser:appuser ui/ ui/
COPY --chown=appuser:appuser docs/ docs/

RUN mkdir -p /app/logs /app/worm /certs /certs/receiver /certs/collector /certs/watchdog /certs/dashboard \
    && chown -R appuser:appuser /app/logs /app/worm /certs

USER 10001
