# Hardened image: current minimal base, non-root user, healthcheck, no dev server
FROM python:3.13-alpine
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 GATEKEEPER_DB=/data/gatekeeper.db
RUN apk upgrade --no-cache \
 && addgroup -S app && adduser -S -G app -h /home/app app \
 && mkdir /data && chown app:app /data
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && pip uninstall -y pip setuptools wheel 2>/dev/null || true
COPY --chown=app:app app ./app
USER app
EXPOSE 5000
HEALTHCHECK --interval=10s --timeout=3s CMD wget -qO- http://127.0.0.1:5000/health || exit 1
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "app.app:app"]
