# INTENTIONALLY WEAK image: end-of-life base, runs as root, no healthcheck
FROM python:3.9-slim-buster
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY app ./app
EXPOSE 5000
CMD ["python", "-m", "app.app"]
