# Chainguard's Python image: minimal, no shell or package manager, runs as non-root by default.
FROM cgr.dev/chainguard/python:latest
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data
WORKDIR /app
COPY gamewatch.py /app/gamewatch.py
VOLUME /data
ENTRYPOINT ["python", "/app/gamewatch.py"]
