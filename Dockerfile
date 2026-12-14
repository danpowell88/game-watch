FROM python:3.13-alpine
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data
WORKDIR /app
COPY gamewatch.py /app/gamewatch.py
VOLUME /data
CMD ["python", "/app/gamewatch.py"]
