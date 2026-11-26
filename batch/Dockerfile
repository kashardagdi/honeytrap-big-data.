FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt

COPY batch/ /app/batch/
COPY data/raw/ /app/data/raw/

ENV PYTHONUNBUFFERED=1

WORKDIR /app/batch
CMD ["python", "batch_processor.py", "--scheduler", "--interval", "300"]
