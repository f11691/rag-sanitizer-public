# Isolated sanitizer image. Everything is downloaded at BUILD time;
# at RUN time the container has no network (feedback, section 5: MarkItDown/Presidio).
#
#   docker build -t rag-sanitizer .
#   docker run --rm --network none \
#     -v /path/raw:/data/raw:ro -v /path/clean:/data/clean -v /path/reports:/data/reports \
#     rag-sanitizer run --input /data/raw --output /data/clean --report-dir /data/reports --workers 4
FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends poppler-utils \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && python -m spacy download de_core_news_lg \
    && python -m spacy download en_core_web_lg
COPY sanitize.py config.yaml ./
COPY sanitizer ./sanitizer

RUN useradd --create-home sanitizer
USER sanitizer
ENTRYPOINT ["python", "sanitize.py"]
