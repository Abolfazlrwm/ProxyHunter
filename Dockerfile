# syntax=docker/dockerfile:1.7
# ProxyHunter container image: non-root, read-only friendly, hash-pinned dependencies.
# The application runs from /app via `python main.py`, so only the pinned
# requirements are installed (no build tooling is fetched at build time).

FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PROXYHUNTER__LOGGING__FORMAT=json \
    PROXYHUNTER__API__HOST=0.0.0.0

WORKDIR /app

RUN groupadd --system --gid 10001 proxyhunter \
 && useradd --system --uid 10001 --gid proxyhunter --home-dir /app --shell /usr/sbin/nologin proxyhunter

COPY requirements.txt ./
RUN pip install --require-hashes -r requirements.txt

COPY LICENSE main.py ./
COPY proxyhunter ./proxyhunter
COPY config ./config
COPY examples ./examples
RUN mkdir -p /app/data /app/results \
 && chown -R proxyhunter:proxyhunter /app/data /app/results

USER proxyhunter

VOLUME ["/app/data", "/app/results"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --start-interval=2s --retries=3 \
  CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4).status == 200 else 1)"

ENTRYPOINT ["python", "main.py"]
CMD ["serve"]
