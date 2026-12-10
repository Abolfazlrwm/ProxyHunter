# syntax=docker/dockerfile:1.7
# ProxyHunter container image: non-root, read-only friendly, hash-pinned dependencies.
# The application runs from /app via `python main.py`, so only the pinned
# requirements are installed (no build tooling is fetched at build time).

# Base image pinned by digest (python 3.13.18, Debian trixie, multi-arch index; listed in
# https://github.com/docker-library/repo-info/blob/master/repos/python/remote/3.13-slim.md).
# Dependabot (docker ecosystem) proposes digest updates; the Docker workflow scans every build.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS runtime

LABEL org.opencontainers.image.title="ProxyHunter" \
      org.opencontainers.image.description="Multi-source proxy aggregator, validator and Telegram proxy monitor" \
      org.opencontainers.image.source="https://github.com/Abolfazlrwm/ProxyHunter" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PROXYHUNTER__LOGGING__FORMAT=json \
    PROXYHUNTER__API__HOST=0.0.0.0

WORKDIR /app

# Debian security updates released after the pinned base image was built (the image scan
# in CI found fixed HIGH vulnerabilities in libc, OpenSSL and zstd of the latest official
# python:3.13-slim build).
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 10001 proxyhunter \
 && useradd --system --uid 10001 --gid proxyhunter --home-dir /app --shell /usr/sbin/nologin proxyhunter

# pip is removed after installing the locked dependencies: nothing installs packages at run
# time, and its vendored libraries (urllib3, msgpack, ...) only add attack surface.
COPY requirements.txt ./
RUN pip install --require-hashes -r requirements.txt \
 && pip uninstall --yes pip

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
