# syntax=docker/dockerfile:1.7
# ProxyHunter container image: non-root, read-only friendly, hash-pinned dependencies.
# The application runs from /app via `python main.py`, so only the pinned
# requirements are installed (no build tooling is fetched at build time).

# Official multi-arch CPython Alpine image. The host kernel is not part of this image.
# Digest source: docker-library/repo-info, repos/python/remote/3.13-alpine.md.
FROM python:3.13-alpine@sha256:758d04216452bb905dc25d2c34792b88c111eb4306b754a4cabb655293fca8a5 AS runtime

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

# Keep the small musl runtime; do not add a compiler/headers or package build fallback.
# OS_PACKAGES_REFRESH is referenced so a new value (CI passes the date) re-runs the
# upgrade instead of restoring this layer from the build cache with stale packages.
ARG OS_PACKAGES_REFRESH=local
RUN echo "OS package refresh: ${OS_PACKAGES_REFRESH}" \
 && apk upgrade --no-cache \
 && addgroup -S -g 10001 proxyhunter \
 && adduser -S -D -H -u 10001 -G proxyhunter -h /app -s /sbin/nologin proxyhunter

# pip is removed after installing the locked dependencies: nothing installs packages at run
# time, and its vendored libraries (urllib3, msgpack, ...) only add attack surface.
COPY requirements.txt ./
RUN pip install --only-binary=:all: --require-hashes -r requirements.txt \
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
