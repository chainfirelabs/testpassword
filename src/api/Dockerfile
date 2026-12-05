# Build context: src/. Pin the builder and runtime to compatible Debian 13/Python 3.13
# (distroless python3-debian13 ships Debian's Python 3.13; security support to 2029-10).
# distroless publishes no versioned tags: :nonroot tracks Debian 13 security updates.
FROM python:3.13.18-slim-trixie AS build
WORKDIR /build
COPY api/requirements*.txt ./
# Optional CI-only index override; the URL never reaches an image layer.
RUN --mount=type=secret,id=pip_index_url,env=PIP_INDEX_URL \
    --mount=type=secret,id=pip_trusted_host,env=PIP_TRUSTED_HOST \
    pip install --no-cache-dir --target=/install -r requirements.txt

FROM build AS build-s3
RUN --mount=type=secret,id=pip_index_url,env=PIP_INDEX_URL \
    --mount=type=secret,id=pip_trusted_host,env=PIP_TRUSTED_HOST \
    pip install --no-cache-dir --target=/install-s3 -r requirements-s3.txt

FROM gcr.io/distroless/python3-debian13:nonroot AS runtime
COPY api/main.py /app/api/main.py
COPY api/static /app/api/static
COPY common /app/common
WORKDIR /app/api
ENV PYTHONPATH=/app/common:/usr/local/lib/python3.13/dist-packages \
    PYTHONDONTWRITEBYTECODE=1 PWNED_DATA_DIR=/data PWNED_API_HOST=0.0.0.0
EXPOSE 8000
CMD ["main.py"]

FROM runtime AS s3
COPY --from=build-s3 /install-s3 /usr/local/lib/python3.13/dist-packages

# Default builds have no AWS SDK.
FROM runtime AS dir
COPY --from=build /install /usr/local/lib/python3.13/dist-packages
