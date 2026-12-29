# Image commune API / worker / beat (Python 3.12, WeasyPrint)
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update && apt-get install -y --no-install-recommends \
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b fonts-dejavu-core openssh-client \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 uniaudit
WORKDIR /app
COPY pyproject.toml constraints.txt ./
COPY packages ./packages
COPY apps/api ./apps/api
COPY apps/worker ./apps/worker
RUN pip install -c constraints.txt .
COPY library ./library
COPY migrations ./migrations
COPY alembic.ini ./
COPY scripts ./scripts
COPY tests/unit/fakes.py tests/unit/test_controls_mvp.py ./tests/unit/
RUN mkdir -p /data && chown uniaudit /data
USER uniaudit
ENV UNIAUDIT_LIBRARY_PATH=/app/library UNIAUDIT_STORAGE_DIR=/data
EXPOSE 8000
CMD ["uvicorn", "uniaudit_api.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
