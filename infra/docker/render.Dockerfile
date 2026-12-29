# Image unique (interface + API + exécution des audits) pour un hébergement à un seul service
FROM node:22-alpine AS web
WORKDIR /web
COPY apps/web/package.json apps/web/package-lock.json ./
RUN npm ci
COPY apps/web ./
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update && apt-get install -y --no-install-recommends \
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b libharfbuzz-subset0 fonts-dejavu-core \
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
COPY --from=web /web/dist ./web
USER uniaudit
# Paramètres propres à ce mode ; les secrets viennent de l'hébergeur
ENV UNIAUDIT_ENV=prod \
    UNIAUDIT_COOKIE_SECURE=true \
    UNIAUDIT_INLINE_WORKER=true \
    UNIAUDIT_REPORTS_IN_DB=true \
    UNIAUDIT_CLIENT_IP_HEADER=CF-Connecting-IP \
    UNIAUDIT_LIBRARY_PATH=/app/library \
    UNIAUDIT_WEB_DIR=/app/web \
    MALLOC_ARENA_MAX=2
EXPOSE 10000
CMD ["python", "-m", "uniaudit_api.start"]
