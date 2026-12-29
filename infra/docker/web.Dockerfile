FROM node:22-alpine AS build
WORKDIR /web
COPY apps/web/package.json apps/web/package-lock.json ./
RUN npm ci
COPY apps/web ./
RUN npm run build

FROM nginx:1.27-alpine
COPY infra/nginx/nginx.conf /etc/nginx/templates/default.conf.template
COPY --from=build /web/dist /usr/share/nginx/html
# Render fournit $PORT ; API_UPSTREAM/API_SCHEME pointent vers le service API.
# Filtre envsubst : seule ces 3 variables sont substituées, $uri/$host/$scheme de nginx sont préservés.
ENV PORT=80
ENV API_SCHEME=http
ENV API_UPSTREAM=api:8000
ENV NGINX_ENVSUBST_FILTER='^(PORT|API_SCHEME|API_UPSTREAM)$'
EXPOSE 80
