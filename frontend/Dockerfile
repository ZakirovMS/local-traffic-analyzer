FROM --platform=$BUILDPLATFORM node:26.15.0-alpine3.25@sha256:469b7af34ee71964fd8bcf403bde015ef30415eda968e1f64ae6038c39a66c28 AS builder

WORKDIR /app

RUN chown node:node /app

COPY --chown=node:node package.json package-lock.json ./

USER node

RUN npm ci

COPY --chown=node:node . .

RUN npm run build

FROM ghcr.io/nginx/nginx-unprivileged:1.30.9-alpine3.24@sha256:4d4a6da0f8f556d28219a23cf9560936a6c340575989adb5446e56847bf74829

COPY nginx.conf /etc/nginx/conf.d/default.conf

COPY --from=builder --chown=101:101 /app/dist /usr/share/nginx/html

EXPOSE 8080
