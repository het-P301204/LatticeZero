# syntax=docker/dockerfile:1
# LatticeZero web (Next.js standalone). Build from the repository root:
#   docker build -f apps/web/Dockerfile -t latticezero-web .
# Next.js evaluates rewrites at build time, so the API origin is a build argument.

FROM node:24-alpine AS deps
WORKDIR /app
COPY apps/web/package.json apps/web/package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM node:24-alpine AS build
WORKDIR /app
ARG LZ_API_ORIGIN=http://api:8000
ENV LZ_API_ORIGIN=${LZ_API_ORIGIN} NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /app/node_modules ./node_modules
COPY apps/web/ ./
# public/ holds no files yet and git does not keep empty folders, so make sure it exists for the
# COPY in the run stage.
RUN mkdir -p public && npm run build

FROM node:24-alpine AS run
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
RUN addgroup -S -g 10001 latticezero && adduser -S -u 10001 -G latticezero latticezero
COPY --from=build --chown=latticezero:latticezero /app/.next/standalone ./
COPY --from=build --chown=latticezero:latticezero /app/.next/static ./.next/static
COPY --from=build --chown=latticezero:latticezero /app/public ./public
USER 10001
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/ >/dev/null || exit 1
CMD ["node", "server.js"]
