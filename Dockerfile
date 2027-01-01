# syntax=docker/dockerfile:1

FROM node:26-slim AS base
ENV PNPM_HOME=/pnpm
ENV PATH=$PNPM_HOME:$PATH
WORKDIR /app
RUN npm install -g pnpm@12

FROM base AS deps-prod
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile --prod

FROM base AS web-build
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY vite.config.ts tsconfig.json tsconfig.web.json TERMS.md PRIVACY.md DISCLAIMER.md ./
COPY src/i18n.ts src/locale.ts src/legal-version.ts ./src/
COPY src/i18n ./src/i18n
COPY web ./web
RUN pnpm run build:web

FROM node:26-slim AS runtime
ENV NODE_ENV=production
ENV PORT=3000
WORKDIR /app
COPY --from=deps-prod --chown=node:node /app/node_modules ./node_modules
COPY --from=web-build --chown=node:node /app/dist ./dist
COPY --chown=node:node package.json TERMS.md PRIVACY.md DISCLAIMER.md ./
COPY --chown=node:node db ./db
COPY --chown=node:node src ./src
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3000) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"
CMD ["sh", "-c", "node src/db/migrate.ts && node src/server.ts"]
