# Multi-stage production build for Veydris
FROM node:24-alpine AS base

# Install dependencies only when needed
FROM base AS deps
RUN apk add --no-cache libc6-compat
WORKDIR /app

COPY package*.json ./
COPY prisma ./prisma/
COPY prisma.config.ts ./prisma.config.ts
COPY scripts/verification-environment.mjs ./scripts/verification-environment.mjs
COPY src/lib/db/connection.mjs ./src/lib/db/connection.mjs

RUN npm ci

# Rebuild the source code only when needed
FROM base AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN mkdir -p /app/public

ENV NEXT_TELEMETRY_DISABLED=1
ENV NODE_ENV=production

RUN npx prisma generate
ARG VEYDRIS_BUILD_REVISION
ARG NEXT_PUBLIC_APP_URL
RUN DATABASE_URL=file:./dev.db npx next build

# Production image, copy all the files and run next
FROM base AS runner
RUN apk add --no-cache jemalloc
WORKDIR /app

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV PORT=3000
ENV LD_PRELOAD=/usr/lib/libjemalloc.so.2
ENV NODE_OPTIONS="--max-old-space-size=400"

RUN addgroup --system --gid 1001 nodejs
RUN adduser --system --uid 1001 nextjs

COPY --from=builder /app/public ./public
COPY --from=builder /app/prisma ./prisma
COPY --from=builder /app/.next ./.next
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/next.config.mjs ./next.config.mjs
COPY --from=builder /app/src/config/telemetry-policy.mjs /app/src/config/build-revision.mjs /app/src/config/site-check.mjs ./src/config/
COPY --from=builder /app/prisma.config.ts ./prisma.config.ts
COPY --from=builder /app/src/lib/db/connection.mjs ./src/lib/db/connection.mjs
COPY --from=builder /app/scripts/seed.mjs /app/scripts/seed-policy.mjs /app/scripts/db-sync.mjs /app/scripts/verification-environment.mjs ./scripts/

# Pre-create the mount point so a new named volume inherits writable ownership.
RUN mkdir -p /app/data && chown -R nextjs:nodejs /app

USER nextjs

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["sh", "-c", "node scripts/db-sync.mjs && exec node node_modules/next/dist/bin/next start"]
