# Stage 1: Build TypeScript packages and React/Vite console on Node.js 22
FROM node:22-bookworm-slim AS builder

WORKDIR /app

COPY package.json tsconfig.base.json tsconfig.typecheck.json ./
COPY packages/shared/package.json packages/shared/
COPY packages/scanner-ts/package.json packages/scanner-ts/
COPY packages/rls-verifier/package.json packages/rls-verifier/
COPY packages/patch-engine/package.json packages/patch-engine/
COPY packages/server/package.json packages/server/
COPY packages/web/package.json packages/web/

RUN npm install --no-audit --no-fund

COPY packages ./packages
RUN npm run build && npm prune --omit=dev

# Stage 2: Minimal Python 3.12 + Node.js 22 runtime image (non-root)
FROM python:3.12-slim AS runtime

RUN groupadd --system appgroup && useradd --system --gid appgroup --home /app appuser

WORKDIR /app

COPY --from=builder /usr/local/bin/node /usr/local/bin/node
COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages/shared/package.json ./packages/shared/package.json
COPY --from=builder /app/packages/shared/dist ./packages/shared/dist
COPY --from=builder /app/packages/scanner-ts/package.json ./packages/scanner-ts/package.json
COPY --from=builder /app/packages/scanner-ts/dist ./packages/scanner-ts/dist
COPY --from=builder /app/packages/rls-verifier/package.json ./packages/rls-verifier/package.json
COPY --from=builder /app/packages/rls-verifier/dist ./packages/rls-verifier/dist
COPY --from=builder /app/packages/patch-engine/package.json ./packages/patch-engine/package.json
COPY --from=builder /app/packages/patch-engine/dist ./packages/patch-engine/dist
COPY --from=builder /app/packages/server/package.json ./packages/server/package.json
COPY --from=builder /app/packages/server/dist ./packages/server/dist
COPY --from=builder /app/packages/web/dist ./packages/web/dist
COPY packages/scanner-py ./packages/scanner-py
COPY fixtures ./fixtures

RUN chown -R appuser:appgroup /app

USER appuser

ENV HOST=0.0.0.0
ENV PORT=3200
ENV PYTHON_BIN=python3
ENV PROVIDER_MODE=deterministic

EXPOSE 3200

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:3200/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "packages/server/dist/server.js"]
