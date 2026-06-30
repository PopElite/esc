# ─── Stage 1: Build ───────────────────────────────────────────────────────────
FROM node:20-alpine AS builder
WORKDIR /app

# Install dependencies first (layer caching)
COPY package*.json ./
RUN npm ci --only=production=false

# Copy source and build
COPY . .
RUN npx prisma generate
RUN npm run build

# Remove dev dependencies
RUN npm prune --production

# ─── Stage 2: Production ──────────────────────────────────────────────────────
FROM node:20-alpine AS production

# Security: run as non-root user
RUN addgroup -g 1001 -S esc && \
    adduser -S -u 1001 -G esc esc

# Create required directories
RUN mkdir -p /app/logs && chown -R esc:esc /app

WORKDIR /app

# Copy only what's needed
COPY --from=builder --chown=esc:esc /app/dist ./dist
COPY --from=builder --chown=esc:esc /app/node_modules ./node_modules
COPY --from=builder --chown=esc:esc /app/package.json ./
COPY --from=builder --chown=esc:esc /app/prisma ./prisma

# Switch to non-root
USER esc

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
  CMD node -e "require('http').get('http://localhost:3001/api/v1/health', r => process.exit(r.statusCode === 200 ? 0 : 1)).on('error', () => process.exit(1))"

EXPOSE 3001

CMD ["node", "dist/index.js"]
