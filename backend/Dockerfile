FROM node:20-alpine AS builder

WORKDIR /app

RUN apk add --no-cache openssl

COPY package.json package-lock.json ./
RUN npm ci

COPY . .

RUN npx prisma generate
RUN npm run build

FROM node:20-alpine AS migrate

WORKDIR /app

RUN apk add --no-cache openssl

COPY package.json package-lock.json ./
RUN npm ci

COPY . .

RUN npx prisma generate

CMD ["sh", "-c", "npx prisma migrate deploy && npx prisma db seed"]

FROM node:20-alpine AS production

RUN apk add --no-cache openssl

RUN addgroup -g 1001 -S esc && \
    adduser -S -u 1001 -G esc esc

WORKDIR /app

COPY --from=builder --chown=esc:esc /app/dist ./dist
COPY --from=builder --chown=esc:esc /app/node_modules ./node_modules
COPY --from=builder --chown=esc:esc /app/package.json ./
COPY --from=builder --chown=esc:esc /app/prisma ./prisma

USER esc

HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
  CMD node -e "require('http').get('http://localhost:3001/api/v1/health', r => process.exit(r.statusCode === 200 ? 0 : 1)).on('error', () => process.exit(1))"

EXPOSE 3001

CMD ["node", "dist/index.js"]