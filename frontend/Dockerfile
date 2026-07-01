FROM node:20-alpine AS builder

WORKDIR /app

# ✅ copie explicite (évite bug package*.json)
COPY package.json package-lock.json ./

# installation fiable
RUN npm ci

# copie du reste du code
COPY . .

# build Vite
RUN npm run build


FROM nginx:alpine AS production

COPY --from=builder /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]