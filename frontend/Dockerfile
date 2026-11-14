# Frontend Production Dockerfile
FROM node:26.13.1-alpine AS builder

WORKDIR /app

# Install dependencies
COPY package*.json ./
RUN npm ci

# Copy source code
COPY . .

# Build the application
RUN npm run build

# Production stage: nginx as a non-root user, listening on 8080
FROM nginxinc/nginx-unprivileged:1.28-alpine

# Copy built assets
COPY --from=builder /app/dist /usr/share/nginx/html

# nginx config template; the image renders it into conf.d at start.
# CSP_CONNECT_SRC: extra origins the app may call (set to the API origin if it is not this one).
ENV CSP_CONNECT_SRC=""
COPY nginx.conf /etc/nginx/templates/default.conf.template

USER 101

EXPOSE 8080

CMD ["nginx", "-g", "daemon off;"]
