FROM node:20-alpine

# Install ping and arp utilities for network scanning
RUN apk add --no-cache iputils iproute2

WORKDIR /app

COPY package*.json ./
RUN npm ci --omit=dev

COPY server.js ./
COPY login.html ./
COPY setup.html ./
COPY public/ ./public/

ENV HOST=0.0.0.0
ENV PORT=3131

EXPOSE 3131

CMD ["node", "server.js"]
