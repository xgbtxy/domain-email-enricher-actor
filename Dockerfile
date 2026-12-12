# Lean browserless Node.js 22 image (no Playwright/Chromium bloat)
FROM apify/actor-node:22 AS builder

WORKDIR /home/myuser

COPY --chown=myuser:myuser package*.json ./
RUN npm --quiet set progress=false \
    && npm install --no-audit --no-fund --include=dev

COPY --chown=myuser:myuser tsconfig.json ./
COPY --chown=myuser:myuser src ./src
RUN npm run build

FROM apify/actor-node:22

WORKDIR /home/myuser

COPY --chown=myuser:myuser package*.json ./
RUN npm --quiet set progress=false \
    && npm install --no-audit --no-fund --omit=dev --omit=optional \
    && npm cache clean --force

COPY --chown=myuser:myuser --from=builder /home/myuser/dist ./dist
COPY --chown=myuser:myuser .actor ./.actor

CMD ["node", "dist/main.js"]
