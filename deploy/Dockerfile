FROM node:22.23.4-bookworm-slim

ENV NODE_ENV=production
WORKDIR /app

RUN corepack enable && corepack prepare pnpm@10.31.0 --activate

COPY server/package.json server/pnpm-lock.yaml ./
RUN pnpm install --prod --frozen-lockfile

COPY server/src ./src
COPY server/resources ./resources

USER node
EXPOSE 3000

CMD ["node", "node_modules/tsx/dist/cli.mjs", "src/index.ts"]
