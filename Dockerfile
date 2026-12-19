FROM node:20-alpine
WORKDIR /app
COPY npm/package.json npm/index.js npm/mcp.js npm/cli.js ./
ENTRYPOINT ["node", "/app/mcp.js"]
