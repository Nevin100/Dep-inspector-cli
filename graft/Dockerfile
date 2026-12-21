# dep-inspector-cli as a Graftcode service (Graftcode Gateway hosting).
#
# Build from the REPO ROOT, not from graft/ — the image needs the CLI's
# compiled scanners (dist/) and their runtime dependencies (yaml, semver):
#
#   docker build -f graft/Dockerfile -t dep-inspector-graft .
#   docker run --rm -p 80:80 dep-inspector-graft
#
# Then: MCP at http://localhost:80/mcp, Vision UI at http://localhost:80/GV

# --- stage 1: compile the CLI (TypeScript -> dist/), keep prod deps only ---
FROM node:24 AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

# --- stage 2: Graftcode Gateway runtime ---
FROM node:24
WORKDIR /usr/app
RUN curl -fsSL grft.dev/get/gg | sh && dpkg -i gg.deb && rm gg.deb
# Root package.json is required: it marks dist/*.js as ES modules.
COPY --from=build /src/package.json ./package.json
COPY --from=build /src/dist ./dist
COPY --from=build /src/node_modules ./node_modules
COPY graft/package.json graft/index.js ./graft/
WORKDIR /usr/app/graft
# Runs as root: the Gateway listens on port 80 (privileged port).
EXPOSE 80
CMD ["gg", "."]
