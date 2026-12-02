FROM node:20-alpine AS build
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY . .

FROM node:20-alpine
WORKDIR /app
COPY --from=build /app ./
USER node
HEALTHCHECK --interval=30s CMD node -e "process.exit(0)"
CMD ["node", "src/index.js"]