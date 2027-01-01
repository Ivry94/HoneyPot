FROM node:24-alpine
WORKDIR /app
# Service zéro-dépendance : on ne copie que le code. config.json est monté au runtime.
COPY package.json server.js ./
ENV NODE_ENV=production
EXPOSE 8099
CMD ["node", "server.js"]
