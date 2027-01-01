# Honeypot — service Node autonome (aucune base, aucune dépendance npm).
FROM node:24-slim
WORKDIR /app
ENV NODE_ENV=production
# Pas de dépendances externes : package.json est présent pour la forme, npm ci est donc optionnel.
COPY package*.json ./
RUN npm ci --omit=dev 2>/dev/null || true
COPY . .
# Les captures vont dans /app/data (monté en volume) ; config.json est fourni au déploiement (monté).
RUN mkdir -p /app/data /app/maj/demandes /app/maj/etat && chown -R node:node /app
USER node
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD node -e "fetch('http://127.0.0.1:'+(require('./config.json').port||8080)+'/owa/healthcheck.htm').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "--use-system-ca", "server.js"]
