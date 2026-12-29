FROM node:22-alpine

WORKDIR /app
ENV NODE_ENV=production

# Extra CA certificates (PEM *.crt in certs/), e.g. for a proxy or firewall that inspects TLS.
COPY certs/ /tmp/certs/
RUN cat /tmp/certs/*.crt > /etc/ssl/extra-ca.pem 2>/dev/null; rm -rf /tmp/certs
ENV NODE_EXTRA_CA_CERTS=/etc/ssl/extra-ca.pem

COPY package.json server.js ./
COPY lib ./lib
COPY public ./public
COPY scripts ./scripts

# Both are volumes and hold secrets or the map of the network; new volumes are owned by `node`.
RUN mkdir -p data snapshots && chown node:node data snapshots && chmod 700 data snapshots
USER node

ENV BIND=0.0.0.0 PORT=5558
EXPOSE 5558
VOLUME ["/app/data", "/app/snapshots"]
CMD ["node", "server.js"]
