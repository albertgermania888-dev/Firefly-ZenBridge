# syntax=docker/dockerfile:1.7
FROM node:22-bookworm-slim AS runtime

ARG DEBIAN_FRONTEND=noninteractive

# Базовые зависимости: Chromium, шрифты с кириллицей, git, ca-certificates, curl, unzip
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    chromium \
    curl \
    fonts-dejavu-core \
    fonts-freefont-ttf \
    fonts-liberation \
    fonts-noto-core \
    git \
    libasound2 \
    libatk-bridge2.0-0 \
    libatk1.0-0 \
    libcairo2 \
    libcups2 \
    libdbus-1-3 \
    libdrm2 \
    libgbm1 \
    libglib2.0-0 \
    libgtk-3-0 \
    libnspr4 \
    libnss3 \
    libpango-1.0-0 \
    libpangocairo-1.0-0 \
    libx11-xcb1 \
    libxcomposite1 \
    libxdamage1 \
    libxfixes3 \
    libxkbcommon0 \
    libxrandr2 \
    procps \
    tzdata \
    && rm -rf /var/lib/apt/lists/*

# Установка корневого и выпускающего сертификатов НУЦ Минцифры РФ
# Необходимы для корректного TLS с Газпромбанком, Сбербанком и другими банками РФ
# в Chromium (NSS) и Node.js (NODE_EXTRA_CA_CERTS).
RUN mkdir -p /usr/local/share/ca-certificates/russian-trusted && \
    curl -fsSL --retry 3 --max-time 30 \
      "https://gu-st.ru/content/lending/russian_trusted_root_ca_pem.crt" \
      -o /usr/local/share/ca-certificates/russian-trusted/russian_trusted_root_ca.crt || \
      echo "WARN: russian_trusted_root_ca download failed, provide via extra_ca_pem_path if needed" && \
    curl -fsSL --retry 3 --max-time 30 \
      "https://gu-st.ru/content/lending/russian_trusted_sub_ca_pem.crt" \
      -o /usr/local/share/ca-certificates/russian-trusted/russian_trusted_sub_ca.crt || \
      echo "WARN: russian_trusted_sub_ca download failed, provide via extra_ca_pem_path if needed" && \
    update-ca-certificates

# Подключаем сертификаты НУЦ Минцифры в NSS-хранилище Chromium
RUN apt-get update && apt-get install -y --no-install-recommends libnss3-tools && \
    mkdir -p /root/.pki/nssdb && \
    certutil -d sql:/root/.pki/nssdb -N --empty-password && \
    if [ -s /usr/local/share/ca-certificates/russian-trusted/russian_trusted_root_ca.crt ]; then \
      certutil -d sql:/root/.pki/nssdb -A -t "C,," -n "Russian Trusted Root CA" \
        -i /usr/local/share/ca-certificates/russian-trusted/russian_trusted_root_ca.crt; \
    fi && \
    if [ -s /usr/local/share/ca-certificates/russian-trusted/russian_trusted_sub_ca.crt ]; then \
      certutil -d sql:/root/.pki/nssdb -A -t "C,," -n "Russian Trusted Sub CA" \
        -i /usr/local/share/ca-certificates/russian-trusted/russian_trusted_sub_ca.crt; \
    fi && \
    rm -rf /var/lib/apt/lists/*

ENV NODE_ENV=production \
    PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
    CHROMIUM_PATH=/usr/bin/chromium \
    NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt \
    DATA_DIR=/data \
    INGRESS_PORT=8099

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund && npm cache clean --force

COPY src/ ./src/
COPY README.md ./README.md

# Точка монтирования постоянных данных (зашифрованный vault, профили Chromium, настройки)
RUN mkdir -p /data && chmod 700 /data
VOLUME ["/data"]

EXPOSE 8099

# Проверка жизнеспособности процесса и локального веб-сервера
HEALTHCHECK --interval=60s --timeout=10s --start-period=30s --retries=3 \
  CMD node -e "const fs=require('fs');const p='/data/heartbeat.json';if(!fs.existsSync(p))process.exit(1);const age=Date.now()-JSON.parse(fs.readFileSync(p,'utf8')).ts;process.exit(age<300000?0:1);"

CMD ["node", "src/index.js"]
