const LEVEL_WEIGHT = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

const SENSITIVE_KEY_RE =
  /^(?:password|passwd|pwd|token|access_?token|refresh_?token|secret|authorization|auth_?id|authid|token_?id|tokenid|otp|sms_?code|pin|cvv|cookie|set-cookie|phone|phone_?number|gd1|se2|cfids|gssc|gpb-?mobilesdkdata|gpb-?deviceid|gpb-?requestid|device_?id|request_?id|ext_?id|ext_?operation_?id|boutrnno|acc_?num|virtual_?num|contract_?number|mask_?num|card_?number|pan|code|id_?token\d*|client_?secret|x-gib-.*|gcfids)$/i;

const REGEX_REDACTIONS = [
  [/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED]'],
  [
    /("(?:password|passwd|token|accessToken|refreshToken|secret|authorization|authId|authid|tokenId|tokenid|otp|sms_?code|pin|cvv|cookie|set-cookie|phone|phoneNumber|gd1|se2|cfids|gssc|GPB-mobileSdkData|GPB-deviceId|GPB-requestId|extId|extOperationId|boutrnno|accNum|virtualNum|contractNumber|maskNum|code|x-gib-[a-z0-9-]+)"\s*:\s*")[^"]*(")/gi,
    '$1[REDACTED]$2',
  ],
  [
    /\b((?:otp|sms|code|код|пароль|pin|token|password|authid|tokenid|gd1|se2|cfids|gssc|gpb-mobilesdkdata|gpb-deviceid|gpb-requestid|authorization|cookie|set-cookie)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[A-Za-z0-9\-._~+/=]{3,})/gi,
    '$1[REDACTED]',
  ],
  // Телефоны РФ (+7 / 8)
  [/(?:\+7|8)[\s\-()]*\d{3}[\s\-()]*\d{3}[\s\-()]*\d{2}[\s\-()]*\d{2}\b/g, '[PHONE_REDACTED]'],
  // Маскированные номера карт (например, 6 цифр + звёздочки + 4 цифры)
  [/\b\d{4,6}[*\u2022xX]{2,}\d{4}\b/g, '[CARD_MASK_REDACTED]'],
  // Номера карт (13-19 цифр)
  [/\b(?:\d[ -]?){13,19}\b/g, '[CARD_REDACTED]'],
];

export function redactText(input, knownSecrets = []) {
  let out = typeof input === 'string' ? input : safeStringify(input);
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 6) {
      out = out.split(secret).join('[SECRET_REDACTED]');
    }
  }
  for (const [pattern, replacement] of REGEX_REDACTIONS) {
    out = out.replace(pattern, replacement);
  }
  return out;
}

export function isSensitiveKey(key) {
  return SENSITIVE_KEY_RE.test(String(key || '').trim());
}

export function redactObjectDeep(value, depth = 0, seen = new WeakSet()) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return redactText(value);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (depth > 8) return '[MaxDepth]';
  if (typeof value !== 'object') return String(value);
  if (seen.has(value)) return '[Circular]';
  seen.add(value);
  if (Array.isArray(value)) {
    return value.slice(0, 100).map((item) => redactObjectDeep(item, depth + 1, seen));
  }
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (isSensitiveKey(k)) {
      if (typeof v === 'string') {
        out[k] = `[REDACTED len=${v.length}]`;
      } else if (v === null || v === undefined) {
        out[k] = null;
      } else {
        out[k] = '[REDACTED]';
      }
    } else {
      out[k] = redactObjectDeep(v, depth + 1, seen);
    }
  }
  return out;
}

function safeStringify(value) {
  if (value instanceof Error) {
    return `${value.name}: ${value.message}`;
  }
  if (typeof value === 'object' && value !== null) {
    try {
      return JSON.stringify(value);
    } catch {
      return '[UnserializableObject]';
    }
  }
  return String(value);
}

/**
 * Структурированный логгер с автомаскировкой и кольцевым буфером в памяти
 * для безопасного отображения последних событий на веб-странице аддона.
 */
export function createLogger(level = 'info', getSecrets = () => []) {
  const minWeight = LEVEL_WEIGHT[level] ?? LEVEL_WEIGHT.info;
  const ringBuffer = [];
  const maxEntries = 120;

  const emit = (lvl, scope, message, meta) => {
    if ((LEVEL_WEIGHT[lvl] ?? 20) < minWeight) return;
    const secrets = typeof getSecrets === 'function' ? getSecrets() : [];
    const ts = new Date().toISOString();
    const safeMsg = redactText(message, secrets);
    const safeMeta = meta !== undefined ? ` ${redactText(meta, secrets)}` : '';
    const line = `[${ts}] [${lvl.toUpperCase()}] [${scope}] ${safeMsg}${safeMeta}`;

    ringBuffer.push({ ts, level: lvl, scope, message: safeMsg + safeMeta });
    if (ringBuffer.length > maxEntries) {
      ringBuffer.shift();
    }

    if (lvl === 'error') {
      process.stderr.write(`${line}\n`);
    } else {
      process.stdout.write(`${line}\n`);
    }
  };

  return {
    debug: (scope, msg, meta) => emit('debug', scope, msg, meta),
    info: (scope, msg, meta) => emit('info', scope, msg, meta),
    warn: (scope, msg, meta) => emit('warn', scope, msg, meta),
    error: (scope, msg, meta) => emit('error', scope, msg, meta),
    redact: (value) => redactText(value, typeof getSecrets === 'function' ? getSecrets() : []),
    getRecentLogs: () => [...ringBuffer].reverse(),
  };
}
