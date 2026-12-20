const LEVEL_WEIGHT = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

const REGEX_REDACTIONS = [
  [/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED]'],
  [
    /("(?:password|token|secret|authorization|otp|sms_?code|pin|cvv|cookie|set-cookie|phone)"\s*:\s*")[^"]*(")/gi,
    '$1[REDACTED]$2',
  ],
  [
    /\b((?:otp|sms|code|код|пароль|pin|token|password)\s*[:=]\s*)[A-Za-z0-9\-_]{3,32}/gi,
    '$1[REDACTED]',
  ],
  // Телефоны РФ (+7 / 8)
  [/(?:\+7|8)[\s\-()]*\d{3}[\s\-()]*\d{3}[\s\-()]*\d{2}[\s\-()]*\d{2}\b/g, '[PHONE_REDACTED]'],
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
