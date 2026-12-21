import fs from 'node:fs';
import path from 'node:path';

// На первом этапе подключён только Газпромбанк; остальные будут добавляться модульно
const ALLOWED_SOURCES = ['gazprombank'];
const ALLOWED_ROLES = new Set(['defaultAsset', 'savingAsset', 'ccAsset']);

function parseBool(value, fallback) {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    const n = value.trim().toLowerCase();
    if (['true', '1', 'yes', 'on'].includes(n)) return true;
    if (['false', '0', 'no', 'off'].includes(n)) return false;
  }
  return fallback;
}

function parseIntSafe(value, fallback, min, max) {
  const num = Number.parseInt(String(value ?? ''), 10);
  if (!Number.isFinite(num)) return fallback;
  return Math.min(max, Math.max(min, num));
}

function readJsonFile(filePath, fallback = {}) {
  if (!fs.existsSync(filePath)) return fallback;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : fallback;
  } catch {
    return fallback;
  }
}

export function isValidLocalOrHttpUrl(raw) {
  if (!raw || typeof raw !== 'string') return false;
  try {
    const u = new URL(raw);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
}

export function sanitizeAccountMappings(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seenIds = new Set();

  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    const bankAccountId = String(item.bankAccountId || '').trim().slice(0, 120);
    if (!bankAccountId || seenIds.has(bankAccountId)) continue;
    seenIds.add(bankAccountId);

    const bankName = String(item.bankName || '').trim().slice(0, 120);
    if (!bankName || /^\[object\s+object\]$/i.test(bankName)) continue;
    const rawFireflyName = String(item.fireflyName || bankName).trim().slice(0, 120);
    const fireflyName =
      !rawFireflyName || /^\[object\s+object\]$/i.test(rawFireflyName) ? bankName : rawFireflyName;
    const last4 = String(item.last4 || '').replace(/\D/g, '').slice(-4);
    const currency = String(item.currency || 'RUB').toUpperCase().replace(/[^A-Z]/g, '').slice(0, 3) || 'RUB';
    const kind = ['card', 'savings', 'deposit', 'current', 'credit'].includes(item.kind)
      ? item.kind
      : 'card';
    const roleCandidate = String(item.accountRole || '');
    const accountRole = ALLOWED_ROLES.has(roleCandidate)
      ? roleCandidate
      : kind === 'savings' || kind === 'deposit'
      ? 'savingAsset'
      : kind === 'credit'
      ? 'ccAsset'
      : 'defaultAsset';

    out.push({
      bankAccountId,
      bankName,
      fireflyName: fireflyName || bankName,
      last4,
      kind,
      currency,
      balance: Number.isFinite(Number(item.balance)) ? Number(item.balance) : null,
      accountRole,
      enabled: item.enabled !== false,
    });
  }

  return out;
}

/**
 * Чтение конфигурации с приоритетом:
 * 1. /data/local-config.json (из веб-страницы аддона) + секреты из /data/vault.enc
 * 2. /data/options.json (конфигурация Home Assistant)
 * 3. ENV-переменные (для автономного docker-compose.yml)
 */
export function loadConfig() {
  const dataDir = path.resolve(process.env.DATA_DIR || '/data');
  const optionsPath = path.join(dataDir, 'options.json');
  const localConfigPath = path.join(dataDir, 'local-config.json');
  const discoveredAccountsFile = path.join(dataDir, 'discovered-accounts.json');

  const haOpts = readJsonFile(optionsPath, {});
  const localOpts = readJsonFile(localConfigPath, {});

  const pick = (key, envKey, fallback = '') => {
    if (localOpts[key] !== undefined && localOpts[key] !== null && localOpts[key] !== '') {
      return localOpts[key];
    }
    if (haOpts[key] !== undefined && haOpts[key] !== null && haOpts[key] !== '') {
      return haOpts[key];
    }
    const envVal = process.env[envKey];
    if (envVal !== undefined && envVal !== null && envVal !== '') {
      return envVal;
    }
    return fallback;
  };

  const config = {
    dataDir,
    localConfigPath,
    discoveredAccountsFile,
    profilesDir: path.join(dataDir, 'profiles'),
    debugDir: path.join(dataDir, 'debug'),
    zenDir: path.join(dataDir, 'zenplugins'),
    zenStorageDir: path.join(dataDir, 'zen-storage'),
    stateFile: path.join(dataDir, 'state.json'),
    heartbeatFile: path.join(dataDir, 'heartbeat.json'),
    chromiumPath: process.env.CHROMIUM_PATH || '/usr/bin/chromium',

    ingressPort: parseIntSafe(process.env.INGRESS_PORT || 8099, 8099, 1024, 65535),
    ingressOnly: parseBool(process.env.HA_INGRESS_ONLY, false),

    fireflyUrl: String(pick('firefly_url', 'FIREFLY_URL', '')).replace(/\/+$/, ''),
    fireflyToken: String(pick('firefly_token', 'FIREFLY_TOKEN', '')),

    cronSchedule: String(pick('cron_schedule', 'CRON_SCHEDULE', '15 */4 * * *')),
    lookbackDays: parseIntSafe(pick('lookback_days', 'LOOKBACK_DAYS', 14), 14, 1, 365),
    otpTimeoutSeconds: parseIntSafe(
      pick('otp_timeout_seconds', 'OTP_TIMEOUT_SECONDS', 180),
      180,
      30,
      900
    ),

    logLevel: String(pick('log_level', 'LOG_LEVEL', 'info')).toLowerCase(),
    headless: parseBool(pick('headless', 'HEADLESS', true), true),
    saveDebugScreenshots: parseBool(pick('save_debug_screenshots', 'SAVE_DEBUG_SCREENSHOTS', true), true),

    enableZenPlugins: parseBool(pick('enable_zenplugins', 'ENABLE_ZENPLUGINS', false), false),
    zenPluginsRepo: String(
      pick('zenplugins_repo', 'ZENPLUGINS_REPO', 'https://github.com/zenmoney/ZenPlugins.git')
    ),
    zenPluginsBranch: String(pick('zenplugins_branch', 'ZENPLUGINS_BRANCH', 'master')),

    gpbEntryUrl: String(
      pick('gpb_entry_url', 'GPB_ENTRY_URL', 'https://online.gpb.ru/')
    ).trim(),
    gpbTransportMode: ['playwright', 'mobile_api'].includes(
      String(pick('gpb_transport_mode', 'GPB_TRANSPORT_MODE', 'playwright')).toLowerCase()
    )
      ? String(pick('gpb_transport_mode', 'GPB_TRANSPORT_MODE', 'playwright')).toLowerCase()
      : 'playwright',
    proxyUrl: String(pick('proxy_url', 'PROXY_URL', '')).trim(),

    // Пользовательский выбор и переименование всех обнаруженных карт/счетов банка
    accountMappings: sanitizeAccountMappings(localOpts.account_mappings),
    autoCreateDiscoveredAccounts: parseBool(
      pick('auto_create_discovered_accounts', 'AUTO_CREATE_DISCOVERED_ACCOUNTS', true),
      true
    ),
    enabledSources: [...ALLOWED_SOURCES],
    accountCurrency: String(pick('account_currency', 'ACCOUNT_CURRENCY', 'RUB')).toUpperCase(),
    extraCaPemPath: String(pick('extra_ca_pem_path', 'EXTRA_CA_PEM_PATH', '')),
  };

  for (const dir of [
    config.dataDir,
    config.profilesDir,
    config.debugDir,
    config.zenDir,
    config.zenStorageDir,
  ]) {
    fs.mkdirSync(dir, { recursive: true });
    try {
      fs.chmodSync(dir, 0o700);
    } catch {
      // ignore
    }
  }

  return config;
}

export function loadDiscoveredAccounts(config) {
  const data = readJsonFile(config.discoveredAccountsFile, []);
  return sanitizeAccountMappings(Array.isArray(data) ? data : []);
}

export function saveDiscoveredAccounts(config, accounts) {
  const clean = sanitizeAccountMappings(accounts);
  fs.writeFileSync(config.discoveredAccountsFile, JSON.stringify(clean, null, 2), { mode: 0o600 });
  try {
    fs.chmodSync(config.discoveredAccountsFile, 0o600);
  } catch {
    // ignore
  }
  return clean;
}

const STALE_DOM_JUNK_RE =
  /(?:пополнить|перевести|оплатить|подробнее)\s*(?:пополнить|перевести|оплатить|подробнее|реквизиты|скрыть)/i;

function normalizeNameForDedup(name) {
  return String(name || '')
    .replace(/•+\s*\d{4}/g, '')
    .replace(/\(\s*[A-Z]{3}\s*\)/gi, '')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

function isManualAccountId(bankAccountId) {
  return String(bankAccountId || '').startsWith('gpb-manual-');
}

/**
 * Объединяет все обнаруженные счета банка с пользовательскими настройками (enabled / fireflyName / accountRole).
 * При наличии свежего каталога от банка автоматически отсеивает старые дубли из DOM-парсинга
 * (со склеенными подписями кнопок вроде «ПополнитьПеревести» или с тем же last4/именем).
 */
export function mergeAccountsWithMappings(discovered, savedMappings) {
  const safeDiscovered = Array.isArray(discovered) ? discovered : [];
  const safeSaved = Array.isArray(savedMappings) ? savedMappings : [];
  const mapById = new Map(safeSaved.map((m) => [m.bankAccountId, m]));
  const result = [];
  const addedIds = new Set();

  // Индексируем свежие продукты от API банка для отсева старых DOM-дубликатов
  const discoveredCardLast4 = new Map();
  const discoveredByNormName = new Map();
  for (const acc of safeDiscovered) {
    if ((acc.kind === 'card' || acc.kind === 'credit') && acc.last4) {
      discoveredCardLast4.set(acc.last4, acc);
    }
    const norm = normalizeNameForDedup(acc.bankName);
    if (norm) {
      discoveredByNormName.set(norm, acc);
    }
  }

  // Переносим пользовательские флаги (enabled / accountRole и чистое имя) со старых дублей на реальную запись
  const fallbackPrefByDiscoveredId = new Map();
  if (safeDiscovered.length > 0) {
    for (const saved of safeSaved) {
      if (mapById.has(saved.bankAccountId) && safeDiscovered.some((d) => d.bankAccountId === saved.bankAccountId)) {
        continue;
      }
      if (isManualAccountId(saved.bankAccountId)) continue;
      let target = null;
      if ((saved.kind === 'card' || saved.kind === 'credit') && saved.last4) {
        target = discoveredCardLast4.get(saved.last4) || null;
      }
      if (!target) {
        const norm = normalizeNameForDedup(saved.bankName);
        if (norm) target = discoveredByNormName.get(norm) || null;
      }
      if (target && !fallbackPrefByDiscoveredId.has(target.bankAccountId)) {
        fallbackPrefByDiscoveredId.set(target.bankAccountId, saved);
      }
    }
  }

  for (const acc of safeDiscovered) {
    const saved = mapById.get(acc.bankAccountId) || fallbackPrefByDiscoveredId.get(acc.bankAccountId);
    addedIds.add(acc.bankAccountId);
    const savedName = saved?.fireflyName || '';
    const useCleanSavedName =
      savedName && !STALE_DOM_JUNK_RE.test(savedName) && (mapById.has(acc.bankAccountId) || !STALE_DOM_JUNK_RE.test(saved?.bankName || ''));
    result.push({
      ...acc,
      fireflyName: useCleanSavedName ? savedName : acc.fireflyName || acc.bankName,
      accountRole: saved?.accountRole || acc.accountRole,
      enabled: saved ? saved.enabled !== false : acc.enabled !== false,
    });
  }

  // Сохраняем счета, добавленные пользователем вручную, и отбрасываем устаревшие DOM-дубликаты
  for (const saved of safeSaved) {
    if (addedIds.has(saved.bankAccountId)) continue;
    const isManual = isManualAccountId(saved.bankAccountId);
    if (!isManual && safeDiscovered.length > 0) {
      if (STALE_DOM_JUNK_RE.test(saved.bankName) || STALE_DOM_JUNK_RE.test(saved.fireflyName)) {
        continue;
      }
      if ((saved.kind === 'card' || saved.kind === 'credit') && saved.last4 && discoveredCardLast4.has(saved.last4)) {
        continue;
      }
      const norm = normalizeNameForDedup(saved.bankName);
      if (norm && discoveredByNormName.has(norm)) {
        continue;
      }
    }
    result.push(saved);
  }

  return result;
}

export function saveLocalConfig(config, patch) {
  const allowedKeys = [
    'firefly_url',
    'cron_schedule',
    'lookback_days',
    'otp_timeout_seconds',
    'log_level',
    'save_debug_screenshots',
    'enable_zenplugins',
    'auto_create_discovered_accounts',
    'account_currency',
    'account_mappings',
    'gpb_entry_url',
    'gpb_transport_mode',
  ];
  const current = readJsonFile(config.localConfigPath, {});
  for (const key of allowedKeys) {
    if (patch[key] !== undefined) {
      current[key] =
        key === 'account_mappings' ? sanitizeAccountMappings(patch[key]) : patch[key];
    }
  }
  fs.writeFileSync(config.localConfigPath, JSON.stringify(current, null, 2), { mode: 0o600 });
  try {
    fs.chmodSync(config.localConfigPath, 0o600);
  } catch {
    // ignore
  }
  return current;
}

export { ALLOWED_ROLES, ALLOWED_SOURCES };
