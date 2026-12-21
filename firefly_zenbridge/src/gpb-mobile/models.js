import { isSensitiveKey } from '../logger.js';

export const AUTH_BASE_URL = 'https://auth.online.gpb.ru';
export const OMNI_BASE_URL = 'https://omni.online.gpb.ru';

export const ALLOWED_MOBILE_HOSTS = new Set([
  'auth.online.gpb.ru',
  'omni.online.gpb.ru',
]);

export const MOBILE_ENDPOINTS = Object.freeze({
  passportAuth: '/passport/gpb/authenticate',
  oauthToken: '/omni-oauth/passport/adapter/oauth2/token',
  cards: '/omni-oks-information/api/v2/client/card/list',
  accounts: '/omni-oks-information/api/v2/client/account/list',
  deposits: '/omni-oks-information/api/v2/client/deposit/list',
  credits: '/omni-oks-information/api/v2/client/credit/list',
  dma: '/omni-oks-information/api/v2/client/dma/list',
  operations: '/omni-operation-history/api/v1/client/operation/list',
  loyaltyCategories: '/omni-oks-loyalty-categories/api/v1/client/loyal/category/list',
});

export const MOBILE_DEFAULTS = Object.freeze({
  clientVersion: '1.0.0',
  userAgent: 'ZenBridge-MobileProbe/2.10',
  deviceModel: 'Linux-HA',
  deviceName: 'FireflyZenBridge',
  pageSize: 40,
  maxPagesPerProduct: 25,
  tokenDefaultExpiresInSec: 900,
  requestTimeoutMs: 25000,
});

export function normalizeMobileCurrency(raw, fallback = 'RUB') {
  const code = String(raw || '').trim().toUpperCase().replace(/[^A-Z]/g, '');
  if (!code) return fallback;
  if (code === 'RUR' || code === 'RUB') return 'RUB';
  return code.slice(0, 3) || fallback;
}

export function extractLast4FromMask(mask) {
  const digits = String(mask || '').replace(/\D/g, '');
  return digits.length >= 4 ? digits.slice(-4) : '';
}

export function mapOperationState(stateObj) {
  const code = String(stateObj?.code || '').trim().toLowerCase();
  if (code === 'success' || code === 'hold' || code === 'cancel' || code === 'failed') {
    return code;
  }
  return code || 'unknown';
}

/**
 * Безопасное описание структуры JSON-ответа без значений секретов, сумм, ФИО, карт и UUID.
 * Используется в расширенном отчёте диагностики мобильного API.
 */
export function buildSafeSchemaShape(value, depth = 0, maxDepth = 4) {
  if (value === null || value === undefined) return 'null';
  const t = typeof value;
  if (t === 'boolean') return 'boolean';
  if (t === 'number') return 'number';
  if (t === 'string') return `string[${value.length}]`;
  if (depth >= maxDepth) return Array.isArray(value) ? `array[${value.length}]` : 'object';
  if (Array.isArray(value)) {
    if (value.length === 0) return 'array[0]';
    return {
      __type: 'array',
      length: value.length,
      sample: buildSafeSchemaShape(value[0], depth + 1, maxDepth),
    };
  }
  const shape = {};
  const entries = Object.entries(value).slice(0, 35);
  for (const [k, v] of entries) {
    if (isSensitiveKey(k)) {
      shape[k] = typeof v === 'string' ? `REDACTED_STR[${v.length}]` : 'REDACTED';
    } else if (k === 'description' || k === 'operationName' || k === 'departmentFullName' || k === 'payee') {
      shape[k] = typeof v === 'string' ? `PII_STR[${v.length}]` : typeof v;
    } else if (k === 'value' && (typeof v === 'number' || typeof v === 'string')) {
      shape[k] = `VALUE_${typeof v}`;
    } else {
      shape[k] = buildSafeSchemaShape(v, depth + 1, maxDepth);
    }
  }
  return shape;
}

export function buildMobileMeta() {
  return { channel: 'mobile' };
}

export function isValidMobileBaseUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:' && ALLOWED_MOBILE_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}
