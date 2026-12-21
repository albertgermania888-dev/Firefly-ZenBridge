import crypto from 'node:crypto';
import {
  ALLOWED_MOBILE_HOSTS,
  AUTH_BASE_URL,
  buildSafeSchemaShape,
  isValidMobileBaseUrl,
  MOBILE_DEFAULTS,
  OMNI_BASE_URL,
} from './models.js';

/**
 * Безопасный HTTP-клиент для подтверждённых эндпоинтов мобильного протокола ГПБ.
 *
 * ВАЖНО:
 * - Запросы строго ограничены хостами auth.online.gpb.ru и omni.online.gpb.ru.
 * - Клиент НЕ подделывает, НЕ извлекает и НЕ обходит антифрод-телеметрию Group-IB
 *   (GPB-mobileSdkData / бинарные пакеты /api/fl/*).
 * - Если у вызывающей стороны нет легитимного провайдера mobileSdkDataProvider,
 *   заголовок GPB-mobileSdkData не отправляется, что явно фиксируется в отчёте диагностики.
 */
export class GpbMobileHttpClient {
  constructor({
    storage,
    logger,
    fetchImpl = globalThis.fetch,
    mobileSdkDataProvider = null,
    clientVersion = MOBILE_DEFAULTS.clientVersion,
    userAgent = MOBILE_DEFAULTS.userAgent,
    timeoutMs = MOBILE_DEFAULTS.requestTimeoutMs,
  }) {
    this.storage = storage;
    this.logger = logger;
    this.fetchImpl = fetchImpl;
    this.mobileSdkDataProvider =
      typeof mobileSdkDataProvider === 'function' ? mobileSdkDataProvider : null;
    this.clientVersion = clientVersion;
    this.userAgent = userAgent;
    this.timeoutMs = timeoutMs;
    this.cookieJar = new Map();
    this.traceBuffer = [];
    this.maxTraceEntries = 60;
  }

  clearCookies() {
    this.cookieJar.clear();
  }

  clearTrace() {
    this.traceBuffer = [];
  }

  getTrace() {
    return [...this.traceBuffer];
  }

  recordTrace(entry) {
    this.traceBuffer.push({
      ts: new Date().toISOString(),
      ...entry,
    });
    if (this.traceBuffer.length > this.maxTraceEntries) {
      this.traceBuffer.shift();
    }
  }

  captureSetCookies(responseHeaders) {
    if (!responseHeaders) return 0;
    let rawCookies = [];
    if (typeof responseHeaders.getSetCookie === 'function') {
      rawCookies = responseHeaders.getSetCookie();
    } else {
      const single = responseHeaders.get('set-cookie');
      if (single) rawCookies = [single];
    }
    let stored = 0;
    for (const line of rawCookies) {
      const firstPart = String(line || '').split(';')[0] || '';
      const eq = firstPart.indexOf('=');
      if (eq <= 0) continue;
      const name = firstPart.slice(0, eq).trim();
      const val = firstPart.slice(eq + 1).trim();
      if (!name) continue;
      if (!val) {
        this.cookieJar.delete(name);
      } else {
        this.cookieJar.set(name, val);
        stored += 1;
      }
    }
    return stored;
  }

  buildCookieHeader() {
    if (this.cookieJar.size === 0) return '';
    return [...this.cookieJar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  buildSafeHeaderList(headersObj) {
    return Object.keys(headersObj || {})
      .map((k) => k.toLowerCase())
      .sort();
  }

  buildSafeResponseHeaderMeta(responseHeaders) {
    if (!responseHeaders) return { names: [], presentFlags: {} };
    const names = [];
    const presentFlags = {};
    const interesting = [
      'authid',
      'gd1',
      'se2',
      'set-cookie',
      'end-time',
      'end-time-max',
      'gpb-requestid',
      'x-waf-transaction-id',
      'access-control-allow-headers',
      'content-type',
      'www-authenticate',
    ];
    for (const [k, v] of responseHeaders.entries()) {
      const lower = k.toLowerCase();
      names.push(lower);
      if (interesting.includes(lower)) {
        if (lower === 'content-type' || lower === 'access-control-allow-headers') {
          presentFlags[lower] = String(v).slice(0, 240);
        } else {
          presentFlags[lower] = `present[len=${String(v).length}]`;
        }
      }
    }
    names.sort();
    return { names, presentFlags };
  }

  async resolveMobileSdkData() {
    if (!this.mobileSdkDataProvider) return '';
    try {
      const val = await this.mobileSdkDataProvider();
      return typeof val === 'string' && val.trim() ? val.trim() : '';
    } catch (err) {
      this.logger?.warn('gpb-mobile', `Провайдер mobileSdkData вернул ошибку: ${err.message}`);
      return '';
    }
  }

  async requestJson({
    step = 'api',
    base = 'omni',
    pathWithQuery,
    method = 'POST',
    body = null,
    authorization = '',
    authId = '',
    includeDeviceProfile = false,
    extraHeaders = {},
  }) {
    const baseUrl = base === 'auth' ? AUTH_BASE_URL : OMNI_BASE_URL;
    const url = `${baseUrl}${pathWithQuery}`;
    if (!isValidMobileBaseUrl(url)) {
      throw new Error(`Заблокирован запрос вне allowlist мобильного API ГПБ`);
    }
    const parsed = new URL(url);
    if (!ALLOWED_MOBILE_HOSTS.has(parsed.hostname.toLowerCase())) {
      throw new Error(`Недопустимый хост мобильного API ГПБ`);
    }

    const identity = this.storage.getOrCreateDeviceIdentity();
    const requestId = crypto.randomUUID();
    const headers = {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'User-Agent': this.userAgent,
      CLIENT_VERSION: this.clientVersion,
      'GPB-deviceId': identity.deviceId,
      'GPB-requestId': requestId,
      ...extraHeaders,
    };

    if (includeDeviceProfile) {
      headers['GPB-deviceModel'] = identity.deviceModel;
      headers['GPB-deviceName'] = identity.deviceName;
    }
    if (authorization) {
      headers.Authorization = authorization;
    }
    if (authId) {
      headers.authId = authId;
    }
    const sdkData = await this.resolveMobileSdkData();
    if (sdkData) {
      headers['GPB-mobileSdkData'] = sdkData;
    }
    const cookieHeader = this.buildCookieHeader();
    if (cookieHeader) {
      headers.Cookie = cookieHeader;
    }

    const startedAt = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchImpl(url, {
        method,
        headers,
        body: body !== null ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });

      const elapsedMs = Date.now() - startedAt;
      const cookiesSaved = this.captureSetCookies(response.headers);
      const contentType = response.headers.get('content-type') || '';
      const rawText = await response.text().catch(() => '');
      let json = null;
      if (rawText && /json/i.test(contentType)) {
        try {
          json = JSON.parse(rawText);
        } catch {
          json = null;
        }
      } else if (rawText && (rawText.trim().startsWith('{') || rawText.trim().startsWith('['))) {
        try {
          json = JSON.parse(rawText);
        } catch {
          json = null;
        }
      }

      const resHeaderMeta = this.buildSafeResponseHeaderMeta(response.headers);
      const gpbStatus = json?.status || null;
      const warningsCount = Array.isArray(json?.warnings) ? json.warnings.length : 0;
      const errorCode = json?.error?.code || json?.errorCode || null;
      const wafBlocked =
        response.status === 403 ||
        /waf|forbidden|blocked|captcha|antibot/i.test(rawText.slice(0, 500));

      const traceItem = {
        step,
        host: parsed.hostname,
        path: parsed.pathname,
        queryKeys: [...parsed.searchParams.keys()].sort(),
        method,
        httpStatus: response.status,
        elapsedMs,
        hasMobileSdkData: Boolean(sdkData),
        reqHeaderNames: this.buildSafeHeaderList(headers),
        resHeaderNames: resHeaderMeta.names,
        resHeaderFlags: resHeaderMeta.presentFlags,
        cookiesCaptured: cookiesSaved,
        resContentType: contentType.slice(0, 80),
        resBodyLen: rawText.length,
        resIsJson: json !== null,
        gpbStatus,
        stage: json?.data?.stage || null,
        warningsCount,
        errorCode,
        wafSuspected: wafBlocked,
        bodyShape: json ? buildSafeSchemaShape(json, 0, 3) : null,
      };

      this.recordTrace(traceItem);
      this.logger?.debug(
        'gpb-mobile',
        `[${step}] ${method} ${parsed.pathname} -> HTTP ${response.status} (${elapsedMs}мс, gpbStatus=${gpbStatus || 'n/a'}, sdk=${sdkData ? 'yes' : 'no'}, warnings=${warningsCount}${errorCode ? `, errCode=${errorCode}` : ''})`
      );

      return {
        ok: response.ok,
        status: response.status,
        headers: response.headers,
        json,
        rawLen: rawText.length,
        wafSuspected: wafBlocked,
        errorCode,
        traceItem,
      };
    } catch (err) {
      const elapsedMs = Date.now() - startedAt;
      const isTimeout = err?.name === 'AbortError';
      this.recordTrace({
        step,
        host: parsed.hostname,
        path: parsed.pathname,
        method,
        httpStatus: null,
        elapsedMs,
        hasMobileSdkData: Boolean(sdkData),
        reqHeaderNames: this.buildSafeHeaderList(headers),
        networkError: isTimeout ? 'TIMEOUT' : String(err?.code || err?.name || 'NETWORK_ERROR'),
        message: String(err?.message || '').slice(0, 140),
      });
      this.logger?.warn(
        'gpb-mobile',
        `[${step}] Сетевая ошибка ${parsed.pathname}: ${isTimeout ? 'TIMEOUT' : err.message}`
      );
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }
}
