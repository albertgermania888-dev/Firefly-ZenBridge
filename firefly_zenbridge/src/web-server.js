import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { isValidLocalOrHttpUrl, sanitizeAccountMappings, saveLocalConfig } from './config.js';
import { renderAddonWebUi } from './web-ui.js';

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store, no-cache, must-revalidate',
  'Content-Security-Policy':
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'",
};

const INGRESS_ALLOWED_IPS = new Set([
  '172.30.32.2',
  '127.0.0.1',
  '::1',
  '::ffff:127.0.0.1',
  '::ffff:172.30.32.2',
]);

function readJsonBody(req, maxBytes = 128 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('Слишком большой запрос'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(text ? JSON.parse(text) : {});
      } catch {
        reject(new Error('Некорректный JSON'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, payload) {
  res.writeHead(status, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(payload));
}

/**
 * Защищённый локальный веб-сервер аддона (Home Assistant Ingress / порт 8099).
 */
export function startAddonWebServer({
  config,
  logger,
  vault,
  otpQueue,
  syncEngine,
  firefly,
  onConfigUpdated,
}) {
  const html = renderAddonWebUi();
  const shotPath = path.join(config.debugDir, 'gpb_latest.png');

  const server = http.createServer(async (req, res) => {
    const remoteIp = req.socket?.remoteAddress || '';
    if (config.ingressOnly && !INGRESS_ALLOWED_IPS.has(remoteIp)) {
      logger.warn('web', `Отклонён прямой доступ вне HA Ingress: ${remoteIp}`);
      sendJson(res, 403, { error: 'Доступ разрешён только через Home Assistant Ingress' });
      return;
    }

    const reqUrl = new URL(req.url || '/', 'http://localhost');
    const pathname = reqUrl.pathname;

    if (pathname.startsWith('/api/') && req.method === 'POST') {
      if (req.headers['x-zenbridge-request'] !== '1') {
        sendJson(res, 403, { error: 'Отсутствует защитный заголовок X-ZenBridge-Request' });
        return;
      }
    }

    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': 'text/html; charset=utf-8' });
      res.end(html);
      return;
    }

    if (req.method === 'GET' && pathname === '/api/status') {
      const state = syncEngine.loadState();
      const catalog = syncEngine.getAccountsCatalog();
      sendJson(res, 200, {
        running: syncEngine.running,
        mode: syncEngine.lastRunMode,
        gpbConnected: Boolean(state.gpbConnected),
        lastSyncAt: state.lastSyncAt,
        lastSummary: state.lastSummary || null,
        stats: state.stats || { created: 0, skipped: 0, transfers: 0, blockedThirdParty: 0 },
        accountsCount: catalog.length,
        enabledAccountsCount: catalog.filter((a) => a.enabled !== false).length,
        fireflyConfigured: firefly.isConfigured(),
        pendingInput: otpQueue.getPendingMeta(),
        hasScreenshot: fs.existsSync(shotPath),
      });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/accounts') {
      sendJson(res, 200, { accounts: syncEngine.getAccountsCatalog() });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/accounts') {
      try {
        const body = await readJsonBody(req);
        const mappings = sanitizeAccountMappings(body.accounts);
        saveLocalConfig(config, { account_mappings: mappings });
        if (typeof onConfigUpdated === 'function') {
          onConfigUpdated();
        }
        logger.info(
          'web',
          `Сохранено соответствие счетов: всего=${mappings.length}, включено=${mappings.filter((a) => a.enabled).length}`
        );
        sendJson(res, 200, { ok: true, accounts: mappings });
      } catch (err) {
        sendJson(res, 400, { error: err.message });
      }
      return;
    }

    if (req.method === 'GET' && pathname === '/api/logs') {
      sendJson(res, 200, { logs: logger.getRecentLogs() });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/gpb/screenshot') {
      if (!fs.existsSync(shotPath)) {
        sendJson(res, 404, { error: 'Скриншот отсутствует' });
        return;
      }
      res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': 'image/png' });
      fs.createReadStream(shotPath).pipe(res);
      return;
    }

    if (req.method === 'GET' && pathname === '/api/config') {
      sendJson(res, 200, {
        firefly_url: config.fireflyUrl,
        firefly_token_saved: Boolean(config.fireflyToken || vault.has('firefly_token')),
        cron_schedule: config.cronSchedule,
        lookback_days: config.lookbackDays,
        otp_timeout_seconds: config.otpTimeoutSeconds,
        log_level: config.logLevel,
        enable_zenplugins: config.enableZenPlugins,
        auto_create_discovered_accounts: config.autoCreateDiscoveredAccounts,
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/config') {
      try {
        const body = await readJsonBody(req);
        if (body.firefly_url && !isValidLocalOrHttpUrl(body.firefly_url)) {
          sendJson(res, 400, { error: 'Некорректный URL Firefly III (ожидается http:// или https://)' });
          return;
        }
        if (body.firefly_token && String(body.firefly_token).trim()) {
          vault.set('firefly_token', String(body.firefly_token).trim());
        }
        saveLocalConfig(config, {
          firefly_url: body.firefly_url ? String(body.firefly_url).trim().replace(/\/+$/, '') : '',
          cron_schedule: String(body.cron_schedule || '15 */4 * * *').trim(),
          lookback_days: Math.min(365, Math.max(1, Number(body.lookback_days) || 14)),
          otp_timeout_seconds: Math.min(900, Math.max(30, Number(body.otp_timeout_seconds) || 180)),
          log_level: ['debug', 'info', 'warn', 'error'].includes(body.log_level) ? body.log_level : 'info',
          enable_zenplugins: Boolean(body.enable_zenplugins),
          auto_create_discovered_accounts: Boolean(body.auto_create_discovered_accounts),
        });
        if (typeof onConfigUpdated === 'function') {
          onConfigUpdated();
        }
        logger.info('web', 'Настройки аддона обновлены через локальный веб-интерфейс');
        sendJson(res, 200, { ok: true });
      } catch (err) {
        sendJson(res, 400, { error: err.message });
      }
      return;
    }

    if (req.method === 'POST' && pathname === '/api/gpb/connect') {
      if (syncEngine.running) {
        sendJson(res, 409, { error: 'Операция уже выполняется' });
        return;
      }
      void syncEngine
        .runSync({ trigger: 'web-connect', interactive: true })
        .catch((err) => logger.warn('gpb', `Ошибка подключения: ${err.message}`));
      sendJson(res, 202, { ok: true });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/sync') {
      if (syncEngine.running) {
        sendJson(res, 409, { error: 'Синхронизация уже выполняется' });
        return;
      }
      void syncEngine
        .runSync({ trigger: 'web-sync', interactive: false })
        .catch((err) => logger.warn('sync', `Ошибка синхронизации: ${err.message}`));
      sendJson(res, 202, { ok: true });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/gpb/dump') {
      if (syncEngine.running) {
        sendJson(res, 409, { error: 'Операция уже выполняется' });
        return;
      }
      void syncEngine
        .runSync({ trigger: 'web-dump', interactive: false, dumpOnly: true })
        .catch((err) => logger.warn('gpb', `Ошибка диагностики: ${err.message}`));
      sendJson(res, 202, { ok: true });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/gpb/otp') {
      try {
        const body = await readJsonBody(req);
        const resOtp = otpQueue.submit(body.value);
        if (!resOtp.ok) {
          sendJson(res, 400, { error: resOtp.reason });
          return;
        }
        sendJson(res, 200, { ok: true });
      } catch (err) {
        sendJson(res, 400, { error: err.message });
      }
      return;
    }

    if (req.method === 'POST' && pathname === '/api/gpb/cancel') {
      const cancelled = otpQueue.cancel('Отменено на веб-странице аддона');
      sendJson(res, 200, cancelled);
      return;
    }

    if (req.method === 'POST' && pathname === '/api/gpb/reset-session') {
      if (syncEngine.running) {
        sendJson(res, 409, { error: 'Нельзя сбросить сессию во время активной операции' });
        return;
      }
      syncEngine.resetGpb();
      sendJson(res, 200, { ok: true });
      return;
    }

    sendJson(res, 404, { error: 'Маршрут не найден' });
  });

  server.listen(config.ingressPort, '0.0.0.0', () => {
    logger.info(
      'web',
      `Локальный веб-интерфейс аддона запущен на порту ${config.ingressPort} (ingressOnly=${config.ingressOnly})`
    );
  });

  return server;
}
