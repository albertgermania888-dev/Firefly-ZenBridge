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

const GPB_ENTRY_URL_RE = /^https:\/\/([a-z0-9-]+\.)?(gpb\.ru|gazprombank\.ru)(\/|$)/i;

function isValidGpbEntryUrl(raw) {
  if (!raw || typeof raw !== 'string') return false;
  if (!GPB_ENTRY_URL_RE.test(raw.trim())) return false;
  try {
    const u = new URL(raw.trim());
    return u.protocol === 'https:' && /(?:^|\.)(?:gpb\.ru|gazprombank\.ru)$/i.test(u.hostname);
  } catch {
    return false;
  }
}

function isValidProxyUrl(raw) {
  if (!raw || typeof raw !== 'string') return false;
  try {
    const u = new URL(raw.trim());
    return ['http:', 'https:', 'socks5:'].includes(u.protocol) && Boolean(u.host);
  } catch {
    return false;
  }
}

function sendAttachment(res, filePath, filename, contentType) {
  if (!fs.existsSync(filePath)) {
    sendJson(res, 404, { error: `Файл ${filename} ещё не создан` });
    return;
  }
  res.writeHead(200, {
    ...SECURITY_HEADERS,
    'Content-Type': contentType,
    'Content-Disposition': `attachment; filename="${filename}"`,
  });
  fs.createReadStream(filePath).pipe(res);
}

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
  const reportPath = path.join(config.debugDir, 'report_latest.json');
  const mobileReportPath = path.join(config.debugDir, 'gpb_mobile_report_latest.json');
  const htmlDumpPath = path.join(config.debugDir, 'gpb_dom_latest.html');
  const structurePath = path.join(config.debugDir, 'gpb_structure_latest.json');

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
        gpbSessionExpired: Boolean(state.gpbSessionExpired),
        gpbTransportMode: config.gpbTransportMode || 'playwright',
        sessionInfo: typeof syncEngine.getSessionInfo === 'function' ? syncEngine.getSessionInfo() : null,
        mobileStatus: typeof syncEngine.getMobileStatus === 'function' ? syncEngine.getMobileStatus() : null,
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

    if (req.method === 'GET' && pathname === '/api/operations/preview') {
      sendJson(res, 200, syncEngine.getOperationsPreview());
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

    if (req.method === 'GET' && pathname === '/api/debug/summary') {
      let report = null;
      if (fs.existsSync(reportPath)) {
        try {
          report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
        } catch {
          report = null;
        }
      }
      const state = syncEngine.loadState();
      const zenStatus =
        typeof syncEngine.zenRuntime?.inspectRepo === 'function'
          ? syncEngine.zenRuntime.inspectRepo('gazprombank')
          : null;
      sendJson(res, 200, {
        hasReport: fs.existsSync(reportPath),
        hasMobileReport: fs.existsSync(mobileReportPath),
        hasHtml: fs.existsSync(htmlDumpPath),
        hasScreenshot: fs.existsSync(shotPath),
        hasStructureDump: fs.existsSync(structurePath),
        mobileStatus: typeof syncEngine.getMobileStatus === 'function' ? syncEngine.getMobileStatus() : null,
        zenStatus,
        lastError: state.sources?.gazprombank?.error || null,
        summary: report
          ? {
              generatedAt: report.generatedAt,
              mode: report.mode,
              diagnosis: report.diagnosis,
              fatalError: report.fatalError,
              wafTransactionId: report.wafTransactionId,
              entryUrl: report.entryUrl,
              finalUrl: report.finalUrl,
              mainNavStatus: report.mainNavStatus,
              browserVersion: report.environment?.browserVersion || '',
              proxyConfigured: Boolean(report.environment?.proxyConfigured),
              caCertificates: report.environment?.caCertificates || null,
              webdriverFlag: report.fingerprint?.webdriverFlag ?? null,
              stats: report.stats || null,
              blockedHosts: report.blockedHosts || {},
              inputsCount: report.domDiagnostics?.inputsCount ?? 0,
              pageTitle: report.domDiagnostics?.title || '',
            }
          : null,
      });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/debug/report') {
      const lastOkPath = path.join(config.debugDir, 'report_last_ok.json');
      if (!fs.existsSync(reportPath) && !fs.existsSync(lastOkPath)) {
        sendJson(res, 404, { error: 'Файл gpb-debug-report.json ещё не создан' });
        return;
      }
      try {
        const latest = fs.existsSync(reportPath)
          ? JSON.parse(fs.readFileSync(reportPath, 'utf8'))
          : {};
        if (
          fs.existsSync(lastOkPath) &&
          (!latest.schemaSamples || Object.keys(latest.schemaSamples).length === 0)
        ) {
          const lastOk = JSON.parse(fs.readFileSync(lastOkPath, 'utf8'));
          latest.lastSuccessfulSession = {
            generatedAt: lastOk.generatedAt,
            mode: lastOk.mode,
            diagnosis: lastOk.diagnosis,
            stats: lastOk.stats,
            extractStats: lastOk.extractStats,
            dateWindow: lastOk.dateWindow,
            endpoints: lastOk.endpoints,
            schemaSamples: lastOk.schemaSamples,
          };
        }
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Disposition': 'attachment; filename="gpb-debug-report.json"',
        });
        res.end(JSON.stringify(latest, null, 2));
      } catch {
        sendAttachment(res, reportPath, 'gpb-debug-report.json', 'application/json; charset=utf-8');
      }
      return;
    }

    if (req.method === 'GET' && pathname === '/api/debug/mobile-report') {
      sendAttachment(
        res,
        mobileReportPath,
        'gpb-mobile-debug-report.json',
        'application/json; charset=utf-8'
      );
      return;
    }

    if (req.method === 'GET' && pathname === '/api/debug/html') {
      sendAttachment(res, htmlDumpPath, 'gpb-dom-sanitized.html', 'text/html; charset=utf-8');
      return;
    }

    if (req.method === 'GET' && pathname === '/api/debug/screenshot') {
      sendAttachment(res, shotPath, 'gpb-screenshot.png', 'image/png');
      return;
    }

    if (req.method === 'GET' && pathname === '/api/debug/logs') {
      const lines = logger
        .getRecentLogs()
        .map((l) => `[${l.ts}] [${l.level.toUpperCase()}] [${l.scope}] ${l.message}`)
        .join('\n');
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': 'text/plain; charset=utf-8',
        'Content-Disposition': 'attachment; filename="zenbridge-logs.txt"',
      });
      res.end(lines || 'Событий пока нет.\n');
      return;
    }

    if (req.method === 'GET' && pathname === '/api/config') {
      sendJson(res, 200, {
        firefly_url: config.fireflyUrl,
        firefly_token_saved: Boolean(config.fireflyToken || vault.has('firefly_token')),
        gpb_entry_url: config.gpbEntryUrl || 'https://online.gpb.ru/',
        gpb_transport_mode: config.gpbTransportMode || 'playwright',
        gpb_access_code_saved: Boolean(vault.has('gpb_access_code')),
        proxy_url_saved: Boolean(config.proxyUrl || vault.has('proxy_url')),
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
        if (body.gpb_entry_url && !isValidGpbEntryUrl(body.gpb_entry_url)) {
          sendJson(res, 400, {
            error: 'URL входа ГПБ должен начинаться с https:// и относиться к *.gpb.ru или *.gazprombank.ru',
          });
          return;
        }
        if (body.proxy_url && String(body.proxy_url).trim() && !isValidProxyUrl(body.proxy_url)) {
          sendJson(res, 400, {
            error: 'Некорректный прокси (ожидается http://, https:// или socks5://)',
          });
          return;
        }
        if (body.clear_gpb_access_code) {
          vault.set('gpb_access_code', '');
        } else if (body.gpb_access_code !== undefined && String(body.gpb_access_code).trim() !== '') {
          const pin = String(body.gpb_access_code).trim();
          if (!/^\d{4}$/.test(pin)) {
            sendJson(res, 400, { error: 'Код доступа ГПБ должен состоять ровно из 4 цифр' });
            return;
          }
          vault.set('gpb_access_code', pin);
        }
        if (body.firefly_token && String(body.firefly_token).trim()) {
          vault.set('firefly_token', String(body.firefly_token).trim());
        }
        if (body.clear_proxy) {
          vault.set('proxy_url', '');
        } else if (body.proxy_url && String(body.proxy_url).trim()) {
          vault.set('proxy_url', String(body.proxy_url).trim());
        }
        saveLocalConfig(config, {
          firefly_url: body.firefly_url ? String(body.firefly_url).trim().replace(/\/+$/, '') : '',
          gpb_entry_url: body.gpb_entry_url
            ? String(body.gpb_entry_url).trim()
            : config.gpbEntryUrl || 'https://online.gpb.ru/',
          gpb_transport_mode: ['playwright', 'mobile_api'].includes(body.gpb_transport_mode)
            ? body.gpb_transport_mode
            : config.gpbTransportMode || 'playwright',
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
      await syncEngine.resetGpb();
      sendJson(res, 200, { ok: true });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/gpb/mobile/status') {
      sendJson(res, 200, syncEngine.getMobileStatus());
      return;
    }

    if (req.method === 'POST' && pathname === '/api/gpb/mobile/probe') {
      if (syncEngine.running) {
        sendJson(res, 409, { error: 'Операция уже выполняется' });
        return;
      }
      void syncEngine
        .probeMobile()
        .catch((err) => logger.warn('gpb-mobile', `Ошибка диагностики мобильного API: ${err.message}`));
      sendJson(res, 202, { ok: true });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/gpb/mobile/connect') {
      if (syncEngine.running) {
        sendJson(res, 409, { error: 'Операция уже выполняется' });
        return;
      }
      void syncEngine
        .connectMobile()
        .catch((err) => logger.warn('gpb-mobile', `Ошибка входа мобильного API: ${err.message}`));
      sendJson(res, 202, { ok: true });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/gpb/mobile/reset') {
      if (syncEngine.running) {
        sendJson(res, 409, { error: 'Нельзя сбросить токены во время активной операции' });
        return;
      }
      syncEngine.resetMobile({ resetDeviceId: false });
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
