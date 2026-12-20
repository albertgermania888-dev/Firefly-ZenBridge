import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright-core';

const DEFAULT_GPB_URL = 'https://online.gpb.ru/';
const GPB_ALLOWED_HOST = /(?:^|\.)(?:gpb\.ru|gazprombank\.ru)$/i;

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-auth-token',
  'x-access-token',
  'x-xsrf-token',
  'x-csrf-token',
  'x-session-id',
]);

function sanitizeUrlForDebug(rawUrl) {
  if (!rawUrl) return '';
  if (rawUrl.startsWith('data:')) return 'data:[omitted]';
  if (rawUrl.startsWith('blob:')) return 'blob:[omitted]';
  try {
    const u = new URL(rawUrl);
    return `${u.origin}${u.pathname}`.slice(0, 200);
  } catch {
    return String(rawUrl).split('?')[0].slice(0, 200);
  }
}

function sanitizeHeaders(headersObj) {
  const clean = {};
  for (const [k, v] of Object.entries(headersObj || {})) {
    const lower = k.toLowerCase();
    clean[lower] = SENSITIVE_HEADER_NAMES.has(lower) ? '[REDACTED]' : String(v).slice(0, 200);
  }
  return clean;
}

function sanitizeHtmlSnapshot(rawHtml, logger) {
  let html = String(rawHtml || '').slice(0, 350_000);
  // Вырезаем тело inline <script> тегов, чтобы туда не попали токены/CSRF/сессионные данные
  html = html.replace(/<script\b([^>]*)>[\s\S]*?<\/script>/gi, '<script$1>/* stripped */</script>');
  // Очищаем value у input-полей
  html = html.replace(/(<input\b[^>]*\bvalue=)(["'])[^"']*\2/gi, '$1""');
  return logger.redact(html).slice(0, 250_000);
}

function checkRussianCaCerts() {
  const rootPath = '/usr/local/share/ca-certificates/russian-trusted/russian_trusted_root_ca.crt';
  const subPath = '/usr/local/share/ca-certificates/russian-trusted/russian_trusted_sub_ca.crt';
  const sysBundle = '/etc/ssl/certs/ca-certificates.crt';
  const inspect = (p) => {
    try {
      const st = fs.statSync(p);
      return { exists: true, bytes: st.size };
    } catch {
      return { exists: false, bytes: 0 };
    }
  };
  return {
    russianRootCa: inspect(rootPath),
    russianSubCa: inspect(subPath),
    systemBundle: inspect(sysBundle),
    nodeExtraCaCerts: process.env.NODE_EXTRA_CA_CERTS || '',
  };
}

function resolveSafeEntryUrl(candidate) {
  try {
    const u = new URL(candidate || DEFAULT_GPB_URL);
    if (u.protocol === 'https:' && GPB_ALLOWED_HOST.test(u.hostname)) {
      return u.toString();
    }
  } catch {
    // fallback
  }
  return DEFAULT_GPB_URL;
}

function writePrivateFile(filePath, content) {
  fs.writeFileSync(filePath, content, { mode: 0o600 });
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // ignore
  }
}

async function clickContinueButton(page) {
  const submitBtn = page
    .locator(
      'button:has-text("Продолжить"), button:has-text("Далее"), button:has-text("Получить код"), button:has-text("Подтвердить"), button:has-text("Войти"), button[type="submit"]'
    )
    .first();
  if (await submitBtn.isVisible().catch(() => false)) {
    const disabled = await submitBtn.isDisabled().catch(() => false);
    if (!disabled) {
      await submitBtn.click().catch(() => {});
      return true;
    }
  }
  await page.keyboard.press('Enter').catch(() => {});
  return false;
}

async function clickSkipAccessCodeButton(page) {
  const skipBtn = page
    .locator(
      'button:has-text("Создать позже"), a:has-text("Создать позже"), [role="button"]:has-text("Создать позже"), button:has-text("Настроить позже"), button:has-text("Пропустить"), a:has-text("Пропустить")'
    )
    .first();
  if (await skipBtn.isVisible().catch(() => false)) {
    await skipBtn.click().catch(() => {});
    return true;
  }
  return false;
}

async function detectAuthScreen(page) {
  return page
    .evaluate(() => {
      const isVisible = (el) => {
        if (!el) return false;
        const style = window.getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
          return false;
        }
        const rect = el.getBoundingClientRect();
        return rect.width > 0 && rect.height > 0;
      };

      const url = window.location.href || '';
      const text = (document.body?.innerText || '').replace(/\s+/g, ' ').trim();
      const lower = text.toLowerCase();
      const visibleInputs = [...document.querySelectorAll('input')].filter((el) => {
        const type = (el.getAttribute('type') || 'text').toLowerCase();
        if (['hidden', 'checkbox', 'radio', 'submit', 'button'].includes(type)) return false;
        return isVisible(el);
      });

      const hasPhone = visibleInputs.some((el) => {
        const type = (el.getAttribute('type') || '').toLowerCase();
        const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
        const name = (el.getAttribute('name') || '').toLowerCase();
        return type === 'tel' || ac === 'tel' || name.includes('phone');
      });

      const hasPassword = visibleInputs.some(
        (el) => (el.getAttribute('type') || '').toLowerCase() === 'password'
      );

      const singleCharOtpBoxes = visibleInputs.filter((el) => {
        const maxLen = el.getAttribute('maxlength');
        return maxLen === '1';
      });

      const hasOtpInput =
        singleCharOtpBoxes.length >= 4 ||
        visibleInputs.some((el) => {
          const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
          const name = (el.getAttribute('name') || '').toLowerCase();
          const ph = (el.getAttribute('placeholder') || '').toLowerCase();
          return (
            ac === 'one-time-code' ||
            /otp|sms|code|код/.test(name) ||
            /код|sms|смс/.test(ph)
          );
        });

      const isAccessCodeCreate =
        /создайте\s+код\s+доступа|придумайте\s+код\s+доступа|установите\s+код\s+доступа|код\s+для\s+быстрого\s+входа/.test(
          lower
        ) || /создать\s+позже/.test(lower);
      const isAccessCodeRepeat =
        /повторите\s+код\s+доступа|подтвердите\s+код\s+доступа/.test(lower);
      const isAccessCodeEnter =
        /введите\s+код\s+доступа/.test(lower) &&
        !isAccessCodeCreate &&
        !isAccessCodeRepeat;

      const isOtpText = /код из смс|смс|sms|код подтвержден|push|пуш|введите код|отправили код/.test(
        lower
      );
      const isPasswordText = /введите пароль|пароль|пин-код|pin/.test(lower);
      const isCardText = /номер карты|введите.*карты|данные карты/.test(lower);
      const isWafForbidden =
        /forbidden|access denied|request rejected/.test(lower) && text.length < 400;
      const isCaptcha = /капча|captcha|подозрительная активность|доступ ограничен/.test(lower);
      const isLoginUrl = /\/login|\/auth/i.test(url);

      // Важно: вёрстка ГПБ ставит autocomplete="one-time-code" даже на поля "код доступа",
      // поэтому экраны кода доступа ОБЯЗАТЕЛЬНО проверяются раньше, чем SMS/Push OTP.
      let kind = 'unknown';
      if (isWafForbidden) kind = 'waf';
      else if (isCaptcha) kind = 'captcha';
      else if (isAccessCodeCreate && !hasPhone) kind = 'access_code_create';
      else if (isAccessCodeRepeat && visibleInputs.length > 0 && !hasPhone) {
        kind = 'access_code_repeat';
      } else if (isAccessCodeEnter && visibleInputs.length > 0 && !hasPhone) {
        kind = 'access_code';
      } else if (hasPassword || (isPasswordText && visibleInputs.length > 0 && !hasPhone)) {
        kind = 'password';
      } else if (hasOtpInput || (isOtpText && visibleInputs.length > 0 && !hasPhone)) {
        kind = 'otp';
      } else if (isCardText && visibleInputs.length > 0 && !hasPhone) {
        kind = 'card';
      } else if (hasPhone) {
        kind = 'phone';
      } else if (!isLoginUrl && text.length > 100 && visibleInputs.length === 0) {
        kind = 'authenticated';
      }

      return {
        kind,
        isLoginUrl,
        visibleInputsCount: visibleInputs.length,
        singleCharOtpCount: singleCharOtpBoxes.length,
        hasPhone,
        hasPassword,
        hasOtpInput,
        hasSkipAccessCode: /создать\s+позже|настроить\s+позже/.test(lower),
        textPreview: text.slice(0, 600),
      };
    })
    .catch(() => ({
      kind: 'unknown',
      isLoginUrl: false,
      visibleInputsCount: 0,
      singleCharOtpCount: 0,
      hasPhone: false,
      hasPassword: false,
      hasOtpInput: false,
      hasSkipAccessCode: false,
      textPreview: '',
    }));
}

async function fillGpbPhone(page, rawPhone, logger) {
  const phoneInput = page
    .locator('input[type="tel"], input[autocomplete="tel"], input[name*="phone"]')
    .first();

  let digits = String(rawPhone || '').replace(/\D/g, '');
  if (digits.length === 11 && (digits.startsWith('7') || digits.startsWith('8'))) {
    digits = digits.slice(1);
  } else if (digits.length > 10 && digits.startsWith('7')) {
    digits = digits.slice(1);
  }

  await phoneInput.click({ timeout: 10000 });
  const existing = (await phoneInput.inputValue().catch(() => '')) || '';
  const existingDigits = existing.replace(/\D/g, '');

  // В форме ib.online.gpb.ru рядом с input нарисован '+', а внутри поля уже часто стоит '+7'
  if (existingDigits === '7' && digits.length === 10) {
    await phoneInput.press('End').catch(() => {});
    await phoneInput.pressSequentially(digits, { delay: 45 });
  } else if (digits.length === 10) {
    await phoneInput.fill('').catch(() => {});
    await phoneInput.pressSequentially(`7${digits}`, { delay: 45 });
  } else {
    await phoneInput.fill('').catch(() => {});
    await phoneInput.pressSequentially(String(rawPhone || '').replace(/[^\d]/g, ''), { delay: 45 });
  }

  const afterDigits = ((await phoneInput.inputValue().catch(() => '')) || '').replace(/\D/g, '');
  logger.debug('gpb', `Поле телефона заполнено (цифр=${afterDigits.length})`);

  // Если маска сбросила ввод и цифр слишком мало — пробуем запасной fill()
  if (digits.length === 10 && afterDigits.length < 10) {
    await phoneInput.fill(`7${digits}`).catch(() => {});
  }
}

async function fillGpbOtp(page, rawCode, singleCharCount) {
  const code = String(rawCode || '').replace(/\s+/g, '');
  if (singleCharCount >= 4) {
    const boxes = page.locator('input[maxlength="1"]:visible');
    const count = await boxes.count().catch(() => 0);
    for (let i = 0; i < Math.min(count, code.length); i += 1) {
      await boxes.nth(i).click().catch(() => {});
      await boxes.nth(i).fill(code[i]).catch(() => {});
    }
    return;
  }

  const otpInput = page
    .locator(
      'input[autocomplete="one-time-code"], input[name*="otp"], input[name*="sms"], input[name*="code"], input[inputmode="numeric"], input[type="tel"], input[type="text"]'
    )
    .first();
  await otpInput.click({ timeout: 10000 }).catch(() => {});
  await otpInput.fill('').catch(() => {});
  await otpInput.pressSequentially(code, { delay: 50 });
}

/**
 * Автономный парсер Газпромбанка (Playwright + Chromium) с расширенной диагностикой.
 * - Маскирует HeadlessChrome в User-Agent и скрывает navigator.webdriver.
 * - Дожидается рендера микрофронтенда ib-auth и проводит многошаговый вход (телефон -> SMS/Push -> пароль/карта).
 * - Сохраняет обезличенный отладочный пакет (/data/debug/report_latest.json,
 *   gpb_dom_latest.html, gpb_latest.png), доступный для скачивания в веб-UI.
 */
export async function runGpbPlaywright({
  config,
  logger,
  otpQueue,
  dumpOnly = false,
  interactive = false,
  zenStatus = null,
}) {
  const profileDir = path.join(config.profilesDir, 'gazprombank');
  fs.mkdirSync(profileDir, { recursive: true });
  try {
    fs.chmodSync(profileDir, 0o700);
  } catch {
    // ignore
  }

  const latestShotPath = path.join(config.debugDir, 'gpb_latest.png');
  const latestReportPath = path.join(config.debugDir, 'report_latest.json');
  const latestHtmlPath = path.join(config.debugDir, 'gpb_dom_latest.html');

  const entryUrl = resolveSafeEntryUrl(config.gpbEntryUrl);
  const capturedEndpoints = [];
  const schemaSamples = {};
  const accountsMap = new Map();
  const rawOperations = [];
  const networkTrace = [];
  const blockedHosts = {};
  const consoleMessages = [];
  const pageErrors = [];
  const redirectChain = [];
  let blockedThirdParty = 0;
  let mainNavStatus = null;
  let mainNavHeaders = {};
  let diagnosis = 'UNKNOWN';
  let transactionId = '';
  let userAgentUsed = '';
  let webdriverFlag = null;
  let browserVersion = '';
  let domDiagnostics = null;
  let fatalError = null;
  let finalUrl = entryUrl;
  let dateWindowInfo = null;
  const authStepsDone = [];

  let context = null;
  let page = null;

  const saveScreenshot = async (label) => {
    if (!page || (!config.saveDebugScreenshots && !dumpOnly && !interactive)) return null;
    try {
      await page.screenshot({ path: latestShotPath, fullPage: false, timeout: 15000 });
      try {
        fs.chmodSync(latestShotPath, 0o600);
      } catch {
        // ignore
      }
      logger.debug('gpb', `Обновлён локальный скриншот (${label})`);
      return latestShotPath;
    } catch (err) {
      logger.warn('gpb', `Не удалось обновить скриншот (${label}): ${err.message}`);
      return null;
    }
  };

  const captureDomDiagnostics = async () => {
    if (!page) return;
    try {
      finalUrl = sanitizeUrlForDebug(page.url());
      const rawHtml = await page.content().catch(() => '');
      if (rawHtml) {
        writePrivateFile(latestHtmlPath, sanitizeHtmlSnapshot(rawHtml, logger));
      }
      domDiagnostics = await page
        .evaluate(() => {
          const inputs = [...document.querySelectorAll('input')].slice(0, 25).map((el) => ({
            type: el.getAttribute('type') || 'text',
            name: el.getAttribute('name') || '',
            id: el.getAttribute('id') || '',
            autocomplete: el.getAttribute('autocomplete') || '',
            placeholder: (el.getAttribute('placeholder') || '').slice(0, 60),
            visible: Boolean(el.offsetParent),
          }));
          const buttons = [...document.querySelectorAll('button, a[role="button"]')].slice(0, 25).map((el) => ({
            text: (el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 50),
            type: el.getAttribute('type') || '',
            visible: Boolean(el.offsetParent),
          }));
          const iframes = [...document.querySelectorAll('iframe')].slice(0, 10).map((el) => ({
            src: (el.getAttribute('src') || '').split('?')[0].slice(0, 120),
          }));
          return {
            title: (document.title || '').slice(0, 120),
            textPreview: (document.body?.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 1200),
            inputsCount: document.querySelectorAll('input').length,
            buttonsCount: document.querySelectorAll('button').length,
            formsCount: document.querySelectorAll('form').length,
            iframesCount: document.querySelectorAll('iframe').length,
            inputs,
            buttons,
            iframes,
          };
        })
        .catch(() => null);

      if (domDiagnostics) {
        domDiagnostics.textPreview = logger.redact(domDiagnostics.textPreview);
        domDiagnostics.inputs = domDiagnostics.inputs.map((inp) => ({
          ...inp,
          placeholder: logger.redact(inp.placeholder),
        }));
      }
    } catch (err) {
      logger.warn('gpb', `Ошибка сбора DOM-диагностики: ${err.message}`);
    }
  };

  const writeDebugReport = () => {
    const report = {
      generatedAt: new Date().toISOString(),
      mode: dumpOnly ? 'dump' : interactive ? 'connect' : 'sync',
      diagnosis,
      fatalError: fatalError ? logger.redact(fatalError) : null,
      wafTransactionId: transactionId || null,
      entryUrl,
      finalUrl,
      mainNavStatus,
      mainNavHeaders,
      redirectChain,
      environment: {
        nodeVersion: process.version,
        platform: process.platform,
        arch: os.arch(),
        chromiumPath: config.chromiumPath,
        chromiumExists: fs.existsSync(config.chromiumPath),
        browserVersion,
        proxyConfigured: Boolean(config.proxyUrl),
        caCertificates: checkRussianCaCerts(),
        zenPlugins: zenStatus || null,
      },
      fingerprint: {
        userAgentUsed,
        webdriverFlag,
        locale: 'ru-RU',
        timezoneId: 'Europe/Moscow',
        viewport: { width: 1366, height: 900 },
        headless: config.headless,
      },
      stats: {
        accountsFound: accountsMap.size,
        operationsFound: rawOperations.length,
        endpointsCaptured: capturedEndpoints.length,
        blockedThirdParty,
        networkRequestsRecorded: networkTrace.length,
      },
      dateWindow: dateWindowInfo,
      blockedHosts,
      authStepsDone,
      endpoints: capturedEndpoints.slice(0, 40),
      schemaSamples,
      domDiagnostics,
      consoleMessages: consoleMessages.slice(0, 40),
      pageErrors: pageErrors.slice(0, 20),
      networkTrace: networkTrace.slice(0, 150),
      recentLogs: typeof logger.getRecentLogs === 'function' ? logger.getRecentLogs().slice(0, 60) : [],
    };
    writePrivateFile(latestReportPath, JSON.stringify(report, null, 2));
    return report;
  };

  try {
    const launchArgs = [
      '--no-sandbox',
      '--disable-dev-shm-usage',
      '--disable-blink-features=AutomationControlled',
      '--disable-background-networking',
      '--disable-sync',
      '--metrics-recording-only',
      '--no-first-run',
      '--lang=ru-RU',
    ];

    const contextOptions = {
      executablePath: fs.existsSync(config.chromiumPath) ? config.chromiumPath : undefined,
      headless: config.headless,
      viewport: { width: 1366, height: 900 },
      locale: 'ru-RU',
      timezoneId: 'Europe/Moscow',
      extraHTTPHeaders: {
        'Accept-Language': 'ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7',
      },
      args: launchArgs,
    };

    if (config.proxyUrl) {
      try {
        const pUrl = new URL(config.proxyUrl);
        if (['http:', 'https:', 'socks5:'].includes(pUrl.protocol)) {
          contextOptions.proxy = {
            server: `${pUrl.protocol}//${pUrl.host}`,
            username: pUrl.username ? decodeURIComponent(pUrl.username) : undefined,
            password: pUrl.password ? decodeURIComponent(pUrl.password) : undefined,
          };
          logger.info('gpb', `Используется прокси: ${pUrl.protocol}//${pUrl.host}`);
        }
      } catch {
        logger.warn('gpb', 'Некорректный proxy_url — запуск без прокси');
      }
    }

    // Получаем реальную версию Chromium, чтобы убрать маркер HeadlessChrome без расхождения версий
    context = await chromium.launchPersistentContext(profileDir, contextOptions);
    browserVersion = context.browser()?.version() || '';
    const chromeMajor = browserVersion.split('.')[0] || '131';
    userAgentUsed = `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${chromeMajor}.0.0.0 Safari/537.36`;

    // Скрываем признаки автоматизации до выполнения скриптов банка
    await context.addInitScript(() => {
      try {
        Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
        Object.defineProperty(navigator, 'languages', { get: () => ['ru-RU', 'ru', 'en-US', 'en'] });
        if (!window.chrome) {
          window.chrome = { runtime: {} };
        }
      } catch {
        // ignore
      }
    });

    page = context.pages()[0] || (await context.newPage());
    page.setDefaultTimeout(25000);

    // Переопределяем User-Agent на уровне CDP, чтобы убрать HeadlessChrome из заголовков
    try {
      const cdp = await context.newCDPSession(page);
      await cdp.send('Network.setUserAgentOverride', {
        userAgent: userAgentUsed,
        acceptLanguage: 'ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7',
        platform: 'Linux x86_64',
      });
    } catch {
      // ignore if CDP override unsupported
    }

    page.on('console', (msg) => {
      if (consoleMessages.length < 60 && ['error', 'warning'].includes(msg.type())) {
        consoleMessages.push({
          type: msg.type(),
          text: logger.redact(msg.text()).slice(0, 300),
        });
      }
    });

    page.on('pageerror', (err) => {
      if (pageErrors.length < 30) {
        pageErrors.push(logger.redact(err.message).slice(0, 300));
      }
    });

    page.on('requestfailed', (req) => {
      if (networkTrace.length < 150) {
        let host = '';
        try {
          host = new URL(req.url()).hostname;
        } catch {
          host = 'unknown';
        }
        networkTrace.push({
          method: req.method(),
          status: 0,
          host,
          url: sanitizeUrlForDebug(req.url()),
          resourceType: req.resourceType(),
          blocked: false,
          error: req.failure()?.errorText || 'failed',
        });
      }
    });

    // Жёсткий сетевой экран: пропускаем только Газпромбанк, но логируем заблокированные хосты для отладки
    await page.route('**/*', (route) => {
      const req = route.request();
      const reqUrl = req.url();
      if (reqUrl.startsWith('data:') || reqUrl.startsWith('blob:') || reqUrl.startsWith('about:')) {
        return route.continue();
      }
      let parsed = null;
      try {
        parsed = new URL(reqUrl);
      } catch {
        parsed = null;
      }
      if (parsed && parsed.protocol === 'https:' && GPB_ALLOWED_HOST.test(parsed.hostname)) {
        return route.continue();
      }
      blockedThirdParty += 1;
      const host = parsed?.hostname || 'invalid-url';
      blockedHosts[host] = (blockedHosts[host] || 0) + 1;
      if (networkTrace.length < 150) {
        networkTrace.push({
          method: req.method(),
          status: 0,
          host,
          url: sanitizeUrlForDebug(reqUrl),
          resourceType: req.resourceType(),
          blocked: true,
        });
      }
      return route.abort('blockedbyclient');
    });

    // Перехват JSON-ответов API банка и запись обезличенной сетевой трассы
    page.on('response', async (response) => {
      try {
        const resUrl = response.url();
        let parsedUrl;
        try {
          parsedUrl = new URL(resUrl);
        } catch {
          return;
        }

        const ct = response.headers()['content-type'] || '';
        if (networkTrace.length < 150) {
          networkTrace.push({
            method: response.request().method(),
            status: response.status(),
            host: parsedUrl.hostname,
            url: sanitizeUrlForDebug(resUrl),
            resourceType: response.request().resourceType(),
            contentType: ct.split(';')[0].slice(0, 60),
            blocked: false,
          });
        }

        if (!GPB_ALLOWED_HOST.test(parsedUrl.hostname)) return;
        if (!ct.includes('application/json')) return;
        if (response.status() < 200 || response.status() >= 300) return;

        const json = await response.json().catch(() => null);
        if (!json || typeof json !== 'object') return;

        const pathHint = parsedUrl.pathname.slice(0, 140);
        const endpointKind = classifyGpbEndpoint(pathHint);
        if (endpointKind !== 'ignore') {
          capturedEndpoints.push({
            path: pathHint,
            kind: endpointKind,
            status: response.status(),
            topKeys: Object.keys(json).slice(0, 12),
          });
          // Сохраняем только обезличенную схему (ключи и типы, без значений!)
          if (
            ['cards', 'accounts', 'deposits', 'operations'].includes(endpointKind) &&
            !schemaSamples[pathHint] &&
            Object.keys(schemaSamples).length < 10
          ) {
            schemaSamples[pathHint] = extractSchemaSample(json, 5);
          }
          if (['cards', 'accounts', 'deposits'].includes(endpointKind)) {
            extractAccountsFromPayload(json, accountsMap, config, endpointKind);
          }
          if (endpointKind === 'operations' || endpointKind === 'generic') {
            extractOperationsFromPayload(json, rawOperations, accountsMap, config);
          }
        }
      } catch {
        // Игнорируем потоковые/прерванные ответы
      }
    });

    logger.info('gpb', `Открытие ${entryUrl} (маскировка HeadlessChrome + блокировка 3-х лиц)...`);
    let navRes = null;
    try {
      navRes = await page.goto(entryUrl, { waitUntil: 'domcontentloaded', timeout: 45000 });
    } catch (navErr) {
      if (/ERR_CERT|SSL|TLS|CERTIFICATE/i.test(navErr.message)) {
        diagnosis = 'TLS_ERROR';
        throw new Error(`GPB_TLS_ERROR: ошибка проверки сертификата РФ (${navErr.message})`);
      }
      diagnosis = 'NAVIGATION_ERROR';
      throw navErr;
    }

    if (navRes) {
      mainNavStatus = navRes.status();
      mainNavHeaders = sanitizeHeaders(navRes.headers());
      let r = navRes.request();
      while (r) {
        redirectChain.unshift(sanitizeUrlForDebug(r.url()));
        r = r.redirectedFrom();
      }
    }

    // Ждём рендера микрофронтенда входа ib-auth или личного кабинета (до 25 сек вместо фиксированных 3.5 сек)
    let authState = await detectAuthScreen(page);
    const waitDeadline = Date.now() + 25000;
    while (Date.now() < waitDeadline) {
      if (
        mainNavStatus === 403 ||
        ['waf', 'captcha', 'phone', 'otp', 'password', 'card', 'authenticated'].includes(
          authState.kind
        ) ||
        accountsMap.size > 0
      ) {
        break;
      }
      await page.waitForTimeout(700);
      authState = await detectAuthScreen(page);
    }

    webdriverFlag = await page.evaluate(() => navigator.webdriver).catch(() => null);
    await captureDomDiagnostics();

    const bodyText = domDiagnostics?.textPreview || authState.textPreview || '';
    const txMatch = bodyText.match(/Transaction\s*ID\s*:\s*([A-Za-z0-9\-]{8,64})/i);
    if (txMatch) {
      transactionId = txMatch[1];
    }

    // Детект WAF / HTTP 403 / блокировки по IP или отпечатку браузера
    if (mainNavStatus === 403 || authState.kind === 'waf') {
      diagnosis = 'WAF_FORBIDDEN';
      await saveScreenshot('waf_forbidden');
      const hint = transactionId ? ` Transaction ID: ${transactionId}.` : '';
      fatalError = `HTTP ${mainNavStatus || 403} Forbidden — WAF/антифрод Газпромбанка отклонил запрос (возможна блокировка headless-браузера, зарубежного IP/VPN или хостинг-провайдера).${hint} Скачайте отчёт в блоке «Отладка».`;
      logger.error('gpb', fatalError);
      throw new Error(`GPB_WAF_FORBIDDEN:${fatalError}`);
    }

    if (authState.kind === 'captcha') {
      diagnosis = 'ANTIFRAUD_CAPTCHA';
      await saveScreenshot('antifraud');
      fatalError = 'Обнаружена капча или проверка антифрода Газпромбанка.';
      throw new Error('GPB_ANTIFRAUD_CHALLENGE');
    }

    // Закрываем баннер cookies, чтобы не перекрывал кнопки входа
    const cookieClose = page.locator('button:has-text("Закрыть")').first();
    if (await cookieClose.isVisible().catch(() => false)) {
      await cookieClose.click().catch(() => {});
    }

    // Многошаговая авторизация: телефон -> SMS/Push-код -> пароль -> создание/пропуск кода доступа -> повтор кода -> ЛК
    const attempts = {
      phone: 0,
      otp: 0,
      password: 0,
      card: 0,
      access_code: 0,
      access_code_create: 0,
      access_code_repeat: 0,
    };
    const interactiveKinds = [
      'phone',
      'otp',
      'password',
      'card',
      'access_code',
      'access_code_create',
      'access_code_repeat',
    ];
    for (let step = 0; step < 10; step += 1) {
      authState = await detectAuthScreen(page);
      if (accountsMap.size > 0 || authState.kind === 'authenticated') {
        break;
      }
      if (authState.kind === 'waf') {
        diagnosis = 'WAF_FORBIDDEN';
        await saveScreenshot('waf_forbidden');
        fatalError = 'WAF/антифрод Газпромбанка заблокировал страницу во время входа.';
        throw new Error(`GPB_WAF_FORBIDDEN:${fatalError}`);
      }
      if (authState.kind === 'captcha') {
        diagnosis = 'ANTIFRAUD_CAPTCHA';
        await saveScreenshot('antifraud');
        fatalError = 'Обнаружена капча или проверка антифрода Газпромбанка.';
        throw new Error('GPB_ANTIFRAUD_CHALLENGE');
      }

      if (!interactiveKinds.includes(authState.kind)) {
        if (!authState.isLoginUrl) break;
        await page.waitForTimeout(1500);
        continue;
      }

      const kind = authState.kind;

      // На экране «Создайте код доступа» сначала пытаемся пропустить шаг через «Создать позже»
      if (kind === 'access_code_create' && authState.hasSkipAccessCode) {
        await saveScreenshot('skip_access_code_prompt');
        const skipped = await clickSkipAccessCodeButton(page);
        if (skipped) {
          logger.info('gpb', 'На экране «Создайте код доступа» автоматически нажата кнопка «Создать позже»');
          authStepsDone.push('access_code_skipped');
          await page.waitForTimeout(2500);
          await saveScreenshot('after_skip_access_code');
          continue;
        }
      }

      if (attempts[kind] >= 2) {
        diagnosis = 'AUTH_FAILED';
        await saveScreenshot(`auth_stuck_${kind}`);
        fatalError = `Авторизация остановилась на шаге «${kind}» после 2 попыток — проверьте скриншот и отчёт.`;
        throw new Error(`GPB_AUTH_STUCK:${kind}`);
      }
      attempts[kind] += 1;

      await saveScreenshot(`auth_${kind}_${attempts[kind]}`);

      if (!interactive) {
        diagnosis = 'LOGIN_REQUIRED';
        fatalError = 'Сессия не авторизована — нажмите «Подключить / Проверить вход» для ввода телефона и кода подтверждения.';
        throw new Error('GPB_SESSION_EXPIRED_USE_WEB_UI');
      }

      try {
        if (kind === 'phone') {
          diagnosis = 'PHONE_REQUIRED';
          logger.info('gpb', 'Открыт экран входа ГПБ — ожидание номера телефона на веб-странице');
          const phone = await otpQueue.requestInput({
            source: 'gazprombank',
            kind: 'phone',
            prompt:
              attempts.phone > 1
                ? 'Газпромбанк снова просит телефон. Введите номер в формате +79XXXXXXXXX'
                : 'Введите номер телефона для входа в Газпромбанк (например, +79991234567)',
          });
          await fillGpbPhone(page, phone, logger);
          await clickContinueButton(page);
          authStepsDone.push('phone');
        } else if (kind === 'otp') {
          diagnosis = 'OTP_REQUIRED';
          logger.info('gpb', 'Газпромбанк запросил SMS/Push-код — ожидание ввода на веб-странице');
          const code = await otpQueue.requestInput({
            source: 'gazprombank',
            kind: 'otp',
            prompt:
              attempts.otp > 1
                ? 'Введите SMS/Push-код повторно (проверьте последнее сообщение от ГПБ)'
                : 'Введите одноразовый SMS/Push-код от Газпромбанка',
          });
          await fillGpbOtp(page, code, authState.singleCharOtpCount);
          await page.waitForTimeout(900);
          if ((await detectAuthScreen(page)).kind === 'otp') {
            await clickContinueButton(page);
          }
          authStepsDone.push('otp');
        } else if (kind === 'password') {
          diagnosis = 'PASSWORD_REQUIRED';
          logger.info('gpb', 'Газпромбанк запросил пароль — ожидание ввода на веб-странице');
          const pwd = await otpQueue.requestInput({
            source: 'gazprombank',
            kind: 'password',
            prompt: 'Введите пароль к личному кабинету Газпромбанка',
          });
          const pwdInput = page.locator('input[type="password"]').first();
          await pwdInput.click({ timeout: 10000 }).catch(() => {});
          await pwdInput.fill(pwd);
          await clickContinueButton(page);
          authStepsDone.push('password');
        } else if (kind === 'access_code_create') {
          diagnosis = 'ACCESS_CODE_CREATE';
          logger.info('gpb', 'Газпромбанк просит придумать 4-значный код доступа (кнопка пропуска не найдена)');
          const pin = await otpQueue.requestInput({
            source: 'gazprombank',
            kind: 'access_code_create',
            prompt: 'Придумайте 4-значный код доступа для входа в ГПБ (запомните его — на следующем шаге банк попросит повторить)',
          });
          await fillGpbOtp(page, pin, authState.singleCharOtpCount);
          authStepsDone.push('access_code_create');
        } else if (kind === 'access_code_repeat') {
          diagnosis = 'ACCESS_CODE_REPEAT';
          logger.info('gpb', 'Газпромбанк просит повторить придуманный код доступа');
          const pinRepeat = await otpQueue.requestInput({
            source: 'gazprombank',
            kind: 'access_code_repeat',
            prompt:
              attempts.access_code_repeat > 1
                ? 'Коды не совпали или форма не приняла ввод — повторите 4-значный код доступа'
                : 'Повторите тот же 4-значный код доступа, который вы задали на предыдущем шаге',
          });
          await fillGpbOtp(page, pinRepeat, authState.singleCharOtpCount);
          authStepsDone.push('access_code_repeat');
        } else if (kind === 'access_code') {
          diagnosis = 'ACCESS_CODE_REQUIRED';
          logger.info('gpb', 'Газпромбанк запросил ранее созданный код доступа');
          const pin = await otpQueue.requestInput({
            source: 'gazprombank',
            kind: 'access_code',
            prompt: 'Введите ваш 4-значный код доступа от Газпромбанка',
          });
          await fillGpbOtp(page, pin, authState.singleCharOtpCount);
          authStepsDone.push('access_code');
        } else if (kind === 'card') {
          diagnosis = 'CARD_REQUIRED';
          logger.info('gpb', 'Газпромбанк запросил номер карты для первого входа');
          const cardNum = await otpQueue.requestInput({
            source: 'gazprombank',
            kind: 'card',
            prompt: 'Введите номер карты Газпромбанка (банк просит для первого входа; нигде не сохраняется)',
          });
          const cardInput = page.locator('input:visible').first();
          await cardInput.click({ timeout: 10000 }).catch(() => {});
          await cardInput.fill(cardNum.replace(/\s+/g, ''));
          await clickContinueButton(page);
          authStepsDone.push('card');
        }
      } catch (inputErr) {
        if (/INPUT_TIMEOUT/.test(inputErr.message)) {
          diagnosis = 'AUTH_TIMEOUT';
          fatalError = 'Время ожидания ввода телефона или кода подтверждения истекло.';
        } else if (/INPUT_CANCELLED/.test(inputErr.message)) {
          diagnosis = 'AUTH_CANCELLED';
          fatalError = 'Вход отменён пользователем на веб-странице аддона.';
        }
        throw inputErr;
      }

      // Ждём смены экрана до 12 секунд после отправки шага
      const nextDeadline = Date.now() + 12000;
      const prevKind = kind;
      await page.waitForTimeout(1800);
      while (Date.now() < nextDeadline) {
        const probe = await detectAuthScreen(page);
        if (probe.kind !== prevKind || accountsMap.size > 0 || !probe.isLoginUrl) {
          break;
        }
        await page.waitForTimeout(900);
      }
      await saveScreenshot(`after_${kind}_${attempts[kind]}`);
    }

    await page.waitForTimeout(2500);

    // Если всё ещё на /login без данных — фиксируем точный диагноз, не маскируя это под пустой парсинг
    const postAuthState = await detectAuthScreen(page);
    if (
      postAuthState.isLoginUrl &&
      accountsMap.size === 0 &&
      interactiveKinds.includes(postAuthState.kind)
    ) {
      diagnosis = 'LOGIN_REQUIRED';
      await saveScreenshot('login_still_required');
      fatalError = `Страница осталась на экране входа (${postAuthState.kind}). Проверьте скриншот и повторите попытку.`;
      logger.warn('gpb', fatalError);
    }

    if (accountsMap.size === 0 && !postAuthState.isLoginUrl) {
      await scrapeProductsDomFallback(page, accountsMap, config);
    }

    let usedDomFallback = false;
    if (!postAuthState.isLoginUrl) {
      const historyLink = page
        .locator('a:has-text("История"), button:has-text("История"), a[href*="history"]')
        .first();
      if (await historyLink.isVisible().catch(() => false)) {
        await historyLink.click().catch(() => {});
        await page.waitForTimeout(3000);
      }

      for (let step = 0; step < 5; step += 1) {
        await page.mouse.wheel(0, 900);
        await page.waitForTimeout(1100 + Math.floor(Math.random() * 500));
      }

      if (rawOperations.length === 0) {
        usedDomFallback = true;
        logger.warn('gpb', 'JSON-операции не перехвачены — запуск DOM fallback (historyCell)');
        const domOps = await scrapeDomFallback(page, accountsMap, config);
        rawOperations.push(...domOps);
      }
    }

    // Применяем фильтр периода синхронизации (lookbackDays)
    const lookbackDays = Math.max(1, Math.min(365, Number(config.lookbackDays) || 14));
    const filtered = filterOperationsByLookback(rawOperations, lookbackDays);
    const finalOperations = filtered.operations;
    dateWindowInfo = {
      lookbackDays,
      from: filtered.from,
      to: filtered.to,
      operationsBeforeFilter: rawOperations.length,
      operationsAfterFilter: finalOperations.length,
      filteredOut: filtered.filteredOut,
      note:
        lookbackDays > 30
          ? 'Стандартный экран истории ГПБ загружает ~1 месяц; для более глубокого периода выберите диапазон в ЛК.'
          : null,
    };
    if (lookbackDays > 30) {
      logger.info('gpb', dateWindowInfo.note);
    }
    if (filtered.filteredOut > 0) {
      logger.info(
        'gpb',
        `Фильтр периода (${lookbackDays} дн., ${filtered.from} — ${filtered.to}): оставлено=${finalOperations.length}, отсеяно старых=${filtered.filteredOut}`
      );
    }

    await captureDomDiagnostics();
    await saveScreenshot(dumpOnly ? 'dump' : 'complete');

    const discoveredAccounts = [...accountsMap.values()].filter((a) => isReadableName(a.bankName));
    if (discoveredAccounts.length > 0 || finalOperations.length > 0) {
      diagnosis = 'OK';
    } else if (diagnosis !== 'LOGIN_REQUIRED') {
      diagnosis = 'NO_DATA_EXTRACTED';
    }

    let dumpFile = null;
    if (dumpOnly) {
      dumpFile = path.join(config.debugDir, 'gpb_structure_latest.json');
      writePrivateFile(
        dumpFile,
        JSON.stringify(
          {
            capturedAt: new Date().toISOString(),
            url: sanitizeUrlForDebug(page.url()),
            mainNavStatus,
            diagnosis,
            dateWindow: dateWindowInfo,
            blockedThirdPartyRequests: blockedThirdParty,
            blockedHosts,
            endpoints: capturedEndpoints,
            schemaSamples,
            accountsFound: discoveredAccounts.map((a) => ({
              bankAccountId: a.bankAccountId,
              bankName: a.bankName,
              kind: a.kind,
              accountRole: a.accountRole,
              last4: a.last4,
              currency: a.currency,
            })),
            operationsCount: finalOperations.length,
            usedDomFallback,
          },
          null,
          2
        )
      );
    }

    logger.info(
      'gpb',
      `Сессия завершена: статус=${mainNavStatus ?? '?'}, диагноз=${diagnosis}, счетов/карт=${discoveredAccounts.length}, операций=${finalOperations.length} (всего найдено=${rawOperations.length}, период=${lookbackDays} дн.), заблокировано 3-х лиц=${blockedThirdParty}`
    );

    return {
      source: 'gazprombank',
      transport: usedDomFallback ? 'playwright-dom' : 'playwright-json',
      diagnosis,
      mainNavStatus,
      dateWindow: dateWindowInfo,
      accounts: discoveredAccounts,
      transactions: finalOperations,
      endpoints: capturedEndpoints,
      blockedThirdParty,
      dumpFile,
    };
  } catch (err) {
    fatalError = fatalError || err.message;
    await saveScreenshot('error');
    await captureDomDiagnostics();
    throw err;
  } finally {
    writeDebugReport();
    if (context) {
      await context.close().catch(() => {});
    }
  }
}

export function clearGpbSession(config, logger) {
  const profileDir = path.join(config.profilesDir, 'gazprombank');
  const zenFile = path.join(config.zenStorageDir, 'gazprombank.json');
  const targets = [
    profileDir,
    zenFile,
    path.join(config.debugDir, 'gpb_latest.png'),
    path.join(config.debugDir, 'gpb_structure_latest.json'),
    path.join(config.debugDir, 'report_latest.json'),
    path.join(config.debugDir, 'gpb_dom_latest.html'),
  ];

  for (const target of targets) {
    if (fs.existsSync(target)) {
      fs.rmSync(target, { recursive: true, force: true });
    }
  }
  fs.mkdirSync(profileDir, { recursive: true });
  try {
    fs.chmodSync(profileDir, 0o700);
  } catch {
    // ignore
  }
  logger.info('gpb', 'Сессия, профиль Chromium и локальные отладочные файлы удалены');
}

const IGNORED_ENDPOINT_RE =
  /\/(order|orders|loyalty|bonus|bonuses|nbo|banners|education|tariff|tariffs|feature|features|personal\/info|getusersettings|getscenario|selector|introslide|chat|notification|notifications|document|documents|offer|offers|promo)\b|settings\.json$|meta\.json$/i;

const IGNORED_ACCOUNT_SUBKEYS_RE =
  /^(tariff|tariffs|rate|rates|conditions|limits|limit|bonus|bonuses|loyalty|cashback|promo|promotions|offers|offer|banners|banner|notifications|settings|meta|error|errors|actions|badges|features|design|image|images|icon|icons|tags|links|documents|restrictions|permissions|privileges|program|programs|interest|schedule|history|operations|transactions)$/i;

const CANCELLED_STATUS_RE = /cancel|declin|reject|fail|error|revers|void|отмен|отклон/i;

export function pickText(val) {
  if (val === null || val === undefined) return '';
  if (typeof val === 'string') {
    const s = val.replace(/\s+/g, ' ').trim();
    if (!s || /^\[object\s+object\]$/i.test(s)) return '';
    return s;
  }
  if (typeof val === 'number') return '';
  if (typeof val === 'object' && !Array.isArray(val)) {
    const keys = [
      'value',
      'text',
      'displayName',
      'shortName',
      'longName',
      'name',
      'title',
      'label',
      'ru',
      'alias',
    ];
    for (const k of keys) {
      if (typeof val[k] === 'string') {
        const s = val[k].replace(/\s+/g, ' ').trim();
        if (s && !/^\[object\s+object\]$/i.test(s)) return s;
      }
    }
  }
  return '';
}

export function isReadableName(val) {
  const s = pickText(val);
  if (!s || s.length < 2) return false;
  if (/^\[object\s+object\]$/i.test(s)) return false;
  return /[A-Za-zА-Яа-яЁё0-9]/.test(s);
}

export function classifyGpbEndpoint(pathname) {
  const p = String(pathname || '').toLowerCase();
  if (!p) return 'ignore';
  if (IGNORED_ENDPOINT_RE.test(p)) return 'ignore';
  if (/\/client\/card\/list\b/.test(p)) return 'cards';
  if (/\/client\/account\/list\b/.test(p)) return 'accounts';
  if (/\/client\/deposit\/list\b/.test(p)) return 'deposits';
  if (/\/operation\/list\b|\/operation\/history\b|\/transaction\/list\b|\/history\/operation/.test(p)) {
    return 'operations';
  }
  if (/\/client\/(credit|loan|wallet|saving)\/list\b/.test(p)) return 'accounts';
  return 'ignore';
}

export function extractSchemaSample(node, maxDepth = 5, depth = 0) {
  if (node === null) return 'null';
  if (node === undefined) return 'undefined';
  const t = typeof node;
  if (t !== 'object') return t;
  if (depth >= maxDepth) return Array.isArray(node) ? `array(${node.length})` : 'object';
  if (Array.isArray(node)) {
    return {
      _type: 'array',
      _len: node.length,
      _sample: node.length > 0 ? extractSchemaSample(node[0], maxDepth, depth + 1) : 'empty',
    };
  }
  const out = {};
  const keys = Object.keys(node).slice(0, 28);
  for (const k of keys) {
    out[k] = extractSchemaSample(node[k], maxDepth, depth + 1);
  }
  if (Object.keys(node).length > 28) {
    out._moreKeys = Object.keys(node).length - 28;
  }
  return out;
}

function detectProductKind(rawName, rawType, endpointKind = 'generic') {
  const text = `${rawName || ''} ${rawType || ''}`.toLowerCase();
  if (/кредитн|credit\s*card|\bcc\b/.test(text)) {
    return { kind: 'credit', accountRole: 'ccAsset', defaultPrefix: 'Кредитная карта' };
  }
  if (/накоп|копилк|saving|процент|копить|доход|управляй\s+проц|понятный\s+проц/.test(text)) {
    return { kind: 'savings', accountRole: 'savingAsset', defaultPrefix: 'Накопительный счёт' };
  }
  if (/вклад|депозит|deposit/.test(text) || endpointKind === 'deposits') {
    return { kind: 'deposit', accountRole: 'savingAsset', defaultPrefix: 'Вклад' };
  }
  if (
    endpointKind === 'accounts' ||
    (/текущ|расч[её]тн|сч[её]т|account|current/.test(text) && !/карт|card/.test(text))
  ) {
    return { kind: 'current', accountRole: 'defaultAsset', defaultPrefix: 'Счёт ГПБ' };
  }
  return { kind: 'card', accountRole: 'defaultAsset', defaultPrefix: 'Карта ГПБ' };
}

function extractLast4(node) {
  if (!node || typeof node !== 'object') return '';
  const candidates = [
    node.maskedNumber,
    node.cardNumber,
    node.panMasked,
    node.accountNumber,
    node.number,
    node.last4,
    node.lastDigits,
    node.suffix,
    node.shortNumber,
    node.title,
    node.name,
  ];
  for (const c of candidates) {
    const str = pickText(c) || (typeof c === 'number' ? String(c) : '');
    if (!str) continue;
    const starMatch = str.match(/(?:\*|•+|x{2,})\s*(\d{4})\b/i);
    if (starMatch) return starMatch[1];
    const match = str.match(/(\d{4})\s*$/);
    if (match) return match[1];
  }
  return '';
}

function buildBankAccountId(rawId, kind, last4, bankName) {
  const cleanId = pickText(rawId) || (typeof rawId === 'number' ? String(rawId) : '');
  if (cleanId) {
    return 'gpb-' + cleanId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48);
  }
  const hash = crypto
    .createHash('sha1')
    .update(`${kind}|${last4}|${String(bankName).toLowerCase()}`)
    .digest('hex')
    .slice(0, 10);
  return `gpb-${kind}-${last4 || hash}`;
}

function formatUniqueDisplayName(rawName, defaultPrefix, last4, currency, defaultCurrency) {
  const picked = pickText(rawName);
  const base = (picked || defaultPrefix).replace(/\s+/g, ' ').trim();
  const hasLast4 = last4 && base.includes(last4);
  const withLast4 = last4 && !hasLast4 ? `${base} •• ${last4}` : base;
  const withCurr =
    currency && currency !== defaultCurrency && !withLast4.toUpperCase().includes(currency)
      ? `${withLast4} (${currency})`
      : withLast4;
  return withCurr.slice(0, 110);
}

function parseNumericAmount(raw) {
  if (raw === null || raw === undefined) return NaN;
  if (typeof raw === 'number') return raw;
  if (typeof raw === 'string') {
    const cleaned = raw
      .replace(/[\s\u00A0\u202F]/g, '')
      .replace(/[\u2212\u2013\u2014]/g, '-')
      .replace(',', '.')
      .replace(/[^\d.\-]/g, '');
    return cleaned ? Number(cleaned) : NaN;
  }
  if (typeof raw === 'object') {
    const inner = raw.value ?? raw.amount ?? raw.sum ?? raw.money ?? raw.minor;
    if (inner !== undefined) return parseNumericAmount(inner);
  }
  return NaN;
}

function extractCurrency(raw, fallback = 'RUB') {
  const c =
    pickText(raw?.currencyCode) ||
    pickText(raw?.currency) ||
    pickText(raw?.isoCode) ||
    pickText(raw?.code) ||
    pickText(fallback) ||
    'RUB';
  const upper = c.toUpperCase();
  if (upper === 'RUR' || upper === '₽') return 'RUB';
  return /^[A-Z]{3}$/.test(upper) ? upper : 'RUB';
}

export function extractAccountsFromPayload(payload, accountsMap, config, endpointKind = 'generic') {
  if (endpointKind === 'ignore' || endpointKind === 'operations') return;
  const candidates = [];

  const isClosedProduct = (node) => {
    const statusText = `${pickText(node.status)} ${pickText(node.state)} ${pickText(node.cardStatus)}`.toLowerCase();
    return /closed|blocked_forever|archived|закрыт|архив/.test(statusText);
  };

  const walk = (node, depth = 0) => {
    if (!node || depth > 5) return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }
    if (typeof node !== 'object') return;

    const rawName =
      pickText(node.alias) ||
      pickText(node.displayName) ||
      pickText(node.productName) ||
      pickText(node.cardName) ||
      pickText(node.accountName) ||
      pickText(node.shortName) ||
      pickText(node.title) ||
      pickText(node.name);

    const balObj =
      node.balance ??
      node.availableBalance ??
      node.accountBalance ??
      node.ownFunds ??
      node.rest ??
      node.currentBalance;
    const balanceVal = parseNumericAmount(balObj);
    const hasBalance = Number.isFinite(balanceVal);
    const last4 = extractLast4(node);
    const rawId = node.extId || node.productId || node.accountId || node.cardId || node.id || '';
    const hasRealProductId = Boolean(
      node.extId || node.productId || node.accountNumber || node.maskedNumber || node.cardNumber || node.panMasked || last4
    );
    const isTxLike = Boolean(node.operationDate || node.transDate || node.merchant || node.operationId);

    if (
      rawName &&
      isReadableName(rawName) &&
      !isTxLike &&
      (hasBalance || (['cards', 'accounts', 'deposits'].includes(endpointKind) && hasRealProductId && rawId))
    ) {
      if (!isClosedProduct(node)) {
        candidates.push({ node, rawName, balObj, balanceVal, hasBalance, last4, rawId });
      }
      // Не спускаемся внутрь уже распознанного продукта, чтобы не цеплять вложенные тарифы/бонусы
      return;
    }

    for (const [key, val] of Object.entries(node)) {
      if (IGNORED_ACCOUNT_SUBKEYS_RE.test(key)) continue;
      if (val && typeof val === 'object') walk(val, depth + 1);
    }
  };
  walk(payload);

  for (const { node, rawName, balObj, balanceVal, hasBalance, last4, rawId } of candidates) {
    const rawType =
      pickText(node.type) ||
      pickText(node.productType) ||
      pickText(node.kind) ||
      pickText(node.category) ||
      '';
    const { kind, accountRole, defaultPrefix } = detectProductKind(rawName, rawType, endpointKind);
    const currency = extractCurrency(
      typeof balObj === 'object' && balObj ? balObj : node,
      node.currency || config.accountCurrency || 'RUB'
    );

    const bankName = formatUniqueDisplayName(
      rawName,
      defaultPrefix,
      last4,
      currency,
      config.accountCurrency || 'RUB'
    );
    if (!isReadableName(bankName)) continue;

    const bankAccountId = buildBankAccountId(rawId, kind, last4, bankName);
    accountsMap.set(bankAccountId, {
      bankAccountId,
      bankName,
      fireflyName: bankName,
      last4,
      kind,
      currency,
      balance: hasBalance ? balanceVal : null,
      accountRole,
      enabled: true,
    });
  }
}

function matchAccountForOperation(node, accountsMap, config) {
  const opAccId = node.accountId || node.productId || node.account?.id || node.cardId || node.extProductId || '';
  if (opAccId) {
    const exactId = buildBankAccountId(opAccId, 'card', '', '');
    if (accountsMap.has(exactId)) {
      return accountsMap.get(exactId);
    }
  }

  const last4 =
    extractLast4(node.account) ||
    extractLast4(node.card) ||
    extractLast4(node.product) ||
    extractLast4({ maskedNumber: node.cardMaskedNumber || node.accountMaskedNumber || node.panMasked || '' });
  if (last4) {
    for (const acc of accountsMap.values()) {
      if (acc.last4 && acc.last4 === last4) {
        return acc;
      }
    }
  }

  const hintName =
    pickText(node.accountName) ||
    pickText(node.productName) ||
    pickText(node.account?.name) ||
    pickText(node.account?.alias) ||
    pickText(node.cardName) ||
    pickText(node.card?.name) ||
    '';
  if (hintName && isReadableName(hintName)) {
    const lowerHint = hintName.toLowerCase();
    for (const acc of accountsMap.values()) {
      if (acc.bankName.toLowerCase().includes(lowerHint) || lowerHint.includes(acc.bankName.toLowerCase())) {
        return acc;
      }
    }
    const { kind, accountRole, defaultPrefix } = detectProductKind(hintName, pickText(node.accountType));
    const currency = extractCurrency(node, config.accountCurrency || 'RUB');
    const bankName = formatUniqueDisplayName(
      hintName,
      defaultPrefix,
      last4,
      currency,
      config.accountCurrency || 'RUB'
    );
    const bankAccountId = buildBankAccountId(opAccId, kind, last4, bankName);
    const created = {
      bankAccountId,
      bankName,
      fireflyName: bankName,
      last4,
      kind,
      currency,
      balance: null,
      accountRole,
      enabled: true,
    };
    accountsMap.set(bankAccountId, created);
    return created;
  }

  const fallbackList = [...accountsMap.values()];
  const preferredCard = fallbackList.find((a) => a.kind === 'card' && a.accountRole === 'defaultAsset');
  if (preferredCard) return preferredCard;
  if (fallbackList.length > 0) return fallbackList[0];

  const fallbackAcc = {
    bankAccountId: 'gpb-primary',
    bankName: 'ГПБ Основной счёт',
    fireflyName: 'ГПБ Основной счёт',
    last4: '',
    kind: 'card',
    currency: config.accountCurrency || 'RUB',
    balance: null,
    accountRole: 'defaultAsset',
    enabled: true,
  };
  accountsMap.set(fallbackAcc.bankAccountId, fallbackAcc);
  return fallbackAcc;
}

export function extractOperationsFromPayload(payload, outList, accountsMap, config) {
  const seenLocal = new Set(outList.map((o) => o.rawKey).filter(Boolean));

  const walk = (node, depth = 0) => {
    if (!node || depth > 7) return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }
    if (typeof node !== 'object') return;

    const amountCandidate =
      node.operationAmount ??
      node.accountAmount ??
      node.transAmount ??
      node.authAmount ??
      node.billingAmount ??
      node.amount ??
      node.sum ??
      node.money;
    const rawDate =
      node.operationDateTime ??
      node.dateTime ??
      node.operationDate ??
      node.postingDate ??
      node.transDate ??
      node.createdDate ??
      node.createdAt ??
      node.authDate ??
      node.date ??
      node.timestamp;

    const description =
      pickText(node.description) ||
      pickText(node.longName) ||
      pickText(node.shortName) ||
      pickText(node.operationName) ||
      pickText(node.partnerName) ||
      pickText(node.merchantName) ||
      pickText(node.merchant?.name) ||
      pickText(node.merchant) ||
      pickText(node.counterpartyName) ||
      pickText(node.counterparty?.name) ||
      pickText(node.purpose) ||
      pickText(node.title) ||
      pickText(node.name) ||
      pickText(node.category?.name) ||
      pickText(node.category);

    if (amountCandidate !== undefined && rawDate && description) {
      let amount = parseNumericAmount(amountCandidate);
      if (!Number.isFinite(amount) || amount === 0) return;

      const statusText = `${pickText(node.status)} ${pickText(node.state)} ${pickText(node.operationStatus)} ${pickText(node.statusName)} ${pickText(node.subtitle)}`.toLowerCase();
      if (CANCELLED_STATUS_RE.test(statusText)) {
        return;
      }

      const direction = `${pickText(node.direction)} ${pickText(node.operationType)} ${pickText(node.type)} ${pickText(node.sign)}`.toLowerCase();
      if (/debit|expense|out|withdraw|списан|расход|покупк|^-/.test(direction)) {
        amount = -Math.abs(amount);
      } else if (/credit|income|deposit|\bin\b|пополнен|зачислен|доход|^\+/.test(direction)) {
        amount = Math.abs(amount);
      }

      const dateStr = normalizeIsoDate(rawDate);
      const matchedAcc = matchAccountForOperation(node, accountsMap, config);
      const currency = extractCurrency(
        typeof amountCandidate === 'object' && amountCandidate ? amountCandidate : node,
        node.currency || matchedAcc.currency || config.accountCurrency || 'RUB'
      );

      const cpAccRaw =
        node.counterpartyAccountId || node.recipientAccountId || node.targetProductId || node.toAccountId || '';
      const cpLast4 = extractLast4({
        maskedNumber:
          pickText(node.recipientMaskedNumber) ||
          pickText(node.toAccount) ||
          pickText(node.fromAccount) ||
          pickText(node.targetMaskedNumber) ||
          '',
      });

      const opId = pickText(node.id) || pickText(node.operationId) || pickText(node.extId) || '';
      const rawKey = opId || `${dateStr}|${amount}|${description}|${matchedAcc.bankAccountId}`;

      if (!seenLocal.has(rawKey)) {
        seenLocal.add(rawKey);
        const payee = (
          pickText(node.merchant?.name) ||
          pickText(node.merchantName) ||
          pickText(node.partnerName) ||
          pickText(node.counterpartyName) ||
          pickText(node.counterparty) ||
          description
        ).slice(0, 140);

        outList.push({
          rawKey,
          source: 'gazprombank',
          bankAccountId: matchedAcc.bankAccountId,
          account: matchedAcc.bankName,
          accountLast4: matchedAcc.last4,
          counterpartyAccountId: cpAccRaw ? buildBankAccountId(cpAccRaw, 'card', '', '') : '',
          counterpartyLast4: cpLast4,
          date: dateStr,
          amount,
          currency,
          description: description.slice(0, 220),
          payee,
          category: pickText(node.category?.name) || pickText(node.category) || '',
          bankOperationId: opId,
        });
      }
      return;
    }

    for (const val of Object.values(node)) {
      if (val && typeof val === 'object') walk(val, depth + 1);
    }
  };
  walk(payload);
}

async function scrapeProductsDomFallback(page, accountsMap, config) {
  const domProducts = await page
    .evaluate(() => {
      const found = [];
      const els = document.querySelectorAll(
        '[data-testid*="card"], [data-testid*="account"], [data-testid*="deposit"], [class*="product-card"]'
      );
      for (const el of els) {
        const text = (el.textContent || '').replace(/\s+/g, ' ').trim();
        if (text && text.length >= 6 && text.length <= 180) {
          found.push(text);
        }
      }
      return found.slice(0, 30);
    })
    .catch(() => []);

  for (const text of domProducts) {
    const balMatch = text.match(/([+\-−–]?\s?\d[\d\s\u00A0\u202F]*[,.]?\d{0,2})\s*(₽|USD|EUR|CNY)/i);
    if (!balMatch) continue;
    const balance = parseNumericAmount(balMatch[1]);
    if (!Number.isFinite(balance)) continue;
    const currency = balMatch[2] === '₽' ? 'RUB' : balMatch[2].toUpperCase();
    const cleanedName = text.replace(balMatch[0], '').trim().slice(0, 80);
    if (!isReadableName(cleanedName)) continue;
    const { kind, accountRole, defaultPrefix } = detectProductKind(cleanedName, '');
    const last4 = cleanedName.match(/(?:\*|•+|xx)?\s*(\d{4})\b/i)?.[1] || '';
    const bankName = formatUniqueDisplayName(cleanedName, defaultPrefix, last4, currency, config.accountCurrency || 'RUB');
    const bankAccountId = buildBankAccountId('', kind, last4, bankName);

    if (!accountsMap.has(bankAccountId)) {
      accountsMap.set(bankAccountId, {
        bankAccountId,
        bankName,
        fireflyName: bankName,
        last4,
        kind,
        currency,
        balance,
        accountRole,
        enabled: true,
      });
    }
  }
}

const RU_MONTHS = {
  янв: 0,
  фев: 1,
  мар: 2,
  апр: 3,
  мая: 4,
  май: 4,
  июн: 5,
  июл: 6,
  авг: 7,
  сен: 8,
  окт: 9,
  ноя: 10,
  дек: 11,
};

export function parseRussianDayLabel(label, timeStr = '12:00', now = new Date()) {
  const clean = String(label || '').toLowerCase().trim();
  const [hh, mm] = /^\d{2}:\d{2}$/.test(timeStr) ? timeStr.split(':').map(Number) : [12, 0];

  // Вычисляем текущую дату в Europe/Moscow (+03:00)
  const mskNowMs = now.getTime() + 3 * 3600_000;
  const mskNow = new Date(mskNowMs);
  let year = mskNow.getUTCFullYear();
  let month = mskNow.getUTCMonth();
  let day = mskNow.getUTCDate();

  if (clean.startsWith('сегодня')) {
    // keep today
  } else if (clean.startsWith('вчера')) {
    const yDate = new Date(Date.UTC(year, month, day - 1));
    year = yDate.getUTCFullYear();
    month = yDate.getUTCMonth();
    day = yDate.getUTCDate();
  } else {
    const m = clean.match(/^(\d{1,2})\s+([а-яё]{3,})(?:\s+(\d{4}))?/i);
    if (m) {
      const parsedDay = Number(m[1]);
      const monthKey = m[2].slice(0, 3);
      if (monthKey in RU_MONTHS && parsedDay >= 1 && parsedDay <= 31) {
        month = RU_MONTHS[monthKey];
        day = parsedDay;
        if (m[3]) {
          year = Number(m[3]);
        } else if (month > mskNow.getUTCMonth() || (month === mskNow.getUTCMonth() && day > mskNow.getUTCDate() + 1)) {
          year -= 1;
        }
      }
    }
  }

  const pad = (n) => String(n).padStart(2, '0');
  const isoLocal = `${year}-${pad(month + 1)}-${pad(day)}T${pad(hh)}:${pad(mm)}:00+03:00`;
  const parsed = new Date(isoLocal);
  return Number.isNaN(parsed.getTime()) ? now.toISOString() : parsed.toISOString();
}

export function filterOperationsByLookback(operations, lookbackDays = 14, now = new Date()) {
  const days = Math.max(1, Math.min(365, Number(lookbackDays) || 14));
  const mskNow = new Date(now.getTime() + 3 * 3600_000);
  const toDay = mskNow.toISOString().slice(0, 10);
  const fromDate = new Date(mskNow.getTime() - (days - 1) * 86400_000);
  const fromDay = fromDate.toISOString().slice(0, 10);
  // Запас +1 день вперёд на случай UTC/MSK границы
  const upperDay = new Date(mskNow.getTime() + 86400_000).toISOString().slice(0, 10);

  const kept = [];
  let filteredOut = 0;

  for (const op of operations || []) {
    const opDay = String(op.date || '').slice(0, 10);
    if (/^\d{4}-\d{2}-\d{2}$/.test(opDay) && (opDay < fromDay || opDay > upperDay)) {
      filteredOut += 1;
      continue;
    }
    kept.push(op);
  }

  return {
    operations: kept,
    from: fromDay,
    to: toDay,
    filteredOut,
  };
}

async function scrapeDomFallback(page, accountsMap, config) {
  const rows = await page
    .evaluate(() => {
      const dayHdrRe =
        /^(сегодня|вчера|\d{1,2}\s+(января|февраля|марта|апреля|мая|июня|июля|августа|сентября|октября|ноября|декабря)(?:\s+\d{4})?(?:,\s*[а-яё]{2})?)$/i;

      // Собираем все заголовки дней в порядке следования в DOM
      const headers = [];
      const hdrCandidates = document.querySelectorAll('span, h2, h3, h4, p, div');
      for (const el of hdrCandidates) {
        if (el.children.length > 0) continue;
        const txt = (el.textContent || '').replace(/\s+/g, ' ').trim();
        if (txt && txt.length <= 36 && dayHdrRe.test(txt)) {
          headers.push({ el, text: txt });
        }
      }

      const cells = [...document.querySelectorAll('[data-testid="historyCell"]')];
      const extracted = [];

      for (const cell of cells) {
        // Ищем ближайший предшествующий заголовок дня
        let dayLabel = '';
        for (const h of headers) {
          const pos = h.el.compareDocumentPosition(cell);
          if (pos & Node.DOCUMENT_POSITION_FOLLOWING) {
            dayLabel = h.text;
          }
        }

        const wrapper = cell.closest('[data-testid="swipe-cell-wrapper"]') || cell.parentElement;
        let timeText = '';
        if (wrapper) {
          for (const d of wrapper.querySelectorAll('div, span')) {
            if (d.children.length > 0) continue;
            const t = (d.textContent || '').trim();
            if (/^\d{2}:\d{2}$/.test(t)) {
              timeText = t;
              break;
            }
          }
        }

        const titleEl = cell.querySelector('p[title]');
        const title = (
          titleEl?.getAttribute('title') ||
          titleEl?.textContent ||
          ''
        )
          .replace(/\s+/g, ' ')
          .trim();

        const dirEl = cell.querySelector('p[direction]');
        const direction = dirEl?.getAttribute('direction') || '';
        const amountText = (dirEl?.textContent || '').replace(/\s+/g, ' ').trim();

        const pTexts = [...cell.querySelectorAll('p')]
          .map((p) => (p.textContent || '').replace(/\s+/g, ' ').trim())
          .filter(Boolean);

        const rawText = (cell.textContent || '').replace(/\s+/g, ' ').trim();
        const isPending = Boolean(cell.querySelector('[data-testid="cell-wait-icon"]'));

        extracted.push({
          dayLabel,
          timeText,
          title,
          direction,
          amountText,
          pTexts: pTexts.slice(0, 8),
          isPending,
          rawText: rawText.slice(0, 260),
        });
      }

      // Если historyCell не найден — резервный поиск старыми селекторами
      if (extracted.length === 0) {
        const legacyNodes = document.querySelectorAll(
          '[data-testid*="operation"], [class*="operation-item"], [class*="transaction"]'
        );
        for (const el of legacyNodes) {
          const text = (el.textContent || '').replace(/\s+/g, ' ').trim();
          if (text && /[0-9]+[,.]?[0-9]*\s*₽/.test(text)) {
            extracted.push({
              dayLabel: '',
              timeText: '',
              title: '',
              direction: '',
              amountText: '',
              pTexts: [],
              isPending: false,
              rawText: text.slice(0, 260),
            });
          }
        }
      }

      return extracted.slice(0, 200);
    })
    .catch(() => []);

  const parsed = [];
  const seenKeys = new Set();
  const accountsList = [...accountsMap.values()];
  const defaultAcc =
    accountsList.find((a) => a.kind === 'card' && a.accountRole === 'defaultAsset') ||
    accountsList[0] || {
      bankAccountId: 'gpb-primary',
      bankName: 'ГПБ Основной счёт',
      last4: '',
      currency: config.accountCurrency || 'RUB',
    };

  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i];
    const combinedText = `${row.title} ${(row.pTexts || []).join(' ')} ${row.rawText}`;

    // Пропускаем отменённые/отклонённые операции
    if (/операция\s+отменена|отменено|отклонено/i.test(combinedText)) {
      continue;
    }

    const amtSource = row.amountText || row.rawText;
    const match = amtSource.match(/([+\-−–]?\s?\d[\d\s\u00A0\u202F]*[,.]?\d{0,2})\s*(₽|RUB|USD|EUR|CNY)/i);
    if (!match) continue;

    let amount = parseNumericAmount(match[1]);
    if (!Number.isFinite(amount) || amount === 0) continue;

    if (row.direction === 'debit') {
      amount = -Math.abs(amount);
    } else if (row.direction === 'credit') {
      amount = Math.abs(amount);
    }

    const currency = match[2] === '₽' ? 'RUB' : match[2].toUpperCase();

    // Подзаголовок / категория (отфильтровываем заголовок, сумму и бонусы вроде "+42 Б")
    const subtitleParts = (row.pTexts || []).filter((p) => {
      if (row.title && p === row.title) return false;
      if (row.amountText && p.includes(row.amountText)) return false;
      if (/^[+\-−–]?\s?\d[\d\s\u00A0\u202F]*[,.]?\d{0,2}\s*(₽|Б)$/i.test(p)) return false;
      if (/^additional$/i.test(p)) return false;
      return true;
    });
    const category = subtitleParts.find((p) => p.length <= 60) || '';
    const description = (
      row.title ||
      row.rawText.replace(match[0], '').replace(/\s+/g, ' ').trim().slice(0, 180) ||
      'Операция ГПБ (DOM)'
    ).slice(0, 220);

    const dateIso = parseRussianDayLabel(row.dayLabel, row.timeText);

    let targetAcc = defaultAcc;
    for (const acc of accountsList) {
      if (acc.last4 && combinedText.includes(acc.last4)) {
        targetAcc = acc;
        break;
      }
    }

    const rawKey = `dom|${dateIso}|${amount.toFixed(2)}|${description.toLowerCase()}|${row.timeText}|${i}`;
    if (seenKeys.has(rawKey)) continue;
    seenKeys.add(rawKey);

    parsed.push({
      rawKey,
      source: 'gazprombank',
      bankAccountId: targetAcc.bankAccountId,
      account: targetAcc.bankName,
      accountLast4: targetAcc.last4 || '',
      date: dateIso,
      amount,
      currency: currency || config.accountCurrency || 'RUB',
      description,
      payee: description.slice(0, 140),
      category,
      isPending: Boolean(row.isPending),
      bankOperationId: '',
    });
  }
  return parsed;
}

function normalizeIsoDate(input) {
  if (typeof input === 'number') {
    const ms = input < 1e12 ? input * 1000 : input;
    const d = new Date(ms);
    if (!Number.isNaN(d.getTime())) return d.toISOString();
  }
  const d = new Date(input);
  if (!Number.isNaN(d.getTime())) {
    return d.toISOString();
  }
  return new Date().toISOString();
}
