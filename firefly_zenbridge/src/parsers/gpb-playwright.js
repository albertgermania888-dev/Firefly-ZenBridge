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
      blockedHosts,
      authStepsDone,
      endpoints: capturedEndpoints.slice(0, 40),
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

        const pathHint = parsedUrl.pathname.slice(0, 120);
        if (
          /operation|history|transaction|product|account|card|saving|deposit|balance|credit|wallet/i.test(
            pathHint
          )
        ) {
          capturedEndpoints.push({
            path: pathHint,
            status: response.status(),
            topKeys: Object.keys(json).slice(0, 12),
          });
          extractAccountsFromPayload(json, accountsMap, config);
          extractOperationsFromPayload(json, rawOperations, accountsMap, config);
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
        logger.warn('gpb', 'JSON-операции не перехвачены — запуск DOM fallback');
        const domOps = await scrapeDomFallback(page, accountsMap, config);
        rawOperations.push(...domOps);
      }
    }

    await captureDomDiagnostics();
    await saveScreenshot(dumpOnly ? 'dump' : 'complete');

    const discoveredAccounts = [...accountsMap.values()];
    if (discoveredAccounts.length > 0 || rawOperations.length > 0) {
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
            blockedThirdPartyRequests: blockedThirdParty,
            blockedHosts,
            endpoints: capturedEndpoints,
            accountsFound: discoveredAccounts.map((a) => ({
              bankAccountId: a.bankAccountId,
              bankName: a.bankName,
              kind: a.kind,
              accountRole: a.accountRole,
              last4: a.last4,
              currency: a.currency,
            })),
            operationsCount: rawOperations.length,
            usedDomFallback,
          },
          null,
          2
        )
      );
    }

    logger.info(
      'gpb',
      `Сессия завершена: статус=${mainNavStatus ?? '?'}, диагноз=${diagnosis}, счетов/карт=${discoveredAccounts.length}, операций=${rawOperations.length}, заблокировано 3-х лиц=${blockedThirdParty}`
    );

    return {
      source: 'gazprombank',
      transport: usedDomFallback ? 'playwright-dom' : 'playwright-json',
      diagnosis,
      mainNavStatus,
      accounts: discoveredAccounts,
      transactions: rawOperations,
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

function detectProductKind(rawName, rawType) {
  const text = `${rawName || ''} ${rawType || ''}`.toLowerCase();
  if (/кредитн|credit\s*card|\bcc\b/.test(text)) {
    return { kind: 'credit', accountRole: 'ccAsset', defaultPrefix: 'Кредитная карта' };
  }
  if (/накоп|копилк|saving/.test(text)) {
    return { kind: 'savings', accountRole: 'savingAsset', defaultPrefix: 'Накопительный счёт' };
  }
  if (/вклад|депозит|deposit/.test(text)) {
    return { kind: 'deposit', accountRole: 'savingAsset', defaultPrefix: 'Вклад' };
  }
  if (/текущ|расч[её]тн|сч[её]т|account|current/.test(text) && !/карт|card/.test(text)) {
    return { kind: 'current', accountRole: 'defaultAsset', defaultPrefix: 'Счёт ГПБ' };
  }
  return { kind: 'card', accountRole: 'defaultAsset', defaultPrefix: 'Карта ГПБ' };
}

function extractLast4(node) {
  const candidates = [
    node.maskedNumber,
    node.cardNumber,
    node.panMasked,
    node.accountNumber,
    node.number,
    node.last4,
    node.lastDigits,
    node.title,
    node.name,
  ];
  for (const c of candidates) {
    if (!c) continue;
    const match = String(c).match(/(\d{4})\s*$/);
    if (match) return match[1];
    const starMatch = String(c).match(/(?:\*|•{2}|xx)\s*(\d{4})/i);
    if (starMatch) return starMatch[1];
  }
  return '';
}

function buildBankAccountId(rawId, kind, last4, bankName) {
  if (rawId) {
    return 'gpb-' + String(rawId).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48);
  }
  const hash = crypto
    .createHash('sha1')
    .update(`${kind}|${last4}|${String(bankName).toLowerCase()}`)
    .digest('hex')
    .slice(0, 10);
  return `gpb-${kind}-${last4 || hash}`;
}

function formatUniqueDisplayName(rawName, defaultPrefix, last4, currency, defaultCurrency) {
  const base = String(rawName || defaultPrefix).replace(/\s+/g, ' ').trim();
  const hasLast4 = last4 && base.includes(last4);
  const withLast4 = last4 && !hasLast4 ? `${base} •• ${last4}` : base;
  const withCurr =
    currency && currency !== defaultCurrency && !withLast4.toUpperCase().includes(currency)
      ? `${withLast4} (${currency})`
      : withLast4;
  return withCurr.slice(0, 110);
}

function extractAccountsFromPayload(payload, accountsMap, config) {
  const candidates = [];
  const walk = (node, depth = 0) => {
    if (!node || depth > 5) return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }
    if (typeof node !== 'object') return;

    const hasBal =
      node.balance !== undefined ||
      node.availableBalance !== undefined ||
      node.rest !== undefined ||
      node.ownFunds !== undefined;
    const hasName = node.name || node.title || node.productName || node.alias || node.displayName;
    const isTxLike = Boolean(node.operationDate || node.transDate || node.merchant);

    if (hasBal && hasName && !isTxLike) {
      candidates.push(node);
    }
    for (const val of Object.values(node)) {
      if (val && typeof val === 'object') walk(val, depth + 1);
    }
  };
  walk(payload);

  for (const item of candidates) {
    const rawName = item.alias || item.displayName || item.productName || item.title || item.name;
    const rawType = item.type || item.productType || item.kind || item.category || '';
    const { kind, accountRole, defaultPrefix } = detectProductKind(rawName, rawType);
    const last4 = extractLast4(item);
    const balObj = item.balance ?? item.availableBalance ?? item.ownFunds ?? item.rest;
    const balanceVal =
      typeof balObj === 'object' && balObj !== null
        ? Number(balObj.amount ?? balObj.value)
        : Number(balObj);
    const currency = String(
      item.currency || (typeof balObj === 'object' ? balObj?.currency : '') || config.accountCurrency || 'RUB'
    ).toUpperCase();

    const bankName = formatUniqueDisplayName(
      rawName,
      defaultPrefix,
      last4,
      currency,
      config.accountCurrency || 'RUB'
    );
    const bankAccountId = buildBankAccountId(item.id || item.extId || item.productId, kind, last4, bankName);

    accountsMap.set(bankAccountId, {
      bankAccountId,
      bankName,
      fireflyName: bankName,
      last4,
      kind,
      currency,
      balance: Number.isFinite(balanceVal) ? balanceVal : null,
      accountRole,
      enabled: true,
    });
  }
}

function matchAccountForOperation(node, accountsMap, config) {
  const opAccId = node.accountId || node.productId || node.account?.id || node.cardId || '';
  if (opAccId) {
    const exactId = buildBankAccountId(opAccId, 'card', '', '');
    if (accountsMap.has(exactId)) {
      return accountsMap.get(exactId);
    }
  }

  const last4 = extractLast4(node.account || node.card || node);
  if (last4) {
    for (const acc of accountsMap.values()) {
      if (acc.last4 && acc.last4 === last4) {
        return acc;
      }
    }
  }

  const hintName = String(
    node.accountName || node.productName || node.account?.name || node.cardName || ''
  ).trim();
  if (hintName) {
    const lowerHint = hintName.toLowerCase();
    for (const acc of accountsMap.values()) {
      if (acc.bankName.toLowerCase().includes(lowerHint) || lowerHint.includes(acc.bankName.toLowerCase())) {
        return acc;
      }
    }
    const { kind, accountRole, defaultPrefix } = detectProductKind(hintName, node.accountType || '');
    const currency = String(node.currency || config.accountCurrency || 'RUB').toUpperCase();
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

function extractOperationsFromPayload(payload, outList, accountsMap, config) {
  const seenLocal = new Set(outList.map((o) => o.rawKey).filter(Boolean));
  const walk = (node, depth = 0) => {
    if (!node || depth > 6) return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }
    if (typeof node !== 'object') return;

    const hasAmount = node.amount !== undefined || node.operationAmount !== undefined;
    const hasDate = node.date || node.operationDate || node.createdAt || node.transDate;
    if (hasAmount && hasDate && (node.description || node.merchant || node.title || node.name)) {
      const amountObj = node.operationAmount ?? node.amount;
      let amount =
        typeof amountObj === 'object' && amountObj !== null
          ? Number(amountObj.value ?? amountObj.amount)
          : Number(amountObj);
      if (!Number.isFinite(amount) || amount === 0) return;

      const direction = String(node.direction || node.type || '').toLowerCase();
      if (direction.includes('debit') || direction.includes('expense') || direction.includes('out')) {
        amount = -Math.abs(amount);
      } else if (direction.includes('credit') || direction.includes('income') || direction.includes('in')) {
        amount = Math.abs(amount);
      }

      const dateStr = normalizeIsoDate(hasDate);
      const description = String(
        node.description || node.merchant?.name || node.merchant || node.title || node.name
      ).trim();
      const matchedAcc = matchAccountForOperation(node, accountsMap, config);

      const cpAccRaw = node.counterpartyAccountId || node.recipientAccountId || node.targetProductId || '';
      const cpLast4 =
        extractLast4({ maskedNumber: node.recipientMaskedNumber || node.toAccount || node.fromAccount || '' }) ||
        '';

      const rawKey = String(
        node.id || node.operationId || `${dateStr}|${amount}|${description}|${matchedAcc.bankAccountId}`
      );

      if (!seenLocal.has(rawKey)) {
        seenLocal.add(rawKey);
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
          currency: amountObj?.currency || node.currency || matchedAcc.currency || config.accountCurrency || 'RUB',
          description,
          payee: String(node.merchant?.name || node.counterparty || description).slice(0, 140),
          bankOperationId: node.id || node.operationId || '',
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
    const balMatch = text.match(/([+\-−]?\s?\d[\d\s\u00A0]*[,.]?\d{0,2})\s*(₽|USD|EUR|CNY)/i);
    if (!balMatch) continue;
    const balance = Number(balMatch[1].replace(/[\s\u00A0]/g, '').replace('−', '-').replace(',', '.'));
    const currency = balMatch[2] === '₽' ? 'RUB' : balMatch[2].toUpperCase();
    const cleanedName = text.replace(balMatch[0], '').trim().slice(0, 80);
    const { kind, accountRole, defaultPrefix } = detectProductKind(cleanedName, '');
    const last4 = cleanedName.match(/(?:\*|•{2}|xx)?\s*(\d{4})\b/i)?.[1] || '';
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
        balance: Number.isFinite(balance) ? balance : null,
        accountRole,
        enabled: true,
      });
    }
  }
}

async function scrapeDomFallback(page, accountsMap, config) {
  const rows = await page
    .evaluate(() => {
      const items = [];
      const nodes = document.querySelectorAll(
        '[data-testid*="operation"], [class*="operation-item"], [class*="transaction"]'
      );
      for (const el of nodes) {
        const text = (el.textContent || '').replace(/\s+/g, ' ').trim();
        if (text && /[0-9]+[,.]?[0-9]*\s*₽/.test(text)) {
          items.push(text.slice(0, 260));
        }
      }
      return items.slice(0, 80);
    })
    .catch(() => []);

  const parsed = [];
  const defaultAcc = [...accountsMap.values()][0] || {
    bankAccountId: 'gpb-primary',
    bankName: 'ГПБ Основной счёт',
    last4: '',
  };

  for (const row of rows) {
    const match = row.match(/([+\-−]?\s?\d[\d\s\u00A0]*[,.]?\d{0,2})\s*₽/);
    if (!match) continue;
    const cleanedNum = match[1].replace(/[\s\u00A0]/g, '').replace('−', '-').replace(',', '.');
    const amount = Number(cleanedNum);
    if (!Number.isFinite(amount) || amount === 0) continue;

    let targetAcc = defaultAcc;
    for (const acc of accountsMap.values()) {
      if (acc.last4 && row.includes(acc.last4)) {
        targetAcc = acc;
        break;
      }
    }

    parsed.push({
      source: 'gazprombank',
      bankAccountId: targetAcc.bankAccountId,
      account: targetAcc.bankName,
      accountLast4: targetAcc.last4 || '',
      date: new Date().toISOString().slice(0, 10),
      amount,
      currency: config.accountCurrency || 'RUB',
      description: row.replace(match[0], '').trim().slice(0, 180) || 'Операция ГПБ (DOM)',
      payee: '',
      bankOperationId: '',
    });
  }
  return parsed;
}

function normalizeIsoDate(input) {
  const d = new Date(input);
  if (!Number.isNaN(d.getTime())) {
    return d.toISOString();
  }
  return new Date().toISOString();
}
