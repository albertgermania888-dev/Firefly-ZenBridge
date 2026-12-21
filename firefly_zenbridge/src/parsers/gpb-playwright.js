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

// --- Persistent encrypted GPB session snapshot + warm Chromium context ---
const warmGpb = {
  context: null,
  page: null,
  profileDir: '',
  userAgentUsed: '',
  browserVersion: '',
  savedAt: null,
  lastKeepAliveAt: null,
};

function getSessionFilePath(config) {
  return path.join(config.dataDir, 'gpb-session.enc');
}

function getSessionMetaPath(config) {
  return path.join(config.dataDir, 'gpb-session-meta.json');
}

function getMasterKey(config) {
  const keyPath = path.join(config.dataDir, '.master.key');
  if (!fs.existsSync(keyPath)) return null;
  try {
    const buf = Buffer.from(fs.readFileSync(keyPath, 'utf8').trim(), 'hex');
    return buf.length === 32 ? buf : null;
  } catch {
    return null;
  }
}

function saveEncryptedGpbSession(config, payload, logger) {
  const key = getMasterKey(config);
  if (!key) return false;
  try {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const plain = Buffer.from(JSON.stringify(payload), 'utf8');
    const encrypted = Buffer.concat([cipher.update(plain), cipher.final()]);
    const tag = cipher.getAuthTag();
    const envelope = {
      v: 1,
      alg: 'aes-256-gcm',
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      data: encrypted.toString('base64'),
      savedAt: payload.savedAt,
    };
    writePrivateFile(getSessionFilePath(config), JSON.stringify(envelope));
    const originsCount = Object.keys(payload.origins || {}).length;
    const ssCount = Object.values(payload.origins || {}).reduce(
      (acc, o) => acc + Object.keys(o?.sessionStorage || {}).length,
      0
    );
    const lsCount = Object.values(payload.origins || {}).reduce(
      (acc, o) => acc + Object.keys(o?.localStorage || {}).length,
      0
    );
    const nowSec = Date.now() / 1000;
    const cookiesArr = Array.isArray(payload.cookies) ? payload.cookies : [];
    let longLivedCookiesCount = 0;
    let maxCookieExpiryDays = 0;
    let authDomainCookiesCount = 0;
    let omniDomainCookiesCount = 0;
    for (const c of cookiesArr) {
      const dom = String(c?.domain || '').toLowerCase();
      if (dom.includes('auth.online.gpb.ru')) authDomainCookiesCount += 1;
      if (dom.includes('omni.online.gpb.ru')) omniDomainCookiesCount += 1;
      const exp = Number(c?.expires);
      if (Number.isFinite(exp) && exp > nowSec) {
        const days = Math.round(((exp - nowSec) / 86400) * 10) / 10;
        if (days > maxCookieExpiryDays) maxCookieExpiryDays = days;
        if (exp > nowSec + 86400) longLivedCookiesCount += 1;
      }
    }
    writePrivateFile(
      getSessionMetaPath(config),
      JSON.stringify(
        {
          savedAt: payload.savedAt,
          cookiesCount: cookiesArr.length,
          longLivedCookiesCount,
          maxCookieExpiryDays,
          authDomainCookiesCount,
          omniDomainCookiesCount,
          originsCount,
          localStorageKeys: lsCount,
          sessionStorageKeys: ssCount,
        },
        null,
        2
      )
    );
    warmGpb.savedAt = payload.savedAt;
    logger?.debug(
      'gpb',
      `Зашифрованная сессия сохранена (cookies=${cookiesArr.length}, >24ч=${longLivedCookiesCount}, макс.срок=${maxCookieExpiryDays}д, localStorage=${lsCount}, sessionStorage=${ssCount})`
    );
    return true;
  } catch (err) {
    logger?.warn('gpb', `Не удалось сохранить сессию ГПБ: ${err.message}`);
    return false;
  }
}

function loadEncryptedGpbSession(config, logger) {
  const filePath = getSessionFilePath(config);
  const key = getMasterKey(config);
  if (!key || !fs.existsSync(filePath)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      key,
      Buffer.from(raw.iv, 'base64')
    );
    decipher.setAuthTag(Buffer.from(raw.tag, 'base64'));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(raw.data, 'base64')),
      decipher.final(),
    ]).toString('utf8');
    const parsed = JSON.parse(plain);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch (err) {
    logger?.warn('gpb', `Не удалось расшифровать сохранённую сессию ГПБ: ${err.message}`);
    return null;
  }
}

export function getGpbSessionInfo(config) {
  const metaPath = getSessionMetaPath(config);
  let meta = null;
  if (fs.existsSync(metaPath)) {
    try {
      meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    } catch {
      meta = null;
    }
  }
  const hasEncryptedFile = fs.existsSync(getSessionFilePath(config));
  const warmAlive = Boolean(
    warmGpb.context && warmGpb.page && !warmGpb.page.isClosed()
  );
  return {
    hasSavedSession: hasEncryptedFile,
    savedAt: meta?.savedAt || warmGpb.savedAt || null,
    lastKeepAliveAt: warmGpb.lastKeepAliveAt || null,
    cookiesCount: meta?.cookiesCount || 0,
    longLivedCookiesCount: meta?.longLivedCookiesCount || 0,
    maxCookieExpiryDays: meta?.maxCookieExpiryDays || 0,
    authDomainCookiesCount: meta?.authDomainCookiesCount || 0,
    omniDomainCookiesCount: meta?.omniDomainCookiesCount || 0,
    localStorageKeys: meta?.localStorageKeys || 0,
    sessionStorageKeys: meta?.sessionStorageKeys || 0,
    warmBrowserAlive: warmAlive,
  };
}

function removeStaleChromiumLocks(profileDir) {
  for (const name of ['SingletonLock', 'SingletonCookie', 'SingletonSocket']) {
    const p = path.join(profileDir, name);
    try {
      if (fs.existsSync(p) || fs.lstatSync(p)) {
        fs.rmSync(p, { force: true });
      }
    } catch {
      // ignore
    }
  }
}

async function captureAndPersistSession(context, page, config, logger) {
  if (!context) return false;
  try {
    const allCookies = await context.cookies().catch(() => []);
    const gpbCookies = allCookies.filter((c) => {
      const d = String(c.domain || '').replace(/^\./, '').toLowerCase();
      return GPB_ALLOWED_HOST.test(d);
    });

    const origins = {};
    if (page && !page.isClosed()) {
      const originDump = await page
        .evaluate(() => {
          const readStore = (store) => {
            const out = {};
            try {
              for (let i = 0; i < store.length; i += 1) {
                const k = store.key(i);
                if (!k || k === '__zb_restored') continue;
                const v = store.getItem(k);
                if (typeof v === 'string' && v.length <= 200_000) {
                  out[k] = v;
                }
              }
            } catch {
              // ignore
            }
            return out;
          };
          return {
            origin: window.location.origin,
            localStorage: readStore(window.localStorage),
            sessionStorage: readStore(window.sessionStorage),
          };
        })
        .catch(() => null);

      if (originDump?.origin && originDump.origin.startsWith('https://')) {
        try {
          if (GPB_ALLOWED_HOST.test(new URL(originDump.origin).hostname)) {
            origins[originDump.origin] = {
              localStorage: originDump.localStorage,
              sessionStorage: originDump.sessionStorage,
            };
          }
        } catch {
          // ignore
        }
      }
    }

    const currentLsCount = Object.values(origins).reduce(
      (sum, o) => sum + Object.keys(o?.localStorage || {}).length,
      0
    );
    const currentSsCount = Object.values(origins).reduce(
      (sum, o) => sum + Object.keys(o?.sessionStorage || {}).length,
      0
    );

    let effectiveOrigins = origins;
    let preservedPrevOrigins = false;
    if (currentLsCount === 0 && currentSsCount === 0) {
      const prev = loadEncryptedGpbSession(config, null);
      const prevOrigins = prev?.origins && typeof prev.origins === 'object' ? prev.origins : {};
      const prevLsCount = Object.values(prevOrigins).reduce(
        (sum, o) => sum + Object.keys(o?.localStorage || {}).length,
        0
      );
      if (prevLsCount > 0) {
        effectiveOrigins = prevOrigins;
        preservedPrevOrigins = true;
      }
    }

    if (gpbCookies.length === 0 && Object.keys(effectiveOrigins).length === 0) {
      return false;
    }

    if (preservedPrevOrigins) {
      logger?.debug(
        'gpb',
        'Сохранены предыдущие localStorage/sessionStorage (текущая страница без токенов storage)'
      );
    }

    return saveEncryptedGpbSession(
      config,
      {
        savedAt: new Date().toISOString(),
        cookies: gpbCookies,
        origins: effectiveOrigins,
      },
      logger
    );
  } catch (err) {
    logger?.warn('gpb', `Ошибка снимка сессии: ${err.message}`);
    return false;
  }
}

export async function closeWarmGpbSession(config, logger, saveBeforeClose = true) {
  if (!warmGpb.context) return;
  try {
    if (saveBeforeClose && config) {
      await captureAndPersistSession(warmGpb.context, warmGpb.page, config, logger);
    }
    await warmGpb.context.close().catch(() => {});
    logger?.info('gpb', 'Тёплая сессия Chromium корректно закрыта и сохранена');
  } finally {
    warmGpb.context = null;
    warmGpb.page = null;
    warmGpb.profileDir = '';
    warmGpb.lastKeepAliveAt = null;
  }
}

export async function keepWarmGpbSessionAlive(config, logger, gpbAccessCode = '') {
  if (!warmGpb.context || !warmGpb.page || warmGpb.page.isClosed()) {
    return { ok: false, reason: 'no_warm_browser' };
  }
  const validPin = /^\d{4}$/.test(String(gpbAccessCode || '').trim())
    ? String(gpbAccessCode).trim()
    : '';
  const page = warmGpb.page;
  let sawAuthError = false;
  let onRes = null;
  try {
    const curUrl = page.url() || '';
    if (/\/login|\/auth/i.test(curUrl)) {
      return { ok: false, expired: true, reason: 'on_login_url' };
    }
    onRes = (res) => {
      try {
        const u = res.url();
        if (
          /omni\.online\.gpb\.ru\/omni-oks-information/i.test(u) &&
          [401, 403].includes(res.status())
        ) {
          sawAuthError = true;
        }
      } catch {
        // ignore
      }
    };
    page.on('response', onRes);
    await page.goto('https://ib.online.gpb.ru/', {
      waitUntil: 'domcontentloaded',
      timeout: 30000,
    });
    await page.waitForTimeout(3000);
    let screen = await detectAuthScreen(page);
    let unlockedWithPin = false;

    // Если банк запросил только 4-значный код доступа и он сохранён в vault.enc —
    // делаем строго 1 тихую попытку разблокировки (антиблокировка).
    if (screen.kind === 'access_code' && validPin && !sawAuthError) {
      logger?.info('gpb', 'Продление сессии: однократная автоввод-проверка сохранённого кода доступа');
      await fillGpbOtp(page, validPin, screen.singleCharOtpCount);
      const deadline = Date.now() + 9000;
      await page.waitForTimeout(1800);
      while (Date.now() < deadline) {
        screen = await detectAuthScreen(page);
        if (screen.kind !== 'access_code' && !screen.isLoginUrl) {
          unlockedWithPin = true;
          break;
        }
        await page.waitForTimeout(900);
      }
      if (!unlockedWithPin) {
        logger?.warn(
          'gpb',
          'Продление сессии: сохранённый код доступа не принят — автозапуск приостановлен'
        );
        return { ok: false, expired: true, reason: 'access_code_rejected' };
      }
    }

    if (
      sawAuthError ||
      screen.isLoginUrl ||
      [
        'phone',
        'otp',
        'password',
        'access_code',
        'access_code_create',
        'access_code_repeat',
        'card',
      ].includes(screen.kind)
    ) {
      logger?.warn(
        'gpb',
        `Продление сессии: банк завершил сессию (${sawAuthError ? 'HTTP 401/403' : screen.kind})`
      );
      return { ok: false, expired: true, reason: sawAuthError ? 'http_auth_error' : screen.kind };
    }
    await captureAndPersistSession(warmGpb.context, page, config, logger);
    warmGpb.lastKeepAliveAt = new Date().toISOString();
    logger?.debug(
      'gpb',
      unlockedWithPin
        ? 'Тёплая сессия ГПБ разблокирована по коду доступа и сохранена'
        : 'Тёплая сессия ГПБ успешно поддержана и обновлена'
    );
    return { ok: true, unlockedWithPin, savedAt: warmGpb.lastKeepAliveAt };
  } catch (err) {
    logger?.warn('gpb', `Не удалось выполнить мягкий keep-alive ГПБ: ${err.message}`);
    return { ok: false, reason: 'error', error: err.message };
  } finally {
    if (onRes && page && !page.isClosed()) {
      page.off('response', onRes);
    }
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
  gpbAccessCode = '',
  gpbPhone = '',
  gpbPassword = '',
}) {
  const validPin = /^\d{4}$/.test(String(gpbAccessCode || '').trim())
    ? String(gpbAccessCode).trim()
    : '';
  const validPhoneDigits = String(gpbPhone || '').replace(/\D/g, '');
  const validPhone =
    validPhoneDigits.length >= 10 && validPhoneDigits.length <= 15 ? String(gpbPhone).trim() : '';
  const validPassword = String(gpbPassword || '');
  const profileDir = path.join(config.profilesDir, 'gazprombank');
  fs.mkdirSync(profileDir, { recursive: true });
  try {
    fs.chmodSync(profileDir, 0o700);
  } catch {
    // ignore
  }

  const latestShotPath = path.join(config.debugDir, 'gpb_latest.png');
  const latestReportPath = path.join(config.debugDir, 'report_latest.json');
  const lastOkReportPath = path.join(config.debugDir, 'report_last_ok.json');
  const latestHtmlPath = path.join(config.debugDir, 'gpb_dom_latest.html');

  const runStartedAt = Date.now();
  const hasSavedSnapshot = fs.existsSync(getSessionFilePath(config));
  const entryUrlReason =
    !interactive && hasSavedSnapshot ? 'saved_snapshot_ib' : 'configured_entry';
  const entryUrl =
    !interactive && hasSavedSnapshot
      ? 'https://ib.online.gpb.ru/'
      : resolveSafeEntryUrl(config.gpbEntryUrl);
  const capturedEndpoints = [];
  const schemaSamples = {};
  const accountsMap = new Map();
  // Строго в оперативной памяти: никогда не логируется и не пишется в отчёты/конфиг
  const extIdsByBankAccountId = new Map();
  const bankAccountIdByExtId = new Map();
  const domFallbackIds = new Set();
  let opsReqTemplate = null;
  const extractStats = {
    cardsSeen: 0,
    cardsActive: 0,
    cardsSkippedInactive: 0,
    cardsSkippedExpired: 0,
    cardsKeptStates: [],
    cardsSkippedStates: [],
    accountsSeen: 0,
    accountsActive: 0,
    depositsSeen: 0,
    depositsActive: 0,
    depositsKeptStates: [],
    depositsSkippedStates: [],
    skippedInactiveOther: 0,
    accountsSourceBreakdown: {
      apiCards: 0,
      apiAccounts: 0,
      apiDeposits: 0,
      domFallbackAdded: 0,
      domFallbackPurged: 0,
      opFallbackCreated: 0,
      total: 0,
    },
    perProductHistory: {
      apiTemplateCaptured: false,
      apiTemplatePageSize: null,
      apiTemplateExtIdsCount: 0,
      apiExtIdsMatchedTemplate: 0,
      apiHeadersSentKeys: [],
      apiAttempted: 0,
      apiSucceeded: 0,
      apiFailed: 0,
      apiLastStatus: null,
      apiFirstStatusField: null,
      apiFirstErrorCode: null,
      apiFirstErrorMessage: null,
      apiStoppedEarlyReason: null,
      apiReturnedOps: 0,
      reqExtIdsMatchedResponses: 0,
      reqExtIdsMultiFeedResponses: 0,
      reqExtIdsUnmatchedResponses: 0,
      bankReqDateRange: null,
      routeAttempted: 0,
      routeSucceeded: 0,
      routeSpaHits: 0,
      routeGotoFallbacks: 0,
      routeOpsAttributedDelta: 0,
      routeElapsedMs: 0,
      routePerProduct: [],
      dedupDiagnostics: null,
      possibleTransferPairsCount: 0,
      dropdownFound: false,
      attempted: 0,
      matched: 0,
      opsAttributed: 0,
      opsUnattributed: 0,
      opsAttributedInWindow: 0,
      opsUnattributedInWindow: 0,
      dropdownOptionsCount: 0,
      filterContainerFound: false,
      filterContainerTag: null,
      filterCheckboxCount: 0,
      filterShowBtnFound: false,
      filterShowBtnClicked: 0,
      filterResetClicked: 0,
      filterClickedCount: 0,
      filterCheckedVerifiedCount: 0,
      filterOptNotVisibleCount: 0,
      filterApiResponsesReceived: 0,
      filterApiErrorResponsesReceived: 0,
      filterOpsAttributedDelta: 0,
      filterElapsedMs: 0,
      filterPerProduct: [],
    },
  };
  const rawOperations = [];
  const generalFeedOperations = [];
  const singleProductOpsByBankAccId = new Map();
  const singleProductEventByBankAccId = new Map();
  const networkTrace = [];
  const blockedHosts = {};
  const consoleMessages = [];
  const pageErrors = [];
  const redirectChain = [];
  let activeFilterAccount = null;
  let lastOpsResponseAt = 0;
  let lastOpsEvent = null;
  let opsResponseCount = 0;
  let opsErrorResponseCount = 0;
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
  let reusedWarmBrowser = false;
  let restoredSessionSnapshot = false;
  let sessionRestoreDetail = null;
  let authRedirectDetail = null;
  let shouldKeepWarm = false;
  const authStepsDone = [];

  let context = null;
  let page = null;
  let onConsole = null;
  let onPageError = null;
  let onRequestFailed = null;
  let onResponse = null;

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
      session: {
        reusedWarmBrowser,
        restoredSessionSnapshot,
        keptWarm: shouldKeepWarm,
        entryUrlReason,
        restoreDetail: sessionRestoreDetail,
        authRedirectDetail,
        ...getGpbSessionInfo(config),
      },
      extractStats,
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
    const serialized = JSON.stringify(report, null, 2);
    writePrivateFile(latestReportPath, serialized);
    if (diagnosis === 'OK' || Object.keys(schemaSamples).length > 0) {
      writePrivateFile(lastOkReportPath, serialized);
    }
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

    // Переиспользуем тёплый авторизованный браузер, если он уже открыт в памяти
    if (
      warmGpb.context &&
      warmGpb.page &&
      !warmGpb.page.isClosed() &&
      warmGpb.profileDir === profileDir
    ) {
      context = warmGpb.context;
      page = warmGpb.page;
      userAgentUsed = warmGpb.userAgentUsed;
      browserVersion = warmGpb.browserVersion;
      reusedWarmBrowser = true;
      logger.info('gpb', 'Используется активная тёплая сессия Chromium (без повторного входа)');
    } else {
      removeStaleChromiumLocks(profileDir);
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

      // Восстанавливаем зашифрованный снимок cookies + localStorage + sessionStorage (переживает перезапуск/обновление аддона)
      const savedSnapshot = loadEncryptedGpbSession(config, logger);
      if (savedSnapshot) {
        const nowSec = Math.floor(Date.now() / 1000);
        const savedAtMs = savedSnapshot.savedAt ? Date.parse(savedSnapshot.savedAt) : NaN;
        const savedAgeMinutes = Number.isFinite(savedAtMs)
          ? Math.max(0, Math.round((Date.now() - savedAtMs) / 60_000))
          : null;
        const rawCookies = Array.isArray(savedSnapshot.cookies) ? savedSnapshot.cookies : [];
        let snapshotExpiredSkipped = 0;
        let snapshotAuthCookies = 0;
        let snapshotOmniCookies = 0;
        const cookiesToRestore = [];
        for (const c of rawCookies) {
          if (!c || typeof c !== 'object') continue;
          const domain = String(c.domain || '').toLowerCase();
          const exp = Number(c.expires);
          if (Number.isFinite(exp) && exp > 0 && exp < nowSec) {
            snapshotExpiredSkipped += 1;
            continue;
          }
          if (domain.includes('auth.online.gpb.ru')) snapshotAuthCookies += 1;
          if (domain.includes('omni.online.gpb.ru')) snapshotOmniCookies += 1;
          cookiesToRestore.push(c);
        }
        let addCookiesError = null;
        if (cookiesToRestore.length > 0) {
          await context.addCookies(cookiesToRestore).catch((err) => {
            addCookiesError = String(err?.message || err).slice(0, 120);
            logger.warn('gpb', `Часть cookies не восстановилась: ${err.message}`);
          });
        }
        const cookiesAfterRestoreCount = (await context.cookies().catch(() => [])).length;
        const origins = savedSnapshot.origins || {};
        const snapshotOriginsHosts = Object.keys(origins)
          .map((o) => {
            try {
              return new URL(o).hostname;
            } catch {
              return '';
            }
          })
          .filter(Boolean)
          .slice(0, 10);
        let snapshotLocalStorageKeys = 0;
        let snapshotSessionStorageKeys = 0;
        for (const entry of Object.values(origins)) {
          if (entry?.localStorage && typeof entry.localStorage === 'object') {
            snapshotLocalStorageKeys += Object.keys(entry.localStorage).length;
          }
          if (entry?.sessionStorage && typeof entry.sessionStorage === 'object') {
            snapshotSessionStorageKeys += Object.keys(entry.sessionStorage).length;
          }
        }
        if (Object.keys(origins).length > 0) {
          await context.addInitScript((originMap) => {
            try {
              if (window.sessionStorage.getItem('__zb_restored') === '1') return;
              const entry = originMap[window.location.origin];
              if (!entry) return;
              if (entry.localStorage && typeof entry.localStorage === 'object') {
                for (const [k, v] of Object.entries(entry.localStorage)) {
                  if (window.localStorage.getItem(k) === null) {
                    window.localStorage.setItem(k, String(v));
                  }
                }
              }
              if (entry.sessionStorage && typeof entry.sessionStorage === 'object') {
                for (const [k, v] of Object.entries(entry.sessionStorage)) {
                  if (window.sessionStorage.getItem(k) === null) {
                    window.sessionStorage.setItem(k, String(v));
                  }
                }
              }
              window.sessionStorage.setItem('__zb_restored', '1');
            } catch {
              // ignore
            }
          }, origins);
        }
        restoredSessionSnapshot = true;
        sessionRestoreDetail = {
          entryUrlReason,
          savedAgeMinutes,
          snapshotCookiesTotal: rawCookies.length,
          snapshotExpiredSkipped,
          cookiesAfterRestoreCount,
          snapshotAuthCookies,
          snapshotOmniCookies,
          snapshotOriginsHosts,
          snapshotLocalStorageKeys,
          snapshotSessionStorageKeys,
          addCookiesError,
        };
        logger.info(
          'gpb',
          `Восстановлена зашифрованная сессия ГПБ от ${String(savedSnapshot.savedAt || '').slice(0, 19).replace('T', ' ')} (возраст=${savedAgeMinutes ?? '?'} мин, cookies=${cookiesAfterRestoreCount}/${rawCookies.length}, истекших=${snapshotExpiredSkipped}, auth=${snapshotAuthCookies}, omni=${snapshotOmniCookies}, ls=${snapshotLocalStorageKeys}, ss=${snapshotSessionStorageKeys}, entry=${entryUrlReason})`
        );
      }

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

      // Жёсткий сетевой экран: пропускаем только Газпромбанк (вешается один раз на контекст)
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

      warmGpb.context = context;
      warmGpb.page = page;
      warmGpb.profileDir = profileDir;
      warmGpb.userAgentUsed = userAgentUsed;
      warmGpb.browserVersion = browserVersion;
    }

    onConsole = (msg) => {
      if (consoleMessages.length < 60 && ['error', 'warning'].includes(msg.type())) {
        consoleMessages.push({
          type: msg.type(),
          text: logger.redact(msg.text()).slice(0, 300),
        });
      }
    };
    onPageError = (err) => {
      if (pageErrors.length < 30) {
        pageErrors.push(logger.redact(err.message).slice(0, 300));
      }
    };
    onRequestFailed = (req) => {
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
    };
    onResponse = async (response) => {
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
          const respHasError =
            Boolean(json.error) || String(json.status || '').toLowerCase() === 'error';
          capturedEndpoints.push({
            path: pathHint,
            kind: endpointKind,
            status: response.status(),
            topKeys: Object.keys(json).slice(0, 12),
            ...(respHasError ? { hasError: true } : {}),
          });
          // Сохраняем только обезличенную схему (ключи и типы, без значений!)
          if (
            ['cards', 'accounts', 'deposits', 'operations'].includes(endpointKind) &&
            !schemaSamples[pathHint] &&
            Object.keys(schemaSamples).length < 14
          ) {
            schemaSamples[pathHint] = extractSchemaSample(json, 5);
          }
          let postJson = null;
          if (endpointKind === 'operations') {
            if (respHasError) {
              opsErrorResponseCount += 1;
            }
            const reqObj = response.request();
            const reqKey = `REQ:${pathHint}`;
            try {
              const postRaw = reqObj.postData();
              if (postRaw) {
                const parsed = JSON.parse(postRaw);
                if (parsed && typeof parsed === 'object') {
                  postJson = parsed;
                }
              }
            } catch {
              // Игнорируем не-JSON тело запроса
            }
            if (postJson && !schemaSamples[reqKey] && Object.keys(schemaSamples).length < 14) {
              schemaSamples[reqKey] = extractSchemaSample(postJson, 4);
            }
            // Сохраняем шаблон POST /operation/list/main строго в памяти для диагностики
            const respIsOk = !respHasError;
            if (
              !opsReqTemplate &&
              respIsOk &&
              postJson &&
              pathHint.toLowerCase().includes('/operation/list/main') &&
              reqObj.method().toUpperCase() === 'POST' &&
              postJson?.data?.filter &&
              typeof postJson.data.filter === 'object' &&
              parsedUrl.protocol === 'https:' &&
              GPB_ALLOWED_HOST.test(parsedUrl.hostname)
            ) {
              const safeHeaders = {};
              const rawHeaders = reqObj.headers() || {};
              for (const [k, v] of Object.entries(rawHeaders)) {
                const lk = k.toLowerCase();
                if (
                  lk === 'content-type' ||
                  lk === 'accept' ||
                  lk === 'authorization' ||
                  lk.startsWith('x-')
                ) {
                  safeHeaders[lk] = String(v);
                }
              }
              if (!safeHeaders['content-type']) {
                safeHeaders['content-type'] = 'application/json';
              }
              opsReqTemplate = {
                url: parsedUrl.toString(),
                headers: safeHeaders,
                body: postJson,
              };
              extractStats.perProductHistory.apiTemplateCaptured = true;
            }
          }
          if (['cards', 'accounts', 'deposits'].includes(endpointKind)) {
            extractAccountsFromPayload(
              json,
              accountsMap,
              config,
              endpointKind,
              extractStats,
              extIdsByBankAccountId,
              domFallbackIds
            );
            bankAccountIdByExtId.clear();
            for (const [bAccId, eId] of extIdsByBankAccountId.entries()) {
              if (eId) bankAccountIdByExtId.set(String(eId), bAccId);
            }
          }
          if (endpointKind === 'operations' || endpointKind === 'generic') {
            // Детерминированная привязка по extIds в теле запроса (без гонок между ответами!)
            let resolvedFilterAcc = activeFilterAccount;
            const reqExtIds =
              endpointKind === 'operations' && Array.isArray(postJson?.data?.filter?.extIds)
                ? postJson.data.filter.extIds.map((x) => String(x || '').trim()).filter(Boolean)
                : [];
            let matchedSingleExtId = false;
            if (endpointKind === 'operations') {
              const reqFrom = String(postJson?.data?.filter?.dateFrom || '').slice(0, 10);
              const reqTo = String(postJson?.data?.filter?.dateTo || '').slice(0, 10);
              if (/^\d{4}-\d{2}-\d{2}$/.test(reqFrom) && /^\d{4}-\d{2}-\d{2}$/.test(reqTo)) {
                extractStats.perProductHistory.bankReqDateRange = { from: reqFrom, to: reqTo };
              }
              if (reqExtIds.length === 1) {
                const exactBankAccId =
                  bankAccountIdByExtId.get(reqExtIds[0]) ||
                  (accountsMap.has(buildBankAccountId(reqExtIds[0], 'card', '', ''))
                    ? buildBankAccountId(reqExtIds[0], 'card', '', '')
                    : null);
                if (exactBankAccId && accountsMap.has(exactBankAccId)) {
                  resolvedFilterAcc = accountsMap.get(exactBankAccId);
                  matchedSingleExtId = true;
                  extractStats.perProductHistory.reqExtIdsMatchedResponses += 1;
                } else {
                  extractStats.perProductHistory.reqExtIdsUnmatchedResponses += 1;
                }
              } else if (reqExtIds.length > 1) {
                // Общая лента по нескольким продуктам — НЕ принудительно привязываем к активному фильтру
                resolvedFilterAcc = null;
                extractStats.perProductHistory.reqExtIdsMultiFeedResponses += 1;
              }
            }
            let opResult = { seen: 0, added: 0, upgraded: 0 };
            if (endpointKind === 'operations' && !respHasError && matchedSingleExtId && resolvedFilterAcc) {
              const accId = resolvedFilterAcc.bankAccountId;
              if (!singleProductOpsByBankAccId.has(accId)) {
                singleProductOpsByBankAccId.set(accId, []);
              }
              const bucket = singleProductOpsByBankAccId.get(accId);
              opResult = extractOperationsFromPayload(
                json,
                bucket,
                accountsMap,
                config,
                resolvedFilterAcc,
                extractStats
              );
              // Также обновляем общий список rawOperations (для совместимости)
              extractOperationsFromPayload(
                json,
                rawOperations,
                accountsMap,
                config,
                resolvedFilterAcc,
                extractStats
              );
            } else if (endpointKind === 'operations' && !respHasError && reqExtIds.length > 1) {
              opResult = extractOperationsFromPayload(
                json,
                generalFeedOperations,
                accountsMap,
                config,
                null,
                extractStats
              );
              extractOperationsFromPayload(
                json,
                rawOperations,
                accountsMap,
                config,
                null,
                extractStats
              );
            } else if (endpointKind === 'operations' && !respHasError && resolvedFilterAcc && reqExtIds.length === 0) {
              // Резервный вариант (DOM-фильтр без extIds в теле)
              const accId = resolvedFilterAcc.bankAccountId;
              if (!singleProductOpsByBankAccId.has(accId)) {
                singleProductOpsByBankAccId.set(accId, []);
              }
              opResult = extractOperationsFromPayload(
                json,
                singleProductOpsByBankAccId.get(accId),
                accountsMap,
                config,
                resolvedFilterAcc,
                extractStats
              );
              extractOperationsFromPayload(
                json,
                rawOperations,
                accountsMap,
                config,
                resolvedFilterAcc,
                extractStats
              );
            } else {
              opResult = extractOperationsFromPayload(
                json,
                rawOperations,
                accountsMap,
                config,
                resolvedFilterAcc,
                extractStats
              );
            }
            if (endpointKind === 'operations' && !respHasError) {
              const pagination = json?.data?.pagination;
              lastOpsResponseAt = Date.now();
              opsResponseCount += 1;
              const eventObj = {
                seq: opsResponseCount,
                at: lastOpsResponseAt,
                extIdsLen: reqExtIds.length,
                matchedSingleExtId,
                matchedBankAccountId: matchedSingleExtId ? resolvedFilterAcc?.bankAccountId || null : null,
                opsSeen: opResult?.seen || 0,
                opsAdded: opResult?.added || 0,
                opsUpgraded: opResult?.upgraded || 0,
                isLastPage:
                  typeof pagination?.isLastPage === 'boolean' ? pagination.isLastPage : null,
                hasError: false,
              };
              lastOpsEvent = eventObj;
              if (matchedSingleExtId && eventObj.matchedBankAccountId) {
                singleProductEventByBankAccId.set(eventObj.matchedBankAccountId, eventObj);
              }
            } else if (endpointKind === 'operations' && respHasError) {
              const errEv = {
                seq: opsResponseCount,
                at: Date.now(),
                extIdsLen: reqExtIds.length,
                matchedSingleExtId,
                matchedBankAccountId: matchedSingleExtId ? resolvedFilterAcc?.bankAccountId || null : null,
                opsSeen: 0,
                opsAdded: 0,
                opsUpgraded: 0,
                isLastPage: true,
                hasError: true,
              };
              lastOpsEvent = errEv;
              if (matchedSingleExtId && errEv.matchedBankAccountId) {
                singleProductEventByBankAccId.set(errEv.matchedBankAccountId, errEv);
              }
            }
          }
        }
      } catch {
        // Игнорируем потоковые/прерванные ответы
      }
    };

    page.on('console', onConsole);
    page.on('pageerror', onPageError);
    page.on('requestfailed', onRequestFailed);
    page.on('response', onResponse);

    logger.info(
      'gpb',
      reusedWarmBrowser
        ? `Обновление данных в открытой сессии ${entryUrl}...`
        : `Открытие ${entryUrl} (маскировка HeadlessChrome + блокировка 3-х лиц)...`
    );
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

      // Если пользователь задал 4-значный код доступа в настройках (vault.enc) —
      // используем его автоматически (1 попытка на шаг, без логирования значения).
      if (kind === 'access_code_create' && validPin && attempts.access_code_create === 0) {
        attempts.access_code_create += 1;
        await saveScreenshot('auto_access_code_create');
        logger.info('gpb', 'Автоматическая установка сохранённого кода доступа на экране создания');
        await fillGpbOtp(page, validPin, authState.singleCharOtpCount);
        authStepsDone.push('access_code_create_auto');
        const nextDeadline = Date.now() + 10000;
        await page.waitForTimeout(1800);
        while (Date.now() < nextDeadline) {
          const probe = await detectAuthScreen(page);
          if (probe.kind !== 'access_code_create' || accountsMap.size > 0 || !probe.isLoginUrl) {
            break;
          }
          await page.waitForTimeout(800);
        }
        await saveScreenshot('after_auto_access_code_create');
        continue;
      }

      if (kind === 'access_code_repeat' && validPin && attempts.access_code_repeat === 0) {
        attempts.access_code_repeat += 1;
        await saveScreenshot('auto_access_code_repeat');
        logger.info('gpb', 'Автоматическое подтверждение сохранённого кода доступа');
        await fillGpbOtp(page, validPin, authState.singleCharOtpCount);
        authStepsDone.push('access_code_repeat_auto');
        const nextDeadline = Date.now() + 10000;
        await page.waitForTimeout(1800);
        while (Date.now() < nextDeadline) {
          const probe = await detectAuthScreen(page);
          if (probe.kind !== 'access_code_repeat' || accountsMap.size > 0 || !probe.isLoginUrl) {
            break;
          }
          await page.waitForTimeout(800);
        }
        await saveScreenshot('after_auto_access_code_repeat');
        continue;
      }

      if (kind === 'access_code' && validPin && attempts.access_code === 0) {
        attempts.access_code += 1;
        await saveScreenshot('auto_access_code');
        logger.info('gpb', 'Автоматический ввод сохранённого кода доступа (1 попытка)');
        await fillGpbOtp(page, validPin, authState.singleCharOtpCount);
        authStepsDone.push('access_code_auto');
        const nextDeadline = Date.now() + 10000;
        await page.waitForTimeout(1800);
        while (Date.now() < nextDeadline) {
          const probe = await detectAuthScreen(page);
          if (probe.kind !== 'access_code' || accountsMap.size > 0 || !probe.isLoginUrl) {
            break;
          }
          await page.waitForTimeout(800);
        }
        await saveScreenshot('after_auto_access_code');
        continue;
      }

      // Если сохранённого кода доступа нет — на экране «Создайте код доступа» жмём «Создать позже»
      if (kind === 'access_code_create' && !validPin && authState.hasSkipAccessCode) {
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
        authRedirectDetail = {
          screenKind: kind,
          elapsedMs: Date.now() - runStartedAt,
          mainNavStatus,
          entryUrlReason,
          reusedWarmBrowser,
          restoredSessionSnapshot,
          savedAgeMinutes: sessionRestoreDetail?.savedAgeMinutes ?? null,
          hadAuthCookies: (sessionRestoreDetail?.snapshotAuthCookies ?? 0) > 0,
          hadOmniCookies: (sessionRestoreDetail?.snapshotOmniCookies ?? 0) > 0,
          cookiesAfterRestoreCount: sessionRestoreDetail?.cookiesAfterRestoreCount ?? 0,
        };
        logger.warn(
          'gpb',
          `Неавторизованный редирект на экран «${kind}» через ${authRedirectDetail.elapsedMs}мс (entry=${entryUrlReason}, возраст_снимка=${authRedirectDetail.savedAgeMinutes ?? '?'}мин, cookies=${authRedirectDetail.cookiesAfterRestoreCount}, auth_cookie=${authRedirectDetail.hadAuthCookies ? 'да' : 'нет'}, omni_cookie=${authRedirectDetail.hadOmniCookies ? 'да' : 'нет'})`
        );
        fatalError =
          kind === 'access_code' && validPin
            ? 'Сохранённый код доступа не принят банком — автозапуск приостановлен, выполните вход вручную.'
            : 'Сессия не авторизована — нажмите «Подключить / Проверить вход» для ввода телефона и кода подтверждения.';
        throw new Error('GPB_SESSION_EXPIRED_USE_WEB_UI');
      }

      try {
        if (kind === 'phone') {
          diagnosis = 'PHONE_REQUIRED';
          if (validPhone && attempts.phone === 1) {
            logger.info('gpb', 'Автоматический ввод сохранённого телефона из vault.enc (1 попытка)');
            await fillGpbPhone(page, validPhone, logger);
            await clickContinueButton(page);
            authStepsDone.push('phone_auto');
          } else {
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
          }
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
          if (validPassword && attempts.password === 1) {
            logger.info('gpb', 'Автоматический ввод сохранённого пароля из vault.enc (1 попытка)');
            const pwdInput = page.locator('input[type="password"]').first();
            await pwdInput.click({ timeout: 10000 }).catch(() => {});
            await pwdInput.fill(validPassword);
            await clickContinueButton(page);
            authStepsDone.push('password_auto');
          } else {
            logger.info('gpb', 'Газпромбанк запросил пароль — ожидание ввода на веб-странице');
            const pwd = await otpQueue.requestInput({
              source: 'gazprombank',
              kind: 'password',
              prompt:
                attempts.password > 1
                  ? 'Сохранённый пароль не принят — введите пароль к ЛК ГПБ вручную'
                  : 'Введите пароль к личному кабинету Газпромбанка',
            });
            const pwdInput = page.locator('input[type="password"]').first();
            await pwdInput.click({ timeout: 10000 }).catch(() => {});
            await pwdInput.fill(pwd);
            await clickContinueButton(page);
            authStepsDone.push('password');
          }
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

    if (!postAuthState.isLoginUrl && accountsMap.size < 2) {
      // Переходим в раздел «Деньги» (или главную), чтобы банк гарантированно прислал card/list, account/list и deposit/list
      const moneyLink = page
        .locator('a:has-text("Деньги"), button:has-text("Деньги"), a:has-text("Главный")')
        .first();
      if (await moneyLink.isVisible().catch(() => false)) {
        await moneyLink.click().catch(() => {});
        await page.waitForTimeout(3000);
      }
    }

    if (accountsMap.size === 0 && !postAuthState.isLoginUrl) {
      // Дополнительно ждём до 4 секунд прихода JSON-ответов card/list и deposit/list,
      // чтобы не создавать дубли из DOM до ответа API банка
      const apiWaitEnd = Date.now() + 4000;
      while (Date.now() < apiWaitEnd && accountsMap.size === 0) {
        await page.waitForTimeout(400);
      }
    }

    if (accountsMap.size === 0 && !postAuthState.isLoginUrl) {
      await scrapeProductsDomFallback(page, accountsMap, config, domFallbackIds, extractStats);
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

      // Если во время загрузки истории подошли реальные JSON-ответы продуктов —
      // дополнительно очищаем любые временные записи из DOM fallback
      if (
        domFallbackIds.size > 0 &&
        (extractStats.accountsSourceBreakdown.apiCards > 0 ||
          extractStats.accountsSourceBreakdown.apiAccounts > 0 ||
          extractStats.accountsSourceBreakdown.apiDeposits > 0)
      ) {
        for (const oldId of domFallbackIds) {
          if (accountsMap.delete(oldId)) {
            extractStats.accountsSourceBreakdown.domFallbackPurged += 1;
          }
        }
        domFallbackIds.clear();
      }

      if (rawOperations.length === 0) {
        usedDomFallback = true;
        logger.warn('gpb', 'JSON-операции не перехвачены — запуск DOM fallback (historyCell)');
        const domOps = await scrapeDomFallback(page, accountsMap, config);
        rawOperations.push(...domOps);
      }

      let reconciledOperations = rawOperations;
      const lookbackDays = Math.max(1, Math.min(365, Number(config.lookbackDays) || 14));
      // Если единый список операций ГПБ не содержит ID счёта/карты —
      // ОСНОВНОЙ способ: переход по прямому маршруту SPA ГПБ /history/<extId>/main по каждому продукту
      // (карты первыми, затем счета/вклады). Сам фронтенд банка подписывает каждый запрос свежими x-gib-*
      // и отправляет POST /operation/list/main с extIds: [<extId>].
      // После сбора собираем чистый список ИЗ ПРОВЕРЕННЫХ ПОПРОДУКТОВЫХ ОТВЕТОВ без дублей общей ленты!
      const unattributedBefore = rawOperations.filter((o) => !o.accountAttributed).length;
      if (!usedDomFallback && accountsMap.size > 1 && unattributedBefore > 0) {
        const seenAccIds = new Set();
        const readableAccounts = [...accountsMap.values()]
          .filter((a) => {
            if (!isReadableName(a.bankName) || seenAccIds.has(a.bankAccountId)) return false;
            seenAccIds.add(a.bankAccountId);
            return true;
          })
          .sort((a, b) => {
            const rank = (x) => (x.kind === 'card' || x.kind === 'credit' ? 0 : 1);
            return rank(a) - rank(b);
          })
          .slice(0, 15);

        const coveredByRoute = new Set();
        if (extIdsByBankAccountId.size > 0) {
          await collectPerProductHistoryViaRoute({
            page,
            accounts: readableAccounts,
            extIdMap: extIdsByBankAccountId,
            setActiveAccount: (acc) => {
              activeFilterAccount = acc;
            },
            getOpsResponseCount: () => opsResponseCount,
            getOpsErrorResponseCount: () => opsErrorResponseCount,
            getLastOpsEvent: () => lastOpsEvent,
            getProductEvent: (bankAccId) => singleProductEventByBankAccId.get(bankAccId) || null,
            getProductOps: (bankAccId) => singleProductOpsByBankAccId.get(bankAccId) || [],
            getAttributedCount: () => {
              let total = 0;
              for (const list of singleProductOpsByBankAccId.values()) total += list.length;
              return total;
            },
            maxExtraPages: lookbackDays > 30 ? 6 : 4,
            coveredIds: coveredByRoute,
            stats: extractStats.perProductHistory,
            logger,
          });
          activeFilterAccount = null;
        }

        const remainingForFilter = readableAccounts.filter((a) => !coveredByRoute.has(a.bankAccountId));
        if (remainingForFilter.length > 0) {
          await collectPerProductHistoryViaFilter({
            page,
            accounts: remainingForFilter.slice(0, 12),
            setActiveAccount: (acc) => {
              activeFilterAccount = acc;
            },
            getOpsResponseCount: () => opsResponseCount,
            getOpsErrorResponseCount: () => opsErrorResponseCount,
            getAttributedCount: () => rawOperations.filter((o) => o.accountAttributed).length,
            saveFilterScreenshot: (tag) => saveScreenshot(tag),
            stats: extractStats.perProductHistory,
            logger,
          });
          activeFilterAccount = null;
        }

        if (singleProductOpsByBankAccId.size > 0) {
          const allProductsCovered =
            readableAccounts.length > 0 &&
            readableAccounts.every((a) => singleProductEventByBankAccId.has(a.bankAccountId));
          const rec = reconcileOperationsWithGeneralFeed({
            orderedAccounts: readableAccounts,
            singleProductOpsByBankAccId,
            generalFeedOperations,
            dropUnmatchedGeneral: allProductsCovered,
          });
          reconciledOperations = rec.operations;
          extractStats.perProductHistory.dedupDiagnostics = rec.dedupDiagnostics;
          extractStats.perProductHistory.possibleTransferPairsCount = rec.possibleTransferPairsCount;
          logger.info(
            'gpb',
            `Сведение операций: попродуктовых=${rec.dedupDiagnostics.singleProductTotal}, общая_лента=${rec.dedupDiagnostics.generalTotal} (совпало_по_id=${rec.dedupDiagnostics.matchedByExtOpId}, boutrnno=${rec.dedupDiagnostics.matchedByBoutrnno}, дата+сумма=${rec.dedupDiagnostics.matchedByDateAmtDesc}, отброшено_лишних=${rec.dedupDiagnostics.generalDroppedUnmatched}, оставлено_общих=${rec.dedupDiagnostics.generalOnlyKept}), пар_переводов≈${rec.possibleTransferPairsCount}`
          );
        }
      }

      extractStats.perProductHistory.opsAttributed = reconciledOperations.filter(
        (o) => o.accountAttributed
      ).length;
      extractStats.perProductHistory.opsUnattributed = reconciledOperations.filter(
        (o) => !o.accountAttributed
      ).length;
      if (extractStats.perProductHistory.routeAttempted > 0) {
        const pph = extractStats.perProductHistory;
        logger.info(
          'gpb',
          `Итог маршрутной привязки (/history/<id>/main): продуктов=${pph.routeSucceeded}/${pph.routeAttempted} (spa=${pph.routeSpaHits}, goto=${pph.routeGotoFallbacks}), привязано=${pph.opsAttributed}/${pph.opsAttributed + pph.opsUnattributed} (+${pph.routeOpsAttributedDelta}), время=${pph.routeElapsedMs}мс`
        );
      }
      if (extractStats.perProductHistory.dropdownFound) {
        const pph = extractStats.perProductHistory;
        logger.info(
          'gpb',
          `Итог DOM-фильтра: контейнер=${pph.filterContainerFound ? pph.filterContainerTag || 'да' : 'нет'}, чекбоксов=${pph.filterCheckboxCount}, сопоставлено=${pph.matched}, кликов=${pph.filterClickedCount}, проверено=${pph.filterCheckedVerifiedCount}, «Показать»=${pph.filterShowBtnClicked}, ответов_API=${pph.filterApiResponsesReceived} (ошибок=${pph.filterApiErrorResponsesReceived}), привязано=${pph.opsAttributed}/${pph.opsAttributed + pph.opsUnattributed} (+${pph.filterOpsAttributedDelta}), время=${pph.filterElapsedMs}мс`
        );
      }
      // Переносим сведённый список наружу блока
      rawOperations.length = 0;
      rawOperations.push(...reconciledOperations);
    }

    // Применяем фильтр периода синхронизации (lookbackDays)
    const lookbackDays = Math.max(1, Math.min(365, Number(config.lookbackDays) || 14));
    const filtered = filterOperationsByLookback(rawOperations, lookbackDays);
    const finalOperations = filtered.operations;
    extractStats.perProductHistory.opsAttributedInWindow = finalOperations.filter(
      (o) => o.accountAttributed
    ).length;
    extractStats.perProductHistory.opsUnattributedInWindow = finalOperations.filter(
      (o) => !o.accountAttributed
    ).length;
    const bankRange = extractStats.perProductHistory.bankReqDateRange;
    const bankRangeDays =
      bankRange?.from && bankRange?.to
        ? Math.max(
            0,
            Math.round((new Date(bankRange.to).getTime() - new Date(bankRange.from).getTime()) / 86400000) + 1
          )
        : null;
    dateWindowInfo = {
      lookbackDays,
      from: filtered.from,
      to: filtered.to,
      operationsBeforeFilter: rawOperations.length,
      operationsAfterFilter: finalOperations.length,
      filteredOut: filtered.filteredOut,
      bankReqDateRange: bankRange,
      note:
        lookbackDays > 30 && bankRangeDays !== null && bankRangeDays < lookbackDays
          ? `В настройках указано ${lookbackDays} дн., но стандартный фильтр истории ГПБ запрашивает ${bankRangeDays} дн. (${bankRange.from} — ${bankRange.to}).`
          : lookbackDays > 30
          ? 'Стандартный экран истории ГПБ загружает ~1 месяц; для более глубокого периода потребуется переключение диапазона дат в ЛК.'
          : null,
    };
    if (dateWindowInfo.note) {
      logger.info('gpb', dateWindowInfo.note);
    }
    if (filtered.filteredOut > 0) {
      logger.info(
        'gpb',
        `Фильтр периода (${lookbackDays} дн., ${filtered.from} — ${filtered.to}): оставлено=${finalOperations.length} (привязано=${extractStats.perProductHistory.opsAttributedInWindow}/${finalOperations.length}), отсеяно старых=${filtered.filteredOut}`
      );
    }

    await captureDomDiagnostics();
    await saveScreenshot(dumpOnly ? 'dump' : 'complete');

    const discoveredAccounts = [...accountsMap.values()].filter((a) => isReadableName(a.bankName));
    extractStats.accountsSourceBreakdown.total = discoveredAccounts.length;
    if (discoveredAccounts.length > 0 || finalOperations.length > 0) {
      diagnosis = 'OK';
    } else if (diagnosis !== 'LOGIN_REQUIRED') {
      diagnosis = 'NO_DATA_EXTRACTED';
    }

    // Если вход подтверждён — сохраняем зашифрованный снимок сессии и держим браузер тёплым!
    if (diagnosis === 'OK' && !postAuthState.isLoginUrl) {
      await captureAndPersistSession(context, page, config, logger);
      shouldKeepWarm = true;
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
            extractStats,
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

    const asb = extractStats.accountsSourceBreakdown;
    logger.info(
      'gpb',
      `Сессия завершена: статус=${mainNavStatus ?? '?'}, диагноз=${diagnosis}, счетов/карт=${discoveredAccounts.length} (API: карт=${asb.apiCards}, счетов=${asb.apiAccounts}, вкладов=${asb.apiDeposits}; DOM-fallback: +${asb.domFallbackAdded}/-${asb.domFallbackPurged}; op-fallback=+${asb.opFallbackCreated}; отсеяно неакт/истек=${extractStats.cardsSkippedInactive + extractStats.cardsSkippedExpired}), операций=${finalOperations.length} (привязано=${extractStats.perProductHistory.opsAttributed}/${extractStats.perProductHistory.opsAttributed + extractStats.perProductHistory.opsUnattributed}, период=${lookbackDays} дн.), тёплая сессия=${shouldKeepWarm ? 'да' : 'нет'}`
    );

    return {
      source: 'gazprombank',
      transport: usedDomFallback ? 'playwright-dom' : 'playwright-json',
      diagnosis,
      mainNavStatus,
      dateWindow: dateWindowInfo,
      extractStats,
      accounts: discoveredAccounts,
      transactions: finalOperations,
      endpoints: capturedEndpoints,
      blockedThirdParty,
      dumpFile,
      sessionInfo: getGpbSessionInfo(config),
    };
  } catch (err) {
    fatalError = fatalError || err.message;
    await saveScreenshot('error');
    await captureDomDiagnostics();
    throw err;
  } finally {
    // Очищаем чувствительные шаблоны запросов и extId сразу после завершения запуска
    opsReqTemplate = null;
    extIdsByBankAccountId.clear();
    bankAccountIdByExtId.clear();
    singleProductOpsByBankAccId.clear();
    singleProductEventByBankAccId.clear();
    if (page && !page.isClosed()) {
      if (onConsole) page.off('console', onConsole);
      if (onPageError) page.off('pageerror', onPageError);
      if (onRequestFailed) page.off('requestfailed', onRequestFailed);
      if (onResponse) page.off('response', onResponse);
    }
    writeDebugReport();
    if (context && !shouldKeepWarm) {
      if (warmGpb.context === context) {
        warmGpb.context = null;
        warmGpb.page = null;
        warmGpb.profileDir = '';
      }
      await context.close().catch(() => {});
    }
  }
}

export async function clearGpbSession(config, logger) {
  await closeWarmGpbSession(config, logger, false);
  const profileDir = path.join(config.profilesDir, 'gazprombank');
  const zenFile = path.join(config.zenStorageDir, 'gazprombank.json');
  const targets = [
    profileDir,
    zenFile,
    getSessionFilePath(config),
    getSessionMetaPath(config),
    path.join(config.debugDir, 'gpb_latest.png'),
    path.join(config.debugDir, 'gpb_structure_latest.json'),
    path.join(config.debugDir, 'report_latest.json'),
    path.join(config.debugDir, 'report_last_ok.json'),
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
  warmGpb.savedAt = null;
  warmGpb.lastKeepAliveAt = null;
  logger.info('gpb', 'Сессия, зашифрованный снимок, профиль Chromium и отладочные файлы удалены');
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
      'client',
      'short',
      'fullName',
      'categoryName',
      'titleRu',
      'name',
      'title',
      'label',
      'ru',
      'alias',
      'info',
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
    node.maskNum,
    node.virtualNum,
    node.maskedNumber,
    node.maskedPan,
    node.numberMasked,
    node.panMasked,
    node.cardMask,
    node.accountMask,
    node.cardNumber,
    node.accountNumber,
    node.detail?.accNum,
    node.contractNumber,
    node.number,
    node.last4,
    node.lastDigits,
    node.tail,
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

function formatUniqueDisplayName(
  rawName,
  defaultPrefix,
  last4,
  currency,
  defaultCurrency,
  includeLast4 = true
) {
  const picked = pickText(rawName);
  const base = (picked || defaultPrefix).replace(/\s+/g, ' ').trim();
  const hasLast4 = last4 && base.includes(last4);
  const withLast4 = includeLast4 && last4 && !hasLast4 ? `${base} •• ${last4}` : base;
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

function getRawExpDate(node) {
  if (!node || typeof node !== 'object') return undefined;
  return (
    node.private?.expDate ??
    node.private?.expireDate ??
    node.private?.expiryDate ??
    node.private?.validThru ??
    node.expDate ??
    node.expireDate ??
    node.expiryDate ??
    node.expirationDate ??
    node.validThru ??
    node.validUntil ??
    node.endDate ??
    node.closeDate ??
    node.closedAt ??
    node.validityDate
  );
}

export function getExpDateFormatShape(node) {
  const raw = getRawExpDate(node);
  if (raw === undefined || raw === null || raw === '') return 'none';
  if (typeof raw === 'number') {
    return raw < 1e12 ? 'unix_sec' : 'unix_ms';
  }
  const str = pickText(raw);
  if (!str) return 'other';
  if (/^\d{1,2}\/\d{2}$/.test(str)) return 'MM/YY';
  if (/^\d{1,2}\/\d{4}$/.test(str)) return 'MM/YYYY';
  if (/^\d{4}-\d{2}$/.test(str)) return 'YYYY-MM';
  if (/^\d{4}-\d{2}-\d{2}/.test(str)) return 'YYYY-MM-DD';
  if (/^\d{1,2}\.\d{1,2}\.\d{4}$/.test(str)) return 'DD.MM.YYYY';
  if (/^\d{10}$/.test(str)) return 'unix_sec';
  if (/^\d{13}$/.test(str)) return 'unix_ms';
  if (/^\d+$/.test(str)) return 'digits';
  return 'other';
}

export function isCardExpired(node, now = new Date()) {
  if (!node || typeof node !== 'object') return false;
  if (node.isExpired === true || node.expired === true) return true;
  const raw = getRawExpDate(node);
  if (raw === undefined || raw === null || raw === '') return false;

  if (typeof raw === 'number' && Number.isFinite(raw)) {
    const ms = raw < 1e12 ? raw * 1000 : raw;
    return ms < now.getTime() - 86400_000;
  }

  const str = pickText(raw);
  if (!str) return false;

  // Numeric timestamp passed as string
  if (/^\d{10}$/.test(str)) {
    return Number(str) * 1000 < now.getTime() - 86400_000;
  }
  if (/^\d{13}$/.test(str)) {
    return Number(str) < now.getTime() - 86400_000;
  }

  const nowYear = now.getUTCFullYear();
  const nowMonth = now.getUTCMonth() + 1;

  // Format DD.MM.YYYY
  const ddmmyyyy = str.match(/^(\d{1,2})\.(\d{1,2})\.(\d{4})$/);
  if (ddmmyyyy) {
    const dd = Number(ddmmyyyy[1]);
    const mm = Number(ddmmyyyy[2]);
    const yy = Number(ddmmyyyy[3]);
    if (mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31) {
      const endMs = Date.UTC(yy, mm - 1, dd, 23, 59, 59);
      return endMs < now.getTime() - 86400_000;
    }
  }
  // Format MM/YY or MM/YYYY
  const mmyy = str.match(/^(\d{1,2})\s*[\/.\-]\s*(\d{2}|\d{4})$/);
  if (mmyy) {
    const mm = Number(mmyy[1]);
    const yy = Number(mmyy[2]) < 100 ? 2000 + Number(mmyy[2]) : Number(mmyy[2]);
    if (mm >= 1 && mm <= 12) {
      return yy < nowYear || (yy === nowYear && mm < nowMonth);
    }
  }
  // Format YYYY-MM
  const yyyymm = str.match(/^(\d{4})-(\d{2})$/);
  if (yyyymm) {
    const yy = Number(yyyymm[1]);
    const mm = Number(yyyymm[2]);
    if (mm >= 1 && mm <= 12) {
      return yy < nowYear || (yy === nowYear && mm < nowMonth);
    }
  }
  // Full ISO/date string
  const parsed = new Date(str);
  if (!Number.isNaN(parsed.getTime())) {
    return parsed.getTime() < now.getTime() - 86400_000;
  }
  return false;
}

function readStatusPair(val) {
  if (!val) return '';
  if (typeof val === 'string') return val;
  if (typeof val === 'object' && !Array.isArray(val)) {
    return [val.code, val.name, val.value, val.text, val.title]
      .filter((x) => typeof x === 'string' && x.trim())
      .join(' ');
  }
  return pickText(val);
}

export function isProductInactive(node) {
  if (!node || typeof node !== 'object') return false;
  if (
    node.isActive === false ||
    node.active === false ||
    node.isWorking === false ||
    node.isClosed === true ||
    node.closed === true ||
    node.isArchived === true ||
    node.archived === true ||
    node.isHidden === true ||
    node.hidden === true ||
    node.isBlocked === true ||
    node.blocked === true ||
    node.isVisible === false
  ) {
    return true;
  }
  const statusFields = [
    node.status,
    node.statusName,
    node.statusDescription,
    node.state,
    node.stateName,
    node.issueState,
    node.cardStatus,
    node.accountStatus,
    node.depositStatus,
    node.statusCode,
    node.processingStatus,
    node.activityStatus,
    node.lifeCycleStatus,
  ];
  const combined = statusFields
    .map(readStatusPair)
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
  if (!combined) return false;
  return /\b(closed|expired|blocked|inactive|archived|terminated|cancelled|canceled|reissued|disabled|not_active|frozen|freeze|deleted|lost|stolen)\b|закрыт|ист[её]к|заблок|неактив|архив|аннулир|перевыпущ|утерян/.test(
    combined
  );
}

export function extractAccountsFromPayload(
  payload,
  accountsMap,
  config,
  endpointKind = 'generic',
  extractStats = null,
  extIdMap = null,
  domFallbackIds = null
) {
  if (endpointKind === 'ignore' || endpointKind === 'operations') return;
  const candidates = [];

  const bump = (field) => {
    if (extractStats && field in extractStats) {
      extractStats[field] += 1;
    }
  };

  const recordStateFlag = (listName, node, reason) => {
    if (!extractStats || !Array.isArray(extractStats[listName])) return;
    if (extractStats[listName].length >= 25) return;
    const stateCode =
      typeof node?.state?.code === 'string'
        ? node.state.code.slice(0, 32)
        : typeof node?.status === 'string'
        ? node.status.slice(0, 32)
        : null;
    const issueCode =
      typeof node?.issueState?.code === 'string' ? node.issueState.code.slice(0, 32) : null;
    extractStats[listName].push({
      code: stateCode,
      issueCode,
      isWorking: typeof node?.isWorking === 'boolean' ? node.isWorking : null,
      isHidden: typeof node?.isHidden === 'boolean' ? node.isHidden : null,
      expDateFormat: getExpDateFormatShape(node),
      reason: reason || null,
    });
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
      pickText(node.customName) ||
      pickText(node.userName) ||
      pickText(node.displayName) ||
      pickText(node.productName) ||
      pickText(node.cardName) ||
      pickText(node.accountName) ||
      pickText(node.depositName) ||
      pickText(node.shortName) ||
      pickText(node.longName) ||
      pickText(node.designName) ||
      pickText(node.tariffName) ||
      pickText(node.product?.name) ||
      pickText(node.product?.title) ||
      pickText(node.name?.client) ||
      pickText(node.name?.short) ||
      pickText(node.name?.info) ||
      pickText(node.title) ||
      pickText(node.name) ||
      pickText(node.label) ||
      pickText(node.caption);

    const balObj =
      node.balance ??
      node.availableBalance ??
      node.accountBalance ??
      node.cardBalance ??
      node.totalBalance ??
      node.currentBalance ??
      node.actualBalance ??
      node.availableAmount ??
      node.availableSum ??
      node.ownFunds ??
      node.ownAmount ??
      node.rest ??
      node.currentAmount ??
      node.amount ??
      node.sum;
    const balanceVal = parseNumericAmount(balObj);
    const hasBalance = Number.isFinite(balanceVal);
    const last4 = extractLast4(node);
    const rawId =
      node.extId ||
      node.productId ||
      node.accountId ||
      node.cardId ||
      node.depositId ||
      node.id ||
      '';
    const hasRealProductId = Boolean(
      node.extId ||
        node.productId ||
        node.maskNum ||
        node.virtualNum ||
        node.accountNumber ||
        node.detail?.accNum ||
        node.maskedNumber ||
        node.maskedPan ||
        node.cardNumber ||
        node.panMasked ||
        node.contractNumber ||
        last4
    );
    const isTxLike = Boolean(
      node.operationDate ||
        node.transDate ||
        node.merchant ||
        node.operationId ||
        node.extOperationId
    );

    if (
      rawName &&
      isReadableName(rawName) &&
      !isTxLike &&
      (hasBalance || (['cards', 'accounts', 'deposits'].includes(endpointKind) && hasRealProductId && rawId))
    ) {
      if (endpointKind === 'cards') bump('cardsSeen');
      else if (endpointKind === 'accounts') bump('accountsSeen');
      else if (endpointKind === 'deposits') bump('depositsSeen');

      const stateCodeUpper = String(node?.state?.code || '').toUpperCase();
      const isActiveVisibleCard =
        endpointKind === 'cards' && stateCodeUpper === 'ACTIVE' && node.isHidden !== true;
      const inactive = isProductInactive(node);
      // Банк может продлевать действующие карты (МИР/зарплатные) без обновления expDate —
      // не отбрасываем карту со статусом ACTIVE и isHidden !== true по полю срока действия.
      const expired =
        endpointKind === 'deposits' || isActiveVisibleCard ? false : isCardExpired(node);

      if (expired) {
        if (endpointKind === 'cards') {
          bump('cardsSkippedExpired');
          recordStateFlag('cardsSkippedStates', node, 'expired');
        } else {
          bump('skippedInactiveOther');
          if (endpointKind === 'deposits') recordStateFlag('depositsSkippedStates', node, 'expired');
        }
        return;
      }
      if (inactive) {
        if (endpointKind === 'cards') {
          bump('cardsSkippedInactive');
          recordStateFlag('cardsSkippedStates', node, 'inactive');
        } else {
          bump('skippedInactiveOther');
          if (endpointKind === 'deposits') recordStateFlag('depositsSkippedStates', node, 'inactive');
        }
        return;
      }

      if (endpointKind === 'cards') recordStateFlag('cardsKeptStates', node, 'kept');
      else if (endpointKind === 'deposits') recordStateFlag('depositsKeptStates', node, 'kept');

      candidates.push({ node, rawName, balObj, balanceVal, hasBalance, last4, rawId });
      // Не спускаемся внутрь уже распознанного продукта, чтобы не цеплять вложенные тарифы/бонусы
      return;
    }

    for (const [key, val] of Object.entries(node)) {
      if (IGNORED_ACCOUNT_SUBKEYS_RE.test(key)) continue;
      if (val && typeof val === 'object') walk(val, depth + 1);
    }
  };
  walk(payload);

  if (candidates.length > 0 && domFallbackIds && domFallbackIds.size > 0) {
    // Как только пришли реальные данные от API банка — удаляем временные записи DOM fallback
    for (const oldId of domFallbackIds) {
      if (accountsMap.delete(oldId) && extractStats?.accountsSourceBreakdown) {
        extractStats.accountsSourceBreakdown.domFallbackPurged += 1;
      }
    }
    domFallbackIds.clear();
  }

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

    const includeLast4 = kind === 'card' || kind === 'credit';
    const bankName = formatUniqueDisplayName(
      rawName,
      defaultPrefix,
      last4,
      currency,
      config.accountCurrency || 'RUB',
      includeLast4
    );
    if (!isReadableName(bankName)) continue;

    const bankAccountId = buildBankAccountId(rawId, kind, last4, bankName);
    const isNewEntry = !accountsMap.has(bankAccountId);
    if (endpointKind === 'cards' && isNewEntry) {
      bump('cardsActive');
      if (extractStats?.accountsSourceBreakdown) extractStats.accountsSourceBreakdown.apiCards += 1;
    } else if (endpointKind === 'accounts' && isNewEntry) {
      bump('accountsActive');
      if (extractStats?.accountsSourceBreakdown) extractStats.accountsSourceBreakdown.apiAccounts += 1;
    } else if (endpointKind === 'deposits' && isNewEntry) {
      bump('depositsActive');
      if (extractStats?.accountsSourceBreakdown) extractStats.accountsSourceBreakdown.apiDeposits += 1;
    }

    const rawExtId = pickText(node.extId);
    if (extIdMap && rawExtId) {
      extIdMap.set(bankAccountId, rawExtId);
    }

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

  // Если два счёта/вклада без последних 4 цифр получили одинаковое имя — аккуратно различаем их
  const seenNames = new Map();
  for (const acc of accountsMap.values()) {
    const key = acc.bankName.toLowerCase();
    if (!seenNames.has(key)) {
      seenNames.set(key, [acc]);
    } else {
      seenNames.get(key).push(acc);
    }
  }
  for (const group of seenNames.values()) {
    if (group.length < 2) continue;
    group.forEach((acc, idx) => {
      const suffix = acc.last4 ? `•• ${acc.last4}` : `(${idx + 1})`;
      if (!acc.bankName.includes(suffix)) {
        const nextName = `${acc.bankName} ${suffix}`.slice(0, 110);
        acc.bankName = nextName;
        acc.fireflyName = nextName;
      }
    });
  }
}

function matchAccountForOperation(
  node,
  accountsMap,
  config,
  forcedAccount = null,
  extractStats = null
) {
  const opAccId =
    node.accountId ||
    node.accountExtId ||
    node.cardExtId ||
    node.productExtId ||
    node.productId ||
    node.account?.extId ||
    node.account?.id ||
    node.card?.extId ||
    node.cardId ||
    node.extProductId ||
    '';
  if (opAccId) {
    const exactId = buildBankAccountId(opAccId, 'card', '', '');
    if (accountsMap.has(exactId)) {
      return { acc: accountsMap.get(exactId), attributed: true };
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
        return { acc, attributed: true };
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
        return { acc, attributed: true };
      }
    }
    const { kind, accountRole, defaultPrefix } = detectProductKind(hintName, pickText(node.accountType));
    const currency = extractCurrency(node, config.accountCurrency || 'RUB');
    const includeLast4 = kind === 'card' || kind === 'credit';
    const bankName = formatUniqueDisplayName(
      hintName,
      defaultPrefix,
      last4,
      currency,
      config.accountCurrency || 'RUB',
      includeLast4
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
    if (extractStats?.accountsSourceBreakdown) {
      extractStats.accountsSourceBreakdown.opFallbackCreated += 1;
    }
    return { acc: created, attributed: true };
  }

  if (forcedAccount && forcedAccount.bankAccountId) {
    return { acc: forcedAccount, attributed: true };
  }

  const fallbackList = [...accountsMap.values()];
  const preferredCard = fallbackList.find((a) => a.kind === 'card' && a.accountRole === 'defaultAsset');
  if (preferredCard) return { acc: preferredCard, attributed: false };
  if (fallbackList.length > 0) return { acc: fallbackList[0], attributed: false };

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
  return { acc: fallbackAcc, attributed: false };
}

export function extractOperationsFromPayload(
  payload,
  outList,
  accountsMap,
  config,
  forcedAccount = null,
  extractStats = null
) {
  const existingByKey = new Map();
  const unattrBySig = new Map();
  const byOpId = new Map();
  for (const existing of outList) {
    if (existing.rawKey) {
      existingByKey.set(existing.rawKey, existing);
    }
    if (existing.bankOperationId) {
      const list = byOpId.get(existing.bankOperationId);
      if (list) list.push(existing);
      else byOpId.set(existing.bankOperationId, [existing]);
    }
    if (!existing.accountAttributed) {
      const sig = `${existing.date}|${existing.amount}|${existing.description}`;
      unattrBySig.set(sig, existing);
    }
  }

  let seen = 0;
  let added = 0;
  let upgraded = 0;

  const upgradeEntry = (target, matchedAcc, currency, cpAccRaw, cpLast4) => {
    target.bankAccountId = matchedAcc.bankAccountId;
    target.account = matchedAcc.bankName;
    target.accountLast4 = matchedAcc.last4;
    target.accountAttributed = true;
    if (currency && !target.currency) target.currency = currency;
    if (cpAccRaw && !target.counterpartyAccountId) {
      target.counterpartyAccountId = buildBankAccountId(cpAccRaw, 'card', '', '');
    }
    if (cpLast4 && !target.counterpartyLast4) {
      target.counterpartyLast4 = cpLast4;
    }
    upgraded += 1;
  };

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
      node.authTimestamp ??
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
      pickText(node.category?.categoryName) ||
      pickText(node.category?.name) ||
      pickText(node.defaultCategoryName) ||
      pickText(node.category);

    if (amountCandidate !== undefined && rawDate && description) {
      let amount = parseNumericAmount(amountCandidate);
      if (!Number.isFinite(amount) || amount === 0) return;

      const statusText = `${readStatusPair(node.status)} ${readStatusPair(node.state)} ${pickText(node.operationStatus)} ${pickText(node.statusName)} ${pickText(node.subtitle)}`.toLowerCase();
      if (CANCELLED_STATUS_RE.test(statusText)) {
        return;
      }

      const direction = `${pickText(node.direction)} ${pickText(node.operationType)} ${pickText(node.type)} ${pickText(node.sign)}`.toLowerCase();
      if (/debit|expense|out|withdraw|списан|расход|покупк|^-/.test(direction)) {
        amount = -Math.abs(amount);
      } else if (/credit|income|deposit|\bin\b|пополнен|зачислен|доход|^\+/.test(direction)) {
        amount = Math.abs(amount);
      }

      seen += 1;
      const dateStr = normalizeIsoDate(rawDate);
      const { acc: matchedAcc, attributed } = matchAccountForOperation(
        node,
        accountsMap,
        config,
        forcedAccount,
        extractStats
      );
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

      const opId =
        pickText(node.extOperationId) ||
        pickText(node.id) ||
        pickText(node.operationId) ||
        pickText(node.extId) ||
        pickText(node.boutrnno) ||
        '';
      const sig = `${dateStr}|${amount}|${description}`;
      const signTag = amount >= 0 ? 'in' : 'out';
      let rawKey = opId || `${sig}|${matchedAcc.bankAccountId}`;

      if (opId) {
        const matches = byOpId.get(opId) || [];
        // 1. Точное совпадение по счёту и знаку — дубликат
        const exactSame = matches.find(
          (e) =>
            e.bankAccountId === matchedAcc.bankAccountId &&
            Math.sign(e.amount) === Math.sign(amount)
        );
        if (exactSame) {
          if (!exactSame.accountAttributed && attributed) {
            upgradeEntry(exactSame, matchedAcc, currency, cpAccRaw, cpLast4);
            unattrBySig.delete(sig);
          }
          return;
        }
        // 2. Первая копия пришла из общей ленты без счёта — обновляем её точной привязкой!
        const unattrSame = matches.find(
          (e) => !e.accountAttributed && Math.sign(e.amount) === Math.sign(amount)
        );
        if (unattrSame) {
          if (attributed) {
            upgradeEntry(unattrSame, matchedAcc, currency, cpAccRaw, cpLast4);
            unattrBySig.delete(sig);
          }
          return;
        }
        // 3. Обе записи уже привязаны, но к разным счетам:
        //    - если противоположный знак (списание с карты / зачисление на счёт) — сохраняем ОБЕ ноги перевода!
        //    - если одинаковый знак (например, карточная покупка в выписке родительского счёта) — оставляем первую (карта опрашивается раньше).
        if (matches.length > 0) {
          const oppositeLegExists =
            attributed &&
            matches.some(
              (e) =>
                e.accountAttributed &&
                e.bankAccountId !== matchedAcc.bankAccountId &&
                Math.sign(e.amount) !== Math.sign(amount)
            );
          if (oppositeLegExists) {
            rawKey = `${opId}|${matchedAcc.bankAccountId}|${signTag}`;
            if (existingByKey.has(rawKey)) return;
          } else {
            return;
          }
        }
      } else {
        const prev = existingByKey.get(rawKey);
        if (prev) {
          if (!prev.accountAttributed && attributed) {
            upgradeEntry(prev, matchedAcc, currency, cpAccRaw, cpLast4);
            unattrBySig.delete(sig);
          }
          return;
        }
        const prevUnattr = unattrBySig.get(sig);
        if (prevUnattr && attributed) {
          upgradeEntry(prevUnattr, matchedAcc, currency, cpAccRaw, cpLast4);
          unattrBySig.delete(sig);
          return;
        }
      }

      const payee = (
        pickText(node.merchant?.name) ||
        pickText(node.merchantName) ||
        pickText(node.partnerName) ||
        pickText(node.counterpartyName) ||
        pickText(node.counterparty) ||
        description
      ).slice(0, 140);

      const entry = {
        rawKey,
        source: 'gazprombank',
        bankAccountId: matchedAcc.bankAccountId,
        account: matchedAcc.bankName,
        accountLast4: matchedAcc.last4,
        accountAttributed: Boolean(attributed),
        counterpartyAccountId: cpAccRaw ? buildBankAccountId(cpAccRaw, 'card', '', '') : '',
        counterpartyLast4: cpLast4,
        date: dateStr,
        amount,
        currency,
        description: description.slice(0, 220),
        payee,
        category:
          pickText(node.category?.categoryName) ||
          pickText(node.category?.name) ||
          pickText(node.defaultCategoryName) ||
          pickText(node.category) ||
          '',
        bankOperationId: opId,
        bankBoutrnno: pickText(node.boutrnno) || '',
      };
      existingByKey.set(rawKey, entry);
      if (opId) {
        const list = byOpId.get(opId);
        if (list) list.push(entry);
        else byOpId.set(opId, [entry]);
      }
      if (!entry.accountAttributed) {
        unattrBySig.set(sig, entry);
      }
      outList.push(entry);
      added += 1;
      return;
    }

    for (const val of Object.values(node)) {
      if (val && typeof val === 'object') walk(val, depth + 1);
    }
  };
  walk(payload);
  return { seen, added, upgraded };
}

export async function collectPerProductHistoryViaApi({
  page,
  template,
  accounts,
  extIdMap,
  rawOperations,
  accountsMap,
  config,
  stats,
  logger,
}) {
  if (!page || !template?.url || !template?.body || !extIdMap?.size) return;
  let parsedUrl;
  try {
    parsedUrl = new URL(template.url);
    if (parsedUrl.protocol !== 'https:' || !GPB_ALLOWED_HOST.test(parsedUrl.hostname)) {
      return;
    }
  } catch {
    return;
  }

  // Сначала опрашиваем карты (чтобы карточные покупки привязывались к карте, а не к родительскому счёту),
  // затем накопительные/текущие счета и вклады (чтобы обе стороны перевода получили разные bankAccountId).
  const ordered = [...(accounts || [])]
    .filter((a) => extIdMap.has(a.bankAccountId))
    .sort((a, b) => {
      const rank = (x) => (x.kind === 'card' || x.kind === 'credit' ? 0 : 1);
      return rank(a) - rank(b);
    })
    .slice(0, 15);

  if (ordered.length === 0) return;

  // Сохраняем нативный pageSize шаблона (у ГПБ v3 часто лимит 20; >20 вызывает HTTP 200 { error })
  const rawTemplatePageSize = Number(template.body?.data?.pagination?.pageSize);
  const origPageSize =
    Number.isFinite(rawTemplatePageSize) && rawTemplatePageSize > 0
      ? Math.min(20, Math.max(1, Math.floor(rawTemplatePageSize)))
      : 20;
  stats.apiTemplatePageSize =
    Number.isFinite(rawTemplatePageSize) && rawTemplatePageSize > 0
      ? Math.floor(rawTemplatePageSize)
      : null;

  const templateExtIds = Array.isArray(template.body?.data?.filter?.extIds)
    ? template.body.data.filter.extIds.map((x) => String(x))
    : [];
  const templateExtIdsSet = new Set(templateExtIds);
  stats.apiTemplateExtIdsCount = templateExtIdsSet.size;
  stats.apiHeadersSentKeys = Object.keys(template.headers || {}).slice(0, 20);
  // Только количество совпадений в памяти — сами extId никогда не логируются и не сохраняются
  stats.apiExtIdsMatchedTemplate = ordered.filter((a) =>
    templateExtIdsSet.has(String(extIdMap.get(a.bankAccountId)))
  ).length;

  logger?.info(
    'gpb',
    `Точная привязка операций через API v3: запрос истории по ${ordered.length} картам/счетам (pageSize=${origPageSize}, совпадений в шаблоне=${stats.apiExtIdsMatchedTemplate}/${templateExtIdsSet.size})`
  );

  for (const acc of ordered) {
    const rawExtId = extIdMap.get(acc.bankAccountId);
    if (!rawExtId) continue;

    for (let pageNumber = 1; pageNumber <= 5; pageNumber += 1) {
      stats.apiAttempted = (stats.apiAttempted || 0) + 1;
      const bodyClone = JSON.parse(JSON.stringify(template.body));
      bodyClone.data = bodyClone.data && typeof bodyClone.data === 'object' ? bodyClone.data : {};
      bodyClone.data.filter =
        bodyClone.data.filter && typeof bodyClone.data.filter === 'object'
          ? bodyClone.data.filter
          : {};
      bodyClone.data.filter.extIds = [rawExtId];
      const existingPagination =
        bodyClone.data.pagination && typeof bodyClone.data.pagination === 'object'
          ? bodyClone.data.pagination
          : {};
      bodyClone.data.pagination = {
        ...existingPagination,
        pageNumber,
        pageSize: origPageSize,
      };

      const res = await page
        .evaluate(
          async ({ url, headers, body }) => {
            try {
              const r = await fetch(url, {
                method: 'POST',
                credentials: 'include',
                headers,
                body: JSON.stringify(body),
              });
              const text = await r.text();
              let json = null;
              try {
                json = text ? JSON.parse(text) : null;
              } catch {
                json = null;
              }
              return { ok: r.ok, status: r.status, json };
            } catch (e) {
              return { ok: false, status: 0, error: String(e?.message || e) };
            }
          },
          { url: parsedUrl.toString(), headers: template.headers || {}, body: bodyClone }
        )
        .catch(() => ({ ok: false, status: 0, json: null }));

      stats.apiLastStatus = res?.status ?? 0;

      const jsonObj = res?.json && typeof res.json === 'object' ? res.json : null;
      const hasLogicalError =
        Boolean(jsonObj?.error) || String(jsonObj?.status || '').toLowerCase() === 'error';

      if (!res?.ok || !jsonObj || hasLogicalError) {
        stats.apiFailed = (stats.apiFailed || 0) + 1;
        if (!stats.apiFirstStatusField && jsonObj?.status != null) {
          stats.apiFirstStatusField = String(jsonObj.status).slice(0, 40);
        }
        const errPayload = jsonObj?.error;
        if (!stats.apiFirstErrorCode && errPayload && typeof errPayload === 'object') {
          const codeVal = errPayload.code ?? errPayload.errorCode ?? errPayload.status;
          if (codeVal != null) {
            stats.apiFirstErrorCode = String(codeVal).slice(0, 64);
          }
        }
        if (!stats.apiFirstErrorMessage) {
          const rawMsg =
            typeof errPayload === 'string'
              ? errPayload
              : errPayload?.message ||
                errPayload?.description ||
                errPayload?.actualMessage ||
                errPayload?.title ||
                res?.error ||
                '';
          if (rawMsg) {
            const safeMsg = logger?.redact ? logger.redact(String(rawMsg)) : String(rawMsg);
            stats.apiFirstErrorMessage = safeMsg.slice(0, 160);
          }
        }
        if (res?.status === 401 || res?.status === 403) {
          stats.apiStoppedEarlyReason = `http_${res.status}`;
          logger?.warn(
            'gpb',
            `Прямой запрос истории API остановлен (HTTP ${res.status}) — переход к безопасному завершению`
          );
          return;
        }
        const errCodeLower = String(stats.apiFirstErrorCode || '').toLowerCase();
        if (stats.apiSucceeded === 0 && errCodeLower === 'badrequest') {
          stats.apiStoppedEarlyReason = 'badRequest';
          logger?.warn(
            'gpb',
            'API v3 отклонил прямой повтор (badRequest — вероятно, одноразовые заголовки x-gib-*): мгновенная остановка и переход к DOM-фильтру «Карты и счета»'
          );
          return;
        }
        if (stats.apiSucceeded === 0 && stats.apiFailed >= 3) {
          stats.apiStoppedEarlyReason = 'consecutive_failures';
          logger?.warn(
            'gpb',
            `API v3 вернул ошибку (${stats.apiFirstErrorCode || stats.apiFirstStatusField || `HTTP ${stats.apiLastStatus}`}) на ${stats.apiFailed} запросах подряд — остановка прямых повторов и переход к DOM-фильтру`
          );
          return;
        }
        break;
      }

      stats.apiSucceeded = (stats.apiSucceeded || 0) + 1;
      const beforeAttributed = rawOperations.filter((o) => o.accountAttributed).length;
      const beforeLen = rawOperations.length;
      extractOperationsFromPayload(jsonObj, rawOperations, accountsMap, config, acc);
      const afterAttributed = rawOperations.filter((o) => o.accountAttributed).length;
      const afterLen = rawOperations.length;
      const deltaOps = Math.max(afterLen - beforeLen, afterAttributed - beforeAttributed);
      stats.apiReturnedOps = (stats.apiReturnedOps || 0) + deltaOps;

      const pagination = jsonObj?.data?.pagination;
      const opsArr =
        jsonObj?.data?.operations || jsonObj?.data?.list || jsonObj?.data?.items || null;
      const hasMore =
        pagination?.isLastPage === false ||
        (Array.isArray(opsArr) && opsArr.length >= origPageSize && pagination?.isLastPage !== true);
      if (!hasMore) {
        break;
      }
      await page.waitForTimeout(260 + Math.floor(Math.random() * 180));
    }
    await page.waitForTimeout(240 + Math.floor(Math.random() * 160));
  }
}

function normDedupDesc(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim();
}

function opMinuteKey(op) {
  const min = String(op.date || '').slice(0, 16);
  const amt = Number(op.amount).toFixed(2);
  return `${min}|${amt}|${normDedupDesc(op.description)}`;
}

/**
 * Собирает чистый список операций из проверенных попродуктовых ответов (карты первыми,
 * затем накопительные/текущие счета и вклады) и убирает любые дубли из общей ленты.
 * Противоположные ноги внутреннего перевода (разные счета + разный знак) всегда сохраняются!
 */
export function reconcileOperationsWithGeneralFeed({
  orderedAccounts = [],
  singleProductOpsByBankAccId = new Map(),
  generalFeedOperations = [],
  dropUnmatchedGeneral = false,
}) {
  const out = [];
  const seenByOpId = new Map();
  const seenByBoutrnno = new Map();
  const seenByMinuteSig = new Set();

  const registerVerified = (op) => {
    const sign = Math.sign(Number(op.amount) || 0);
    if (op.bankOperationId) {
      const list = seenByOpId.get(op.bankOperationId) || [];
      list.push({ bankAccountId: op.bankAccountId, sign });
      seenByOpId.set(op.bankOperationId, list);
    }
    if (op.bankBoutrnno) {
      const list = seenByBoutrnno.get(op.bankBoutrnno) || [];
      list.push({ bankAccountId: op.bankAccountId, sign });
      seenByBoutrnno.set(op.bankBoutrnno, list);
    }
    seenByMinuteSig.add(opMinuteKey(op));
  };

  // Сначала добавляем карты, затем счета/вклады в том же порядке
  const accIdsOrdered = [];
  for (const acc of orderedAccounts) {
    if (acc?.bankAccountId && !accIdsOrdered.includes(acc.bankAccountId)) {
      accIdsOrdered.push(acc.bankAccountId);
    }
  }
  for (const accId of singleProductOpsByBankAccId.keys()) {
    if (!accIdsOrdered.includes(accId)) {
      accIdsOrdered.push(accId);
    }
  }

  for (const accId of accIdsOrdered) {
    const list = singleProductOpsByBankAccId.get(accId) || [];
    for (const op of list) {
      const sign = Math.sign(Number(op.amount) || 0);
      if (op.bankOperationId) {
        const prev = seenByOpId.get(op.bankOperationId) || [];
        // Дубликат того же направления на том же или родительском счёте — пропускаем
        // Противоположный знак на другом счёте (вторая нога перевода) — СОХРАНЯЕМ!
        const hasSameSign = prev.some((p) => p.sign === sign);
        if (hasSameSign) continue;
      }
      if (op.bankBoutrnno) {
        const prevB = seenByBoutrnno.get(op.bankBoutrnno) || [];
        const hasSameSignB = prevB.some((p) => p.sign === sign);
        if (hasSameSignB) continue;
      }
      const entry = { ...op, accountAttributed: true };
      registerVerified(entry);
      out.push(entry);
    }
  }

  const singleProductTotal = out.length;
  let matchedByExtOpId = 0;
  let matchedByBoutrnno = 0;
  let matchedByDateAmtDesc = 0;
  let generalDroppedUnmatched = 0;
  let generalOnlyKept = 0;

  for (const gOp of generalFeedOperations || []) {
    const sign = Math.sign(Number(gOp.amount) || 0);
    if (
      gOp.bankOperationId &&
      (seenByOpId.get(gOp.bankOperationId) || []).some((p) => p.sign === sign)
    ) {
      matchedByExtOpId += 1;
      continue;
    }
    if (
      gOp.bankBoutrnno &&
      (seenByBoutrnno.get(gOp.bankBoutrnno) || []).some((p) => p.sign === sign)
    ) {
      matchedByBoutrnno += 1;
      continue;
    }
    if (seenByMinuteSig.has(opMinuteKey(gOp))) {
      matchedByDateAmtDesc += 1;
      continue;
    }
    if (dropUnmatchedGeneral) {
      generalDroppedUnmatched += 1;
      continue;
    }
    out.push({ ...gOp, accountAttributed: false });
    generalOnlyKept += 1;
  }

  // Подсчитываем возможные пары переводов (разные привязанные счета, один день, равная сумма противоположных знаков)
  let possibleTransferPairsCount = 0;
  const usedIdx = new Set();
  for (let i = 0; i < out.length; i += 1) {
    if (usedIdx.has(i) || !out[i].accountAttributed || out[i].amount >= 0) continue;
    const dayI = String(out[i].date || '').slice(0, 10);
    const absI = Math.abs(Number(out[i].amount) || 0);
    for (let j = 0; j < out.length; j += 1) {
      if (i === j || usedIdx.has(j) || !out[j].accountAttributed || out[j].amount <= 0) continue;
      if (out[j].bankAccountId === out[i].bankAccountId) continue;
      if (String(out[j].date || '').slice(0, 10) !== dayI) continue;
      if (Math.abs(Math.abs(Number(out[j].amount) || 0) - absI) < 0.01) {
        usedIdx.add(i);
        usedIdx.add(j);
        possibleTransferPairsCount += 1;
        break;
      }
    }
  }

  return {
    operations: out,
    possibleTransferPairsCount,
    dedupDiagnostics: {
      singleProductTotal,
      generalTotal: (generalFeedOperations || []).length,
      matchedByExtOpId,
      matchedByBoutrnno,
      matchedByDateAmtDesc,
      generalDroppedUnmatched,
      generalOnlyKept,
    },
  };
}

/**
 * Точная привязка операций через собственный SPA-маршрут ГПБ /history/<extId>/main.
 * Ждёт строго ответ POST /operation/list/main с extIds: [<extId>] именно для текущего продукта
 * (без off-by-one гонки между соседними переходами!).
 */
export async function collectPerProductHistoryViaRoute({
  page,
  accounts,
  extIdMap,
  setActiveAccount,
  getOpsResponseCount,
  getOpsErrorResponseCount = () => 0,
  getLastOpsEvent = () => null,
  getProductEvent = null,
  getProductOps = null,
  getAttributedCount = () => 0,
  maxExtraPages = 4,
  coveredIds = new Set(),
  stats,
  logger,
}) {
  const startedAt = Date.now();
  const baseAttributed = getAttributedCount();
  const ordered = [...(accounts || [])]
    .filter((a) => extIdMap?.has(a.bankAccountId))
    .sort((a, b) => {
      const rank = (x) => (x.kind === 'card' || x.kind === 'credit' ? 0 : 1);
      return rank(a) - rank(b);
    })
    .slice(0, 15);

  if (ordered.length === 0) return;

  logger?.info(
    'gpb',
    `Маршрутная привязка операций: обход ${ordered.length} продуктов через /history/<id>/main...`
  );

  let spaWorks = true;
  const resolveEventForAcc = (bankAccId) =>
    typeof getProductEvent === 'function' ? getProductEvent(bankAccId) : getLastOpsEvent();

  for (const acc of ordered) {
    const rawExtId = String(extIdMap.get(acc.bankAccountId) || '').trim();
    if (!rawExtId) continue;

    const stepStart = Date.now();
    stats.routeAttempted = (stats.routeAttempted || 0) + 1;
    const beforeResp = getOpsResponseCount();
    const beforeErr = getOpsErrorResponseCount();
    const beforeAttr = getAttributedCount();
    const prevAccEvSeq = resolveEventForAcc(acc.bankAccountId)?.seq || 0;
    const prevAccEvAt = resolveEventForAcc(acc.bankAccountId)?.at || 0;
    const targetPath = `/history/${encodeURIComponent(rawExtId)}/main`;
    const targetUrl = `https://ib.online.gpb.ru${targetPath}`;

    const stepTrace = {
      kind: acc.kind || 'unknown',
      hasLast4: Boolean(acc.last4),
      method: spaWorks ? 'spa' : 'goto',
      extIdsMatched: false,
      extIdsLen: 0,
      apiRespDelta: 0,
      apiErrDelta: 0,
      opsInResp: 0,
      attrDelta: 0,
      pagesFetched: 0,
      oldestDate: null,
      newestDate: null,
      hasExtOpId: false,
      hasBoutrnno: false,
      elapsedMs: 0,
      skipReason: null,
    };

    const waitForThisProductEvent = async (timeoutMs) => {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        const prodEv = resolveEventForAcc(acc.bankAccountId);
        if (
          prodEv &&
          prodEv.matchedBankAccountId === acc.bankAccountId &&
          (prodEv.seq > prevAccEvSeq || (prodEv.hasError && prodEv.at > prevAccEvAt))
        ) {
          await page.waitForTimeout(250);
          return prodEv;
        }
        await page.waitForTimeout(180);
      }
      const fallbackProdEv = resolveEventForAcc(acc.bankAccountId);
      if (
        fallbackProdEv &&
        fallbackProdEv.matchedBankAccountId === acc.bankAccountId &&
        (fallbackProdEv.seq > prevAccEvSeq || (fallbackProdEv.hasError && fallbackProdEv.at > prevAccEvAt))
      ) {
        return fallbackProdEv;
      }
      return null;
    };

    try {
      setActiveAccount(acc);

      let ev = null;
      if (spaWorks) {
        await page
          .evaluate((pathStr) => {
            window.history.pushState({}, '', pathStr);
            window.dispatchEvent(new PopStateEvent('popstate'));
          }, targetPath)
          .catch(() => {});

        ev = await waitForThisProductEvent(1600);
        if (ev && !ev.hasError) {
          stats.routeSpaHits = (stats.routeSpaHits || 0) + 1;
        } else {
          // Если SPA не реагирует на pushState — на следующих продуктах сразу делаем goto (экономия ~10 сек)
          spaWorks = false;
        }
      }

      if (!ev) {
        stepTrace.method = 'goto';
        stats.routeGotoFallbacks = (stats.routeGotoFallbacks || 0) + 1;
        await page
          .goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 20000 })
          .catch(() => {});
        // Даём Docker Chromium до 18 сек на полную загрузку чанков SPA и отправку POST /operation/list/main
        ev = await waitForThisProductEvent(18000);
      }

      // Дозагружаем дополнительные страницы, если у продукта больше 20 операций
      let pagesFetched = ev ? 1 : 0;
      let totalOpsInResp = ev?.opsSeen || 0;
      if (ev && !ev.hasError && ev.isLastPage === false) {
        for (let extraPage = 0; extraPage < maxExtraPages; extraPage += 1) {
          const prevSeq = resolveEventForAcc(acc.bankAccountId)?.seq || 0;
          await page.mouse.wheel(0, 1600).catch(() => {});
          const moreDeadline = Date.now() + 3500;
          let moreEv = null;
          while (Date.now() < moreDeadline) {
            const probe = resolveEventForAcc(acc.bankAccountId);
            if (probe && probe.matchedBankAccountId === acc.bankAccountId && probe.seq > prevSeq) {
              moreEv = probe;
              break;
            }
            await page.waitForTimeout(200);
          }
          if (!moreEv) break;
          pagesFetched += 1;
          totalOpsInResp += moreEv.opsSeen || 0;
          if (moreEv.isLastPage !== false) break;
        }
      }

      const prodOps = typeof getProductOps === 'function' ? getProductOps(acc.bankAccountId) : [];
      if (Array.isArray(prodOps) && prodOps.length > 0) {
        const dates = prodOps
          .map((o) => String(o.date || '').slice(0, 10))
          .filter((d) => /^\d{4}-\d{2}-\d{2}$/.test(d))
          .sort();
        if (dates.length > 0) {
          stepTrace.oldestDate = dates[0];
          stepTrace.newestDate = dates[dates.length - 1];
        }
        stepTrace.hasExtOpId = prodOps.some((o) => Boolean(o.bankOperationId));
        stepTrace.hasBoutrnno = prodOps.some((o) => Boolean(o.bankBoutrnno));
      }

      stepTrace.apiRespDelta = getOpsResponseCount() - beforeResp;
      stepTrace.apiErrDelta = getOpsErrorResponseCount() - beforeErr;
      stepTrace.attrDelta = getAttributedCount() - beforeAttr;
      stepTrace.pagesFetched = pagesFetched;
      stepTrace.opsInResp = totalOpsInResp;
      stepTrace.extIdsLen = ev?.extIdsLen ?? 0;
      stepTrace.extIdsMatched = Boolean(
        ev && !ev.hasError && ev.matchedSingleExtId && ev.matchedBankAccountId === acc.bankAccountId
      );

      if (stepTrace.extIdsMatched) {
        stats.routeSucceeded = (stats.routeSucceeded || 0) + 1;
        coveredIds.add(acc.bankAccountId);
      } else if (ev?.hasError) {
        stepTrace.skipReason = 'api_error';
      } else if (stepTrace.apiRespDelta === 0) {
        stepTrace.skipReason = 'no_ops_response';
      } else {
        stepTrace.skipReason = 'ext_id_mismatch';
      }
    } catch (err) {
      stepTrace.skipReason = 'exception';
      logger?.debug('gpb', `Маршрутная привязка для продукта пропущена: ${err.message}`);
    } finally {
      setActiveAccount(null);
      stepTrace.elapsedMs = Date.now() - stepStart;
      if (Array.isArray(stats.routePerProduct)) {
        stats.routePerProduct.push(stepTrace);
      }
    }

    await page.waitForTimeout(250 + Math.floor(Math.random() * 150));
  }

  stats.routeOpsAttributedDelta = getAttributedCount() - baseAttributed;
  stats.routeElapsedMs = Date.now() - startedAt;
}

export async function collectPerProductHistoryViaFilter({
  page,
  accounts,
  setActiveAccount,
  getOpsResponseCount,
  getOpsErrorResponseCount = () => 0,
  getAttributedCount = () => 0,
  saveFilterScreenshot = null,
  stats,
  logger,
}) {
  const startedAt = Date.now();
  const baseAttributed = getAttributedCount();
  const cleanupAttrs = () =>
    page
      .evaluate(() => {
        for (const el of document.querySelectorAll(
          '[data-zb-filter-cb], [data-zb-filter-row], [data-zb-filter-show], [data-zb-filter-reset]'
        )) {
          el.removeAttribute('data-zb-filter-cb');
          el.removeAttribute('data-zb-filter-row');
          el.removeAttribute('data-zb-filter-show');
          el.removeAttribute('data-zb-filter-reset');
        }
      })
      .catch(() => {});

  const cleanupAllFilterAttrs = () =>
    page
      .evaluate(() => {
        for (const el of document.querySelectorAll(
          '[data-zb-filter-cb], [data-zb-filter-row], [data-zb-filter-show], [data-zb-filter-reset], [data-zb-filter-trigger]'
        )) {
          el.removeAttribute('data-zb-filter-cb');
          el.removeAttribute('data-zb-filter-row');
          el.removeAttribute('data-zb-filter-show');
          el.removeAttribute('data-zb-filter-reset');
          el.removeAttribute('data-zb-filter-trigger');
        }
      })
      .catch(() => {});

  try {
    // Находим и маркируем кнопку фильтра «Карты и счета» один раз:
    // после выбора продукта её текст меняется на название карты/счёта, поэтому
    // при повторном открытии ищем по data-zb-filter-trigger или по соседству с «Тип операции» / периодом.
    const resolveFilterTrigger = async () => {
      const tagged = await page
        .evaluate(() => {
          const isVis = (el) => {
            if (!el) return false;
            const r = el.getBoundingClientRect();
            return r.width > 0 && r.height > 0;
          };
          const prev = document.querySelector('[data-zb-filter-trigger="1"]');
          if (prev && isVis(prev)) {
            return { found: true, mode: 'marker' };
          }
          const buttons = [...document.querySelectorAll('button, [role="button"]')].filter(isVis);
          const byText = buttons.find((b) =>
            /карты\s+и\s+сч[её]та/i.test((b.textContent || '').replace(/\s+/g, ' ').trim())
          );
          if (byText) {
            byText.setAttribute('data-zb-filter-trigger', '1');
            return { found: true, mode: 'label' };
          }
          // Fallback: после выбора продукта текст кнопки заменился — ищем кнопку в той же панели
          // фильтров, слева от кнопки периода или кнопки «Тип операции».
          const anchor = buttons.find((b) => {
            const t = (b.textContent || '').replace(/\s+/g, ' ').trim();
            return /^тип операции$/i.test(t) || /\d{1,2}\s+[а-яё]+\s*[—–-]\s*\d{1,2}\s+[а-яё]+/i.test(t);
          });
          if (anchor) {
            const anchorRect = anchor.getBoundingClientRect();
            const candidates = buttons.filter((b) => {
              if (b === anchor) return false;
              const r = b.getBoundingClientRect();
              const sameRow = Math.abs(r.top - anchorRect.top) <= 28;
              const toLeft = r.left < anchorRect.left;
              const txt = (b.textContent || '').replace(/\s+/g, ' ').trim();
              if (!sameRow || !toLeft) return false;
              if (txt.length < 3 || txt.length > 90) return false;
              if (/^тип операции$/i.test(txt)) return false;
              if (/^\d{1,2}\s+[а-яё]+\s*[—–-]\s*\d{1,2}/i.test(txt)) return false;
              return true;
            });
            // Берём ближайшую справа от иконки фильтров (самую широкую или ближайшую к anchor слева)
            if (candidates.length > 0) {
              candidates.sort((a, b) => b.getBoundingClientRect().left - a.getBoundingClientRect().left);
              const pick = candidates.find((el) => {
                const t = (el.textContent || '').replace(/\s+/g, ' ').trim();
                return !/^\d{1,2}\s+[а-яё]+/i.test(t);
              }) || candidates[0];
              pick.setAttribute('data-zb-filter-trigger', '1');
              return { found: true, mode: 'toolbar_neighbor' };
            }
          }
          return { found: false, mode: null };
        })
        .catch(() => ({ found: false, mode: null }));
      return tagged;
    };

    const initialTrigger = await resolveFilterTrigger();
    if (!initialTrigger.found) {
      return;
    }
    stats.dropdownFound = true;
    stats.filterTriggerModes = { initial: initialTrigger.mode, reopenFallbacks: 0 };

    // Универсальный поиск активной панели фильтра без привязки к обфусцированным классам styled-components:
    // поднимаемся от точной кнопки «Показать»/«Применить»/«Готово» (НЕ «Показать все») до наименьшего
    // контейнера с видимыми input[type="checkbox"] (или общим предком чекбоксов).
    const inspectAndTagDropdown = () =>
      page
        .evaluate(() => {
          for (const el of document.querySelectorAll(
            '[data-zb-filter-cb], [data-zb-filter-row], [data-zb-filter-show], [data-zb-filter-reset]'
          )) {
            el.removeAttribute('data-zb-filter-cb');
            el.removeAttribute('data-zb-filter-row');
            el.removeAttribute('data-zb-filter-show');
            el.removeAttribute('data-zb-filter-reset');
          }

          const isElVisible = (el) => {
            if (!el) return false;
            const r = el.getBoundingClientRect();
            return r.width > 0 && r.height > 0;
          };

          const isCheckboxVisiblyRepresented = (cb) => {
            if (isElVisible(cb)) return true;
            let cur = cb.parentElement;
            for (let d = 0; d < 3 && cur; d += 1) {
              if (isElVisible(cur)) return true;
              cur = cur.parentElement;
            }
            return false;
          };

          const findVisibleCheckboxesIn = (root) => {
            const raw = [...root.querySelectorAll('input[type="checkbox"], [role="checkbox"]')];
            return raw.filter(isCheckboxVisiblyRepresented);
          };

          const buttons = [...document.querySelectorAll('button, [role="button"]')];
          const showButtons = buttons.filter((b) => {
            if (!isElVisible(b)) return false;
            const txt = (b.textContent || '').replace(/\s+/g, ' ').trim();
            return /^(показать|применить|готово)$/i.test(txt);
          });

          let container = null;
          let showBtn = null;

          for (const candidateBtn of showButtons) {
            let cur = candidateBtn.parentElement;
            for (let depth = 0; depth < 8 && cur && cur !== document.body && cur !== document.documentElement; depth += 1) {
              const cbs = findVisibleCheckboxesIn(cur);
              if (cbs.length >= 1) {
                container = cur;
                showBtn = candidateBtn;
                break;
              }
              cur = cur.parentElement;
            }
            if (container) break;
          }

          if (!container) {
            const allCbs = findVisibleCheckboxesIn(document);
            if (allCbs.length >= 1) {
              // Находим наименьшего общего предка первых видимых чекбоксов (не body)
              let cur = allCbs[0].parentElement;
              for (let depth = 0; depth < 8 && cur && cur !== document.body && cur !== document.documentElement; depth += 1) {
                const inside = findVisibleCheckboxesIn(cur);
                if (inside.length >= Math.min(allCbs.length, 2)) {
                  container = cur;
                  break;
                }
                cur = cur.parentElement;
              }
            }
          }

          if (!container) {
            return {
              containerFound: false,
              containerTag: null,
              showBtnFound: Boolean(showButtons.length),
              resetBtnFound: false,
              checkboxCount: 0,
              options: [],
            };
          }

          if (!showBtn && showButtons.length > 0) {
            showBtn = showButtons.find((b) => container.contains(b)) || showButtons[0];
          }
          if (showBtn) {
            showBtn.setAttribute('data-zb-filter-show', '1');
          }

          const resetBtn = [...container.querySelectorAll('button, [role="button"]')].find((b) => {
            if (!isElVisible(b)) return false;
            const txt = (b.textContent || '').replace(/\s+/g, ' ').trim();
            return /^(сбросить|очистить)$/i.test(txt);
          });
          if (resetBtn) {
            resetBtn.setAttribute('data-zb-filter-reset', '1');
          }

          const cbs = findVisibleCheckboxesIn(container);
          const options = [];
          cbs.forEach((cb, idx) => {
            cb.setAttribute('data-zb-filter-cb', String(idx));
            let row = cb.closest('label') || cb.parentElement;
            let bestRow = row;
            let cur = row;
            for (let depth = 0; depth < 4 && cur && cur !== container; depth += 1) {
              const nestedCount = cur.querySelectorAll('input[type="checkbox"], [role="checkbox"]').length;
              if (nestedCount > 1) break;
              const txt = (cur.textContent || '').replace(/\s+/g, ' ').trim();
              if (txt.length >= 3 && txt.length <= 160) {
                bestRow = cur;
                if (/\d{4}|сч[её]т|карт|вклад|копилк|накоп/i.test(txt)) {
                  break;
                }
              }
              cur = cur.parentElement;
            }
            if (bestRow) {
              bestRow.setAttribute('data-zb-filter-row', String(idx));
            }
            const labelText = (bestRow?.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 140);
            const checked =
              cb.tagName === 'INPUT'
                ? Boolean(cb.checked)
                : cb.getAttribute('aria-checked') === 'true';
            options.push({ idx, text: labelText, checked });
          });

          return {
            containerFound: true,
            containerTag: String(container.tagName || '').toLowerCase(),
            showBtnFound: Boolean(showBtn),
            resetBtnFound: Boolean(resetBtn),
            checkboxCount: cbs.length,
            options,
          };
        })
        .catch(() => ({
          containerFound: false,
          containerTag: null,
          showBtnFound: false,
          resetBtnFound: false,
          checkboxCount: 0,
          options: [],
        }));

    const openAndInspect = async (isReopen = false) => {
      let info = await inspectAndTagDropdown();
      if (info.containerFound && info.checkboxCount > 0) {
        return info;
      }
      const trg = await resolveFilterTrigger();
      if (!trg.found) {
        return info;
      }
      if (isReopen && trg.mode === 'toolbar_neighbor' && stats.filterTriggerModes) {
        stats.filterTriggerModes.reopenFallbacks += 1;
      }
      const triggerLoc = page.locator('[data-zb-filter-trigger="1"]').first();
      await triggerLoc.click({ timeout: 5000 }).catch(() => {});
      const deadline = Date.now() + 2800;
      while (Date.now() < deadline) {
        await page.waitForTimeout(250);
        info = await inspectAndTagDropdown();
        if (info.containerFound && info.checkboxCount > 0) {
          return info;
        }
      }
      return info;
    };

    const initialInfo = await openAndInspect(false);
    stats.filterContainerFound = initialInfo.containerFound;
    stats.filterContainerTag = initialInfo.containerTag;
    stats.filterCheckboxCount = initialInfo.checkboxCount;
    stats.filterShowBtnFound = initialInfo.showBtnFound;
    stats.dropdownOptionsCount = initialInfo.options.length;

    if (!initialInfo.containerFound || initialInfo.checkboxCount === 0) {
      if (typeof saveFilterScreenshot === 'function') {
        await saveFilterScreenshot('filter_no_container');
      }
      await page.keyboard.press('Escape').catch(() => {});
      stats.filterElapsedMs = Date.now() - startedAt;
      return;
    }

    const normFilterText = (str) =>
      String(str || '')
        .toLowerCase()
        .replace(/ё/g, 'е')
        .replace(/•+\s*\d{4}/g, ' ')
        .replace(/\(\s*[a-z]{3}\s*\)/gi, ' ')
        .replace(/\(\s*\d+\s*\)\s*$/g, ' ')
        .replace(/[^a-zа-я0-9]+/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();

    const FILLER_TOKENS = new Set([
      'карта',
      'карты',
      'счет',
      'счета',
      'дебетовая',
      'кредитная',
      'цифровая',
      'накопительный',
      'вклад',
      'текущий',
      'основной',
      'руб',
      'rub',
      'rur',
      'usd',
      'eur',
      'гпб',
      'газпромбанк',
      'мир',
      'mir',
      'visa',
      'mastercard',
    ]);

    const CARD_KEYWORDS_RE = /(?:^|[^а-яёa-z])(?:карт[аыуе]?|mir|мир|visa|mastercard|supreme|дебет|кредит)/i;

    const matchOption = (acc, opts) => {
      const last4 = String(acc.last4 || '').trim();
      const isCard = acc.kind === 'card' || acc.kind === 'credit';
      const cleanName = normFilterText(acc.bankName || acc.fireflyName || '');

      // Сопоставляем по последним 4 цифрам для ВСЕХ продуктов (ГПБ отображает и карты, и накопительные счета как «… *XXXX»)
      if (last4) {
        const last4Re = new RegExp(`(?:^|\\D)${last4}(?:\\D|$)`);
        const last4Hits = opts.filter((opt) => last4Re.test(opt.text));
        if (last4Hits.length === 1) {
          return { opt: last4Hits[0], matchedBy: 'last4' };
        }
        if (last4Hits.length > 1) {
          const typedHit = last4Hits.find((opt) =>
            isCard ? CARD_KEYWORDS_RE.test(opt.text) : !CARD_KEYWORDS_RE.test(opt.text)
          );
          if (typedHit) return { opt: typedHit, matchedBy: 'last4' };
          return { opt: last4Hits[0], matchedBy: 'last4' };
        }
      }

      if (cleanName.length >= 4) {
        const hit = opts.find((opt) => normFilterText(opt.text).includes(cleanName));
        if (hit) return { opt: hit, matchedBy: 'name' };
      }

      // Нечёткое сопоставление по значимым словам (помогает, если в фильтре сокращено «Накопительный счёт» / «Накопительный»)
      const allTokens = cleanName.split(' ').filter((t) => t.length >= 3);
      const distinctTokens = allTokens.filter((t) => !FILLER_TOKENS.has(t));
      const searchTokens = distinctTokens.length > 0 ? distinctTokens : allTokens;

      if (searchTokens.length > 0) {
        let bestOpt = null;
        let bestScore = 0;
        let tied = false;

        for (const opt of opts) {
          const optNorm = normFilterText(opt.text);
          if (!optNorm) continue;
          // Не путаем карты с накопительными счетами по ключевым словам (при этом разрешаем *XXXX у счетов!)
          if (!isCard && CARD_KEYWORDS_RE.test(opt.text)) continue;
          if (isCard && /накопительн|вклад/i.test(opt.text)) continue;
          let matched = 0;
          for (const tok of searchTokens) {
            if (optNorm.includes(tok)) matched += 1;
          }
          if (matched === 0) continue;
          const ratio = matched / searchTokens.length;
          if (ratio < 0.6 && matched < 2) continue;
          const score = matched * 10 + ratio;
          if (score > bestScore + 0.01) {
            bestScore = score;
            bestOpt = opt;
            tied = false;
          } else if (Math.abs(score - bestScore) <= 0.01) {
            tied = true;
          }
        }
        if (bestOpt && !tied) {
          return { opt: bestOpt, matchedBy: 'tokens' };
        }
      }

      return { opt: null, matchedBy: null };
    };

    const matchedPairs = [];
    const usedOptionIdx = new Set();
    const matchedByCounts = { last4: 0, name: 0, tokens: 0 };
    const unmatchedKinds = [];
    for (const acc of accounts) {
      const { opt, matchedBy } = matchOption(acc, initialInfo.options);
      if (opt && !usedOptionIdx.has(opt.idx)) {
        usedOptionIdx.add(opt.idx);
        matchedPairs.push({ acc, optionText: opt.text, matchedBy });
        if (matchedBy) matchedByCounts[matchedBy] = (matchedByCounts[matchedBy] || 0) + 1;
      } else {
        unmatchedKinds.push(acc.kind || 'unknown');
      }
    }
    stats.matched = matchedPairs.length;
    stats.filterMatchSummary = {
      matchedCount: matchedPairs.length,
      unmatchedCount: unmatchedKinds.length,
      unmatchedKinds,
      matchedByCounts,
    };

    if (matchedPairs.length === 0) {
      if (typeof saveFilterScreenshot === 'function') {
        await saveFilterScreenshot('filter_no_match');
      }
      await page.keyboard.press('Escape').catch(() => {});
      stats.filterElapsedMs = Date.now() - startedAt;
      return;
    }

    logger?.info(
      'gpb',
      `DOM-фильтр «Карты и счета»: найден контейнер <${initialInfo.containerTag}> (чекбоксов=${initialInfo.checkboxCount}, кнопка «Показать»=${initialInfo.showBtnFound ? 'да' : 'нет'}), сопоставлено ${matchedPairs.length} из ${accounts.length}`
    );

    const isCbChecked = (idx) =>
      page
        .evaluate((targetIdx) => {
          const el = document.querySelector(`[data-zb-filter-cb="${targetIdx}"]`);
          if (!el) return false;
          return el.tagName === 'INPUT'
            ? Boolean(el.checked)
            : el.getAttribute('aria-checked') === 'true';
        }, idx)
        .catch(() => false);

    const toggleCbByIdx = async (idx) => {
      const cbLoc = page.locator(`[data-zb-filter-cb="${idx}"]`).first();
      const rowLoc = page.locator(`[data-zb-filter-row="${idx}"]`).first();
      const before = await isCbChecked(idx);
      const cbVisible = await cbLoc.isVisible().catch(() => false);
      const rowVisible = await rowLoc.isVisible().catch(() => false);
      if (!cbVisible && !rowVisible) {
        return { clicked: false, checked: before, skipReason: 'not_visible' };
      }
      if (cbVisible) {
        await cbLoc.click({ force: true, timeout: 3000 }).catch(() => {});
      } else {
        await rowLoc.click({ timeout: 3000 }).catch(() => {});
      }
      await page.waitForTimeout(180);
      let after = await isCbChecked(idx);
      if (after === before && rowVisible && cbVisible) {
        await rowLoc.click({ timeout: 3000 }).catch(() => {});
        await page.waitForTimeout(180);
        after = await isCbChecked(idx);
      }
      return { clicked: true, checked: after, skipReason: null };
    };

    const uncheckAllChecked = async (opts) => {
      for (const opt of opts) {
        if (await isCbChecked(opt.idx)) {
          await toggleCbByIdx(opt.idx);
        }
      }
    };

    for (const { acc, matchedBy } of matchedPairs) {
      const stepStart = Date.now();
      stats.attempted += 1;
      const stepTrace = {
        kind: acc.kind || 'unknown',
        hasLast4: Boolean(acc.last4),
        matchedBy,
        checkedOk: false,
        showClicked: false,
        apiRespDelta: 0,
        apiErrDelta: 0,
        attrDelta: 0,
        elapsedMs: 0,
        skipReason: null,
      };

      const curInfo = await openAndInspect(stats.attempted > 1);
      if (!curInfo.containerFound || curInfo.checkboxCount === 0) {
        stepTrace.skipReason = 'dropdown_closed';
        stepTrace.elapsedMs = Date.now() - stepStart;
        stats.filterPerProduct.push(stepTrace);
        continue;
      }

      if (curInfo.resetBtnFound) {
        const resetLoc = page.locator('[data-zb-filter-reset="1"]').first();
        if (await resetLoc.isVisible().catch(() => false)) {
          await resetLoc.click({ timeout: 2500 }).catch(() => {});
          stats.filterResetClicked += 1;
          await page.waitForTimeout(250);
        }
      } else {
        await uncheckAllChecked(curInfo.options);
      }

      const freshInfo = await inspectAndTagDropdown();
      const { opt: targetOpt } = matchOption(acc, freshInfo.options);
      if (!targetOpt) {
        stats.filterOptNotVisibleCount += 1;
        stepTrace.skipReason = 'option_missing_after_reopen';
        stepTrace.elapsedMs = Date.now() - stepStart;
        stats.filterPerProduct.push(stepTrace);
        continue;
      }

      const toggleRes = await toggleCbByIdx(targetOpt.idx);
      if (!toggleRes.clicked) {
        stats.filterOptNotVisibleCount += 1;
        stepTrace.skipReason = toggleRes.skipReason || 'not_visible';
        stepTrace.elapsedMs = Date.now() - stepStart;
        stats.filterPerProduct.push(stepTrace);
        continue;
      }
      stats.filterClickedCount += 1;
      stepTrace.checkedOk = Boolean(toggleRes.checked);
      if (toggleRes.checked) {
        stats.filterCheckedVerifiedCount += 1;
      }

      const beforeResp = getOpsResponseCount();
      const beforeErr = getOpsErrorResponseCount();
      const beforeAttr = getAttributedCount();
      setActiveAccount(acc);

      const showLoc = page.locator('[data-zb-filter-show="1"]').first();
      if (await showLoc.isVisible().catch(() => false)) {
        await showLoc.click({ timeout: 3500 }).catch(() => {});
        stats.filterShowBtnClicked += 1;
        stepTrace.showClicked = true;
      }

      const waitEnd = Date.now() + 5000;
      while (Date.now() < waitEnd) {
        if (getOpsResponseCount() > beforeResp) {
          await page.waitForTimeout(350);
          break;
        }
        if (getOpsErrorResponseCount() > beforeErr) {
          await page.waitForTimeout(250);
          break;
        }
        await page.waitForTimeout(200);
      }
      setActiveAccount(null);

      stepTrace.apiRespDelta = getOpsResponseCount() - beforeResp;
      stepTrace.apiErrDelta = getOpsErrorResponseCount() - beforeErr;
      stepTrace.attrDelta = getAttributedCount() - beforeAttr;
      stats.filterApiResponsesReceived += stepTrace.apiRespDelta;
      stats.filterApiErrorResponsesReceived += stepTrace.apiErrDelta;
      stepTrace.elapsedMs = Date.now() - stepStart;
      stats.filterPerProduct.push(stepTrace);
    }

    stats.filterOpsAttributedDelta = getAttributedCount() - baseAttributed;
    if (stats.filterClickedCount === 0 && typeof saveFilterScreenshot === 'function') {
      await saveFilterScreenshot('filter_zero_clicks');
    }
    await page.keyboard.press('Escape').catch(() => {});
  } catch (err) {
    setActiveAccount(null);
    logger?.debug('gpb', `Фильтр «Карты и счета» пропущен: ${err.message}`);
  } finally {
    setActiveAccount(null);
    await cleanupAttrs();
    await cleanupAllFilterAttrs();
    stats.filterElapsedMs = Date.now() - startedAt;
  }
}

const DOM_ACTION_WORDS_RE =
  /(?:пополнить|перевести|оплатить|подробнее|премиум|открыть|заблокировать|скрыть|показать|реквизиты)(?=(?:пополнить|перевести|оплатить|подробнее|премиум|открыть|заблокировать|скрыть|показать|реквизиты)|[^а-яёa-z0-9]|$)|(?<![а-яёa-z0-9])(?:пополнить|перевести|оплатить|подробнее|премиум|открыть|заблокировать|скрыть|показать|реквизиты|ещ[её])(?![а-яёa-z0-9])/gi;

export function parseDomProductText(rawText) {
  const text = String(rawText || '').replace(/\s+/g, ' ').trim();
  if (!text) return null;
  // Сначала вытаскиваем и вырезаем маску карты/счёта, чтобы 4 цифры не склеились с балансом
  const maskMatch = text.match(/(?:\*|•+|x{2,})\s*(\d{4})\b/i);
  const last4 = maskMatch ? maskMatch[1] : '';
  const withoutMask = maskMatch ? text.replace(maskMatch[0], ' ') : text;

  const balMatch = withoutMask.match(
    /([+\-−–]?\s?\d{1,3}(?:[\s\u00A0\u202F]\d{3})*(?:[,.]\d{1,2})?|[+\-−–]?\s?\d+(?:[,.]\d{1,2})?)\s*(₽|USD|EUR|CNY)/i
  );
  if (!balMatch) return null;
  const balance = parseNumericAmount(balMatch[1]);
  if (!Number.isFinite(balance)) return null;
  const currency = balMatch[2] === '₽' ? 'RUB' : balMatch[2].toUpperCase();

  let cleanedName = withoutMask
    .replace(balMatch[0], ' ')
    .replace(DOM_ACTION_WORDS_RE, ' ')
    .replace(DOM_ACTION_WORDS_RE, ' ')
    .replace(/[•·|]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 80);

  let resolvedLast4 = last4;
  if (!resolvedLast4) {
    const tailMatch = cleanedName.match(/\b(\d{4})\s*$/);
    if (tailMatch) {
      resolvedLast4 = tailMatch[1];
      cleanedName = cleanedName.replace(/\b\d{4}\s*$/, '').trim();
    }
  }
  if (!isReadableName(cleanedName)) return null;
  return { cleanedName, last4: resolvedLast4, balance, currency };
}

async function scrapeProductsDomFallback(
  page,
  accountsMap,
  config,
  domFallbackIds = null,
  extractStats = null
) {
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
    const parsed = parseDomProductText(text);
    if (!parsed) continue;
    const { cleanedName, last4, balance, currency } = parsed;
    const { kind, accountRole, defaultPrefix } = detectProductKind(cleanedName, '');
    const includeLast4 = kind === 'card' || kind === 'credit';
    const bankName = formatUniqueDisplayName(
      cleanedName,
      defaultPrefix,
      last4,
      currency,
      config.accountCurrency || 'RUB',
      includeLast4
    );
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
      if (domFallbackIds) domFallbackIds.add(bankAccountId);
      if (extractStats?.accountsSourceBreakdown) {
        extractStats.accountsSourceBreakdown.domFallbackAdded += 1;
      }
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
    let attributed = false;
    for (const acc of accountsList) {
      if (acc.last4 && combinedText.includes(acc.last4)) {
        targetAcc = acc;
        attributed = true;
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
      accountAttributed: attributed,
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
