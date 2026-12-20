import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright-core';

const GPB_ENTRY_URL = 'https://online.gpb.ru/';
const GPB_ALLOWED_HOST = /(?:^|\.)(?:gpb\.ru|gazprombank\.ru)$/i;

/**
 * Автономный парсер Газпромбанка (Playwright + Chromium).
 * - Обнаруживает ВСЕ карты, текущие счета, накопительные счета, вклады и кредитные карты банка
 *   с их оригинальными названиями, последними 4 цифрами, валютой и балансом.
 * - Блокирует ВСЕ исходящие запросы к сторонним трекерам/аналитике вне *.gpb.ru и *.gazprombank.ru.
 * - Интерактивный ввод телефона и SMS/OTP идёт строго через локальную веб-страницу аддона.
 * - Скриншоты пишутся в /data/debug/gpb_latest.png с правами 0600.
 */
export async function runGpbPlaywright({
  config,
  logger,
  otpQueue,
  dumpOnly = false,
  interactive = false,
}) {
  const profileDir = path.join(config.profilesDir, 'gazprombank');
  fs.mkdirSync(profileDir, { recursive: true });
  try {
    fs.chmodSync(profileDir, 0o700);
  } catch {
    // ignore
  }

  const latestShotPath = path.join(config.debugDir, 'gpb_latest.png');
  const capturedEndpoints = [];
  const accountsMap = new Map();
  const rawOperations = [];
  let blockedThirdParty = 0;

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

  try {
    context = await chromium.launchPersistentContext(profileDir, {
      executablePath: fs.existsSync(config.chromiumPath) ? config.chromiumPath : undefined,
      headless: config.headless,
      viewport: { width: 1366, height: 900 },
      locale: 'ru-RU',
      timezoneId: 'Europe/Moscow',
      args: [
        '--no-sandbox',
        '--disable-dev-shm-usage',
        '--disable-blink-features=AutomationControlled',
        '--disable-background-networking',
        '--disable-sync',
        '--metrics-recording-only',
        '--no-first-run',
      ],
    });

    page = context.pages()[0] || (await context.newPage());
    page.setDefaultTimeout(25000);

    // Жёсткий сетевой экран: пропускаем только Газпромбанк, блокируем трекеры и 3-и лица
    await page.route('**/*', (route) => {
      const reqUrl = route.request().url();
      if (reqUrl.startsWith('data:') || reqUrl.startsWith('blob:') || reqUrl.startsWith('about:')) {
        return route.continue();
      }
      try {
        const parsed = new URL(reqUrl);
        if (parsed.protocol === 'https:' && GPB_ALLOWED_HOST.test(parsed.hostname)) {
          return route.continue();
        }
      } catch {
        // fall through to abort
      }
      blockedThirdParty += 1;
      return route.abort('blockedbyclient');
    });

    // Перехват JSON-ответов API банка (без логирования cookie, токенов, телефонов и полных PAN)
    page.on('response', async (response) => {
      try {
        const parsedUrl = new URL(response.url());
        if (!GPB_ALLOWED_HOST.test(parsedUrl.hostname)) return;

        const contentType = response.headers()['content-type'] || '';
        if (!contentType.includes('application/json')) return;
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

    logger.info('gpb', 'Открытие веб-кабинета Газпромбанка (с блокировкой 3-х лиц)...');
    await page.goto(GPB_ENTRY_URL, { waitUntil: 'domcontentloaded', timeout: 45000 });
    await page.waitForTimeout(3500);

    const bodySnippet = await page.textContent('body').catch(() => '');
    if (/капча|captcha|подозрительная активность|доступ ограничен/i.test(bodySnippet || '')) {
      await saveScreenshot('antifraud');
      throw new Error('GPB_ANTIFRAUD_CHALLENGE');
    }

    // Проверка на необходимость входа (номер телефона)
    const phoneInput = page.locator('input[type="tel"], input[name*="phone"]').first();
    if (await phoneInput.isVisible().catch(() => false)) {
      await saveScreenshot('login_phone');
      if (!interactive) {
        throw new Error('GPB_SESSION_EXPIRED_USE_WEB_UI');
      }
      const phone = await otpQueue.requestInput({
        source: 'gazprombank',
        kind: 'phone',
        prompt: 'Введите номер телефона для входа в Газпромбанк (данные передаются напрямую в банк)',
      });
      await phoneInput.fill(phone);
      const submitBtn = page
        .locator(
          'button[type="submit"], button:has-text("Далее"), button:has-text("Получить код"), button:has-text("Войти")'
        )
        .first();
      if (await submitBtn.isVisible().catch(() => false)) {
        await submitBtn.click().catch(() => {});
      } else {
        await page.keyboard.press('Enter');
      }
      await page.waitForTimeout(3500);
      await saveScreenshot('after_phone');
    }

    // Проверка на поле SMS / Push OTP-кода
    const otpInput = page
      .locator(
        'input[autocomplete="one-time-code"], input[name*="otp"], input[name*="sms"], input[name*="code"]'
      )
      .first();
    if (await otpInput.isVisible().catch(() => false)) {
      await saveScreenshot('otp_required');
      const code = await otpQueue.requestInput({
        source: 'gazprombank',
        kind: 'otp',
        prompt: 'Введите одноразовый SMS/Push-код от Газпромбанка',
      });
      await otpInput.fill(code);
      await page.keyboard.press('Enter');
      await page.waitForTimeout(4500);
      await saveScreenshot('after_otp');
    }

    // Проходим на главную со списком всех карт/счетов (чтобы собрать полный каталог продуктов)
    await page.waitForTimeout(2500);

    // Если API-ответ не отдал список продуктов, пробуем аккуратный DOM-сбор карточек продуктов
    if (accountsMap.size === 0) {
      await scrapeProductsDomFallback(page, accountsMap, config);
    }

    // Переходим в историю операций и мягко скроллим для догрузки страниц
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

    let usedDomFallback = false;
    if (rawOperations.length === 0) {
      usedDomFallback = true;
      logger.warn('gpb', 'JSON-операции не перехвачены — запуск DOM fallback');
      const domOps = await scrapeDomFallback(page, accountsMap, config);
      rawOperations.push(...domOps);
    }

    await saveScreenshot(dumpOnly ? 'dump' : 'complete');

    const discoveredAccounts = [...accountsMap.values()];

    let dumpFile = null;
    if (dumpOnly) {
      dumpFile = path.join(config.debugDir, 'gpb_structure_latest.json');
      fs.writeFileSync(
        dumpFile,
        JSON.stringify(
          {
            capturedAt: new Date().toISOString(),
            url: page.url().split('?')[0],
            blockedThirdPartyRequests: blockedThirdParty,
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
        ),
        { mode: 0o600 }
      );
    }

    logger.info(
      'gpb',
      `Сессия завершена: обнаружено счетов/карт=${discoveredAccounts.length}, операций=${rawOperations.length}, заблокировано 3-х лиц=${blockedThirdParty}`
    );

    return {
      source: 'gazprombank',
      transport: usedDomFallback ? 'playwright-dom' : 'playwright-json',
      accounts: discoveredAccounts,
      transactions: rawOperations,
      endpoints: capturedEndpoints,
      blockedThirdParty,
      dumpFile,
    };
  } finally {
    if (context) {
      await context.close().catch(() => {});
    }
  }
}

export function clearGpbSession(config, logger) {
  const profileDir = path.join(config.profilesDir, 'gazprombank');
  const zenFile = path.join(config.zenStorageDir, 'gazprombank.json');
  const shotFile = path.join(config.debugDir, 'gpb_latest.png');
  const dumpFile = path.join(config.debugDir, 'gpb_structure_latest.json');

  for (const target of [profileDir, zenFile, shotFile, dumpFile]) {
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
  logger.info('gpb', 'Сессия, профиль Chromium и локальные скриншоты Газпромбанка удалены');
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
    // Если продукт встретился впервые внутри операции — регистрируем его в общем каталоге!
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

      // Если банк прислал ссылку на счёт-контрагент (при переводе между своими картами/счетами)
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

    // Пробуем сопоставить строку с любым обнаруженным счётом/картой по last4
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
