/**
 * Полностью автономный локальный нормализатор банковских операций.
 * Поддерживает любое количество карт, текущих счетов, накопительных счетов, вкладов и кредитных карт.
 * Корректно учитывает переводы между любыми своими счетами:
 * 1. Попарная склейка 1-к-1 (списание -X и зачисление +X в окне 48 ч) → одна операция transfer.
 * 2. Распознавание одностороннего перевода по последним 4 цифрам или названию другого своего счёта
 *    (например, когда банк прислал только списание «Перевод на счёт *8841» без встречной строки).
 */

const CATEGORY_RULES = [
  {
    category: 'Продукты',
    pattern: /пятероч|pyateroch|перекрест|perekrest|вкусвилл|vkusvill|магнит|magnit|лента|lenta|дикси|ашан|auchan|самокат|samokat|яндекс лавк|азбука вкуса|красное&белое|кб/i,
  },
  {
    category: 'Маркетплейсы',
    pattern: /ozon|озон|wildberries|вайлдберр|wb\.ru|яндекс маркет|yandex market|мегамаркет|lamoda|aliexpress/i,
  },
  {
    category: 'Транспорт',
    pattern: /яндекс go|yandex.*go|taxi|такси|uber|citymobil|метро|mos\.metro|мосгортранс|ржд|rzd|аэрофлот|s7|азс|лукойл|lukoil|газпромнефть|rosneft|роснефть|каршеринг|делимобиль|belkacar/i,
  },
  {
    category: 'Кафе и рестораны',
    pattern: /кофе|coffee|кафе|cafe|ресторан|restaurant|додо|dodo|вкусно\s*и\s*точка|kfc|rostic|бургер|burger|шоколадниц|теремок|бар|bar|пекарн/i,
  },
  {
    category: 'Дом и ЖКХ',
    pattern: /жкх|мосэнерго|мосводоканал|мособл|епд|квартплат|капремонт|дом\.ру|ростелеком|мгтс|лемана|леруа|leroy|икеа|hoff/i,
  },
  {
    category: 'Связь и подписки',
    pattern: /билайн|beeline|мегафон|megafon|мтс|mts|теле2|tele2|yota|йота|яндекс плюс|yandex plus|vk|телеграм|telegram|icloud|apple\.com|google|подписк/i,
  },
  {
    category: 'Здоровье',
    pattern: /аптек|apteka|ригла|еаптек|горздрав|планета здоров|клиник|медцентр|инвитро|invitro|гемотест|стоматолог|врач/i,
  },
  {
    category: 'Развлечения',
    pattern: /кино|cinema|каро|афиша|afisha|театр|концерт|steam|playstation|xbox|боулинг|парк/i,
  },
  {
    category: 'Одежда и обувь',
    pattern: /zara|lime|befree|zarina|uniqlo|спортмастер|rendez-vous|экко|ecco|одежд|обув/i,
  },
];

const CLEAN_PATTERNS = [
  /\bCARD\*\d{4}\b/gi,
  /\bMCC\s*\d{4}\b/gi,
  /\bSBP_INTERNAL\b/gi,
  /\bCH_MB\b/gi,
  /\bMOSCOW\b|\bRU\b|\bRUS\b/gi,
];

const INTERNAL_TRANSFER_HINT =
  /перевод\s+между|между\s+своими|на\s+(?:накопительн|счёт|счет|карту|вклад|кредитн)|с\s+(?:накопительн|счёта|счета|карты|вклада)|пополнени[ея]\s+(?:счёт|счет|карт|вклад|копилк)|погашени[ея]\s+кредитн|sbp_internal|internal_transfer/i;

export function cleanDescription(raw) {
  let text = String(raw || '').trim();
  for (const re of CLEAN_PATTERNS) {
    text = text.replace(re, ' ');
  }
  text = text.replace(/\s{2,}/g, ' ').trim();
  return text || String(raw || 'Операция').trim();
}

export function detectCategory(text, isIncome, isTransfer) {
  if (isTransfer) return 'Переводы';
  if (isIncome) {
    if (/зарплат|аванс|зп|salary|payroll/i.test(text)) return 'Зарплата';
    if (/кэшбэк|cashback|процент|начисление %|капитализац/i.test(text)) return 'Кэшбэк и проценты';
    if (/возврат|refund/i.test(text)) return 'Возвраты';
    return 'Доход';
  }
  for (const rule of CATEGORY_RULES) {
    if (rule.pattern.test(text)) return rule.category;
  }
  return 'Прочее';
}

/**
 * Поиск другого своего счёта по тексту описания (последние 4 цифры или явное название продукта).
 */
function findCounterpartyOwnAccount(tx, accountAliases) {
  const text = `${tx.description || ''} ${tx.payee || ''}`.toLowerCase();
  if (!INTERNAL_TRANSFER_HINT.test(text) && !tx.counterpartyAccountId && !tx.counterpartyLast4) {
    return null;
  }

  const currentNameLower = String(tx.account || '').trim().toLowerCase();

  // 1. Точное совпадение по bankAccountId контрагента
  if (tx.counterpartyAccountId) {
    const byId = accountAliases.find(
      (a) =>
        a.bankAccountId === tx.counterpartyAccountId &&
        a.fireflyName.toLowerCase() !== currentNameLower
    );
    if (byId) return byId.fireflyName;
  }

  // 2. Совпадение по последним 4 цифрам карты/счёта контрагента
  const mentionedLast4 =
    tx.counterpartyLast4 ||
    (text.match(/(?:\*|•{2}|xx|№\s*)\s*(\d{4})\b/i)?.[1] ?? '');

  if (mentionedLast4) {
    const byLast4 = accountAliases.filter(
      (a) => a.last4 && a.last4 === mentionedLast4 && a.fireflyName.toLowerCase() !== currentNameLower
    );
    if (byLast4.length === 1) {
      return byLast4[0].fireflyName;
    }
  }

  // 3. Совпадение по названию счёта в Firefly или в банке
  for (const alias of accountAliases) {
    const targetLower = alias.fireflyName.toLowerCase();
    if (targetLower === currentNameLower) continue;
    const bankLower = (alias.bankName || '').toLowerCase();
    if (
      (targetLower.length >= 5 && text.includes(targetLower)) ||
      (bankLower.length >= 5 && text.includes(bankLower))
    ) {
      return alias.fireflyName;
    }
  }

  return null;
}

/**
 * Локальная нормализация и учёт переводов между любыми своими картами и счетами.
 *
 * @param {object} params
 * @param {Array} params.rawTransactions
 * @param {Array<string>} params.ownedAccounts - имена всех своих счетов в Firefly III
 * @param {Array<{bankAccountId?: string, bankName?: string, fireflyName: string, last4?: string}>} [params.accountAliases]
 */
export function normalizeCurrencyCode(raw, fallback = 'RUB') {
  const code = String(raw || '').trim().toUpperCase().replace(/[^A-Z]/g, '');
  if (!code) return fallback;
  if (code === 'RUR' || code === 'RUB') return 'RUB';
  return code.slice(0, 3) || fallback;
}

const IGNORED_OPERATION_STATES = new Set(['cancel', 'cancelled', 'canceled', 'failed', 'error', 'declined']);

export function normalizeTransactionsLocally({
  rawTransactions,
  ownedAccounts = [],
  accountAliases = [],
}) {
  if (!Array.isArray(rawTransactions) || rawTransactions.length === 0) {
    return {
      operations: [],
      transferMatchesCount: 0,
      singleLegTransfersCount: 0,
      skippedCancelledCount: 0,
      notes: ['Пакет операций пуст'],
    };
  }

  let skippedCancelledCount = 0;
  const activeTransactions = [];
  for (const tx of rawTransactions) {
    if (!tx || typeof tx !== 'object') continue;
    const rawState = String(tx.stateCode || tx.state?.code || '').trim().toLowerCase();
    if (rawState && IGNORED_OPERATION_STATES.has(rawState)) {
      skippedCancelledCount += 1;
      continue;
    }
    activeTransactions.push({
      ...tx,
      currency: normalizeCurrencyCode(tx.currency, 'RUB'),
      stateCode: rawState,
    });
  }

  if (activeTransactions.length === 0) {
    return {
      operations: [],
      transferMatchesCount: 0,
      singleLegTransfersCount: 0,
      skippedCancelledCount,
      notes: [`Нет активных операций (пропущено отменённых/ошибочных: ${skippedCancelledCount})`],
    };
  }

  const normalizedAliases =
    accountAliases.length > 0
      ? accountAliases.map((a) => ({
          bankAccountId: a.bankAccountId || '',
          bankName: a.bankName || a.fireflyName,
          fireflyName: a.fireflyName,
          last4: a.last4 || '',
        }))
      : ownedAccounts.map((name) => ({
          bankAccountId: '',
          bankName: name,
          fireflyName: name,
          last4: (String(name).match(/(\d{4})\s*$/)?.[1]) || '',
        }));

  const ownedSet = new Set(
    [...ownedAccounts, ...normalizedAliases.map((a) => a.fireflyName)].map((a) =>
      String(a).trim().toLowerCase()
    )
  );

  const sorted = [...activeTransactions].sort((a, b) => {
    const cmp = String(a.date || '').localeCompare(String(b.date || ''));
    if (cmp !== 0) return cmp;
    // При совпадении времени списание должно идти раньше зачисления
    const aAmt = Number(a.amount || 0);
    const bAmt = Number(b.amount || 0);
    if (aAmt < 0 && bAmt >= 0) return -1;
    if (bAmt < 0 && aAmt >= 0) return 1;
    return 0;
  });

  const used = new Set();
  const operations = [];
  let transferMatchesCount = 0;
  let singleLegTransfersCount = 0;

  // Проход 1: попарная склейка 1-к-1 между любыми двумя своими счетами/картами в окне 48 ч
  // (отдельным проходом, чтобы зачисление с более ранним временем не "съедалось" как доход до пары!)
  for (let i = 0; i < sorted.length; i += 1) {
    const tx = sorted[i];
    const txKey = tx.externalId || `idx-${i}`;
    if (used.has(txKey)) continue;

    const amount = Number(tx.amount || 0);
    const txAccLower = String(tx.account || '').trim().toLowerCase();
    const txTime = new Date(tx.date).getTime();

    if (amount < 0 && ownedSet.has(txAccLower)) {
      let bestPairIndex = -1;
      let bestScore = Number.POSITIVE_INFINITY;

      for (let j = 0; j < sorted.length; j += 1) {
        if (i === j) continue;
        const cand = sorted[j];
        const candKey = cand.externalId || `idx-${j}`;
        if (used.has(candKey)) continue;

        const candAccLower = String(cand.account || '').trim().toLowerCase();
        if (!ownedSet.has(candAccLower) || candAccLower === txAccLower) continue;

        const candAmt = Number(cand.amount || 0);
        if (Math.abs(candAmt + amount) > 0.01) continue;
        if ((cand.currency || 'RUB') !== (tx.currency || 'RUB')) continue;

        const diffMs = Math.abs(new Date(cand.date).getTime() - txTime);
        if (!Number.isFinite(diffMs) || diffMs > 48 * 3600_000) continue;

        // Бонус к приоритету, если встречная строка явно упоминает карту/счёт отправителя
        const hintMatch =
          findCounterpartyOwnAccount(tx, normalizedAliases)?.toLowerCase() === candAccLower;
        const score = hintMatch ? diffMs - 10 * 60_000 : diffMs;

        if (score < bestScore) {
          bestScore = score;
          bestPairIndex = j;
        }
      }

      if (bestPairIndex >= 0) {
        const pair = sorted[bestPairIndex];
        const pairKey = pair.externalId || `idx-${bestPairIndex}`;
        used.add(txKey);
        used.add(pairKey);
        transferMatchesCount += 1;

        operations.push({
          externalId: tx.externalId || txKey,
          type: 'transfer',
          date: tx.date,
          amount: Math.abs(amount),
          currency: tx.currency || 'RUB',
          description: `Перевод: ${tx.account} → ${pair.account}`,
          category: 'Переводы',
          sourceAccount: tx.account,
          destinationAccount: pair.account,
          isInternalTransfer: true,
          mergedFromIds: [tx.externalId || txKey, pair.externalId || pairKey],
          tags: ['local-transfer', 'paired', tx.source || 'gazprombank'],
          rationale: 'Попарное совпадение списания и зачисления между своими счетами (окно 48 ч)',
        });
      }
    }
  }

  // Проход 2: односторонние переводы и обычные доходы/расходы
  for (let i = 0; i < sorted.length; i += 1) {
    const tx = sorted[i];
    const txKey = tx.externalId || `idx-${i}`;
    if (used.has(txKey)) continue;

    const amount = Number(tx.amount || 0);
    const txAccLower = String(tx.account || '').trim().toLowerCase();

    // 2. Односторонний перевод (в выписке пришла только одна нога, но указан свой счёт/карта получателя или отправителя)
    if (ownedSet.has(txAccLower)) {
      const otherOwn = findCounterpartyOwnAccount(tx, normalizedAliases);
      if (otherOwn && otherOwn.toLowerCase() !== txAccLower) {
        used.add(txKey);
        singleLegTransfersCount += 1;
        const isOutgoing = amount < 0;
        const sourceAccount = isOutgoing ? tx.account : otherOwn;
        const destinationAccount = isOutgoing ? otherOwn : tx.account;

        operations.push({
          externalId: tx.externalId || txKey,
          type: 'transfer',
          date: tx.date,
          amount: Math.abs(amount),
          currency: tx.currency || 'RUB',
          description: `Перевод: ${sourceAccount} → ${destinationAccount}`,
          category: 'Переводы',
          sourceAccount,
          destinationAccount,
          isInternalTransfer: true,
          mergedFromIds: [tx.externalId || txKey],
          tags: ['local-transfer', 'single-leg', tx.source || 'gazprombank'],
          rationale: 'Распознан перевод между своими счетами по номеру/названию контрагента',
        });
        continue;
      }
    }

    used.add(txKey);
    const isIncome = amount > 0;
    const cleaned = cleanDescription(tx.description || tx.payee || 'Операция');
    const category = detectCategory(cleaned, isIncome, false);

    operations.push({
      externalId: tx.externalId || txKey,
      type: isIncome ? 'deposit' : 'withdrawal',
      date: tx.date,
      amount: Math.abs(amount),
      currency: tx.currency || 'RUB',
      description: cleaned,
      category,
      sourceAccount: isIncome ? tx.payee || 'Внешний отправитель' : tx.account,
      destinationAccount: isIncome ? tx.account : tx.payee || cleaned,
      isInternalTransfer: false,
      mergedFromIds: [tx.externalId || txKey],
      tags: [
        'local-rules',
        tx.source || 'gazprombank',
        ...(tx.stateCode === 'hold' ? ['pending-hold'] : []),
      ],
      rationale: 'Локальные правила категоризации (без внешних API)',
    });
  }

  return {
    operations,
    transferMatchesCount,
    singleLegTransfersCount,
    skippedCancelledCount,
    notes: [
      `Обработано локально · попарно склеено: ${transferMatchesCount}, по описанию/номеру счёта: ${singleLegTransfersCount}${skippedCancelledCount > 0 ? `, пропущено отменённых: ${skippedCancelledCount}` : ''}`,
    ],
  };
}
