import { normalizeMobileCurrency } from './models.js';

function isClosedCardState(stateCode) {
  return ['closed', 'blocked', 'expired', 'deleted', 'inactive', 'terminated'].includes(
    String(stateCode || '').toLowerCase()
  );
}

/**
 * Конвертация ответов мобильного API в единый формат Firefly ZenBridge
 * (совместимый с config.js, sync-engine.js, normalizer.js и firefly-client.js).
 */
export function convertMobileProductsToCatalog({ cards = [], accounts = [], deposits = [], credits = [] }) {
  const catalog = [];
  const seenExtIds = new Set();

  const pushUnique = (entry, rawExtId) => {
    if (!rawExtId || seenExtIds.has(rawExtId)) return;
    seenExtIds.add(rawExtId);
    catalog.push(entry);
  };

  for (const card of cards) {
    if (card.isHidden) continue;
    if (isClosedCardState(card.stateCode) || isClosedCardState(card.issueStateCode)) continue;
    const isCredit = card.kind === 'credit';
    const bankAccountId = `gpb-m-${card.extId}`;
    pushUnique(
      {
        bankAccountId,
        extId: card.extId,
        parentId: card.parentId || '',
        bankName: card.name || 'Карта ГПБ',
        fireflyName: card.name || 'Карта ГПБ',
        last4: card.last4 || '',
        kind: isCredit ? 'credit' : 'card',
        currency: normalizeMobileCurrency(card.currency, 'RUB'),
        balance: Number.isFinite(card.balance) ? card.balance : null,
        accountRole: isCredit ? 'ccAsset' : 'defaultAsset',
        enabled: true,
      },
      card.extId
    );
  }

  for (const acc of accounts) {
    if (acc.isHidden) continue;
    if (isClosedCardState(acc.stateCode)) continue;
    pushUnique(
      {
        bankAccountId: `gpb-m-${acc.extId}`,
        extId: acc.extId,
        parentId: '',
        bankName: acc.name || 'Текущий счёт',
        fireflyName: acc.name || 'Текущий счёт',
        last4: '',
        kind: 'current',
        currency: normalizeMobileCurrency(acc.currency, 'RUB'),
        balance: Number.isFinite(acc.balance) ? acc.balance : null,
        accountRole: 'defaultAsset',
        enabled: true,
      },
      acc.extId
    );
  }

  for (const dep of deposits) {
    if (dep.isHidden || dep.isWorking === false) continue;
    if (dep.stateCode && dep.stateCode !== 'open') continue;
    const isSavings = dep.kind === 'savings';
    pushUnique(
      {
        bankAccountId: `gpb-m-${dep.extId}`,
        extId: dep.extId,
        parentId: '',
        bankName: dep.name || (isSavings ? 'Накопительный счёт' : 'Вклад'),
        fireflyName: dep.name || (isSavings ? 'Накопительный счёт' : 'Вклад'),
        last4: '',
        kind: isSavings ? 'savings' : 'deposit',
        currency: normalizeMobileCurrency(dep.currency, 'RUB'),
        balance: Number.isFinite(dep.balance) ? dep.balance : null,
        accountRole: 'savingAsset',
        enabled: true,
      },
      dep.extId
    );
  }

  for (const cred of credits) {
    if (cred.isHidden) continue;
    if (isClosedCardState(cred.stateCode)) continue;
    pushUnique(
      {
        bankAccountId: `gpb-m-${cred.extId}`,
        extId: cred.extId,
        parentId: '',
        bankName: cred.name || 'Кредит ГПБ',
        fireflyName: cred.name || 'Кредит ГПБ',
        last4: '',
        kind: 'credit',
        currency: normalizeMobileCurrency(cred.currency, 'RUB'),
        balance: Number.isFinite(cred.balance) ? cred.balance : null,
        accountRole: 'ccAsset',
        enabled: true,
      },
      cred.extId
    );
  }

  return catalog;
}

export function convertMobileOperationsToRaw({ operations = [], catalog = [] }) {
  const byExtId = new Map(catalog.map((c) => [c.extId, c]));
  const rawTransactions = [];
  const seenOpIds = new Set();

  for (const op of operations) {
    if (!op || typeof op !== 'object') continue;
    const acc = byExtId.get(op.productExtId) || null;
    const dedupKey = op.extOperationId ? `${op.productExtId}:${op.extOperationId}` : '';
    if (dedupKey) {
      if (seenOpIds.has(dedupKey)) continue;
      seenOpIds.add(dedupKey);
    }

    rawTransactions.push({
      source: 'gazprombank',
      bankOperationId: op.extOperationId || '',
      bankAccountId: acc?.bankAccountId || `gpb-m-${op.productExtId}`,
      account: acc?.fireflyName || acc?.bankName || 'Счёт ГПБ',
      accountLast4: acc?.last4 || '',
      accountAttributed: Boolean(acc),
      date: op.date,
      amount: op.amount,
      currency: normalizeMobileCurrency(op.currency, 'RUB'),
      description: op.description || op.operationName || 'Операция',
      payee: op.operationName || '',
      stateCode: op.stateCode || '',
    });
  }

  return rawTransactions;
}
