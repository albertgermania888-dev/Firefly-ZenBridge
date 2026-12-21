import {
  buildMobileMeta,
  mapOperationState,
  MOBILE_DEFAULTS,
  MOBILE_ENDPOINTS,
  normalizeMobileCurrency,
} from './models.js';

function formatIsoDateOnly(dateObj) {
  return dateObj.toISOString().slice(0, 10);
}

/**
 * Загрузка операций по ОДНОМУ продукту (extIds: [extId]) через подтверждённый
 * эндпоинт v1/client/operation/list с пагинацией по pageSize=40 до isLastPage=true.
 * Каждый ответ строго привязан к запрошенному extId (без смешивания с общей лентой).
 */
export async function fetchMobileOperationsForProduct({
  client,
  accessToken,
  productExtId,
  dateFrom,
  dateTo,
  pageSize = MOBILE_DEFAULTS.pageSize,
  maxPages = MOBILE_DEFAULTS.maxPagesPerProduct,
}) {
  const fromStr = dateFrom instanceof Date ? formatIsoDateOnly(dateFrom) : String(dateFrom || '').slice(0, 10);
  const toStr = dateTo instanceof Date ? formatIsoDateOnly(dateTo) : String(dateTo || '').slice(0, 10);

  const collected = [];
  let pageNumber = 1;
  let pagesFetched = 0;
  let truncated = false;
  let lastHttpStatus = null;
  let skippedStates = 0;

  while (pageNumber <= maxPages) {
    const res = await client.requestJson({
      step: `ops_p${pageNumber}`,
      base: 'omni',
      pathWithQuery: MOBILE_ENDPOINTS.operations,
      method: 'POST',
      authorization: `Bearer ${accessToken}`,
      body: {
        data: {
          filter: {
            dateFrom: fromStr,
            dateTo: toStr,
            direction: '',
            extIds: [String(productExtId)],
          },
          pagination: {
            pageNumber,
            pageSize,
          },
        },
        meta: buildMobileMeta(),
      },
    });

    lastHttpStatus = res.status;
    if (!res.ok || !res.json) {
      return {
        ok: false,
        status: res.status,
        wafSuspected: res.wafSuspected,
        operations: collected,
        pagesFetched,
        skippedStates,
        truncated: false,
      };
    }

    pagesFetched += 1;
    const rawList = Array.isArray(res.json?.data?.operations)
      ? res.json.data.operations
      : Array.isArray(res.json?.data?.list)
      ? res.json.data.list
      : [];

    for (const op of rawList) {
      if (!op || typeof op !== 'object') continue;
      const stateCode = mapOperationState(op.state);
      if (stateCode === 'cancel' || stateCode === 'failed') {
        skippedStates += 1;
        continue;
      }

      const rawVal = op.authAmount?.value ?? op.amount?.value;
      const absVal = Math.abs(Number(rawVal));
      if (!Number.isFinite(absVal) || absVal === 0) continue;

      const direction = String(op.direction || '').toLowerCase();
      const signedAmount = direction === 'credit' ? absVal : -absVal;
      const currency = normalizeMobileCurrency(op.authAmount?.currency || op.amount?.currency, 'RUB');

      collected.push({
        productExtId: String(productExtId),
        extOperationId: op.extOperationId ? String(op.extOperationId) : '',
        date: String(op.authDate || op.date || ''),
        timestamp: Number.isFinite(Number(op.authTimestamp)) ? Number(op.authTimestamp) : null,
        amount: signedAmount,
        currency,
        direction: direction === 'credit' ? 'credit' : 'debit',
        stateCode,
        description: String(op.description || op.operationName || 'Операция').trim(),
        operationName: String(op.operationName || '').trim(),
        mcc: op.operationMcc ? String(op.operationMcc) : '',
        cashbackAmount: Number.isFinite(Number(op.cashbackAmount)) ? Number(op.cashbackAmount) : null,
      });
    }

    const pagination = res.json?.data?.pagination || {};
    const isLastPage =
      typeof pagination.isLastPage === 'boolean'
        ? pagination.isLastPage
        : rawList.length < pageSize;

    if (isLastPage) {
      break;
    }

    pageNumber += 1;
    if (pageNumber > maxPages) {
      truncated = true;
    }
  }

  return {
    ok: true,
    status: lastHttpStatus,
    wafSuspected: false,
    operations: collected,
    pagesFetched,
    skippedStates,
    truncated,
  };
}
