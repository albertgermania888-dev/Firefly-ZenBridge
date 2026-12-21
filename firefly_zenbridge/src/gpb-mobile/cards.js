import {
  buildMobileMeta,
  extractLast4FromMask,
  MOBILE_ENDPOINTS,
  normalizeMobileCurrency,
} from './models.js';

/**
 * Загрузка списка карт через подтверждённый эндпоинт v2/client/card/list.
 * Учитывает, что банк может вернуть status: 'warning' (валидный частичный ответ,
 * когда по одной из доп. карт отсутствует баланс и есть запись в warnings[]).
 */
export async function fetchMobileCards(client, accessToken) {
  const res = await client.requestJson({
    step: 'cards_list',
    base: 'omni',
    pathWithQuery: MOBILE_ENDPOINTS.cards,
    method: 'POST',
    authorization: `Bearer ${accessToken}`,
    body: { data: {}, meta: buildMobileMeta() },
  });

  if (!res.ok || !res.json) {
    return {
      ok: false,
      status: res.status,
      wafSuspected: res.wafSuspected,
      cards: [],
      warningsCount: 0,
      errorCode: res.errorCode,
    };
  }

  const gpbStatus = String(res.json.status || '').toLowerCase();
  const isPartialWarning = gpbStatus === 'warning';
  const rawCards = Array.isArray(res.json?.data?.cards) ? res.json.data.cards : [];
  const warningsCount = Array.isArray(res.json?.warnings) ? res.json.warnings.length : 0;

  const cards = rawCards
    .filter((c) => c && typeof c === 'object' && c.extId)
    .map((c) => {
      const stateCode = String(c.state?.code || '').toLowerCase();
      const issueStateCode = String(c.issueState?.code || '').toLowerCase();
      const balRaw = c.balance?.value;
      const balance =
        balRaw !== undefined && balRaw !== null && balRaw !== '' && Number.isFinite(Number(balRaw))
          ? Number(balRaw)
          : null;
      const isCredit = /credit/i.test(String(c.type || ''));

      return {
        extId: String(c.extId),
        parentId: c.parentId ? String(c.parentId) : '',
        isMaster: Boolean(c.isMaster),
        kind: isCredit ? 'credit' : 'card',
        name: String(c.name?.client || c.name?.short || 'Карта ГПБ').trim(),
        last4: extractLast4FromMask(c.maskNum),
        currency: normalizeMobileCurrency(c.balance?.currency, 'RUB'),
        balance,
        stateCode,
        issueStateCode,
        isHidden: Boolean(c.isHidden),
        paySystem: String(c.paySystem || '').trim(),
        expDatePresent: Boolean(c.private?.expDate),
      };
    });

  return {
    ok: gpbStatus === 'success' || isPartialWarning || rawCards.length > 0,
    partialWarning: isPartialWarning,
    status: res.status,
    wafSuspected: res.wafSuspected,
    warningsCount,
    cards,
  };
}
