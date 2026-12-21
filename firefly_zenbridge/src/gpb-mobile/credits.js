import { buildMobileMeta, MOBILE_ENDPOINTS, normalizeMobileCurrency } from './models.js';

/**
 * Загрузка кредитных продуктов (v2/client/credit/list).
 * Схема непустого ответа в журнале не зафиксирована — реализована безопасная базовая проекция.
 */
export async function fetchMobileCredits(client, accessToken) {
  const res = await client.requestJson({
    step: 'credits_list',
    base: 'omni',
    pathWithQuery: MOBILE_ENDPOINTS.credits,
    method: 'POST',
    authorization: `Bearer ${accessToken}`,
    body: { data: {}, meta: buildMobileMeta() },
  });

  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, wafSuspected: res.wafSuspected, credits: [] };
  }

  const rawCredits = Array.isArray(res.json?.data?.credits) ? res.json.data.credits : [];
  const credits = rawCredits
    .filter((c) => c && typeof c === 'object' && c.extId)
    .map((c) => {
      const balRaw = c.balance?.value;
      const balance =
        balRaw !== undefined && balRaw !== null && balRaw !== '' && Number.isFinite(Number(balRaw))
          ? Number(balRaw)
          : null;
      return {
        extId: String(c.extId),
        kind: 'credit',
        name: String(c.name?.client || c.name?.short || 'Кредит ГПБ').trim(),
        last4: '',
        currency: normalizeMobileCurrency(c.balance?.currency, 'RUB'),
        balance,
        stateCode: String(c.state?.code || '').toLowerCase(),
        isHidden: Boolean(c.isHidden),
      };
    });

  return { ok: true, status: res.status, credits };
}
