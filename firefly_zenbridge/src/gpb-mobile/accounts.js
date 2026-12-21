import { buildMobileMeta, MOBILE_ENDPOINTS, normalizeMobileCurrency } from './models.js';

/**
 * Загрузка списка текущих счетов (v2/client/account/list).
 * В предоставленном журнале эндпоинт вернул пустой список accounts: [].
 */
export async function fetchMobileAccounts(client, accessToken) {
  const res = await client.requestJson({
    step: 'accounts_list',
    base: 'omni',
    pathWithQuery: MOBILE_ENDPOINTS.accounts,
    method: 'POST',
    authorization: `Bearer ${accessToken}`,
    body: { data: {}, meta: buildMobileMeta() },
  });

  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, wafSuspected: res.wafSuspected, accounts: [] };
  }

  const rawAccounts = Array.isArray(res.json?.data?.accounts) ? res.json.data.accounts : [];
  const accounts = rawAccounts
    .filter((a) => a && typeof a === 'object' && a.extId)
    .map((a) => {
      const balRaw = a.balance?.value;
      const balance =
        balRaw !== undefined && balRaw !== null && balRaw !== '' && Number.isFinite(Number(balRaw))
          ? Number(balRaw)
          : null;
      return {
        extId: String(a.extId),
        kind: 'current',
        name: String(a.name?.client || a.name?.short || 'Счёт ГПБ').trim(),
        last4: '',
        currency: normalizeMobileCurrency(a.balance?.currency, 'RUB'),
        balance,
        stateCode: String(a.state?.code || '').toLowerCase(),
        isHidden: Boolean(a.isHidden),
      };
    });

  return { ok: true, status: res.status, accounts };
}
