import { buildMobileMeta, MOBILE_ENDPOINTS, normalizeMobileCurrency } from './models.js';

/**
 * Загрузка вкладов и накопительных счетов (v2/client/deposit/list).
 * Не добавляет последние 4 цифры номера счёта в отображаемое название.
 */
export async function fetchMobileDeposits(client, accessToken) {
  const res = await client.requestJson({
    step: 'deposits_list',
    base: 'omni',
    pathWithQuery: MOBILE_ENDPOINTS.deposits,
    method: 'POST',
    authorization: `Bearer ${accessToken}`,
    body: { data: {}, meta: buildMobileMeta() },
  });

  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, wafSuspected: res.wafSuspected, deposits: [] };
  }

  const rawDeposits = Array.isArray(res.json?.data?.deposits) ? res.json.data.deposits : [];
  const deposits = rawDeposits
    .filter((d) => d && typeof d === 'object' && d.extId)
    .map((d) => {
      const balRaw = d.balance?.value;
      const balance =
        balRaw !== undefined && balRaw !== null && balRaw !== '' && Number.isFinite(Number(balRaw))
          ? Number(balRaw)
          : null;
      const isSavings = /saving/i.test(String(d.type || ''));
      const rawName = String(d.name?.client || d.name?.short || d.name?.info || '').trim();

      return {
        extId: String(d.extId),
        kind: isSavings ? 'savings' : 'deposit',
        name: rawName || (isSavings ? 'Накопительный счёт' : 'Вклад'),
        last4: '',
        currency: normalizeMobileCurrency(d.balance?.currency, 'RUB'),
        balance,
        stateCode: String(d.state?.code || '').toLowerCase(),
        isWorking: d.isWorking !== false,
        isHidden: Boolean(d.isHidden),
        percentRate: Number.isFinite(Number(d.percentRate)) ? Number(d.percentRate) : null,
      };
    });

  return { ok: true, status: res.status, deposits };
}
