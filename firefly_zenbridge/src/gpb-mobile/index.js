import fs from 'node:fs';
import path from 'node:path';
import { fetchMobileAccounts } from './accounts.js';
import { runMobilePassportAuthFlow, tryRefreshMobileToken } from './auth.js';
import { fetchMobileCards } from './cards.js';
import { GpbMobileHttpClient } from './client.js';
import { convertMobileOperationsToRaw, convertMobileProductsToCatalog } from './converter.js';
import { fetchMobileCredits } from './credits.js';
import { fetchMobileDeposits } from './deposits.js';
import { MOBILE_DEFAULTS, MOBILE_ENDPOINTS } from './models.js';
import { fetchMobileOperationsForProduct } from './operations.js';
import { GpbMobileStorage } from './storage.js';

function writeMobileDebugReport(config, report) {
  const reportPath = path.join(config.debugDir, 'gpb_mobile_report_latest.json');
  fs.writeFileSync(reportPath, JSON.stringify(report, null, 2), { mode: 0o600 });
  try {
    fs.chmodSync(reportPath, 0o600);
  } catch {
    // ignore
  }
  return reportPath;
}

export function getGpbMobileReportPath(config) {
  return path.join(config.debugDir, 'gpb_mobile_report_latest.json');
}

export function getGpbMobileStatus({ vault, logger }) {
  const storage = new GpbMobileStorage({ vault, logger });
  return storage.getStatusSummary();
}

export function resetGpbMobileSession({ vault, logger, resetDeviceId = false }) {
  const storage = new GpbMobileStorage({ vault, logger });
  storage.clearTokens({ resetDeviceId });
  logger?.info('gpb-mobile', 'Токены мобильного API очищены из vault.enc');
}

/**
 * Диагностическая проверка мобильного протокола без обхода Group-IB и без сохранения пароля.
 * Проверяет доступность auth/omni эндпоинтов и записывает полностью очищенный отчёт
 * в /data/debug/gpb_mobile_report_latest.json.
 */
export async function probeGpbMobileProtocol({
  config,
  vault,
  logger,
  fetchImpl,
  mobileSdkDataProvider = null,
}) {
  const storage = new GpbMobileStorage({ vault, logger });
  const client = new GpbMobileHttpClient({
    storage,
    logger,
    fetchImpl,
    mobileSdkDataProvider,
  });

  const startedAt = new Date().toISOString();
  const tokenStatus = storage.getStatusSummary();
  let diagnosis = 'UNKNOWN';
  let refreshAttempted = false;
  let omniProbeStatus = null;

  try {
    if (tokenStatus.hasRefreshToken && !tokenStatus.accessTokenValid) {
      refreshAttempted = true;
      const ref = await tryRefreshMobileToken({ client, storage, logger });
      diagnosis = ref.ok ? 'REFRESH_OK' : ref.diagnosis || 'REFRESH_FAILED';
    } else if (tokenStatus.accessTokenValid) {
      const cardsRes = await fetchMobileCards(client, storage.loadTokens().accessToken);
      omniProbeStatus = cardsRes.status;
      diagnosis = cardsRes.ok
        ? 'OMNI_CARDS_OK'
        : cardsRes.wafSuspected
        ? 'WAF_OR_ANTIFRAUD_REQUIRED'
        : `OMNI_HTTP_${cardsRes.status}`;
    } else {
      // Безопасный тест шага 5 (confirm_ip): не требует телефона/пароля и показывает,
      // принимает ли auth.online.gpb.ru запросы без GPB-mobileSdkData.
      const step5 = await client.requestJson({
        step: 'probe_confirm_ip',
        base: 'auth',
        pathWithQuery: `${MOBILE_ENDPOINTS.passportAuth}?realm=%2Fsystem%2Fip&authIndexType=service&authIndexValue=confirm_ip`,
        method: 'POST',
        body: { meta: { channel: 'mobile' } },
      });
      if (step5.ok && step5.json?.data?.tokenId) {
        diagnosis = 'CONFIRM_IP_REACHABLE';
      } else if (step5.wafSuspected) {
        diagnosis = 'WAF_OR_ANTIFRAUD_REQUIRED';
      } else {
        diagnosis = `CONFIRM_IP_HTTP_${step5.status}`;
      }
    }
  } catch (err) {
    diagnosis = `NETWORK_ERROR:${err?.name || 'Error'}`;
  }

  const report = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    startedAt,
    mode: 'mobile_probe',
    diagnosis,
    mobileSdkProviderConfigured: Boolean(mobileSdkDataProvider),
    tokenState: storage.getStatusSummary(),
    refreshAttempted,
    omniProbeStatus,
    note: 'Отчёт автоматически очищен: значения токенов, cookies, gd1/se2, deviceId, requestId, карт, сумм и ФИО не сохраняются.',
    unconfirmedProtocolGaps: [
      'oauth_code_exchange_between_step_10_and_11',
      'refresh_token_payload_ttl_and_rotation',
      'group_ib_mobile_sdk_requirement_on_auth_and_omni',
      'non_empty_credits_and_dma_schemas',
    ],
    trace: client.getTrace(),
  };

  writeMobileDebugReport(config, report);
  logger?.info('gpb-mobile', `Диагностика мобильного API завершена: ${diagnosis}`);
  return report;
}

export async function runGpbMobileConnect({
  config,
  vault,
  otpQueue,
  logger,
  fetchImpl,
  mobileSdkDataProvider = null,
}) {
  const storage = new GpbMobileStorage({ vault, logger });
  const client = new GpbMobileHttpClient({
    storage,
    logger,
    fetchImpl,
    mobileSdkDataProvider,
  });

  const startedAt = new Date().toISOString();
  let result;
  try {
    result = await runMobilePassportAuthFlow({ client, storage, otpQueue, logger });
  } catch (err) {
    result = {
      ok: false,
      stage: 'exception',
      diagnosis: /INPUT_CANCELLED/.test(err.message)
        ? 'CANCELLED'
        : /INPUT_TIMEOUT/.test(err.message)
        ? 'INPUT_TIMEOUT'
        : 'AUTH_ERROR',
      reason: logger?.redact ? logger.redact(err.message) : String(err.message),
    };
  }

  const report = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    startedAt,
    mode: 'mobile_connect',
    diagnosis: result.diagnosis || (result.ok ? 'OK' : 'FAILED'),
    stage: result.stage || null,
    mobileSdkProviderConfigured: Boolean(mobileSdkDataProvider),
    tokenState: storage.getStatusSummary(),
    reason: result.reason || null,
    trace: client.getTrace(),
  };
  writeMobileDebugReport(config, report);
  return { ...result, report };
}

/**
 * Основная синхронизация через мобильный API (используется, когда выбран режим mobile_api
 * и имеется действительный accessToken или рабочий refreshToken).
 */
export async function runGpbMobileSync({
  config,
  vault,
  logger,
  fetchImpl,
  mobileSdkDataProvider = null,
}) {
  const storage = new GpbMobileStorage({ vault, logger });
  const client = new GpbMobileHttpClient({
    storage,
    logger,
    fetchImpl,
    mobileSdkDataProvider,
  });

  const startedAt = new Date().toISOString();
  let statusSummary = storage.getStatusSummary();

  if (!statusSummary.accessTokenValid && statusSummary.hasRefreshToken) {
    await tryRefreshMobileToken({ client, storage, logger }).catch(() => null);
    statusSummary = storage.getStatusSummary();
  }

  const accessToken = storage.loadTokens().accessToken;
  if (!accessToken || !statusSummary.accessTokenValid) {
    const report = {
      schemaVersion: 1,
      generatedAt: new Date().toISOString(),
      startedAt,
      mode: 'mobile_sync',
      diagnosis: 'LOGIN_REQUIRED',
      mobileSdkProviderConfigured: Boolean(mobileSdkDataProvider),
      tokenState: statusSummary,
      trace: client.getTrace(),
    };
    writeMobileDebugReport(config, report);
    return {
      source: 'gazprombank',
      transport: 'mobile_api',
      diagnosis: 'LOGIN_REQUIRED',
      accounts: [],
      transactions: [],
      blockedThirdParty: 0,
      endpoints: [],
      dateWindow: null,
    };
  }

  const [cardsRes, accountsRes, depositsRes, creditsRes] = await Promise.all([
    fetchMobileCards(client, accessToken),
    fetchMobileAccounts(client, accessToken),
    fetchMobileDeposits(client, accessToken),
    fetchMobileCredits(client, accessToken),
  ]);

  const catalog = convertMobileProductsToCatalog({
    cards: cardsRes.cards,
    accounts: accountsRes.accounts,
    deposits: depositsRes.deposits,
    credits: creditsRes.credits,
  });

  const lookbackDays = Math.min(365, Math.max(1, Number(config.lookbackDays) || 14));
  const dateTo = new Date();
  const dateFrom = new Date(dateTo.getTime() - lookbackDays * 86400_000);
  const dateWindow = {
    from: dateFrom.toISOString().slice(0, 10),
    to: dateTo.toISOString().slice(0, 10),
    lookbackDays,
  };

  const allOperations = [];
  const opsStats = [];
  for (const acc of catalog) {
    const opsRes = await fetchMobileOperationsForProduct({
      client,
      accessToken,
      productExtId: acc.extId,
      dateFrom,
      dateTo,
      pageSize: MOBILE_DEFAULTS.pageSize,
    });
    allOperations.push(...opsRes.operations);
    opsStats.push({
      kind: acc.kind,
      ok: opsRes.ok,
      httpStatus: opsRes.status,
      pagesFetched: opsRes.pagesFetched,
      opsCount: opsRes.operations.length,
      skippedStates: opsRes.skippedStates,
      truncated: opsRes.truncated,
    });
  }

  const rawTransactions = convertMobileOperationsToRaw({
    operations: allOperations,
    catalog,
  });

  const report = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    startedAt,
    mode: 'mobile_sync',
    diagnosis: catalog.length > 0 ? 'OK' : 'NO_DATA_EXTRACTED',
    mobileSdkProviderConfigured: Boolean(mobileSdkDataProvider),
    tokenState: storage.getStatusSummary(),
    dateWindow,
    productsBreakdown: {
      cards: cardsRes.cards.length,
      cardsPartialWarning: Boolean(cardsRes.partialWarning),
      cardsWarningsCount: cardsRes.warningsCount || 0,
      accounts: accountsRes.accounts.length,
      deposits: depositsRes.deposits.length,
      credits: creditsRes.credits.length,
      catalogActive: catalog.length,
    },
    operationsBreakdown: opsStats,
    totalOperations: rawTransactions.length,
    trace: client.getTrace(),
  };
  writeMobileDebugReport(config, report);

  return {
    source: 'gazprombank',
    transport: 'mobile_api',
    diagnosis: report.diagnosis,
    accounts: catalog,
    transactions: rawTransactions,
    blockedThirdParty: 0,
    endpoints: [
      MOBILE_ENDPOINTS.cards,
      MOBILE_ENDPOINTS.accounts,
      MOBILE_ENDPOINTS.deposits,
      MOBILE_ENDPOINTS.credits,
      MOBILE_ENDPOINTS.operations,
    ],
    dateWindow,
  };
}
