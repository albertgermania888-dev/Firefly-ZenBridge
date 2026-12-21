import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  loadDiscoveredAccounts,
  mergeAccountsWithMappings,
  saveDiscoveredAccounts,
} from './config.js';
import { normalizeTransactionsLocally } from './normalizer.js';
import {
  clearGpbSession,
  closeWarmGpbSession,
  getGpbSessionInfo,
  keepWarmGpbSessionAlive,
  runGpbPlaywright,
} from './parsers/gpb-playwright.js';
import {
  getGpbMobileStatus,
  probeGpbMobileProtocol,
  resetGpbMobileSession,
  runGpbMobileConnect,
  runGpbMobileSync,
} from './gpb-mobile/index.js';

export function buildExternalId({
  source,
  account,
  date,
  amount,
  description,
  bankOperationId,
  collisionIndex = 0,
}) {
  const day = String(date || '').slice(0, 10);
  const base = bankOperationId
    ? `${source}:id:${bankOperationId}`
    : `${source}|${String(account).toLowerCase()}|${day}|${Number(amount).toFixed(2)}|${String(description || '').trim().toLowerCase()}|#${collisionIndex}`;
  return 'zb-' + crypto.createHash('sha256').update(base).digest('hex').slice(0, 24);
}

/**
 * Автономный оркестратор синхронизации (все выбранные карты и счета Газпромбанка → Firefly III).
 */
export class SyncEngine {
  constructor({ config, logger, firefly, zenRuntime, otpQueue, vault = null }) {
    this.config = config;
    this.logger = logger;
    this.firefly = firefly;
    this.zenRuntime = zenRuntime;
    this.otpQueue = otpQueue;
    this.vault = vault;
    this.running = false;
    this.lastRunMode = null;
    this.lastOperationsPreview = [];
    this.lastOperationsDateWindow = null;
    this.lastOperationsUpdatedAt = null;
    this.lastOperationsMeta = null;
  }

  getGpbAccessCode() {
    try {
      const val = this.vault?.get('gpb_access_code') || '';
      return /^\d{4}$/.test(String(val).trim()) ? String(val).trim() : '';
    } catch {
      return '';
    }
  }

  loadState() {
    if (!fs.existsSync(this.config.stateFile)) {
      return {
        lastSyncAt: null,
        gpbConnected: false,
        sources: {},
        stats: { created: 0, skipped: 0, transfers: 0, blockedThirdParty: 0 },
      };
    }
    try {
      return JSON.parse(fs.readFileSync(this.config.stateFile, 'utf8'));
    } catch {
      return {
        lastSyncAt: null,
        gpbConnected: false,
        sources: {},
        stats: { created: 0, skipped: 0, transfers: 0, blockedThirdParty: 0 },
      };
    }
  }

  saveState(state) {
    fs.writeFileSync(this.config.stateFile, JSON.stringify(state, null, 2), { mode: 0o600 });
    try {
      fs.chmodSync(this.config.stateFile, 0o600);
    } catch {
      // ignore
    }
  }

  getAccountsCatalog() {
    const discovered = loadDiscoveredAccounts(this.config);
    return mergeAccountsWithMappings(discovered, this.config.accountMappings || []);
  }

  getSessionInfo() {
    return getGpbSessionInfo(this.config);
  }

  getMobileStatus() {
    return getGpbMobileStatus({ vault: this.vault, logger: this.logger });
  }

  async probeMobile() {
    if (this.running) {
      return { skipped: true, reason: 'Операция уже выполняется' };
    }
    this.running = true;
    this.lastRunMode = 'mobile_probe';
    try {
      return await probeGpbMobileProtocol({
        config: this.config,
        vault: this.vault,
        logger: this.logger,
      });
    } finally {
      this.running = false;
      this.lastRunMode = null;
    }
  }

  async connectMobile() {
    if (this.running) {
      return { skipped: true, reason: 'Операция уже выполняется' };
    }
    this.running = true;
    this.lastRunMode = 'mobile_connect';
    try {
      return await runGpbMobileConnect({
        config: this.config,
        vault: this.vault,
        otpQueue: this.otpQueue,
        logger: this.logger,
      });
    } finally {
      this.running = false;
      this.lastRunMode = null;
    }
  }

  resetMobile({ resetDeviceId = false } = {}) {
    resetGpbMobileSession({ vault: this.vault, logger: this.logger, resetDeviceId });
  }

  getOperationsPreview() {
    return {
      count: this.lastOperationsPreview.length,
      updatedAt: this.lastOperationsUpdatedAt,
      dateWindow: this.lastOperationsDateWindow,
      meta: this.lastOperationsMeta,
      operations: this.lastOperationsPreview,
    };
  }

  async keepAlive() {
    if (this.running) return { ok: false, reason: 'busy' };
    const state = this.loadState();
    if (state.gpbSessionExpired) return { ok: false, reason: 'already_expired' };
    const res = await keepWarmGpbSessionAlive(
      this.config,
      this.logger,
      this.getGpbAccessCode()
    );
    if (res?.expired) {
      state.gpbSessionExpired = true;
      state.sources.gazprombank = {
        ...(state.sources.gazprombank || {}),
        lastKeepAliveErrorAt: new Date().toISOString(),
        error: 'Банк завершил веб-сессию. Автозапуск приостановлен — выполните вход вручную.',
      };
      this.saveState(state);
    }
    return res;
  }

  async shutdown() {
    await closeWarmGpbSession(this.config, this.logger, true);
  }

  async resetGpb() {
    await clearGpbSession(this.config, this.logger);
    this.lastOperationsPreview = [];
    this.lastOperationsDateWindow = null;
    this.lastOperationsUpdatedAt = null;
    this.lastOperationsMeta = null;
    const state = this.loadState();
    state.gpbConnected = false;
    state.gpbSessionExpired = false;
    delete state.sources.gazprombank;
    this.saveState(state);
  }

  async runSync({ trigger = 'cron', interactive = false, dumpOnly = false } = {}) {
    if (this.running) {
      return { skipped: true, reason: 'Операция уже выполняется' };
    }

    this.running = true;
    this.lastRunMode = dumpOnly ? 'dump' : interactive ? 'connect' : 'sync';
    const startedAt = new Date().toISOString();
    const state = this.loadState();

    try {
      const result = await this.fetchGpb({ interactive, dumpOnly });
      const fetchedAccounts = result.accounts || [];

      // Сохраняем каталог обнаруженных карт и счетов (при свежем ответе банка заменяем мусорные старые записи)
      const existingDiscovered = loadDiscoveredAccounts(this.config);
      const mergedDiscovered =
        fetchedAccounts.length > 0
          ? mergeAccountsWithMappings(fetchedAccounts, [])
          : existingDiscovered;
      if (mergedDiscovered.length > 0) {
        saveDiscoveredAccounts(this.config, mergedDiscovered);
      }

      // Применяем пользовательские настройки (enabled / fireflyName / accountRole)
      const catalog = mergeAccountsWithMappings(mergedDiscovered, this.config.accountMappings || []);
      const activeAccounts = catalog.filter((acc) => acc.enabled !== false);
      const byBankId = new Map(catalog.map((acc) => [acc.bankAccountId, acc]));
      const byBankName = new Map(catalog.map((acc) => [acc.bankName.toLowerCase(), acc]));

      const resolveAccountEntry = (tx) => {
        if (tx.bankAccountId && byBankId.has(tx.bankAccountId)) {
          return byBankId.get(tx.bankAccountId);
        }
        if (tx.accountLast4) {
          const hit = catalog.find((a) => a.last4 && a.last4 === tx.accountLast4);
          if (hit) return hit;
        }
        const key = String(tx.account || '').toLowerCase();
        if (byBankName.has(key)) return byBankName.get(key);
        return null;
      };

      // Переводим имена счетов в выбранные пользователем названия Firefly III
      // и отбрасываем операции отключённых пользователем счетов
      const mappedRawTx = [];
      const occurrenceCounter = new Map();

      for (const tx of result.transactions || []) {
        const accEntry = resolveAccountEntry(tx);
        if (accEntry && accEntry.enabled === false) {
          continue;
        }
        const targetFireflyName = accEntry?.fireflyName || tx.account || 'Счёт ГПБ';
        const sig = `gazprombank|${targetFireflyName}|${String(tx.date).slice(0, 10)}|${Number(tx.amount).toFixed(2)}|${String(tx.description).trim().toLowerCase()}`;
        const idx = occurrenceCounter.get(sig) || 0;
        occurrenceCounter.set(sig, idx + 1);

        mappedRawTx.push({
          ...tx,
          account: targetFireflyName,
          accountLast4: accEntry?.last4 || tx.accountLast4 || '',
          externalId: buildExternalId({
            ...tx,
            source: 'gazprombank',
            account: targetFireflyName,
            collisionIndex: idx,
          }),
        });
      }

      const ownedAccountNames = [...new Set(activeAccounts.map((a) => a.fireflyName))];
      const accountAliases = activeAccounts.map((a) => ({
        bankAccountId: a.bankAccountId,
        bankName: a.bankName,
        fireflyName: a.fireflyName,
        last4: a.last4,
      }));

      const normalized = normalizeTransactionsLocally({
        rawTransactions: mappedRawTx,
        ownedAccounts: ownedAccountNames,
        accountAliases,
      });

      const unattributedRawCount = mappedRawTx.filter((t) => t.accountAttributed === false).length;
      const attributedRawCount = mappedRawTx.length - unattributedRawCount;
      const distinctMappedAccounts = new Set(mappedRawTx.map((t) => t.account)).size;

      // Держим компактный предпросмотр операций строго в оперативной памяти (не на диске!)
      if (normalized.operations.length > 0 || fetchedAccounts.length > 0) {
        const attributedByExtId = new Map(
          mappedRawTx.map((t) => [t.externalId, Boolean(t.accountAttributed)])
        );
        this.lastOperationsPreview = [...normalized.operations]
          .sort((a, b) => String(b.date || '').localeCompare(String(a.date || '')))
          .slice(0, 50)
          .map((op) => ({
            date: op.date,
            description: String(op.description || '').slice(0, 140),
            amount: Number(op.amount) || 0,
            currency: op.currency || this.config.accountCurrency || 'RUB',
            account:
              op.type === 'transfer'
                ? `${op.sourceAccount} → ${op.destinationAccount}`
                : op.type === 'deposit'
                ? op.destinationAccount
                : op.sourceAccount,
            type: op.type,
            category: String(op.category || '').slice(0, 60),
            accountAttributed:
              op.type === 'transfer'
                ? true
                : attributedByExtId.get(op.externalId) !== false,
          }));
        this.lastOperationsDateWindow = result.dateWindow || null;
        this.lastOperationsUpdatedAt = new Date().toISOString();
        this.lastOperationsMeta = {
          total: mappedRawTx.length,
          attributed: attributedRawCount,
          unattributed: unattributedRawCount,
          distinctAccounts: distinctMappedAccounts,
          catalogCount: activeAccounts.length,
        };
      }

      if (activeAccounts.length > 1 && unattributedRawCount > 0) {
        this.logger.warn(
          'sync',
          `Привязка счетов: ${unattributedRawCount} из ${mappedRawTx.length} операций пришли из общей ленты без ID карты/счёта (переводы между счетами могут не склеиться — проверьте отчёт отладки).`
        );
      }

      let created = 0;
      let skippedDuplicates = 0;
      let transfers = 0;
      let pushErrors = 0;
      const previewOnly = Boolean(dumpOnly || interactive);

      if (result.dateWindow) {
        this.logger.info(
          'sync',
          `Период выборки операций: ${result.dateWindow.from} — ${result.dateWindow.to} (${result.dateWindow.lookbackDays} дн.)`
        );
      }

      if (interactive && !dumpOnly) {
        this.logger.info(
          'sync',
          `Первичное подключение: найдено счетов/карт=${catalog.length}, операций в окне=${mappedRawTx.length}. Запись в Firefly III пропущена до проверки счетов — отметьте нужные счета в блоке 2, нажмите «Сохранить счета», затем «Синхронизировать ГПБ».`
        );
      }

      if (!previewOnly && this.firefly.isConfigured()) {
        const accountIdMap = new Map();
        const existingFireflyAccounts = await this.firefly.listAccounts('asset', true).catch(() => []);
        for (const fa of existingFireflyAccounts) {
          if (fa.name) {
            accountIdMap.set(fa.name.trim().toLowerCase(), fa.id);
          }
        }

        const missingAccountNames = new Set();
        let skippedMissingAccount = 0;

        // Создаём или находим все включённые пользователем карты и счета в Firefly III
        for (const acc of activeAccounts) {
          const normalizedName = String(acc.fireflyName || '').trim().toLowerCase();
          if (!normalizedName) continue;
          if (!this.config.autoCreateDiscoveredAccounts && !accountIdMap.has(normalizedName)) {
            missingAccountNames.add(acc.fireflyName);
            continue;
          }
          try {
            const noteText = [
              'Создано Firefly ZenBridge (локальный режим)',
              acc.bankName ? `Продукт банка: ${acc.bankName}` : '',
              acc.last4 ? `•• ${acc.last4}` : '',
            ]
              .filter(Boolean)
              .join(' · ');

            const ensured = await this.firefly.ensureAssetAccount({
              name: acc.fireflyName,
              accountRole: acc.accountRole || 'defaultAsset',
              currencyCode: acc.currency || this.config.accountCurrency,
              notes: noteText,
            });
            accountIdMap.set(normalizedName, ensured.id);
          } catch (err) {
            missingAccountNames.add(acc.fireflyName);
            this.logger.warn('sync', `Не удалось проверить счёт "${acc.fireflyName}": ${err.message}`);
          }
        }

        for (const op of normalized.operations) {
          try {
            const srcId = accountIdMap.get(String(op.sourceAccount || '').trim().toLowerCase());
            const dstId = accountIdMap.get(String(op.destinationAccount || '').trim().toLowerCase());
            const srcMissing = op.type !== 'deposit' && !srcId;
            const dstMissing = op.type !== 'withdrawal' && !dstId;

            if (srcMissing || dstMissing) {
              skippedMissingAccount += 1;
              if (srcMissing && op.sourceAccount) missingAccountNames.add(op.sourceAccount);
              if (dstMissing && op.destinationAccount) missingAccountNames.add(op.destinationAccount);
              continue;
            }

            // Для перевода обязательно передаём оба ID своих счетов,
            // чтобы Firefly III записал именно transfer, а не двойной расход/доход
            const pushResult = await this.firefly.createTransaction({
              type: op.type,
              date: op.date,
              amount: op.amount,
              currencyCode: op.currency || this.config.accountCurrency,
              description: op.description,
              sourceId: op.type === 'deposit' ? undefined : srcId,
              sourceName: srcId ? undefined : op.sourceAccount,
              destinationId: op.type === 'withdrawal' ? undefined : dstId,
              destinationName: dstId ? undefined : op.destinationAccount,
              categoryName: op.category,
              externalId: op.externalId,
              internalReference: (op.mergedFromIds || []).join(',').slice(0, 250),
              tags: op.tags || [],
              notes: op.rationale || `ZenBridge (${trigger})`,
            });

            if (pushResult.skippedDuplicate) {
              skippedDuplicates += 1;
            } else {
              created += 1;
              if (op.type === 'transfer') transfers += 1;
            }
          } catch (err) {
            pushErrors += 1;
            this.logger.error('sync', `Ошибка записи операции ${op.externalId}: ${err.message}`);
          }
        }

        if (skippedMissingAccount > 0) {
          const namesList = [...missingAccountNames].slice(0, 6).join(', ');
          this.logger.warn(
            'sync',
            `Пропущено операций=${skippedMissingAccount}: в Firefly III не найдены счета (${namesList}). Включите «Автоматически создавать выбранные счета в Firefly III» в блоке настроек (и нажмите «Сохранить настройки») или создайте счета с такими же названиями в Firefly III вручную.`
          );
        }

        normalized._skippedMissingAccount = skippedMissingAccount;
      }

      const summary = {
        trigger,
        startedAt,
        finishedAt: new Date().toISOString(),
        transport: result.transport,
        discoveredAccountsCount: catalog.length,
        enabledAccountsCount: activeAccounts.length,
        rawCount: mappedRawTx.length,
        normalizedCount: normalized.operations.length,
        created,
        skippedDuplicates,
        skippedMissingAccount: normalized._skippedMissingAccount || 0,
        transfers,
        singleLegTransfers: normalized.singleLegTransfersCount || 0,
        pushErrors,
        blockedThirdParty: result.blockedThirdParty || 0,
        endpointsCount: result.endpoints?.length || 0,
        dateWindow: result.dateWindow || null,
        previewOnly,
        dryRun: !this.firefly.isConfigured() || previewOnly,
      };

      state.gpbConnected = catalog.length > 0 || mappedRawTx.length > 0;
      state.gpbSessionExpired = result.diagnosis === 'LOGIN_REQUIRED';
      state.lastSyncAt = summary.finishedAt;
      state.lastSummary = summary;
      state.sources.gazprombank = {
        lastOkAt: summary.finishedAt,
        transport: result.transport,
        diagnosis: result.diagnosis || (state.gpbConnected ? 'OK' : 'NO_DATA_EXTRACTED'),
        mainNavStatus: result.mainNavStatus ?? null,
        fetched: mappedRawTx.length,
        accountsCount: catalog.length,
        blockedThirdParty: result.blockedThirdParty || 0,
        error: state.gpbConnected ? null : 'Не удалось получить ни одного счёта или операции (проверьте отчёт отладки)',
      };
      state.stats = {
        created: (state.stats?.created || 0) + created,
        skipped: (state.stats?.skipped || 0) + skippedDuplicates,
        transfers: (state.stats?.transfers || 0) + transfers,
        blockedThirdParty: (state.stats?.blockedThirdParty || 0) + (result.blockedThirdParty || 0),
      };
      this.saveState(state);

      return summary;
    } catch (err) {
      const safeErr = this.logger.redact(err.message);
      if (/SESSION_EXPIRED|LOGIN_REQUIRED|AUTH_STUCK|WAF_FORBIDDEN|ANTIFRAUD/i.test(err.message)) {
        state.gpbSessionExpired = true;
      }
      state.gpbConnected = false;
      state.sources.gazprombank = {
        ...(state.sources.gazprombank || {}),
        lastErrorAt: new Date().toISOString(),
        error: safeErr,
      };
      this.saveState(state);
      throw err;
    } finally {
      this.running = false;
      this.lastRunMode = null;
    }
  }

  async fetchGpb({ interactive = false, dumpOnly = false }) {
    if (!interactive && this.config.gpbTransportMode === 'mobile_api') {
      try {
        const mobileRes = await runGpbMobileSync({
          config: this.config,
          vault: this.vault,
          logger: this.logger,
        });
        if (mobileRes.diagnosis !== 'LOGIN_REQUIRED' && mobileRes.accounts?.length > 0) {
          return mobileRes;
        }
        this.logger.warn(
          'sync',
          `Мобильный API вернул ${mobileRes.diagnosis} — выполняется переход на Playwright`
        );
      } catch (err) {
        this.logger.warn(
          'sync',
          `Мобильный API недоступен (${err.message}), переход на Playwright fallback`
        );
      }
    }

    let zenStatus = this.zenRuntime.inspectRepo('gazprombank');
    if (!dumpOnly && !interactive && this.config.enableZenPlugins) {
      try {
        await this.zenRuntime.ensureRepoSynced();
        zenStatus = this.zenRuntime.inspectRepo('gazprombank');
        const zenResult = await this.zenRuntime.runPlugin('gazprombank', {});
        if (zenResult.supported && Array.isArray(zenResult.transactions)) {
          const normalizedZenAccounts = (zenResult.accounts || []).map((acc, i) => ({
            bankAccountId: `gpb-zen-${String(acc.id || i).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40)}`,
            bankName: String(acc.title || acc.name || `Счёт ГПБ ${i + 1}`),
            fireflyName: String(acc.title || acc.name || `Счёт ГПБ ${i + 1}`),
            last4: String(acc.syncID?.[0] || '').replace(/\D/g, '').slice(-4),
            kind: /credit/i.test(acc.type || '')
              ? 'credit'
              : /deposit|saving/i.test(acc.type || '')
              ? 'savings'
              : 'card',
            currency: String(acc.instrument || this.config.accountCurrency || 'RUB').toUpperCase(),
            balance: Number.isFinite(Number(acc.balance)) ? Number(acc.balance) : null,
            accountRole: /credit/i.test(acc.type || '')
              ? 'ccAsset'
              : /deposit|saving/i.test(acc.type || '')
              ? 'savingAsset'
              : 'defaultAsset',
            enabled: true,
          }));
          return {
            source: 'gazprombank',
            transport: 'zenplugins',
            diagnosis: 'OK',
            accounts: normalizedZenAccounts,
            transactions: zenResult.transactions,
            blockedThirdParty: 0,
            endpoints: [],
          };
        }
        this.logger.warn('sync', `${zenResult.reason || 'ZenPlugin недоступен'} — запуск Playwright`);
      } catch (err) {
        this.logger.warn(
          'sync',
          `ZenPlugin ГПБ недоступен (${err.message}), переход на Playwright fallback`
        );
      }
    }

    return runGpbPlaywright({
      config: this.config,
      logger: this.logger,
      otpQueue: this.otpQueue,
      dumpOnly,
      interactive,
      zenStatus,
      gpbAccessCode: this.getGpbAccessCode(),
    });
  }
}
