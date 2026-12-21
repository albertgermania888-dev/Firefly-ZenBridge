import fs from 'node:fs';
import cron from 'node-cron';
import { loadConfig } from './config.js';
import { FireflyClient } from './firefly-client.js';
import { createLogger } from './logger.js';
import { OtpQueue } from './otp-queue.js';
import { SyncEngine } from './sync-engine.js';
import { LocalVault } from './vault.js';
import { startAddonWebServer } from './web-server.js';
import { ZenPluginRuntime } from './zen-runtime.js';

async function main() {
  let config = loadConfig();
  let vault = null;

  const getSecrets = () =>
    [
      config.fireflyToken,
      vault?.get('firefly_token'),
      config.proxyUrl,
      vault?.get('proxy_url'),
      vault?.get('gpb_access_code'),
      vault?.get('gpb_mobile_device_id'),
      vault?.get('gpb_mobile_access_token'),
      vault?.get('gpb_mobile_refresh_token'),
      vault?.get('gpb_mobile_gd1'),
      vault?.get('gpb_mobile_se2'),
    ].filter(Boolean);
  const logger = createLogger(config.logLevel, getSecrets);

  vault = new LocalVault({ dataDir: config.dataDir, logger });
  const vaultToken = vault.get('firefly_token');
  if (vaultToken) {
    config.fireflyToken = vaultToken;
  }
  const vaultProxy = vault.get('proxy_url');
  if (vaultProxy) {
    config.proxyUrl = vaultProxy;
  }

  logger.info('boot', 'Запуск автономного Firefly ZenBridge (без Gemini API и Telegram)');

  const otpQueue = new OtpQueue({
    timeoutSeconds: config.otpTimeoutSeconds,
    logger,
  });

  const firefly = new FireflyClient({
    baseUrl: config.fireflyUrl,
    token: config.fireflyToken,
    currency: config.accountCurrency,
    logger,
  });

  const zenRuntime = new ZenPluginRuntime({
    config,
    logger,
    otpQueue,
  });

  const syncEngine = new SyncEngine({
    config,
    logger,
    firefly,
    zenRuntime,
    otpQueue,
    vault,
  });

  const refreshRuntimeConfig = () => {
    const updated = loadConfig();
    const savedToken = vault.get('firefly_token');
    if (savedToken) {
      updated.fireflyToken = savedToken;
    }
    const savedProxy = vault.get('proxy_url');
    if (savedProxy) {
      updated.proxyUrl = savedProxy;
    }
    Object.assign(config, updated);
    firefly.baseUrl = config.fireflyUrl;
    firefly.token = config.fireflyToken;
    firefly.currency = config.accountCurrency;
    otpQueue.timeoutMs = config.otpTimeoutSeconds * 1000;
  };

  const writeHeartbeat = () => {
    try {
      fs.writeFileSync(
        config.heartbeatFile,
        JSON.stringify({ ts: Date.now(), running: syncEngine.running })
      );
    } catch {
      // ignore
    }
  };
  writeHeartbeat();
  const hbTimer = setInterval(writeHeartbeat, 60_000);

  if (process.argv.includes('--once')) {
    logger.info('boot', 'Однократная синхронизация Газпромбанка (--once)');
    const summary = await syncEngine.runSync({ trigger: 'cli-once' });
    logger.info('boot', 'Итог синхронизации', summary);
    clearInterval(hbTimer);
    return;
  }

  const webServer = startAddonWebServer({
    config,
    logger,
    vault,
    otpQueue,
    syncEngine,
    firefly,
    onConfigUpdated: refreshRuntimeConfig,
  });

  if (!cron.validate(config.cronSchedule)) {
    logger.error('cron', `Некорректное расписание "${config.cronSchedule}", используем "15 */4 * * *"`);
    config.cronSchedule = '15 */4 * * *';
  }

  const task = cron.schedule(config.cronSchedule, async () => {
    const state = syncEngine.loadState();
    if (state.gpbSessionExpired) {
      logger.warn(
        'cron',
        'Плановая синхронизация пропущена: сессия ГПБ истекла — выполните вход вручную (защита от блокировки банком)'
      );
      return;
    }
    logger.info('cron', 'Плановая синхронизация Газпромбанка');
    try {
      await syncEngine.runSync({ trigger: 'cron' });
    } catch (err) {
      logger.error('cron', `Ошибка плановой синхронизации: ${err.message}`);
    }
  });

  logger.info('boot', `Планировщик активен (${config.cronSchedule}), источник: Газпромбанк`);

  const keepAliveTimer = setInterval(() => {
    void syncEngine.keepAlive().catch(() => {});
  }, 10 * 60_000);

  const shutdown = async (signal) => {
    logger.info('boot', `Получен ${signal}, сохранение сессии и корректная остановка...`);
    task.stop();
    clearInterval(hbTimer);
    clearInterval(keepAliveTimer);
    otpQueue.cancel('Остановка сервиса');
    await syncEngine.shutdown().catch(() => {});
    webServer.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 2500);
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}

main().catch((err) => {
  process.stderr.write(`[FATAL] ${err?.message || err}\n`);
  process.exit(1);
});
