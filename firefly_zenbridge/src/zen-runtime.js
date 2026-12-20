import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import vm from 'node:vm';
import esbuild from 'esbuild';

const execFileAsync = promisify(execFile);

// Возможные пути плагина Газпромбанка в ZenPlugins (проверяются динамически).
// Примечание: в актуальной ветке master github.com/zenmoney/ZenPlugins
// gazprombank (companyId 4417) упоминается в description.json, но активный
// каталог src/plugins/gazprombank отсутствует — поэтому основным транспортом служит Playwright.
const PLUGIN_CANDIDATES = {
  gazprombank: [
    'src/plugins/gazprombank',
    'src/plugins/gpb',
    'src/plugins/gazprombank-ru',
  ],
};

const ALLOWED_OUTBOUND_SUFFIXES = ['.gazprombank.ru', '.gpb.ru'];

function isAllowedUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:') return false;
  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host === '169.254.169.254' ||
    host.startsWith('10.') ||
    host.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host)
  ) {
    return false;
  }
  return ALLOWED_OUTBOUND_SUFFIXES.some((suffix) => host === suffix.slice(1) || host.endsWith(suffix));
}

export class ZenPluginRuntime {
  constructor({ config, logger, otpQueue }) {
    this.config = config;
    this.logger = logger;
    this.otpQueue = otpQueue;
  }

  inspectRepo(sourceId = 'gazprombank') {
    const repoDir = this.config.zenDir;
    const pluginsRoot = path.join(repoDir, 'src', 'plugins');
    const exists = fs.existsSync(pluginsRoot);
    let availablePlugins = [];
    let matchedDir = null;

    if (exists) {
      try {
        availablePlugins = fs
          .readdirSync(pluginsRoot, { withFileTypes: true })
          .filter((d) => d.isDirectory())
          .map((d) => d.name)
          .sort();
      } catch {
        availablePlugins = [];
      }

      const exact = availablePlugins.find((name) =>
        /^(gazprombank|gpb)/i.test(name)
      );
      if (exact) {
        matchedDir = `src/plugins/${exact}`;
      }
    }

    return {
      enabled: Boolean(this.config.enableZenPlugins),
      repoPresent: fs.existsSync(path.join(repoDir, '.git')),
      pluginsRootExists: exists,
      pluginsCount: availablePlugins.length,
      gazprombankPluginFound: Boolean(matchedDir),
      matchedDir,
      entryPath: this.getPluginEntry(sourceId),
    };
  }

  async ensureRepoSynced() {
    if (!this.config.enableZenPlugins) return false;
    const repoDir = this.config.zenDir;

    try {
      if (!fs.existsSync(path.join(repoDir, '.git'))) {
        this.logger.info('zen', `Клонирование ZenPlugins (${this.config.zenPluginsBranch})`);
        await execFileAsync(
          'git',
          [
            'clone',
            '--depth',
            '1',
            '--branch',
            this.config.zenPluginsBranch,
            this.config.zenPluginsRepo,
            repoDir,
          ],
          { timeout: 120000 }
        );
      } else {
        this.logger.debug('zen', 'Обновление ZenPlugins (git pull --ff-only)');
        await execFileAsync('git', ['-C', repoDir, 'pull', '--ff-only'], { timeout: 60000 });
      }
      const status = this.inspectRepo('gazprombank');
      if (!status.gazprombankPluginFound) {
        this.logger.warn(
          'zen',
          `В клонированном ZenPlugins (папок плагинов: ${status.pluginsCount}) нет реализации gazprombank — используется Playwright`
        );
      }
      return true;
    } catch (err) {
      this.logger.warn('zen', `Не удалось синхронизировать ZenPlugins: ${err.message}`);
      return fs.existsSync(path.join(repoDir, 'src', 'plugins'));
    }
  }

  getPluginEntry(sourceId) {
    const candidates = PLUGIN_CANDIDATES[sourceId] || [];
    for (const rel of candidates) {
      const pluginDir = path.resolve(this.config.zenDir, rel);
      if (!pluginDir.startsWith(this.config.zenDir + path.sep)) continue;
      for (const file of ['index.ts', 'index.js']) {
        const full = path.join(pluginDir, file);
        if (fs.existsSync(full)) return full;
      }
    }
    return null;
  }

  loadStorage(sourceId) {
    const filePath = path.join(this.config.zenStorageDir, `${sourceId}.json`);
    if (!fs.existsSync(filePath)) return {};
    try {
      return JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } catch {
      return {};
    }
  }

  saveStorage(sourceId, data) {
    const filePath = path.join(this.config.zenStorageDir, `${sourceId}.json`);
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2), { mode: 0o600 });
  }

  async runPlugin(sourceId, { preferences = {}, fromDate }) {
    const entryPath = this.getPluginEntry(sourceId);
    if (!entryPath) {
      return {
        supported: false,
        reason: `В репозитории ZenPlugins отсутствует активный каталог src/plugins/${sourceId}`,
      };
    }

    this.logger.info('zen', `Сборка плагина ${sourceId} через esbuild`);
    const bundleResult = await esbuild.build({
      entryPoints: [entryPath],
      bundle: true,
      format: 'cjs',
      platform: 'neutral',
      target: ['es2020'],
      write: false,
      logLevel: 'silent',
    });

    const compiledCode = bundleResult.outputFiles?.[0]?.text;
    if (!compiledCode) {
      throw new Error(`esbuild вернул пустой бандл для ${sourceId}`);
    }

    const storage = this.loadStorage(sourceId);
    const collectedAccounts = [];
    const collectedTransactions = [];

    const zenMoneyShim = {
      isAccountSkipped: () => false,
      getPreferences: () => ({ ...preferences }),
      getData: (key, defaultValue) => (key in storage ? storage[key] : defaultValue),
      setData: (key, value) => {
        storage[key] = value;
      },
      clearData: () => {
        for (const k of Object.keys(storage)) delete storage[k];
      },
      saveData: () => {
        this.saveStorage(sourceId, storage);
      },
      addAccount: (acc) => {
        if (acc) collectedAccounts.push(acc);
      },
      addTransaction: (tx) => {
        if (tx) collectedTransactions.push(tx);
      },
      readLine: async (promptText) =>
        this.otpQueue.requestCode({
          source: sourceId,
          prompt: String(promptText || 'Введите код подтверждения'),
        }),
      getLevel: () => 2,
      locale: 'ru',
      features: { j2v8Date: false, binaryResponseBody: true },
    };

    const safeFetch = async (url, init = {}) => {
      if (!isAllowedUrl(url)) {
        throw new Error(`Заблокирован запрос вне allowlist Газпромбанка: ${url}`);
      }
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 25000);
      try {
        return await fetch(url, {
          ...init,
          signal: controller.signal,
        });
      } finally {
        clearTimeout(timeout);
      }
    };

    const sandboxModule = { exports: {} };
    const context = vm.createContext(
      {
        module: sandboxModule,
        exports: sandboxModule.exports,
        ZenMoney: zenMoneyShim,
        fetch: safeFetch,
        URL,
        URLSearchParams,
        Headers,
        TextEncoder,
        TextDecoder,
        setTimeout,
        clearTimeout,
        console: {
          log: (...args) => this.logger.debug(`zen:${sourceId}`, args.join(' ')),
          warn: (...args) => this.logger.warn(`zen:${sourceId}`, args.join(' ')),
          error: (...args) => this.logger.error(`zen:${sourceId}`, args.join(' ')),
        },
        Date,
        Math,
        JSON,
        Promise,
      },
      {
        codeGeneration: { strings: false, wasm: false },
      }
    );

    const script = new vm.Script(compiledCode, { filename: `zen-${sourceId}.cjs` });
    script.runInContext(context, { timeout: 15000 });

    const pluginExports = sandboxModule.exports;
    if (typeof pluginExports.scrape !== 'function') {
      return { supported: false, reason: `Плагин ${sourceId} не экспортирует scrape()` };
    }

    const result = await pluginExports.scrape({
      preferences,
      fromDate: fromDate || new Date(Date.now() - this.config.lookbackDays * 86400_000),
      toDate: new Date(),
      isFirstRun: Object.keys(storage).length === 0,
    });

    zenMoneyShim.saveData();

    return {
      supported: true,
      accounts: result?.accounts || collectedAccounts,
      transactions: result?.transactions || collectedTransactions,
    };
  }
}
