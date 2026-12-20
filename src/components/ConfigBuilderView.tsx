import { useMemo, useState } from 'react';
import { Check, Copy } from 'lucide-react';

type PreviewFormat = 'options' | 'env';

export function ConfigBuilderView() {
  const [fireflyUrl, setFireflyUrl] = useState('http://homeassistant.local:8080');
  const [cronSchedule, setCronSchedule] = useState('15 */4 * * *');
  const [lookbackDays, setLookbackDays] = useState(14);
  const [otpTimeoutSeconds, setOtpTimeoutSeconds] = useState(180);
  const [logLevel, setLogLevel] = useState<'debug' | 'info' | 'warn' | 'error'>('info');
  const [saveDebugScreenshots, setSaveDebugScreenshots] = useState(true);
  const [autoCreateAccounts, setAutoCreateAccounts] = useState(true);
  const [enableZenPlugins, setEnableZenPlugins] = useState(false);
  const [format, setFormat] = useState<PreviewFormat>('options');
  const [copied, setCopied] = useState(false);

  const generated = useMemo(() => {
    if (format === 'options') {
      return JSON.stringify(
        {
          firefly_url: fireflyUrl,
          firefly_token: 'SET_IN_ADDON_WEB_UI_OR_HA',
          cron_schedule: cronSchedule,
          lookback_days: lookbackDays,
          otp_timeout_seconds: otpTimeoutSeconds,
          log_level: logLevel,
          save_debug_screenshots: saveDebugScreenshots,
          auto_create_discovered_accounts: autoCreateAccounts,
          enable_zenplugins: enableZenPlugins,
          account_currency: 'RUB',
          headless: true,
        },
        null,
        2
      );
    }

    return [
      `FIREFLY_URL="${fireflyUrl}"`,
      `FIREFLY_TOKEN="SET_IN_LOCAL_ENV"`,
      `CRON_SCHEDULE="${cronSchedule}"`,
      `LOOKBACK_DAYS="${lookbackDays}"`,
      `OTP_TIMEOUT_SECONDS="${otpTimeoutSeconds}"`,
      `LOG_LEVEL="${logLevel}"`,
      `SAVE_DEBUG_SCREENSHOTS="${saveDebugScreenshots}"`,
      `AUTO_CREATE_DISCOVERED_ACCOUNTS="${autoCreateAccounts}"`,
      `ENABLE_ZENPLUGINS="${enableZenPlugins}"`,
      `ACCOUNT_CURRENCY="RUB"`,
      `HEADLESS="true"`,
    ].join('\n');
  }, [
    autoCreateAccounts,
    cronSchedule,
    enableZenPlugins,
    fireflyUrl,
    format,
    logLevel,
    lookbackDays,
    otpTimeoutSeconds,
    saveDebugScreenshots,
  ]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(generated);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
          Конфигуратор Home Assistant и Docker
        </h1>
        <p className="mt-1 text-sm text-slate-600 max-w-3xl">
          Названия счетов больше не ограничены жёстким списком: все карты и счета Газпромбанка
          автоматически обнаруживаются и выбираются прямо на веб-странице аддона (`account_mappings`
          в `/data/local-config.json`). Токен Firefly III шифруется в `/data/vault.enc`.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[1.05fr_0.95fr]">
        <div className="rounded-xl border border-slate-200 bg-white p-6 space-y-5">
          <label className="block space-y-1.5 text-sm">
            <span className="font-medium text-slate-700">URL Firefly III (в локальной сети)</span>
            <input
              type="url"
              value={fireflyUrl}
              onChange={(e) => setFireflyUrl(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-[#0F766E] focus:outline-none"
            />
          </label>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <label className="space-y-1.5 text-sm">
              <span className="font-medium text-slate-700">Расписание cron</span>
              <input
                type="text"
                value={cronSchedule}
                onChange={(e) => setCronSchedule(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-[#0F766E] focus:outline-none"
              />
            </label>
            <label className="space-y-1.5 text-sm">
              <span className="font-medium text-slate-700">Глубина (дней)</span>
              <input
                type="number"
                min={1}
                max={365}
                value={lookbackDays}
                onChange={(e) => setLookbackDays(Math.max(1, Number(e.target.value) || 14))}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 tabular-nums focus:border-[#0F766E] focus:outline-none"
              />
            </label>
            <label className="space-y-1.5 text-sm">
              <span className="font-medium text-slate-700">Таймаут OTP (сек)</span>
              <input
                type="number"
                min={30}
                max={900}
                value={otpTimeoutSeconds}
                onChange={(e) => setOtpTimeoutSeconds(Math.max(30, Number(e.target.value) || 180))}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 tabular-nums focus:border-[#0F766E] focus:outline-none"
              />
            </label>
          </div>

          <div className="space-y-3 pt-3 border-t border-slate-100 text-sm">
            <label className="flex items-center gap-2 cursor-pointer text-slate-700">
              <input
                type="checkbox"
                checked={autoCreateAccounts}
                onChange={(e) => setAutoCreateAccounts(e.target.checked)}
                className="accent-[#0F766E]"
              />
              Автоматически предлагать и создавать все выбранные счета в Firefly III
            </label>
            <label className="flex items-center gap-2 cursor-pointer text-slate-700">
              <input
                type="checkbox"
                checked={saveDebugScreenshots}
                onChange={(e) => setSaveDebugScreenshots(e.target.checked)}
                className="accent-[#0F766E]"
              />
              Локальные скриншоты Chromium (/data/debug/gpb_latest.png)
            </label>
            <label className="flex items-center gap-2 cursor-pointer text-slate-700">
              <input
                type="checkbox"
                checked={enableZenPlugins}
                onChange={(e) => setEnableZenPlugins(e.target.checked)}
                className="accent-[#0F766E]"
              />
              Пробовать ZenPlugins перед Playwright
            </label>
            <label className="flex items-center gap-2 text-slate-700 pt-1">
              <span>Уровень логов:</span>
              <select
                value={logLevel}
                onChange={(e) => setLogLevel(e.target.value as 'debug' | 'info' | 'warn' | 'error')}
                className="rounded border border-slate-300 bg-white px-2 py-1 text-xs font-mono"
              >
                <option value="debug">debug</option>
                <option value="info">info</option>
                <option value="warn">warn</option>
                <option value="error">error</option>
              </select>
            </label>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white overflow-hidden flex flex-col">
          <div className="flex items-center justify-between gap-2 px-4 py-3 border-b border-slate-200">
            <div className="inline-flex items-center gap-1 rounded-lg bg-slate-100 p-1">
              <button
                type="button"
                onClick={() => setFormat('options')}
                className={`rounded-md px-3 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  format === 'options' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600'
                }`}
              >
                options.json
              </button>
              <button
                type="button"
                onClick={() => setFormat('env')}
                className={`rounded-md px-3 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  format === 'env' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600'
                }`}
              >
                .env (Docker)
              </button>
            </div>
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-[#0F766E]" /> : <Copy className="h-3.5 w-3.5" />}
              {copied ? 'Скопировано' : 'Копировать'}
            </button>
          </div>
          <pre className="flex-1 bg-slate-950 p-4 font-mono text-xs leading-6 text-slate-100 overflow-x-auto">
            {generated}
          </pre>
        </div>
      </div>
    </div>
  );
}
