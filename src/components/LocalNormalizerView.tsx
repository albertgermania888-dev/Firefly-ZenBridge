import { useState } from 'react';
import { Play, RotateCcw } from 'lucide-react';
import {
  GPB_DISCOVERED_SAMPLE_ACCOUNTS,
  GPB_OWNED_ACCOUNTS,
  GPB_SAMPLE_OPERATIONS,
} from '../data/samples';
import type { NormalizeResponse } from '../types';

const TYPE_LABELS: Record<string, string> = {
  transfer: 'Перевод',
  withdrawal: 'Расход',
  deposit: 'Доход',
};

export function LocalNormalizerView() {
  const [rawJson, setRawJson] = useState<string>(
    JSON.stringify(GPB_SAMPLE_OPERATIONS, null, 2)
  );
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string>('');
  const [result, setResult] = useState<NormalizeResponse | null>(null);

  const handleRun = async () => {
    setError('');
    setLoading(true);
    try {
      const parsed = JSON.parse(rawJson);
      if (!Array.isArray(parsed)) {
        throw new Error('Ожидается JSON-массив сырых операций.');
      }
      const res = await fetch('/api/normalize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          rawTransactions: parsed,
          ownedAccounts: GPB_OWNED_ACCOUNTS,
          accountAliases: GPB_DISCOVERED_SAMPLE_ACCOUNTS,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      setResult(data as NormalizeResponse);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ошибка локальной нормализации');
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
          Локальный нормализатор (без облака)
        </h1>
        <p className="mt-1 text-sm text-slate-600 max-w-3xl">
          Проверьте реальный движок из `firefly_zenbridge/src/normalizer.js`: очистка префиксов,
          категоризация по правилам и учёт переводов между любыми своими картами и счетами (попарно
          в окне 48 ч и по номеру `*XXXX` при односторонней выгрузке).
        </p>
      </div>

      <section className="rounded-xl border border-slate-200 bg-white overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-slate-200">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Пример выписки по 4 продуктам ГПБ</h2>
            <p className="text-xs text-slate-500">
              Мир •• 4821, Накопительный •• 8841, Кредитная •• 1024 и Вклад •• 3310 (включая односторонний перевод)
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setRawJson(JSON.stringify(GPB_SAMPLE_OPERATIONS, null, 2));
                setError('');
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Сбросить пример
            </button>
            <button
              type="button"
              onClick={handleRun}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#0F766E] px-4 py-2 text-xs font-medium text-white hover:bg-[#0D5E58] disabled:opacity-60 whitespace-nowrap shrink-0"
            >
              <Play className="h-3.5 w-3.5" />
              {loading ? 'Обработка...' : 'Обработать локально'}
            </button>
          </div>
        </div>
        <textarea
          value={rawJson}
          onChange={(e) => setRawJson(e.target.value)}
          spellCheck={false}
          rows={12}
          aria-label="JSON операций Газпромбанка"
          className="w-full bg-slate-950 p-4 font-mono text-xs leading-5 text-slate-100 focus:outline-none"
        />
      </section>

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          {error}
        </div>
      )}

      {result && (
        <section className="rounded-xl border border-slate-200 bg-white overflow-hidden">
          <div className="flex flex-wrap items-baseline justify-between gap-2 px-5 py-4 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">
              Итог для Firefly III REST API v1
            </h2>
            <p className="text-xs text-slate-600 tabular-nums">
              {result.preparedCount} сырых · {result.operations.length} итоговых ·{' '}
              {result.transferMatchesCount} склеено попарно ·{' '}
              {result.singleLegTransfersCount || 0} по номеру счёта
            </p>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 text-xs font-medium text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="px-5 py-3">Дата</th>
                  <th className="px-3 py-3">Тип</th>
                  <th className="px-3 py-3">Маршрут / Описание</th>
                  <th className="px-3 py-3">Категория</th>
                  <th className="px-3 py-3 text-right">Сумма</th>
                  <th className="px-5 py-3">external_id</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {result.operations.map((op) => (
                  <tr key={op.externalId} className="hover:bg-slate-50/70">
                    <td className="px-5 py-3 font-mono text-xs text-slate-600 whitespace-nowrap tabular-nums">
                      {op.date.slice(0, 10)}
                    </td>
                    <td
                      className={`px-3 py-3 text-xs font-medium whitespace-nowrap ${
                        op.type === 'transfer'
                          ? 'text-[#0F766E]'
                          : op.type === 'deposit'
                          ? 'text-emerald-700'
                          : 'text-slate-700'
                      }`}
                    >
                      {TYPE_LABELS[op.type] || op.type}
                    </td>
                    <td className="px-3 py-3">
                      <p className="font-medium text-slate-900">{op.description}</p>
                      <p className="text-xs text-slate-500">
                        {op.sourceAccount} → {op.destinationAccount}
                        {op.mergedFromIds.length > 1 ? ` · склеено ${op.mergedFromIds.length}` : ''}
                      </p>
                    </td>
                    <td className="px-3 py-3 text-slate-700 whitespace-nowrap">{op.category}</td>
                    <td className="px-3 py-3 text-right font-mono text-sm font-medium text-slate-900 whitespace-nowrap tabular-nums">
                      {op.amount.toLocaleString('ru-RU', { minimumFractionDigits: 2 })} {op.currency}
                    </td>
                    <td className="px-5 py-3 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                      {op.externalId}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
