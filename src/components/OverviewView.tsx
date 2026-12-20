import { ArrowRight, Download } from 'lucide-react';
import { BANK_ROADMAP } from '../data/samples';
import type { RepoTreeResponse, TabId } from '../types';

interface OverviewViewProps {
  tree: RepoTreeResponse | null;
  onNavigate: (tab: TabId) => void;
  onOpenFile: (filePath: string) => void;
}

const SECURITY_GUARDS = [
  {
    title: 'Никаких облаков и 3-х лиц',
    detail: 'Gemini API и Telegram полностью удалены. В Chromium включён сетевой фильтр: разрешены только HTTPS-запросы к *.gpb.ru и *.gazprombank.ru.',
  },
  {
    title: 'Шифрование AES-256-GCM',
    detail: 'Токен Firefly III шифруется локально в /data/vault.enc с мастер-ключом /data/.master.key (права 0600) и никогда не возвращается в браузер.',
  },
  {
    title: 'Home Assistant Ingress',
    detail: 'Веб-страница аддона (порт 8099) полностью офлайн, защищена строгой CSP, CSRF-заголовком и IP-фильтром Supervisor Ingress.',
  },
  {
    title: 'Память-only OTP и маскировка логов',
    detail: 'Телефон и SMS/Push-коды передаются напрямую в форму банка из оперативной памяти. В логах скрываются токены, карты, телефоны и коды.',
  },
];

export function OverviewView({ tree, onNavigate, onOpenFile }: OverviewViewProps) {
  const totalKb = tree ? (tree.totalBytes / 1024).toFixed(1) : '—';

  return (
    <div className="space-y-8">
      {/* Hero Summary */}
      <section className="flex flex-col gap-6 lg:flex-row lg:items-end lg:justify-between">
        <div className="max-w-2xl space-y-2">
          <p className="text-xs font-medium text-slate-500">
            Версия 2.2 · Home Assistant Ingress · Выгрузка отладки · Без Gemini API и Telegram
          </p>
          <h1 className="text-3xl font-semibold tracking-tight text-slate-900 [text-wrap:balance]">
            Автономный мост Газпромбанк → Firefly III
          </h1>
          <p className="text-sm leading-relaxed text-slate-600">
            После входа в Газпромбанк аддон автоматически находит все карты, текущие и
            накопительные счета, вклады и кредитные карты, предлагает выбрать и переименовать их для
            Firefly III, корректно учитывает переводы между любыми из них и позволяет скачать
            обезличенный пакет отладки (JSON, HTML, PNG, логи).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('addon-ui')}
            className="inline-flex items-center gap-2 rounded-lg bg-[#0F766E] px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-[#0D5E58] whitespace-nowrap shrink-0"
          >
            Веб-страница аддона
            <ArrowRight className="h-4 w-4" />
          </button>
          <a
            href="/api/repo/download"
            className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2.5 text-sm font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <Download className="h-4 w-4" />
            Архив Add-on
          </a>
        </div>
      </section>

      {/* Metrics Strip */}
      <section className="grid grid-cols-2 border border-slate-200 bg-white lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 rounded-xl">
        <div className="p-5">
          <p className="text-xs text-slate-500">Этап 1 (активен)</p>
          <p className="mt-1 text-xl font-semibold text-slate-900">Газпромбанк</p>
          <p className="mt-1 text-xs text-slate-500">Все карты, счета, вклады</p>
        </div>
        <div className="p-5">
          <p className="text-xs text-slate-500">Веб-интерфейс аддона</p>
          <p className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums">
            Ingress :8099
          </p>
          <p className="mt-1 text-xs text-slate-500">100% офлайн HTML/JS</p>
        </div>
        <div className="p-5">
          <p className="text-xs text-slate-500">Хранение секретов</p>
          <p className="mt-1 font-mono text-xl font-semibold text-slate-900">AES-256-GCM</p>
          <p className="mt-1 text-xs text-slate-500">/data/vault.enc (0600)</p>
        </div>
        <div className="p-5">
          <p className="text-xs text-slate-500">Файлов репозитория</p>
          <p className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums">
            {tree ? tree.totalFiles : '—'}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {tree ? `${tree.totalLines} строк · ${totalKb} КБ` : 'Загрузка...'}
          </p>
        </div>
      </section>

      {/* Isolated Architecture Diagram */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <div className="flex flex-wrap items-baseline justify-between gap-2 pb-5 border-b border-slate-100">
          <h2 className="text-base font-semibold text-slate-900">Изолированный контур данных</h2>
          <span className="text-xs text-slate-500">
            Ни одного запроса в облака, мессенджеры или рекламные/аналитические домены
          </span>
        </div>

        <div className="mt-6 overflow-x-auto">
          <svg
            viewBox="0 0 920 156"
            className="w-full min-w-[720px] h-auto"
            role="img"
            aria-label="Схема локального контура Firefly ZenBridge"
          >
            <line x1="202" y1="68" x2="238" y2="68" stroke="#94A3B8" strokeWidth="1.5" />
            <polygon points="238,68 231,64 231,72" fill="#94A3B8" />
            <line x1="448" y1="68" x2="484" y2="68" stroke="#94A3B8" strokeWidth="1.5" />
            <polygon points="484,68 477,64 477,72" fill="#94A3B8" />
            <line x1="682" y1="68" x2="718" y2="68" stroke="#94A3B8" strokeWidth="1.5" />
            <polygon points="718,68 711,64 711,72" fill="#94A3B8" />

            <rect x="4" y="16" width="198" height="104" rx="8" fill="#F8FAFC" stroke="#CBD5E1" strokeWidth="1" />
            <text x="18" y="40" fill="#0F766E" fontSize="11" fontWeight="600" fontFamily="Plus Jakarta Sans, sans-serif">
              01. Вход в браузер
            </text>
            <text x="18" y="62" fill="#0F172A" fontSize="13" fontWeight="600" fontFamily="DM Sans, sans-serif">
              HA Ingress :8099
            </text>
            <text x="18" y="82" fill="#475569" fontSize="11" fontFamily="DM Sans, sans-serif">
              Телефон и OTP в памяти
            </text>
            <text x="18" y="99" fill="#475569" fontSize="11" fontFamily="DM Sans, sans-serif">
              CSP · CSRF · IP-фильтр
            </text>

            <rect x="242" y="16" width="206" height="104" rx="8" fill="#F0FDFA" stroke="#0F766E" strokeWidth="1.2" />
            <text x="256" y="40" fill="#0F766E" fontSize="11" fontWeight="600" fontFamily="Plus Jakarta Sans, sans-serif">
              02. Канал к банку
            </text>
            <text x="256" y="62" fill="#0F172A" fontSize="13" fontWeight="600" fontFamily="DM Sans, sans-serif">
              Playwright + Chromium
            </text>
            <text x="256" y="82" fill="#115E59" fontSize="11" fontFamily="DM Sans, sans-serif">
              Только *.gpb.ru / *.gazprombank.ru
            </text>
            <text x="256" y="99" fill="#115E59" fontSize="11" fontFamily="DM Sans, sans-serif">
              НУЦ Минцифры · профиль 0700
            </text>

            <rect x="488" y="16" width="194" height="104" rx="8" fill="#F8FAFC" stroke="#CBD5E1" strokeWidth="1" />
            <text x="502" y="40" fill="#0F766E" fontSize="11" fontWeight="600" fontFamily="Plus Jakarta Sans, sans-serif">
              03. Локальный движок
            </text>
            <text x="502" y="62" fill="#0F172A" fontSize="13" fontWeight="600" fontFamily="DM Sans, sans-serif">
              normalizer.js
            </text>
            <text x="502" y="82" fill="#475569" fontSize="11" fontFamily="DM Sans, sans-serif">
              Склейка transfer 1-к-1
            </text>
            <text x="502" y="99" fill="#475569" fontSize="11" fontFamily="DM Sans, sans-serif">
              Категории · SHA-256 id
            </text>

            <rect x="722" y="16" width="192" height="104" rx="8" fill="#F8FAFC" stroke="#CBD5E1" strokeWidth="1" />
            <text x="736" y="40" fill="#0F766E" fontSize="11" fontWeight="600" fontFamily="Plus Jakarta Sans, sans-serif">
              04. Локальный учёт
            </text>
            <text x="736" y="62" fill="#0F172A" fontSize="13" fontWeight="600" fontFamily="DM Sans, sans-serif">
              Firefly III REST v1
            </text>
            <text x="736" y="82" fill="#475569" fontSize="11" fontFamily="DM Sans, sans-serif">
              Токен в /data/vault.enc
            </text>
            <text x="736" y="99" fill="#475569" fontSize="11" fontFamily="DM Sans, sans-serif">
              Без дублей (external_id)
            </text>

            <text x="4" y="142" fill="#64748B" fontSize="11" fontFamily="JetBrains Mono, monospace">
              Все данные хранятся исключительно в /data/ (права 0700 / 0600) и попадают в зашифрованный бэкап Home Assistant.
            </text>
          </svg>
        </div>
      </section>

      {/* Bank Rollout Roadmap */}
      <section className="rounded-xl border border-slate-200 bg-white overflow-hidden">
        <div className="flex flex-wrap items-baseline justify-between gap-2 px-6 py-4 border-b border-slate-200">
          <h2 className="text-base font-semibold text-slate-900">План подключения банков</h2>
          <button
            type="button"
            onClick={() => onOpenFile('firefly_zenbridge/src/parsers/gpb-playwright.js')}
            className="text-xs font-medium text-[#0F766E] hover:underline whitespace-nowrap shrink-0"
          >
            Открыть парсер ГПБ
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 text-xs font-medium text-slate-500 border-b border-slate-200">
              <tr>
                <th className="px-6 py-3">Банк / источник</th>
                <th className="px-4 py-3">Счета</th>
                <th className="px-4 py-3">Сетевой allowlist</th>
                <th className="px-6 py-3 text-right">Статус</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {BANK_ROADMAP.map((item) => (
                <tr key={item.id} className="hover:bg-slate-50/70 transition-colors">
                  <td className="px-6 py-3.5 font-medium text-slate-900 whitespace-nowrap">
                    {item.name}
                  </td>
                  <td className="px-4 py-3.5 text-slate-600">{item.accounts}</td>
                  <td className="px-4 py-3.5 font-mono text-xs text-slate-500 whitespace-nowrap">
                    {item.domainAllowlist}
                  </td>
                  <td
                    className={`px-6 py-3.5 text-right text-xs font-medium whitespace-nowrap ${
                      item.stage.startsWith('Активен') ? 'text-[#0F766E]' : 'text-slate-400'
                    }`}
                  >
                    {item.stage}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Security Guards */}
      <section className="grid grid-cols-1 gap-6 md:grid-cols-2">
        {SECURITY_GUARDS.map((guard) => (
          <div key={guard.title} className="border-t border-slate-300 pt-4">
            <h3 className="text-sm font-semibold text-slate-900">{guard.title}</h3>
            <p className="mt-1.5 text-sm leading-relaxed text-slate-600">{guard.detail}</p>
          </div>
        ))}
      </section>
    </div>
  );
}
