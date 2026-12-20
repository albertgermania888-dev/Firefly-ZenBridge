import { useEffect, useState } from 'react';
import {
  BookOpen,
  Download,
  FolderGit2,
  LayoutDashboard,
  Monitor,
  Scale,
  SlidersHorizontal,
} from 'lucide-react';
import { AddonUiPreviewView } from './components/AddonUiPreviewView';
import { ConfigBuilderView } from './components/ConfigBuilderView';
import { DocsView } from './components/DocsView';
import { LocalNormalizerView } from './components/LocalNormalizerView';
import { OverviewView } from './components/OverviewView';
import { RepoExplorerView } from './components/RepoExplorerView';
import type { RepoTreeResponse, TabId } from './types';

const NAV_ITEMS: Array<{ id: TabId; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Обзор', icon: LayoutDashboard },
  { id: 'addon-ui', label: 'Веб-UI аддона', icon: Monitor },
  { id: 'normalizer', label: 'Нормализатор', icon: Scale },
  { id: 'repo', label: 'Файлы Add-on', icon: FolderGit2 },
  { id: 'config', label: 'Конфигуратор', icon: SlidersHorizontal },
  { id: 'docs', label: 'README', icon: BookOpen },
];

const BREADCRUMBS: Record<TabId, string> = {
  overview: 'Автономная архитектура',
  'addon-ui': 'Веб-страница подключения ГПБ',
  normalizer: 'Локальная нормализация',
  repo: 'Структура репозитория',
  config: 'Конфигурация HA / Docker',
  docs: 'Документация запуска',
};

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('overview');
  const [tree, setTree] = useState<RepoTreeResponse | null>(null);
  const [selectedFile, setSelectedFile] = useState<string>('firefly_zenbridge/config.yaml');

  useEffect(() => {
    fetch('/api/repo/tree')
      .then((res) => res.json())
      .then((data: RepoTreeResponse) => setTree(data))
      .catch(() => setTree(null));
  }, []);

  const handleOpenFile = (filePath: string) => {
    setSelectedFile(filePath);
    setActiveTab('repo');
  };

  return (
    <div className="min-h-screen bg-[#F6F7F9] text-[#0F172A] flex flex-col lg:flex-row">
      <aside className="w-full lg:w-[248px] shrink-0 border-b lg:border-b-0 lg:border-r border-slate-200 bg-white flex flex-col">
        <div className="px-5 py-5 border-b border-slate-100">
          <div className="text-base font-semibold tracking-tight text-slate-900 whitespace-nowrap">
            Firefly ZenBridge
          </div>
          <p className="mt-0.5 text-xs text-slate-500">Автономный Add-on · ГПБ</p>
        </div>

        <nav className="flex lg:flex-col gap-1 p-3 overflow-x-auto" aria-label="Разделы">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`inline-flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-[#F0FDFA] text-[#0F766E]'
                    : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="hidden lg:block mt-auto p-5 border-t border-slate-100 text-xs text-slate-500 space-y-1">
          <p className="font-medium text-slate-700">Изолированный контур</p>
          <p className="font-mono text-[11px]">AES-256-GCM · Ingress :8099</p>
          <p className="pt-2 text-[11px] text-slate-400">
            Только ГПБ ↔ Firefly III
          </p>
        </div>
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        <header className="flex items-center justify-between gap-4 border-b border-slate-200 bg-white px-6 py-3.5">
          <div className="text-sm text-slate-500 truncate">
            <span className="text-slate-400">firefly_zenbridge /</span>{' '}
            <span className="font-medium text-slate-900">{BREADCRUMBS[activeTab]}</span>
          </div>

          <a
            href="/api/repo/download"
            className="inline-flex items-center gap-2 rounded-lg bg-[#0F766E] px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-[#0D5E58] whitespace-nowrap shrink-0"
          >
            <Download className="h-3.5 w-3.5" />
            Скачать Add-on (.zip)
          </a>
        </header>

        <main className="flex-1 px-6 py-8 max-w-[1200px] w-full mx-auto">
          {activeTab === 'overview' && (
            <OverviewView
              tree={tree}
              onNavigate={setActiveTab}
              onOpenFile={handleOpenFile}
            />
          )}
          {activeTab === 'addon-ui' && (
            <AddonUiPreviewView onOpenFile={handleOpenFile} />
          )}
          {activeTab === 'normalizer' && <LocalNormalizerView />}
          {activeTab === 'repo' && (
            <RepoExplorerView tree={tree} initialFilePath={selectedFile} />
          )}
          {activeTab === 'config' && <ConfigBuilderView />}
          {activeTab === 'docs' && <DocsView />}
        </main>
      </div>
    </div>
  );
}
