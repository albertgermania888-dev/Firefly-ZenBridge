import { useEffect, useState } from 'react';
import { Check, Copy, FileCode2, Search } from 'lucide-react';
import type { RepoFileEntry, RepoTreeResponse } from '../types';

interface RepoExplorerViewProps {
  tree: RepoTreeResponse | null;
  initialFilePath?: string;
}

export function RepoExplorerView({ tree, initialFilePath }: RepoExplorerViewProps) {
  const [selectedPath, setSelectedPath] = useState<string>(
    initialFilePath || 'firefly_zenbridge/config.yaml'
  );
  const [fileContent, setFileContent] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string>('');
  const [query, setQuery] = useState<string>('');
  const [copied, setCopied] = useState<boolean>(false);

  useEffect(() => {
    if (initialFilePath) {
      setSelectedPath(initialFilePath);
    }
  }, [initialFilePath]);

  useEffect(() => {
    let active = true;
    const loadFile = async () => {
      setLoading(true);
      setError('');
      try {
        const res = await fetch(`/api/repo/file?path=${encodeURIComponent(selectedPath)}`);
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.error || 'Не удалось загрузить файл');
        }
        if (active) {
          setFileContent(data.content);
        }
      } catch (err) {
        if (active) {
          setError(err instanceof Error ? err.message : 'Ошибка загрузки');
          setFileContent('');
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    };
    void loadFile();
    return () => {
      active = false;
    };
  }, [selectedPath]);

  const files: RepoFileEntry[] = (tree?.files || []).filter((f) =>
    f.path.toLowerCase().includes(query.trim().toLowerCase())
  );

  const selectedMeta = tree?.files.find((f) => f.path === selectedPath);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(fileContent);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Файлы репозитория
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Живое содержимое `repository.yaml` и каталога `firefly_zenbridge/` с диска.
          </p>
        </div>
        <div className="text-xs font-mono text-slate-500 tabular-nums">
          {tree ? `${tree.totalFiles} файлов · ${tree.totalLines} строк` : 'Загрузка...'}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-[320px_1fr] rounded-xl border border-slate-200 bg-white overflow-hidden min-h-[620px]">
        {/* File List Sidebar */}
        <div className="border-b lg:border-b-0 lg:border-r border-slate-200 flex flex-col bg-slate-50/50">
          <div className="p-3 border-b border-slate-200">
            <label className="relative block">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-400" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Фильтр файлов..."
                className="w-full rounded-lg border border-slate-200 bg-white py-1.5 pl-8 pr-3 text-sm text-slate-900 placeholder:text-slate-400 focus:border-[#0F766E] focus:outline-none"
              />
            </label>
          </div>

          <div className="overflow-y-auto divide-y divide-slate-100 max-h-[300px] lg:max-h-[580px]">
            {files.map((file) => {
              const active = file.path === selectedPath;
              const shortName = file.path.replace(/^firefly_zenbridge\//, '');
              return (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => setSelectedPath(file.path)}
                  className={`w-full px-3.5 py-2.5 text-left transition-colors flex items-start justify-between gap-2 ${
                    active ? 'bg-[#F0FDFA] text-[#0F766E]' : 'text-slate-700 hover:bg-white'
                  }`}
                >
                  <span className="flex items-start gap-2 min-w-0">
                    <FileCode2 className="mt-0.5 h-3.5 w-3.5 shrink-0 opacity-70" />
                    <span className="font-mono text-xs truncate">{shortName}</span>
                  </span>
                  <span className="font-mono text-[11px] text-slate-400 tabular-nums shrink-0">
                    {file.lines}L
                  </span>
                </button>
              );
            })}
            {files.length === 0 && (
              <p className="p-4 text-xs text-slate-500">Файлы по запросу не найдены.</p>
            )}
          </div>
        </div>

        {/* Code Viewer Pane */}
        <div className="flex flex-col min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-slate-200 bg-white">
            <div className="min-w-0">
              <p className="font-mono text-xs font-medium text-slate-900 truncate">
                {selectedPath}
              </p>
              <p className="text-[11px] text-slate-500 tabular-nums">
                {selectedMeta
                  ? `${selectedMeta.category} · ${selectedMeta.lines} строк · ${(selectedMeta.size / 1024).toFixed(1)} КБ`
                  : ''}
              </p>
            </div>
            <button
              type="button"
              onClick={handleCopy}
              disabled={!fileContent}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-[#0F766E]" /> : <Copy className="h-3.5 w-3.5" />}
              {copied ? 'Скопировано' : 'Копировать'}
            </button>
          </div>

          <div className="flex-1 overflow-auto bg-[#0F172A] text-slate-100 p-4 max-h-[580px]">
            {loading && <p className="font-mono text-xs text-slate-400">Загрузка содержимого...</p>}
            {!loading && error && <p className="text-sm text-rose-300">{error}</p>}
            {!loading && !error && (
              <pre className="font-mono text-xs leading-6 whitespace-pre overflow-x-auto tabular-nums">
                {fileContent}
              </pre>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
