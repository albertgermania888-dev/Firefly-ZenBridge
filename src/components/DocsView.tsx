import { useEffect, useState } from 'react';
import { Check, Copy } from 'lucide-react';

export function DocsView() {
  const [content, setContent] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(true);
  const [copied, setCopied] = useState<boolean>(false);

  useEffect(() => {
    fetch('/api/repo/file?path=firefly_zenbridge%2FREADME.md')
      .then((res) => res.json())
      .then((data) => {
        setContent(data.content || '');
      })
      .catch(() => {
        setContent('Не удалось загрузить README.md.');
      })
      .finally(() => setLoading(false));
  }, []);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Документация и эксплуатация
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Полный текст `firefly_zenbridge/README.md`: сборка, вход в Газпромбанк через
            веб-страницу аддона, защита данных, бэкап `/data/` и диагностика API.
          </p>
        </div>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
        >
          {copied ? <Check className="h-3.5 w-3.5 text-[#0F766E]" /> : <Copy className="h-3.5 w-3.5" />}
          {copied ? 'Скопировано' : 'Копировать Markdown'}
        </button>
      </div>

      <article className="rounded-xl border border-slate-200 bg-white p-6">
        {loading ? (
          <p className="text-sm text-slate-500">Загрузка README.md...</p>
        ) : (
          <pre className="whitespace-pre-wrap break-words font-sans text-sm leading-7 text-slate-800">
            {content}
          </pre>
        )}
      </article>
    </div>
  );
}
