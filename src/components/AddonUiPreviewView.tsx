import { ExternalLink } from 'lucide-react';

interface AddonUiPreviewViewProps {
  onOpenFile: (filePath: string) => void;
}

export function AddonUiPreviewView({ onOpenFile }: AddonUiPreviewViewProps) {
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Встроенная веб-страница аддона
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-3xl">
            Ниже отображается реальный автономный интерфейс из `firefly_zenbridge/src/web-ui.js`,
            который открывается внутри Home Assistant Ingress (порт 8099). В нём нет ни одного
            внешнего скрипта, шрифта или трекера.
          </p>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => onOpenFile('firefly_zenbridge/src/web-server.js')}
            className="rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            Код web-server.js
          </button>
          <a
            href="/api/addon/ui-preview"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            Открыть отдельно
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
        <div className="flex items-center justify-between px-4 py-2.5 border-b border-slate-200 bg-slate-50 text-xs text-slate-500">
          <span className="font-mono">http://127.0.0.1:8099/ (реальный предпросмотр без запущенного Chromium)</span>
          <span>CSP · X-ZenBridge-Request · AES-256-GCM</span>
        </div>
        <iframe
          src="/api/addon/ui-preview"
          title="Предпросмотр веб-страницы аддона Firefly ZenBridge"
          sandbox="allow-scripts"
          className="w-full h-[760px] border-0 bg-[#f6f7f9]"
        />
      </div>

      <p className="text-xs text-slate-500">
        В режиме предпросмотра кнопки действий и сохранения не подключены к живому контейнеру
        Chromium — при запуске внутри Home Assistant или Docker Compose страница автоматически
        общается с защищённым локальным API аддона.
      </p>
    </div>
  );
}
