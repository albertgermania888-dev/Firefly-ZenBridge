import { ZipArchive } from 'archiver';
import type { EntryData } from 'archiver';
import crypto from 'node:crypto';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { normalizeTransactionsLocally } from './firefly_zenbridge/src/normalizer.js';
import { renderAddonWebUi } from './firefly_zenbridge/src/web-ui.js';

const ROOT_DIR = process.cwd();
const ADDON_DIR = path.resolve(ROOT_DIR, 'firefly_zenbridge');
const REPO_YAML = path.resolve(ROOT_DIR, 'repository.yaml');
const PORT = Number(process.env.PORT || 3000);

interface RepoFileEntry {
  path: string;
  size: number;
  lines: number;
  category: string;
}

function classifyPath(relPath: string): string {
  if (relPath === 'repository.yaml' || relPath.endsWith('config.yaml')) return 'Home Assistant';
  if (
    relPath.endsWith('Dockerfile') ||
    relPath.endsWith('docker-compose.yml') ||
    relPath.endsWith('.env.example')
  ) {
    return 'Docker';
  }
  if (relPath.includes('/parsers/')) return 'Парсеры';
  if (relPath.endsWith('web-server.js') || relPath.endsWith('web-ui.js')) return 'Веб-интерфейс';
  if (relPath.endsWith('vault.js') || relPath.endsWith('logger.js')) return 'Безопасность';
  if (relPath.endsWith('.md')) return 'Документация';
  if (relPath.endsWith('package.json')) return 'Манифест';
  return 'Ядро';
}

function walkAddonFiles(dir: string, acc: RepoFileEntry[]): void {
  if (!fs.existsSync(dir)) return;
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === 'data') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkAddonFiles(full, acc);
    } else if (entry.isFile()) {
      const rel = path.relative(ROOT_DIR, full).split(path.sep).join('/');
      const content = fs.readFileSync(full, 'utf8');
      acc.push({
        path: rel,
        size: Buffer.byteLength(content, 'utf8'),
        lines: content.split('\n').length,
        category: classifyPath(rel),
      });
    }
  }
}

function collectRepoTree(): RepoFileEntry[] {
  const files: RepoFileEntry[] = [];
  if (fs.existsSync(REPO_YAML)) {
    const content = fs.readFileSync(REPO_YAML, 'utf8');
    files.push({
      path: 'repository.yaml',
      size: Buffer.byteLength(content, 'utf8'),
      lines: content.split('\n').length,
      category: 'Home Assistant',
    });
  }
  walkAddonFiles(ADDON_DIR, files);
  return files;
}

function resolveAllowedRepoFile(rawPath: string): string | null {
  if (!rawPath || typeof rawPath !== 'string') return null;
  const cleaned = rawPath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (cleaned === 'repository.yaml') {
    return fs.existsSync(REPO_YAML) ? REPO_YAML : null;
  }
  const resolved = path.resolve(ROOT_DIR, cleaned);
  if (!resolved.startsWith(ADDON_DIR + path.sep)) {
    return null;
  }
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    return null;
  }
  return resolved;
}

function computeExternalId(tx: {
  source?: string;
  account?: string;
  date?: string;
  amount?: number;
  description?: string;
  collisionIndex?: number;
}): string {
  const day = String(tx.date || '').slice(0, 10);
  const base = `${tx.source || 'gazprombank'}|${String(tx.account || '').toLowerCase()}|${day}|${Number(tx.amount || 0).toFixed(2)}|${String(tx.description || '').trim().toLowerCase()}|#${tx.collisionIndex || 0}`;
  return 'zb-' + crypto.createHash('sha256').update(base).digest('hex').slice(0, 24);
}

const app = express();
app.use(express.json({ limit: '1mb' }));

app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    mode: 'local-autonomous',
    externalApisEnabled: false,
    activeBank: 'gazprombank',
  });
});

app.get('/api/repo/tree', (_req, res) => {
  const files = collectRepoTree();
  const totalLines = files.reduce((sum, f) => sum + f.lines, 0);
  const totalBytes = files.reduce((sum, f) => sum + f.size, 0);
  res.json({
    files,
    totalFiles: files.length,
    totalLines,
    totalBytes,
  });
});

app.get('/api/repo/file', (req, res) => {
  const requested = String(req.query.path || '');
  const resolved = resolveAllowedRepoFile(requested);
  if (!resolved) {
    res.status(404).json({ error: 'Файл не найден или недоступен' });
    return;
  }
  const content = fs.readFileSync(resolved, 'utf8');
  res.json({
    path: path.relative(ROOT_DIR, resolved).split(path.sep).join('/'),
    content,
    lines: content.split('\n').length,
    size: Buffer.byteLength(content, 'utf8'),
  });
});

app.get('/api/repo/download', (_req, res) => {
  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', 'attachment; filename="firefly-zenbridge.zip"');

  const archive = new ZipArchive({ zlib: { level: 9 } });
  archive.on('error', (err: Error) => {
    if (!res.headersSent) {
      res.status(500).json({ error: err.message });
    } else {
      res.end();
    }
  });
  archive.pipe(res);

  if (fs.existsSync(REPO_YAML)) {
    archive.file(REPO_YAML, { name: 'repository.yaml' });
  }
  if (fs.existsSync(ADDON_DIR)) {
    archive.directory(ADDON_DIR, 'firefly_zenbridge', (entry: EntryData) => {
      if (entry.name.includes('node_modules') || entry.name.startsWith('data/')) return false;
      return entry;
    });
  }
  void archive.finalize();
});

// Предпросмотр реальной офлайн HTML-страницы самого аддона (без запуска браузера)
app.get('/api/addon/ui-preview', (_req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(renderAddonWebUi());
});

// Локальная нормализация транзакций (реальный движок из firefly_zenbridge/src/normalizer.js)
app.post('/api/normalize', (req, res) => {
  try {
    const rawTransactions = Array.isArray(req.body?.rawTransactions) ? req.body.rawTransactions : [];
    const ownedAccounts = Array.isArray(req.body?.ownedAccounts)
      ? req.body.ownedAccounts.map(String)
      : [
          'Дебетовая карта Мир •• 4821',
          'Накопительный счёт •• 8841',
          'Кредитная карта •• 1024',
          'Вклад «Новые деньги» •• 3310',
        ];
    const accountAliases = Array.isArray(req.body?.accountAliases) ? req.body.accountAliases : [];

    if (rawTransactions.length === 0) {
      res.status(400).json({ error: 'Список операций пуст.' });
      return;
    }
    if (rawTransactions.length > 100) {
      res.status(400).json({ error: 'Максимум 100 операций за один тест.' });
      return;
    }

    const occurrenceCounter = new Map<string, number>();
    const prepared = rawTransactions.map((tx: Record<string, unknown>) => {
      const source = String(tx.source || 'gazprombank');
      const account = String(tx.account || ownedAccounts[0] || 'Счёт ГПБ');
      const date = String(tx.date || new Date().toISOString().slice(0, 10));
      const amount = Number(tx.amount || 0);
      const description = String(tx.description || '');
      const sig = `${source}|${account}|${date.slice(0, 10)}|${amount.toFixed(2)}|${description.trim().toLowerCase()}`;
      const idx = occurrenceCounter.get(sig) || 0;
      occurrenceCounter.set(sig, idx + 1);
      return {
        source,
        account,
        date,
        amount,
        currency: String(tx.currency || 'RUB'),
        description,
        externalId: computeExternalId({ source, account, date, amount, description, collisionIndex: idx }),
      };
    });

    const result = normalizeTransactionsLocally({
      rawTransactions: prepared,
      ownedAccounts,
      accountAliases,
    });

    res.json({
      engine: 'local-rules (без внешних API)',
      preparedCount: prepared.length,
      ...result,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Ошибка локальной нормализации';
    res.status(500).json({ error: message });
  }
});

async function startServer(): Promise<void> {
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(ROOT_DIR, 'dist');
    app.use(express.static(distDir));
    app.get(/^(?!\/api\/).*/, (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    process.stdout.write(`Firefly ZenBridge workbench listening on http://0.0.0.0:${PORT}\n`);
  });
}

void startServer();
