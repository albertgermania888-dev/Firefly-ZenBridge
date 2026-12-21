/**
 * Автономная офлайн веб-страница аддона (Home Assistant Ingress / порт 8099).
 * Предлагает для добавления в Firefly III ВСЕ обнаруженные карты и счета банка
 * с выбором, переименованием и ролью каждого продукта.
 */
export function renderAddonWebUi() {
  return `<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Firefly ZenBridge — Подключение Газпромбанка</title>
  <style>
    :root {
      --bg: #f6f7f9;
      --surface: #ffffff;
      --ink: #0f172a;
      --muted: #64748b;
      --line: #e2e8f0;
      --accent: #0f766e;
      --accent-hover: #0d5e58;
      --accent-soft: #f0fdfa;
      --warn: #b45309;
      --warn-bg: #fffbeb;
      --err: #b91c1c;
      --err-bg: #fef2f2;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.5;
    }
    .wrap { max-width: 1120px; margin: 0 auto; padding: 24px 20px 48px; }
    header {
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 16px; padding-bottom: 18px; border-bottom: 1px solid var(--line);
    }
    h1 { margin: 0; font-size: 20px; font-weight: 600; letter-spacing: -0.01em; }
    .sub { margin: 2px 0 0; font-size: 13px; color: var(--muted); }
    .grid { display: grid; grid-template-columns: 1.05fr 0.95fr; gap: 20px; margin-top: 20px; }
    @media (max-width: 860px) { .grid { grid-template-columns: 1fr; } }
    .card {
      background: var(--surface); border: 1px solid var(--line); border-radius: 12px; padding: 20px;
    }
    .card h2 { margin: 0 0 6px; font-size: 15px; font-weight: 600; }
    .hint { margin: 0 0 14px; font-size: 12px; color: var(--muted); }
    .stats {
      display: grid; grid-template-columns: repeat(4, 1fr);
      background: var(--surface); border: 1px solid var(--line); border-radius: 12px;
      margin-top: 20px; overflow: hidden;
    }
    @media (max-width: 720px) { .stats { grid-template-columns: repeat(2, 1fr); } }
    .stat { padding: 14px 16px; border-right: 1px solid var(--line); }
    .stat:last-child { border-right: 0; }
    .stat-label { font-size: 12px; color: var(--muted); }
    .stat-val { margin-top: 4px; font-size: 16px; font-weight: 600; font-variant-numeric: tabular-nums; }
    .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .between { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between; }
    button {
      border: 1px solid var(--line); background: #fff; color: var(--ink);
      border-radius: 8px; padding: 8px 14px; font-size: 13px; font-weight: 500;
      cursor: pointer; white-space: nowrap;
    }
    button:hover { background: #f8fafc; }
    button:disabled { opacity: 0.55; cursor: not-allowed; }
    .primary { background: var(--accent); border-color: var(--accent); color: #fff; }
    .primary:hover { background: var(--accent-hover); }
    .danger { color: var(--err); border-color: #fecaca; }
    label { display: block; font-size: 12px; font-weight: 500; color: #334155; margin-bottom: 12px; }
    input[type="text"], input[type="url"], input[type="password"], input[type="number"], select {
      display: block; width: 100%; margin-top: 4px; padding: 7px 10px;
      border: 1px solid #cbd5e1; border-radius: 8px; font-size: 13px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      background: #fff;
    }
    .two { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    @media (max-width: 560px) { .two { grid-template-columns: 1fr; } }
    .otp-box {
      display: none; margin-top: 14px; padding: 14px; border-radius: 10px;
      background: var(--warn-bg); border: 2px solid #f59e0b;
    }
    .otp-box.active { display: block; }
    .otp-title { font-size: 13px; font-weight: 600; color: var(--warn); margin-bottom: 4px; }
    .otp-step {
      display: inline-block; font-size: 11px; font-weight: 600; color: #92400e;
      background: #fef3c7; border: 1px solid #fcd34d; border-radius: 6px;
      padding: 2px 8px; margin-bottom: 6px;
    }
    .otp-idle {
      margin-top: 12px; padding: 10px 12px; border-radius: 8px;
      background: #f8fafc; border: 1px dashed #cbd5e1; font-size: 12px; color: var(--muted);
    }
    .shot-wrap {
      margin-top: 14px; border: 1px solid var(--line); border-radius: 8px;
      background: #0f172a; min-height: 170px; display: flex; align-items: center; justify-content: center;
      overflow: hidden;
    }
    .shot-wrap img { width: 100%; display: block; }
    .shot-empty { color: #94a3b8; font-size: 12px; padding: 24px; text-align: center; }
    .table-wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 8px; margin-top: 12px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--line); vertical-align: middle; }
    th { background: #f8fafc; font-size: 11px; font-weight: 600; color: var(--muted); }
    tr:last-child td { border-bottom: 0; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; font-variant-numeric: tabular-nums; }
    .empty-acc { padding: 16px; text-align: center; font-size: 13px; color: var(--muted); background: #f8fafc; border: 1px dashed #cbd5e1; border-radius: 8px; margin-top: 10px; }
    .session-bar {
      margin-top: 12px; padding: 9px 12px; border-radius: 8px; font-size: 12px;
      background: #f8fafc; border: 1px solid var(--line); color: #334155;
    }
    .session-bar.ok { background: var(--accent-soft); border-color: #99f6e4; color: #115e59; }
    .session-bar.warn { background: var(--warn-bg); border-color: #fcd34d; color: #92400e; }
    .group-block { margin-top: 16px; }
    .group-block + .group-block { margin-top: 22px; padding-top: 16px; border-top: 1px solid var(--line); }
    .group-head { display: flex; align-items: center; gap: 8px; margin-bottom: 4px; }
    .group-head h3 { margin: 0; font-size: 14px; font-weight: 600; color: var(--ink); }
    .count-tag {
      display: inline-block; padding: 1px 8px; border-radius: 6px; font-size: 11px; font-weight: 600;
      background: #f1f5f9; color: #475569; font-variant-numeric: tabular-nums;
    }
    .op-type {
      display: inline-block; font-size: 11px; font-weight: 600; padding: 1px 6px;
      border-radius: 5px; background: #f1f5f9; color: #334155;
    }
    .op-type.deposit { background: #ecfdf5; color: #047857; }
    .op-type.withdrawal { background: #fef2f2; color: #b91c1c; }
    .op-type.transfer { background: #eff6ff; color: #1d4ed8; }
    .op-amt { font-weight: 600; white-space: nowrap; text-align: right; }
    .op-amt.pos { color: #047857; }
    .op-amt.neg { color: #0f172a; }
    .logs {
      margin-top: 16px; background: #0f172a; color: #e2e8f0; border-radius: 10px;
      padding: 12px 14px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 11px; line-height: 1.6; max-height: 220px; overflow: auto;
    }
    .msg {
      display: none; margin-top: 14px; padding: 10px 14px; border-radius: 8px; font-size: 13px;
      border: 1px solid #a7f3d0; background: var(--accent-soft); color: var(--accent);
    }
    .msg.err { border-color: #fecaca; background: var(--err-bg); color: var(--err); }
    .msg.show { display: block; }
    .check { display: flex; align-items: center; gap: 8px; font-size: 13px; margin: 8px 0 12px; }
    .check input { width: auto; margin: 0; accent-color: var(--accent); }
    .security-list { margin: 0; padding-left: 18px; font-size: 12px; color: #334155; }
    .security-list li { margin-bottom: 6px; }
    .btn-link {
      display: inline-flex; align-items: center; gap: 6px;
      border: 1px solid var(--line); background: #fff; color: var(--ink);
      border-radius: 8px; padding: 8px 14px; font-size: 13px; font-weight: 500;
      text-decoration: none; white-space: nowrap;
    }
    .btn-link:hover { background: #f8fafc; }
    .btn-link.disabled { opacity: 0.45; pointer-events: none; }
    .diag-box {
      margin: 12px 0 14px; padding: 14px; border-radius: 10px;
      border: 1px solid var(--line); background: #f8fafc; font-size: 12px;
    }
    .diag-box.err { border-color: #fecaca; background: var(--err-bg); }
    .diag-box.warn { border-color: #fde68a; background: var(--warn-bg); }
    .diag-grid {
      display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px 14px;
    }
    @media (max-width: 720px) { .diag-grid { grid-template-columns: 1fr 1fr; } }
    .diag-item-label { font-size: 11px; color: var(--muted); }
    .diag-item-val { margin-top: 2px; font-weight: 600; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-word; }
    .diag-err { margin-top: 10px; padding-top: 10px; border-top: 1px solid rgba(15, 23, 42, 0.08); color: var(--err); font-size: 12px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Firefly ZenBridge</h1>
        <p class="sub">Автономный локальный мост · Все карты и счета Газпромбанка → Firefly III</p>
      </div>
      <div class="row">
        <button id="btn-sync" class="primary" type="button">Синхронизировать ГПБ</button>
        <button id="btn-refresh" type="button">Обновить</button>
      </div>
    </header>

    <div id="notice" class="msg"></div>

    <div class="stats">
      <div class="stat">
        <div class="stat-label">Газпромбанк</div>
        <div class="stat-val" id="st-gpb">Не подключён</div>
      </div>
      <div class="stat">
        <div class="stat-label">Счета (выбрано / всего)</div>
        <div class="stat-val" id="st-acc">0 / 0</div>
      </div>
      <div class="stat">
        <div class="stat-label">Создано / переводов</div>
        <div class="stat-val" id="st-ops">0 / 0</div>
      </div>
      <div class="stat">
        <div class="stat-label">Заблокировано 3-х лиц</div>
        <div class="stat-val" id="st-blocked">0</div>
      </div>
    </div>

    <div class="grid">
      <section class="card">
        <h2>1. Подключение Газпромбанка</h2>
        <p class="hint">
          При входе автоматически собираются ВСЕ карты, текущие и накопительные счета, вклады и
          кредитные карты. Внешние трекеры вне gpb.ru / gazprombank.ru блокируются.
        </p>

        <div class="row">
          <button id="btn-connect" class="primary" type="button">Подключить / Проверить вход</button>
          <button id="btn-dump" type="button">Диагностика API</button>
          <button id="btn-reset" class="danger" type="button">Сбросить сессию</button>
        </div>

        <div id="session-status" class="session-bar">
          Проверка сохранённой сессии...
        </div>

        <div id="otp-idle" class="otp-idle">
          После нажатия «Подключить / Проверить вход» здесь автоматически появится жёлтое поле для ввода номера телефона, а затем — для SMS/Push-кода и пароля.
        </div>

        <div id="otp-box" class="otp-box">
          <div class="otp-step" id="otp-step">Шаг входа</div>
          <div class="otp-title" id="otp-prompt">Требуется подтверждение</div>
          <p class="hint" style="margin-bottom:8px;">
            Значение передаётся напрямую в браузер в оперативной памяти и не попадает в логи или на диск.
          </p>
          <div class="row">
            <input id="otp-input" type="tel" autocomplete="off" placeholder="Введите значение" style="flex:1;min-width:160px;margin:0;" />
            <button id="btn-otp-toggle" type="button" title="Показать или скрыть ввод">Показать</button>
            <button id="btn-otp-send" class="primary" type="button">Отправить</button>
            <button id="btn-otp-cancel" type="button">Отмена</button>
          </div>
        </div>

        <div class="shot-wrap">
          <img id="shot-img" alt="Экран Chromium Газпромбанка" style="display:none;" />
          <div id="shot-empty" class="shot-empty">Скриншот появится после запуска подключения или диагностики</div>
        </div>
      </section>

      <section class="card">
        <h2>3. Настройки аддона и Firefly III</h2>
        <p class="hint">
          Токен Firefly III шифруется локально (AES-256-GCM) в /data/vault.enc и никогда не возвращается в браузер.
        </p>

        <form id="cfg-form">
          <label>
            URL Firefly III (внутри локальной сети)
            <input id="cfg-ff-url" type="url" placeholder="http://homeassistant.local:8080" />
          </label>
          <label>
            Firefly III Personal Access Token (оставьте пустым, чтобы сохранить текущий)
            <input id="cfg-ff-token" type="password" autocomplete="new-password" placeholder="Сохраняется в зашифрованном vault.enc" />
          </label>
          <label>
            URL входа Газпромбанка
            <select id="cfg-gpb-url">
              <option value="https://online.gpb.ru/">https://online.gpb.ru/ (основной)</option>
              <option value="https://ib.online.gpb.ru/">https://ib.online.gpb.ru/ (альтернативный)</option>
            </select>
          </label>
          <label>
            Режим синхронизации ГПБ
            <select id="cfg-transport">
              <option value="playwright">Playwright (стабильный, по умолчанию)</option>
              <option value="mobile_api">Мобильный API (диагностика; шаг 6 требует Group-IB SDK, fallback → Playwright)</option>
            </select>
          </label>
          <label>
            Код доступа ГПБ (4 цифры, опционально — для автовхода при истечении короткой сессии)
            <input id="cfg-gpb-pin" type="password" inputmode="numeric" maxlength="4" autocomplete="new-password" placeholder="Сохраняется в зашифрованном vault.enc" />
          </label>
          <div class="check" id="cfg-gpb-pin-clear-wrap" style="display:none;margin-top:-6px;">
            <input id="cfg-gpb-pin-clear" type="checkbox" />
            <span>Очистить сохранённый код доступа</span>
          </div>
          <label>
            Прокси для ГПБ (опционально, если сервер вне РФ: http:// или socks5://)
            <input id="cfg-proxy" type="password" autocomplete="new-password" placeholder="Сохраняется в зашифрованном vault.enc" />
          </label>
          <div class="check" id="cfg-proxy-clear-wrap" style="display:none;margin-top:-6px;">
            <input id="cfg-proxy-clear" type="checkbox" />
            <span>Очистить сохранённый прокси</span>
          </div>
          <div class="two">
            <label>
              Расписание cron
              <input id="cfg-cron" type="text" />
            </label>
            <label>
              Глубина (дней)
              <input id="cfg-days" type="number" min="1" max="365" />
            </label>
          </div>
          <div class="two">
            <label>
              Таймаут ввода OTP (сек)
              <input id="cfg-otp-timeout" type="number" min="30" max="900" />
            </label>
            <label>
              Уровень логов
              <select id="cfg-log">
                <option value="info">info</option>
                <option value="debug">debug</option>
                <option value="warn">warn</option>
                <option value="error">error</option>
              </select>
            </label>
          </div>
          <div class="check">
            <input id="cfg-auto-acc" type="checkbox" />
            <span>Автоматически создавать выбранные счета в Firefly III</span>
          </div>
          <div class="check">
            <input id="cfg-zen" type="checkbox" />
            <span>Пробовать ZenPlugins перед Playwright (если появится плагин ГПБ)</span>
          </div>
          <button class="primary" type="submit">Сохранить настройки</button>
        </form>
      </section>
    </div>

    <section class="card" style="margin-top:20px;">
      <div class="between">
        <div>
          <h2>2. Карты и счета в банке → Firefly III</h2>
          <p class="hint" style="margin-bottom:0;">
            Действующие карты и счета разделены на два списка. Закрытые и просроченные карты отфильтровываются автоматически; карты с нулевым балансом сохраняются. Переводы между любыми отмеченными продуктами склеиваются в transfer.
          </p>
        </div>
        <div class="row">
          <button id="btn-add-card" type="button">+ Карта</button>
          <button id="btn-add-saving" type="button">+ Счёт / вклад</button>
          <button id="btn-save-acc" class="primary" type="button">Сохранить счета</button>
        </div>
      </div>

      <div id="acc-empty-all" class="empty-acc">
        Список карт и счетов пока пуст. Нажмите «Подключить / Проверить вход», чтобы автоматически загрузить действующие продукты из Газпромбанка, либо добавьте их вручную.
      </div>

      <div id="cards-section" class="group-block" style="display:none;">
        <div class="group-head">
          <h3>Карты</h3>
          <span id="cards-count" class="count-tag">0</span>
        </div>
        <div id="cards-empty" class="empty-acc" style="display:none;">Действующих карт не найдено.</div>
        <div id="cards-table-wrap" class="table-wrap" style="display:none;">
          <table>
            <thead>
              <tr>
                <th style="width:46px;">Вкл</th>
                <th style="min-width:165px;">Карта в банке</th>
                <th style="min-width:195px;">Название в Firefly III</th>
                <th style="min-width:175px;">Тип в Firefly III</th>
                <th style="min-width:130px;">Баланс</th>
                <th style="width:52px;"></th>
              </tr>
            </thead>
            <tbody id="cards-tbody"></tbody>
          </table>
        </div>
      </div>

      <div id="accounts-section" class="group-block" style="display:none;">
        <div class="group-head">
          <h3>Счета и вклады</h3>
          <span id="accounts-count" class="count-tag">0</span>
        </div>
        <div id="accounts-empty" class="empty-acc" style="display:none;">Счетов и вкладов не найдено.</div>
        <div id="accounts-table-wrap" class="table-wrap" style="display:none;">
          <table>
            <thead>
              <tr>
                <th style="width:46px;">Вкл</th>
                <th style="min-width:165px;">Счёт / вклад в банке</th>
                <th style="min-width:195px;">Название в Firefly III</th>
                <th style="min-width:175px;">Тип в Firefly III</th>
                <th style="min-width:130px;">Баланс</th>
                <th style="width:52px;"></th>
              </tr>
            </thead>
            <tbody id="accounts-tbody"></tbody>
          </table>
        </div>
      </div>

      <div id="ops-preview-section" class="group-block">
        <div class="group-head">
          <h3>Найденные операции (предпросмотр в памяти)</h3>
          <span id="ops-preview-count" class="count-tag">0</span>
        </div>
        <p class="hint" id="ops-preview-hint" style="margin-bottom:8px;">
          Показаны последние операции из оперативной памяти (на диск не сохраняются). В Firefly III они записываются после нажатия «Сохранить счета» и «Синхронизировать ГПБ» (при включённой опции автосоздания счетов, если их ещё нет в Firefly III).
        </p>
        <div id="ops-preview-warn" class="session-bar warn" style="display:none;margin-top:0;margin-bottom:8px;"></div>
        <div id="ops-preview-empty" class="empty-acc">
          Операции ещё не загружены в этом запуске аддона. Нажмите «Подключить / Проверить вход» или «Синхронизировать ГПБ».
        </div>
        <div id="ops-preview-wrap" class="table-wrap" style="display:none;max-height:360px;">
          <table>
            <thead>
              <tr>
                <th style="min-width:110px;">Дата</th>
                <th style="min-width:180px;">Описание</th>
                <th style="min-width:105px;">Тип</th>
                <th style="min-width:140px;">Счёт / перевод</th>
                <th style="min-width:120px;">Категория</th>
                <th style="min-width:115px;text-align:right;">Сумма</th>
              </tr>
            </thead>
            <tbody id="ops-preview-tbody"></tbody>
          </table>
        </div>
      </div>
    </section>

    <section class="card" style="margin-top:20px;">
      <div class="between">
        <div>
          <h2>Отладка и выгрузка диагностики</h2>
          <p class="hint" style="margin-bottom:0;">
            Файлы автоматически очищаются от паролей, cookies, заголовков авторизации, тел &lt;script&gt;, значений &lt;input&gt;, телефонов и номеров карт.
          </p>
        </div>
        <div class="row">
          <a id="dl-report" class="btn-link disabled" href="#" download="gpb-debug-report.json">Скачать отчёт (.json)</a>
          <a id="dl-mobile-report" class="btn-link disabled" href="#" download="gpb-mobile-debug-report.json">Мобильный отчёт (.json)</a>
          <a id="dl-html" class="btn-link disabled" href="#" download="gpb-dom-sanitized.html">Скачать HTML (.html)</a>
          <a id="dl-shot" class="btn-link disabled" href="#" download="gpb-screenshot.png">Скачать скриншот (.png)</a>
          <a id="dl-logs" class="btn-link" href="#" download="zenbridge-logs.txt">Скачать логи (.txt)</a>
        </div>
      </div>

      <div class="row" style="margin-top:12px;">
        <button id="btn-mobile-probe" type="button">Тест мобильного API</button>
        <button id="btn-mobile-connect" type="button">Вход мобильного API (тест)</button>
        <button id="btn-mobile-reset" class="danger" type="button">Сбросить токены мобильного API</button>
      </div>

      <div id="diag-box" class="diag-box">
        <div class="diag-grid">
          <div>
            <div class="diag-item-label">Диагноз последней попытки</div>
            <div class="diag-item-val" id="diag-status">Нет данных</div>
          </div>
          <div>
            <div class="diag-item-label">HTTP-статус входа</div>
            <div class="diag-item-val" id="diag-http">—</div>
          </div>
          <div>
            <div class="diag-item-label">WAF Transaction ID</div>
            <div class="diag-item-val" id="diag-txid">—</div>
          </div>
          <div>
            <div class="diag-item-label">Сертификаты НУЦ РФ</div>
            <div class="diag-item-val" id="diag-ca">—</div>
          </div>
          <div>
            <div class="diag-item-label">ZenPlugins (gazprombank)</div>
            <div class="diag-item-val" id="diag-zen">—</div>
          </div>
          <div>
            <div class="diag-item-label">Мобильный API (vault)</div>
            <div class="diag-item-val" id="diag-mobile">—</div>
          </div>
          <div>
            <div class="diag-item-label">Заблокированные хосты</div>
            <div class="diag-item-val" id="diag-blocked">0</div>
          </div>
        </div>
        <div id="diag-err" class="diag-err" style="display:none;"></div>
      </div>

      <ul class="security-list">
        <li>Без Gemini API, Telegram и внешних облаков — данные ходят только между сервером, Газпромбанком и Firefly III.</li>
        <li>В Chromium блокируются все запросы вне *.gpb.ru и *.gazprombank.ru; мобильный клиент ограничен auth.online.gpb.ru и omni.online.gpb.ru.</li>
        <li>Антифрод-телеметрия Group-IB (GPB-mobileSdkData) не подделывается и не извлекается из чужих приложений.</li>
      </ul>
      <div class="logs" id="logs">Загрузка логов...</div>
    </section>
  </div>

  <script>
    const HDR = { 'Content-Type': 'application/json', 'X-ZenBridge-Request': '1' };
    const base = window.location.pathname.replace(/\\/+$/, '');
    const apiUrl = (p) => base + p;
    let accountsState = [];
    let lastPendingKey = '';
    let lastRunningState = false;
    let pollTimer = null;
    let pollIntervalMs = 3500;

    const STEP_META = {
      phone: {
        badge: 'Шаг 1 · Номер телефона',
        type: 'tel',
        inputMode: 'tel',
        ac: 'tel',
        placeholder: '+79991234567',
        toggleText: 'Скрыть',
      },
      otp: {
        badge: 'Шаг 2 · Код подтверждения (SMS / Push)',
        type: 'text',
        inputMode: 'numeric',
        ac: 'one-time-code',
        placeholder: 'Код из SMS или Push',
        toggleText: 'Скрыть',
      },
      password: {
        badge: 'Шаг 3 · Пароль от личного кабинета',
        type: 'password',
        inputMode: 'text',
        ac: 'current-password',
        placeholder: 'Пароль входа в ГПБ',
        toggleText: 'Показать',
      },
      access_code_create: {
        badge: 'Шаг 4 · Придумайте код доступа',
        type: 'password',
        inputMode: 'numeric',
        ac: 'new-password',
        placeholder: '4 цифры (запомните)',
        toggleText: 'Показать',
      },
      access_code_repeat: {
        badge: 'Шаг 5 · Повторите код доступа',
        type: 'password',
        inputMode: 'numeric',
        ac: 'new-password',
        placeholder: 'Повторите те же 4 цифры',
        toggleText: 'Показать',
      },
      access_code: {
        badge: 'Код доступа',
        type: 'password',
        inputMode: 'numeric',
        ac: 'off',
        placeholder: 'Ваш 4-значный код доступа',
        toggleText: 'Показать',
      },
      card: {
        badge: 'Проверка · Номер карты',
        type: 'password',
        inputMode: 'numeric',
        ac: 'off',
        placeholder: 'Номер карты ГПБ',
        toggleText: 'Показать',
      },
    };

    const showMsg = (text, isErr) => {
      const el = document.getElementById('notice');
      el.textContent = text;
      el.className = 'msg show' + (isErr ? ' err' : '');
    };

    const req = async (path, method = 'GET', body) => {
      const res = await fetch(apiUrl(path), {
        method,
        headers: method === 'GET' ? { 'X-ZenBridge-Request': '1' } : HDR,
        body: body ? JSON.stringify(body) : undefined,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
      return data;
    };

    const isCardProduct = (acc) => {
      if (acc.kind === 'card' || acc.kind === 'credit') return true;
      if (acc.kind === 'savings' || acc.kind === 'deposit' || acc.kind === 'current') return false;
      return acc.accountRole !== 'savingAsset';
    };

    const getProductKindLabel = (acc) => {
      if (acc.kind === 'credit' || acc.accountRole === 'ccAsset') return 'Кредитная карта';
      if (acc.kind === 'savings') return 'Накопительный счёт';
      if (acc.kind === 'deposit') return 'Вклад';
      if (acc.kind === 'current') return 'Текущий счёт';
      if (acc.accountRole === 'savingAsset') return 'Накопительный / Вклад';
      return 'Дебетовая карта';
    };

    const buildProductRow = (acc, idx, isCard) => {
      const tr = document.createElement('tr');

      const tdEn = document.createElement('td');
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = acc.enabled !== false;
      cb.onchange = () => { accountsState[idx].enabled = cb.checked; };
      tdEn.appendChild(cb);

      const tdBank = document.createElement('td');
      const nameDiv = document.createElement('div');
      nameDiv.textContent = acc.bankName || (isCard ? 'Карта ГПБ' : 'Счёт ГПБ');
      nameDiv.style.fontWeight = '500';
      const metaDiv = document.createElement('div');
      metaDiv.className = 'mono';
      metaDiv.style.color = '#64748b';
      const parts = [getProductKindLabel(acc)];
      if (isCard && acc.last4) parts.push('•• ' + acc.last4);
      parts.push(acc.currency || 'RUB');
      metaDiv.textContent = parts.join(' · ');
      tdBank.appendChild(nameDiv);
      tdBank.appendChild(metaDiv);

      const tdFf = document.createElement('td');
      const inpFf = document.createElement('input');
      inpFf.type = 'text';
      inpFf.value = acc.fireflyName || acc.bankName || '';
      inpFf.style.marginTop = '0';
      inpFf.style.minWidth = '175px';
      inpFf.oninput = () => { accountsState[idx].fireflyName = inpFf.value; };
      tdFf.appendChild(inpFf);

      const tdRole = document.createElement('td');
      const sel = document.createElement('select');
      sel.style.marginTop = '0';
      const roleOptions = isCard
        ? [
            ['defaultAsset', 'Дебетовая карта'],
            ['ccAsset', 'Кредитная карта'],
            ['savingAsset', 'Накопительный / Вклад'],
          ]
        : [
            ['savingAsset', 'Накопительный / Вклад'],
            ['defaultAsset', 'Обычный счёт'],
            ['ccAsset', 'Кредитная карта'],
          ];
      roleOptions.forEach(([val, lbl]) => {
        const opt = document.createElement('option');
        opt.value = val;
        opt.textContent = lbl;
        if (acc.accountRole === val) opt.selected = true;
        sel.appendChild(opt);
      });
      sel.onchange = () => { accountsState[idx].accountRole = sel.value; };
      tdRole.appendChild(sel);

      const tdBal = document.createElement('td');
      tdBal.className = 'mono';
      tdBal.textContent = typeof acc.balance === 'number' && Number.isFinite(acc.balance)
        ? acc.balance.toLocaleString('ru-RU', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' ' + (acc.currency || 'RUB')
        : '—';

      const tdDel = document.createElement('td');
      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.textContent = '×';
      delBtn.title = 'Убрать из списка';
      delBtn.onclick = () => {
        accountsState.splice(idx, 1);
        renderAccounts();
      };
      tdDel.appendChild(delBtn);

      tr.appendChild(tdEn);
      tr.appendChild(tdBank);
      tr.appendChild(tdFf);
      tr.appendChild(tdRole);
      tr.appendChild(tdBal);
      tr.appendChild(tdDel);
      return tr;
    };

    const renderAccounts = () => {
      const emptyAll = document.getElementById('acc-empty-all');
      const cardsSection = document.getElementById('cards-section');
      const cardsEmpty = document.getElementById('cards-empty');
      const cardsWrap = document.getElementById('cards-table-wrap');
      const cardsTbody = document.getElementById('cards-tbody');
      const cardsCount = document.getElementById('cards-count');

      const accSection = document.getElementById('accounts-section');
      const accEmpty = document.getElementById('accounts-empty');
      const accWrap = document.getElementById('accounts-table-wrap');
      const accTbody = document.getElementById('accounts-tbody');
      const accCount = document.getElementById('accounts-count');

      cardsTbody.innerHTML = '';
      accTbody.innerHTML = '';

      if (!accountsState.length) {
        emptyAll.style.display = 'block';
        cardsSection.style.display = 'none';
        accSection.style.display = 'none';
        cardsCount.textContent = '0';
        accCount.textContent = '0';
        return;
      }

      emptyAll.style.display = 'none';
      cardsSection.style.display = 'block';
      accSection.style.display = 'block';

      let nCards = 0;
      let nAccounts = 0;
      accountsState.forEach((acc, idx) => {
        const isCard = isCardProduct(acc);
        const row = buildProductRow(acc, idx, isCard);
        if (isCard) {
          cardsTbody.appendChild(row);
          nCards += 1;
        } else {
          accTbody.appendChild(row);
          nAccounts += 1;
        }
      });

      cardsCount.textContent = String(nCards);
      cardsEmpty.style.display = nCards ? 'none' : 'block';
      cardsWrap.style.display = nCards ? 'block' : 'none';

      accCount.textContent = String(nAccounts);
      accEmpty.style.display = nAccounts ? 'none' : 'block';
      accWrap.style.display = nAccounts ? 'block' : 'none';
    };

    const loadAccounts = async () => {
      const data = await req('/api/accounts');
      accountsState = Array.isArray(data.accounts) ? data.accounts : [];
      renderAccounts();
    };

    const formatShortTime = (iso) => {
      if (!iso) return '—';
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return '—';
      return d.toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
    };

    const updateSessionBar = (s) => {
      const bar = document.getElementById('session-status');
      if (!bar) return;
      const info = s.sessionInfo || {};
      if (s.gpbSessionExpired) {
        bar.className = 'session-bar warn';
        bar.textContent = 'Сессия завершена банком. Автоматический запуск по расписанию приостановлен для защиты от блокировки — выполните вход один раз.';
        return;
      }
      if (info.warmBrowserAlive || info.hasSavedSession) {
        bar.className = 'session-bar ok';
        const parts = [];
        if (info.hasSavedSession) {
          parts.push('Сессия сохранена в gpb-session.enc (' + formatShortTime(info.savedAt) + ')');
          parts.push('cookies: ' + (info.cookiesCount || 0) + ', local: ' + (info.localStorageKeys || 0) + ', session: ' + (info.sessionStorageKeys || 0));
          if (info.maxCookieExpiryDays > 0) {
            parts.push('долгоживущих (>24ч): ' + (info.longLivedCookiesCount || 0) + ', макс. срок: ' + info.maxCookieExpiryDays + ' дн.');
          }
        }
        parts.push('браузер в памяти: ' + (info.warmBrowserAlive ? 'активен (keep-alive раз в 10 мин)' : 'выгружен'));
        if (info.lastKeepAliveAt) {
          parts.push('продление: ' + formatShortTime(info.lastKeepAliveAt));
        }
        bar.textContent = parts.join(' · ');
        return;
      }
      bar.className = 'session-bar';
      bar.textContent = 'Сохранённой сессии пока нет. После первого входа cookies, localStorage и sessionStorage сохраняются в зашифрованный gpb-session.enc и переживают обновление аддона. Пока браузер активен, выполняется мягкое продление раз в 10 мин.';
    };

    const OP_TYPE_LABEL = {
      withdrawal: 'Расход',
      deposit: 'Доход',
      transfer: 'Перевод',
    };

    const loadOperationsPreview = async () => {
      try {
        const data = await req('/api/operations/preview');
        const ops = Array.isArray(data.operations) ? data.operations : [];
        const countEl = document.getElementById('ops-preview-count');
        const emptyEl = document.getElementById('ops-preview-empty');
        const wrapEl = document.getElementById('ops-preview-wrap');
        const tbody = document.getElementById('ops-preview-tbody');
        const hintEl = document.getElementById('ops-preview-hint');
        if (!tbody || !countEl) return;

        countEl.textContent = String(ops.length);
        tbody.innerHTML = '';

        if (data.dateWindow && data.dateWindow.from && data.dateWindow.to && hintEl) {
          hintEl.textContent =
            'Окно выборки: ' + data.dateWindow.from + ' — ' + data.dateWindow.to +
            ' (показано до 50 операций, хранятся только в оперативной памяти). В Firefly III записываются после «Сохранить счета» и «Синхронизировать ГПБ».';
        }

        const warnEl = document.getElementById('ops-preview-warn');
        const meta = data.meta || null;
        if (warnEl) {
          if (meta && meta.catalogCount > 1 && meta.unattributed > 0) {
            warnEl.style.display = 'block';
            warnEl.textContent =
              'Внимание: ' + meta.unattributed + ' из ' + meta.total +
              ' операций пришли из общей ленты ГПБ без ID карты/счёта (прямой фильтр ГПБ API v3 не сопоставил все продукты). Из-за этого переводы между счетами могут отображаться как отдельные доход и расход — скачайте свежий отчёт отладки.';
          } else {
            warnEl.style.display = 'none';
            warnEl.textContent = '';
          }
        }

        if (!ops.length) {
          emptyEl.style.display = 'block';
          wrapEl.style.display = 'none';
          return;
        }

        emptyEl.style.display = 'none';
        wrapEl.style.display = 'block';

        ops.forEach((op) => {
          const tr = document.createElement('tr');

          const tdDate = document.createElement('td');
          tdDate.className = 'mono';
          tdDate.textContent = formatShortTime(op.date);

          const tdDesc = document.createElement('td');
          tdDesc.textContent = op.description || '—';

          const tdType = document.createElement('td');
          const badge = document.createElement('span');
          const t = op.type || 'withdrawal';
          badge.className = 'op-type ' + t;
          badge.textContent = OP_TYPE_LABEL[t] || t;
          tdType.appendChild(badge);

          const tdAcc = document.createElement('td');
          tdAcc.textContent = op.account || '—';

          const tdCat = document.createElement('td');
          tdCat.textContent = op.category || '—';

          const tdAmt = document.createElement('td');
          const val = Number(op.amount) || 0;
          const isNeg = t === 'withdrawal';
          const isPos = t === 'deposit';
          tdAmt.className = 'mono op-amt ' + (isPos ? 'pos' : (isNeg ? 'neg' : ''));
          const prefix = isPos ? '+' : (isNeg ? '−' : '');
          tdAmt.textContent =
            prefix + Math.abs(val).toLocaleString('ru-RU', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) +
            ' ' + (op.currency || 'RUB');

          tr.appendChild(tdDate);
          tr.appendChild(tdDesc);
          tr.appendChild(tdType);
          tr.appendChild(tdAcc);
          tr.appendChild(tdCat);
          tr.appendChild(tdAmt);
          tbody.appendChild(tr);
        });
      } catch {
        // ignore transient refresh errors
      }
    };

    const loadStatus = async () => {
      try {
        const s = await req('/api/status');
        document.getElementById('st-gpb').textContent = s.running
          ? 'Выполняется...'
          : s.gpbSessionExpired
          ? 'Нужен вход'
          : (s.gpbConnected ? 'Подключён' : 'Не подключён');
        document.getElementById('st-acc').textContent =
          (s.enabledAccountsCount || 0) + ' / ' + (s.accountsCount || 0);
        document.getElementById('st-ops').textContent =
          (s.stats?.created || 0) + ' / ' + (s.stats?.transfers || 0);
        document.getElementById('st-blocked').textContent = String(s.stats?.blockedThirdParty || 0);
        updateSessionBar(s);

        const otpBox = document.getElementById('otp-box');
        const otpIdle = document.getElementById('otp-idle');
        const otpInput = document.getElementById('otp-input');
        const toggleBtn = document.getElementById('btn-otp-toggle');
        if (s.pendingInput) {
          otpBox.classList.add('active');
          otpIdle.style.display = 'none';
          const kind = s.pendingInput.kind || 'otp';
          const meta = STEP_META[kind] || STEP_META.otp;
          document.getElementById('otp-step').textContent = meta.badge;
          document.getElementById('otp-prompt').textContent = s.pendingInput.prompt;
          const pendingKey = kind + ':' + (s.pendingInput.expiresAt || '');
          if (pendingKey !== lastPendingKey) {
            lastPendingKey = pendingKey;
            otpInput.value = '';
            otpInput.type = meta.type;
            otpInput.inputMode = meta.inputMode;
            otpInput.autocomplete = meta.ac;
            otpInput.placeholder = meta.placeholder;
            toggleBtn.textContent = meta.toggleText;
            otpBox.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
            setTimeout(() => otpInput.focus(), 100);
          }
        } else {
          lastPendingKey = '';
          otpBox.classList.remove('active');
          otpIdle.style.display = 'block';
        }

        const wantInterval = s.running ? 1500 : 3500;
        if (wantInterval !== pollIntervalMs) {
          pollIntervalMs = wantInterval;
          if (pollTimer) clearInterval(pollTimer);
          pollTimer = setInterval(() => { loadStatus(); loadDebugSummary(); loadLogs(); }, pollIntervalMs);
        }

        const img = document.getElementById('shot-img');
        const empty = document.getElementById('shot-empty');
        if (s.hasScreenshot) {
          if (s.running || lastRunningState || !img.src || img.style.display === 'none') {
            img.src = apiUrl('/api/gpb/screenshot?t=' + Date.now());
          }
          img.style.display = 'block';
          empty.style.display = 'none';
        } else {
          img.style.display = 'none';
          empty.style.display = 'block';
        }

        const justFinished = lastRunningState && !s.running;
        lastRunningState = Boolean(s.running);
        if (justFinished) {
          loadAccounts().catch(() => {});
          loadOperationsPreview().catch(() => {});
          loadDebugSummary();
        }
      } catch (e) {
        showMsg('Ошибка обновления статуса: ' + e.message, true);
      }
    };

    const loadConfig = async () => {
      const c = await req('/api/config');
      document.getElementById('cfg-ff-url').value = c.firefly_url || '';
      document.getElementById('cfg-ff-token').value = '';
      document.getElementById('cfg-ff-token').placeholder = c.firefly_token_saved
        ? 'Токен сохранён в vault.enc (оставьте пустым)'
        : 'Вставьте Personal Access Token Firefly III';
      document.getElementById('cfg-gpb-url').value = c.gpb_entry_url || 'https://online.gpb.ru/';
      const trEl = document.getElementById('cfg-transport');
      if (trEl) trEl.value = c.gpb_transport_mode || 'playwright';
      document.getElementById('cfg-gpb-pin').value = '';
      document.getElementById('cfg-gpb-pin').placeholder = c.gpb_access_code_saved
        ? 'Код доступа сохранён в vault.enc (оставьте пустым)'
        : '4 цифры (опционально, для автовхода)';
      document.getElementById('cfg-gpb-pin-clear').checked = false;
      document.getElementById('cfg-gpb-pin-clear-wrap').style.display = c.gpb_access_code_saved ? 'flex' : 'none';
      document.getElementById('cfg-proxy').value = '';
      document.getElementById('cfg-proxy').placeholder = c.proxy_url_saved
        ? 'Прокси сохранён в vault.enc (оставьте пустым)'
        : 'http://user:pass@host:port или socks5://host:port';
      document.getElementById('cfg-proxy-clear').checked = false;
      document.getElementById('cfg-proxy-clear-wrap').style.display = c.proxy_url_saved ? 'flex' : 'none';
      document.getElementById('cfg-cron').value = c.cron_schedule || '15 */4 * * *';
      document.getElementById('cfg-days').value = c.lookback_days || 14;
      document.getElementById('cfg-otp-timeout').value = c.otp_timeout_seconds || 180;
      document.getElementById('cfg-log').value = c.log_level || 'info';
      document.getElementById('cfg-zen').checked = Boolean(c.enable_zenplugins);
      document.getElementById('cfg-auto-acc').checked = c.auto_create_discovered_accounts !== false;
    };

    const setDlLink = (id, enabled, apiPath) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.href = apiUrl(apiPath);
      if (enabled) {
        el.classList.remove('disabled');
      } else {
        el.classList.add('disabled');
      }
    };

    const loadDebugSummary = async () => {
      try {
        const d = await req('/api/debug/summary');
        setDlLink('dl-report', d.hasReport, '/api/debug/report');
        setDlLink('dl-mobile-report', d.hasMobileReport, '/api/debug/mobile-report');
        setDlLink('dl-html', d.hasHtml, '/api/debug/html');
        setDlLink('dl-shot', d.hasScreenshot, '/api/debug/screenshot');
        setDlLink('dl-logs', true, '/api/debug/logs');

        const s = d.summary;
        const box = document.getElementById('diag-box');
        const errEl = document.getElementById('diag-err');
        const zen = d.zenStatus;
        document.getElementById('diag-zen').textContent = !zen
          ? '—'
          : zen.gazprombankPluginFound
          ? 'Найден (' + zen.matchedDir + ')'
          : zen.repoPresent
          ? 'Отсутствует (папок: ' + zen.pluginsCount + ')'
          : (zen.enabled ? 'Не клонирован' : 'Выключен');
        const mob = d.mobileStatus;
        const mobEl = document.getElementById('diag-mobile');
        if (mobEl) {
          if (!mob) {
            mobEl.textContent = '—';
          } else {
            const parts = [
              mob.hasDeviceId ? 'deviceId:OK' : 'deviceId:—',
              mob.accessTokenValid ? 'access:' + mob.accessExpiresInSec + 'с' : (mob.hasAccessToken ? 'access:истёк' : 'access:—'),
              mob.hasRefreshToken ? 'refresh:OK' : 'refresh:—',
            ];
            mobEl.textContent = parts.join(' · ');
          }
        }

        if (!s) {
          box.className = 'diag-box';
          document.getElementById('diag-status').textContent = 'Нет отчёта (запустите вход или диагностику)';
          document.getElementById('diag-http').textContent = '—';
          document.getElementById('diag-txid').textContent = '—';
          document.getElementById('diag-ca').textContent = '—';
          document.getElementById('diag-blocked').textContent = '0';
          if (d.lastError) {
            errEl.textContent = d.lastError;
            errEl.style.display = 'block';
          } else {
            errEl.style.display = 'none';
          }
          return;
        }

        const isErr = ['WAF_FORBIDDEN', 'TLS_ERROR', 'NAVIGATION_ERROR', 'ANTIFRAUD_CAPTCHA', 'ANTIFRAUD'].includes(s.diagnosis);
        const isWarn = ['NO_DATA_EXTRACTED', 'LOGIN_REQUIRED', 'SESSION_EXPIRED', 'AUTH_STUCK'].includes(s.diagnosis);
        box.className = 'diag-box' + (isErr ? ' err' : (isWarn ? ' warn' : ''));
        document.getElementById('diag-status').textContent = s.diagnosis || 'UNKNOWN';
        document.getElementById('diag-http').textContent = s.mainNavStatus != null ? String(s.mainNavStatus) : '—';
        document.getElementById('diag-txid').textContent = s.wafTransactionId || '—';

        const ca = s.caCertificates;
        if (ca) {
          const ok = ca.russianRootCa?.exists && ca.russianSubCa?.exists;
          document.getElementById('diag-ca').textContent = ok ? 'Root + Sub OK' : 'Не найдены';
        } else {
          document.getElementById('diag-ca').textContent = '—';
        }

        const blockedNames = Object.keys(s.blockedHosts || {});
        document.getElementById('diag-blocked').textContent =
          (s.stats?.blockedThirdParty || 0) + (blockedNames.length ? ' (' + blockedNames.slice(0, 3).join(', ') + ')' : '');

        const msg = s.fatalError || d.lastError || '';
        if (msg) {
          errEl.textContent = msg;
          errEl.style.display = 'block';
        } else {
          errEl.style.display = 'none';
        }
      } catch {
        // ignore transient refresh errors
      }
    };

    const loadLogs = async () => {
      const data = await req('/api/logs');
      const box = document.getElementById('logs');
      if (!data.logs || !data.logs.length) {
        box.textContent = 'Событий пока нет.';
        return;
      }
      box.textContent = data.logs
        .map((l) => '[' + l.ts.slice(11, 19) + '] [' + l.level.toUpperCase() + '] [' + l.scope + '] ' + l.message)
        .join('\\n');
    };

    document.getElementById('btn-refresh').onclick = () => {
      loadStatus();
      loadAccounts().catch(() => {});
      loadOperationsPreview().catch(() => {});
      loadDebugSummary();
      loadLogs();
    };

    document.getElementById('btn-add-card').onclick = () => {
      const n = accountsState.filter((a) => isCardProduct(a)).length + 1;
      accountsState.push({
        bankAccountId: 'gpb-manual-card-' + Date.now(),
        bankName: 'Карта ГПБ ' + n,
        fireflyName: 'Карта ГПБ ' + n,
        last4: '',
        kind: 'card',
        currency: 'RUB',
        balance: null,
        accountRole: 'defaultAsset',
        enabled: true,
      });
      renderAccounts();
    };

    document.getElementById('btn-add-saving').onclick = () => {
      const n = accountsState.filter((a) => !isCardProduct(a)).length + 1;
      accountsState.push({
        bankAccountId: 'gpb-manual-acc-' + Date.now(),
        bankName: 'Накопительный счёт ГПБ ' + n,
        fireflyName: 'Накопительный счёт ГПБ ' + n,
        last4: '',
        kind: 'savings',
        currency: 'RUB',
        balance: null,
        accountRole: 'savingAsset',
        enabled: true,
      });
      renderAccounts();
    };

    document.getElementById('btn-save-acc').onclick = async () => {
      try {
        const res = await req('/api/accounts', 'POST', { accounts: accountsState });
        accountsState = res.accounts || accountsState;
        renderAccounts();
        showMsg('Список карт и счетов сохранён. Переводы между ними будут учтены как transfer.');
        loadStatus();
      } catch (e) { showMsg(e.message, true); }
    };

    document.getElementById('btn-connect').onclick = async () => {
      try {
        await req('/api/gpb/connect', 'POST');
        showMsg('Запущено подключение к Газпромбанку и поиск всех карт и счетов.');
        loadStatus();
      } catch (e) { showMsg(e.message, true); }
    };

    document.getElementById('btn-sync').onclick = async () => {
      try {
        await req('/api/sync', 'POST');
        showMsg('Синхронизация всех включённых карт и счетов Газпромбанка запущена.');
        loadStatus();
      } catch (e) { showMsg(e.message, true); }
    };

    document.getElementById('btn-dump').onclick = async () => {
      try {
        await req('/api/gpb/dump', 'POST');
        showMsg('Запущена диагностика структуры API и каталога счетов Газпромбанка.');
        loadStatus();
      } catch (e) { showMsg(e.message, true); }
    };

    document.getElementById('btn-reset').onclick = async () => {
      try {
        await req('/api/gpb/reset-session', 'POST');
        showMsg('Сессия, зашифрованный снимок gpb-session.enc, профиль браузера и скриншоты удалены.');
        loadStatus();
        loadOperationsPreview().catch(() => {});
        loadDebugSummary();
        loadLogs();
      } catch (e) { showMsg(e.message, true); }
    };

    const submitOtpInput = async () => {
      const input = document.getElementById('otp-input');
      const val = input.value;
      if (!val.trim()) {
        showMsg('Введите значение перед отправкой.', true);
        return;
      }
      input.value = '';
      try {
        await req('/api/gpb/otp', 'POST', { value: val });
        showMsg('Значение передано в активную сессию банка. Ожидаем следующий экран...');
        lastPendingKey = '';
        loadStatus();
      } catch (e) { showMsg(e.message, true); }
    };

    document.getElementById('btn-otp-toggle').onclick = () => {
      const input = document.getElementById('otp-input');
      const btn = document.getElementById('btn-otp-toggle');
      if (input.type === 'password') {
        input.type = 'text';
        btn.textContent = 'Скрыть';
      } else {
        input.type = 'password';
        btn.textContent = 'Показать';
      }
    };

    document.getElementById('btn-otp-send').onclick = submitOtpInput;
    document.getElementById('otp-input').addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        submitOtpInput();
      }
    });

    document.getElementById('btn-otp-cancel').onclick = async () => {
      try {
        await req('/api/gpb/cancel', 'POST');
        showMsg('Ожидание ввода отменено.');
        loadStatus();
      } catch (e) { showMsg(e.message, true); }
    };

    document.getElementById('btn-mobile-probe').onclick = async () => {
      try {
        await req('/api/gpb/mobile/probe', 'POST');
        showMsg('Запущена диагностика мобильного API (без пароля и SMS). После завершения скачайте «Мобильный отчёт (.json)».');
        loadStatus();
      } catch (e) { showMsg(e.message, true); }
    };

    document.getElementById('btn-mobile-connect').onclick = async () => {
      try {
        await req('/api/gpb/mobile/connect', 'POST');
        showMsg('Запущен тестовый вход через подтверждённые шаги 5–10 мобильного API (ожидайте поле ввода выше).');
        loadStatus();
      } catch (e) { showMsg(e.message, true); }
    };

    document.getElementById('btn-mobile-reset').onclick = async () => {
      try {
        await req('/api/gpb/mobile/reset', 'POST');
        showMsg('Токены мобильного API очищены из /data/vault.enc.');
        loadStatus();
        loadDebugSummary();
      } catch (e) { showMsg(e.message, true); }
    };

    document.getElementById('cfg-form').onsubmit = async (ev) => {
      ev.preventDefault();
      try {
        await req('/api/config', 'POST', {
          firefly_url: document.getElementById('cfg-ff-url').value.trim(),
          firefly_token: document.getElementById('cfg-ff-token').value.trim(),
          gpb_entry_url: document.getElementById('cfg-gpb-url').value,
          gpb_transport_mode: document.getElementById('cfg-transport').value,
          gpb_access_code: document.getElementById('cfg-gpb-pin').value.trim(),
          clear_gpb_access_code: document.getElementById('cfg-gpb-pin-clear').checked,
          proxy_url: document.getElementById('cfg-proxy').value.trim(),
          clear_proxy: document.getElementById('cfg-proxy-clear').checked,
          cron_schedule: document.getElementById('cfg-cron').value.trim(),
          lookback_days: Number(document.getElementById('cfg-days').value),
          otp_timeout_seconds: Number(document.getElementById('cfg-otp-timeout').value),
          log_level: document.getElementById('cfg-log').value,
          enable_zenplugins: document.getElementById('cfg-zen').checked,
          auto_create_discovered_accounts: document.getElementById('cfg-auto-acc').checked,
        });
        showMsg('Настройки сохранены локально. Секреты зашифрованы в /data/vault.enc.');
        await loadConfig();
        await loadStatus();
        await loadDebugSummary();
      } catch (e) { showMsg(e.message, true); }
    };

    loadConfig().catch(() => {});
    loadAccounts().catch(() => {});
    loadOperationsPreview().catch(() => {});
    loadStatus();
    loadDebugSummary();
    loadLogs();
    pollTimer = setInterval(() => { loadStatus(); loadDebugSummary(); loadLogs(); }, pollIntervalMs);
  </script>
</body>
</html>`;
}
