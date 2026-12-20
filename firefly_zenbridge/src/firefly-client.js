/**
 * Обёртка над Firefly III REST API v1.
 * Поддерживает:
 * - чтение/создание счетов (включая разделение «ГПБ Карта» и «ГПБ Накопительный»)
 * - поиск дублей по external_id и internal_reference
 * - создание withdrawal / deposit / transfer
 * - обновление категорий, описаний и тегов транзакций
 * - exponential backoff для 429/5xx и сетевых сбоев
 */
export class FireflyClient {
  constructor({ baseUrl, token, currency = 'RUB', logger }) {
    this.baseUrl = String(baseUrl || '').replace(/\/+$/, '');
    this.token = token || '';
    this.currency = currency;
    this.logger = logger;
    this.accountCache = null;
  }

  isConfigured() {
    return Boolean(this.baseUrl && this.token);
  }

  async request(method, apiPath, body, attempt = 1) {
    if (!this.isConfigured()) {
      throw new Error('Firefly III не настроен (firefly_url / firefly_token)');
    }

    const url = `${this.baseUrl}/api/v1${apiPath}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 20000);

    try {
      const res = await fetch(url, {
        method,
        signal: controller.signal,
        headers: {
          Authorization: `Bearer ${this.token}`,
          Accept: 'application/vnd.api+json',
          'Content-Type': 'application/json',
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });

      if ((res.status === 429 || res.status >= 500) && attempt < 4) {
        const delayMs = Math.min(8000, 500 * 2 ** attempt);
        this.logger.warn('firefly', `HTTP ${res.status} на ${method} ${apiPath}, повтор через ${delayMs}мс`);
        await new Promise((r) => setTimeout(r, delayMs));
        return this.request(method, apiPath, body, attempt + 1);
      }

      if (res.status === 204) {
        return null;
      }

      const text = await res.text();
      let json = null;
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        json = null;
      }

      if (!res.ok) {
        const errMsg = json?.message || `HTTP ${res.status} ${res.statusText}`;
        const err = new Error(`Firefly API error (${method} ${apiPath}): ${errMsg}`);
        err.status = res.status;
        err.payload = json;
        throw err;
      }
      return json;
    } catch (err) {
      if (err.name === 'AbortError' && attempt < 3) {
        return this.request(method, apiPath, body, attempt + 1);
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  async ping() {
    const res = await this.request('GET', '/about');
    return res?.data || { status: 'ok' };
  }

  async listAccounts(type = 'asset', forceRefresh = false) {
    if (!forceRefresh && this.accountCache && type === 'asset') {
      return this.accountCache;
    }
    const res = await this.request('GET', `/accounts?type=${encodeURIComponent(type)}&limit=100`);
    const items = (res?.data || []).map((row) => ({
      id: row.id,
      name: row.attributes?.name,
      type: row.attributes?.type,
      accountRole: row.attributes?.account_role,
      currencyCode: row.attributes?.currency_code,
      currentBalance: Number(row.attributes?.current_balance ?? 0),
      iban: row.attributes?.iban || null,
      accountNumber: row.attributes?.account_number || null,
      notes: row.attributes?.notes || '',
    }));
    if (type === 'asset') {
      this.accountCache = items;
    }
    return items;
  }

  /**
   * Найти или создать активный счёт в Firefly III.
   * Поддерживает раздельные счета для «ГПБ Карта» и «ГПБ Накопительный».
   */
  async ensureAssetAccount({ name, accountRole = 'defaultAsset', notes = '', currencyCode }) {
    const accounts = await this.listAccounts('asset');
    const existing = accounts.find(
      (a) => a.name && a.name.trim().toLowerCase() === name.trim().toLowerCase()
    );
    if (existing) return existing;

    this.logger.info('firefly', `Создание счёта "${name}" (${accountRole})`);
    const created = await this.request('POST', '/accounts', {
      name,
      type: 'asset',
      account_role: accountRole,
      currency_code: currencyCode || this.currency,
      notes,
      active: true,
    });
    this.accountCache = null;
    return {
      id: created?.data?.id,
      name: created?.data?.attributes?.name || name,
      type: 'asset',
      accountRole,
      currencyCode: currencyCode || this.currency,
      currentBalance: 0,
    };
  }

  async listCategories() {
    const res = await this.request('GET', '/categories?limit=100');
    return (res?.data || []).map((row) => ({
      id: row.id,
      name: row.attributes?.name,
    }));
  }

  async listTransactions({ start, end, limit = 100 }) {
    const params = new URLSearchParams({ limit: String(limit) });
    if (start) params.set('start', start);
    if (end) params.set('end', end);
    const res = await this.request('GET', `/transactions?${params.toString()}`);
    return (res?.data || []).flatMap((group) =>
      (group.attributes?.transactions || []).map((tx) => ({
        groupId: group.id,
        transactionJournalId: tx.transaction_journal_id,
        type: tx.type,
        date: tx.date,
        amount: Number(tx.amount),
        currencyCode: tx.currency_code,
        description: tx.description,
        categoryName: tx.category_name,
        sourceName: tx.source_name,
        sourceId: tx.source_id,
        destinationName: tx.destination_name,
        destinationId: tx.destination_id,
        externalId: tx.external_id,
        internalReference: tx.internal_reference,
        tags: tx.tags || [],
        notes: tx.notes || '',
      }))
    );
  }

  /**
   * Найти существующую транзакцию по external_id для защиты от дублей.
   */
  async findByExternalId(externalId) {
    if (!externalId) return null;
    try {
      const query = encodeURIComponent(`external_id:"${externalId}"`);
      const res = await this.request('GET', `/search/transactions?query=${query}`);
      const rows = res?.data || [];
      for (const group of rows) {
        const hit = (group.attributes?.transactions || []).find(
          (tx) => tx.external_id === externalId
        );
        if (hit) {
          return { groupId: group.id, ...hit };
        }
      }
      return null;
    } catch (err) {
      this.logger.warn('firefly', `Ошибка поиска external_id: ${err.message}`);
      return null;
    }
  }

  async createTransaction({
    type,
    date,
    amount,
    currencyCode,
    description,
    sourceId,
    sourceName,
    destinationId,
    destinationName,
    categoryName,
    externalId,
    internalReference,
    tags = [],
    notes = '',
  }) {
    if (externalId) {
      const existing = await this.findByExternalId(externalId);
      if (existing) {
        return { skippedDuplicate: true, groupId: existing.groupId, externalId };
      }
    }

    const tx = {
      type,
      date,
      amount: Math.abs(Number(amount)).toFixed(2),
      currency_code: currencyCode || this.currency,
      description: String(description || 'Операция').slice(0, 250),
      external_id: externalId || undefined,
      internal_reference: internalReference || undefined,
      category_name: categoryName || undefined,
      tags: Array.isArray(tags) ? tags.slice(0, 12) : [],
      notes: String(notes || '').slice(0, 2000),
    };

    if (sourceId) tx.source_id = String(sourceId);
    else if (sourceName) tx.source_name = String(sourceName);

    if (destinationId) tx.destination_id = String(destinationId);
    else if (destinationName) tx.destination_name = String(destinationName);

    try {
      const res = await this.request('POST', '/transactions', {
        error_if_duplicate_hash: true,
        apply_rules: true,
        fire_webhooks: true,
        transactions: [tx],
      });
      return {
        skippedDuplicate: false,
        groupId: res?.data?.id,
        externalId,
      };
    } catch (err) {
      // Firefly III возвращает 422 при срабатывании error_if_duplicate_hash
      if (err.status === 422 && /duplicate/i.test(err.message)) {
        return { skippedDuplicate: true, externalId };
      }
      throw err;
    }
  }

  async updateTransaction(groupId, patch) {
    const res = await this.request('PUT', `/transactions/${encodeURIComponent(groupId)}`, {
      apply_rules: false,
      fire_webhooks: false,
      transactions: [patch],
    });
    return res?.data;
  }

  async searchTransactions(query, limit = 15) {
    const res = await this.request(
      'GET',
      `/search/transactions?query=${encodeURIComponent(query)}&limit=${limit}`
    );
    return (res?.data || []).flatMap((group) =>
      (group.attributes?.transactions || []).map((tx) => ({
        groupId: group.id,
        type: tx.type,
        date: tx.date,
        amount: Number(tx.amount),
        description: tx.description,
        categoryName: tx.category_name,
        sourceName: tx.source_name,
        destinationName: tx.destination_name,
        externalId: tx.external_id,
      }))
    );
  }
}
