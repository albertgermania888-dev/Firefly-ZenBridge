/**
 * Очередь интерактивного ввода данных (номер телефона / SMS / OTP)
 * строго через локальную веб-страницу аддона.
 * Введённые значения живут только в оперативной памяти и никогда не попадают на диск или в логи.
 */
export class OtpQueue {
  constructor({ timeoutSeconds = 180, logger }) {
    this.timeoutMs = timeoutSeconds * 1000;
    this.logger = logger;
    this.pending = null;
  }

  hasPending() {
    return this.pending !== null;
  }

  getPendingMeta() {
    if (!this.pending) return null;
    return {
      source: this.pending.source,
      kind: this.pending.kind,
      prompt: this.pending.prompt,
      expiresAt: this.pending.expiresAt,
      timeoutSeconds: Math.round(this.timeoutMs / 1000),
    };
  }

  requestInput({ source, kind = 'otp', prompt = 'Введите одноразовый SMS/Push-код' }) {
    if (this.pending) {
      return Promise.reject(
        new Error(`Уже ожидается ввод для «${this.pending.source}»`)
      );
    }

    const expiresAt = Date.now() + this.timeoutMs;
    const timeoutSec = Math.round(this.timeoutMs / 1000);

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (!this.pending) return;
        this.pending = null;
        this.logger.warn('auth', `Таймаут ожидания ввода (${kind}) для ${source} (${timeoutSec}с)`);
        reject(new Error(`INPUT_TIMEOUT:${source}`));
      }, this.timeoutMs);

      this.pending = { source, kind, prompt, expiresAt, timer, resolve, reject };
      this.logger.info('auth', `Ожидание ввода (${kind}) на веб-странице аддона для ${source}`);
    });
  }

  requestCode({ source, prompt }) {
    return this.requestInput({ source, kind: 'otp', prompt });
  }

  submit(rawValue) {
    if (!this.pending) {
      return { ok: false, reason: 'Сейчас нет активного запроса ввода.' };
    }
    const cleaned = String(rawValue ?? '').trim();
    if (!cleaned || cleaned.length > 64) {
      return { ok: false, reason: 'Некорректное значение.' };
    }
    const current = this.pending;
    this.pending = null;
    clearTimeout(current.timer);
    this.logger.info('auth', `Значение (${current.kind}) передано в обработчик ${current.source} (скрыто)`);
    current.resolve(cleaned);
    return { ok: true, source: current.source, kind: current.kind };
  }

  cancel(reason = 'Отменено пользователем') {
    if (!this.pending) {
      return { ok: false, reason: 'Нет активного ожидания.' };
    }
    const current = this.pending;
    this.pending = null;
    clearTimeout(current.timer);
    this.logger.info('auth', `Ожидание ввода (${current.kind}) для ${current.source} отменено`);
    current.reject(new Error(`INPUT_CANCELLED:${reason}`));
    return { ok: true, source: current.source };
  }
}
