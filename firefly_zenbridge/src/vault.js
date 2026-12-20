import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Локальное зашифрованное хранилище секретов (AES-256-GCM) внутри /data/.
 * Данные не покидают сервер пользователя и защищены ключом с правами 0600.
 */
export class LocalVault {
  constructor({ dataDir, logger }) {
    this.keyPath = path.join(dataDir, '.master.key');
    this.vaultPath = path.join(dataDir, 'vault.enc');
    this.logger = logger;
    this.masterKey = this.loadOrCreateMasterKey();
  }

  loadOrCreateMasterKey() {
    if (fs.existsSync(this.keyPath)) {
      const hex = fs.readFileSync(this.keyPath, 'utf8').trim();
      const buf = Buffer.from(hex, 'hex');
      if (buf.length === 32) {
        this.enforcePrivateMode(this.keyPath);
        return buf;
      }
      throw new Error('Повреждён локальный ключ шифрования /data/.master.key');
    }

    const generated = crypto.randomBytes(32);
    fs.writeFileSync(this.keyPath, generated.toString('hex'), { mode: 0o600 });
    this.enforcePrivateMode(this.keyPath);
    this.logger?.info('vault', 'Создан новый мастер-ключ AES-256-GCM (права 0600)');
    return generated;
  }

  enforcePrivateMode(filePath) {
    try {
      fs.chmodSync(filePath, 0o600);
    } catch {
      // Игнорируется на файловых системах без POSIX-прав
    }
  }

  readAll() {
    if (!fs.existsSync(this.vaultPath)) return {};
    try {
      const raw = JSON.parse(fs.readFileSync(this.vaultPath, 'utf8'));
      const iv = Buffer.from(raw.iv, 'base64');
      const tag = Buffer.from(raw.tag, 'base64');
      const data = Buffer.from(raw.data, 'base64');
      const decipher = crypto.createDecipheriv('aes-256-gcm', this.masterKey, iv);
      decipher.setAuthTag(tag);
      const decrypted = Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
      const parsed = JSON.parse(decrypted);
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch (err) {
      this.logger?.error('vault', `Ошибка расшифровки vault.enc: ${err.message}`);
      return {};
    }
  }

  writeAll(obj) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.masterKey, iv);
    const plaintext = Buffer.from(JSON.stringify(obj), 'utf8');
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();

    const payload = {
      v: 1,
      alg: 'aes-256-gcm',
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      data: encrypted.toString('base64'),
      updatedAt: new Date().toISOString(),
    };
    fs.writeFileSync(this.vaultPath, JSON.stringify(payload, null, 2), { mode: 0o600 });
    this.enforcePrivateMode(this.vaultPath);
  }

  get(key) {
    const all = this.readAll();
    return all[key] ?? '';
  }

  set(key, value) {
    const all = this.readAll();
    if (value === undefined || value === null || value === '') {
      delete all[key];
    } else {
      all[key] = String(value);
    }
    this.writeAll(all);
  }

  has(key) {
    const val = this.get(key);
    return typeof val === 'string' && val.length > 0;
  }
}
