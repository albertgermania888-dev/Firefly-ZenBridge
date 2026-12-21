import crypto from 'node:crypto';
import { MOBILE_DEFAULTS } from './models.js';

const KEYS = Object.freeze({
  deviceId: 'gpb_mobile_device_id',
  deviceModel: 'gpb_mobile_device_model',
  deviceName: 'gpb_mobile_device_name',
  accessToken: 'gpb_mobile_access_token',
  refreshToken: 'gpb_mobile_refresh_token',
  tokenExpiresAt: 'gpb_mobile_token_expires_at',
  gd1: 'gpb_mobile_gd1',
  se2: 'gpb_mobile_se2',
  lastAuthAt: 'gpb_mobile_last_auth_at',
  lastRefreshAt: 'gpb_mobile_last_refresh_at',
});

/**
 * Зашифрованное хранилище состояния мобильного клиента поверх существующего LocalVault (AES-256-GCM).
 * Пароль пользователя и SMS/OTP-коды здесь НИКОГДА не сохраняются.
 */
export class GpbMobileStorage {
  constructor({ vault, logger }) {
    this.vault = vault;
    this.logger = logger;
  }

  hasVault() {
    return Boolean(this.vault && typeof this.vault.get === 'function' && typeof this.vault.set === 'function');
  }

  getOrCreateDeviceIdentity() {
    if (!this.hasVault()) {
      return {
        deviceId: crypto.randomUUID(),
        deviceModel: MOBILE_DEFAULTS.deviceModel,
        deviceName: MOBILE_DEFAULTS.deviceName,
        ephemeral: true,
      };
    }

    let deviceId = this.vault.get(KEYS.deviceId);
    if (!deviceId) {
      deviceId = crypto.randomUUID();
      this.vault.set(KEYS.deviceId, deviceId);
      this.logger?.info('gpb-mobile', 'Создан новый постоянный GPB-deviceId (зашифрован в vault.enc)');
    }
    const deviceModel = this.vault.get(KEYS.deviceModel) || MOBILE_DEFAULTS.deviceModel;
    const deviceName = this.vault.get(KEYS.deviceName) || MOBILE_DEFAULTS.deviceName;
    return { deviceId, deviceModel, deviceName, ephemeral: false };
  }

  loadTokens() {
    if (!this.hasVault()) {
      return {
        accessToken: '',
        refreshToken: '',
        tokenExpiresAt: 0,
        gd1: '',
        se2: '',
        lastAuthAt: null,
        lastRefreshAt: null,
      };
    }
    const rawExp = Number(this.vault.get(KEYS.tokenExpiresAt) || 0);
    return {
      accessToken: this.vault.get(KEYS.accessToken) || '',
      refreshToken: this.vault.get(KEYS.refreshToken) || '',
      tokenExpiresAt: Number.isFinite(rawExp) ? rawExp : 0,
      gd1: this.vault.get(KEYS.gd1) || '',
      se2: this.vault.get(KEYS.se2) || '',
      lastAuthAt: this.vault.get(KEYS.lastAuthAt) || null,
      lastRefreshAt: this.vault.get(KEYS.lastRefreshAt) || null,
    };
  }

  saveTokens({ accessToken, refreshToken, expiresInSec, gd1, se2, isRefresh = false }) {
    if (!this.hasVault()) return false;
    const nowIso = new Date().toISOString();
    if (accessToken !== undefined) {
      this.vault.set(KEYS.accessToken, accessToken || '');
    }
    if (refreshToken !== undefined && refreshToken) {
      this.vault.set(KEYS.refreshToken, refreshToken);
    }
    if (expiresInSec !== undefined) {
      const ttl = Math.max(30, Number(expiresInSec) || MOBILE_DEFAULTS.tokenDefaultExpiresInSec);
      this.vault.set(KEYS.tokenExpiresAt, String(Date.now() + ttl * 1000));
    }
    if (gd1 !== undefined && gd1) {
      this.vault.set(KEYS.gd1, gd1);
    }
    if (se2 !== undefined && se2) {
      this.vault.set(KEYS.se2, se2);
    }
    if (isRefresh) {
      this.vault.set(KEYS.lastRefreshAt, nowIso);
    } else if (accessToken) {
      this.vault.set(KEYS.lastAuthAt, nowIso);
    }
    return true;
  }

  clearTokens({ resetDeviceId = false } = {}) {
    if (!this.hasVault()) return;
    this.vault.set(KEYS.accessToken, '');
    this.vault.set(KEYS.refreshToken, '');
    this.vault.set(KEYS.tokenExpiresAt, '');
    this.vault.set(KEYS.gd1, '');
    this.vault.set(KEYS.se2, '');
    this.vault.set(KEYS.lastAuthAt, '');
    this.vault.set(KEYS.lastRefreshAt, '');
    if (resetDeviceId) {
      this.vault.set(KEYS.deviceId, '');
    }
  }

  getKnownSecrets() {
    if (!this.hasVault()) return [];
    const tokens = this.loadTokens();
    const identity = this.vault.get(KEYS.deviceId);
    return [identity, tokens.accessToken, tokens.refreshToken, tokens.gd1, tokens.se2].filter(
      (s) => typeof s === 'string' && s.length >= 6
    );
  }

  getStatusSummary() {
    const tokens = this.loadTokens();
    const hasDeviceId = this.hasVault() ? this.vault.has(KEYS.deviceId) : false;
    const now = Date.now();
    const accessValid = Boolean(tokens.accessToken && tokens.tokenExpiresAt > now + 30_000);
    return {
      hasDeviceId,
      hasAccessToken: Boolean(tokens.accessToken),
      hasRefreshToken: Boolean(tokens.refreshToken),
      hasGd1: Boolean(tokens.gd1),
      hasSe2: Boolean(tokens.se2),
      accessTokenValid: accessValid,
      accessExpiresInSec: accessValid ? Math.max(0, Math.round((tokens.tokenExpiresAt - now) / 1000)) : 0,
      lastAuthAt: tokens.lastAuthAt,
      lastRefreshAt: tokens.lastRefreshAt,
    };
  }
}
