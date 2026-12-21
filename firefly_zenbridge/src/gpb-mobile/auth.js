import { buildMobileMeta, MOBILE_ENDPOINTS } from './models.js';

function getInputName(outputs, fallback = 'IDToken1') {
  if (Array.isArray(outputs) && outputs[0]?.name) {
    return String(outputs[0].name);
  }
  return fallback;
}

function getSecondInputName(outputs, fallback = 'IDToken2') {
  if (Array.isArray(outputs) && outputs[1]?.name) {
    return String(outputs[1].name);
  }
  return fallback;
}

/**
 * Экспериментальный клиент цепочки авторизации мобильного протокола ГПБ.
 *
 * Реализует ПОДТВЕРЖДЁННЫЕ шаги 5–10 из журнала:
 *   5: confirm_ip
 *   6–8: confirm_otp_dbo (check_phone -> phone_confirm)
 *   9–10: authContract (actual_password)
 *
 * ЯВНО ОТМЕЧЕННЫЕ ПРОБЕЛЫ (не подтверждены в журнале):
 *   - Шаг 10 -> 11: получение OAuth code из tokenId
 *   - Обновление accessToken через grantType: 'refresh_token'
 *   - Генерация Group-IB GPB-mobileSdkData (НЕ подделывается!)
 */
export async function runMobilePassportAuthFlow({ client, storage, otpQueue, logger }) {
  client.clearCookies();

  // Шаг 5: confirm_ip
  const step5 = await client.requestJson({
    step: 'auth_5_confirm_ip',
    base: 'auth',
    pathWithQuery: `${MOBILE_ENDPOINTS.passportAuth}?realm=%2Fsystem%2Fip&authIndexType=service&authIndexValue=confirm_ip`,
    method: 'POST',
    body: { meta: buildMobileMeta() },
  });

  if (!step5.ok || !step5.json?.data?.tokenId) {
    return {
      ok: false,
      stage: 'confirm_ip',
      diagnosis: step5.wafSuspected ? 'WAF_OR_ANTIFRAUD_REQUIRED' : 'CONFIRM_IP_FAILED',
      httpStatus: step5.status,
      reason: 'Банк не выдал tokenId на шаге confirm_ip (вероятно, требуется валидная антифрод-телеметрия Group-IB).',
    };
  }
  const ipTokenId = String(step5.json.data.tokenId);

  // Шаг 6: init confirm_otp_dbo
  const step6 = await client.requestJson({
    step: 'auth_6_otp_init',
    base: 'auth',
    pathWithQuery: `${MOBILE_ENDPOINTS.passportAuth}?realm=%2Fsystem%2Fmsisdn&authIndexType=service&authIndexValue=confirm_otp_dbo`,
    method: 'POST',
    authorization: ipTokenId,
    body: { meta: buildMobileMeta() },
  });

  const otpAuthId = step6.headers?.get('authid') || step6.headers?.get('authId') || '';
  if (!step6.ok || !otpAuthId) {
    const blockedByAntiFraud =
      step6.status === 403 && step6.wafSuspected && !client.mobileSdkDataProvider;
    return {
      ok: false,
      stage: 'confirm_otp_init',
      diagnosis: blockedByAntiFraud
        ? 'ANTIFRAUD_SDK_REQUIRED'
        : step6.wafSuspected
        ? 'WAF_OR_ANTIFRAUD_REQUIRED'
        : 'OTP_INIT_FAILED',
      httpStatus: step6.status,
      reason: blockedByAntiFraud
        ? 'Подтверждено вживую: шаг 5 (confirm_ip) проходит (HTTP 200), но шаг 6 (confirm_otp_dbo) возвращает HTTP 403 HTML/WAF без телеметрии Group-IB GPB-mobileSdkData. Используйте режим Playwright — он легитимно выполняет официальный скрипт антифрода банка.'
        : 'Не получен authId на шаге инициализации SMS-проверки.',
    };
  }

  const phone = await otpQueue.requestInput({
    source: 'gazprombank-mobile',
    kind: 'phone',
    prompt: 'Мобильный API (тест): введите номер телефона для ГПБ',
  });
  const normalizedPhone = String(phone || '').replace(/\D/g, '');
  const phoneInputName = getInputName(step6.json?.data?.outputs, 'IDToken1');

  // Шаг 7: check_phone
  const step7 = await client.requestJson({
    step: 'auth_7_check_phone',
    base: 'auth',
    pathWithQuery: `${MOBILE_ENDPOINTS.passportAuth}?realm=%2Fsystem%2Fmsisdn&authIndexType=service&authIndexValue=confirm_otp_dbo`,
    method: 'POST',
    authId: otpAuthId,
    body: {
      meta: buildMobileMeta(),
      data: {
        inputs: [{ name: phoneInputName, value: normalizedPhone }],
        stage: 'check_phone',
      },
    },
  });

  if (!step7.ok || step7.json?.data?.stage !== 'phone_confirm') {
    return {
      ok: false,
      stage: 'check_phone',
      diagnosis: step7.wafSuspected ? 'WAF_OR_ANTIFRAUD_REQUIRED' : 'CHECK_PHONE_FAILED',
      httpStatus: step7.status,
      reason: 'Банк не перешёл на этап подтверждения SMS-кода (phone_confirm).',
    };
  }

  const otpCode = await otpQueue.requestInput({
    source: 'gazprombank-mobile',
    kind: 'otp',
    prompt: 'Мобильный API (тест): введите код из SMS/Push',
  });
  const otpInputName = getInputName(step7.json?.data?.outputs, 'IDToken1');
  const actionInputName = getSecondInputName(step7.json?.data?.outputs, 'IDToken2');

  // Шаг 8: phone_confirm
  const step8 = await client.requestJson({
    step: 'auth_8_phone_confirm',
    base: 'auth',
    pathWithQuery: `${MOBILE_ENDPOINTS.passportAuth}?realm=%2Fsystem%2Fmsisdn&authIndexType=service&authIndexValue=confirm_otp_dbo`,
    method: 'POST',
    authId: otpAuthId,
    body: {
      meta: buildMobileMeta(),
      data: {
        inputs: [
          { name: otpInputName, value: String(otpCode || '').trim() },
          { name: actionInputName, value: 'Check' },
        ],
        stage: 'phone_confirm',
      },
    },
  });

  if (!step8.ok || !step8.json?.data?.tokenId) {
    return {
      ok: false,
      stage: 'phone_confirm',
      diagnosis: step8.wafSuspected ? 'WAF_OR_ANTIFRAUD_REQUIRED' : 'OTP_CONFIRM_FAILED',
      httpStatus: step8.status,
      reason: 'SMS-код не подтверждён банком.',
    };
  }

  // Шаг 9: init authContract
  const step9 = await client.requestJson({
    step: 'auth_9_password_init',
    base: 'auth',
    pathWithQuery: `${MOBILE_ENDPOINTS.passportAuth}?realm=%2Fb2c%2Fperson&authIndexType=service&authIndexValue=authContract`,
    method: 'POST',
    body: { meta: buildMobileMeta() },
  });

  const pwdAuthId = step9.headers?.get('authid') || step9.headers?.get('authId') || '';
  if (!step9.ok || !pwdAuthId) {
    return {
      ok: false,
      stage: 'authContract_init',
      diagnosis: step9.wafSuspected ? 'WAF_OR_ANTIFRAUD_REQUIRED' : 'PASSWORD_INIT_FAILED',
      httpStatus: step9.status,
      reason: 'Не получен authId на этапе ввода пароля (authContract).',
    };
  }

  const password = await otpQueue.requestInput({
    source: 'gazprombank-mobile',
    kind: 'password',
    prompt: 'Мобильный API (тест): введите пароль от личного кабинета ГПБ',
  });
  const pwdInputName = getInputName(step9.json?.data?.outputs, 'IDToken1');

  // Шаг 10: actual_password
  const step10 = await client.requestJson({
    step: 'auth_10_actual_password',
    base: 'auth',
    pathWithQuery: `${MOBILE_ENDPOINTS.passportAuth}?realm=%2Fb2c%2Fperson&authIndexType=service&authIndexValue=authContract`,
    method: 'POST',
    authId: pwdAuthId,
    body: {
      meta: buildMobileMeta(),
      data: {
        inputs: [{ name: pwdInputName, value: String(password || '') }],
        stage: 'actual_password',
      },
    },
  });

  if (!step10.ok || !step10.json?.data?.tokenId) {
    return {
      ok: false,
      stage: 'actual_password',
      diagnosis: step10.wafSuspected ? 'WAF_OR_ANTIFRAUD_REQUIRED' : 'PASSWORD_CONFIRM_FAILED',
      httpStatus: step10.status,
      reason: 'Банк отклонил пароль на этапе actual_password.',
    };
  }

  const gd1 = step10.headers?.get('gd1') || '';
  const se2 = step10.headers?.get('se2') || '';
  storage.saveTokens({ gd1, se2 });

  logger?.info(
    'gpb-mobile',
    'Шаги 5–10 Passport пройдены; промежуточный шаг 10→11 (получение OAuth code) не зафиксирован в журнале и требует проверки.'
  );

  return {
    ok: false,
    stage: 'oauth_authorize_missing',
    diagnosis: 'OAUTH_STEP_UNCONFIRMED',
    httpStatus: step10.status,
    hasGd1: Boolean(gd1),
    hasSe2: Boolean(se2),
    reason:
      'Подтверждённые шаги 5–10 выполнены (пароль принят), но промежуточный запрос 10→11 для получения OAuth code отсутствует в журнале.',
  };
}

/**
 * Экспериментальный обмен сохранённого refreshToken на новый accessToken.
 * В предоставленном журнале вызов refresh_token отсутствует (журнал снят при isFirstRun: true),
 * поэтому точные параметры/заголовки подлежат проверке по отчёту диагностики.
 */
export async function tryRefreshMobileToken({ client, storage, logger }) {
  const tokens = storage.loadTokens();
  if (!tokens.refreshToken) {
    return { ok: false, reason: 'no_refresh_token', diagnosis: 'NO_REFRESH_TOKEN' };
  }

  const res = await client.requestJson({
    step: 'oauth_refresh_probe',
    base: 'auth',
    pathWithQuery: `${MOBILE_ENDPOINTS.oauthToken}?realm=/b2c/person`,
    method: 'POST',
    includeDeviceProfile: true,
    body: {
      data: {
        refreshToken: tokens.refreshToken,
        grantType: 'refresh_token',
      },
      meta: buildMobileMeta(),
    },
  });

  if (!res.ok || !res.json?.data?.accessToken) {
    logger?.warn(
      'gpb-mobile',
      `Пробный refresh_token не вернул accessToken (HTTP ${res.status}, errCode=${res.errorCode || 'none'})`
    );
    return {
      ok: false,
      status: res.status,
      wafSuspected: res.wafSuspected,
      diagnosis: res.wafSuspected ? 'WAF_OR_ANTIFRAUD_REQUIRED' : 'REFRESH_FAILED',
    };
  }

  storage.saveTokens({
    accessToken: String(res.json.data.accessToken),
    refreshToken: res.json.data.refreshToken ? String(res.json.data.refreshToken) : undefined,
    expiresInSec: Number(res.json.data.expiresIn) || 900,
    isRefresh: true,
  });

  return { ok: true, status: res.status, rotatedRefresh: Boolean(res.json.data.refreshToken) };
}
