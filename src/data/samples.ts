import type { BankRoadmapItem, RawSampleOperation } from '../types';

export const BANK_ROADMAP: BankRoadmapItem[] = [
  {
    id: 'gazprombank',
    name: 'Газпромбанк',
    accounts: 'Все карты, текущие, накопительные, вклады и кредитки',
    domainAllowlist: '*.gpb.ru · *.gazprombank.ru',
    stage: 'Активен (Этап 1)',
  },
  {
    id: 'tbank',
    name: 'Т-Банк',
    accounts: 'Все карты и счета банка',
    domainAllowlist: 'Будет добавлен на Этапе 2',
    stage: 'В планах',
  },
  {
    id: 'alfabank',
    name: 'Альфа-Банк',
    accounts: 'Все карты и счета банка',
    domainAllowlist: 'Будет добавлен на Этапе 2',
    stage: 'В планах',
  },
  {
    id: 'sberbank',
    name: 'Сбербанк',
    accounts: 'Все карты и счета банка',
    domainAllowlist: 'Будет добавлен на Этапе 2',
    stage: 'В планах',
  },
  {
    id: 'ozon',
    name: 'Ozon',
    accounts: 'Ozon Банк и заказы',
    domainAllowlist: 'Будет добавлен на Этапе 3',
    stage: 'В планах',
  },
  {
    id: 'yandex',
    name: 'Яндекс',
    accounts: 'Яндекс Пэй',
    domainAllowlist: 'Будет добавлен на Этапе 3',
    stage: 'В планах',
  },
  {
    id: 'wildberries',
    name: 'Wildberries',
    accounts: 'WB Кошелёк',
    domainAllowlist: 'Будет добавлен на Этапе 3',
    stage: 'В планах',
  },
];

export const GPB_DISCOVERED_SAMPLE_ACCOUNTS = [
  {
    bankAccountId: 'gpb-card-4821',
    bankName: 'Дебетовая карта Мир •• 4821',
    fireflyName: 'Дебетовая карта Мир •• 4821',
    last4: '4821',
    accountRole: 'defaultAsset',
  },
  {
    bankAccountId: 'gpb-sav-8841',
    bankName: 'Накопительный счёт •• 8841',
    fireflyName: 'Накопительный счёт •• 8841',
    last4: '8841',
    accountRole: 'savingAsset',
  },
  {
    bankAccountId: 'gpb-cc-1024',
    bankName: 'Кредитная карта •• 1024',
    fireflyName: 'Кредитная карта •• 1024',
    last4: '1024',
    accountRole: 'ccAsset',
  },
  {
    bankAccountId: 'gpb-dep-3310',
    bankName: 'Вклад «Новые деньги» •• 3310',
    fireflyName: 'Вклад «Новые деньги» •• 3310',
    last4: '3310',
    accountRole: 'savingAsset',
  },
];

export const GPB_OWNED_ACCOUNTS = GPB_DISCOVERED_SAMPLE_ACCOUNTS.map((a) => a.fireflyName);

export const GPB_SAMPLE_OPERATIONS: RawSampleOperation[] = [
  {
    source: 'gazprombank',
    account: 'Дебетовая карта Мир •• 4821',
    date: '2026-12-17T09:14:00+03:00',
    amount: -15000,
    currency: 'RUB',
    description: 'SBP_INTERNAL Перевод на накопительный счёт *8841',
  },
  {
    source: 'gazprombank',
    account: 'Накопительный счёт •• 8841',
    date: '2026-12-17T09:14:18+03:00',
    amount: 15000,
    currency: 'RUB',
    description: 'Пополнение накопительного счёта с карты *4821',
  },
  {
    source: 'gazprombank',
    account: 'Дебетовая карта Мир •• 4821',
    date: '2026-12-17T18:40:00+03:00',
    amount: -15000,
    currency: 'RUB',
    description: 'SBP_INTERNAL Перевод на накопительный счёт *8841',
  },
  {
    source: 'gazprombank',
    account: 'Накопительный счёт •• 8841',
    date: '2026-12-17T18:40:12+03:00',
    amount: 15000,
    currency: 'RUB',
    description: 'Пополнение накопительного счёта с карты *4821',
  },
  {
    source: 'gazprombank',
    account: 'Дебетовая карта Мир •• 4821',
    date: '2026-12-16T15:10:00+03:00',
    amount: -8500,
    currency: 'RUB',
    description: 'Погашение кредитной карты *1024',
  },
  {
    source: 'gazprombank',
    account: 'Кредитная карта •• 1024',
    date: '2026-12-16T15:10:40+03:00',
    amount: 8500,
    currency: 'RUB',
    description: 'Поступление с карты *4821',
  },
  {
    source: 'gazprombank',
    account: 'Дебетовая карта Мир •• 4821',
    date: '2026-12-16T12:00:00+03:00',
    amount: -50000,
    currency: 'RUB',
    description: 'Перевод на вклад *3310 (односторонняя выгрузка)',
  },
  {
    source: 'gazprombank',
    account: 'Дебетовая карта Мир •• 4821',
    date: '2026-12-17T13:22:00+03:00',
    amount: -1845.5,
    currency: 'RUB',
    description: 'CARD*4821 PYATEROCHKA 14922 MCC 5411 MOSCOW',
  },
  {
    source: 'gazprombank',
    account: 'Накопительный счёт •• 8841',
    date: '2026-12-15T00:05:00+03:00',
    amount: 1420.35,
    currency: 'RUB',
    description: 'Начисление процентов на остаток (капитализация)',
  },
  {
    source: 'gazprombank',
    account: 'Дебетовая карта Мир •• 4821',
    date: '2026-12-15T11:00:00+03:00',
    amount: 95000,
    currency: 'RUB',
    description: 'Зачисление заработной платы',
  },
];
