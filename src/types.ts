export type TabId = 'overview' | 'addon-ui' | 'normalizer' | 'repo' | 'config' | 'docs';

export interface RepoFileEntry {
  path: string;
  size: number;
  lines: number;
  category: string;
}

export interface RepoTreeResponse {
  files: RepoFileEntry[];
  totalFiles: number;
  totalLines: number;
  totalBytes: number;
}

export interface RawSampleOperation {
  source: string;
  account: string;
  date: string;
  amount: number;
  currency: string;
  description: string;
}

export interface NormalizedOperation {
  externalId: string;
  type: 'withdrawal' | 'deposit' | 'transfer';
  date: string;
  amount: number;
  currency: string;
  description: string;
  category: string;
  sourceAccount: string;
  destinationAccount: string;
  isInternalTransfer: boolean;
  mergedFromIds: string[];
  tags?: string[];
  rationale?: string;
}

export interface NormalizeResponse {
  engine: string;
  preparedCount: number;
  operations: NormalizedOperation[];
  transferMatchesCount: number;
  singleLegTransfersCount?: number;
  notes: string[];
}

export interface BankRoadmapItem {
  id: string;
  name: string;
  accounts: string;
  domainAllowlist: string;
  stage: 'Активен (Этап 1)' | 'В планах';
}
