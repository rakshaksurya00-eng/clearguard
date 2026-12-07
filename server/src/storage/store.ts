import fs from 'node:fs/promises';
import path from 'node:path';
import type { BlockedNumber, StoredReport } from '@clearguard/shared';

interface PersistedDatabase {
  reports: StoredReport[];
  blockedNumbers: BlockedNumber[];
  userPhoneNumber: string | null;
}

const EMPTY_DB: PersistedDatabase = {
  reports: [],
  blockedNumbers: [],
  userPhoneNumber: null,
};

export function normalizePhoneDigits(raw: string): string {
  return raw.replace(/[^\d]/g, '');
}

export class DataStore {
  private readonly filePath: string;
  private db: PersistedDatabase = structuredClone(EMPTY_DB);
  private loaded = false;

  constructor(dataDir: string) {
    this.filePath = path.join(dataDir, 'store.json');
  }

  async init(): Promise<void> {
    if (this.loaded) return;
    await fs.mkdir(path.dirname(this.filePath), { recursive: true });
    try {
      const raw = await fs.readFile(this.filePath, 'utf8');
      const parsed = JSON.parse(raw) as Partial<PersistedDatabase>;
      this.db = {
        reports: parsed.reports ?? [],
        blockedNumbers: parsed.blockedNumbers ?? [],
        userPhoneNumber: parsed.userPhoneNumber ?? null,
      };
    } catch {
      this.db = structuredClone(EMPTY_DB);
      await this.flush();
    }
    this.loaded = true;
  }

  private async flush(): Promise<void> {
    const tmpPath = `${this.filePath}.tmp`;
    await fs.writeFile(tmpPath, JSON.stringify(this.db, null, 2), 'utf8');
    await fs.rename(tmpPath, this.filePath);
  }

  async saveReport(report: StoredReport): Promise<StoredReport> {
    await this.init();
    this.db.reports.unshift(report);
    await this.flush();
    return report;
  }

  async listReports(): Promise<StoredReport[]> {
    await this.init();
    return [...this.db.reports];
  }

  async deleteReport(id: string): Promise<boolean> {
    await this.init();
    const before = this.db.reports.length;
    this.db.reports = this.db.reports.filter((r) => r.id !== id);
    if (this.db.reports.length !== before) {
      await this.flush();
      return true;
    }
    return false;
  }

  async addBlockedNumber(entry: BlockedNumber): Promise<BlockedNumber> {
    await this.init();
    const existingIdx = this.db.blockedNumbers.findIndex(
      (b) => b.normalizedDigits === entry.normalizedDigits
    );
    if (existingIdx >= 0) {
      this.db.blockedNumbers[existingIdx] = entry;
    } else {
      this.db.blockedNumbers.unshift(entry);
    }
    await this.flush();
    return entry;
  }

  async listBlockedNumbers(): Promise<BlockedNumber[]> {
    await this.init();
    return [...this.db.blockedNumbers];
  }

  async findBlockedNumber(rawPhone: string): Promise<BlockedNumber | null> {
    await this.init();
    const digits = normalizePhoneDigits(rawPhone);
    if (digits.length < 6) return null;
    return (
      this.db.blockedNumbers.find(
        (b) =>
          b.normalizedDigits === digits ||
          (digits.length >= 10 && b.normalizedDigits.endsWith(digits.slice(-10))) ||
          (b.normalizedDigits.length >= 10 && digits.endsWith(b.normalizedDigits.slice(-10)))
      ) ?? null
    );
  }

  async countReportsForPhone(rawPhone: string): Promise<number> {
    await this.init();
    const digits = normalizePhoneDigits(rawPhone);
    if (digits.length < 6) return 0;
    return this.db.reports.filter((r) => {
      if (r.indicatorType !== 'phone') return false;
      const reportDigits = normalizePhoneDigits(r.maskedIndicator);
      if (reportDigits.length < 6) return false;
      return (
        reportDigits === digits ||
        (digits.length >= 10 && reportDigits.endsWith(digits.slice(-10))) ||
        (reportDigits.length >= 10 && digits.endsWith(reportDigits.slice(-10)))
      );
    }).length;
  }

  async deleteBlockedNumber(id: string): Promise<boolean> {
    await this.init();
    const before = this.db.blockedNumbers.length;
    this.db.blockedNumbers = this.db.blockedNumbers.filter((b) => b.id !== id);
    if (this.db.blockedNumbers.length !== before) {
      await this.flush();
      return true;
    }
    return false;
  }

  async getUserPhoneNumber(): Promise<string | null> {
    await this.init();
    return this.db.userPhoneNumber;
  }

  async setUserPhoneNumber(phone: string | null): Promise<string | null> {
    await this.init();
    this.db.userPhoneNumber = phone;
    await this.flush();
    return this.db.userPhoneNumber;
  }

  async clearAllData(): Promise<void> {
    await this.init();
    this.db = { reports: [], blockedNumbers: [], userPhoneNumber: null };
    await this.flush();
  }
}
