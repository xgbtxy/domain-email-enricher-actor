import { Actor } from 'apify';
import type { ChargeEventName, ChargeRecord } from './types.js';

export const PPE_PRICES_USD: Record<ChargeEventName, number> = {
  'actor-start': 0.002,
  'domain-enriched': 0.008,
  'email-checked': 0.005,
};

export interface ChargeClient {
  charge: (options: { eventName: string; count?: number }) => Promise<unknown>;
}

export class ChargeTracker {
  private readonly records: ChargeRecord[] = [];
  private readonly client: ChargeClient;
  private readonly maxTotalChargeUsd: number;

  constructor(client?: ChargeClient, maxTotalChargeUsd = 0) {
    this.client = client ?? {
      charge: async (options) => Actor.charge(options),
    };
    this.maxTotalChargeUsd = maxTotalChargeUsd > 0 ? maxTotalChargeUsd : 0;
  }

  canAfford(eventName: ChargeEventName, count = 1): boolean {
    if (this.maxTotalChargeUsd <= 0) return true;
    const nextUsd = Number((PPE_PRICES_USD[eventName] * count).toFixed(6));
    const projected = Number((this.getTotalChargedUsd() + nextUsd).toFixed(6));
    return projected <= this.maxTotalChargeUsd + 1e-9;
  }

  /**
   * Safely invokes Apify Actor.charge with a local fallback when running
   * outside Apify Cloud (e.g., local dry-runs or unit tests).
   * Enforces maxTotalChargeUsd when configured (> 0).
   */
  async safeCharge(eventName: ChargeEventName, count = 1): Promise<ChargeRecord | null> {
    if (count <= 0) {
      throw new Error(`Charge count must be positive, received ${count}`);
    }
    if (!this.canAfford(eventName, count)) {
      return null;
    }

    const unitPriceUsd = PPE_PRICES_USD[eventName];
    const totalUsd = Number((unitPriceUsd * count).toFixed(6));
    let mode: 'apify' | 'local-fallback' = 'apify';

    try {
      await this.client.charge({ eventName, count });
    } catch {
      mode = 'local-fallback';
    }

    const record: ChargeRecord = {
      eventName,
      count,
      unitPriceUsd,
      totalUsd,
      mode,
    };
    this.records.push(record);
    return record;
  }

  getRecords(): ChargeRecord[] {
    return [...this.records];
  }

  getTotalChargedUsd(): number {
    const sum = this.records.reduce((acc, r) => acc + r.totalUsd, 0);
    return Number(sum.toFixed(6));
  }
}
