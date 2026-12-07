import type { ExternalPhoneReputation } from '@clearguard/shared';

export interface PhoneReputationAdapter {
  checkPhone(phoneNumber: string, allowRemoteLookup: boolean): Promise<ExternalPhoneReputation>;
}

/**
 * Server-side external number reputation adapter.
 * Uses IPQualityScore Phone Validation API only when PHONE_REPUTATION_API_KEY is configured and user opted in.
 * Never fabricates reputation data when unconfigured.
 */
export class IpqsPhoneReputationAdapter implements PhoneReputationAdapter {
  constructor(private readonly apiKey: string | null) {}

  async checkPhone(
    phoneNumber: string,
    allowRemoteLookup: boolean
  ): Promise<ExternalPhoneReputation> {
    if (!allowRemoteLookup) {
      return {
        status: 'skipped_by_user',
        provider: null,
        detail: 'External number reputation lookup was not enabled.',
        isFlagged: false,
      };
    }

    if (!this.apiKey) {
      return {
        status: 'not_configured',
        provider: 'External Phone Reputation (not configured)',
        detail: 'Server PHONE_REPUTATION_API_KEY is not configured; checked local reports and blocked list only.',
        isFlagged: false,
      };
    }

    const cleaned = phoneNumber.replace(/[\s()-]/g, '');
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1600);
    try {
      const url = `https://www.ipqualityscore.com/api/json/phone/${encodeURIComponent(this.apiKey)}/${encodeURIComponent(cleaned)}`;
      const res = await fetch(url, { signal: controller.signal });
      if (!res.ok) {
        return {
          status: 'error',
          provider: 'IPQualityScore Phone',
          detail: `Reputation lookup returned HTTP ${res.status}.`,
          isFlagged: false,
        };
      }

      const data = (await res.json()) as {
        success?: boolean;
        fraud_score?: number;
        spammer?: boolean;
        risky?: boolean;
        voip?: boolean;
      };

      if (!data.success) {
        return {
          status: 'error',
          provider: 'IPQualityScore Phone',
          detail: 'Provider could not evaluate this phone number.',
          isFlagged: false,
        };
      }

      const isFlagged = Boolean(data.spammer) || (typeof data.fraud_score === 'number' && data.fraud_score >= 75);
      return {
        status: isFlagged ? 'flagged' : 'clean',
        provider: 'IPQualityScore Phone',
        detail: isFlagged
          ? `Provider reported elevated spam/fraud indicators (VOIP=${Boolean(data.voip)}, risky=${Boolean(data.risky)}).`
          : 'No known spam/fraud flags from external provider.',
        isFlagged,
      };
    } catch {
      return {
        status: 'error',
        provider: 'IPQualityScore Phone',
        detail: 'Reputation lookup timed out or was unreachable.',
        isFlagged: false,
      };
    } finally {
      clearTimeout(timer);
    }
  }
}
