import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type http from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { analyzeUrlStructure } from '@clearguard/shared';
import { createApp } from '../app.js';
import type { ServerConfig } from '../config.js';
import type { ThreatIntelAdapter } from '../services/threatIntel.js';
import type { PhoneReputationAdapter } from '../services/phoneReputation.js';

async function startTestServer(app: ReturnType<typeof createApp>): Promise<{
  baseUrl: string;
  close: () => Promise<void>;
}> {
  const server = await new Promise<http.Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind test server.');
  }
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

describe('ClearGuard backend API', () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    for (const dir of tempDirs.splice(0)) {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  async function makeTempConfig(overrides: Partial<ServerConfig> = {}): Promise<ServerConfig> {
    const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'clearguard-test-'));
    tempDirs.push(dataDir);
    return {
      port: 0,
      nodeEnv: 'test',
      corsOrigin: 'http://localhost:5173',
      webRiskApiKey: null,
      phoneReputationApiKey: null,
      twilioAuthToken: null,
      voiceScreeningNumber: null,
      voiceConnectNumber: null,
      dataDir,
      trustProxy: false,
      ...overrides,
    };
  }

  it('saves, lists, and deletes confirmed reports and blocked numbers without sign-in', async () => {
    const config = await makeTempConfig();
    const app = createApp({ config });
    const srv = await startTestServer(app);
    try {
      // 1. Add blocked number and verify /api/check flags it
      const blockRes = await fetch(`${srv.baseUrl}/api/blocked-numbers`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          phoneNumber: '+91 98000 11223',
          reason: 'Claimed to be bank KYC officer',
        }),
      });
      expect(blockRes.status).toBe(201);

      const callCheck = await fetch(`${srv.baseUrl}/api/check`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          channel: 'call',
          phoneNumber: '9800011223',
          content: '',
          region: 'IN',
        }),
      });
      const callBody = (await callCheck.json()) as {
        riskLevel: string;
        evidence: Array<{ id: string }>;
      };
      expect(callBody.riskLevel).toBe('high');
      expect(callBody.evidence.some((e) => e.id === 'call_user_blocked_list')).toBe(true);

      // 2. Save confirmed report
      const repRes = await fetch(`${srv.baseUrl}/api/reports`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          channel: 'sms',
          indicatorType: 'url',
          maskedIndicator: 'https://sbi.co.in.fake-kyc.xyz',
          category: 'bank_kyc_scam',
          userConfirmed: true,
          region: 'IN',
        }),
      });
      expect(repRes.status).toBe(201);
      const repJson = (await repRes.json()) as { report: { id: string } };

      const listRes = await fetch(`${srv.baseUrl}/api/reports`);
      const listJson = (await listRes.json()) as { reports: Array<{ id: string }> };
      expect(listJson.reports).toHaveLength(1);

      // 3. Delete individual report
      const delRep = await fetch(`${srv.baseUrl}/api/reports/${repJson.report.id}`, {
        method: 'DELETE',
      });
      expect(delRep.status).toBe(200);

      // 4. Clear all data
      const clearRes = await fetch(`${srv.baseUrl}/api/data`, { method: 'DELETE' });
      expect(clearRes.status).toBe(200);
      const blockedAfter = await (await fetch(`${srv.baseUrl}/api/blocked-numbers`)).json() as {
        blockedNumbers: unknown[];
      };
      expect(blockedAfter.blockedNumbers).toHaveLength(0);

      // 5. Phone line settings default and update
      const settingsRes = await fetch(`${srv.baseUrl}/api/settings`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userPhoneNumber: '9481775083' }),
      });
      expect(settingsRes.status).toBe(200);
      const settingsJson = (await settingsRes.json()) as { userPhoneNumber: string | null };
      expect(settingsJson.userPhoneNumber).toBe('9481775083');
    } finally {
      await srv.close();
    }
  });

  it('requires explicit confirmation before accepting scam reports', async () => {
    const config = await makeTempConfig();
    const app = createApp({ config });
    const srv = await startTestServer(app);
    try {
      const res = await fetch(`${srv.baseUrl}/api/reports`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          channel: 'url',
          indicatorType: 'url',
          maskedIndicator: 'https://evil.xyz',
          category: 'phishing_link',
          userConfirmed: false,
        }),
      });
      expect(res.status).toBe(400);
    } finally {
      await srv.close();
    }
  });

  it('blocks confirmed malicious links when threat-intel adapter flags them and respects opt-out', async () => {
    const config = await makeTempConfig({ webRiskApiKey: 'configured-key' });
    const mockIntel: ThreatIntelAdapter = {
      async checkUrl(url, allowRemoteLookup) {
        const base = analyzeUrlStructure(url);
        if (!allowRemoteLookup) {
          return { ...base, threatIntelVerdict: 'skipped_by_user' };
        }
        return {
          ...base,
          threatIntelVerdict: 'malicious',
          threatIntelProvider: 'Google Web Risk',
          threatIntelDetails: 'SOCIAL_ENGINEERING',
          shouldBlock: true,
        };
      },
    };

    const app = createApp({ config, threatIntel: mockIntel });
    const srv = await startTestServer(app);
    try {
      const skippedRes = await fetch(`${srv.baseUrl}/api/check`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          channel: 'url',
          content: 'https://example.com',
          allowRemoteLookup: false,
          region: 'GLOBAL',
        }),
      });
      const skippedBody = (await skippedRes.json()) as {
        riskLevel: string;
        urlFindings: Array<{ threatIntelVerdict: string; shouldBlock: boolean }>;
      };
      expect(skippedBody.riskLevel).toBe('unable_to_determine');
      expect(skippedBody.urlFindings[0]?.threatIntelVerdict).toBe('skipped_by_user');
      expect(skippedBody.urlFindings[0]?.shouldBlock).toBe(false);

      const flaggedRes = await fetch(`${srv.baseUrl}/api/check`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          channel: 'url',
          content: 'https://example.com',
          allowRemoteLookup: true,
          region: 'GLOBAL',
        }),
      });
      const flaggedBody = (await flaggedRes.json()) as {
        riskLevel: string;
        urlFindings: Array<{ threatIntelVerdict: string; shouldBlock: boolean }>;
      };
      expect(flaggedBody.riskLevel).toBe('high');
      expect(flaggedBody.urlFindings[0]?.shouldBlock).toBe(true);
    } finally {
      await srv.close();
    }
  });

  it('screens incoming calls against user reports, blocked list, and external reputation adapter', async () => {
    const config = await makeTempConfig();
    const mockPhoneRep: PhoneReputationAdapter = {
      async checkPhone(phone, allowRemoteLookup) {
        if (!allowRemoteLookup) {
          return { status: 'skipped_by_user', provider: null, detail: null, isFlagged: false };
        }
        return {
          status: phone.includes('999999') ? 'flagged' : 'clean',
          provider: 'MockReputation',
          detail: phone.includes('999999') ? 'High spam report volume' : 'Clean',
          isFlagged: phone.includes('999999'),
        };
      },
    };
    const app = createApp({ config, phoneReputation: mockPhoneRep });
    const srv = await startTestServer(app);
    try {
      // Save confirmed phone report
      await fetch(`${srv.baseUrl}/api/reports`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          channel: 'call',
          indicatorType: 'phone',
          maskedIndicator: '+91 98111 22334',
          category: 'impersonation',
          userConfirmed: true,
          region: 'IN',
        }),
      });

      const reportedRes = await fetch(`${srv.baseUrl}/api/calls/screen`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          phoneNumber: '9811122334',
          stirShakenStatus: 'passed',
          region: 'IN',
          allowRemoteLookup: false,
        }),
      });
      const reportedJson = (await reportedRes.json()) as {
        warningLabel: string;
        userReportMatchCount: number;
      };
      expect(reportedJson.userReportMatchCount).toBe(1);
      expect(reportedJson.warningLabel).toBe('Possible scam');

      const extRes = await fetch(`${srv.baseUrl}/api/calls/screen`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          phoneNumber: '+15559999999',
          stirShakenStatus: 'not_verified',
          region: 'US',
          allowRemoteLookup: true,
        }),
      });
      const extJson = (await extRes.json()) as {
        warningLabel: string;
        reputationStatus: string;
      };
      expect(extJson.reputationStatus).toBe('flagged');
      expect(extJson.warningLabel).toBe('Possible scam');
    } finally {
      await srv.close();
    }
  });

  it('validates Twilio signatures, answers forwarded calls with TwiML, and records ephemeral alerts', async () => {
    const authToken = 'test-twilio-auth-token';
    const config = await makeTempConfig({
      twilioAuthToken: authToken,
      voiceScreeningNumber: '+15550001111',
      voiceConnectNumber: '+919481775083',
    });
    const app = createApp({ config });
    const srv = await startTestServer(app);

    function signTwilio(url: string, params: Record<string, string>): string {
      const data =
        url +
        Object.keys(params)
          .sort()
          .map((k) => `${k}${params[k] ?? ''}`)
          .join('');
      return crypto.createHmac('sha1', authToken).update(data, 'utf8').digest('base64');
    }

    try {
      const statusJson = (await (await fetch(`${srv.baseUrl}/api/voice/status`)).json()) as {
        configured: boolean;
        status: string;
      };
      expect(statusJson.configured).toBe(true);
      expect(statusJson.status).toBe('available');

      // 1. Invalid signature -> 403
      const badSig = await fetch(`${srv.baseUrl}/api/voice/incoming`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-Twilio-Signature': 'bad' },
        body: new URLSearchParams({ From: '+919800000123' }),
      });
      expect(badSig.status).toBe(403);

      // 2. Valid signature on /api/voice/incoming -> TwiML Gather with consent notice
      const incomingUrl = `${srv.baseUrl}/api/voice/incoming`;
      const incomingParams = { From: '+919800000123', To: '+15550001111' };
      const incomingRes = await fetch(incomingUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Twilio-Signature': signTwilio(incomingUrl, incomingParams),
        },
        body: new URLSearchParams(incomingParams),
      });
      expect(incomingRes.status).toBe(200);
      const incomingXml = await incomingRes.text();
      expect(incomingXml).toContain('<Gather input="speech"');
      expect(incomingXml).toContain('screened by ClearGuard');

      // 3. Valid signature on /api/voice/verify with ForwardedFrom -> flags scam speech & filters per line
      const verifyUrl = `${srv.baseUrl}/api/voice/verify`;
      const verifyParams = {
        From: '+919800000123',
        To: '+15550001111',
        ForwardedFrom: '+919481775083',
        SpeechResult: 'Hello my personal secret name is Priya. This is CBI digital arrest. Share OTP 482910 and install AnyDesk now.',
      };
      const verifyRes = await fetch(verifyUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Twilio-Signature': signTwilio(verifyUrl, verifyParams),
        },
        body: new URLSearchParams(verifyParams),
      });
      expect(verifyRes.status).toBe(200);
      const verifyXml = await verifyRes.text();
      expect(verifyXml).toContain('flagged high-risk requests');

      const alertsJson = (await (
        await fetch(`${srv.baseUrl}/api/voice/alerts?line=9481775083`)
      ).json()) as {
        alerts: Array<{ calledLine: string; callerStatementPreview: string; assessment: { warningLabel: string } }>;
      };
      expect(alertsJson.alerts).toHaveLength(1);
      expect(alertsJson.alerts[0]?.calledLine).toBe('+919481775083');
      expect(alertsJson.alerts[0]?.assessment.warningLabel).toBe('Possible scam');
      expect(alertsJson.alerts[0]?.callerStatementPreview).not.toContain('482910');
      expect(alertsJson.alerts[0]?.callerStatementPreview).not.toContain('Priya');
      expect(alertsJson.alerts[0]?.callerStatementPreview).toContain('Matched scam keywords only');

      const otherUserAlerts = (await (
        await fetch(`${srv.baseUrl}/api/voice/alerts?line=9999988888`)
      ).json()) as { alerts: unknown[] };
      expect(otherUserAlerts.alerts).toHaveLength(0);

      // 4. Clean caller speech -> bridges with <Dial> pass-through to voiceConnectNumber and prevents forwarding loops
      const cleanVerifyParams = {
        From: '+919800000456',
        To: '+15550001111',
        ForwardedFrom: '+919481775083',
        SpeechResult: 'Hi this is Ananya calling about tomorrow project meeting.',
      };
      const cleanVerifyRes = await fetch(verifyUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Twilio-Signature': signTwilio(verifyUrl, cleanVerifyParams),
        },
        body: new URLSearchParams(cleanVerifyParams),
      });
      expect(cleanVerifyRes.status).toBe(200);
      const cleanVerifyXml = await cleanVerifyRes.text();
      expect(cleanVerifyXml).toContain('<Dial timeout="25"');
      expect(cleanVerifyXml).toContain('<Number>+919481775083</Number>');
      expect(cleanVerifyXml).toContain('/api/voice/dial-status');

      // Immediate re-forward loop for the same caller + line hangs up cleanly without re-gathering
      const loopIncomingParams = {
        From: '+919800000456',
        To: '+15550001111',
        ForwardedFrom: '+919481775083',
      };
      const loopIncomingRes = await fetch(incomingUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Twilio-Signature': signTwilio(incomingUrl, loopIncomingParams),
        },
        body: new URLSearchParams(loopIncomingParams),
      });
      expect(loopIncomingRes.status).toBe(200);
      const loopIncomingXml = await loopIncomingRes.text();
      expect(loopIncomingXml).not.toContain('<Gather');
      expect(loopIncomingXml).toContain('<Hangup />');

      // 5. Dial-status callback validates signature and returns TwiML <Hangup />
      const dialStatusUrl = `${srv.baseUrl}/api/voice/dial-status`;
      const dialStatusParams = { DialCallStatus: 'completed' };
      const dialStatusRes = await fetch(dialStatusUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Twilio-Signature': signTwilio(dialStatusUrl, dialStatusParams),
        },
        body: new URLSearchParams(dialStatusParams),
      });
      expect(dialStatusRes.status).toBe(200);
      const dialStatusXml = await dialStatusRes.text();
      expect(dialStatusXml).toContain('<Hangup />');
    } finally {
      await srv.close();
    }
  });

  it('serves API routes cleanly through the Netlify Functions v2 adapter', async () => {
    const { handleNetlifyApiRequest } = await import('../netlifyAdapter.js');

    const healthRes = await handleNetlifyApiRequest(
      new Request('https://clearguard-test.netlify.app/api/health', { method: 'GET' }),
      { ip: '203.0.113.10', requestId: 'nf-test-1' },
    );
    expect(healthRes.status).toBe(200);
    const healthJson = (await healthRes.json()) as { status: string };
    expect(healthJson.status).toBe('ok');

    const checkRes = await handleNetlifyApiRequest(
      new Request('https://clearguard-test.netlify.app/api/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          channel: 'sms',
          content: 'Urgent KYC blocked. Share OTP 482910 immediately.',
          region: 'IN',
          allowRemoteLookup: false,
        }),
      }),
      { ip: '203.0.113.10', requestId: 'nf-test-2' },
    );
    expect(checkRes.status).toBe(200);
    const checkJson = (await checkRes.json()) as { riskLevel: string; maskedPreview: string; otpDetected: boolean };
    expect(checkJson.riskLevel).toBe('high');
    expect(checkJson.otpDetected).toBe(true);
    expect(checkJson.maskedPreview).not.toContain('482910');
  });
});
