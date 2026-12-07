import crypto from 'node:crypto';
import type { CallScreenResponse } from '@clearguard/shared';

export interface ScreenedVoiceAlert {
  id: string;
  callerNumber: string;
  calledLine: string;
  callerStatementPreview: string;
  assessment: CallScreenResponse;
  receivedAt: string;
  isSimulatedDemo: boolean;
}

/**
 * Validates Twilio X-Twilio-Signature HMAC-SHA1 over full URL + sorted POST parameters.
 */
export function verifyTwilioSignature(options: {
  authToken: string;
  fullUrl: string;
  params: Record<string, string>;
  signatureHeader: string | undefined;
}): boolean {
  const { authToken, fullUrl, params, signatureHeader } = options;
  if (!signatureHeader) return false;

  const sortedKeys = Object.keys(params).sort();
  let data = fullUrl;
  for (const key of sortedKeys) {
    data += key + (params[key] ?? '');
  }

  const expected = crypto.createHmac('sha1', authToken).update(data, 'utf8').digest('base64');
  const a = Buffer.from(signatureHeader);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function buildIncomingGatherTwiml(verifyActionUrl: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<Response>
  <Say voice="Polly.Joanna">Hello. This call is being screened by ClearGuard Assistant for scam protection. Please state your name and the reason for your call after the tone.</Say>
  <Gather input="speech" action="${escapeXml(verifyActionUrl)}" method="POST" speechTimeout="auto" timeout="6">
    <Say voice="Polly.Joanna">Go ahead, please.</Say>
  </Gather>
  <Say voice="Polly.Joanna">No response was heard. Please send a text message or call back through an official channel. Goodbye.</Say>
</Response>`;
}

export function buildVerifyResultTwiml(warningLabel: string): string {
  const spoken =
    warningLabel === 'Possible scam'
      ? 'Thank you. ClearGuard has flagged high-risk requests in this call and notified the recipient. Goodbye.'
      : 'Thank you. Your name and stated reason have been shared with the recipient so they can decide whether to answer. Goodbye.';

  return `<?xml version="1.0" encoding="UTF-8"?>
<Response>
  <Say voice="Polly.Joanna">${escapeXml(spoken)}</Say>
  <Hangup />
</Response>`;
}
