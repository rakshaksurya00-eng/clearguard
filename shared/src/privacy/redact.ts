export interface OtpMaskResult {
  maskedText: string;
  hasOtp: boolean;
  otpCount: number;
  hasSecretPrompt: boolean;
}

const CONTEXTUAL_OTP_PATTERNS: RegExp[] = [
  // Prefixed Google/service style OTPs like G-482910
  /\b([A-Za-z]{1,3}-)(\d{4,8})\b/g,
  // Contextual OTP / verification / security codes (allows short descriptive text before "is 482910")
  /\b((?:otp|one[- ]time[- ]pass(?:word|code)?|verification\s+code|security\s+code|passcode|auth(?:entication)?\s+code|login\s+code|2fa\s+code|pin)(?:\s+(?:for|to|of)\b[^.!?\n]{0,60}?)?\s*(?:is|:|=|-)?\s*)(\d{4,8})\b/gi,
  // Code followed by "is your OTP / verification code"
  /\b(\d{4,8})(\s+(?:is\s+your\s+(?:otp|one[- ]time\s+pass(?:word|code)?|verification\s+code|security\s+code|login\s+code)))/gi,
];

const CARD_OR_PIN_PATTERNS: RegExp[] = [
  // 13-19 digit card numbers with optional spaces or hyphens
  /\b(?:\d[ -]?){13,19}\b/g,
  // Explicit password or CVV/PIN values after labels
  /\b((?:cvv|cvc|atm\s*pin|upi\s*pin|mpin|password|passcode)\s*(?:is|:|=)\s*)([^\s,;]{3,24})/gi,
];

const SENSITIVE_QUERY_KEYS = new Set([
  'token',
  'access_token',
  'id_token',
  'refresh_token',
  'otp',
  'code',
  'auth',
  'authuser',
  'password',
  'passwd',
  'pwd',
  'secret',
  'api_key',
  'apikey',
  'key',
  'session',
  'sessionid',
  'sid',
  'sig',
  'signature',
  'pin',
]);

/**
 * Masks OTP codes and sensitive credentials before persistence, telemetry, or display previews.
 * Note: Detection logic can still inspect `hasOtp` without ever storing the raw OTP digits.
 */
export function maskOtpAndSecrets(input: string): OtpMaskResult {
  let masked = input;
  let otpCount = 0;

  // Pattern 0: G-123456
  masked = masked.replace(CONTEXTUAL_OTP_PATTERNS[0]!, (_m, prefix: string) => {
    otpCount += 1;
    return `${prefix}[REDACTED-OTP]`;
  });

  // Pattern 1: "OTP is 482910"
  masked = masked.replace(CONTEXTUAL_OTP_PATTERNS[1]!, (_m, label: string) => {
    otpCount += 1;
    return `${label}[REDACTED-OTP]`;
  });

  // Pattern 2: "482910 is your OTP"
  masked = masked.replace(CONTEXTUAL_OTP_PATTERNS[2]!, (_m, _digits: string, suffix: string) => {
    otpCount += 1;
    return `[REDACTED-OTP]${suffix}`;
  });

  let hasSecretPrompt = false;

  // Card numbers (avoid masking short 10-digit phone numbers; only 13-19 digit sequences)
  masked = masked.replace(CARD_OR_PIN_PATTERNS[0]!, (match) => {
    const digitsOnly = match.replace(/\D/g, '');
    if (digitsOnly.length >= 13 && digitsOnly.length <= 19) {
      hasSecretPrompt = true;
      return '[REDACTED-CARD]';
    }
    return match;
  });

  // Explicit CVV / PIN / password values
  masked = masked.replace(CARD_OR_PIN_PATTERNS[1]!, (_m, label: string) => {
    hasSecretPrompt = true;
    return `${label}[REDACTED-SECRET]`;
  });

  return {
    maskedText: masked,
    hasOtp: otpCount > 0 || /\b(otp|one[- ]time\s+pass(?:word|code)|verification\s+code)\b/i.test(input),
    otpCount,
    hasSecretPrompt,
  };
}

/**
 * Redacts sensitive URL query parameters (tokens, OTPs, secrets) for safe display and storage.
 */
export function redactSensitiveUrlQuery(rawUrl: string): {
  redactedUrl: string;
  redactedParams: string[];
} {
  try {
    const parsed = new URL(rawUrl);
    const redactedParams: string[] = [];

    for (const [key] of parsed.searchParams.entries()) {
      const normalizedKey = key.trim().toLowerCase();
      if (SENSITIVE_QUERY_KEYS.has(normalizedKey)) {
        parsed.searchParams.set(key, 'REDACTED');
        if (!redactedParams.includes(key)) {
          redactedParams.push(key);
        }
      }
    }

    return {
      redactedUrl: parsed.toString(),
      redactedParams,
    };
  } catch {
    return {
      redactedUrl: rawUrl.replace(/([?&](?:token|otp|code|auth|password|secret|key|session|sid)=)[^&\s]+/gi, '$1REDACTED'),
      redactedParams: [],
    };
  }
}

/**
 * Produces a short, redacted preview suitable for UI summary without retaining full sensitive message bodies.
 */
export function buildMaskedPreview(input: string, maxLength = 220): string {
  const { maskedText } = maskOtpAndSecrets(input.trim());
  const collapsed = maskedText.replace(/\s+/g, ' ');
  if (collapsed.length <= maxLength) {
    return collapsed;
  }
  return `${collapsed.slice(0, maxLength - 3)}...`;
}
