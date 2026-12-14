import { describe, expect, it } from 'vitest';
import {
  analyzeUrlStructure,
  evaluateCallScreening,
  evaluateCheck,
  extractMatchedScamTerms,
  maskOtpAndSecrets,
  redactSensitiveUrlQuery,
  runChannelEvaluation,
} from '../index.js';

describe('OTP and secret masking', () => {
  it('masks contextual OTPs without flagging benign OTP messages as scams', () => {
    const text = 'Your HDFC Bank OTP for Rs 450 at Swiggy is 482910. Do not share with anyone.';
    const masked = maskOtpAndSecrets(text);

    expect(masked.hasOtp).toBe(true);
    expect(masked.maskedText).not.toContain('482910');
    expect(masked.maskedText).toContain('[REDACTED-OTP]');

    const check = evaluateCheck({
      channel: 'sms',
      content: text,
      region: 'IN',
      allowRemoteLookup: false,
      demoMode: false,
    });
    expect(check.riskLevel).toBe('low');
    expect(check.otpDetected).toBe(true);
    expect(check.otpSafetyNotice).toContain('never share an OTP');
    expect(check.maskedPreview).not.toContain('482910');
  });

  it('masks Google-style prefixed OTPs and card numbers', () => {
    const res = maskOtpAndSecrets('G-849201 is your verification code. Card 4532 1100 2200 3300');
    expect(res.maskedText).not.toContain('849201');
    expect(res.maskedText).not.toContain('4532');
    expect(res.maskedText).toContain('[REDACTED-OTP]');
    expect(res.maskedText).toContain('[REDACTED-CARD]');
  });

  it('redacts sensitive query parameters in URLs', () => {
    const res = redactSensitiveUrlQuery('https://example.com/callback?token=secret123&otp=999888&page=2');
    expect(res.redactedUrl).not.toContain('secret123');
    expect(res.redactedUrl).not.toContain('999888');
    expect(res.redactedUrl).toContain('page=2');
    expect(res.redactedParams).toEqual(['token', 'otp']);
  });
});

describe('URL normalization and lookalike detection', () => {
  it('normalizes default ports and trailing dots', () => {
    const finding = analyzeUrlStructure('https://WWW.SBI.CO.IN.:443/login');
    expect(finding.isValidHttpUrl).toBe(true);
    expect(finding.hostname).toBe('www.sbi.co.in');
    expect(finding.lookalikeTargetBrand).toBeNull();
  });

  it('detects deceptive subdomains impersonating trusted brands', () => {
    const finding = analyzeUrlStructure('https://sbi.co.in.kyc-verify-now.xyz/update');
    expect(finding.hasDeceptiveSubdomain).toBe(true);
    expect(finding.lookalikeTargetBrand).toContain('State Bank of India');
    expect(finding.suspiciousTld).toBe(true);
  });

  it('detects typosquatting and confusable characters', () => {
    const finding = analyzeUrlStructure('https://paypa1.com/signin');
    expect(finding.lookalikeTargetBrand).toBe('PayPal');
  });

  it('detects @ userinfo trick and blocks javascript: schemes', () => {
    const userinfo = analyzeUrlStructure('https://hdfcbank.com@evil-site.xyz/login');
    expect(userinfo.hasUserinfoTrick).toBe(true);

    const jsLink = analyzeUrlStructure('javascript:alert(1)');
    expect(jsLink.shouldBlock).toBe(true);
    expect(jsLink.isValidHttpUrl).toBe(false);
  });

  it('detects hyphenated brand-keyword lookalikes and phishing host keywords', () => {
    const sbiFake = analyzeUrlStructure('sbi-kyc-update.com/verify');
    expect(sbiFake.lookalikeTargetBrand).toContain('State Bank of India');
    expect(sbiFake.phishingKeywordsInHost).toBe(true);

    const genericPhish = analyzeUrlStructure('https://secure-account-verify-login.com/auth');
    expect(genericPhish.phishingKeywordsInHost).toBe(true);
  });

  it('detects e-challan APK scams, TRAI SIM block calls, and raw email Reply-To spoofing', () => {
    const apkSms = evaluateCheck({
      channel: 'sms',
      content: 'Your e-challan is pending. Download echallan_rto.apk to pay fine immediately.',
      region: 'IN',
      allowRemoteLookup: false,
      demoMode: false,
    });
    expect(apkSms.riskLevel).toBe('high');

    const rawEmail = evaluateCheck({
      channel: 'email',
      content: 'From: SBI Support <alerts@sbi-helpdesk-check.com>\nReply-To: hacker@gmail.com\nSubject: Account suspended\nClick here immediately to verify KYC.',
      region: 'IN',
      allowRemoteLookup: false,
      demoMode: false,
    });
    expect(rawEmail.riskLevel).toBe('high');
    expect(rawEmail.evidence.some((e) => e.id === 'email_reply_to_mismatch')).toBe(true);

    const traiCall = evaluateCheck({
      channel: 'call',
      phoneNumber: '+919900112233',
      callContext: 'Caller said TRAI notice that my mobile number will be disconnected in 2 hours and Aadhaar linked to illegal parcel.',
      content: '',
      region: 'IN',
      allowRemoteLookup: false,
      demoMode: false,
    });
    expect(traiCall.riskLevel).toBe('high');
  });

  it('flags SPF/DKIM/DMARC failures in pasted email headers and evaluates live DNS/RDAP signals', () => {
    const failedAuthEmail = evaluateCheck({
      channel: 'email',
      content:
        'Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=evil.xyz; dkim=fail; dmarc=fail\nFrom: Alerts <alerts@example.com>\nSubject: Notice\nReview immediately.',
      region: 'GLOBAL',
      allowRemoteLookup: false,
      demoMode: false,
    });
    expect(failedAuthEmail.riskLevel).toBe('high');
    expect(failedAuthEmail.evidence.some((e) => e.id === 'email_spf_fail')).toBe(true);
    expect(failedAuthEmail.evidence.some((e) => e.id === 'email_dkim_fail')).toBe(true);

    const establishedFinding = analyzeUrlStructure('https://en.wikipedia.org/wiki/Security');
    establishedFinding.threatIntelVerdict = 'not_configured';
    establishedFinding.dnsResolved = true;
    establishedFinding.httpStatus = 200;
    establishedFinding.domainAgeDays = 8000;
    const establishedCheck = evaluateCheck(
      {
        channel: 'url',
        content: 'https://en.wikipedia.org/wiki/Security',
        region: 'GLOBAL',
        allowRemoteLookup: true,
        demoMode: false,
      },
      { urlFindingsOverride: [establishedFinding] }
    );
    expect(establishedCheck.riskLevel).toBe('low');
    expect(establishedCheck.headline).toBe('No known threat found');
  });

  it('returns unable_to_determine for unverified third-party URLs when remote lookup is off', () => {
    const check = evaluateCheck({
      channel: 'url',
      content: 'https://some-new-community-portal.org/events',
      region: 'GLOBAL',
      allowRemoteLookup: false,
      demoMode: false,
    });
    expect(check.riskLevel).toBe('unable_to_determine');
    expect(check.headline).not.toContain('guaranteed safe');
  });

  it('blocks confirmed malicious links from threat-intel provider', () => {
    const finding = analyzeUrlStructure('https://bad-phish.example/login');
    finding.threatIntelVerdict = 'malicious';
    finding.threatIntelProvider = 'Google Web Risk';
    finding.shouldBlock = true;

    const check = evaluateCheck(
      {
        channel: 'url',
        content: 'https://bad-phish.example/login',
        region: 'GLOBAL',
        allowRemoteLookup: true,
        demoMode: false,
      },
      { urlFindingsOverride: [finding] }
    );
    expect(check.riskLevel).toBe('high');
    expect(check.urlFindings[0]?.shouldBlock).toBe(true);
  });
});

describe('Region-specific guidance gating', () => {
  it('shows India 1930 and cybercrime.gov.in only when region is IN', () => {
    const inResult = evaluateCheck({
      channel: 'sms',
      content: 'Share OTP 112233 to unblock KYC immediately.',
      region: 'IN',
      allowRemoteLookup: false,
      demoMode: false,
    });
    const globalResult = evaluateCheck({
      channel: 'sms',
      content: 'Share OTP 112233 to unblock KYC immediately.',
      region: 'US',
      allowRemoteLookup: false,
      demoMode: false,
    });

    expect(JSON.stringify(inResult.actions)).toContain('1930');
    expect(JSON.stringify(inResult.actions)).toContain('cybercrime.gov.in');
    expect(JSON.stringify(globalResult.actions)).not.toContain('1930');
    expect(JSON.stringify(globalResult.actions)).not.toContain('cybercrime.gov.in');
  });
});

describe('Call screening evaluation', () => {
  it('does not treat an unknown valid number alone as fraud', () => {
    const res = evaluateCallScreening({
      request: {
        phoneNumber: '+919876543210',
        callDirection: 'incoming',
        stirShakenStatus: 'not_verified',
        moneyTransferred: false,
        region: 'IN',
        allowRemoteLookup: false,
        userAutoDeclineBlocked: false,
        userSilenceBlocked: true,
        isSimulatedDemo: false,
      },
      isUserBlocked: false,
      userReportMatchCount: 0,
      reputation: {
        status: 'not_configured',
        provider: null,
        detail: null,
        isFlagged: false,
      },
    });
    expect(res.warningLabel).toBe('Unknown caller');
    expect(res.riskLevel).toBe('unable_to_determine');
    expect(res.recommendedOsAction).toBe('allow_ring_warn');
  });

  it('flags Possible scam on STIR/SHAKEN failure + behavioral signals and gates auto-decline strictly on explicit user setting', () => {
    const blockedWarn = evaluateCallScreening({
      request: {
        phoneNumber: '+919800000123',
        callDirection: 'incoming',
        stirShakenStatus: 'failed',
        callContext: 'Claimed CBI digital arrest, told me to keep secret and transfer money via UPI.',
        moneyTransferred: true,
        region: 'IN',
        allowRemoteLookup: false,
        userAutoDeclineBlocked: false,
        userSilenceBlocked: true,
        isSimulatedDemo: false,
      },
      isUserBlocked: true,
      blockedReason: 'Reported earlier',
      userReportMatchCount: 1,
      reputation: {
        status: 'skipped_by_user',
        provider: null,
        detail: null,
        isFlagged: false,
      },
    });

    expect(blockedWarn.warningLabel).toBe('Possible scam');
    expect(blockedWarn.riskLevel).toBe('high');
    expect(blockedWarn.recommendedOsAction).toBe('silence');
    expect(blockedWarn.actions[0]?.kind).toBe('emergency');
    expect(JSON.stringify(blockedWarn.actions)).toContain('1930');
    expect(JSON.stringify(blockedWarn.actions)).toContain('cybercrime.gov.in');

    const autoDecline = evaluateCallScreening({
      request: {
        phoneNumber: '+919800000123',
        callDirection: 'incoming',
        stirShakenStatus: 'unavailable',
        moneyTransferred: false,
        region: 'US',
        allowRemoteLookup: false,
        userAutoDeclineBlocked: true,
        userSilenceBlocked: true,
        isSimulatedDemo: false,
      },
      isUserBlocked: true,
      userReportMatchCount: 0,
      reputation: {
        status: 'not_configured',
        provider: null,
        detail: null,
        isFlagged: false,
      },
    });
    expect(autoDecline.recommendedOsAction).toBe('decline');
    expect(JSON.stringify(autoDecline.actions)).not.toContain('1930');
  });

  it('extracts only scam-trigger keywords and discards ordinary conversation', () => {
    const res = extractMatchedScamTerms(
      'Hi my name is Rohan calling from Mumbai about dinner, please share your OTP and install AnyDesk for digital arrest verification.'
    );
    expect(res.matchedTerms).toEqual(['OTP', 'AnyDesk', 'digital arrest']);
    expect(res.summaryText).not.toContain('Rohan');
    expect(res.summaryText).not.toContain('dinner');

    const benign = extractMatchedScamTerms('Hey are we still meeting at 5 PM near the cafe?');
    expect(benign.matchedTerms).toEqual([]);
    expect(benign.summaryText).toContain('non-scam speech discarded');
  });
});

describe('Channel evaluation harness', () => {
  it('measures recall and false-positive rates across all 5 channels', () => {
    const report = runChannelEvaluation();
    expect(report.channels).toHaveLength(5);
    for (const ch of report.channels) {
      expect(ch.recallRate).toBeGreaterThanOrEqual(0.8);
      expect(ch.falsePositiveRate).toBe(0);
    }
  });
});
