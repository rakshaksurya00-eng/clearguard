import type {
  CallScreenRequest,
  CallScreenResponse,
  EvidenceItem,
  RecommendedAction,
  RegionCode,
  RiskLevel,
} from '../schemas.js';

export interface ExternalPhoneReputation {
  status: 'not_configured' | 'skipped_by_user' | 'clean' | 'flagged' | 'error';
  provider: string | null;
  detail: string | null;
  isFlagged: boolean;
}

export interface CallScreeningEvaluationInput {
  request: CallScreenRequest;
  isUserBlocked: boolean;
  blockedReason?: string | null;
  userReportMatchCount: number;
  reputation: ExternalPhoneReputation;
}

interface CallBehaviorRule {
  id: string;
  title: string;
  detail: string;
  category: EvidenceItem['category'];
  severity: EvidenceItem['severity'];
  weight: number;
  pattern: RegExp;
}

const CALL_BEHAVIOR_RULES: CallBehaviorRule[] = [
  {
    id: 'call_behavior_otp_remote',
    title: 'Asked for OTP, PIN, password, card details, or remote-access app',
    detail: 'Legitimate banks, police, and support teams never ask for OTPs, UPI PINs, CVVs, or ask you to install AnyDesk/TeamViewer/QuickSupport.',
    category: 'otp_credential',
    severity: 'critical',
    weight: 60,
    pattern:
      /\b(?:otp|one[- ]time\s+pass(?:word|code)|pin|upi\s*pin|mpin|cvv|cvc|password|passcode|anydesk|teamviewer|quicksupport|rustdesk|screen\s*shar(?:e|ing))\b/i,
  },
  {
    id: 'call_behavior_payment_qr',
    title: 'Demanded money transfer, QR scan, or payment approval',
    detail: 'You never need to scan a QR code or enter a PIN to receive money, and legitimate agencies never demand instant UPI/gift-card/crypto transfers.',
    category: 'payment_demand',
    severity: 'critical',
    weight: 55,
    pattern:
      /\b(?:transfer\s+(?:money|funds)|send\s+money|scan\s+(?:a\s+|this\s+)?qr|enter\s+(?:your\s+)?(?:upi\s*)?pin\s+to\s+receive|collect\s+request|pay\s+(?:fine|fee|bail|via\s+gift\s*card)|upi\s+transfer|crypto\s+transfer)\b/i,
  },
  {
    id: 'call_behavior_digital_arrest_threat',
    title: 'Threatened arrest, "digital arrest," account closure, or legal action',
    detail: 'Law enforcement and regulators do not conduct "digital arrests" or resolve warrants over phone/video calls in exchange for money.',
    category: 'urgency_threat',
    severity: 'critical',
    weight: 60,
    pattern:
      /\b(?:digital\s+arrest|arrest\s+warrant|cbi\b|ncb\b|enforcement\s+directorate|police\s+case|legal\s+action|customs\s+seized|illegal\s+parcel|drugs\s+found|account\s+(?:will\s+be\s+)?(?:closed|blocked|frozen)|sim\s+(?:will\s+be\s+)?disconnected|trai\s+notice)\b/i,
  },
  {
    id: 'call_behavior_secrecy_pressure',
    title: 'Pressured you to stay on the call, keep it secret, or act immediately',
    detail: 'Scammers isolate callers and rush them so they cannot check with family or call the official organization back.',
    category: 'urgency_threat',
    severity: 'warning',
    weight: 30,
    pattern:
      /\b(?:stay\s+on\s+(?:the\s+)?(?:call|video|skype|whatsapp)|do\s+not\s+(?:hang\s+up|tell\s+anyone)|keep\s+(?:it|this)\s+secret|act\s+immediately|within\s+\d+\s+(?:minutes?|hours?))\b/i,
  },
  {
    id: 'call_behavior_impersonation',
    title: 'Claimed to represent a bank, police, government agency, courier, employer, or family',
    detail: 'Caller ID and verbal claims can be spoofed. Always hang up and verify via an official app or independently sourced number.',
    category: 'impersonation',
    severity: 'warning',
    weight: 28,
    pattern:
      /\b(?:bank\s+(?:officer|manager|security|kyc)|police|customs|government\s+agency|income\s+tax|courier|fedex|dhl|bluedart|employer|hr\s+department|family\s+emergency|new\s+number)\b/i,
  },
];

const SCAM_KEYWORD_EXTRACTORS: Array<{ category: string; regex: RegExp }> = [
  {
    category: 'OTP / PIN / Remote Access',
    regex: /\b(?:otp|one[- ]time\s+pass(?:word|code)|upi\s*pin|mpin|atm\s*pin|cvv|cvc|card\s+number|password|passcode|anydesk|teamviewer|quicksupport|rustdesk|ammyy|screen\s*shar(?:e|ing))\b/gi,
  },
  {
    category: 'Money / QR / Payment Demand',
    regex: /\b(?:transfer\s+(?:money|funds)|send\s+money|scan\s+(?:a\s+|this\s+)?qr|collect\s+request|gift\s*card|processing\s+fee|redelivery\s+fee|customs\s+(?:duty|fee)|crypto\s+transfer|usdt|bitcoin|telegram\s+task|prepaid\s+task|reward\s+points?\s+expir(?:ing|e)|won\s+(?:a\s+)?lottery)\b/gi,
  },
  {
    category: 'Arrest / Closure Threat',
    regex: /\b(?:digital\s+arrest|arrest\s+warrant|cbi|ncb|enforcement\s+directorate|cyber\s+cell|money\s+laundering|police\s+case|illegal\s+parcel|drugs?\s+in\s+parcel|narcotics|customs\s+seized|account\s+(?:will\s+be\s+)?(?:closed|blocked|frozen|suspended)|sim\s+(?:will\s+be\s+)?(?:disconnected|blocked)|trai\s+notice|kyc\s+(?:expired|pending|blocked|suspended|update)|pan\s+(?:update|blocked)|electricity\s+(?:will\s+be\s+)?disconnected|e-?challan)\b/gi,
  },
  {
    category: 'Secrecy / Urgency Pressure',
    regex: /\b(?:stay\s+on\s+(?:the\s+)?(?:call|video|skype|whatsapp)|whatsapp\s+video|do\s+not\s+(?:hang\s+up|tell\s+anyone)|keep\s+(?:it|this)\s+secret|act\s+immediately|transfer\s+(?:money|funds)\s+for\s+verification)\b/gi,
  },
  {
    category: 'Authority / Brand Impersonation',
    regex: /\b(?:bank\s+(?:officer|manager|security|kyc)|income\s+tax|fedex|dhl|bluedart|india\s+post|family\s+emergency|new\s+number)\b/gi,
  },
];

/**
 * Extracts ONLY specific scam-trigger keywords/phrases from transient speech text
 * so non-scam conversation is discarded immediately and never persisted.
 */
export function extractMatchedScamTerms(text: string): {
  matchedTerms: string[];
  matchedCategories: string[];
  summaryText: string;
} {
  const terms: string[] = [];
  const categories: string[] = [];
  const seenTerms = new Set<string>();

  for (const extractor of SCAM_KEYWORD_EXTRACTORS) {
    const matches = text.match(extractor.regex);
    if (matches && matches.length > 0) {
      if (!categories.includes(extractor.category)) {
        categories.push(extractor.category);
      }
      for (const m of matches) {
        const normalized = m.trim().toLowerCase();
        if (normalized && !seenTerms.has(normalized)) {
          seenTerms.add(normalized);
          terms.push(m.trim());
        }
      }
    }
  }

  return {
    matchedTerms: terms,
    matchedCategories: categories,
    summaryText:
      terms.length > 0
        ? `Matched scam keywords only: ${terms.join(', ')}`
        : 'No scam-trigger keywords detected (non-scam speech discarded).',
  };
}

export function buildCallActions(
  riskLevel: RiskLevel,
  region: RegionCode,
  moneyTransferred: boolean
): RecommendedAction[] {
  const actions: RecommendedAction[] = [];

  if (moneyTransferred) {
    actions.push({
      title: 'URGENT: Contact your bank or payment provider fraud desk immediately',
      description:
        'Call the official number on the back of your card or inside your official banking/UPI app to freeze your account/card and log a fraudulent transaction dispute. Save transaction/UTR IDs and screenshots.',
      kind: 'emergency',
    });
  }

  if (riskLevel === 'high' || riskLevel === 'medium') {
    actions.push({
      title: 'Tap Decline / End call and verify independently',
      description:
        'Do not call back the number shown on screen. Look up the official helpline inside your bank app or on an official website.',
      kind: 'verify',
    });
    actions.push({
      title: 'Never share OTPs, PINs, or install remote-access apps',
      description:
        'Decline any request to read out OTPs, scan QR codes, or install AnyDesk, TeamViewer, or QuickSupport.',
      kind: 'protect',
    });
  } else {
    actions.push({
      title: 'Do not rely on caller ID alone',
      description:
        'Even if a number has no negative reports, hang up and verify independently before sharing passcodes or transferring money.',
      kind: 'verify',
    });
  }

  if (region === 'IN') {
    actions.push({
      title: 'India Cyber-Fraud Reporting: Call 1930 or visit cybercrime.gov.in',
      description:
        moneyTransferred
          ? 'Report financial cyber fraud immediately on helpline 1930 and file a complaint at cybercrime.gov.in with UTR/transaction details and screenshots.'
          : 'If you suspect an attempted financial scam, preserve screenshots and report on helpline 1930 or cybercrime.gov.in.',
      kind: 'report',
      url: 'https://cybercrime.gov.in',
    });
  } else {
    actions.push({
      title: 'Preserve evidence and report to your local cyber-fraud authority',
      description:
        'Save the caller number, call timestamp, screenshots, and any payment reference before reporting through your official regional portal.',
      kind: 'report',
    });
  }

  return actions;
}

export function evaluateCallScreening(input: CallScreeningEvaluationInput): CallScreenResponse {
  const { request, isUserBlocked, blockedReason, userReportMatchCount, reputation } = input;
  const evidence: EvidenceItem[] = [];
  let score = 0;

  const cleaned = request.phoneNumber.replace(/[\s()-]/g, '');
  const digits = cleaned.replace(/^\+/, '');

  // 1. User's personal Blocked Callers list
  if (isUserBlocked) {
    score += 65;
    evidence.push({
      id: 'call_user_blocked',
      title: 'Number is in your personal Blocked Callers list',
      detail: blockedReason ? `Saved reason: ${blockedReason}` : 'You previously blocked this number.',
      severity: 'critical',
      category: 'reputation',
    });
  }

  // 2. User-reported scam numbers stored by the app
  if (userReportMatchCount > 0) {
    score += 45;
    evidence.push({
      id: 'call_user_reports_match',
      title: `Matches ${userReportMatchCount} user-confirmed scam report(s)`,
      detail: 'Users reviewed and confirmed scam activity associated with this number.',
      severity: 'critical',
      category: 'reputation',
    });
  }

  // 3. Reputable external number-reputation provider (when enabled & configured)
  if (reputation.isFlagged) {
    score += 55;
    evidence.push({
      id: 'call_external_reputation_flagged',
      title: `Flagged by number reputation provider (${reputation.provider ?? 'external'})`,
      detail: reputation.detail ?? 'Reputation lookup indicated elevated spam or fraud risk.',
      severity: 'critical',
      category: 'reputation',
    });
  }

  // 4. OS STIR/SHAKEN verification status (when exposed by carrier / Android 11+)
  if (request.stirShakenStatus === 'failed') {
    score += 35;
    evidence.push({
      id: 'call_stir_shaken_failed',
      title: 'Carrier caller-ID verification (STIR/SHAKEN) failed',
      detail: 'The carrier signaled that this caller ID failed verification and may be spoofed.',
      severity: 'warning',
      category: 'impersonation',
    });
  } else if (request.stirShakenStatus === 'passed') {
    evidence.push({
      id: 'call_stir_shaken_passed',
      title: 'Carrier caller-ID verification (STIR/SHAKEN) passed',
      detail: 'The number was not spoofed at the carrier level, though a legitimate-looking number can still make a scam call.',
      severity: 'info',
      category: 'reputation',
    });
  }

  // 5. Number format metadata checks (never treats an unknown valid number as proof of fraud)
  if (!/^\d{6,15}$/.test(digits)) {
    score += 20;
    evidence.push({
      id: 'call_malformed_number',
      title: 'Non-standard or malformed caller number format',
      detail: 'VoIP or spoofed callers sometimes display unusual number lengths or symbols.',
      severity: 'warning',
      category: 'reputation',
    });
  } else if (
    cleaned.startsWith('+') &&
    !cleaned.startsWith('+91') &&
    !cleaned.startsWith('+1') &&
    !cleaned.startsWith('+44')
  ) {
    evidence.push({
      id: 'call_intl_prefix',
      title: 'International caller prefix',
      detail: `Caller prefix (${cleaned.slice(0, 4)}) is outside common domestic prefixes; local banks and police do not call from unrelated international numbers.`,
      severity: 'info',
      category: 'reputation',
    });
  }

  // 6. Behavioral context reported by user (no covert audio capture or voice recognition)
  const behaviorText = (request.callContext ?? '').trim();
  if (behaviorText) {
    for (const rule of CALL_BEHAVIOR_RULES) {
      if (rule.pattern.test(behaviorText)) {
        score += rule.weight;
        evidence.push({
          id: rule.id,
          title: rule.title,
          detail: rule.detail,
          severity: rule.severity,
          category: rule.category,
        });
      }
    }
  }

  let riskLevel: RiskLevel;
  const hasCritical = evidence.some((e) => e.severity === 'critical');

  if (score >= 55 || (hasCritical && score >= 45)) {
    riskLevel = 'high';
  } else if (score >= 25) {
    riskLevel = 'medium';
  } else if (reputation.status === 'clean' && request.stirShakenStatus === 'passed') {
    riskLevel = 'low';
  } else {
    riskLevel = 'unable_to_determine';
    evidence.push({
      id: 'call_unknown_not_fraud_proof',
      title: 'Unknown number is not proof of fraud',
      detail:
        reputation.status === 'not_configured' || reputation.status === 'skipped_by_user'
          ? 'No user-reported scam match or call behavior flags were found, and no external number-reputation verdict was available. Treat unknown callers cautiously without assuming fraud.'
          : 'No scam behavior or negative reports were found for this caller.',
      severity: 'info',
      category: 'insufficient_data',
    });
  }

  const warningLabel: CallScreenResponse['warningLabel'] =
    riskLevel === 'high' || riskLevel === 'medium'
      ? 'Possible scam'
      : riskLevel === 'low'
        ? 'No known threat found'
        : 'Unknown caller';

  // Only silence or decline when OS permits AND user explicitly enabled that behavior for their blocked list
  const recommendedOsAction: CallScreenResponse['recommendedOsAction'] =
    isUserBlocked && request.userAutoDeclineBlocked
      ? 'decline'
      : isUserBlocked && request.userSilenceBlocked
        ? 'silence'
        : 'allow_ring_warn';

  const headline =
    warningLabel === 'Possible scam'
      ? 'Possible scam — exercise caution before answering or continuing'
      : warningLabel === 'No known threat found'
        ? 'No known threat found for this caller number'
        : 'Unknown caller — not enough evidence to classify';

  const summary =
    warningLabel === 'Possible scam'
      ? 'Available caller metadata, reports, or call behavior indicate elevated scam risk. ClearGuard never claims to listen to live call audio; review the reasons and decide whether to decline.'
      : warningLabel === 'No known threat found'
        ? 'Checked caller verification and reputation signals found no known scam reports. Still verify any request for OTPs, PINs, or transfers independently.'
        : 'An unknown number alone is not proof that a call is fraudulent. Stay alert for OTP, remote-access, or urgent payment demands.';

  return {
    id: globalThis.crypto.randomUUID(),
    phoneNumber: request.phoneNumber,
    warningLabel,
    riskLevel,
    headline,
    summary,
    reputationStatus: reputation.status,
    reputationProvider: reputation.provider,
    userReportMatchCount,
    isUserBlocked,
    recommendedOsAction,
    evidence,
    actions: buildCallActions(riskLevel, request.region, Boolean(request.moneyTransferred)),
    isSimulatedDemo: request.isSimulatedDemo,
    evaluatedAt: new Date().toISOString(),
  };
}
