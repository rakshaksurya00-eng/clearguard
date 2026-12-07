import { buildMaskedPreview, maskOtpAndSecrets } from '../privacy/redact.js';
import type {
  CheckRequest,
  CheckResponse,
  EvidenceItem,
  RecommendedAction,
  RegionCode,
  RiskLevel,
  UrlFinding,
} from '../schemas.js';
import {
  analyzeUrlStructure,
  extractUrlsFromText,
  matchesOfficialDomain,
  PROTECTED_BRANDS,
} from '../url/urlAnalyzer.js';

interface PatternRule {
  id: string;
  title: string;
  detail: string;
  category: EvidenceItem['category'];
  severity: EvidenceItem['severity'];
  weight: number;
  pattern: RegExp;
}

const COMMON_SCAM_RULES: PatternRule[] = [
  {
    id: 'otp_request_share',
    title: 'Asks you to share or forward an OTP, PIN, or card secret',
    detail: 'Legitimate banks, payment apps, and support agents never ask you to read out, forward, or enter an OTP/PIN/CVV for another person.',
    category: 'otp_credential',
    severity: 'critical',
    weight: 55,
    pattern:
      /\b(?:share|send|forward|tell|give|provide|confirm|read\s+out|disclose)\b.{0,35}\b(?:otp|one[- ]time\s+pass(?:word|code)|pin|upi\s*pin|mpin|cvv|cvc|password|passcode)\b|\b(?:otp|pin|cvv)\b.{0,25}\b(?:to\s+verify|to\s+cancel|to\s+receive|to\s+unblock)\b/i,
  },
  {
    id: 'remote_access_pressure',
    title: 'Requests a remote-access or screen-sharing app',
    detail: 'Scammers ask victims to install apps like AnyDesk, TeamViewer, QuickSupport, or RustDesk to view OTPs or control banking apps.',
    category: 'remote_access',
    severity: 'critical',
    weight: 60,
    pattern: /\b(?:anydesk|teamviewer|quicksupport|rustdesk|ammyy|screen\s*shar(?:e|ing)\s+app|support\s+id\s+code)\b/i,
  },
  {
    id: 'apk_install_lure',
    title: 'Asks you to download or install an Android APK outside official app stores',
    detail: 'Scammers send fake bank, RTO e-challan, or wedding-invite .apk files to steal SMS OTPs and device control.',
    category: 'remote_access',
    severity: 'critical',
    weight: 55,
    pattern: /\b(?:download|install|open)\b.{0,30}\.apk\b|\b[a-z0-9_-]+\.apk\b/i,
  },
  {
    id: 'digital_arrest_police',
    title: 'Police, customs, TRAI, or "digital arrest" extortion language',
    detail: 'Law enforcement and telecom regulators do not conduct "digital arrests", threaten immediate SIM cuts over calls, or demand transfers to "verify" funds.',
    category: 'urgency_threat',
    severity: 'critical',
    weight: 60,
    pattern:
      /\b(?:digital\s+arrest|arrest\s+warrant|cbi\b|ncb\b|enforcement\s+directorate|cyber\s+cell\s+notice|money\s+laundering|illegal\s+parcel|narcotics|drugs\s+found\s+in\s+parcel|customs\s+seized|stay\s+on\s+(?:video|skype|whatsapp)\s+call|transfer\s+(?:money|funds)\s+for\s+verification|trai\s+notice|(?:sim|mobile\s+number)\s+(?:will\s+be\s+)?disconnected|aadhaar\s+(?:used|linked)\s+(?:for|in)\s+illegal)\b/i,
  },
  {
    id: 'bank_kyc_block_threat',
    title: 'Urgent account-block, KYC, e-challan, or utility disconnection threat',
    detail: 'Creates panic about an immediate bank/KYC/PAN/e-challan/electricity suspension to push you into clicking an unverified link or paying.',
    category: 'urgency_threat',
    severity: 'warning',
    weight: 35,
    pattern:
      /\b(?:kyc\s+(?:expired|pending|suspended|update|re-?verify|incomplete)|account\s+(?:will\s+be\s+)?(?:blocked|suspended|frozen|deactivated|closed)|pan\s+(?:update|link|blocked|deactivated)|aadhaar\s+(?:suspended|update)|electricity\s+(?:bill|power)\s+(?:will\s+be\s+)?disconnected|disconnect(?:ed|ion)\s+tonight|e-?challan\s+(?:pending|unpaid|notice)|reward\s+points?\s+(?:are\s+)?expir(?:ing|e)|redeem\s+points?\s+today)\b/i,
  },
  {
    id: 'courier_fee_scam',
    title: 'Courier delivery or customs fee lure',
    detail: 'Fake courier notices ask you to update your address or pay a small "redelivery" or "customs" fee on a lookalike page to capture card details.',
    category: 'impersonation',
    severity: 'warning',
    weight: 32,
    pattern:
      /\b(?:parcel|package|consignment|shipment)\b.{0,45}\b(?:undelivered|held\s+at\s+customs|incomplete\s+address|update\s+(?:your\s+)?address|pay\s+(?:a\s+)?(?:small\s+)?fee|redelivery\s+fee|customs\s+(?:duty|fee|clearance)|returned\s+within)\b/i,
  },
  {
    id: 'upi_receive_or_urgent_pay',
    title: 'Claims you must approve a UPI collect/PIN or scan a QR code to receive money',
    detail: 'You never need to enter a UPI PIN or scan a QR code to receive funds; doing so sends money out of your account.',
    category: 'payment_demand',
    severity: 'critical',
    weight: 55,
    pattern:
      /\b(?:enter\s+(?:your\s+)?(?:upi\s*)?pin\s+to\s+receive|scan\s+(?:this\s+)?qr\s+(?:code\s+)?to\s+receive|accept\s+(?:the\s+)?collect\s+request\s+to\s+get|pay\s+(?:via\s+)?gift\s*card|buy\s+(?:apple|google\s+play|amazon)\s+gift\s*cards?|crypto\s+transfer\s+only|processing\s+fee\s+to\s+release|click\s+(?:here\s+)?to\s+(?:cancel|reverse)\s+transaction)\b/i,
  },
  {
    id: 'job_investment_lure',
    title: 'Unrealistic job task, lottery, or guaranteed-return investment offer',
    detail: 'Offers daily pay for liking posts, lottery prizes, or guaranteed crypto/trading returns—often followed by "recharge" or tax fees.',
    category: 'payment_demand',
    severity: 'warning',
    weight: 38,
    pattern:
      /\b(?:earn\s+(?:rs\.?|inr|\$)?\s*\d[\d,]*\s*(?:daily|per\s+day|weekly)|like\s+(?:youtube|instagram)\s+(?:videos|posts)|telegram\s+task|prepaid\s+task|guaranteed\s+(?:profit|returns)|double\s+your\s+(?:money|crypto|investment)|vip\s+trading\s+group|won\s+(?:a\s+)?(?:lottery|prize|cashback|iphone)|claim\s+your\s+(?:prize|lottery|reward))\b/i,
  },
  {
    id: 'family_emergency_or_bec',
    title: 'Urgent money transfer, secret request, or new-number emergency impersonation',
    detail: 'Impersonates a relative ("my phone broke, this is my new number") or executive ("urgent wire transfer, keep confidential") to rush payment.',
    category: 'impersonation',
    severity: 'warning',
    weight: 35,
    pattern:
      /\b(?:(?:this\s+is\s+my\s+new\s+number|my\s+phone\s+(?:broke|is\s+lost)).{0,50}\b(?:send\s+money|urgent|pay|transfer)|urgent\s+wire\s+transfer|keep\s+this\s+confidential|are\s+you\s+at\s+your\s+desk)\b/i,
  },
  {
    id: 'high_urgency_deadline',
    title: 'Artificial time pressure',
    detail: 'Pressures you to act within minutes or hours so you do not stop to verify through official channels.',
    category: 'urgency_threat',
    severity: 'warning',
    weight: 18,
    pattern: /\b(?:within\s+(?:\d+\s+(?:minutes?|hours?)|24\s*hrs?)|immediately|act\s+now|last\s+warning|final\s+notice|urgent\s+action\s+required)\b/i,
  },
];

const RISKY_ATTACHMENT_EXTENSIONS = [
  '.exe',
  '.scr',
  '.js',
  '.jse',
  '.vbs',
  '.vbe',
  '.bat',
  '.cmd',
  '.ps1',
  '.hta',
  '.iso',
  '.img',
  '.lnk',
  '.apk',
  '.msi',
  '.jar',
  '.dmg',
  '.pkg',
  '.docm',
  '.xlsm',
  '.pptm',
  '.svg',
  '.eml',
  '.html',
  '.htm',
];

const FREE_EMAIL_DOMAINS = new Set([
  'gmail.com',
  'yahoo.com',
  'yahoo.co.in',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'proton.me',
  'protonmail.com',
  'aol.com',
  'mail.com',
  'yandex.com',
]);

function extractEmailDomain(sender: string): string | null {
  const match = sender.match(/@([a-z0-9.-]+\.[a-z]{2,})/i);
  return match?.[1]?.toLowerCase() ?? null;
}

function parseEmbeddedEmailHeaders(
  rawSender: string,
  rawSubject: string,
  content: string
): { sender: string; subject: string; replyTo: string } {
  let sender = rawSender.trim();
  let subject = rawSubject.trim();
  let replyTo = '';

  if (!sender) {
    const fromMatch = content.match(/^From:\s*(.+)$/im);
    if (fromMatch?.[1]) sender = fromMatch[1].trim();
  }
  if (!subject) {
    const subjMatch = content.match(/^Subject:\s*(.+)$/im);
    if (subjMatch?.[1]) subject = subjMatch[1].trim();
  }
  const replyMatch = content.match(/^Reply-To:\s*(.+)$/im);
  if (replyMatch?.[1]) replyTo = replyMatch[1].trim();

  return { sender, subject, replyTo };
}

function checkEmailAuthHeaders(content: string): EvidenceItem[] {
  const evidence: EvidenceItem[] = [];
  if (/\bspf=(?:fail|softfail|temperror|permerror)\b/i.test(content)) {
    evidence.push({
      id: 'email_spf_fail',
      title: 'Email header shows SPF authentication failure',
      detail: 'The Authentication-Results / Received-SPF header indicates the sending server was not authorized for the claimed domain.',
      severity: 'critical',
      category: 'impersonation',
    });
  }
  if (/\bdkim=fail\b/i.test(content)) {
    evidence.push({
      id: 'email_dkim_fail',
      title: 'Email header shows DKIM signature failure',
      detail: 'The DKIM cryptographic signature failed verification, meaning the sender may be spoofed or altered.',
      severity: 'critical',
      category: 'impersonation',
    });
  }
  if (/\bdmarc=fail\b/i.test(content)) {
    evidence.push({
      id: 'email_dmarc_fail',
      title: 'Email header shows DMARC policy failure',
      detail: 'The message failed DMARC alignment for the domain shown in the From header.',
      severity: 'critical',
      category: 'impersonation',
    });
  }
  return evidence;
}

function checkEmailImpersonation(
  sender: string,
  subject: string,
  replyTo: string,
  content: string
): EvidenceItem[] {
  const evidence: EvidenceItem[] = [];
  const senderLower = sender.toLowerCase();
  const domain = extractEmailDomain(sender);
  const replyDomain = extractEmailDomain(replyTo);
  const combined = `${sender} ${subject} ${content}`.toLowerCase();

  if (domain && replyDomain && domain !== replyDomain) {
    evidence.push({
      id: 'email_reply_to_mismatch',
      title: `Reply-To domain (@${replyDomain}) differs from sender domain (@${domain})`,
      detail: 'Phishing emails often spoof a sender display address while routing replies to an attacker-controlled inbox.',
      severity: 'warning',
      category: 'impersonation',
    });
  }

  if (domain && FREE_EMAIL_DOMAINS.has(domain)) {
    for (const brand of PROTECTED_BRANDS) {
      const matchesBrand = brand.aliases.some(
        (alias) =>
          senderLower.includes(alias) ||
          (subject.toLowerCase().includes(alias) &&
            /\b(account|verify|suspended|kyc|invoice|refund|support|billing)\b/i.test(combined))
      );
      if (matchesBrand) {
        evidence.push({
          id: `email_freemail_${brand.label}`,
          title: `Claims to be ${brand.brand} from a free webmail address (@${domain})`,
          detail: `Official notices from ${brand.brand} use their own domain (${brand.officialDomains[0]}), not a free @${domain} inbox.`,
          severity: 'critical',
          category: 'impersonation',
        });
        break;
      }
    }
  } else if (domain) {
    for (const brand of PROTECTED_BRANDS) {
      const isOfficial = matchesOfficialDomain(domain, brand.officialDomains);
      const mentionsBrandInSender = brand.aliases.some((alias) =>
        alias.length <= 3
          ? new RegExp(`\\b${alias}\\b`, 'i').test(senderLower)
          : senderLower.includes(alias)
      );
      if (!isOfficial && mentionsBrandInSender) {
        evidence.push({
          id: `email_domain_mismatch_${brand.label}`,
          title: `Sender domain (@${domain}) does not match ${brand.brand}`,
          detail: `The sender mentions ${brand.brand}, whose official domains include ${brand.officialDomains.join(', ')}.`,
          severity: 'warning',
          category: 'impersonation',
        });
        break;
      }
    }
  }

  return evidence;
}

function checkAttachments(attachmentNames: string[]): { evidence: EvidenceItem[]; score: number } {
  const evidence: EvidenceItem[] = [];
  let score = 0;

  for (const rawName of attachmentNames) {
    const name = rawName.trim();
    const lower = name.toLowerCase();
    const hasDoubleExtension =
      /\.(?:pdf|doc|docx|xls|xlsx|jpg|png)\.(?:exe|scr|js|vbs|bat|cmd|hta|apk|html|htm|ps1)$/i.test(lower);
    const riskyExt = RISKY_ATTACHMENT_EXTENSIONS.find((ext) => lower.endsWith(ext));

    if (hasDoubleExtension) {
      score += 65;
      evidence.push({
        id: `attach_double_${name}`,
        title: `Disguised double-extension attachment: "${name}"`,
        detail: 'Files ending in .pdf.exe or similar hide an executable program behind a document icon. Do not open this file.',
        severity: 'critical',
        category: 'attachment_risk',
      });
    } else if (riskyExt) {
      score += 45;
      evidence.push({
        id: `attach_risky_${name}`,
        title: `Potentially dangerous attachment type (${riskyExt}): "${name}"`,
        detail: `Attachments ending in ${riskyExt} can run scripts/macros, install apps, or display fake login forms offline. Do not open it.`,
        severity: 'critical',
        category: 'attachment_risk',
      });
    } else if (/\.(?:zip|rar|7z)$/i.test(lower)) {
      score += 18;
      evidence.push({
        id: `attach_archive_${name}`,
        title: `Compressed archive attachment: "${name}"`,
        detail: 'Password-protected or unexpected archives are often used to bypass email scanners. Verify with the sender first.',
        severity: 'warning',
        category: 'attachment_risk',
      });
    }
  }

  return { evidence, score };
}

function analyzePhoneAndCallContext(phoneNumber: string, callContext: string): {
  evidence: EvidenceItem[];
  score: number;
  insufficientData: boolean;
} {
  const evidence: EvidenceItem[] = [];
  let score = 0;
  const cleaned = phoneNumber.replace(/[\s()-]/g, '');

  if (cleaned) {
    const digits = cleaned.replace(/^\+/, '');
    if (!/^\d{6,15}$/.test(digits)) {
      score += 15;
      evidence.push({
        id: 'call_unusual_format',
        title: 'Unusual or malformed caller ID format',
        detail: 'Spoofed or VoIP calls sometimes display non-standard numbers. Never trust caller ID alone.',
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
        id: 'call_international_prefix',
        title: 'International caller prefix',
        detail: `Number starts with ${cleaned.slice(0, 4)}. Domestic banks, police, and local couriers normally do not call from unrelated international prefixes.`,
        severity: 'info',
        category: 'reputation',
      });
    }
  }

  const insufficientData = !callContext.trim();
  if (insufficientData) {
    evidence.push({
      id: 'call_no_reputation_db',
      title: 'No live caller reputation hit and no call details entered',
      detail: 'A phone number alone cannot prove or disprove a scam without a verified reputation hit or what the caller asked you to do.',
      severity: 'info',
      category: 'insufficient_data',
    });
  }

  return { evidence, score, insufficientData };
}

function buildActions(
  riskLevel: RiskLevel,
  channel: CheckRequest['channel'],
  otpDetected: boolean,
  region: RegionCode,
  hasRiskyAttachment: boolean,
  moneyTransferred = false
): RecommendedAction[] {
  const actions: RecommendedAction[] = [];

  if (moneyTransferred) {
    actions.push({
      title: 'URGENT: Contact your bank or payment provider immediately',
      description:
        'Call the official number on your bank card or inside your official banking/UPI app to freeze your card/account and dispute the transfer. Keep UTR/transaction IDs and screenshots.',
      kind: 'emergency',
    });
  }

  if (otpDetected) {
    actions.push({
      title: 'Never share your OTP, PIN, or CVV',
      description: 'No bank officer, customer support agent, courier, or police official ever needs your OTP or UPI PIN—even to "cancel" a transaction.',
      kind: 'protect',
    });
  }

  if (hasRiskyAttachment) {
    actions.push({
      title: 'Do not open or extract the attachment',
      description: 'Delete the email or verify via the sender’s official app/website before downloading any file.',
      kind: 'protect',
    });
  }

  if (riskLevel === 'high' || riskLevel === 'medium') {
    actions.push({
      title: 'Verify through an official app or independently sourced number',
      description:
        channel === 'call'
          ? 'Hang up and call the official number printed on your bank card or inside your official banking app.'
          : 'Open the official app or type the official website address yourself instead of using links or phone numbers from this message.',
      kind: 'verify',
    });
    actions.push({
      title: 'Never install screen-sharing or remote-access apps',
      description: 'Uninstall AnyDesk, TeamViewer, or QuickSupport if someone on a call or chat asked you to install them.',
      kind: 'protect',
    });
    actions.push({
      title: 'If you already shared money, OTP, or card details',
      description: 'Contact your bank’s fraud desk immediately to freeze your card/UPI/netbanking, preserve screenshots, and save transaction IDs.',
      kind: 'emergency',
    });
  } else if (riskLevel === 'unable_to_determine') {
    actions.push({
      title: 'Treat as unverified until confirmed independently',
      description: 'Do not enter passwords, OTPs, or payment details unless you opened the official site or app yourself.',
      kind: 'verify',
    });
  } else {
    actions.push({
      title: 'Stay cautious with unexpected requests',
      description: 'Even when no known scam signs appear, avoid sharing passcodes or sending money before confirming who is asking.',
      kind: 'verify',
    });
  }

  if (region === 'IN') {
    actions.push({
      title: 'India Cybercrime Helpline: Call 1930 or report at cybercrime.gov.in',
      description: 'For financial cyber fraud in India, report immediately on helpline 1930 or the National Cyber Crime Reporting Portal with screenshots and transaction references.',
      kind: 'report',
      url: 'https://cybercrime.gov.in',
    });
  } else {
    actions.push({
      title: 'Preserve evidence and report to your local cybercrime authority',
      description: 'Keep screenshots, sender headers, URLs, and payment receipts before blocking or reporting.',
      kind: 'report',
    });
  }

  return actions;
}

export interface EvaluateCheckOptions {
  urlFindingsOverride?: UrlFinding[];
  blockedNumberMatch?: { phoneNumber: string; reason: string } | null;
}

export function evaluateCheck(request: CheckRequest, options: EvaluateCheckOptions = {}): CheckResponse {
  const requestWithDefault = { ...request, moneyTransferred: request.moneyTransferred ?? false };
  const id = globalThis.crypto.randomUUID();
  const evaluatedAt = new Date().toISOString();
  const otpInfo = maskOtpAndSecrets(request.content);
  const parsedEmail =
    request.channel === 'email'
      ? parseEmbeddedEmailHeaders(request.sender ?? '', request.subject ?? '', request.content)
      : { sender: request.sender ?? '', subject: request.subject ?? '', replyTo: '' };

  const combinedText = [parsedEmail.subject, request.content, request.callContext ?? ''].filter(Boolean).join('\n');

  const evidence: EvidenceItem[] = [];
  let score = 0;

  let urlFindings: UrlFinding[] = options.urlFindingsOverride ?? [];
  if (!options.urlFindingsOverride) {
    if (request.channel === 'url') {
      urlFindings = request.content.trim() ? [analyzeUrlStructure(request.content.trim())] : [];
    } else {
      const extracted = extractUrlsFromText(combinedText);
      urlFindings = extracted.map((u) => analyzeUrlStructure(u));
    }
  }

  for (const uf of urlFindings) {
    if (uf.threatIntelVerdict === 'malicious') {
      score += 80;
      evidence.push({
        id: `url_malicious_${uf.hostname ?? 'link'}`,
        title: `Confirmed malicious URL (${uf.threatIntelProvider ?? 'threat intelligence'})`,
        detail: uf.threatIntelDetails ?? `This destination (${uf.redactedDisplayUrl}) is flagged as malicious and should be blocked.`,
        severity: 'critical',
        category: 'reputation',
      });
    }

    if (uf.shouldBlock && uf.threatIntelVerdict !== 'malicious') {
      score += 75;
      evidence.push({
        id: `url_blocked_scheme_${uf.scheme ?? 'unsafe'}`,
        title: 'Unsafe non-web link scheme blocked',
        detail: uf.reasons[0] ?? 'This link uses a potentially dangerous scheme and is blocked.',
        severity: 'critical',
        category: 'url_deception',
      });
    }

    if (uf.hasUserinfoTrick) {
      score += 55;
      evidence.push({
        id: `url_userinfo_${uf.hostname ?? 'link'}`,
        title: 'URL uses "@" disguise trick',
        detail: 'Everything before "@" is ignored as a fake username, hiding the true website host after "@".',
        severity: 'critical',
        category: 'url_deception',
      });
    }

    if (uf.hasDeceptiveSubdomain) {
      score += 55;
      evidence.push({
        id: `url_deceptive_sub_${uf.hostname ?? 'link'}`,
        title: `Deceptive subdomain impersonating ${uf.lookalikeTargetBrand ?? 'a trusted brand'}`,
        detail: uf.reasons.find((r) => r.includes('subdomain')) ?? 'Places a trusted brand in the subdomain of an unrelated domain.',
        severity: 'critical',
        category: 'url_deception',
      });
    } else if (uf.lookalikeTargetBrand) {
      score += 50;
      evidence.push({
        id: `url_lookalike_${uf.hostname ?? 'link'}`,
        title: `Lookalike domain resembling ${uf.lookalikeTargetBrand}`,
        detail: uf.reasons.find((r) => r.includes('resembles')) ?? 'The domain spelling closely mimics an official brand domain.',
        severity: 'critical',
        category: 'url_deception',
      });
    }

    if (uf.hasPunycodeOrHomoglyph) {
      score += 40;
      evidence.push({
        id: `url_homoglyph_${uf.hostname ?? 'link'}`,
        title: 'Internationalized / homoglyph characters in domain',
        detail: 'Non-Latin or Punycode (xn--) characters can make a fake domain look visually identical to a real one.',
        severity: 'critical',
        category: 'url_deception',
      });
    }

    if (uf.isIpLiteral) {
      score += 40;
      evidence.push({
        id: `url_ip_${uf.hostname ?? 'link'}`,
        title: 'Link points to a raw IP address',
        detail: 'Legitimate banks, couriers, and government portals use verified domain names rather than raw IP addresses.',
        severity: 'warning',
        category: 'url_deception',
      });
    }

    if (uf.phishingKeywordsInHost) {
      score += 32;
      evidence.push({
        id: `url_phishing_keywords_${uf.hostname ?? 'link'}`,
        title: 'Domain name uses account-verification / credential keywords',
        detail: uf.reasons.find((r) => r.includes('sensitive account')) ?? 'Unofficial domain combines login/KYC/security terms.',
        severity: 'warning',
        category: 'url_deception',
      });
    }

    if (typeof uf.domainAgeDays === 'number' && uf.domainAgeDays < 30) {
      score += 32;
      evidence.push({
        id: `url_new_domain_${uf.hostname ?? 'link'}`,
        title: `Newly registered domain (${uf.domainAgeDays} day(s) old)`,
        detail: 'RDAP registration records show this domain was registered very recently, a common trait of temporary phishing sites.',
        severity: 'warning',
        category: 'reputation',
      });
    }

    if (uf.dnsResolved === false) {
      score += 26;
      evidence.push({
        id: `url_dns_unresolved_${uf.hostname ?? 'link'}`,
        title: 'Domain does not resolve in DNS',
        detail: `No active public DNS record was found for "${uf.hostname}". It may be a mistyped domain, taken-down phishing host, or non-existent address.`,
        severity: 'warning',
        category: 'reputation',
      });
    }

    if (uf.isShortener) {
      score += 20;
      evidence.push({
        id: `url_shortener_${uf.hostname ?? 'link'}`,
        title: `Shortened URL (${uf.hostname ?? 'shortener'}) hides true destination`,
        detail:
          uf.redirectChain.length > 1
            ? `Redirected through ${uf.redirectChain.length - 1} hop(s) to ${uf.redirectChain[uf.redirectChain.length - 1]}.`
            : 'Shortened links mask where you will actually land. Do not enter credentials or payment info after tapping one.',
        severity: 'warning',
        category: 'url_deception',
      });
    }

    if (uf.suspiciousTld) {
      score += 20;
      evidence.push({
        id: `url_tld_${uf.hostname ?? 'link'}`,
        title: 'Unusual or commonly abused top-level domain',
        detail: `The domain "${uf.hostname}" uses a top-level domain frequently seen in temporary phishing sites.`,
        severity: 'warning',
        category: 'url_deception',
      });
    }

    if (uf.scheme === 'http:') {
      score += 12;
      evidence.push({
        id: `url_http_${uf.hostname ?? 'link'}`,
        title: 'Unencrypted HTTP link',
        detail: 'Data entered on an HTTP page is not encrypted in transit.',
        severity: 'warning',
        category: 'url_deception',
      });
    }
  }

  for (const rule of COMMON_SCAM_RULES) {
    if (rule.pattern.test(combinedText)) {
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

  let hasRiskyAttachment = false;
  if (request.channel === 'email') {
    const emailEvidence = [
      ...checkEmailImpersonation(
        parsedEmail.sender,
        parsedEmail.subject,
        parsedEmail.replyTo,
        request.content
      ),
      ...checkEmailAuthHeaders(request.content),
    ];
    for (const item of emailEvidence) {
      score += item.severity === 'critical' ? 45 : 28;
      evidence.push(item);
    }

    if (request.attachmentNames && request.attachmentNames.length > 0) {
      const attachRes = checkAttachments(request.attachmentNames);
      score += attachRes.score;
      hasRiskyAttachment = attachRes.score > 0;
      evidence.push(...attachRes.evidence);
    }
  }

  if (request.channel === 'social') {
    if (
      /\b(?:official\s+support|helpdesk\s+dm|blue\s+tick\s+fee|copyright\s+infringement\s+appeal|account\s+violation\s+appeal|seed\s+phrase|recovery\s+phrase|12\s+words|connect\s+wallet|airdrop\s+claim|crypto\s+recovery|leak\s+your\s+(?:photos|videos))\b/i.test(
        combinedText
      )
    ) {
      score += 42;
      evidence.push({
        id: 'social_scam_pattern',
        title: 'Social impersonation, wallet-drainer, or extortion pattern',
        detail: 'Scammers pose as platform support, crypto recovery/airdrop promoters, or threaten leaks to steal logins, wallet phrases, or money.',
        severity: 'critical',
        category: 'impersonation',
      });
    }
  }

  let callInsufficientData = false;
  if (request.channel === 'call') {
    if (options.blockedNumberMatch) {
      score += 55;
      evidence.push({
        id: 'call_user_blocked_list',
        title: 'Matches a number in your personal Blocked List',
        detail: `You previously marked ${options.blockedNumberMatch.phoneNumber}: ${options.blockedNumberMatch.reason}`,
        severity: 'critical',
        category: 'reputation',
      });
    }
    const callRes = analyzePhoneAndCallContext(request.phoneNumber ?? '', request.callContext ?? '');
    score += callRes.score;
    callInsufficientData = callRes.insufficientData && !options.blockedNumberMatch;
    evidence.push(...callRes.evidence);
  }

  let riskLevel: RiskLevel;
  const hasCriticalEvidence = evidence.some((e) => e.severity === 'critical');

  if (score >= 55 || (hasCriticalEvidence && score >= 45)) {
    riskLevel = 'high';
  } else if (score >= 25) {
    riskLevel = 'medium';
  } else if (request.channel === 'call' && callInsufficientData && score === 0) {
    riskLevel = 'unable_to_determine';
  } else if (
    request.channel === 'url' &&
    urlFindings.length === 1 &&
    score < 25 &&
    (urlFindings[0]!.threatIntelVerdict === 'not_configured' ||
      urlFindings[0]!.threatIntelVerdict === 'skipped_by_user' ||
      urlFindings[0]!.threatIntelVerdict === 'error')
  ) {
    const uf = urlFindings[0]!;
    const isKnownOfficial =
      uf.hostname !== null &&
      PROTECTED_BRANDS.some((b) => matchesOfficialDomain(uf.hostname!, b.officialDomains));
    const verifiedEstablishedLive =
      uf.threatIntelVerdict === 'not_configured' &&
      uf.dnsResolved === true &&
      uf.httpStatus !== null &&
      uf.httpStatus !== undefined &&
      typeof uf.domainAgeDays === 'number' &&
      uf.domainAgeDays >= 180;

    if (uf.isShortener || (!isKnownOfficial && !verifiedEstablishedLive)) {
      riskLevel = 'unable_to_determine';
      evidence.push({
        id: 'url_unverified_reputation',
        title: 'Live commercial threat-intelligence reputation was not verified',
        detail:
          uf.threatIntelVerdict === 'skipped_by_user'
            ? 'Remote checks are turned off. Local structure checks found no lookalike or deceptive pattern, but live destination reputation was not verified.'
            : 'Local checks found no lookalike signs, and commercial threat-feed lookup is not configured or incomplete, so destination safety cannot be confirmed.',
        severity: 'info',
        category: 'insufficient_data',
      });
    } else {
      riskLevel = 'low';
    }
  } else if (!combinedText.trim() && urlFindings.length === 0 && !request.phoneNumber?.trim()) {
    riskLevel = 'unable_to_determine';
    evidence.push({
      id: 'empty_input',
      title: 'Not enough information to evaluate',
      detail: 'Paste a message, email, URL, or call details to inspect warning signs.',
      severity: 'info',
      category: 'insufficient_data',
    });
  } else {
    riskLevel = 'low';
  }

  urlFindings = urlFindings.map((uf) => {
    if (uf.shouldBlock || uf.threatIntelVerdict === 'malicious') {
      return { ...uf, cleanStatement: null };
    }
    if (uf.threatIntelVerdict === 'clean' && uf.reasons.length === 0) {
      return {
        ...uf,
        cleanStatement: 'No known threat found by the configured provider. Stay cautious before entering passwords or payment details.',
      };
    }
    if (uf.reasons.length === 0) {
      return {
        ...uf,
        cleanStatement: 'No known threat found in local checks (never guaranteed safe).',
      };
    }
    return uf;
  });

  const otpSafetyNotice = otpInfo.hasOtp
    ? riskLevel === 'low'
      ? 'OTP values were masked before analysis. This looks like a routine verification code—never share an OTP with any caller, support agent, or screen-sharing app.'
      : 'OTP values were masked before analysis. Do NOT share this code with anyone, even if they claim to be from your bank, courier, or police.'
    : null;

  const maskedPreview = buildMaskedPreview(
    request.channel === 'call'
      ? [request.phoneNumber, request.callContext].filter(Boolean).join(' — ')
      : request.content || parsedEmail.subject || ''
  );

  let headline = '';
  let summary = '';
  let confidenceNote = '';

  switch (riskLevel) {
    case 'high':
      headline = 'High risk: strong scam indicators detected';
      summary = 'Multiple high-risk warning signs match known fraud patterns. Do not click links, share OTPs/PINs, or send money.';
      confidenceNote = 'Based on explainable pattern rules, URL structure analysis, and any verified threat-intelligence hits.';
      break;
    case 'medium':
      headline = 'Medium risk: suspicious warning signs found';
      summary = 'Some elements look unusual or deceptive. Verify independently through an official app or website before acting.';
      confidenceNote = 'Moderate warning signals detected; confirm with the official organization directly.';
      break;
    case 'unable_to_determine':
      headline = 'Unable to determine: not enough verified evidence';
      summary = 'Local checks could not confirm whether this is safe or malicious. Proceed cautiously and avoid sharing sensitive data.';
      confidenceNote = 'Insufficient verified reputation or context to classify reliably.';
      break;
    case 'low':
      headline =
        request.channel === 'url'
          ? 'No known threat found'
          : 'Low risk: no common scam indicators detected';
      summary =
        request.channel === 'url'
          ? 'No known threat found in the checked signals. No automated check can guarantee a site is safe—stay cautious with logins and payments.'
          : 'No common scam patterns were flagged in what you shared. Always verify unexpected financial or account requests independently.';
      confidenceNote = 'Low risk does not guarantee safety; treat unexpected urgency or secret requests with caution.';
      break;
  }

  return {
    id,
    channel: request.channel,
    riskLevel,
    headline,
    summary,
    confidenceNote,
    maskedPreview,
    otpDetected: otpInfo.hasOtp,
    otpSafetyNotice,
    evidence,
    urlFindings,
    actions: buildActions(riskLevel, request.channel, otpInfo.hasOtp, request.region, hasRiskyAttachment, requestWithDefault.moneyTransferred),
    regionGuidanceApplied: request.region,
    demoMode: request.demoMode,
    evaluatedAt,
  };
}
