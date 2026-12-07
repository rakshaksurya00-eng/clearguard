import { redactSensitiveUrlQuery } from '../privacy/redact.js';
import type { UrlFinding } from '../schemas.js';

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'is.gd',
  'rb.gy',
  'cutt.ly',
  'ow.ly',
  'goo.gl',
  'shorturl.at',
  's.id',
  'tiny.cc',
  'lnkd.in',
  'rebrand.ly',
  'clck.ru',
  'short.gy',
  'v.gd',
]);

const SUSPICIOUS_TLDS = new Set([
  'xyz',
  'top',
  'click',
  'loan',
  'buzz',
  'work',
  'gq',
  'tk',
  'ml',
  'cf',
  'ga',
  'rest',
  'cfd',
  'sbs',
  'icu',
  'vip',
  'shop',
  'online',
  'site',
  'club',
  'live',
  'info',
]);

const PHISHING_HOST_KEYWORDS = [
  'kyc',
  'verify',
  'verification',
  'login',
  'signin',
  'sign-in',
  'secure',
  'security',
  'update',
  'unlock',
  'suspend',
  'suspended',
  'support',
  'helpdesk',
  'refund',
  'reward',
  'claim',
  'challan',
  'echallan',
  'parivahan',
  'airdrop',
  'wallet',
  'webscr',
  'netbanking',
  'customer-care',
  'customercare',
  'billing',
  'account',
];

export interface ProtectedBrand {
  brand: string;
  officialDomains: string[];
  label: string;
  aliases: string[];
}

export const PROTECTED_BRANDS: ProtectedBrand[] = [
  { brand: 'State Bank of India (SBI)', officialDomains: ['sbi.co.in', 'onlinesbi.sbi', 'bank.sbi'], label: 'onlinesbi', aliases: ['sbi', 'onlinesbi', 'yonosbi'] },
  { brand: 'HDFC Bank', officialDomains: ['hdfcbank.com', 'hdfc.com'], label: 'hdfcbank', aliases: ['hdfc', 'hdfcbank'] },
  { brand: 'ICICI Bank', officialDomains: ['icicibank.com'], label: 'icicibank', aliases: ['icici', 'icicibank'] },
  { brand: 'Axis Bank', officialDomains: ['axisbank.com'], label: 'axisbank', aliases: ['axisbank'] },
  { brand: 'Kotak Mahindra Bank', officialDomains: ['kotak.com', 'kotakbank.com'], label: 'kotak', aliases: ['kotak', 'kotakbank'] },
  { brand: 'Punjab National Bank (PNB)', officialDomains: ['pnbindia.in', 'netpnb.com'], label: 'pnbindia', aliases: ['pnbindia', 'netpnb'] },
  { brand: 'Bank of Baroda', officialDomains: ['bankofbaroda.in'], label: 'bankofbaroda', aliases: ['bankofbaroda'] },
  { brand: 'Canara Bank', officialDomains: ['canarabank.com'], label: 'canarabank', aliases: ['canarabank'] },
  { brand: 'Paytm', officialDomains: ['paytm.com'], label: 'paytm', aliases: ['paytm'] },
  { brand: 'PhonePe', officialDomains: ['phonepe.com'], label: 'phonepe', aliases: ['phonepe'] },
  { brand: 'Google Pay', officialDomains: ['pay.google.com'], label: 'googlepay', aliases: ['gpay', 'googlepay'] },
  { brand: 'NPCI / BHIM UPI', officialDomains: ['npci.org.in', 'bhimupi.org.in'], label: 'npci', aliases: ['npci', 'bhimupi'] },
  { brand: 'UIDAI (Aadhaar)', officialDomains: ['uidai.gov.in', 'myaadhaar.uidai.gov.in'], label: 'uidai', aliases: ['uidai', 'aadhaar', 'myaadhaar'] },
  { brand: 'Income Tax India', officialDomains: ['incometax.gov.in'], label: 'incometax', aliases: ['incometax'] },
  { brand: 'Parivahan / e-Challan', officialDomains: ['parivahan.gov.in', 'echallan.parivahan.gov.in'], label: 'parivahan', aliases: ['parivahan', 'echallan'] },
  { brand: 'EPFO India', officialDomains: ['epfindia.gov.in'], label: 'epfindia', aliases: ['epfindia', 'epfo'] },
  { brand: 'India Post', officialDomains: ['indiapost.gov.in'], label: 'indiapost', aliases: ['indiapost'] },
  { brand: 'Airtel', officialDomains: ['airtel.in', 'airtel.com'], label: 'airtel', aliases: ['airtel'] },
  { brand: 'Jio', officialDomains: ['jio.com'], label: 'myjio', aliases: ['myjio', 'jiomart'] },
  { brand: 'Flipkart', officialDomains: ['flipkart.com'], label: 'flipkart', aliases: ['flipkart'] },
  { brand: 'Google', officialDomains: ['google.com', 'accounts.google.com', 'google.co.in'], label: 'google', aliases: ['google'] },
  { brand: 'PayPal', officialDomains: ['paypal.com'], label: 'paypal', aliases: ['paypal'] },
  { brand: 'Amazon', officialDomains: ['amazon.com', 'amazon.in'], label: 'amazon', aliases: ['amazon'] },
  { brand: 'Microsoft', officialDomains: ['microsoft.com', 'live.com', 'outlook.com'], label: 'microsoft', aliases: ['microsoft', 'outlook', 'office365'] },
  { brand: 'Apple', officialDomains: ['apple.com', 'icloud.com'], label: 'apple', aliases: ['apple', 'icloud'] },
  { brand: 'Netflix', officialDomains: ['netflix.com'], label: 'netflix', aliases: ['netflix'] },
  { brand: 'Meta / Facebook', officialDomains: ['facebook.com', 'meta.com', 'fb.com'], label: 'facebook', aliases: ['facebook'] },
  { brand: 'Instagram', officialDomains: ['instagram.com'], label: 'instagram', aliases: ['instagram'] },
  { brand: 'WhatsApp', officialDomains: ['whatsapp.com', 'wa.me'], label: 'whatsapp', aliases: ['whatsapp'] },
  { brand: 'Telegram', officialDomains: ['telegram.org', 't.me'], label: 'telegram', aliases: ['telegram'] },
  { brand: 'LinkedIn', officialDomains: ['linkedin.com'], label: 'linkedin', aliases: ['linkedin'] },
  { brand: 'Binance', officialDomains: ['binance.com'], label: 'binance', aliases: ['binance'] },
  { brand: 'Coinbase', officialDomains: ['coinbase.com'], label: 'coinbase', aliases: ['coinbase'] },
  { brand: 'Chase Bank', officialDomains: ['chase.com'], label: 'chase', aliases: ['chasebank'] },
  { brand: 'Bank of America', officialDomains: ['bankofamerica.com'], label: 'bankofamerica', aliases: ['bankofamerica'] },
  { brand: 'IRS', officialDomains: ['irs.gov'], label: 'irsgov', aliases: ['irs-refund', 'irs-tax'] },
  { brand: 'USPS', officialDomains: ['usps.com'], label: 'usps', aliases: ['usps'] },
  { brand: 'HMRC', officialDomains: ['gov.uk'], label: 'hmrc', aliases: ['hmrc'] },
  { brand: 'DHL', officialDomains: ['dhl.com'], label: 'dhl', aliases: ['dhl'] },
  { brand: 'FedEx', officialDomains: ['fedex.com'], label: 'fedex', aliases: ['fedex'] },
  { brand: 'Blue Dart', officialDomains: ['bluedart.com'], label: 'bluedart', aliases: ['bluedart'] },
];

const UNSAFE_SCHEMES = new Set(['javascript:', 'data:', 'vbscript:', 'file:', 'blob:']);

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.in',
  'org.in',
  'gov.in',
  'nic.in',
  'ac.in',
  'net.in',
  'co.uk',
  'org.uk',
  'gov.uk',
  'com.au',
  'co.jp',
  'com.br',
]);

export function extractUrlsFromText(text: string): string[] {
  const results: string[] = [];
  const seen = new Set<string>();

  const regex =
    /\b(?:https?:\/\/|javascript:|data:|vbscript:|www\.)[^\s<>"{}|\\^`[\]]+|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|org|net|in|co\.in|gov\.in|org\.in|xyz|top|click|info|biz|io|me|ly|co|uk|us|app|dev|sbs|cfd|tk|ml|ga|gq|icu|vip|shop|online|site|club|live)(?:\/[^\s<>"{}|\\^`[\]]*)?/gi;

  for (const match of text.matchAll(regex)) {
    const cleaned = match[0].replace(/[.,;:!?)'"\]]+$/, '');
    if (cleaned && !seen.has(cleaned)) {
      seen.add(cleaned);
      results.push(cleaned);
    }
  }
  return results;
}

export function getRegistrableDomain(hostname: string): string {
  return getRegistrableParts(hostname).registrableDomain;
}

function getRegistrableParts(hostname: string): { registrableDomain: string; primaryLabel: string; tld: string; subdomains: string } {
  const cleanHost = hostname.toLowerCase().replace(/\.+$/, '');
  const parts = cleanHost.split('.').filter(Boolean);
  if (parts.length < 2) {
    return { registrableDomain: cleanHost, primaryLabel: cleanHost, tld: '', subdomains: '' };
  }

  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (parts.length >= 3 && MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo)) {
    const registrableDomain = `${parts[parts.length - 3]}.${lastTwo}`;
    return {
      registrableDomain,
      primaryLabel: parts[parts.length - 3]!,
      tld: lastTwo,
      subdomains: parts.slice(0, -3).join('.'),
    };
  }

  return {
    registrableDomain: lastTwo,
    primaryLabel: parts[parts.length - 2]!,
    tld: parts[parts.length - 1]!,
    subdomains: parts.slice(0, -2).join('.'),
  };
}

function isIpLiteralHost(hostname: string): boolean {
  const bare = hostname.replace(/^\[|\]$/g, '');
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(bare)) return true;
  if (/^0x[0-9a-f]+$/i.test(bare) || /^\d{8,12}$/.test(bare)) return true;
  if (bare.includes(':')) return true;
  return false;
}

function normalizeConfusables(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/[\u0430\u03b1]/g, 'a')
    .replace(/[\u0435\u03b5]/g, 'e')
    .replace(/[\u043e\u03bf]/g, 'o')
    .replace(/[\u0440\u03c1]/g, 'p')
    .replace(/[\u0441\u03c2]/g, 'c')
    .replace(/[\u0445\u03c7]/g, 'x')
    .replace(/[\u0456\u03b9]/g, 'i')
    .replace(/[\u0443]/g, 'y');
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;

  const dp: number[] = Array.from({ length: n + 1 }, (_, i) => i);
  for (let i = 1; i <= m; i++) {
    let prev = dp[0]!;
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j]!;
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j]! + 1, dp[j - 1]! + 1, prev + cost);
      prev = temp;
    }
  }
  return dp[n]!;
}

export function matchesOfficialDomain(hostname: string, officialDomains: string[]): boolean {
  const host = hostname.toLowerCase().replace(/\.+$/, '');
  return officialDomains.some((d) => host === d || host.endsWith(`.${d}`));
}

export function analyzeUrlStructure(rawInput: string): UrlFinding {
  const trimmed = rawInput.trim();
  const reasons: string[] = [];

  if (!trimmed) {
    return {
      originalInput: rawInput,
      normalizedUrl: null,
      redactedDisplayUrl: '',
      hostname: null,
      scheme: null,
      isValidHttpUrl: false,
      isShortener: false,
      isIpLiteral: false,
      hasPunycodeOrHomoglyph: false,
      hasDeceptiveSubdomain: false,
      hasUserinfoTrick: false,
      lookalikeTargetBrand: null,
      suspiciousTld: false,
      phishingKeywordsInHost: false,
      domainAgeDays: null,
      redactedSensitiveParams: [],
      redirectChain: [],
      threatIntelVerdict: 'not_configured',
      threatIntelProvider: null,
      threatIntelDetails: null,
      shouldBlock: false,
      cleanStatement: null,
      reasons: ['No URL provided.'],
    };
  }

  const lower = trimmed.toLowerCase();
  for (const unsafe of UNSAFE_SCHEMES) {
    if (lower.startsWith(unsafe)) {
      return {
        originalInput: rawInput,
        normalizedUrl: null,
        redactedDisplayUrl: `${unsafe}[redacted]`,
        hostname: null,
        scheme: unsafe,
        isValidHttpUrl: false,
        isShortener: false,
        isIpLiteral: false,
        hasPunycodeOrHomoglyph: false,
        hasDeceptiveSubdomain: false,
        hasUserinfoTrick: false,
        lookalikeTargetBrand: null,
        suspiciousTld: false,
        phishingKeywordsInHost: false,
        domainAgeDays: null,
        redactedSensitiveParams: [],
        redirectChain: [],
        threatIntelVerdict: 'not_configured',
        threatIntelProvider: null,
        threatIntelDetails: null,
        shouldBlock: true,
        cleanStatement: null,
        reasons: [`Unsafe non-web link scheme (${unsafe}) that can execute scripts or open local files.`],
      };
    }
  }

  const candidate = /^[a-zA-Z][a-zA-Z\d+\-.]*:/.test(trimmed) ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      originalInput: rawInput,
      normalizedUrl: null,
      redactedDisplayUrl: trimmed.slice(0, 120),
      hostname: null,
      scheme: null,
      isValidHttpUrl: false,
      isShortener: false,
      isIpLiteral: false,
      hasPunycodeOrHomoglyph: false,
      hasDeceptiveSubdomain: false,
      hasUserinfoTrick: false,
      lookalikeTargetBrand: null,
      suspiciousTld: false,
      phishingKeywordsInHost: false,
      domainAgeDays: null,
      redactedSensitiveParams: [],
      redirectChain: [],
      threatIntelVerdict: 'not_configured',
      threatIntelProvider: null,
      threatIntelDetails: null,
      shouldBlock: false,
      cleanStatement: null,
      reasons: ['The input could not be parsed as a valid web address.'],
    };
  }

  const scheme = parsed.protocol.toLowerCase();
  if (scheme !== 'http:' && scheme !== 'https:') {
    return {
      originalInput: rawInput,
      normalizedUrl: null,
      redactedDisplayUrl: trimmed.slice(0, 120),
      hostname: parsed.hostname || null,
      scheme,
      isValidHttpUrl: false,
      isShortener: false,
      isIpLiteral: false,
      hasPunycodeOrHomoglyph: false,
      hasDeceptiveSubdomain: false,
      hasUserinfoTrick: false,
      lookalikeTargetBrand: null,
      suspiciousTld: false,
      phishingKeywordsInHost: false,
      domainAgeDays: null,
      redactedSensitiveParams: [],
      redirectChain: [],
      threatIntelVerdict: 'not_configured',
      threatIntelProvider: null,
      threatIntelDetails: null,
      shouldBlock: false,
      cleanStatement: null,
      reasons: [`Unsupported URL scheme (${scheme}). Only http:// and https:// web links can be checked.`],
    };
  }

  const hasUserinfoTrick = Boolean(parsed.username || parsed.password);
  if (hasUserinfoTrick) {
    reasons.push('Contains a username/password prefix (@) before the real destination domain, disguising the true host.');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  parsed.hostname = hostname;
  if ((scheme === 'http:' && parsed.port === '80') || (scheme === 'https:' && parsed.port === '443')) {
    parsed.port = '';
  }

  const normalizedUrl = parsed.toString();
  const { redactedUrl, redactedParams } = redactSensitiveUrlQuery(normalizedUrl);

  const isIpLiteral = isIpLiteralHost(hostname);
  if (isIpLiteral) {
    reasons.push('Uses a raw IP address instead of a registered domain name.');
  }

  const rawHostSegment = trimmed.replace(/^[a-zA-Z]+:\/\//, '').split('/')[0] ?? '';
  const hasNonAsciiHost = /[^\x00-\x7F]/.test(rawHostSegment);
  const hasPunycode = hostname.includes('xn--');
  const hasPunycodeOrHomoglyph = hasNonAsciiHost || hasPunycode;
  if (hasPunycodeOrHomoglyph) {
    reasons.push('Uses internationalized (Punycode / non-ASCII) characters in the domain name, which can imitate familiar Latin letters.');
  }

  const { registrableDomain, primaryLabel, tld, subdomains } = getRegistrableParts(hostname);
  const isShortener = URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(registrableDomain);
  if (isShortener) {
    reasons.push(`Uses a link shortener (${registrableDomain}), hiding the actual destination website.`);
  }

  const suspiciousTld = SUSPICIOUS_TLDS.has(tld);
  if (suspiciousTld) {
    reasons.push(`Uses a top-level domain (.${tld}) frequently seen in temporary phishing sites.`);
  }

  if (scheme === 'http:') {
    reasons.push('Uses unencrypted HTTP instead of HTTPS.');
  }

  let hasDeceptiveSubdomain = false;
  let lookalikeTargetBrand: string | null = null;
  const confusableHost = normalizeConfusables(rawHostSegment.split('@').pop() ?? hostname);
  const confusableLabel = normalizeConfusables(primaryLabel);
  const hostTokens = new Set(confusableLabel.split(/[^a-z0-9]+/).filter(Boolean));
  const subdomainTokens = new Set(subdomains.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean));

  const isKnownOfficialAnyBrand = PROTECTED_BRANDS.some((entry) =>
    matchesOfficialDomain(hostname, entry.officialDomains)
  );

  if (!isKnownOfficialAnyBrand) {
    for (const entry of PROTECTED_BRANDS) {
      const subLower = subdomains.toLowerCase();
      const mentionsBrandInSubdomain =
        entry.officialDomains.some((d) => subLower.includes(d)) ||
        entry.aliases.some((alias) =>
          alias.length >= 4 ? subLower.includes(alias) : subdomainTokens.has(alias)
        );

      if (mentionsBrandInSubdomain) {
        hasDeceptiveSubdomain = true;
        lookalikeTargetBrand = entry.brand;
        reasons.push(
          `Places "${entry.brand}" in a subdomain while the actual domain owner is "${registrableDomain}".`
        );
        break;
      }

      const normalizedBrand = normalizeConfusables(entry.label);
      const dist = levenshtein(confusableLabel, normalizedBrand);
      const aliasMatchedInLabel = entry.aliases.some((alias) => {
        const normAlias = normalizeConfusables(alias);
        if (normAlias.length <= 3) {
          return hostTokens.has(normAlias);
        }
        return confusableLabel.includes(normAlias);
      });
      const isConfusableExact = confusableLabel === normalizedBrand && primaryLabel !== entry.label;

      if (
        isConfusableExact ||
        aliasMatchedInLabel ||
        (normalizedBrand.length >= 5 && dist > 0 && dist <= 2) ||
        (confusableHost.includes(entry.officialDomains[0]!))
      ) {
        lookalikeTargetBrand = entry.brand;
        reasons.push(
          `Domain "${registrableDomain}" closely resembles or references ${entry.brand} (${entry.officialDomains[0]}) and may be a lookalike.`
        );
        break;
      }
    }
  }

  // Detect multiple phishing/credential-lure keywords inside an unofficial domain name
  const matchedKeywords = !isKnownOfficialAnyBrand
    ? PHISHING_HOST_KEYWORDS.filter((kw) => confusableLabel.includes(kw) || subdomains.toLowerCase().includes(kw))
    : [];
  const phishingKeywordsInHost =
    matchedKeywords.length >= 2 ||
    (matchedKeywords.length === 1 && (suspiciousTld || confusableLabel.includes('-')));

  if (phishingKeywordsInHost) {
    reasons.push(
      `Domain name combines sensitive account/verification terms (${matchedKeywords.slice(0, 3).join(', ')}) on an unverified host.`
    );
  }

  if (/\.apk(?:$|[?#])/i.test(parsed.pathname)) {
    reasons.push('Direct link to an Android .apk installer file, commonly used in SMS banking malware scams.');
  }

  return {
    originalInput: rawInput,
    normalizedUrl,
    redactedDisplayUrl: redactedUrl,
    hostname,
    scheme,
    isValidHttpUrl: true,
    isShortener,
    isIpLiteral,
    hasPunycodeOrHomoglyph,
    hasDeceptiveSubdomain,
    hasUserinfoTrick,
    lookalikeTargetBrand,
    suspiciousTld,
    phishingKeywordsInHost,
    domainAgeDays: null,
    redactedSensitiveParams: redactedParams,
    redirectChain: [],
    threatIntelVerdict: 'not_configured',
    threatIntelProvider: null,
    threatIntelDetails: null,
    shouldBlock: false,
    cleanStatement: null,
    reasons,
  };
}
