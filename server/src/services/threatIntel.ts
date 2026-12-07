import dns from 'node:dns/promises';
import net from 'node:net';
import {
  analyzeUrlStructure,
  getRegistrableDomain,
  redactSensitiveUrlQuery,
  type UrlFinding,
} from '@clearguard/shared';

export interface ThreatIntelAdapter {
  checkUrl(url: string, allowRemoteLookup: boolean): Promise<UrlFinding>;
}

function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === undefined || b === undefined) return true;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80')) {
      return true;
    }
    return false;
  }
  return true;
}

async function resolvePublicDns(hostname: string): Promise<boolean> {
  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new Error('Blocked private or loopback IP destination.');
    }
    return true;
  }
  if (hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    throw new Error('Blocked local hostname.');
  }
  try {
    const records = await dns.lookup(hostname, { all: true });
    if (records.length === 0) return false;
    if (records.some((r) => isPrivateOrReservedIp(r.address))) {
      throw new Error('Destination resolves to a private or reserved network address.');
    }
    return true;
  } catch (err) {
    if (err instanceof Error && err.message.includes('private or reserved')) {
      throw err;
    }
    return false;
  }
}

async function resolveSafeRedirects(
  startUrl: string,
  maxHops = 5
): Promise<{ chain: string[]; httpStatus: number | null }> {
  const chain: string[] = [redactSensitiveUrlQuery(startUrl).redactedUrl];
  let current = startUrl;
  let lastStatus: number | null = null;

  for (let hop = 0; hop < maxHops; hop++) {
    const parsed = new URL(current);
    const resolved = await resolvePublicDns(parsed.hostname);
    if (!resolved) {
      return { chain, httpStatus: null };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3200);
    try {
      const response = await fetch(current, {
        method: 'HEAD',
        redirect: 'manual',
        signal: controller.signal,
      });
      lastStatus = response.status;

      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location');
        if (!location) break;
        const nextUrl = new URL(location, current);
        if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
          break;
        }
        chain.push(redactSensitiveUrlQuery(nextUrl.toString()).redactedUrl);
        current = nextUrl.toString();
      } else {
        break;
      }
    } finally {
      clearTimeout(timer);
    }
  }

  return { chain, httpStatus: lastStatus };
}

async function lookupRdapDomainAgeDays(hostname: string): Promise<number | null> {
  const registrable = getRegistrableDomain(hostname);
  if (!registrable || !registrable.includes('.')) return null;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(registrable)}`, {
      headers: { Accept: 'application/rdap+json, application/json' },
      signal: controller.signal,
    });
    if (!res.ok) return null;
    const data = (await res.json()) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
    };
    const regEvent = data.events?.find((e) => e.eventAction === 'registration');
    if (!regEvent?.eventDate) return null;
    const regTime = Date.parse(regEvent.eventDate);
    if (!Number.isFinite(regTime)) return null;
    return Math.max(0, Math.floor((Date.now() - regTime) / (1000 * 60 * 60 * 24)));
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export class WebRiskThreatIntelAdapter implements ThreatIntelAdapter {
  constructor(private readonly webRiskApiKey: string | null) {}

  async checkUrl(rawUrl: string, allowRemoteLookup: boolean): Promise<UrlFinding> {
    const base = analyzeUrlStructure(rawUrl);
    if (!base.isValidHttpUrl || !base.normalizedUrl || !base.hostname) {
      return base;
    }

    if (!allowRemoteLookup) {
      return {
        ...base,
        dnsResolved: null,
        httpStatus: null,
        threatIntelVerdict: 'skipped_by_user',
        threatIntelProvider: null,
        threatIntelDetails: 'Remote lookup was not enabled for this check.',
      };
    }

    let dnsResolved: boolean | null = null;
    try {
      dnsResolved = await resolvePublicDns(base.hostname);
    } catch {
      return {
        ...base,
        dnsResolved: false,
        httpStatus: null,
        threatIntelVerdict: 'error',
        threatIntelProvider: null,
        threatIntelDetails: 'Blocked lookup for private or local-only network host.',
      };
    }

    let redirectChain: string[] = [];
    let httpStatus: number | null = null;
    let finalTarget = base.normalizedUrl;

    if (dnsResolved) {
      try {
        const res = await resolveSafeRedirects(base.normalizedUrl);
        redirectChain = res.chain;
        httpStatus = res.httpStatus;
        const lastHop = redirectChain[redirectChain.length - 1];
        if (lastHop && lastHop !== base.redactedDisplayUrl) {
          finalTarget = lastHop;
        }
      } catch {
        // Non-fatal: keep base finding
      }
    }

    const finalFinding =
      finalTarget !== base.normalizedUrl ? analyzeUrlStructure(finalTarget) : base;

    const domainAgeDays =
      finalFinding.hostname && !finalFinding.isIpLiteral
        ? await lookupRdapDomainAgeDays(finalFinding.hostname)
        : null;

    if (!this.webRiskApiKey) {
      const notes: string[] = [];
      notes.push(dnsResolved ? 'DNS resolved' : 'DNS unresolved');
      if (httpStatus !== null) notes.push(`HTTP ${httpStatus}`);
      if (domainAgeDays !== null) notes.push(`RDAP age ${domainAgeDays}d`);

      return {
        ...finalFinding,
        originalInput: base.originalInput,
        isShortener: base.isShortener || finalFinding.isShortener,
        redirectChain,
        domainAgeDays,
        dnsResolved,
        httpStatus,
        threatIntelVerdict: 'not_configured',
        threatIntelProvider: 'Live DNS / HTTPS / RDAP (Web Risk API key not set)',
        threatIntelDetails: notes.join(' · '),
      };
    }

    try {
      const endpoint = new URL('https://webrisk.googleapis.com/v1/uris:search');
      endpoint.searchParams.set('uri', finalFinding.normalizedUrl ?? base.normalizedUrl);
      endpoint.searchParams.append('threatTypes', 'MALWARE');
      endpoint.searchParams.append('threatTypes', 'SOCIAL_ENGINEERING');
      endpoint.searchParams.append('threatTypes', 'UNWANTED_SOFTWARE');

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4500);
      try {
        const res = await fetch(endpoint.toString(), {
          method: 'GET',
          headers: {
            'X-Goog-Api-Key': this.webRiskApiKey,
          },
          signal: controller.signal,
        });

        if (!res.ok) {
          return {
            ...finalFinding,
            originalInput: base.originalInput,
            isShortener: base.isShortener || finalFinding.isShortener,
            redirectChain,
            domainAgeDays,
            dnsResolved,
            httpStatus,
            threatIntelVerdict: 'error',
            threatIntelProvider: 'Google Web Risk',
            threatIntelDetails: `Threat-intelligence lookup failed with HTTP ${res.status}.`,
          };
        }

        const data = (await res.json()) as { threat?: { threatTypes?: string[] } };
        if (data.threat && data.threat.threatTypes && data.threat.threatTypes.length > 0) {
          return {
            ...finalFinding,
            originalInput: base.originalInput,
            isShortener: base.isShortener || finalFinding.isShortener,
            redirectChain,
            domainAgeDays,
            dnsResolved,
            httpStatus,
            threatIntelVerdict: 'malicious',
            threatIntelProvider: 'Google Web Risk',
            threatIntelDetails: `Flagged for: ${data.threat.threatTypes.join(', ')}`,
            shouldBlock: true,
          };
        }

        return {
          ...finalFinding,
          originalInput: base.originalInput,
          isShortener: base.isShortener || finalFinding.isShortener,
          redirectChain,
          domainAgeDays,
          dnsResolved,
          httpStatus,
          threatIntelVerdict: 'clean',
          threatIntelProvider: 'Google Web Risk',
          threatIntelDetails: 'No known threat found by Google Web Risk.',
          cleanStatement: 'No known threat found by Google Web Risk (not guaranteed safe).',
        };
      } finally {
        clearTimeout(timer);
      }
    } catch {
      return {
        ...finalFinding,
        originalInput: base.originalInput,
        isShortener: base.isShortener || finalFinding.isShortener,
        redirectChain,
        domainAgeDays,
        dnsResolved,
        httpStatus,
        threatIntelVerdict: 'error',
        threatIntelProvider: 'Google Web Risk',
        threatIntelDetails: 'Unable to reach threat-intelligence provider within timeout.',
      };
    }
  }
}
