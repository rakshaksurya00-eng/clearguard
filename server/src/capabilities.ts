import type { CapabilityItem } from '@clearguard/shared';
import type { ServerConfig } from './config.js';

export function buildCapabilitiesMatrix(config: ServerConfig): CapabilityItem[] {
  return [
    {
      id: 'manual_multi_channel_check',
      title: 'Paste, Share & EML Checker (SMS, Email, Social, URL, Call Notes)',
      channel: 'url',
      status: 'available',
      platform: 'web',
      summary: 'Works immediately without an account across desktop, Android, and iOS browsers and installed PWA.',
      dataAccessed: 'Only the text, URL, .eml headers, or call notes you explicitly paste, upload, or share.',
      whyNeeded: 'Evaluates scam patterns, OTP exposure, email SPF/DKIM/DMARC headers, lookalike domains, and risky attachment extensions.',
      setupRequirement: null,
      fallbackAvailable: 'Active now with zero sign-in required.',
    },
    {
      id: 'live_dns_https_rdap',
      title: 'Live URL DNS, Redirect Expansion & RDAP Domain Age Checks',
      channel: 'url',
      status: 'available',
      platform: 'backend',
      summary: 'When remote lookup is enabled, the backend resolves DNS, expands redirects safely (SSRF-guarded), checks HTTPS status, and queries ICANN RDAP domain registration age.',
      dataAccessed: 'Only the checked URL and its registrable domain (sensitive query parameters are redacted in display/logs).',
      whyNeeded: 'Exposes newly registered domains (< 30 days old), dead/typosquatted domains, and hidden shortener destinations.',
      setupRequirement: null,
      fallbackAvailable: 'Local syntax, lookalike, and scheme checks remain active even offline.',
    },
    {
      id: 'url_threat_intel',
      title: 'Commercial URL Threat Intelligence (Google Web Risk)',
      channel: 'url',
      status: config.webRiskApiKey ? 'available' : 'needs_setup',
      platform: 'backend',
      summary: config.webRiskApiKey
        ? 'Server-side Google Web Risk lookup is active when remote lookup is enabled.'
        : 'Server WEB_RISK_API_KEY is not configured. Live DNS, HTTPS, RDAP age, and local lookalike checks remain active.',
      dataAccessed: 'Only the URL being checked when remote lookup is enabled.',
      whyNeeded: 'Checks URLs against Google Web Risk malware and social-engineering feeds with API keys kept strictly on the server.',
      setupRequirement: config.webRiskApiKey
        ? null
        : 'Enable Google Cloud Web Risk API and set WEB_RISK_API_KEY in .env.',
      fallbackAvailable: 'Live DNS/HTTPS/RDAP checks plus local lookalike and scheme blocking.',
    },
    {
      id: 'blocked_numbers_and_reports',
      title: 'Confirmed Scam Reports & Personal Blocked Caller List',
      channel: 'call',
      status: 'available',
      platform: 'backend',
      summary: 'Store confirmed masked scam indicators and your personal blocked numbers directly without an account, with full export and delete controls.',
      dataAccessed: 'Only redacted indicators and numbers you explicitly confirm and save.',
      whyNeeded: 'Cross-checks incoming or manually entered phone numbers against numbers you previously blocked.',
      setupRequirement: null,
      fallbackAvailable: 'Active now.',
    },
    {
      id: 'cloud_voice_screening_assistant',
      title: 'Cross-Platform Call-Pickup & Verification Assistant (Twilio / SIP Forwarding)',
      channel: 'call',
      status: config.twilioAuthToken && config.voiceScreeningNumber ? 'available' : 'needs_setup',
      platform: 'backend',
      summary:
        config.twilioAuthToken && config.voiceScreeningNumber
          ? `Active on ${config.voiceScreeningNumber}. Forwarded calls are answered with an explicit screening disclosure and checked for scam behavior.`
          : 'Works across Android, iOS, and desktop web once configured with a Twilio Voice screening number and carrier conditional call forwarding.',
      dataAccessed: 'Forwarded caller number and the caller’s spoken response after consent disclosure. Never uses voiceprint recognition.',
      whyNeeded: 'Mobile web browsers and unprivileged third-party Android apps cannot directly intercept or speak into GSM cellular call audio.',
      setupRequirement:
        config.twilioAuthToken && config.voiceScreeningNumber
          ? null
          : 'Set TWILIO_AUTH_TOKEN and VOICE_SCREENING_NUMBER in .env, point Twilio webhook to /api/voice/incoming, and enable conditional call forwarding.',
      fallbackAvailable: 'Manual Check this number, Quick Call Warning Signs, and In-Call Safety Guide.',
    },
    {
      id: 'android_call_screening',
      title: 'Android Call Screening (CallScreeningService)',
      channel: 'call',
      status: 'needs_setup',
      platform: 'android',
      summary: 'Implemented in the Android Kotlin module using CallScreeningService; requires Android device installation and user-granted Call Screening role.',
      dataAccessed: 'Incoming caller number and call direction only. Never accesses call audio or records calls.',
      whyNeeded: 'Silences or warns on incoming calls from numbers you blocked.',
      setupRequirement: 'Build/install the Android app on Android 10+ and set ClearGuard as Caller ID & spam app in system settings.',
      fallbackAvailable: 'Manual phone number + interactive call-scenario checker and personal blocked list.',
    },
    {
      id: 'sms_background_interception',
      title: 'Automatic Background SMS Inbox Reading',
      channel: 'sms',
      status: 'unavailable',
      platform: 'web',
      summary: 'Web browsers cannot read SMS inboxes. On Android, broad READ_SMS is restricted by Google Play policy unless the app is the default SMS handler.',
      dataAccessed: 'None automatically; only messages you paste or share.',
      whyNeeded: 'Protects privacy and follows browser and Google Play SMS policies.',
      setupRequirement: null,
      fallbackAvailable: 'Paste-to-check and Share-to-check with automatic OTP digit masking.',
    },
    {
      id: 'email_inbox_api',
      title: 'Direct Email Inbox API (Gmail OAuth)',
      channel: 'email',
      status: 'needs_setup',
      platform: 'backend',
      summary: 'Requires an approved Google OAuth Gmail read-only integration and explicit consent.',
      dataAccessed: 'Not connected. ClearGuard never asks for your email password.',
      whyNeeded: 'Would fetch selected emails without copy-paste.',
      setupRequirement: 'Configure Gmail API OAuth client + restricted-scope verification.',
      fallbackAvailable: 'Paste email text/headers or load a .eml/.txt email file safely (attachments are never opened).',
    },
    {
      id: 'social_background_monitoring',
      title: 'Automatic Social Media DM / Chat Monitoring',
      channel: 'social',
      status: 'unavailable',
      platform: 'web',
      summary: 'Social platforms do not allow third-party apps to monitor private DMs without scraping.',
      dataAccessed: 'None automatically.',
      whyNeeded: 'Respects platform boundaries and user privacy.',
      setupRequirement: null,
      fallbackAvailable: 'Paste or share suspicious posts, DMs, or profile links into the Social checker.',
    },
    {
      id: 'call_audio_whatsapp',
      title: 'Cellular Call Audio & WhatsApp/App Call Audio Screening',
      channel: 'call',
      status: 'unavailable',
      platform: 'android',
      summary: 'No documented Android, iOS, or Web API exposes cellular call audio or WhatsApp call audio to third-party screening apps.',
      dataAccessed: 'None. ClearGuard never records call audio.',
      whyNeeded: 'OS privacy boundaries prohibit background call-audio interception.',
      setupRequirement: null,
      fallbackAvailable: 'Interactive Call Scenario Checklist, personal blocked-number list, and in-call safety guide.',
    },
  ];
}
