# ClearGuard

**Plain-language scam protection across SMS, OTP traps, email headers, social DMs, suspicious links, and screened phone calls — with no account required and zero fabricated permissions.**

[![ClearGuard CI](https://github.com/rakshaksurya00-eng/clearguard/actions/workflows/ci.yml/badge.svg)](https://github.com/rakshaksurya00-eng/clearguard/actions/workflows/ci.yml)
[![Deploy to Netlify](https://www.netlify.com/img/deploy/button.svg)](https://app.netlify.com/start/deploy?repository=https://github.com/rakshaksurya00-eng/clearguard)

- **Live Web App (Netlify)**: https://clearguard-app.netlify.app
- **Repository**: https://github.com/rakshaksurya00-eng/clearguard

---

## Why ClearGuard?

Modern scams blend urgent impersonation (*bank KYC block, CBI/police "digital arrest", customs parcel holds, prepaid Telegram tasks, remote-access app installs*) across multiple channels at once. Many tools either force users to hand over full inbox/SMS permissions or show unexplained scores without actionable next steps.

ClearGuard focuses on **explainable, consent-first verification**:
- Explains **why** a message, link, email header, or caller request is risky in calm, plain English (`Low`, `Medium`, `High`, or `Unable to determine`).
- Masks **OTP codes, UPI PINs, CVVs, and sensitive URL tokens** before analysis and never persists raw OTP values.
- States **honest platform boundaries** in a live Capability Center (`Available`, `Needs setup`, `Unavailable`) instead of simulating fake background monitoring.

---

## Architecture

```text
clearguard/
├── shared/             # @clearguard/shared: Zod schemas, OTP/secret masking, URL parser,
│                       # explainable multi-channel engine & 44-case synthetic eval harness
├── web/                # React + TypeScript + Vite PWA (burgundy & peach-cream theme,
│                       # Web Share Target, .eml parser, Call Checklist, Demo Mode)
├── server/             # Express + TypeScript API: DNS/redirect expansion, ICANN RDAP
│                       # domain-age checks, optional Web Risk & Twilio Voice webhooks
├── netlify/functions/  # Netlify Functions v2 (/api/*) serverless adapter for Express API
└── android/            # Kotlin + Jetpack Compose companion (CallScreeningService,
                        # Android Share Sheet, SpeechRecognizer keyword-only check)
```

---

## Key Capabilities & Platform Boundaries

| Capability | Web / PWA (Netlify) | Android Companion | Implementation Notes |
| --- | --- | --- | --- |
| **SMS, OTP, Email (`.eml`), Social & URL Checker** | **Available** | **Available** (`ACTION_SEND`) | Runs without sign-in; client + server OTP/token masking |
| **Live URL DNS, Redirect Expansion & RDAP Age** | **Available** | **Available** (via backend) | SSRF-guarded server lookups; clean result states *"No known threat found"* |
| **Built-in Consent-Based Speakerphone Keyword Check** | **Available** (HTTPS Chrome) | **Available** (`SpeechRecognizer`) | Zero audio saved; discards ordinary words; keeps only matched scam keywords |
| **Cloud Call-Pickup Screening & Clean Pass-Through** | **Needs setup** (Twilio creds) | **Needs setup** (via backend) | Consent disclosure -> scam keyword check -> blocks scams or `<Dial>` bridges clean callers |
| **OS Call Screening (`CallScreeningService`)** | **Unavailable** (browser limit) | **Needs setup** (`ROLE_CALL_SCREENING`) | Inspects caller number & STIR/SHAKEN status only; never accesses cellular audio |
| **Commercial URL Intel (Google Cloud Web Risk)** | **Needs setup** (`WEB_RISK_API_KEY`) | **Needs setup** (via backend) | API key stays strictly server-side |
| **Background SMS / Cellular Call Audio Spying** | **Unavailable** | **Unavailable** | Not permitted by browser sandbox or Android third-party APIs |

---

## Voice Call Assistant Flow (Opt-In Cloud Screening)

When `TWILIO_AUTH_TOKEN` and `VOICE_SCREENING_NUMBER` are configured on the server and conditional call forwarding is enabled on your phone line:

1. **Consent Disclosure**: ClearGuard answers first and informs the caller that ordinary speech is not recorded and only security-risk keywords are checked.
2. **Keyword-Only Analysis**: Matches high-risk scam requests (OTP/PIN/CVV requests, AnyDesk/TeamViewer, CBI/police/digital-arrest coercion, customs/redelivery fees, prepaid Telegram tasks) while discarding non-scam words and masking OTPs.
3. **Safe Routing**:
   - **Possible scam**: Delivers a polite, non-defamatory notice and disconnects (never auto-accuses or auto-files police reports).
   - **Clean caller**: Connects the call through via `<Dial>` (`VOICE_CONNECT_NUMBER` or configured user line) with a 45-second forwarding loop guard so you can speak directly.

---

## Privacy & Security Controls

- **Zero Login / No Passwords**: Works immediately without accounts; never asks for Google, bank, or email passwords.
- **No Raw OTP Persistence**: OTPs and sensitive URL query parameters (`token`, `code`, `auth`, `otp`, `password`) are redacted before storage/logging.
- **SSRF Protection**: Remote URL checks block localhost, private RFC1918 ranges, link-local metadata IPs, and non-HTTP(S) schemes.
- **User-Confirmed Reporting**: Never uploads contacts or submits cybercrime reports automatically; users review every detail and explicitly confirm before saving or contacting regional channels (e.g., `1930` / `cybercrime.gov.in` when India is selected).

---

## Getting Started Locally

### Prerequisites
- Node.js `>= 20` and npm
- Optional: Google Cloud `WEB_RISK_API_KEY`, IPQualityScore `PHONE_REPUTATION_API_KEY`, Twilio Programmable Voice credentials

### Install, Build & Verify

```bash
npm install
npm run build
npm test
npm run eval
```

### Run Development Servers

```bash
# Starts Express API on :4000 and Vite React PWA on :5173
npm run dev
```

### Run Production Single Server

```bash
npm run build
npm start
```

### Optional Environment Variables (`.env`)

Copy [`.env.example`](.env.example) to `.env` (never commit `.env`):

| Variable | Purpose |
| --- | --- |
| `PORT` | Local server port (defaults to `4000`) |
| `TRUST_PROXY` | Set `true` behind HTTPS tunnels/proxies |
| `WEB_RISK_API_KEY` | Server-side Google Cloud Web Risk API key |
| `PHONE_REPUTATION_API_KEY` | Server-side phone reputation API key |
| `TWILIO_AUTH_TOKEN` | Enables Twilio `X-Twilio-Signature` validation |
| `VOICE_SCREENING_NUMBER` | Twilio Programmable Voice number for call pickup |
| `VOICE_CONNECT_NUMBER` | Optional non-forwarding target number for clean call pass-through |

---

## Deploying to Netlify

The repository includes [`netlify.toml`](netlify.toml) and [`netlify/functions/api.mts`](netlify/functions/api.mts):
- **Build command**: `npm run build`
- **Publish directory**: `web/dist`
- **Serverless API**: `/api/*` routed natively to `netlify/functions/api.mts`

For optional live threat-intel or Twilio Voice features on Netlify, set the variables above under **Site configuration > Environment variables** (Functions scope).
*Note: Netlify template `[template]` config is read only from the repository root `netlify.toml`.*

---

## Synthetic Benchmark (`npm run eval`)

To track rule behavior across channels without making unverified real-world accuracy claims, `npm run eval` executes a **44-case labeled synthetic dataset** across `sms`, `email`, `social`, `url`, and `call`. Run `npm run eval` after edits to inspect per-channel recall and false-positive rates on the synthetic suite.

---

## Continuous Integration & Android APK Builds

Every push to `main` triggers [`.github/workflows/ci.yml`](.github/workflows/ci.yml):
1. **`build-and-test`**: Builds `shared`, `server`, `web`, executes Vitest suites, and runs `npm run eval`.
2. **`android-apk`**: Runs `:app:testDebugUnitTest` and builds the downloadable Android debug APK artifact.
