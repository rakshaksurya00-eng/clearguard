# ClearGuard

ClearGuard is a scam protection platform designed to help everyday users evaluate suspicious SMS messages, OTP-related messages, emails (including `.eml` headers), social posts/DMs, links, and calls in plain language—with zero sign-in or account required.

## Architecture

- **`shared/` (`@clearguard/shared`)**: Typed Zod schemas, OTP/secret & sensitive-URL-parameter redaction, URL parser/normalizer/lookalike detector, explainable multi-channel detection engine (including SPF/DKIM/DMARC header inspection and call-screening rules), and a 44-case synthetic evaluation benchmark (`npm run eval`).
- **`server/` (`@clearguard/server`)**: Express + TypeScript API backend with Helmet security headers, per-IP rate limiting, privacy-preserving request logging, live DNS/HTTPS/SSRF-guarded redirect expansion + ICANN RDAP domain-age checks, optional server-side Google Web Risk & phone reputation adapters, Twilio Programmable Voice webhooks (`/api/voice/incoming`, `/api/voice/verify`), personal Blocked Callers & confirmed report storage, and static serving of `web/dist`.
- **`web/` (`@clearguard/web`)**: Accessible, mobile-first React + TypeScript PWA (`manifest.webmanifest` with Web Share Target + service worker) featuring first-visit per-device onboarding, local browser fallback when offline, `.eml`/`.txt` header parser, interactive Call Scenario Checklist, Blocked Callers manager, evidence copy/download export, Demo Mode, and Region settings (`GLOBAL`, `IN`, `US`, `UK`, `EU`).
- **`android/`**: Kotlin + Jetpack Compose Android 10+ companion app implementing `CallScreeningService` (`RoleManager.ROLE_CALL_SCREENING` + STIR/SHAKEN status), Android Share Sheet (`ACTION_SEND`), opt-in `ACTION_VIEW` link inspection, on-device `OtpMasker`, and local blocked-number storage.

## Platform Capabilities & Honest Limitations

| Capability | Web / PWA | Android Companion | Notes |
| --- | --- | --- | --- |
| Paste / Share / EML checker (SMS, Email, Social, URL, Call notes) | **Available** | **Available** (via `ACTION_SEND`) | Works without any sign-in |
| OTP & sensitive query masking | **Available** | **Available** | Never persists raw OTP digits |
| Live URL DNS, Redirect Expansion & RDAP Domain Age | **Available** (via backend) | **Available** (via backend) | Opt-in; SSRF-guarded |
| Commercial URL Threat Intelligence (Google Web Risk) | **Needs setup** (`WEB_RISK_API_KEY`) | **Needs setup** (via backend) | API key stays strictly server-side |
| Cross-Platform Call-Pickup Assistant (Twilio Voice + Forwarding) | **Needs setup** (`TWILIO_AUTH_TOKEN`, `VOICE_SCREENING_NUMBER`) | **Needs setup** (via backend) | Speaks consent disclosure; analyzes stated reason |
| On-Device Call Screening (`CallScreeningService`) | **Unavailable** (browser limit) | **Needs setup** (`ROLE_CALL_SCREENING`) | Caller number + STIR/SHAKEN only; no call audio |
| Automatic background SMS inbox reading | **Unavailable** | **Not requested** (Play policy) | Uses share/paste fallback |
| Direct Gmail inbox API | **Needs setup** (OAuth verification) | **Needs setup** | Never asks for email password |
| Cellular / WhatsApp call audio screening | **Unavailable** | **Unavailable** | No OS API exposes call audio |

## Local Setup & Running

1. **Install dependencies**:
   ```bash
   npm install
   ```
2. **Optional `.env` configuration** (copy `.env.example` to `.env`; **never commit `.env`**):
   - `PORT`: Defaults to `4000`.
   - `TRUST_PROXY=true`: Recommended behind HTTPS tunnels/reverse proxies so Twilio signature verification sees `https://`.
   - `WEB_RISK_API_KEY`: Optional Google Cloud Web Risk API key (server-side only).
   - `PHONE_REPUTATION_API_KEY`: Optional IPQualityScore Phone API key (server-side only).
   - `TWILIO_AUTH_TOKEN` & `VOICE_SCREENING_NUMBER`: Optional Twilio Programmable Voice credentials for live call-pickup screening webhooks.
3. **Build, test & benchmark**:
   ```bash
   npm run build
   npm test
   npm run eval
   ```
4. **Run locally (API + React dev server)**:
   ```bash
   npm run dev
   ```
   Opens the React dev server on `http://localhost:5173` and the backend API on `http://localhost:4000`.
5. **Production single-server run**:
   ```bash
   npm run build
   npm start
   ```
   Serves both the React PWA and `/api/*` from `http://localhost:4000` (deploy behind HTTPS for mobile PWA installation, Web Share Target, and Twilio webhooks).

## Continuous Integration

[ci.yml](.github/workflows/ci.yml) runs `npm ci`, `npm run build`, `npm test`, and `npm run eval` on pushes and pull requests to `main`.
