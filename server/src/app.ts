import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import cors from 'cors';
import express, { type NextFunction, type Request, type Response } from 'express';
import helmet from 'helmet';
import { z } from 'zod';
import {
  CallScreenRequestSchema,
  CheckRequestSchema,
  evaluateCallScreening,
  evaluateCheck,
  extractMatchedScamTerms,
  extractUrlsFromText,
  maskOtpAndSecrets,
  RegionCodeSchema,
  ReportSubmissionSchema,
  runChannelEvaluation,
  type BlockedNumber,
  type StoredReport,
  type UrlFinding,
} from '@clearguard/shared';
import { buildCapabilitiesMatrix } from './capabilities.js';
import type { ServerConfig } from './config.js';
import { createRateLimiter } from './middleware/rateLimit.js';
import { IpqsPhoneReputationAdapter, type PhoneReputationAdapter } from './services/phoneReputation.js';
import { WebRiskThreatIntelAdapter, type ThreatIntelAdapter } from './services/threatIntel.js';
import { DataStore, normalizePhoneDigits } from './storage/store.js';
import {
  buildDialStatusTwiml,
  buildIncomingGatherTwiml,
  buildVerifyResultTwiml,
  verifyTwilioSignature,
  type ScreenedVoiceAlert,
} from './voice/voiceAssistant.js';

export interface AppDependencies {
  config: ServerConfig;
  store?: DataStore;
  threatIntel?: ThreatIntelAdapter;
  phoneReputation?: PhoneReputationAdapter;
  staticWebDir?: string;
}

const CreateBlockedNumberSchema = z.object({
  phoneNumber: z.string().min(4).max(40),
  reason: z.string().min(2).max(300).default('Added by user'),
});

const UpdateSettingsSchema = z.object({
  userPhoneNumber: z.string().max(40).nullable(),
});

const SimulateVoiceSchema = z.object({
  callerNumber: z.string().min(3).max(40),
  calledLine: z.string().max(40).optional(),
  spokenStatement: z.string().min(3).max(2000),
  region: RegionCodeSchema.default('IN'),
});

export function createApp(deps: AppDependencies) {
  const { config } = deps;
  const store = deps.store ?? new DataStore(config.dataDir);
  const threatIntel = deps.threatIntel ?? new WebRiskThreatIntelAdapter(config.webRiskApiKey);
  const phoneReputation =
    deps.phoneReputation ?? new IpqsPhoneReputationAdapter(config.phoneReputationApiKey);

  const app = express();
  app.disable('x-powered-by');
  if (config.trustProxy) {
    app.set('trust proxy', 1);
  }

  app.use(helmet({ contentSecurityPolicy: false }));
  app.use(
    cors({
      origin: config.corsOrigin.split(',').map((s) => s.trim()),
      credentials: false,
    })
  );
  app.use(express.json({ limit: '64kb' }));
  app.use(express.urlencoded({ extended: false, limit: '32kb' }));

  // Ephemeral in-memory live voice-assistant alerts (OTPs masked; never persisted to disk unless user saves a report)
  let recentVoiceAlerts: ScreenedVoiceAlert[] = [];
  // 45-second loop guard prevents carrier conditional forwarding from re-entering <Gather> after a <Dial> bridge
  const recentScreenedCalls = new Map<string, number>();

  // Privacy-preserving operational log: logs method, path (NO query strings), status, and duration only.
  app.use((req: Request, res: Response, next: NextFunction) => {
    const start = Date.now();
    res.on('finish', () => {
      if (config.nodeEnv !== 'test') {
        console.info(`[api] ${req.method} ${req.path} -> ${res.statusCode} (${Date.now() - start}ms)`);
      }
    });
    next();
  });

  const checkLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 60 });
  const writeLimiter = createRateLimiter({ windowMs: 15 * 60_000, maxRequests: 30 });

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      timestamp: new Date().toISOString(),
      webRiskConfigured: Boolean(config.webRiskApiKey),
    });
  });

  app.get('/api/capabilities', (_req, res) => {
    res.json({
      capabilities: buildCapabilitiesMatrix(config),
    });
  });

  app.post('/api/check', checkLimiter, async (req, res) => {
    const parsed = CheckRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'Invalid check request.',
        details: parsed.error.flatten().fieldErrors,
      });
      return;
    }

    const request = parsed.data;
    const rawUrls =
      request.channel === 'url'
        ? request.content.trim()
          ? [request.content.trim()]
          : []
        : extractUrlsFromText([request.subject ?? '', request.content, request.callContext ?? ''].join('\n')).slice(0, 6);

    const urlFindings: UrlFinding[] = await Promise.all(
      rawUrls.map((u) => threatIntel.checkUrl(u, request.allowRemoteLookup))
    );

    const blockedNumberMatch =
      request.channel === 'call' && request.phoneNumber?.trim()
        ? await store.findBlockedNumber(request.phoneNumber)
        : null;

    const result = evaluateCheck(request, {
      urlFindingsOverride: urlFindings,
      blockedNumberMatch: blockedNumberMatch
        ? { phoneNumber: blockedNumberMatch.phoneNumber, reason: blockedNumberMatch.reason }
        : null,
    });
    res.json(result);
  });

  app.post('/api/calls/screen', checkLimiter, async (req, res) => {
    const parsed = CallScreenRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'Invalid call-screening request.',
        details: parsed.error.flatten().fieldErrors,
      });
      return;
    }

    const request = parsed.data;
    const [blockedMatch, userReportMatchCount, reputation] = await Promise.all([
      store.findBlockedNumber(request.phoneNumber),
      store.countReportsForPhone(request.phoneNumber),
      phoneReputation.checkPhone(request.phoneNumber, request.allowRemoteLookup),
    ]);

    const result = evaluateCallScreening({
      request,
      isUserBlocked: Boolean(blockedMatch),
      blockedReason: blockedMatch?.reason ?? null,
      userReportMatchCount,
      reputation,
    });
    res.json(result);
  });

  app.get('/api/reports', async (_req, res) => {
    const reports = await store.listReports();
    res.json({ reports });
  });

  app.post('/api/reports', writeLimiter, async (req, res) => {
    const parsed = ReportSubmissionSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'Reports require explicit user confirmation (userConfirmed: true) and valid indicator fields.',
      });
      return;
    }

    const report: StoredReport = {
      id: crypto.randomUUID(),
      channel: parsed.data.channel,
      indicatorType: parsed.data.indicatorType,
      maskedIndicator: parsed.data.maskedIndicator,
      category: parsed.data.category,
      userNotes: parsed.data.userNotes,
      region: parsed.data.region,
      submittedAt: new Date().toISOString(),
      userConfirmed: true,
    };

    await store.saveReport(report);
    res.status(201).json({ report });
  });

  app.delete('/api/reports/:id', writeLimiter, async (req, res) => {
    const deleted = await store.deleteReport(String(req.params.id));
    if (!deleted) {
      res.status(404).json({ error: 'Report not found.' });
      return;
    }
    res.json({ deleted: true });
  });

  app.get('/api/blocked-numbers', async (_req, res) => {
    const blockedNumbers = await store.listBlockedNumbers();
    res.json({ blockedNumbers });
  });

  app.post('/api/blocked-numbers', writeLimiter, async (req, res) => {
    const parsed = CreateBlockedNumberSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Enter a valid phone number (at least 4 characters).' });
      return;
    }
    const digits = normalizePhoneDigits(parsed.data.phoneNumber);
    if (digits.length < 6) {
      res.status(400).json({ error: 'Phone number must include at least 6 digits.' });
      return;
    }

    const entry: BlockedNumber = {
      id: crypto.randomUUID(),
      phoneNumber: parsed.data.phoneNumber.trim(),
      normalizedDigits: digits,
      reason: parsed.data.reason.trim(),
      createdAt: new Date().toISOString(),
    };
    const saved = await store.addBlockedNumber(entry);
    res.status(201).json({ blockedNumber: saved });
  });

  app.delete('/api/blocked-numbers/:id', writeLimiter, async (req, res) => {
    const deleted = await store.deleteBlockedNumber(String(req.params.id));
    if (!deleted) {
      res.status(404).json({ error: 'Blocked number entry not found.' });
      return;
    }
    res.json({ deleted: true });
  });

  app.get('/api/settings', async (_req, res) => {
    const userPhoneNumber = await store.getUserPhoneNumber();
    res.json({ userPhoneNumber });
  });

  app.patch('/api/settings', writeLimiter, async (req, res) => {
    const parsed = UpdateSettingsSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid phone number setting.' });
      return;
    }
    const val = parsed.data.userPhoneNumber?.trim() || null;
    const saved = await store.setUserPhoneNumber(val);
    res.json({ userPhoneNumber: saved });
  });

  app.get('/api/voice/status', async (_req, res) => {
    const userPhoneNumber = await store.getUserPhoneNumber();
    const configured = Boolean(config.twilioAuthToken && config.voiceScreeningNumber);
    res.json({
      configured,
      status: configured ? 'available' : 'needs_setup',
      screeningNumber: config.voiceScreeningNumber,
      connectNumberConfigured: Boolean(config.voiceConnectNumber),
      protectedUserLine: userPhoneNumber,
      supportedSystems: ['Android', 'iOS', 'Desktop Web', 'Any Carrier / VoIP Line via Call Forwarding'],
      setupInstructions: configured
        ? null
        : 'To enable live call pickup & caller verification across any phone: provision a Twilio Programmable Voice number, set TWILIO_AUTH_TOKEN and VOICE_SCREENING_NUMBER on the HTTPS server, point Twilio incoming voice webhook to /api/voice/incoming, and enable conditional call forwarding on your phone line.',
    });
  });

  app.get('/api/voice/alerts', (req, res) => {
    const lineFilter = typeof req.query.line === 'string' ? normalizePhoneDigits(req.query.line) : '';
    if (!lineFilter || lineFilter.length < 6) {
      res.json({ alerts: recentVoiceAlerts });
      return;
    }
    const tail = lineFilter.slice(-10);
    const filtered = recentVoiceAlerts.filter((a) => {
      const digits = normalizePhoneDigits(a.calledLine);
      return digits === lineFilter || (tail.length === 10 && digits.endsWith(tail));
    });
    res.json({ alerts: filtered });
  });

  app.delete('/api/voice/alerts/:id', writeLimiter, (req, res) => {
    const id = String(req.params.id);
    recentVoiceAlerts = recentVoiceAlerts.filter((a) => a.id !== id);
    res.json({ deleted: true });
  });

  app.post('/api/voice/incoming', checkLimiter, (req, res) => {
    if (!config.twilioAuthToken || !config.voiceScreeningNumber) {
      res.status(503).json({
        error: 'Cloud voice screening webhook is not configured.',
      });
      return;
    }

    const params = (req.body ?? {}) as Record<string, string>;
    const fullUrl = `${req.protocol}://${req.get('host')}${req.originalUrl}`;
    const valid = verifyTwilioSignature({
      authToken: config.twilioAuthToken,
      fullUrl,
      params,
      signatureHeader: req.get('X-Twilio-Signature'),
    });

    if (!valid) {
      res.status(403).send('Invalid Twilio signature.');
      return;
    }

    const now = Date.now();
    for (const [key, expiresAt] of recentScreenedCalls.entries()) {
      if (expiresAt <= now) recentScreenedCalls.delete(key);
    }

    const callerDigits = normalizePhoneDigits(String(params.From || '').trim());
    const screeningDigits = normalizePhoneDigits(config.voiceScreeningNumber);
    const lineDigits = normalizePhoneDigits(
      String(params.ForwardedFrom || params.To || config.voiceScreeningNumber).trim(),
    );
    const loopKey = `${callerDigits}:${lineDigits}`;
    const isLoop =
      (screeningDigits.length >= 6 && callerDigits === screeningDigits) ||
      (recentScreenedCalls.get(loopKey) ?? 0) > now;

    if (isLoop) {
      res.type('text/xml').send('<?xml version="1.0" encoding="UTF-8"?>\n<Response>\n  <Hangup />\n</Response>');
      return;
    }

    const verifyUrl = `${req.protocol}://${req.get('host')}/api/voice/verify`;
    res.type('text/xml').send(buildIncomingGatherTwiml(verifyUrl));
  });

  app.post('/api/voice/verify', checkLimiter, async (req, res) => {
    if (!config.twilioAuthToken || !config.voiceScreeningNumber) {
      res.status(503).json({
        error: 'Cloud voice screening webhook is not configured.',
      });
      return;
    }

    const params = (req.body ?? {}) as Record<string, string>;
    const fullUrl = `${req.protocol}://${req.get('host')}${req.originalUrl}`;
    const valid = verifyTwilioSignature({
      authToken: config.twilioAuthToken,
      fullUrl,
      params,
      signatureHeader: req.get('X-Twilio-Signature'),
    });

    if (!valid) {
      res.status(403).send('Invalid Twilio signature.');
      return;
    }

    const callerNumber = String(params.From || 'Unknown').trim();
    const speechText = String(params.SpeechResult || '').trim();
    const calledLine =
      String(params.ForwardedFrom || params.To || config.voiceScreeningNumber).trim();

    const [blockedMatch, userReportMatchCount, reputation] = await Promise.all([
      store.findBlockedNumber(callerNumber),
      store.countReportsForPhone(callerNumber),
      phoneReputation.checkPhone(callerNumber, Boolean(config.phoneReputationApiKey)),
    ]);

    const assessment = evaluateCallScreening({
      request: {
        phoneNumber: callerNumber,
        callDirection: 'incoming',
        stirShakenStatus: 'unavailable',
        callContext: speechText,
        moneyTransferred: false,
        region: 'IN',
        allowRemoteLookup: Boolean(config.phoneReputationApiKey),
        userAutoDeclineBlocked: false,
        userSilenceBlocked: true,
        isSimulatedDemo: false,
      },
      isUserBlocked: Boolean(blockedMatch),
      blockedReason: blockedMatch?.reason ?? null,
      userReportMatchCount,
      reputation,
    });

    const maskedSpeech = maskOtpAndSecrets(speechText).maskedText;
    const keywordOnlySummary = speechText
      ? extractMatchedScamTerms(maskedSpeech).summaryText
      : '(No speech captured)';
    recentVoiceAlerts = [
      {
        id: crypto.randomUUID(),
        callerNumber,
        calledLine,
        callerStatementPreview: keywordOnlySummary,
        assessment,
        receivedAt: new Date().toISOString(),
        isSimulatedDemo: false,
      },
      ...recentVoiceAlerts,
    ].slice(0, 20);

    const rawCandidate = config.voiceConnectNumber || (await store.getUserPhoneNumber());
    const candidateDigits = rawCandidate ? normalizePhoneDigits(rawCandidate) : '';
    const callerDigits = normalizePhoneDigits(callerNumber);
    const screeningDigits = normalizePhoneDigits(config.voiceScreeningNumber);
    const canBridge =
      Boolean(rawCandidate && candidateDigits.length >= 6) &&
      candidateDigits !== callerDigits &&
      candidateDigits !== screeningDigits;

    const connectNumber =
      assessment.warningLabel !== 'Possible scam' && canBridge ? rawCandidate!.trim() : null;

    if (connectNumber) {
      const lineDigits = normalizePhoneDigits(calledLine);
      recentScreenedCalls.set(`${callerDigits}:${lineDigits}`, Date.now() + 45_000);
      recentScreenedCalls.set(`${callerDigits}:${candidateDigits}`, Date.now() + 45_000);
    }

    const dialStatusUrl = `${req.protocol}://${req.get('host')}/api/voice/dial-status`;
    res.type('text/xml').send(
      buildVerifyResultTwiml({
        warningLabel: assessment.warningLabel,
        connectNumber,
        callerId: config.voiceScreeningNumber,
        dialStatusUrl,
      }),
    );
  });

  app.post('/api/voice/dial-status', checkLimiter, (req, res) => {
    if (!config.twilioAuthToken || !config.voiceScreeningNumber) {
      res.status(503).json({
        error: 'Cloud voice screening webhook is not configured.',
      });
      return;
    }

    const params = (req.body ?? {}) as Record<string, string>;
    const fullUrl = `${req.protocol}://${req.get('host')}${req.originalUrl}`;
    const valid = verifyTwilioSignature({
      authToken: config.twilioAuthToken,
      fullUrl,
      params,
      signatureHeader: req.get('X-Twilio-Signature'),
    });

    if (!valid) {
      res.status(403).send('Invalid Twilio signature.');
      return;
    }

    res.type('text/xml').send(buildDialStatusTwiml(params.DialCallStatus));
  });

  app.post('/api/voice/simulate', checkLimiter, async (req, res) => {
    const parsed = SimulateVoiceSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide callerNumber and spokenStatement for simulation.' });
      return;
    }

    const calledLine =
      parsed.data.calledLine?.trim() ||
      (await store.getUserPhoneNumber()) ||
      'Your phone line';
    const [blockedMatch, userReportMatchCount] = await Promise.all([
      store.findBlockedNumber(parsed.data.callerNumber),
      store.countReportsForPhone(parsed.data.callerNumber),
    ]);

    const assessment = evaluateCallScreening({
      request: {
        phoneNumber: parsed.data.callerNumber,
        callDirection: 'incoming',
        stirShakenStatus: 'failed',
        callContext: parsed.data.spokenStatement,
        moneyTransferred: false,
        region: parsed.data.region,
        allowRemoteLookup: false,
        userAutoDeclineBlocked: false,
        userSilenceBlocked: true,
        isSimulatedDemo: true,
      },
      isUserBlocked: Boolean(blockedMatch),
      blockedReason: blockedMatch?.reason ?? null,
      userReportMatchCount,
      reputation: {
        status: 'skipped_by_user',
        provider: null,
        detail: 'Simulated call — external phone reputation not queried.',
        isFlagged: false,
      },
    });

    const maskedSimulated = maskOtpAndSecrets(parsed.data.spokenStatement).maskedText;
    const alert: ScreenedVoiceAlert = {
      id: crypto.randomUUID(),
      callerNumber: parsed.data.callerNumber,
      calledLine,
      callerStatementPreview: extractMatchedScamTerms(maskedSimulated).summaryText,
      assessment,
      receivedAt: new Date().toISOString(),
      isSimulatedDemo: true,
    };

    recentVoiceAlerts = [alert, ...recentVoiceAlerts].slice(0, 20);
    res.json({ alert });
  });

  app.delete('/api/data', writeLimiter, async (_req, res) => {
    await store.clearAllData();
    recentVoiceAlerts = [];
    res.json({ cleared: true });
  });

  app.get('/api/eval', (_req, res) => {
    res.json(runChannelEvaluation());
  });

  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const webDist = deps.staticWebDir ?? path.resolve(__dirname, '../../web/dist');
  if (fs.existsSync(webDist)) {
    app.use(express.static(webDist));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api/')) {
        next();
        return;
      }
      res.sendFile(path.join(webDist, 'index.html'));
    });
  }

  return app;
}
