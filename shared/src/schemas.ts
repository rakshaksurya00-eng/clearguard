import { z } from 'zod';

export const ChannelSchema = z.enum(['sms', 'email', 'social', 'url', 'call']);
export type Channel = z.infer<typeof ChannelSchema>;

export const RiskLevelSchema = z.enum([
  'low',
  'medium',
  'high',
  'unable_to_determine',
]);
export type RiskLevel = z.infer<typeof RiskLevelSchema>;

export const CapabilityStatusSchema = z.enum([
  'available',
  'needs_setup',
  'unavailable',
]);
export type CapabilityStatus = z.infer<typeof CapabilityStatusSchema>;

export const RegionCodeSchema = z.enum(['GLOBAL', 'IN', 'US', 'UK', 'EU']);
export type RegionCode = z.infer<typeof RegionCodeSchema>;

export const ThreatIntelVerdictSchema = z.enum([
  'not_configured',
  'skipped_by_user',
  'clean',
  'malicious',
  'error',
]);
export type ThreatIntelVerdict = z.infer<typeof ThreatIntelVerdictSchema>;

export const EvidenceItemSchema = z.object({
  id: z.string(),
  title: z.string(),
  detail: z.string(),
  severity: z.enum(['info', 'warning', 'critical']),
  category: z.enum([
    'impersonation',
    'urgency_threat',
    'otp_credential',
    'payment_demand',
    'remote_access',
    'url_deception',
    'attachment_risk',
    'reputation',
    'insufficient_data',
  ]),
});
export type EvidenceItem = z.infer<typeof EvidenceItemSchema>;

export const RecommendedActionSchema = z.object({
  title: z.string(),
  description: z.string(),
  kind: z.enum(['verify', 'protect', 'report', 'emergency']),
  url: z.string().url().optional(),
});
export type RecommendedAction = z.infer<typeof RecommendedActionSchema>;

export const UrlFindingSchema = z.object({
  originalInput: z.string(),
  normalizedUrl: z.string().nullable(),
  redactedDisplayUrl: z.string(),
  hostname: z.string().nullable(),
  scheme: z.string().nullable(),
  isValidHttpUrl: z.boolean(),
  isShortener: z.boolean(),
  isIpLiteral: z.boolean(),
  hasPunycodeOrHomoglyph: z.boolean(),
  hasDeceptiveSubdomain: z.boolean(),
  hasUserinfoTrick: z.boolean(),
  lookalikeTargetBrand: z.string().nullable(),
  suspiciousTld: z.boolean(),
  phishingKeywordsInHost: z.boolean().default(false),
  domainAgeDays: z.number().nullable().optional(),
  dnsResolved: z.boolean().nullable().optional(),
  httpStatus: z.number().nullable().optional(),
  redactedSensitiveParams: z.array(z.string()),
  redirectChain: z.array(z.string()),
  threatIntelVerdict: ThreatIntelVerdictSchema,
  threatIntelProvider: z.string().nullable(),
  threatIntelDetails: z.string().nullable(),
  shouldBlock: z.boolean(),
  cleanStatement: z.string().nullable(),
  reasons: z.array(z.string()),
});
export type UrlFinding = z.infer<typeof UrlFindingSchema>;

export const CheckRequestSchema = z.object({
  channel: ChannelSchema,
  content: z.string().max(12000).default(''),
  sender: z.string().max(320).optional(),
  subject: z.string().max(500).optional(),
  attachmentNames: z.array(z.string().max(260)).max(25).optional(),
  phoneNumber: z.string().max(40).optional(),
  callContext: z.string().max(2000).optional(),
  moneyTransferred: z.boolean().optional(),
  region: RegionCodeSchema.default('GLOBAL'),
  allowRemoteLookup: z.boolean().default(false),
  demoMode: z.boolean().default(false),
});
export type CheckRequest = z.infer<typeof CheckRequestSchema>;

export const StirShakenStatusSchema = z.enum([
  'passed',
  'failed',
  'not_verified',
  'unavailable',
]);
export type StirShakenStatus = z.infer<typeof StirShakenStatusSchema>;

export const CallScreenRequestSchema = z.object({
  phoneNumber: z.string().min(1).max(40),
  callDirection: z.enum(['incoming', 'outgoing', 'unknown']).default('incoming'),
  stirShakenStatus: StirShakenStatusSchema.default('unavailable'),
  callContext: z.string().max(2000).optional(),
  moneyTransferred: z.boolean().optional(),
  region: RegionCodeSchema.default('GLOBAL'),
  allowRemoteLookup: z.boolean().default(false),
  userAutoDeclineBlocked: z.boolean().default(false),
  userSilenceBlocked: z.boolean().default(true),
  isSimulatedDemo: z.boolean().default(false),
});
export type CallScreenRequest = z.infer<typeof CallScreenRequestSchema>;

export const CallScreenResponseSchema = z.object({
  id: z.string(),
  phoneNumber: z.string(),
  warningLabel: z.enum(['Possible scam', 'No known threat found', 'Unknown caller']),
  riskLevel: RiskLevelSchema,
  headline: z.string(),
  summary: z.string(),
  reputationStatus: z.enum(['not_configured', 'skipped_by_user', 'clean', 'flagged', 'error']),
  reputationProvider: z.string().nullable(),
  userReportMatchCount: z.number(),
  isUserBlocked: z.boolean(),
  recommendedOsAction: z.enum(['allow_ring_warn', 'silence', 'decline']),
  evidence: z.array(EvidenceItemSchema),
  actions: z.array(RecommendedActionSchema),
  isSimulatedDemo: z.boolean(),
  evaluatedAt: z.string(),
});
export type CallScreenResponse = z.infer<typeof CallScreenResponseSchema>;

export const CheckResponseSchema = z.object({
  id: z.string(),
  channel: ChannelSchema,
  riskLevel: RiskLevelSchema,
  headline: z.string(),
  summary: z.string(),
  confidenceNote: z.string(),
  maskedPreview: z.string(),
  otpDetected: z.boolean(),
  otpSafetyNotice: z.string().nullable(),
  evidence: z.array(EvidenceItemSchema),
  urlFindings: z.array(UrlFindingSchema),
  actions: z.array(RecommendedActionSchema),
  regionGuidanceApplied: RegionCodeSchema,
  demoMode: z.boolean(),
  evaluatedAt: z.string(),
});
export type CheckResponse = z.infer<typeof CheckResponseSchema>;

export const ReportSubmissionSchema = z.object({
  channel: ChannelSchema,
  indicatorType: z.enum(['url', 'phone', 'message_pattern', 'email_sender']),
  maskedIndicator: z.string().min(3).max(500),
  category: z.enum([
    'bank_kyc_scam',
    'otp_theft',
    'digital_arrest_extortion',
    'courier_scam',
    'job_investment_scam',
    'phishing_link',
    'impersonation',
    'other',
  ]),
  userNotes: z.string().max(1000).optional(),
  userConfirmed: z.literal(true),
  region: RegionCodeSchema.default('GLOBAL'),
});
export type ReportSubmission = z.infer<typeof ReportSubmissionSchema>;

export const StoredReportSchema = z.object({
  id: z.string(),
  channel: ChannelSchema,
  indicatorType: z.enum(['url', 'phone', 'message_pattern', 'email_sender']),
  maskedIndicator: z.string(),
  category: z.string(),
  userNotes: z.string().optional(),
  region: RegionCodeSchema,
  submittedAt: z.string(),
  userConfirmed: z.literal(true),
});
export type StoredReport = z.infer<typeof StoredReportSchema>;

export const CapabilityItemSchema = z.object({
  id: z.string(),
  title: z.string(),
  channel: ChannelSchema.or(z.literal('privacy')),
  status: CapabilityStatusSchema,
  platform: z.enum(['web', 'android', 'ios', 'backend']),
  summary: z.string(),
  dataAccessed: z.string(),
  whyNeeded: z.string(),
  setupRequirement: z.string().nullable(),
  fallbackAvailable: z.string(),
  userEnabled: z.boolean().optional(),
});
export type CapabilityItem = z.infer<typeof CapabilityItemSchema>;

export const BlockedNumberSchema = z.object({
  id: z.string(),
  phoneNumber: z.string().min(4).max(40),
  normalizedDigits: z.string(),
  reason: z.string().max(300),
  createdAt: z.string(),
});
export type BlockedNumber = z.infer<typeof BlockedNumberSchema>;

export const ChannelMetricsSchema = z.object({
  channel: ChannelSchema,
  totalCases: z.number(),
  scamCases: z.number(),
  benignCases: z.number(),
  truePositives: z.number(),
  falseNegatives: z.number(),
  falsePositives: z.number(),
  trueNegatives: z.number(),
  unableToDetermineScams: z.number(),
  unableToDetermineBenign: z.number(),
  recallRate: z.number(),
  falsePositiveRate: z.number(),
});
export type ChannelMetrics = z.infer<typeof ChannelMetricsSchema>;
