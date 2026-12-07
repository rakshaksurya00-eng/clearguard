import type {
  BlockedNumber,
  CallScreenRequest,
  CallScreenResponse,
  CapabilityItem,
  CheckRequest,
  CheckResponse,
  EvaluationReport,
  ReportSubmission,
  StoredReport,
} from '@clearguard/shared';

async function parseJson<T>(res: Response): Promise<T> {
  const data = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

export async function runCheck(payload: CheckRequest): Promise<CheckResponse> {
  const res = await fetch('/api/check', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return parseJson<CheckResponse>(res);
}

export async function screenCall(payload: CallScreenRequest): Promise<CallScreenResponse> {
  const res = await fetch('/api/calls/screen', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return parseJson<CallScreenResponse>(res);
}

export async function fetchCapabilities(): Promise<CapabilityItem[]> {
  const res = await fetch('/api/capabilities');
  const data = await parseJson<{ capabilities: CapabilityItem[] }>(res);
  return data.capabilities;
}

export async function submitReport(payload: ReportSubmission): Promise<{ report: StoredReport }> {
  const res = await fetch('/api/reports', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return parseJson(res);
}

export async function fetchReports(): Promise<StoredReport[]> {
  const res = await fetch('/api/reports');
  const data = await parseJson<{ reports: StoredReport[] }>(res);
  return data.reports;
}

export async function removeReport(id: string): Promise<void> {
  const res = await fetch(`/api/reports/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
  await parseJson(res);
}

export async function fetchBlockedNumbers(): Promise<BlockedNumber[]> {
  const res = await fetch('/api/blocked-numbers');
  const data = await parseJson<{ blockedNumbers: BlockedNumber[] }>(res);
  return data.blockedNumbers;
}

export async function addBlockedNumber(phoneNumber: string, reason: string): Promise<BlockedNumber> {
  const res = await fetch('/api/blocked-numbers', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ phoneNumber, reason }),
  });
  const data = await parseJson<{ blockedNumber: BlockedNumber }>(res);
  return data.blockedNumber;
}

export async function removeBlockedNumber(id: string): Promise<void> {
  const res = await fetch(`/api/blocked-numbers/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
  await parseJson(res);
}

export async function clearAllServerData(): Promise<void> {
  const res = await fetch('/api/data', {
    method: 'DELETE',
  });
  await parseJson(res);
}

export async function fetchSettings(): Promise<{ userPhoneNumber: string | null }> {
  const res = await fetch('/api/settings');
  return parseJson(res);
}

export async function updateUserPhoneNumber(
  userPhoneNumber: string | null
): Promise<{ userPhoneNumber: string | null }> {
  const res = await fetch('/api/settings', {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ userPhoneNumber }),
  });
  return parseJson(res);
}

export interface VoiceAssistantStatus {
  configured: boolean;
  status: 'available' | 'needs_setup';
  screeningNumber: string | null;
  protectedUserLine: string | null;
  supportedSystems: string[];
  setupInstructions: string | null;
}

export interface ScreenedVoiceAlert {
  id: string;
  callerNumber: string;
  calledLine: string;
  callerStatementPreview: string;
  assessment: CallScreenResponse;
  receivedAt: string;
  isSimulatedDemo: boolean;
}

export async function fetchVoiceStatus(): Promise<VoiceAssistantStatus> {
  const res = await fetch('/api/voice/status');
  return parseJson(res);
}

export async function fetchVoiceAlerts(line?: string): Promise<ScreenedVoiceAlert[]> {
  const qs = line && line.trim() ? `?line=${encodeURIComponent(line.trim())}` : '';
  const res = await fetch(`/api/voice/alerts${qs}`);
  const data = await parseJson<{ alerts: ScreenedVoiceAlert[] }>(res);
  return data.alerts;
}

export async function dismissVoiceAlert(id: string): Promise<void> {
  const res = await fetch(`/api/voice/alerts/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
  await parseJson(res);
}

export async function simulateVoiceCall(payload: {
  callerNumber: string;
  calledLine?: string;
  spokenStatement: string;
  region: string;
}): Promise<ScreenedVoiceAlert> {
  const res = await fetch('/api/voice/simulate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await parseJson<{ alert: ScreenedVoiceAlert }>(res);
  return data.alert;
}

export async function fetchEvaluationMetrics(): Promise<EvaluationReport> {
  const res = await fetch('/api/eval');
  return parseJson(res);
}
