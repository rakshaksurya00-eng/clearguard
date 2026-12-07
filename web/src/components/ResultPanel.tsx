import { useState } from 'react';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Flag,
  HelpCircle,
  Lock,
  ShieldAlert,
  ShieldBan,
} from 'lucide-react';
import type { CheckResponse, RegionCode, ReportSubmission } from '@clearguard/shared';
import { addBlockedNumber, submitReport } from '../api';

interface ResultPanelProps {
  result: CheckResponse;
  region: RegionCode;
  checkedPhoneNumber?: string;
  onReportSaved?: () => void;
  onBlockedNumberAdded?: () => void;
}

const RISK_LABEL: Record<CheckResponse['riskLevel'], string> = {
  low: 'Low risk',
  medium: 'Medium risk',
  high: 'High risk',
  unable_to_determine: 'Unable to determine',
};

function formatEvidenceText(result: CheckResponse): string {
  const lines = [
    `ClearGuard Check Summary`,
    `Evaluated: ${result.evaluatedAt}`,
    `Channel: ${result.channel.toUpperCase()}`,
    `Risk Level: ${RISK_LABEL[result.riskLevel]}`,
    `Headline: ${result.headline}`,
    `Summary: ${result.summary}`,
  ];
  if (result.maskedPreview) {
    lines.push(`Redacted Preview: ${result.maskedPreview}`);
  }
  if (result.evidence.length > 0) {
    lines.push('', 'Warning Signs:');
    for (const ev of result.evidence) {
      lines.push(`- [${ev.severity.toUpperCase()}] ${ev.title}: ${ev.detail}`);
    }
  }
  if (result.urlFindings.length > 0) {
    lines.push('', 'URL Findings:');
    for (const uf of result.urlFindings) {
      lines.push(`- ${uf.redactedDisplayUrl || uf.originalInput} (blocked=${uf.shouldBlock}, intel=${uf.threatIntelVerdict})`);
    }
  }
  return lines.join('\n');
}

export function ResultPanel({
  result,
  region,
  checkedPhoneNumber,
  onReportSaved,
  onBlockedNumberAdded,
}: ResultPanelProps) {
  const [showReportModal, setShowReportModal] = useState(false);
  const [reportCategory, setReportCategory] = useState<ReportSubmission['category']>('phishing_link');
  const [reportNotes, setReportNotes] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [actionFeedback, setActionFeedback] = useState<string | null>(null);
  const [proceedUncertainUrl, setProceedUncertainUrl] = useState<Record<string, boolean>>({});

  const defaultIndicator =
    result.urlFindings[0]?.redactedDisplayUrl ||
    result.maskedPreview ||
    `${result.channel} check`;

  const defaultIndicatorType: ReportSubmission['indicatorType'] =
    result.urlFindings.length > 0
      ? 'url'
      : result.channel === 'call'
        ? 'phone'
        : result.channel === 'email'
          ? 'email_sender'
          : 'message_pattern';

  async function handleCopySummary() {
    try {
      await navigator.clipboard.writeText(formatEvidenceText(result));
      setActionFeedback('Redacted evidence summary copied to clipboard.');
    } catch {
      setActionFeedback('Clipboard access was denied by browser; use Download Summary instead.');
    }
  }

  function handleDownloadSummary() {
    const blob = new Blob([formatEvidenceText(result)], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `clearguard-evidence-${result.channel}-${result.id.slice(0, 8)}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setActionFeedback('Downloaded redacted evidence summary.');
  }

  async function handleBlockNumber() {
    if (!checkedPhoneNumber?.trim()) return;
    try {
      await addBlockedNumber(
        checkedPhoneNumber.trim(),
        result.evidence[0]?.title || 'Flagged by user during call check'
      );
      setActionFeedback(`Added ${checkedPhoneNumber.trim()} to your Blocked Callers list.`);
      onBlockedNumberAdded?.();
    } catch (err) {
      setActionFeedback(err instanceof Error ? err.message : 'Unable to save blocked number.');
    }
  }

  async function handleReportSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!confirmed) return;
    setSubmitting(true);
    setActionFeedback(null);
    try {
      await submitReport({
        channel: result.channel,
        indicatorType: defaultIndicatorType,
        maskedIndicator: defaultIndicator.slice(0, 480),
        category: reportCategory,
        userNotes: reportNotes.trim() || undefined,
        userConfirmed: true,
        region,
      });
      setActionFeedback('Confirmed report saved. You can review or delete it in Reports & Privacy.');
      setShowReportModal(false);
      setConfirmed(false);
      setReportNotes('');
      onReportSaved?.();
    } catch (err) {
      setActionFeedback(err instanceof Error ? err.message : 'Unable to save report.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section className="card" aria-live="polite" aria-label="Check result">
      {result.demoMode && (
        <div className="notice-box notice-demo" role="note">
          <strong>Demo example result</strong> — Generated from a synthetic sample. Demo mode does not inspect your device.
        </div>
      )}

      <div className={`risk-banner risk-${result.riskLevel}`}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap' }}>
          <span className="badge" style={{ background: 'rgba(255,255,255,0.75)' }}>
            {result.riskLevel === 'high' && <ShieldAlert size={15} aria-hidden="true" />}
            {result.riskLevel === 'medium' && <AlertTriangle size={15} aria-hidden="true" />}
            {result.riskLevel === 'low' && <CheckCircle2 size={15} aria-hidden="true" />}
            {result.riskLevel === 'unable_to_determine' && <HelpCircle size={15} aria-hidden="true" />}
            {RISK_LABEL[result.riskLevel]}
          </span>
          <span style={{ fontSize: '0.82rem', fontWeight: 600 }}>
            Channel: {result.channel.toUpperCase()}
          </span>
        </div>
        <h2 style={{ margin: '10px 0 4px', fontSize: '1.2rem' }}>{result.headline}</h2>
        <p style={{ margin: 0 }}>{result.summary}</p>
        <p style={{ margin: '8px 0 0', fontSize: '0.85rem', opacity: 0.9 }}>{result.confidenceNote}</p>
      </div>

      {result.otpSafetyNotice && (
        <div className="notice-box notice-info" style={{ marginBottom: '16px' }} role="note">
          <div style={{ display: 'flex', gap: '8px', alignItems: 'flex-start' }}>
            <Lock size={18} aria-hidden="true" style={{ marginTop: '2px', flexShrink: 0 }} />
            <div>
              <strong>OTP Protection Notice</strong>
              <p style={{ margin: '4px 0 0' }}>{result.otpSafetyNotice}</p>
            </div>
          </div>
        </div>
      )}

      {result.maskedPreview && (
        <div style={{ marginBottom: '16px' }}>
          <div className="form-label">Redacted input preview (OTPs &amp; secrets masked)</div>
          <div className="notice-box mono" style={{ fontSize: '0.85rem', wordBreak: 'break-word' }}>
            {result.maskedPreview}
          </div>
        </div>
      )}

      <div style={{ marginBottom: '18px' }}>
        <h3 className="card-title" style={{ fontSize: '1rem' }}>
          Warning signs &amp; findings ({result.evidence.length})
        </h3>
        {result.evidence.length === 0 ? (
          <p className="muted" style={{ margin: '6px 0 0' }}>
            No specific warning signs were matched in the text or links you provided.
          </p>
        ) : (
          <ul className="list-stack" style={{ marginTop: '10px' }}>
            {result.evidence.map((ev) => (
              <li key={ev.id} className={`evidence-item ${ev.severity}`}>
                <strong>{ev.title}</strong>
                <p className="muted" style={{ margin: '4px 0 0' }}>
                  {ev.detail}
                </p>
              </li>
            ))}
          </ul>
        )}
      </div>

      {result.urlFindings.length > 0 && (
        <div style={{ marginBottom: '18px' }}>
          <h3 className="card-title" style={{ fontSize: '1rem' }}>
            Link analysis ({result.urlFindings.length})
          </h3>
          <ul className="list-stack" style={{ marginTop: '10px' }}>
            {result.urlFindings.map((uf, idx) => {
              const key = `${uf.redactedDisplayUrl}-${idx}`;
              const isUncertain =
                !uf.shouldBlock &&
                uf.threatIntelVerdict !== 'clean' &&
                uf.threatIntelVerdict !== 'malicious';
              return (
                <li key={key} className="evidence-item">
                  <div className="mono" style={{ fontSize: '0.88rem', wordBreak: 'break-all', fontWeight: 600 }}>
                    {uf.redactedDisplayUrl || uf.originalInput}
                  </div>
                  {uf.redactedSensitiveParams.length > 0 && (
                    <p className="field-hint">
                      Sensitive query parameters redacted: {uf.redactedSensitiveParams.join(', ')}
                    </p>
                  )}
                  {(uf.dnsResolved !== undefined && uf.dnsResolved !== null) && (
                    <p className="field-hint">
                      Live DNS: <strong>{uf.dnsResolved ? 'Resolved' : 'Did not resolve'}</strong>
                      {uf.httpStatus !== null && uf.httpStatus !== undefined ? ` · HTTP ${uf.httpStatus}` : ''}
                    </p>
                  )}
                  {uf.redirectChain.length > 1 && (
                    <p className="field-hint">
                      Redirect chain: {uf.redirectChain.join(' -> ')}
                    </p>
                  )}
                  {typeof uf.domainAgeDays === 'number' && (
                    <p className="field-hint">
                      Domain registration age (RDAP): <strong>{uf.domainAgeDays} day(s)</strong>
                    </p>
                  )}
                  <p className="field-hint">
                    Threat intelligence: <strong>{uf.threatIntelVerdict.replace(/_/g, ' ')}</strong>
                    {uf.threatIntelProvider ? ` (${uf.threatIntelProvider})` : ''}
                    {uf.threatIntelDetails ? ` — ${uf.threatIntelDetails}` : ''}
                  </p>
                  {uf.cleanStatement && (
                    <p className="field-hint" style={{ color: 'var(--risk-low-ink)' }}>
                      {uf.cleanStatement}
                    </p>
                  )}
                  {uf.reasons.length > 0 && (
                    <ul style={{ margin: '8px 0 0', paddingLeft: '18px', fontSize: '0.9rem' }}>
                      {uf.reasons.map((r) => (
                        <li key={r}>{r}</li>
                      ))}
                    </ul>
                  )}

                  {uf.shouldBlock ? (
                    <div
                      className="notice-box"
                      style={{
                        marginTop: '10px',
                        background: 'var(--risk-high-bg)',
                        borderColor: 'var(--risk-high-border)',
                        color: 'var(--risk-high-ink)',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '8px',
                      }}
                    >
                      <Ban size={18} aria-hidden="true" />
                      <span>
                        <strong>Link blocked in ClearGuard:</strong> Confirmed malicious or unsafe link scheme. Opening is disabled.
                      </span>
                    </div>
                  ) : (
                    uf.isValidHttpUrl &&
                    uf.normalizedUrl && (
                      <div style={{ marginTop: '10px' }}>
                        {isUncertain && !proceedUncertainUrl[key] ? (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() =>
                              setProceedUncertainUrl((prev) => ({ ...prev, [key]: true }))
                            }
                          >
                            I understand this link is unverified — show open option
                          </button>
                        ) : (
                          <a
                            href={uf.normalizedUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="btn btn-secondary btn-sm"
                          >
                            Open link externally <ExternalLink size={15} aria-hidden="true" />
                          </a>
                        )}
                      </div>
                    )
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      )}

      <div style={{ marginBottom: '18px' }}>
        <h3 className="card-title" style={{ fontSize: '1rem' }}>
          Safe next steps
        </h3>
        <ul className="list-stack" style={{ marginTop: '10px' }}>
          {result.actions.map((act) => (
            <li key={act.title} className="evidence-item">
              <strong>{act.title}</strong>
              <p className="muted" style={{ margin: '4px 0 0' }}>
                {act.description}
              </p>
              {act.url && (
                <a
                  href={act.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn-secondary btn-sm"
                  style={{ marginTop: '8px' }}
                >
                  Open official portal <ExternalLink size={14} aria-hidden="true" />
                </a>
              )}
            </li>
          ))}
        </ul>
      </div>

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px', alignItems: 'center' }}>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => setShowReportModal((prev) => !prev)}
        >
          <Flag size={16} aria-hidden="true" />
          Review &amp; save report
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => void handleCopySummary()}
        >
          <Copy size={16} aria-hidden="true" />
          Copy evidence
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={handleDownloadSummary}
        >
          <Download size={16} aria-hidden="true" />
          Download summary
        </button>
        {result.channel === 'call' && checkedPhoneNumber?.trim() && (
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => void handleBlockNumber()}
          >
            <ShieldBan size={16} aria-hidden="true" />
            Save to Blocked Callers
          </button>
        )}
      </div>

      {actionFeedback && (
        <p className="muted" role="status" style={{ marginTop: '10px' }}>
          {actionFeedback}
        </p>
      )}

      {showReportModal && (
        <form
          onSubmit={handleReportSubmit}
          className="notice-box"
          style={{ marginTop: '14px', background: 'var(--bg-surface)' }}
          aria-label="Confirm scam report"
        >
          <h4 style={{ margin: '0 0 8px' }}>Review before saving</h4>
          <p className="muted" style={{ margin: '0 0 12px' }}>
            ClearGuard never submits reports silently and does not accuse individuals of crimes. Only the redacted indicator below is saved.
          </p>
          <div className="form-grid">
            <div>
              <span className="form-label">Redacted indicator</span>
              <div className="notice-box mono" style={{ fontSize: '0.85rem', wordBreak: 'break-all' }}>
                {defaultIndicator}
              </div>
            </div>
            <div>
              <label htmlFor="report-category" className="form-label">
                Scam pattern category
              </label>
              <select
                id="report-category"
                value={reportCategory}
                onChange={(e) => setReportCategory(e.target.value as ReportSubmission['category'])}
              >
                <option value="phishing_link">Phishing / lookalike link</option>
                <option value="bank_kyc_scam">Fake bank or KYC alert</option>
                <option value="otp_theft">OTP / PIN / password request</option>
                <option value="digital_arrest_extortion">Police / digital arrest threat</option>
                <option value="courier_scam">Courier / customs fee scam</option>
                <option value="job_investment_scam">Fake job or investment offer</option>
                <option value="impersonation">Brand or support impersonation</option>
                <option value="other">Other</option>
              </select>
            </div>
            <div>
              <label htmlFor="report-notes" className="form-label">
                Optional notes (do not include OTPs or passwords)
              </label>
              <input
                id="report-notes"
                type="text"
                value={reportNotes}
                onChange={(e) => setReportNotes(e.target.value)}
                placeholder="e.g., Received after clicking ad link"
              />
            </div>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(e) => setConfirmed(e.target.checked)}
              />
              <span>
                I have reviewed the redacted indicator and confirm I want to save this report.
              </span>
            </label>
            <div style={{ display: 'flex', gap: '10px' }}>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={!confirmed || submitting}
              >
                {submitting ? 'Saving...' : 'Confirm & save report'}
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setShowReportModal(false)}
              >
                Cancel
              </button>
            </div>
          </div>
        </form>
      )}
    </section>
  );
}
