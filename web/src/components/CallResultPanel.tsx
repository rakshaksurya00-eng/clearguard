import { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Flag,
  HelpCircle,
  ShieldAlert,
  ShieldBan,
} from 'lucide-react';
import type { CallScreenResponse, RegionCode, ReportSubmission } from '@clearguard/shared';
import { addBlockedNumber, submitReport } from '../api';

interface CallResultPanelProps {
  result: CallScreenResponse;
  region: RegionCode;
  onReportSaved?: () => void;
  onBlockedNumberAdded?: () => void;
}

export function CallResultPanel({
  result,
  region,
  onReportSaved,
  onBlockedNumberAdded,
}: CallResultPanelProps) {
  const [showReportModal, setShowReportModal] = useState(false);
  const [reportCategory, setReportCategory] = useState<ReportSubmission['category']>('impersonation');
  const [reportNotes, setReportNotes] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  function formatCallReport(): string {
    const lines = [
      `ClearGuard Call Check Summary`,
      `Evaluated: ${result.evaluatedAt}`,
      `Mode: ${result.isSimulatedDemo ? 'SIMULATED DEMO CALL' : 'Manual / Call Screening Check'}`,
      `Caller Number: ${result.phoneNumber}`,
      `Assessment: ${result.warningLabel} (${result.riskLevel})`,
      `Summary: ${result.summary}`,
      '',
      'Reasons & Metadata:',
      ...result.evidence.map((e) => `- [${e.severity.toUpperCase()}] ${e.title}: ${e.detail}`),
    ];
    return lines.join('\n');
  }

  async function handleBlockNumber() {
    try {
      await addBlockedNumber(
        result.phoneNumber,
        result.evidence[0]?.title || 'Blocked by user after call check'
      );
      setFeedback(`Added ${result.phoneNumber} to your Blocked Callers list.`);
      onBlockedNumberAdded?.();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : 'Unable to add blocked number.');
    }
  }

  async function handleConfirmReport(e: React.FormEvent) {
    e.preventDefault();
    if (!confirmed) return;
    setSubmitting(true);
    setFeedback(null);
    try {
      await submitReport({
        channel: 'call',
        indicatorType: 'phone',
        maskedIndicator: result.phoneNumber,
        category: reportCategory,
        userNotes: reportNotes.trim() || undefined,
        userConfirmed: true,
        region,
      });
      setFeedback('Confirmed number report saved. ClearGuard never auto-files police reports without your review.');
      setShowReportModal(false);
      setConfirmed(false);
      setReportNotes('');
      onReportSaved?.();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : 'Unable to save report.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section className="card" aria-live="polite" aria-label="Call screening result">
      {result.isSimulatedDemo && (
        <div className="notice-box notice-demo" role="note">
          <strong>Simulated Demo Call — NOT live call screening.</strong> This example shows how ClearGuard presents caller evidence when elevated risk is detected.
        </div>
      )}

      <div className={`risk-banner risk-${result.riskLevel}`}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <span className="badge" style={{ background: 'rgba(255,255,255,0.75)' }}>
            {result.riskLevel === 'high' && <ShieldAlert size={15} aria-hidden="true" />}
            {result.riskLevel === 'medium' && <AlertTriangle size={15} aria-hidden="true" />}
            {result.riskLevel === 'low' && <CheckCircle2 size={15} aria-hidden="true" />}
            {result.riskLevel === 'unable_to_determine' && <HelpCircle size={15} aria-hidden="true" />}
            {result.warningLabel}
          </span>
          <span className="mono" style={{ fontWeight: 700 }}>{result.phoneNumber}</span>
        </div>
        <h2 style={{ margin: '10px 0 4px', fontSize: '1.2rem' }}>{result.headline}</h2>
        <p style={{ margin: 0 }}>{result.summary}</p>
        <p className="field-hint" style={{ marginTop: '8px', color: 'inherit', opacity: 0.9 }}>
          User reports matched: <strong>{result.userReportMatchCount}</strong> · Blocked by you: <strong>{result.isUserBlocked ? 'Yes' : 'No'}</strong> · External reputation: <strong>{result.reputationStatus.replace(/_/g, ' ')}</strong>
          {result.reputationProvider ? ` (${result.reputationProvider})` : ''}
        </p>
      </div>

      <div style={{ marginBottom: '18px' }}>
        <h3 className="card-title" style={{ fontSize: '1rem' }}>
          Available caller metadata &amp; reasons ({result.evidence.length})
        </h3>
        <ul className="list-stack" style={{ marginTop: '10px' }}>
          {result.evidence.map((ev) => (
            <li key={ev.id} className={`evidence-item ${ev.severity}`}>
              <strong>{ev.title}</strong>
              <p className="muted" style={{ margin: '4px 0 0' }}>{ev.detail}</p>
            </li>
          ))}
        </ul>
      </div>

      <div style={{ marginBottom: '18px' }}>
        <h3 className="card-title" style={{ fontSize: '1rem' }}>Recommended actions</h3>
        <ul className="list-stack" style={{ marginTop: '10px' }}>
          {result.actions.map((act) => (
            <li key={act.title} className="evidence-item">
              <strong>{act.title}</strong>
              <p className="muted" style={{ margin: '4px 0 0' }}>{act.description}</p>
              {act.url && (
                <a
                  href={act.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn-secondary btn-sm"
                  style={{ marginTop: '8px' }}
                >
                  Open official reporting portal <ExternalLink size={14} aria-hidden="true" />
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
          onClick={() => void handleBlockNumber()}
        >
          <ShieldBan size={16} aria-hidden="true" />
          Block this number
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => setShowReportModal((prev) => !prev)}
        >
          <Flag size={16} aria-hidden="true" />
          Report this number
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(formatCallReport());
              setFeedback('Call evidence summary copied to clipboard.');
            } catch {
              setFeedback('Clipboard denied; use Download summary instead.');
            }
          }}
        >
          <Copy size={16} aria-hidden="true" />
          Copy evidence
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => {
            const blob = new Blob([formatCallReport()], { type: 'text/plain;charset=utf-8' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `clearguard-call-${result.id.slice(0, 8)}.txt`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(url);
            setFeedback('Downloaded call evidence summary.');
          }}
        >
          <Download size={16} aria-hidden="true" />
          Download summary
        </button>
      </div>

      {feedback && <p className="muted" role="status" style={{ marginTop: '10px' }}>{feedback}</p>}

      {showReportModal && (
        <form
          onSubmit={handleConfirmReport}
          className="notice-box"
          style={{ marginTop: '14px', background: 'var(--bg-surface)' }}
          aria-label="Confirm phone number report"
        >
          <h4 style={{ margin: '0 0 8px' }}>Review before submitting report</h4>
          <p className="muted" style={{ margin: '0 0 12px' }}>
            ClearGuard never automatically files a police report or accuses an individual of a crime. Review the prepared evidence and confirm before saving.
          </p>
          <div className="form-grid">
            <div>
              <span className="form-label">Caller number</span>
              <div className="notice-box mono">{result.phoneNumber}</div>
            </div>
            <div>
              <label htmlFor="call-report-cat" className="form-label">Pattern category</label>
              <select
                id="call-report-cat"
                value={reportCategory}
                onChange={(e) => setReportCategory(e.target.value as ReportSubmission['category'])}
              >
                <option value="impersonation">Bank / courier / support impersonation</option>
                <option value="digital_arrest_extortion">Police / digital arrest / threat</option>
                <option value="otp_theft">OTP / PIN / remote-access request</option>
                <option value="job_investment_scam">Fake job or investment pitch</option>
                <option value="other">Other</option>
              </select>
            </div>
            <div>
              <label htmlFor="call-report-notes" className="form-label">Prepared evidence notes (editable)</label>
              <input
                id="call-report-notes"
                type="text"
                value={reportNotes}
                onChange={(e) => setReportNotes(e.target.value)}
                placeholder={result.evidence[0]?.title || 'Describe what happened on the call'}
              />
            </div>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(e) => setConfirmed(e.target.checked)}
              />
              <span>I reviewed this evidence and confirm I want to save this number report.</span>
            </label>
            <div style={{ display: 'flex', gap: '10px' }}>
              <button type="submit" className="btn btn-primary" disabled={!confirmed || submitting}>
                {submitting ? 'Submitting...' : 'Confirm & save report'}
              </button>
              <button type="button" className="btn btn-secondary" onClick={() => setShowReportModal(false)}>
                Cancel
              </button>
            </div>
          </div>
        </form>
      )}
    </section>
  );
}
