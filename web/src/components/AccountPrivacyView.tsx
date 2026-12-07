import { useState } from 'react';
import { Trash2 } from 'lucide-react';
import type { BlockedNumber, EvaluationReport, StoredReport } from '@clearguard/shared';

interface ReportsPrivacyViewProps {
  reports: StoredReport[];
  blockedNumbers: BlockedNumber[];
  evalReport: EvaluationReport | null;
  onDeleteReport: (id: string) => Promise<void>;
  onAddBlockedNumber: (phoneNumber: string, reason: string) => Promise<void>;
  onDeleteBlockedNumber: (id: string) => Promise<void>;
  onClearAllData: () => Promise<void>;
  onRefreshEval: () => Promise<void>;
}

export function ReportsPrivacyView({
  reports,
  blockedNumbers,
  evalReport,
  onDeleteReport,
  onAddBlockedNumber,
  onDeleteBlockedNumber,
  onClearAllData,
  onRefreshEval,
}: ReportsPrivacyViewProps) {
  const [newPhone, setNewPhone] = useState('');
  const [newReason, setNewReason] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  async function handleAddBlocked(e: React.FormEvent) {
    e.preventDefault();
    setFormError(null);
    if (!newPhone.trim()) {
      setFormError('Enter a phone number to add.');
      return;
    }
    try {
      await onAddBlockedNumber(newPhone.trim(), newReason.trim() || 'Suspicious caller flagged by user');
      setNewPhone('');
      setNewReason('');
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to save blocked number.');
    }
  }

  return (
    <div className="form-grid">
      <section className="card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
          <div>
            <h2 className="card-title">Personal Blocked Callers ({blockedNumbers.length})</h2>
            <p className="muted" style={{ margin: 0 }}>
              Numbers saved here are automatically flagged when checked in Call &amp; Number screening.
            </p>
          </div>
        </div>

        <form onSubmit={handleAddBlocked} className="form-grid" style={{ marginTop: '14px' }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '10px' }}>
            <div>
              <label htmlFor="block-phone" className="form-label">Phone number</label>
              <input
                id="block-phone"
                type="tel"
                value={newPhone}
                onChange={(e) => setNewPhone(e.target.value)}
                placeholder="e.g., +91 98000 00123"
              />
            </div>
            <div>
              <label htmlFor="block-reason" className="form-label">Reason (optional)</label>
              <input
                id="block-reason"
                type="text"
                value={newReason}
                onChange={(e) => setNewReason(e.target.value)}
                placeholder="e.g., Claimed to be bank KYC officer"
              />
            </div>
          </div>
          {formError && <p className="field-hint" style={{ color: 'var(--risk-high-ink)' }}>{formError}</p>}
          <div>
            <button type="submit" className="btn btn-secondary btn-sm">Add to Blocked Callers</button>
          </div>
        </form>

        {blockedNumbers.length > 0 && (
          <ul className="list-stack" style={{ marginTop: '14px' }}>
            {blockedNumbers.map((entry) => (
              <li key={entry.id} className="evidence-item" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '10px' }}>
                <div>
                  <strong className="mono">{entry.phoneNumber}</strong>
                  <p className="muted" style={{ margin: '2px 0 0' }}>{entry.reason}</p>
                </div>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  aria-label={`Remove ${entry.phoneNumber}`}
                  onClick={() => void onDeleteBlockedNumber(entry.id)}
                >
                  <Trash2 size={15} aria-hidden="true" />
                  Remove
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
          <h2 className="card-title">Saved Confirmed Reports ({reports.length})</h2>
          {(reports.length > 0 || blockedNumbers.length > 0) && (
            <button
              type="button"
              className="btn btn-danger btn-sm"
              onClick={() => {
                if (window.confirm('Delete all saved reports and blocked numbers? This cannot be undone.')) {
                  void onClearAllData();
                }
              }}
            >
              Delete all saved data
            </button>
          )}
        </div>
        {reports.length === 0 ? (
          <p className="muted" style={{ margin: '6px 0 0' }}>
            No saved reports yet. Reports are only created after you review and confirm them from a check result.
          </p>
        ) : (
          <ul className="list-stack" style={{ marginTop: '10px' }}>
            {reports.map((r) => (
              <li key={r.id} className="evidence-item">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                  <strong>{r.category.replace(/_/g, ' ')} ({r.channel.toUpperCase()})</strong>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <span className="field-hint">{new Date(r.submittedAt).toLocaleString()}</span>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      aria-label={`Delete report ${r.id}`}
                      onClick={() => void onDeleteReport(r.id)}
                    >
                      <Trash2 size={14} aria-hidden="true" />
                      Delete
                    </button>
                  </div>
                </div>
                <div className="mono" style={{ fontSize: '0.85rem', marginTop: '4px', wordBreak: 'break-all' }}>
                  {r.maskedIndicator}
                </div>
                {r.userNotes && <p className="field-hint" style={{ margin: '4px 0 0' }}>Notes: {r.userNotes}</p>}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="card">
        <h2 className="card-title">Privacy, Retention &amp; Threat Model</h2>
        <ul style={{ margin: '8px 0 0', paddingLeft: '20px', display: 'grid', gap: '8px' }}>
          <li>
            <strong>No account required:</strong> All checking, blocking, and report-saving features work directly without sign-in or collecting passwords.
          </li>
          <li>
            <strong>Data minimization:</strong> ClearGuard never stores raw SMS, email, social message bodies, OTP digits, passwords, or sensitive URL query parameters (`token`, `otp`, `code`, `password`).
          </li>
          <li>
            <strong>No selling or ads:</strong> Check inputs and saved indicators are never sold, shared with brokers, or used for advertising.
          </li>
          <li>
            <strong>Explicit consent before remote lookup:</strong> External DNS/HTTPS/RDAP/Web Risk checks run only when you enable remote lookup.
          </li>
          <li>
            <strong>Retention &amp; deletion:</strong> Only explicitly confirmed redacted reports and user-added blocked numbers are retained, and can be deleted individually or completely via <em>Delete all saved data</em>.
          </li>
          <li>
            <strong>Client &amp; Backend Threat Model:</strong>
            <ul>
              <li><em>Client risks:</em> Accidental OTP exposure in previews/screenshots, malicious link clicks, or unsafe attachment opening — mitigated by masking OTPs before rendering, blocking confirmed malicious/script links, parsing `.eml` files strictly as plain text, and requiring confirmation for uncertain links and reports.</li>
              <li><em>Backend risks:</em> SSRF during redirect expansion, API key leakage, and abuse floods — mitigated by private/loopback DNS/IP blocking in `resolveSafeRedirects`, server-only `WEB_RISK_API_KEY`, Helmet security headers, and per-IP rate limiting.</li>
            </ul>
          </li>
        </ul>
      </section>

      <section className="card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
          <div>
            <h2 className="card-title">Channel Detection Benchmark (Synthetic Labeled Set)</h2>
            <p className="muted" style={{ margin: 0 }}>
              Measured on {evalReport?.totalCases ?? 44} synthetic labeled cases across 5 channels — not a guarantee of real-world recall.
            </p>
          </div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void onRefreshEval()}>
            Run benchmark
          </button>
        </div>

        {evalReport && (
          <div className="table-scroll" style={{ marginTop: '14px' }}>
            <table className="eval-table">
              <thead>
                <tr>
                  <th>Channel</th>
                  <th>Cases (Scam / Benign)</th>
                  <th>Scam Recall</th>
                  <th>False Positive Rate</th>
                </tr>
              </thead>
              <tbody>
                {evalReport.channels.map((c) => (
                  <tr key={c.channel}>
                    <td><strong>{c.channel.toUpperCase()}</strong></td>
                    <td>{c.totalCases} ({c.scamCases} / {c.benignCases})</td>
                    <td>{Math.round(c.recallRate * 100)}%</td>
                    <td>{Math.round(c.falsePositiveRate * 100)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
