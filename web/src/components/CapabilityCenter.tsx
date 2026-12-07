import type { CapabilityItem, Channel } from '@clearguard/shared';

interface CapabilityCenterProps {
  capabilities: CapabilityItem[];
  allowRemoteLookup: boolean;
  onToggleRemoteLookup: (next: boolean) => void;
  onOpenChecker: (channel?: Channel) => void;
}

const STATUS_LABELS: Record<CapabilityItem['status'], string> = {
  available: 'Available',
  needs_setup: 'Needs setup',
  unavailable: 'Unavailable',
};

export function CapabilityCenter({
  capabilities,
  allowRemoteLookup,
  onToggleRemoteLookup,
  onOpenChecker,
}: CapabilityCenterProps) {
  return (
    <div className="form-grid">
      <section className="card">
        <h2 className="card-title">Permission &amp; Capability Center</h2>
        <p className="muted" style={{ margin: '0 0 14px' }}>
          ClearGuard requests external lookups only when you enable them, explains what data is sent beforehand, and never simulates unavailable OS permissions.
        </p>

        <div className="notice-box notice-info">
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={allowRemoteLookup}
              onChange={(e) => onToggleRemoteLookup(e.target.checked)}
            />
            <span>
              <strong>Enable live URL DNS, redirect, RDAP age, and threat-intelligence checks</strong>
              <br />
              <span className="muted">
                When enabled, URLs you check are verified by the ClearGuard backend using DNS, safe HEAD redirect expansion, ICANN RDAP registration age, and Google Web Risk (if configured). Turn off anytime to keep checks strictly local.
              </span>
            </span>
          </label>
        </div>
      </section>

      {capabilities.map((cap) => (
        <article key={cap.id} className="card" style={{ marginBottom: 0 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '10px', flexWrap: 'wrap' }}>
            <div>
              <h3 className="card-title" style={{ fontSize: '1.02rem' }}>{cap.title}</h3>
              <span className="field-hint">Platform: {cap.platform.toUpperCase()}</span>
            </div>
            <span className={`badge status-${cap.status}`}>
              {STATUS_LABELS[cap.status]}
            </span>
          </div>
          <p style={{ margin: '10px 0 8px' }}>{cap.summary}</p>
          <p className="field-hint" style={{ margin: '4px 0' }}>
            <strong>Data accessed:</strong> {cap.dataAccessed}
          </p>
          <p className="field-hint" style={{ margin: '4px 0' }}>
            <strong>Why needed:</strong> {cap.whyNeeded}
          </p>
          {cap.setupRequirement && (
            <p className="field-hint" style={{ margin: '4px 0', color: 'var(--risk-med-ink)' }}>
              <strong>Setup needed:</strong> {cap.setupRequirement}
            </p>
          )}
          <p className="field-hint" style={{ margin: '4px 0 10px' }}>
            <strong>Working fallback:</strong> {cap.fallbackAvailable}
          </p>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => onOpenChecker(cap.channel === 'privacy' ? 'url' : cap.channel)}
          >
            Open {cap.channel === 'privacy' ? 'URL' : cap.channel.toUpperCase()} checker
          </button>
        </article>
      ))}
    </div>
  );
}
