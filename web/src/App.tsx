import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  FileText,
  Link2,
  Mail,
  MessageSquare,
  Mic,
  MicOff,
  Phone,
  Share2,
  Shield,
  Sliders,
} from 'lucide-react';
import {
  evaluateCallScreening,
  evaluateCheck,
  extractMatchedScamTerms,
  maskOtpAndSecrets,
  runChannelEvaluation,
  type BlockedNumber,
  type CallScreenResponse,
  type CapabilityItem,
  type Channel,
  type CheckResponse,
  type EvaluationReport,
  type RegionCode,
  type StoredReport,
} from '@clearguard/shared';
import {
  addBlockedNumber,
  clearAllServerData,
  dismissVoiceAlert,
  fetchBlockedNumbers,
  fetchCapabilities,
  fetchEvaluationMetrics,
  fetchReports,
  fetchSettings,
  fetchVoiceAlerts,
  fetchVoiceStatus,
  removeBlockedNumber,
  removeReport,
  runCheck,
  screenCall,
  simulateVoiceCall,
  updateUserPhoneNumber,
  type ScreenedVoiceAlert,
  type VoiceAssistantStatus,
} from './api';
import { ReportsPrivacyView } from './components/AccountPrivacyView';
import { CallResultPanel } from './components/CallResultPanel';
import { CapabilityCenter } from './components/CapabilityCenter';
import { ResultPanel } from './components/ResultPanel';
import { DEMO_EXAMPLES } from './demoExamples';

type MainTab = 'check' | 'capabilities' | 'privacy';

const CHANNELS: Array<{ id: Channel; label: string; icon: typeof MessageSquare }> = [
  { id: 'sms', label: 'SMS & OTP', icon: MessageSquare },
  { id: 'url', label: 'URL / Link', icon: Link2 },
  { id: 'email', label: 'Email', icon: Mail },
  { id: 'social', label: 'Social', icon: Share2 },
  { id: 'call', label: 'Call & Number', icon: Phone },
];

const CALL_SCENARIO_CHIPS = [
  { id: 'otp', label: 'Asked for OTP, UPI PIN, or CVV', text: 'Caller asked me to share OTP or UPI PIN.' },
  { id: 'anydesk', label: 'Asked to install AnyDesk / TeamViewer', text: 'Caller asked me to install AnyDesk or screen-sharing app.' },
  { id: 'police', label: 'Claimed Police / CBI / Customs / TRAI', text: 'Caller claimed police/CBI/TRAI notice or digital arrest for illegal parcel.' },
  { id: 'qr', label: 'Asked to scan QR or enter PIN to receive money', text: 'Caller told me to scan QR code or enter UPI PIN to receive money.' },
  { id: 'cutoff', label: 'Threatened bank / SIM / power cutoff', text: 'Caller threatened my bank account, SIM, or electricity will be disconnected today.' },
];

function parseEmlText(rawEml: string): {
  sender: string;
  subject: string;
  attachments: string[];
  bodyWithAuthHeaders: string;
} {
  const fromMatch = rawEml.match(/^From:\s*(.+)$/im);
  const subjectMatch = rawEml.match(/^Subject:\s*(.+)$/im);
  const attachmentMatches = [...rawEml.matchAll(/filename="?([^"\r\n;]+)"?/gi)].map((m) => m[1]!.trim());
  const uniqueAttachments = [...new Set(attachmentMatches)];
  return {
    sender: fromMatch?.[1]?.trim() ?? '',
    subject: subjectMatch?.[1]?.trim() ?? '',
    attachments: uniqueAttachments,
    bodyWithAuthHeaders: rawEml.slice(0, 11500),
  };
}

const STORAGE_PHONE_KEY = 'clearguard_user_phone';
const STORAGE_REGION_KEY = 'clearguard_region';
const STORAGE_SETUP_DONE_KEY = 'clearguard_setup_done';

function readStoredValue(key: string): string | null {
  if (typeof window === 'undefined') return null;
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStoredValue(key: string, value: string | null): void {
  if (typeof window === 'undefined') return;
  try {
    if (value === null) {
      window.localStorage.removeItem(key);
    } else {
      window.localStorage.setItem(key, value);
    }
  } catch {
    // Ignore storage quota / private-mode restrictions
  }
}

export function App() {
  const [activeTab, setActiveTab] = useState<MainTab>('check');
  const [channel, setChannel] = useState<Channel>('sms');
  const [region, setRegion] = useState<RegionCode>(() => {
    const saved = readStoredValue(STORAGE_REGION_KEY);
    return saved === 'IN' || saved === 'US' || saved === 'UK' || saved === 'EU' || saved === 'GLOBAL'
      ? saved
      : 'GLOBAL';
  });
  const [demoMode, setDemoMode] = useState(false);
  const [allowRemoteLookup, setAllowRemoteLookup] = useState(true);

  // Checker form fields
  const [content, setContent] = useState('');
  const [sender, setSender] = useState('');
  const [subject, setSubject] = useState('');
  const [attachmentsRaw, setAttachmentsRaw] = useState('');
  const [phoneNumber, setPhoneNumber] = useState('');
  const [userPhoneNumber, setUserPhoneNumber] = useState(() => readStoredValue(STORAGE_PHONE_KEY) ?? '');
  const [showOnboarding, setShowOnboarding] = useState(() => readStoredValue(STORAGE_SETUP_DONE_KEY) !== '1');
  const [onboardingPhoneInput, setOnboardingPhoneInput] = useState(() => readStoredValue(STORAGE_PHONE_KEY) ?? '');
  const [setupFeedback, setSetupFeedback] = useState<string | null>(null);
  const [callContext, setCallContext] = useState('');
  const [selectedCallScenarios, setSelectedCallScenarios] = useState<string[]>([]);
  const [moneyTransferred, setMoneyTransferred] = useState(false);

  // State
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [backendOfflineNotice, setBackendOfflineNotice] = useState<string | null>(null);
  const [result, setResult] = useState<CheckResponse | null>(null);
  const [callResult, setCallResult] = useState<CallScreenResponse | null>(null);
  const [voiceStatus, setVoiceStatus] = useState<VoiceAssistantStatus | null>(null);
  const [voiceAlerts, setVoiceAlerts] = useState<ScreenedVoiceAlert[]>([]);
  const [micListening, setMicListening] = useState(false);
  const [micMatchedTerms, setMicMatchedTerms] = useState<string[]>([]);
  const [micMatchedCategories, setMicMatchedCategories] = useState<string[]>([]);
  const [micStatusNote, setMicStatusNote] = useState<string | null>(null);
  const speechRecRef = useRef<{ stop: () => void; onend?: (() => void) | null; onerror?: ((ev: { error?: string }) => void) | null } | null>(null);
  const micShouldListenRef = useRef(false);
  const micRestartTimerRef = useRef<number | null>(null);
  const micMatchedCountRef = useRef(0);
  const [capabilities, setCapabilities] = useState<CapabilityItem[]>([]);
  const [reports, setReports] = useState<StoredReport[]>([]);
  const [blockedNumbers, setBlockedNumbers] = useState<BlockedNumber[]>([]);
  const [evalReport, setEvalReport] = useState<EvaluationReport | null>(null);

  // Support PWA Web Share Target parameters (?url=, ?text=, ?title=)
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const sharedUrl = params.get('url')?.trim() || '';
    const sharedText = params.get('text')?.trim() || '';
    const sharedTitle = params.get('title')?.trim() || '';
    if (sharedUrl && !sharedText) {
      setChannel('url');
      setContent(sharedUrl);
    } else if (sharedText || sharedTitle) {
      const combined = [sharedTitle, sharedText, sharedUrl].filter(Boolean).join('\n');
      setChannel(sharedUrl ? 'url' : 'sms');
      setContent(combined);
    }
  }, []);

  const loadMetadata = useCallback(async () => {
    try {
      const savedLocalPhone = readStoredValue(STORAGE_PHONE_KEY);
      const [caps, savedReports, savedBlocked, evalData, settingsData, vStatus, vAlerts] = await Promise.all([
        fetchCapabilities(),
        fetchReports(),
        fetchBlockedNumbers(),
        fetchEvaluationMetrics(),
        fetchSettings(),
        fetchVoiceStatus(),
        fetchVoiceAlerts(savedLocalPhone || undefined),
      ]);
      setCapabilities(caps);
      setReports(savedReports);
      setBlockedNumbers(savedBlocked);
      setEvalReport(evalData);
      setVoiceStatus(vStatus);
      setVoiceAlerts(vAlerts);
      if (!savedLocalPhone && settingsData.userPhoneNumber) {
        setUserPhoneNumber(settingsData.userPhoneNumber);
        setOnboardingPhoneInput(settingsData.userPhoneNumber);
      }
      setBackendOfflineNotice(null);
    } catch {
      setEvalReport((prev) => prev ?? runChannelEvaluation());
      setCapabilities((prev) =>
        prev.length > 0
          ? prev
          : [
              {
                id: 'local_browser_checker',
                title: 'Local Browser Scam & URL Checker',
                channel: 'url',
                status: 'available',
                platform: 'web',
                summary: 'Running directly in your browser without backend server connectivity.',
                dataAccessed: 'Only the text/URL you paste or share locally.',
                whyNeeded: 'Evaluates scam patterns, OTP masking, and lookalike URLs on-device.',
                setupRequirement: null,
                fallbackAvailable: 'Active locally now.',
              },
              {
                id: 'backend_dependent_features',
                title: 'Backend API (Live DNS/RDAP/Web Risk & Saved Data)',
                channel: 'privacy',
                status: 'needs_setup',
                platform: 'backend',
                summary: 'Backend server is not reachable from this browser session.',
                dataAccessed: 'None until backend server is running.',
                whyNeeded: 'Required for live DNS/RDAP/Web Risk lookups and saving reports or blocked numbers.',
                setupRequirement: 'Start the server with `npm run dev` or `npm start` and open the served URL.',
                fallbackAvailable: 'Local browser checking remains available.',
              },
            ]
      );
    }
  }, []);

  useEffect(() => {
    void loadMetadata();
  }, [loadMetadata]);

  // Keep screened call feed fresh while Call & Number tab is open
  useEffect(() => {
    if (activeTab !== 'check' || channel !== 'call') return;
    const timer = window.setInterval(() => {
      void fetchVoiceAlerts(userPhoneNumber.trim() || undefined)
        .then((alerts) => setVoiceAlerts(alerts))
        .catch(() => undefined);
    }, 5000);
    return () => window.clearInterval(timer);
  }, [activeTab, channel, userPhoneNumber]);

  useEffect(() => {
    micMatchedCountRef.current = micMatchedTerms.length;
  }, [micMatchedTerms]);

  useEffect(() => {
    return () => {
      micShouldListenRef.current = false;
      if (micRestartTimerRef.current !== null) {
        window.clearTimeout(micRestartTimerRef.current);
      }
      if (speechRecRef.current) {
        speechRecRef.current.onend = null;
        speechRecRef.current.onerror = null;
        speechRecRef.current.stop();
      }
    };
  }, []);

  async function startConsentSpeakerphoneCheck() {
    type SpeechRecInstance = {
      continuous: boolean;
      interimResults: boolean;
      lang: string;
      onresult: ((ev: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void) | null;
      onerror: ((ev: { error?: string }) => void) | null;
      onend: (() => void) | null;
      start: () => void;
      stop: () => void;
    };
    type SpeechRecCtor = new () => SpeechRecInstance;
    const w = window as unknown as {
      SpeechRecognition?: SpeechRecCtor;
      webkitSpeechRecognition?: SpeechRecCtor;
    };
    const Rec = w.SpeechRecognition ?? w.webkitSpeechRecognition;
    if (!Rec) {
      setMicStatusNote('Browser SpeechRecognition is unavailable in this browser. Open in Google Chrome or use the ClearGuard Android app.');
      return;
    }
    if (!window.isSecureContext) {
      setMicStatusNote(
        'Browser microphone / SpeechRecognition requires HTTPS (via Cloudflare Tunnel or deployed domain) or localhost. Opening over plain HTTP LAN IP disables mic access in Chrome.'
      );
      return;
    }

    if (navigator.mediaDevices?.getUserMedia) {
      try {
        const probeStream = await navigator.mediaDevices.getUserMedia({ audio: true });
        probeStream.getTracks().forEach((track) => track.stop());
      } catch (permErr) {
        const msg = permErr instanceof Error ? permErr.message : 'Microphone permission denied';
        setMicStatusNote(`Microphone permission needed (${msg}). Allow mic access in browser settings and try again.`);
        setMicListening(false);
        return;
      }
    }

    if (micRestartTimerRef.current !== null) {
      window.clearTimeout(micRestartTimerRef.current);
      micRestartTimerRef.current = null;
    }
    if (speechRecRef.current) {
      speechRecRef.current.onend = null;
      speechRecRef.current.onerror = null;
      try {
        speechRecRef.current.stop();
      } catch {
        // Ignore stale recognizer cleanup error
      }
      speechRecRef.current = null;
    }

    micShouldListenRef.current = true;
    setMicMatchedTerms([]);
    setMicMatchedCategories([]);
    setMicStatusNote('Listening on microphone (consent active). Audio is not recorded; non-scam words are discarded immediately.');
    setMicListening(true);

    const launchSession = () => {
      if (!micShouldListenRef.current) return;
      try {
        const rec = new Rec();
        rec.continuous = true;
        rec.interimResults = true;
        rec.lang = region === 'IN' ? 'en-IN' : 'en-US';
        rec.onresult = (event) => {
          let transientText = '';
          for (let i = 0; i < event.results.length; i++) {
            const item = event.results[i];
            if (item && item[0]) {
              transientText += ` ${item[0].transcript}`;
            }
          }
          // Discard all non-scam speech immediately; retain ONLY matched scam-trigger keywords
          const extracted = extractMatchedScamTerms(transientText);
          if (extracted.matchedTerms.length > 0) {
            setMicMatchedTerms((prev) => [...new Set([...prev, ...extracted.matchedTerms])]);
            setMicMatchedCategories((prev) => [...new Set([...prev, ...extracted.matchedCategories])]);
          }
        };
        rec.onerror = (ev) => {
          const err = ev.error || 'unknown';
          if ((err === 'no-speech' || err === 'aborted') && micShouldListenRef.current) {
            setMicStatusNote('Listening via microphone (waiting for caller speech; zero audio saved)...');
            return;
          }
          micShouldListenRef.current = false;
          setMicListening(false);
          const friendly =
            err === 'not-allowed' || err === 'service-not-allowed'
              ? 'Microphone or browser speech service permission was blocked. Allow microphone in site settings.'
              : err === 'audio-capture'
                ? 'Microphone is busy or unavailable (another call/app may hold exclusive mic access).'
                : err === 'network'
                  ? 'Browser speech service hit a network error. Check internet or use the ClearGuard Android app.'
                  : `Microphone/speech check stopped (${err}).`;
          setMicStatusNote(friendly);
        };
        rec.onend = () => {
          // Android Chrome often fires onend after short silences even with continuous=true; restart while user wants it active
          if (micShouldListenRef.current) {
            micRestartTimerRef.current = window.setTimeout(() => {
              micRestartTimerRef.current = null;
              launchSession();
            }, 250);
            return;
          }
          setMicListening(false);
        };
        speechRecRef.current = rec;
        rec.start();
      } catch {
        micShouldListenRef.current = false;
        setMicStatusNote('Unable to start microphone speech check in this browser.');
        setMicListening(false);
      }
    };

    launchSession();
  }

  function stopConsentSpeakerphoneCheck() {
    micShouldListenRef.current = false;
    if (micRestartTimerRef.current !== null) {
      window.clearTimeout(micRestartTimerRef.current);
      micRestartTimerRef.current = null;
    }
    if (speechRecRef.current) {
      speechRecRef.current.onend = null;
      speechRecRef.current.onerror = null;
      try {
        speechRecRef.current.stop();
      } catch {
        // Ignore stop errors
      }
      speechRecRef.current = null;
    }
    setMicListening(false);
    setMicStatusNote(
      micMatchedCountRef.current > 0
        ? 'Stopped listening. Only matched scam keywords were kept.'
        : 'Stopped listening. No scam keywords were detected; all speech was discarded.'
    );
  }

  const clientOtpPreview = useMemo(() => {
    if (!content.trim()) return null;
    const masked = maskOtpAndSecrets(content);
    return masked.hasOtp || masked.hasSecretPrompt ? masked : null;
  }, [content]);

  async function executeCheck(payload: Parameters<typeof runCheck>[0]) {
    setLoading(true);
    setError(null);
    setCallResult(null);
    try {
      const response = await runCheck(payload);
      setBackendOfflineNotice(null);
      setResult(response);
    } catch (err) {
      if (
        err instanceof TypeError ||
        (err instanceof Error && /failed to fetch|network|404|502|503/i.test(err.message))
      ) {
        const localFallback = evaluateCheck({
          ...payload,
          allowRemoteLookup: false,
        });
        setResult(localFallback);
        setBackendOfflineNotice(
          'Backend API is not reachable — ran local on-device analysis only. Live DNS, RDAP domain age, Web Risk, and saving data require starting the backend server.'
        );
      } else {
        setError(err instanceof Error ? err.message : 'Unable to evaluate input right now.');
      }
    } finally {
      setLoading(false);
    }
  }

  async function executeCallScreen(payload: Parameters<typeof screenCall>[0]) {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const response = await screenCall(payload);
      setBackendOfflineNotice(null);
      setCallResult(response);
    } catch (err) {
      if (
        err instanceof TypeError ||
        (err instanceof Error && /failed to fetch|network|404|502|503/i.test(err.message))
      ) {
        const localBlocked = blockedNumbers.find((b) =>
          b.phoneNumber.replace(/\D/g, '').endsWith(payload.phoneNumber.replace(/\D/g, '').slice(-10))
        );
        const localFallback = evaluateCallScreening({
          request: { ...payload, allowRemoteLookup: false },
          isUserBlocked: Boolean(localBlocked),
          blockedReason: localBlocked?.reason ?? null,
          userReportMatchCount: 0,
          reputation: {
            status: 'skipped_by_user',
            provider: null,
            detail: 'Backend unreachable — evaluated locally without server reputation.',
            isFlagged: false,
          },
        });
        setCallResult(localFallback);
        setBackendOfflineNotice(
          'Backend API is not reachable — ran local call evaluation only.'
        );
      } else {
        setError(err instanceof Error ? err.message : 'Unable to screen this number right now.');
      }
    } finally {
      setLoading(false);
    }
  }

  function applyDemoExample(id: string) {
    const ex = DEMO_EXAMPLES.find((d) => d.id === id);
    if (!ex) return;
    setDemoMode(true);
    setChannel(ex.channel);
    setContent(ex.content);
    setSender(ex.sender ?? '');
    setSubject(ex.subject ?? '');
    setAttachmentsRaw((ex.attachmentNames ?? []).join(', '));
    setPhoneNumber(ex.phoneNumber ?? '');
    setCallContext(ex.callContext ?? '');
    setSelectedCallScenarios([]);
    setError(null);

    if (ex.channel === 'call') {
      void executeCallScreen({
        phoneNumber: ex.phoneNumber ?? '+919800000123',
        callDirection: 'incoming',
        stirShakenStatus: 'failed',
        callContext: ex.callContext,
        moneyTransferred,
        region,
        allowRemoteLookup: false,
        userAutoDeclineBlocked: false,
        userSilenceBlocked: true,
        isSimulatedDemo: true,
      });
      return;
    }

    void executeCheck({
      channel: ex.channel,
      content: ex.content,
      sender: ex.sender,
      subject: ex.subject,
      attachmentNames: ex.attachmentNames,
      phoneNumber: ex.phoneNumber,
      callContext: ex.callContext,
      moneyTransferred,
      region,
      allowRemoteLookup: false,
      demoMode: true,
    });
  }

  function toggleCallScenario(scenarioId: string) {
    setSelectedCallScenarios((prev) =>
      prev.includes(scenarioId) ? prev.filter((id) => id !== scenarioId) : [...prev, scenarioId]
    );
  }

  async function handleEmlUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    const parsed = parseEmlText(text);
    setSender(parsed.sender);
    setSubject(parsed.subject);
    setAttachmentsRaw(parsed.attachments.join(', '));
    setContent(parsed.bodyWithAuthHeaders);
    setResult(null);
    setError(null);
    e.target.value = '';
  }

  async function handleCheckSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    const scenarioLines = CALL_SCENARIO_CHIPS.filter((c) => selectedCallScenarios.includes(c.id)).map((c) => c.text);
    const combinedCallContext = [callContext.trim(), ...scenarioLines].filter(Boolean).join(' ');

    if (channel === 'call') {
      if (!phoneNumber.trim() && !combinedCallContext) {
        setError('Enter a phone number or select/describe what the caller said.');
        return;
      }
      await executeCallScreen({
        phoneNumber: phoneNumber.trim() || 'Unknown number',
        callDirection: 'incoming',
        stirShakenStatus: 'unavailable',
        callContext: combinedCallContext || undefined,
        moneyTransferred,
        region,
        allowRemoteLookup,
        userAutoDeclineBlocked: false,
        userSilenceBlocked: true,
        isSimulatedDemo: false,
      });
      return;
    } else if (!content.trim() && !sender.trim() && !subject.trim() && !attachmentsRaw.trim()) {
      setError('Paste a message, URL, or email details before checking.');
      return;
    }

    const attachmentNames = attachmentsRaw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    await executeCheck({
      channel,
      content,
      sender: sender.trim() || undefined,
      subject: subject.trim() || undefined,
      attachmentNames: attachmentNames.length > 0 ? attachmentNames : undefined,
      phoneNumber: phoneNumber.trim() || undefined,
      callContext: combinedCallContext || undefined,
      moneyTransferred,
      region,
      allowRemoteLookup,
      demoMode,
    });
  }

  return (
    <>
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <div className="app-shell">
        <header className="app-header">
          <div className="brand-block">
            <div className="brand-mark" aria-hidden="true">
              <Shield size={22} />
            </div>
            <div>
              <h1 className="brand-title">ClearGuard</h1>
              <p className="brand-subtitle">Plain-language scam &amp; link checker</p>
            </div>
          </div>

          <div className="header-controls">
            <label className="field-inline">
              <span>Region</span>
              <select
                aria-label="Guidance region"
                className="compact"
                value={region}
                onChange={(e) => {
                  const next = e.target.value as RegionCode;
                  setRegion(next);
                  writeStoredValue(STORAGE_REGION_KEY, next);
                }}
              >
                <option value="GLOBAL">Global (General)</option>
                <option value="IN">India (1930 / cybercrime.gov.in)</option>
                <option value="US">United States</option>
                <option value="UK">United Kingdom</option>
                <option value="EU">European Union</option>
              </select>
            </label>

            <button
              type="button"
              className="btn btn-sm btn-secondary"
              onClick={() => {
                setOnboardingPhoneInput(userPhoneNumber);
                setShowOnboarding((prev) => !prev);
              }}
            >
              {userPhoneNumber ? 'Line Setup' : 'Set My Number'}
            </button>

            <button
              type="button"
              className={`btn btn-sm ${demoMode ? 'btn-primary' : 'btn-secondary'}`}
              aria-pressed={demoMode}
              onClick={() => setDemoMode((prev) => !prev)}
            >
              {demoMode ? 'Exit Demo Mode' : 'Demo Mode'}
            </button>
          </div>
        </header>

        <nav className="primary-nav" role="tablist" aria-label="Main sections">
          <button
            type="button"
            role="tab"
            className="nav-tab"
            aria-selected={activeTab === 'check'}
            onClick={() => setActiveTab('check')}
          >
            <Shield size={16} aria-hidden="true" />
            Check Content
          </button>
          <button
            type="button"
            role="tab"
            className="nav-tab"
            aria-selected={activeTab === 'capabilities'}
            onClick={() => setActiveTab('capabilities')}
          >
            <Sliders size={16} aria-hidden="true" />
            Capabilities
          </button>
          <button
            type="button"
            role="tab"
            className="nav-tab"
            aria-selected={activeTab === 'privacy'}
            onClick={() => setActiveTab('privacy')}
          >
            <FileText size={16} aria-hidden="true" />
            Reports &amp; Privacy
          </button>
        </nav>

        <main id="main-content">
          {showOnboarding && (
            <section className="card" role="region" aria-label="Protect your phone line setup">
              <h2 className="card-title">Set up ClearGuard for your device</h2>
              <p className="muted" style={{ margin: '0 0 12px' }}>
                Enter your phone number (optional) and region to personalize call-screening alerts and emergency guidance. Stored only on your device unless you choose to save a report.
              </p>
              <form
                className="form-grid"
                onSubmit={async (e) => {
                  e.preventDefault();
                  const clean = onboardingPhoneInput.trim();
                  setUserPhoneNumber(clean);
                  writeStoredValue(STORAGE_PHONE_KEY, clean || null);
                  writeStoredValue(STORAGE_REGION_KEY, region);
                  writeStoredValue(STORAGE_SETUP_DONE_KEY, '1');
                  setShowOnboarding(false);
                  try {
                    await updateUserPhoneNumber(clean || null);
                    const alerts = await fetchVoiceAlerts(clean || undefined);
                    setVoiceAlerts(alerts);
                  } catch {
                    // Local storage already saved
                  }
                  setSetupFeedback(
                    clean
                      ? `Saved your phone line (${clean}).`
                      : 'Setup saved without a phone number. All manual checks are ready.'
                  );
                  if (clean) {
                    setChannel('call');
                    setActiveTab('check');
                  }
                }}
              >
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '12px' }}>
                  <div>
                    <label htmlFor="onboarding-phone" className="form-label">
                      Your phone number (optional)
                    </label>
                    <input
                      id="onboarding-phone"
                      type="tel"
                      value={onboardingPhoneInput}
                      onChange={(e) => setOnboardingPhoneInput(e.target.value)}
                      placeholder="e.g., +91 98765 43210"
                    />
                  </div>
                  <div>
                    <label htmlFor="onboarding-region" className="form-label">
                      Your region (for local reporting helplines)
                    </label>
                    <select
                      id="onboarding-region"
                      value={region}
                      onChange={(e) => {
                        const next = e.target.value as RegionCode;
                        setRegion(next);
                        writeStoredValue(STORAGE_REGION_KEY, next);
                      }}
                    >
                      <option value="GLOBAL">Global (General)</option>
                      <option value="IN">India (1930 / cybercrime.gov.in)</option>
                      <option value="US">United States</option>
                      <option value="UK">United Kingdom</option>
                      <option value="EU">European Union</option>
                    </select>
                  </div>
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px' }}>
                  <button type="submit" className="btn btn-primary btn-sm">
                    Save &amp; Start Protecting
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => {
                      writeStoredValue(STORAGE_SETUP_DONE_KEY, '1');
                      setShowOnboarding(false);
                    }}
                  >
                    Skip for now (use manual checks)
                  </button>
                </div>
              </form>
            </section>
          )}

          {setupFeedback && (
            <div className="notice-box notice-info" role="status" style={{ marginBottom: '16px' }}>
              {setupFeedback}
            </div>
          )}

          {demoMode && (
            <section className="notice-box notice-demo" role="region" aria-label="Demo mode examples">
              <strong>Demo Mode — Synthetic examples only.</strong> Clicking any scenario fills and evaluates a synthetic example (not live device monitoring):
              <div className="demo-chips">
                {DEMO_EXAMPLES.map((ex) => (
                  <button
                    key={ex.id}
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => applyDemoExample(ex.id)}
                  >
                    {ex.label}
                  </button>
                ))}
              </div>
            </section>
          )}

          {backendOfflineNotice && (
            <div className="notice-box notice-info" role="status" style={{ marginBottom: '16px' }}>
              {backendOfflineNotice}
            </div>
          )}

          {error && (
            <div
              className="risk-banner risk-high"
              role="alert"
              style={{ marginBottom: '16px' }}
            >
              <strong>Error:</strong> {error}
            </div>
          )}

          {activeTab === 'check' && (
            <>
              <section className="card">
                <h2 className="card-title">Check a suspicious message, link, or call</h2>
                <p className="muted" style={{ margin: 0 }}>
                  Works immediately with no account needed. OTP digits and sensitive URL parameters are masked automatically.
                </p>

                <div className="channel-bar" role="group" aria-label="Check channel">
                  {CHANNELS.map((ch) => {
                    const Icon = ch.icon;
                    return (
                      <button
                        key={ch.id}
                        type="button"
                        className="channel-pill"
                        aria-pressed={channel === ch.id}
                        onClick={() => {
                          setChannel(ch.id);
                          setResult(null);
                          setCallResult(null);
                          setError(null);
                        }}
                      >
                        <Icon size={16} aria-hidden="true" />
                        {ch.label}
                      </button>
                    );
                  })}
                </div>

                <form onSubmit={handleCheckSubmit} className="form-grid">
                  {channel === 'email' && (
                    <>
                      <div className="notice-box">
                        <label htmlFor="eml-upload" className="form-label" style={{ marginBottom: '4px' }}>
                          Optional: Load a saved email file (.eml / .txt) safely as plain text
                        </label>
                        <input
                          id="eml-upload"
                          type="file"
                          accept=".eml,.txt,message/rfc822"
                          onChange={(e) => void handleEmlUpload(e)}
                        />
                        <p className="field-hint">
                          Extracts From, Subject, SPF/DKIM/DMARC headers, and attachment filenames without opening attachments.
                        </p>
                      </div>
                      <div>
                        <label htmlFor="email-sender" className="form-label">
                          Sender name &amp; address (optional)
                        </label>
                        <input
                          id="email-sender"
                          type="text"
                          value={sender}
                          onChange={(e) => setSender(e.target.value)}
                          placeholder="e.g., Bank Support <alerts99@gmail.com>"
                        />
                      </div>
                      <div>
                        <label htmlFor="email-subject" className="form-label">
                          Email subject (optional)
                        </label>
                        <input
                          id="email-subject"
                          type="text"
                          value={subject}
                          onChange={(e) => setSubject(e.target.value)}
                          placeholder="e.g., Urgent account suspension notice"
                        />
                      </div>
                    </>
                  )}

                  {channel === 'call' ? (
                    <>
                      <div className="notice-box" role="status">
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                          <strong>Browser Call Screening Status</strong>
                          <span className="badge status-unavailable">Unavailable on this device</span>
                        </div>
                        <p className="muted" style={{ margin: '6px 0 8px' }}>
                          Web browsers (including Chrome on Android) cannot answer GSM calls or read cellular call audio. For on-device pre-ring caller screening on <strong className="mono">{userPhoneNumber || 'your phone'}</strong>, build &amp; install the Android 10+ app in <code className="mono">android/</code> and grant <code className="mono">CallScreeningService</code>.
                        </p>
                      </div>

                      <div className="notice-box" role="region" aria-label="Cross-platform voice assistant">
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                          <strong>Cross-Platform Call-Pickup Assistant (Any Phone / OS)</strong>
                          <span className={`badge ${voiceStatus?.configured ? 'status-available' : 'status-needs_setup'}`}>
                            {voiceStatus?.configured ? 'Screening enabled' : 'Needs setup'}
                          </span>
                        </div>
                        <p className="muted" style={{ margin: '6px 0 8px' }}>
                          {voiceStatus?.configured
                            ? `Active on ${voiceStatus.screeningNumber}. Calls forwarded from ${userPhoneNumber || 'your line'} are answered with a screening disclosure and checked for scam behavior.`
                            : voiceStatus?.setupInstructions ||
                              'To have an assistant pick up forwarded calls on Android, iOS, or any phone: configure TWILIO_AUTH_TOKEN and VOICE_SCREENING_NUMBER on the server and forward unanswered/screened calls from your phone line.'}
                        </p>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center', marginBottom: '10px' }}>
                          <label htmlFor="user-line-number" className="field-inline">
                            <span>Your phone line:</span>
                            <input
                              id="user-line-number"
                              type="tel"
                              value={userPhoneNumber}
                              onChange={(e) => setUserPhoneNumber(e.target.value)}
                              style={{ width: '170px', minHeight: '38px', padding: '6px 10px' }}
                              placeholder="e.g., +91 98765 43210"
                            />
                          </label>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={async () => {
                              const clean = userPhoneNumber.trim();
                              setUserPhoneNumber(clean);
                              writeStoredValue(STORAGE_PHONE_KEY, clean || null);
                              writeStoredValue(STORAGE_SETUP_DONE_KEY, '1');
                              try {
                                await updateUserPhoneNumber(clean || null);
                                setVoiceAlerts(await fetchVoiceAlerts(clean || undefined));
                              } catch {
                                // Ignore when offline
                              }
                              setSetupFeedback(clean ? `Updated your phone line to ${clean}.` : 'Cleared your saved phone line.');
                            }}
                          >
                            Save line
                          </button>
                        </div>
                        {voiceStatus?.configured && voiceStatus.screeningNumber && (
                          <div className="notice-box notice-info" style={{ marginBottom: '10px' }}>
                            <strong>Enable live call-pickup forwarding on your phone:</strong> Dial{' '}
                            <code className="mono">**61*{voiceStatus.screeningNumber}#</code> (or tap below on mobile) to forward unanswered/declined calls to ClearGuard Assistant.
                            <div style={{ marginTop: '8px', display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                              <a
                                href={`tel:${encodeURIComponent(`**61*${voiceStatus.screeningNumber}#`)}`}
                                className="btn btn-primary btn-sm"
                              >
                                Activate Call Forwarding on This Phone
                              </a>
                              <a
                                href={`tel:${encodeURIComponent('##002#')}`}
                                className="btn btn-secondary btn-sm"
                              >
                                Turn Off Forwarding (##002#)
                              </a>
                            </div>
                          </div>
                        )}
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={async () => {
                              try {
                                const alert = await simulateVoiceCall({
                                  callerNumber: phoneNumber.trim() || '+919800000123',
                                  calledLine: userPhoneNumber.trim() || undefined,
                                  spokenStatement:
                                    callContext.trim() ||
                                    'This is CBI Cyber Cell. Your Aadhaar parcel has illegal drugs. Stay on video call for digital arrest and install AnyDesk.',
                                  region,
                                });
                                setVoiceAlerts((prev) => [alert, ...prev]);
                                setCallResult(alert.assessment);
                              } catch (err) {
                                setError(err instanceof Error ? err.message : 'Simulation failed.');
                              }
                            }}
                          >
                            Simulate Assistant Call Pickup {userPhoneNumber ? `to ${userPhoneNumber}` : ''} (Demo)
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => void loadMetadata()}
                          >
                            Refresh screened call feed
                          </button>
                        </div>
                      </div>

                      <div className="notice-box" role="region" aria-label="Consent-based speakerphone keyword detector">
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                          <strong>Consent-Based Speakerphone Keyword Check (No Audio Saved)</strong>
                          <span className={`badge ${micListening ? 'status-available' : 'status-needs_setup'}`}>
                            {micListening ? 'Listening' : 'Off'}
                          </span>
                        </div>
                        <p className="muted" style={{ margin: '6px 0 8px' }}>
                          Put a suspicious call on speakerphone and tap Start. ClearGuard never records audio files, discards ordinary conversation immediately, and keeps <strong>only</strong> matched scam-trigger words (e.g., OTP, AnyDesk, CBI, digital arrest, QR). Requires HTTPS or localhost.
                        </p>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
                          {!micListening ? (
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              onClick={() => void startConsentSpeakerphoneCheck()}
                            >
                              <Mic size={15} aria-hidden="true" />
                              Start Keyword-Only Check
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn btn-danger btn-sm"
                              onClick={stopConsentSpeakerphoneCheck}
                            >
                              <MicOff size={15} aria-hidden="true" />
                              Stop Listening
                            </button>
                          )}
                          {micMatchedTerms.length > 0 && (
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => {
                                const kwContext = `Matched scam keywords: ${micMatchedTerms.join(', ')}`;
                                setCallContext(kwContext);
                                void executeCallScreen({
                                  phoneNumber: phoneNumber.trim() || 'Unknown number',
                                  callDirection: 'incoming',
                                  stirShakenStatus: 'unavailable',
                                  callContext: kwContext,
                                  moneyTransferred,
                                  region,
                                  allowRemoteLookup,
                                  userAutoDeclineBlocked: false,
                                  userSilenceBlocked: true,
                                  isSimulatedDemo: false,
                                });
                              }}
                            >
                              Assess Matched Keywords
                            </button>
                          )}
                        </div>
                        {micStatusNote && <p className="field-hint">{micStatusNote}</p>}
                        {micMatchedTerms.length > 0 && (
                          <div className="risk-banner risk-high" style={{ marginTop: '10px', marginBottom: 0 }}>
                            <strong>Possible scam keywords heard:</strong>{' '}
                            <span className="mono">{micMatchedTerms.join(', ')}</span>
                            <p style={{ margin: '4px 0 0', fontSize: '0.88rem' }}>
                              Categories: {micMatchedCategories.join(' · ')}. Never share OTPs or install remote-access apps; tap Decline/End call.
                            </p>
                          </div>
                        )}
                      </div>

                      {voiceAlerts.length > 0 && (
                        <div className="notice-box" role="region" aria-label="Screened call feed">
                          <strong>Recent Voice Assistant Verifications ({voiceAlerts.length})</strong>
                          <ul className="list-stack" style={{ marginTop: '8px' }}>
                            {voiceAlerts.map((al) => (
                              <li key={al.id} className="evidence-item">
                                <div style={{ display: 'flex', justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap' }}>
                                  <span>
                                    <strong className="mono">{al.callerNumber}</strong> {'->'} {al.calledLine}
                                    {al.isSimulatedDemo ? ' (Simulated Demo)' : ''}
                                  </span>
                                  <span className={`badge risk-${al.assessment.riskLevel}`}>
                                    {al.assessment.warningLabel}
                                  </span>
                                </div>
                                <p className="muted" style={{ margin: '4px 0' }}>
                                  Caller stated: “{al.callerStatementPreview}”
                                </p>
                                <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                                  <button
                                    type="button"
                                    className="btn btn-secondary btn-sm"
                                    onClick={() => {
                                      setPhoneNumber(al.callerNumber);
                                      setCallResult(al.assessment);
                                    }}
                                  >
                                    Inspect reasons
                                  </button>
                                  <button
                                    type="button"
                                    className="btn btn-secondary btn-sm"
                                    onClick={async () => {
                                      await dismissVoiceAlert(al.id);
                                      setVoiceAlerts((prev) => prev.filter((item) => item.id !== al.id));
                                    }}
                                  >
                                    Dismiss
                                  </button>
                                </div>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                      <div>
                        <label htmlFor="call-number" className="form-label">
                          Incoming caller number (who is calling {userPhoneNumber || 'you'}?)
                        </label>
                        <input
                          id="call-number"
                          type="tel"
                          value={phoneNumber}
                          onChange={(e) => setPhoneNumber(e.target.value)}
                          placeholder="e.g., +91 98000 00123"
                        />
                        <p className="field-hint">
                          Checks against your Blocked Callers list, user-reported scam numbers, and configured reputation sources. An unknown number alone is not proof of fraud.
                        </p>
                      </div>
                      <div>
                        <span className="form-label">Quick call warning signs (tap any that happened)</span>
                        <div className="demo-chips">
                          {CALL_SCENARIO_CHIPS.map((chip) => {
                            const active = selectedCallScenarios.includes(chip.id);
                            return (
                              <button
                                key={chip.id}
                                type="button"
                                className={`btn btn-sm ${active ? 'btn-primary' : 'btn-secondary'}`}
                                aria-pressed={active}
                                onClick={() => toggleCallScenario(chip.id)}
                              >
                                {chip.label}
                              </button>
                            );
                          })}
                        </div>
                      </div>
                      <div>
                        <label htmlFor="call-context" className="form-label">
                          Additional call notes (optional)
                        </label>
                        <textarea
                          id="call-context"
                          value={callContext}
                          onChange={(e) => setCallContext(e.target.value)}
                          placeholder="Describe what the caller said or asked you to do..."
                        />
                      </div>
                      <div className="notice-box">
                        <label className="checkbox-row">
                          <input
                            type="checkbox"
                            checked={moneyTransferred}
                            onChange={(e) => setMoneyTransferred(e.target.checked)}
                          />
                          <span>
                            <strong>Money was already transferred</strong> (or OTP/card details were shared) — show urgent bank &amp; cyber-fraud reporting steps first
                          </span>
                        </label>
                      </div>
                    </>
                  ) : (
                    <div>
                      <label htmlFor="check-content" className="form-label">
                        {channel === 'url'
                          ? 'Website link (URL) to check'
                          : channel === 'email'
                            ? 'Email message text or raw headers'
                            : channel === 'social'
                              ? 'Social post, DM, or profile link'
                              : 'SMS or OTP message text'}
                      </label>
                      {channel === 'url' ? (
                        <input
                          id="check-content"
                          type="text"
                          inputMode="url"
                          autoCapitalize="none"
                          autoCorrect="off"
                          spellCheck={false}
                          value={content}
                          onChange={(e) => setContent(e.target.value)}
                          placeholder="e.g., https://example.com/login or paypa1.com/signin"
                        />
                      ) : (
                        <textarea
                          id="check-content"
                          value={content}
                          onChange={(e) => setContent(e.target.value)}
                          placeholder={
                            channel === 'sms'
                              ? 'Paste the SMS text here...'
                              : channel === 'email'
                                ? 'Paste the email body (or raw headers) here...'
                                : 'Paste the social DM, post, or suspicious link here...'
                          }
                        />
                      )}
                      {channel === 'social' && (
                        <p className="field-hint">
                          ClearGuard never scrapes private DMs in the background. Share or paste suspicious messages here.
                        </p>
                      )}
                    </div>
                  )}

                  {channel === 'email' && (
                    <div>
                      <label htmlFor="email-attachments" className="form-label">
                        Attachment filenames (comma-separated, optional)
                      </label>
                      <input
                        id="email-attachments"
                        type="text"
                        value={attachmentsRaw}
                        onChange={(e) => setAttachmentsRaw(e.target.value)}
                        placeholder="e.g., invoice.pdf.exe, form.html"
                      />
                      <p className="field-hint">
                        ClearGuard inspects filenames/extensions only and never opens attachments.
                      </p>
                    </div>
                  )}

                  {clientOtpPreview && (
                    <div className="notice-box notice-info" role="status">
                      <strong>OTP/secret detected &amp; masked locally:</strong>{' '}
                      <span className="mono">{clientOtpPreview.maskedText}</span>
                    </div>
                  )}

                  <div className="notice-box">
                    <label className="checkbox-row">
                      <input
                        type="checkbox"
                        checked={allowRemoteLookup}
                        onChange={(e) => setAllowRemoteLookup(e.target.checked)}
                      />
                      <span>
                        {channel === 'call'
                          ? 'Allow backend external number-reputation lookup (if configured) alongside local Blocked Callers and user-reported scam numbers.'
                          : 'Run live backend URL checks (DNS resolution, safe redirect expansion, ICANN RDAP domain age, and Google Web Risk if configured) for links in this check.'}
                      </span>
                    </label>
                  </div>

                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px' }}>
                    <button type="submit" className="btn btn-primary" disabled={loading}>
                      {loading ? 'Checking...' : channel === 'call' ? 'Check this number' : 'Check for warning signs'}
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={() => {
                        setContent('');
                        setSender('');
                        setSubject('');
                        setAttachmentsRaw('');
                        setPhoneNumber('');
                        setCallContext('');
                        setSelectedCallScenarios([]);
                        setMoneyTransferred(false);
                        setResult(null);
                        setCallResult(null);
                        setError(null);
                      }}
                    >
                      Clear
                    </button>
                  </div>
                </form>
              </section>

              {channel === 'call' && (
                <section className="card">
                  <h2 className="card-title">In-call safety guide</h2>
                  <ul style={{ margin: '8px 0 0', paddingLeft: '20px', display: 'grid', gap: '6px' }}>
                    <li>Hang up if anyone asks for an OTP, UPI PIN, CVV, or card number—even to “stop” a fraud charge.</li>
                    <li>Real police, courts, CBI, and customs never conduct “digital arrest” over phone/video calls or demand transfers to verify funds.</li>
                    <li>Never install AnyDesk, TeamViewer, or QuickSupport during a call.</li>
                  </ul>
                </section>
              )}

              {callResult && (
                <CallResultPanel
                  result={callResult}
                  region={region}
                  onReportSaved={() => void loadMetadata()}
                  onBlockedNumberAdded={() => void loadMetadata()}
                />
              )}

              {result && (
                <ResultPanel
                  result={result}
                  region={region}
                  checkedPhoneNumber={channel === 'call' ? phoneNumber : undefined}
                  onReportSaved={() => void loadMetadata()}
                  onBlockedNumberAdded={() => void loadMetadata()}
                />
              )}
            </>
          )}

          {activeTab === 'capabilities' && (
            <CapabilityCenter
              capabilities={capabilities}
              allowRemoteLookup={allowRemoteLookup}
              onToggleRemoteLookup={setAllowRemoteLookup}
              onOpenChecker={(targetChannel) => {
                if (targetChannel) setChannel(targetChannel);
                setActiveTab('check');
              }}
            />
          )}

          {activeTab === 'privacy' && (
            <ReportsPrivacyView
              reports={reports}
              blockedNumbers={blockedNumbers}
              evalReport={evalReport}
              onDeleteReport={async (id) => {
                await removeReport(id);
                await loadMetadata();
              }}
              onAddBlockedNumber={async (phone, reason) => {
                await addBlockedNumber(phone, reason);
                await loadMetadata();
              }}
              onDeleteBlockedNumber={async (id) => {
                await removeBlockedNumber(id);
                await loadMetadata();
              }}
              onClearAllData={async () => {
                await clearAllServerData();
                await loadMetadata();
              }}
              onRefreshEval={async () => {
                const next = await fetchEvaluationMetrics();
                setEvalReport(next);
              }}
            />
          )}
        </main>
      </div>
    </>
  );
}
