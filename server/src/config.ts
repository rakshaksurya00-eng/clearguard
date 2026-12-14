import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export interface ServerConfig {
  port: number;
  nodeEnv: string;
  corsOrigin: string;
  webRiskApiKey: string | null;
  phoneReputationApiKey: string | null;
  twilioAuthToken: string | null;
  voiceScreeningNumber: string | null;
  voiceConnectNumber: string | null;
  dataDir: string;
  trustProxy: boolean;
}

function loadEnvFiles(): void {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(__dirname, '../../.env'),
    path.resolve(__dirname, '../.env'),
    path.resolve(process.cwd(), '.env'),
  ];

  for (const file of candidates) {
    if (!fs.existsSync(file)) continue;
    const raw = fs.readFileSync(file, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq === -1) continue;
      const key = trimmed.slice(0, eq).trim();
      let val = trimmed.slice(eq + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }
      if (key && process.env[key] === undefined) {
        process.env[key] = val;
      }
    }
  }
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const isServerless = env.NETLIFY === 'true' || Boolean(env.AWS_LAMBDA_FUNCTION_NAME);
  if (env === process.env && env.NODE_ENV !== 'test' && !isServerless) {
    loadEnvFiles();
  }

  const port = Number(env.PORT || 4000);
  const nodeEnv = env.NODE_ENV || 'development';
  const corsOrigin = env.CORS_ORIGIN || 'http://localhost:5173';
  const webRiskApiKey = env.WEB_RISK_API_KEY?.trim() || null;
  const phoneReputationApiKey = env.PHONE_REPUTATION_API_KEY?.trim() || null;
  const twilioAuthToken = env.TWILIO_AUTH_TOKEN?.trim() || null;
  const voiceScreeningNumber = env.VOICE_SCREENING_NUMBER?.trim() || null;
  const voiceConnectNumber = env.VOICE_CONNECT_NUMBER?.trim() || null;
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const dataDir =
    env.CLEARGUARD_DATA_DIR?.trim() ||
    (isServerless
      ? path.join(os.tmpdir(), 'clearguard-data')
      : path.resolve(__dirname, '../../.clearguard-data'));

  return {
    port: Number.isFinite(port) && port > 0 ? port : 4000,
    nodeEnv,
    corsOrigin,
    webRiskApiKey,
    phoneReputationApiKey,
    twilioAuthToken,
    voiceScreeningNumber,
    voiceConnectNumber,
    dataDir,
    trustProxy: env.TRUST_PROXY === 'true' || isServerless,
  };
}
