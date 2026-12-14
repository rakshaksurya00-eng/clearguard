import serverless from 'serverless-http';
import { createApp } from './app.js';
import { loadConfig } from './config.js';

interface ServerlessResponse {
  statusCode?: number;
  headers?: Record<string, boolean | number | string>;
  multiValueHeaders?: Record<string, Array<boolean | number | string>>;
  body?: string;
  isBase64Encoded?: boolean;
}

type ServerlessHandler = (
  event: Record<string, unknown>,
  context: Record<string, unknown>,
) => Promise<ServerlessResponse>;

let cachedHandler: ServerlessHandler | null = null;

function getServerlessHandler(): ServerlessHandler {
  if (!cachedHandler) {
    const config = loadConfig({
      ...process.env,
      NETLIFY: 'true',
      NODE_ENV: process.env.NODE_ENV || 'production',
    });
    const app = createApp({
      config,
      staticWebDir: '',
    });
    cachedHandler = serverless(app, { provider: 'aws' }) as ServerlessHandler;
  }
  return cachedHandler;
}

export async function handleNetlifyApiRequest(
  req: Request,
  meta: { ip?: string; requestId?: string } = {},
): Promise<Response> {
  const url = new URL(req.url);
  const headers: Record<string, string> = {};
  req.headers.forEach((value, key) => {
    headers[key.toLowerCase()] = value;
  });
  if (!headers['x-forwarded-proto']) {
    headers['x-forwarded-proto'] = url.protocol.replace(':', '');
  }
  if (!headers['x-forwarded-host'] && url.host) {
    headers['x-forwarded-host'] = url.host;
  }

  const rawBody =
    req.method !== 'GET' && req.method !== 'HEAD' && req.body
      ? Buffer.from(await req.arrayBuffer())
      : null;

  const event = {
    version: '2.0',
    rawPath: url.pathname,
    rawQueryString: url.search.replace(/^\?/, ''),
    headers,
    body: rawBody ? rawBody.toString('base64') : undefined,
    isBase64Encoded: Boolean(rawBody),
    requestContext: {
      http: {
        method: req.method,
        path: url.pathname,
        protocol: 'HTTP/1.1',
        sourceIp: meta.ip || headers['x-nf-client-connection-ip'] || '127.0.0.1',
        userAgent: headers['user-agent'] || '',
      },
      requestId: meta.requestId || 'netlify-request',
    },
  };

  const result = await getServerlessHandler()(event, {});
  const outHeaders = new Headers();
  if (result.headers) {
    for (const [k, v] of Object.entries(result.headers)) {
      if (v !== undefined) outHeaders.set(k, String(v));
    }
  }
  if (result.multiValueHeaders) {
    for (const [k, vals] of Object.entries(result.multiValueHeaders)) {
      if (Array.isArray(vals)) {
        for (const val of vals) {
          outHeaders.append(k, String(val));
        }
      }
    }
  }

  const responseBody =
    result.isBase64Encoded && result.body
      ? Buffer.from(result.body, 'base64')
      : (result.body ?? '');

  return new Response(responseBody, {
    status: result.statusCode || 200,
    headers: outHeaders,
  });
}
