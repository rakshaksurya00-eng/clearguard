import type { Config, Context } from '@netlify/functions';
import { handleNetlifyApiRequest } from '../../server/dist/netlifyAdapter.js';

export default async (req: Request, context: Context): Promise<Response> =>
  handleNetlifyApiRequest(req, {
    ip: context.ip,
    requestId: context.requestId,
  });

export const config: Config = {
  path: '/api/*',
};
