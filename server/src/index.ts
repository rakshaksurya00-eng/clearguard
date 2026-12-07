import { createApp } from './app.js';
import { loadConfig } from './config.js';

const config = loadConfig();
const app = createApp({ config });

app.listen(config.port, () => {
  console.info(
    `[clearguard-server] listening on http://localhost:${config.port} (env=${config.nodeEnv}, webRisk=${Boolean(config.webRiskApiKey)})`
  );
});
