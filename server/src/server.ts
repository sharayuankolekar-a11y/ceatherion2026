import { app } from './app.js';
import { env } from './config/env.js';
const server = app.listen(env.PORT, '0.0.0.0', () => console.log(JSON.stringify({ level: 'info', event: 'server_started', port: env.PORT, host: '0.0.0.0', environment: env.NODE_ENV })));
let stopping = false;
function shutdown(signal: string) {
  if (stopping) return;
  stopping = true;
  console.log(JSON.stringify({ level: 'info', event: 'server_shutdown_started', signal }));
  server.close(error => {
    if (error) { console.error(JSON.stringify({ level: 'error', event: 'server_shutdown_failed', message: error.message })); process.exitCode = 1; }
  });
  setTimeout(() => server.closeAllConnections(), 10_000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
