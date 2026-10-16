const { Worker } = require('node:worker_threads');
const path = require('node:path');
function verifyIsolated(raw, resolver, { timeoutMs = 25000, workerFile = path.join(__dirname, 'verify-worker.js') } = {}) {
  // Production always uses an isolated worker. Injected resolvers are for deterministic tests.
  if (resolver) return require('./verify').verifyMessage(raw, resolver);
  return new Promise((resolve, reject) => {
    const worker = new Worker(workerFile, { workerData: raw,
      resourceLimits: { maxOldGenerationSizeMb: 128, maxYoungGenerationSizeMb: 16, stackSizeMb: 4 } });
    const timeout = setTimeout(() => finish(Object.assign(new Error('郵件驗證逾時，請稍後再試。'), { status: 504 })), timeoutMs);
    let settled = false;
    function finish(error, result) {
      if (settled) return; settled = true; clearTimeout(timeout);
      worker.terminate().finally(() => error ? reject(error) : resolve(result));
    }
    worker.once('message', response => response.error ? finish(Object.assign(new Error(response.error), { status: response.status || 500 })) : finish(null, response.result));
    worker.once('error', () => finish(Object.assign(new Error('郵件驗證超出資源限制或無法完成。'), { status: 503 })));
    worker.once('exit', code => { if (!settled) finish(Object.assign(new Error('郵件驗證程序提早結束。'), { status: 503 })); });
  });
}
module.exports = { verifyIsolated };
