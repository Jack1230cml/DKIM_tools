const { parentPort, workerData } = require('node:worker_threads');
const { verifyMessage } = require('./verify');
verifyMessage(Buffer.from(workerData)).then(result => parentPort.postMessage({ result }))
  .catch(error => parentPort.postMessage({ error: error.status ? error.message : '郵件驗證失敗。', status: error.status || 500 }));
