const fs = require('node:fs');
const path = require('node:path');
const { randomBytes } = require('node:crypto');

// Publish a fully written key atomically so concurrent Plesk workers share one key.
function loadChallengeSecret(config, filename) {
  for (const key of ['challengeSecret', 'accessToken']) {
    if (typeof config[key] === 'string' && config[key].length >= 32) return config[key];
  }
  const keyPath = path.join(path.dirname(path.resolve(filename)), '.challenge-secret');
  function read() {
    const secret = fs.readFileSync(keyPath, 'utf8').trim();
    if (!/^[a-f0-9]{64}$/.test(secret)) throw Error('Invalid key');
    return secret;
  }
  try { return read(); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  const temporary = keyPath + '.' + randomBytes(8).toString('hex') + '.tmp';
  try {
    fs.writeFileSync(temporary, randomBytes(32).toString('hex'), { flag: 'wx', mode: 0o600 });
    try { fs.linkSync(temporary, keyPath); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
  } finally { if (fs.existsSync(temporary)) fs.unlinkSync(temporary); }
  return read();
}
module.exports = { loadChallengeSecret };
