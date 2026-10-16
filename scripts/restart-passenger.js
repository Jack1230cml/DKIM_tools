// Passenger watches ApplicationRoot/tmp/restart.txt for deployment restarts.
const fs = require('node:fs');
const path = require('node:path');
const directory = path.join(__dirname, '..', 'tmp');
const marker = path.join(directory, 'restart.txt');
fs.mkdirSync(directory, { recursive: true });
fs.closeSync(fs.openSync(marker, 'a'));
const now = new Date();
fs.utimesSync(marker, now, now);
console.log('Plesk / Passenger restart requested via tmp/restart.txt.');
