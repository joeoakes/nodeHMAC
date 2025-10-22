// hmac_file.js (CommonJS)
// Usage:
//   HMAC_SECRET="supersecretkey" node hmac_file.js "Hello, world!"
// On Windows PowerShell:
//   $env:HMAC_SECRET="supersecretkey"; node hmac_file.js "Hello, world!"

const crypto = require('crypto');
const fs = require('fs/promises');

//the value of the environment variable process.env
const SECRET = process.env.HMAC_SECRET || 'change-me-in-env';
const MESSAGE = process.argv[2] ?? 'Sample message';
console.log('Secret:', SECRET)
console.log('Message:', MESSAGE); 

//Message Files
const MSG_PATH = 'message.txt';
const HMAC_PATH = 'message.txt.hmac';

function hmacSha256(data, key) {
  return crypto.createHmac('sha256', key).update(data).digest(); // returns Buffer
}

(async () => {
  // 1) Write message to file
  await fs.writeFile(MSG_PATH, MESSAGE, 'utf8');

  // 2) Compute HMAC of the message and store it (hex)
  const mac = hmacSha256(MESSAGE, SECRET);
  await fs.writeFile(HMAC_PATH, mac.toString('hex'), 'utf8');

  // 3) Read back the message and HMAC from disk
  const msgFromDisk = await fs.readFile(MSG_PATH, 'utf8');
  const macHexFromDisk = (await fs.readFile(HMAC_PATH, 'utf8')).trim();
  const macFromDisk = Buffer.from(macHexFromDisk, 'hex');

  //Attackers can measure those time differences (in microseconds!) to guess the secret one byte at a time 
  // 4) Recompute HMAC and verify (timing-safe)
  const recomputed = hmacSha256(msgFromDisk, SECRET);
  const sameLength = macFromDisk.length === recomputed.length;
  const hmacMatches = sameLength && crypto.timingSafeEqual(macFromDisk, recomputed);

  // Also check the raw message match (optional)
  const messageMatches = msgFromDisk === MESSAGE;

  console.log('Message matches original:', messageMatches);
  console.log('HMAC valid:', hmacMatches);
  console.log('HMAC (hex):', recomputed.toString('hex'));

  if (!hmacMatches) process.exitCode = 1;
})().catch(err => {
  console.error(err);
  process.exit(1);
});
