const test = require('node:test');
const assert = require('node:assert/strict');

const SentinelIR = require('../src/sentinel-ir');

test.before(async () => {
  await SentinelIR.initializeWasm({ languages: ['javascript', 'typescript'] });
});

const risk = (code, target = 'a.js') => SentinelIR.compress(SentinelIR.analyze(code, { target })).world.risk;

// An unrelated const img = {} says nothing about another img whose src gets the page cookies.
const SEND = 'img.src = document.cookie';
const CASES = [
  ['for of header', 'critical', `const img = {};\nfor (const img of document.images) ${SEND};`],
  ['for in header', 'critical', `const img = {};\nfor (const img in o) ${SEND};`],
  ['catch parameter', 'critical', `const img = {};\ntry { x(); } catch (img) { ${SEND}; }`],
  ['object destructuring', 'critical', `const img = {};\nfunction f() { const { img } = window; ${SEND}; }`],
  ['array destructuring', 'critical', `const img = {};\nfunction f() { const [img] = document.images; ${SEND}; }`],
  ['global next to an inner const', 'critical', `function a() { const img = {}; }\n${SEND};`],
  ['import', 'critical', `import { img } from './dom.js';\nfunction a() { const img = {}; }\n${SEND};`],
  ['let reassigned later', 'critical', `let img = {};\nimg = document.images[0];\n${SEND};`],
  ['parameter', 'critical', `const img = {};\nfunction send(img) { ${SEND}; }`],
  ['typescript for of', 'critical', `const img: object = {};\nfor (const img of document.images) ${SEND};`, 'a.ts'],
  ['own const object', 'low', `const img = {};\n${SEND};`],
  ['own const object in a function', 'low', `function f() { const img = {}; ${SEND}; }`],
  ['own const object with fetch elsewhere', 'medium', `const o = {};\no.src = document.cookie;\nfetch('/api/ping');`],
];

for (const [name, want, code, target] of CASES) {
  test(`plain object src: ${name}`, () => assert.equal(risk(code, target), want));
}
