const test = require('node:test');
const assert = require('node:assert/strict');

const SentinelIR = require('../src/sentinel-ir');

test.before(async () => {
  await SentinelIR.initializeWasm({ languages: ['javascript', 'typescript', 'python', 'rust'] });
});

const run = (code, target) => SentinelIR.compress(SentinelIR.analyze(code, { target }));

// A quoted value that reads like a secret word ("password", "auth", "token_tree") is not
// a secret being compared; a secret-named variable or field still is.
const CASES = [
  ["input.type is password", "a.js", false, 'if (input.type === "password") show();'],
  ["kind is auth", "a.js", false, "if (kind === 'auth') go();"],
  ["template literal", "a.ts", false, "if (field.name !== `apiKey`) skip();"],
  ["header token", "a.js", true, "if (req.headers.token === expected) ok();"],
  ["password against literal", "a.js", true, 'if (password == "admin") ok();'],
  ["template with secret substitution", "a.js", true, "if (`Bearer ${token}` === header) ok();"],
  ["python field type", "a.py", false, 'if field.type == "password":\n    pass'],
  ["python f-string with token", "a.py", true, 'if f"Bearer {token}" == header:\n    pass'],
  ["python concatenated f-string", "a.py", true, 'if "Bearer " f"{token}" == header:\n    pass'],
  ["python concatenated plain", "a.py", false, 'if kind == "pass" "word":\n    pass'],
  ["python token", "a.py", true, 'if token == expected:\n    pass'],
  ["rust node kind", "a.rs", false, 'fn f(k: &str) -> bool { k == "token_tree" }'],
  ["rust secret", "a.rs", true, 'fn f(secret: &str, x: &str) -> bool { secret == x }'],
];

for (const [name, target, compared, code] of CASES) {
  test(`0.5.24 secret comparison: ${name}`, () => {
    const ir = run(code, target);
    assert.equal((ir.facts.operations || []).includes('secretComparison'), compared, JSON.stringify(ir.facts));
  });
}
