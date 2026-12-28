"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { analyzeAsync, compress } = require("..");

function fixture(t, files) {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "ir-batch-"));
    t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
    for (const [file, text] of Object.entries(files)) fs.writeFileSync(path.join(cwd, file), text);
    return (args, status = 0) => {
        const script = path.resolve(__dirname, "../examples/batch.js");
        const result = spawnSync(process.execPath, [script, ...args], { cwd, encoding: "utf8" });
        assert.ifError(result.error);
        assert.equal(result.status, status, result.stderr);
        if (status === 2) assert.match(result.stderr, /usage/);
        else assert.equal(result.stderr, "");
        if (!result.stdout) return [];
        assert.ok(result.stdout.endsWith("\n"));
        return result.stdout.slice(0, -1).split("\n").map(line => JSON.parse(line));
    };
}

test("batch preserves compressed results, mixed languages, order and duplicates", async t => {
    const files = {
        "číslo 1.js": "export const x = 1",
        "add.ts": "export const n: number = 3",
        "ui.tsx": "export const App = () => <div/>",
        "add.py": "def add(a,b): return a+b",
        "main.rs": "fn main() {}"
    };
    const targets = [...Object.keys(files), "číslo 1.js"];
    const rows = fixture(t, files)(targets);
    assert.equal(rows.length, targets.length);
    for (const [i, target] of targets.entries()) {
        const expected = compress(await analyzeAsync(files[target], { target }));
        assert.equal(expected.analysisStatus, "complete");
        assert.deepEqual(rows[i], JSON.parse(JSON.stringify(expected)));
    }
});

test("one missing input keeps its position and does not stop the batch", t => {
    const run = fixture(t, { "a.js": "const a = 1" });
    const [first, error, last] = run(["a.js", "missing.js", "a.js"], 1);
    assert.equal(first.analysisStatus, "complete");
    assert.deepEqual(error, { target: "missing.js", error: "read", code: "ENOENT" });
    assert.deepEqual(last, first);
});

test("index keeps full parse errors, unsupported types and risk evidence", t => {
    const files = { "-a.js": "export const add = x => x+1", "bad.py": "def f(:",
        "x.rb": "puts 4", "io.js": "fetch('https://example.org')" };
    const run = fixture(t, files);
    const args = ["--", ...Object.keys(files)];
    const rows = run(["--index", ...args]);
    assert.deepEqual(rows[0], { target: "-a.js", language: "javascript",
        analysisStatus: "complete", risk: "low", exports: ["add"] });
    assert.ok(rows[1].facts.parseError);
    assert.match(rows[2].facts.reason, /unsupported/);
    assert.ok(rows[3].facts.riskSignals.length);
    assert.deepEqual(rows.slice(1), run(args).slice(1));
});

test("empty batch or unknown option emits no JSON", t => {
    const run = fixture(t, {});
    for (const args of [[], ["--index"], ["--typo"]]) assert.deepEqual(run(args, 2), []);
});
